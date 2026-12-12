package com.kris.cve99491;

import android.content.res.AssetManager;
import android.os.IBinder;
import android.os.Parcel;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

import moe.shizuku.server.IRemoteProcess;
import moe.shizuku.server.IShizukuService;
import rikka.shizuku.Shizuku;
import rikka.shizuku.ShizukuRemoteProcess;

/**
 * Command execution through the Shizuku server, which must itself run as the
 * ADB shell user (uid 2000, u:r:shell:s0).
 *
 * <p>Shizuku.newProcess() is @RestrictTo/private in the published API 13.1.5
 * AAR, so this class uses the equivalent public pieces: the AIDL service
 * binder returned by {@link Shizuku#getBinder()}, IShizukuService.newProcess(),
 * and ShizukuRemoteProcess.CREATOR. No reflection and no non-SDK APIs.
 */
public final class ShizukuShell {

    public interface LineSink {
        void onLine(String line);
    }

    public static final class Result {
        public final int code;
        public final String stdout;
        public final String stderr;
        public final boolean timedOut;
        public final boolean channelDead;
        public final String error;

        Result(int code, String stdout, String stderr,
               boolean timedOut, boolean channelDead, String error) {
            this.code = code;
            this.stdout = stdout;
            this.stderr = stderr;
            this.timedOut = timedOut;
            this.channelDead = channelDead;
            this.error = error;
        }

        public String all() {
            StringBuilder sb = new StringBuilder();
            if (stdout != null && !stdout.isEmpty()) sb.append(stdout);
            if (stderr != null && !stderr.isEmpty()) {
                if (sb.length() > 0 && !stdout.endsWith("\n")) sb.append('\n');
                sb.append(stderr);
            }
            return sb.toString();
        }
    }

    private ShizukuShell() {
    }

    public static boolean binderAlive() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable t) {
            return false;
        }
    }

    /** Build the remote process exactly like Shizuku.newProcess() does. */
    private static ShizukuRemoteProcess spawn(String[] cmd, String dir) throws Exception {
        IBinder binder = Shizuku.getBinder();
        if (binder == null || !binder.pingBinder()) {
            throw new IllegalStateException("Shizuku binder is not available");
        }
        IShizukuService service = IShizukuService.Stub.asInterface(binder);
        IRemoteProcess remote = service.newProcess(cmd, null, dir);
        if (remote == null) {
            throw new IllegalStateException("IShizukuService.newProcess returned null");
        }
        Parcel parcel = Parcel.obtain();
        try {
            parcel.writeStrongBinder(remote.asBinder());
            parcel.setDataPosition(0);
            return ShizukuRemoteProcess.CREATOR.createFromParcel(parcel);
        } finally {
            parcel.recycle();
        }
    }

    /**
     * Run one command as the Shizuku shell user. stdout/stderr are drained
     * concurrently and also streamed line-by-line to {@code sink} (may be
     * null). stdin is written in full and then closed; pass null for none.
     */
    public static Result exec(String[] cmd, String dir, byte[] stdin,
                              long timeoutMs, LineSink sink) {
        ShizukuRemoteProcess process;
        try {
            process = spawn(cmd, dir);
        } catch (Throwable t) {
            return new Result(-1, "", "", false, true, describe(t));
        }

        final ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        final ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        Thread tOut = null;
        Thread tErr = null;
        try {
            tOut = pump(process.getInputStream(), outBuf, sink, "out");
            tErr = pump(process.getErrorStream(), errBuf, sink, "err");

            try {
                OutputStream os = process.getOutputStream();
                try {
                    if (stdin != null && stdin.length > 0) {
                        os.write(stdin);
                        os.flush();
                    }
                } finally {
                    try {
                        os.close();
                    } catch (IOException ignored) {
                    }
                }
            } catch (Throwable t) {
                // EPIPE just means the command did not read stdin.
            }

            long deadline = System.currentTimeMillis() + timeoutMs;
            boolean finished = false;
            while (System.currentTimeMillis() < deadline) {
                if (process.waitForTimeout(200, TimeUnit.MILLISECONDS)) {
                    finished = true;
                    break;
                }
            }
            if (!finished) {
                try {
                    process.destroy();
                } catch (Throwable ignored) {
                }
                join(tOut, 3000);
                join(tErr, 3000);
                return new Result(-1, text(outBuf), text(errBuf), true, false, "");
            }

            join(tOut, 5000);
            join(tErr, 5000);
            int code = process.exitValue();
            return new Result(code, text(outBuf), text(errBuf), false, false, "");
        } catch (Throwable t) {
            try {
                process.destroy();
            } catch (Throwable ignored) {
            }
            join(tOut, 1000);
            join(tErr, 1000);
            return new Result(-1, text(outBuf), text(errBuf), false, true, describe(t));
        }
    }

    public static Result sh(String script, long timeoutMs, LineSink sink) {
        return exec(new String[]{"/system/bin/sh", "-c", script}, null, null, timeoutMs, sink);
    }

    /**
     * Stream one APK asset to a device path using `cat > path`, then chmod and
     * verify size + sha256. Requires no access to the app's private data by
     * the shell user.
     */
    public static void pushAsset(AssetManager assets, String assetName, String dest,
                                 int mode, LineSink sink) throws Exception {
        byte[] data = readAsset(assets, assetName);
        String localSha = sha256(data);

        String script = "mkdir -p /data/local/tmp/cve99491app && "
                + "cat > '" + dest + ".part' && "
                + "chmod " + Integer.toOctalString(mode) + " '" + dest + ".part' && "
                + "mv -f '" + dest + ".part' '" + dest + "'";
        Result r = exec(new String[]{"/system/bin/sh", "-c", script},
                null, data, 180000, null);
        if (r.channelDead) {
            throw new IOException("channel died while pushing " + assetName + ": " + r.error);
        }
        if (r.timedOut) {
            throw new IOException("timeout while pushing " + assetName);
        }
        if (r.code != 0) {
            throw new IOException("push " + assetName + " failed rc=" + r.code + ": "
                    + r.stderr.trim());
        }

        Result v = exec(new String[]{"/system/bin/sh", "-c",
                        "stat -c %s '" + dest + "' 2>/dev/null; sha256sum '" + dest + "' 2>/dev/null"},
                null, null, 30000, null);
        if (v.channelDead) {
            throw new IOException("channel died while verifying " + assetName + ": " + v.error);
        }
        String[] lines = v.stdout.trim().split("\n");
        long remoteSize = -1;
        if (lines.length > 0) {
            try {
                remoteSize = Long.parseLong(lines[0].trim());
            } catch (NumberFormatException ignored) {
            }
        }
        if (remoteSize != data.length) {
            throw new IOException("size mismatch for " + dest + ": remote=" + remoteSize
                    + " local=" + data.length);
        }
        boolean shaChecked = false;
        for (String line : lines) {
            String[] parts = line.trim().split("\\s+");
            if (parts.length >= 2 && parts[0].length() == 64) {
                shaChecked = true;
                if (!parts[0].equalsIgnoreCase(localSha)) {
                    throw new IOException("sha256 mismatch for " + dest);
                }
            }
        }
        if (sink != null) {
            sink.onLine("push| " + dest + " size=" + data.length + " sha256="
                    + (shaChecked ? "ok" : "unverified"));
        }
    }

    private static byte[] readAsset(AssetManager assets, String name) throws IOException {
        InputStream in = assets.open(name);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } finally {
            try {
                in.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static String sha256(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(data);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format(Locale.US, "%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static Thread pump(final InputStream in, final ByteArrayOutputStream buf,
                               final LineSink sink, final String tag) {
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                byte[] b = new byte[8192];
                StringBuilder line = new StringBuilder();
                try {
                    int n;
                    while ((n = in.read(b)) != -1) {
                        synchronized (buf) {
                            buf.write(b, 0, n);
                        }
                        if (sink != null) {
                            for (int i = 0; i < n; i++) {
                                char c = (char) (b[i] & 0xff);
                                if (c == '\n') {
                                    sink.onLine(tag + "| " + line);
                                    line.setLength(0);
                                } else if (c != '\r') {
                                    line.append(c);
                                    if (line.length() >= 4096) {
                                        sink.onLine(tag + "| " + line);
                                        line.setLength(0);
                                    }
                                }
                            }
                        }
                    }
                } catch (IOException ignored) {
                } finally {
                    if (sink != null && line.length() > 0) {
                        sink.onLine(tag + "| " + line);
                    }
                    try {
                        in.close();
                    } catch (IOException ignored) {
                    }
                }
            }
        }, "shizuku-" + tag);
        t.setDaemon(true);
        t.start();
        return t;
    }

    private static String text(ByteArrayOutputStream buf) {
        synchronized (buf) {
            return new String(buf.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static void join(Thread t, long ms) {
        if (t == null) return;
        try {
            t.join(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static String describe(Throwable t) {
        String msg = t.getMessage();
        return t.getClass().getSimpleName() + (msg != null ? (": " + msg) : "");
    }
}
