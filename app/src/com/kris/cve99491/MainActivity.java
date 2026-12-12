package com.kris.cve99491;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import rikka.shizuku.Shizuku;

/**
 * Single-screen front end for the CVE-2026-99491 diting temporary-root tool.
 *
 * <p>All device commands run through Shizuku started over ADB, i.e. as
 * uid 2000 / u:r:shell:s0. The exploit binaries are the already verified
 * binaries built by tool/build.sh and are carried as APK assets.
 */
public class MainActivity extends Activity {

    private static final String WORK = "/data/local/tmp/cve99491app";
    private static final String PROOF_OUT = "/data/local/tmp/cve99491.out";
    private static final String PROOF_EXEC = "/data/local/tmp/cve99491.exec.out";
    private static final String PROOF_SH = "/data/local/tmp/cve99491.sh.out";
    private static final String PROOF_KSU = "/data/local/tmp/cve99491.ksu.out";
    private static final String RS_CMD = "/data/local/tmp/cve99491.cmd";
    private static final String RS_OUT = "/data/local/tmp/cve99491.cmd.out";
    private static final String RS_STATUS = "/data/local/tmp/cve99491.cmd.status";
    private static final String KO_DEV = "/data/local/tmp/ksu-a12.ko";
    private static final String SYMS_DEV = "/data/local/tmp/ko-syms-5.10.246-diting.txt";
    private static final String LIBKSUD_DEV = "/data/local/tmp/libksud.so";
    private static final int PERM_REQUEST = 99491;

    private static final String PREFLIGHT_SCRIPT =
            "echo '###id'; id; "
            + "echo '###idz'; id -Z; "
            + "echo '###enf'; getenforce; "
            + "echo '###dev'; getprop ro.product.device; "
            + "echo '###sdk'; getprop ro.build.version.sdk; "
            + "echo '###boot'; cat /proc/sys/kernel/random/boot_id; "
            + "echo '###uptime'; cut -d. -f1 /proc/uptime; "
            + "echo '###ksu'; grep -i kernelsu /proc/modules 2>/dev/null || true; "
            + "echo '###trace'; "
            + "for p in /sys/kernel/tracing /sys/kernel/debug/tracing; do "
            + "  echo \"path=$p\"; "
            + "  if [ -w \"$p/events/kmem/rss_stat/trigger\" ]; then echo 'trigger=w'; else echo 'trigger=no'; fi; "
            + "  if [ -w \"$p/tracing_on\" ]; then echo 'tracing=w'; else echo 'tracing=no'; fi; "
            + "  if [ -r \"$p/per_cpu/cpu0/trace_pipe_raw\" ]; then echo 'pipe=r'; else echo 'pipe=no'; fi; "
            + "done; "
            + "if [ -e /dev/uhid ]; then echo 'uhid=yes'; else echo 'uhid=no'; fi";

    private TextView statusView;
    private TextView logView;
    private ScrollView logScroll;
    private Button checkBtn;
    private Button rootBtn;
    private Button ksuBtn;
    private Button cmdBtn;
    private Button quitBtn;
    private Button grantBtn;
    private Button copyBtn;

    private final StringBuilder log = new StringBuilder();
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private volatile boolean busy;
    private boolean permissionRequestedThisSession;
    private String lastProofDump = "";

    // ------------------------------------------------------------------ UI

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        buildUi();

        Shizuku.addBinderReceivedListenerSticky(new Shizuku.OnBinderReceivedListener() {
            @Override
            public void onBinderReceived() {
                append("[*] Shizuku binder received.");
                refreshStatus();
            }
        });
        Shizuku.addBinderDeadListener(new Shizuku.OnBinderDeadListener() {
            @Override
            public void onBinderDead() {
                append("[!] Shizuku binder died (server stopped or device rebooted).");
                refreshStatus();
            }
        });
        Shizuku.addRequestPermissionResultListener(
                new Shizuku.OnRequestPermissionResultListener() {
                    @Override
                    public void onRequestPermissionResult(int requestCode, int grantResult) {
                        append("[*] Shizuku permission result: "
                                + (grantResult == PackageManager.PERMISSION_GRANTED
                                ? "GRANTED" : "DENIED"));
                        refreshStatus();
                    }
                });

        checkPreviousRun();
        refreshStatus();
    }

    @Override
    protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                getResources().getDisplayMetrics());
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(10), dp(8), dp(10), dp(6));
        root.setBackgroundColor(Color.WHITE);
        root.setKeepScreenOn(true);

        TextView title = new TextView(this);
        title.setText("Diting Temp Root");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 21);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(Color.rgb(20, 20, 20));
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("CVE-2026-99491 - memory-only root via Shizuku ADB shell (uid 2000). "
                + "diting / 22081212C only.\n\n点击 Root + KernelSU 按钮后点击 RUN ONCE 即可。");
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        subtitle.setTextColor(Color.rgb(120, 30, 30));
        subtitle.setPadding(0, dp(2), 0, dp(6));
        root.addView(subtitle);

        statusView = new TextView(this);
        statusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        statusView.setTypeface(Typeface.MONOSPACE);
        statusView.setTextIsSelectable(true);
        statusView.setBackgroundColor(Color.rgb(255, 249, 219));
        statusView.setPadding(dp(6), dp(5), dp(6), dp(5));
        root.addView(statusView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        checkBtn = makeButton("Check");
        rootBtn = makeButton("Root (non-KSU)");
        ksuBtn = makeButton("Root + KernelSU");
        cmdBtn = makeButton("Run root cmd");
        quitBtn = makeButton("Quit rootserver");
        grantBtn = makeButton("Grant Shizuku");
        copyBtn = makeButton("Copy log");

        root.addView(buttonRow(checkBtn, rootBtn));
        root.addView(buttonRow(ksuBtn, cmdBtn));
        root.addView(buttonRow(quitBtn, grantBtn));
        LinearLayout lastRow = buttonRow(copyBtn, makeButton("Clear log"));
        final Button clearBtn = (Button) lastRow.getChildAt(1);
        root.addView(lastRow);

        checkBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runInBackground("Check", new Runnable() {
                    @Override
                    public void run() {
                        doCheck();
                    }
                });
            }
        });
        rootBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                confirmRoot(false);
            }
        });
        ksuBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                confirmRoot(true);
            }
        });
        cmdBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showCommandDialog();
            }
        });
        quitBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runInBackground("quitroot", new Runnable() {
                    @Override
                    public void run() {
                        sendQuit();
                    }
                });
            }
        });
        grantBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                requestShizukuPermission();
            }
        });
        copyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("diting-root-log", log.toString()));
                    toast("Log copied");
                }
            }
        });
        clearBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                log.setLength(0);
                logView.setText("");
            }
        });

        TextView logTitle = new TextView(this);
        logTitle.setText("Log");
        logTitle.setTypeface(Typeface.DEFAULT_BOLD);
        logTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        logTitle.setPadding(0, dp(8), 0, dp(2));
        root.addView(logTitle);

        logView = new TextView(this);
        logView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextColor(Color.rgb(20, 20, 20));
        logView.setTextIsSelectable(true);
        logView.setPadding(dp(6), dp(4), dp(6), dp(4));

        logScroll = new ScrollView(this);
        logScroll.setBackgroundColor(Color.rgb(245, 245, 245));
        logScroll.addView(logView, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        LinearLayout.LayoutParams logLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        root.addView(logScroll, logLp);

        setContentView(root);
    }

    private Button makeButton(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        b.setMinHeight(0);
        b.setMinimumHeight(dp(44));
        return b;
    }

    private LinearLayout buttonRow(Button a, Button b) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(2), dp(2), dp(2), dp(2));
        row.addView(a, lp);
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp2.setMargins(dp(2), dp(2), dp(2), dp(2));
        row.addView(b, lp2);
        return row;
    }

    // -------------------------------------------------------------- logging

    private void append(final String line) {
        main.post(new Runnable() {
            @Override
            public void run() {
                if (log.length() > 300_000) {
                    log.delete(0, 100_000);
                }
                log.append(line).append('\n');
                logView.setText(log.toString());
                logScroll.post(new Runnable() {
                    @Override
                    public void run() {
                        logScroll.fullScroll(View.FOCUS_DOWN);
                    }
                });
            }
        });
    }

    private void toast(final String s) {
        main.post(new Runnable() {
            @Override
            public void run() {
                Toast.makeText(MainActivity.this, s, Toast.LENGTH_SHORT).show();
            }
        });
    }

    private void runInBackground(final String label, final Runnable task) {
        if (busy) {
            toast("A task is already running");
            return;
        }
        busy = true;
        setActionButtonsEnabled(false);
        worker.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    task.run();
                } catch (Throwable t) {
                    append("[X] " + label + " crashed: " + t);
                } finally {
                    main.post(new Runnable() {
                        @Override
                        public void run() {
                            busy = false;
                            setActionButtonsEnabled(true);
                            refreshStatus();
                        }
                    });
                }
            }
        });
    }

    private void setActionButtonsEnabled(boolean enabled) {
        checkBtn.setEnabled(enabled);
        rootBtn.setEnabled(enabled);
        ksuBtn.setEnabled(enabled);
        cmdBtn.setEnabled(enabled);
        quitBtn.setEnabled(enabled);
    }

    // ------------------------------------------------------------- status

    private void refreshStatus() {
        StringBuilder sb = new StringBuilder();
        sb.append("package com.kris.cve99491 | target diting only\n");
        boolean alive = ShizukuShell.binderAlive();
        if (!alive) {
            sb.append("Shizuku: NOT RUNNING\n");
            sb.append("Start it over ADB after every reboot:\n");
            sb.append("  adb shell <manager-apk>/lib/arm64/libshizuku.so\n");
            sb.append("(see README for the exact command)\n");
            statusView.setText(sb.toString());
            return;
        }
        sb.append("Shizuku: binder OK\n");
        int perm = -1;
        try {
            perm = Shizuku.checkSelfPermission();
        } catch (Throwable t) {
            sb.append("  client not attached: ").append(t).append('\n');
            sb.append("  close and reopen this app after starting Shizuku\n");
        }
        if (perm == PackageManager.PERMISSION_GRANTED) {
            sb.append("  permission: GRANTED\n");
            try {
                sb.append("  server uid=").append(Shizuku.getUid())
                        .append(" api=").append(Shizuku.getVersion())
                        .append(" selinux=").append(Shizuku.getSELinuxContext()).append('\n');
            } catch (Throwable t) {
                sb.append("  server query failed: ").append(t).append('\n');
            }
        } else if (perm == PackageManager.PERMISSION_DENIED) {
            sb.append("  permission: NOT GRANTED (tap Grant Shizuku)\n");
        }
        statusView.setText(sb.toString());
    }

    private void requestShizukuPermission() {
        if (!ShizukuShell.binderAlive()) {
            toast("Start Shizuku over ADB first");
            append("[!] Shizuku is not running. Start it over ADB, then reopen this app.");
            return;
        }
        try {
            permissionRequestedThisSession = true;
            Shizuku.requestPermission(PERM_REQUEST);
            append("[*] Shizuku permission request sent. Tap Allow in the Shizuku dialog.");
        } catch (Throwable t) {
            append("[X] requestPermission failed: " + t);
        }
    }

    // ------------------------------------------------------------ preflight

    private static final class Preflight {
        boolean ok;
        String reason = "";
        String raw = "";
        String bootId = "";
        String id = "";
        String idZ = "";
        String enforce = "";
        String device = "";
        long uptime = -1;
        boolean ksuLoaded;
    }

    private static final class PostState {
        boolean reachable;
        boolean bootSame;
        boolean enforcing;
        boolean ksuLoaded;
        String raw = "";
    }

    private static String section(String raw, String key) {
        String marker = "###" + key;
        int i = raw.indexOf(marker);
        if (i < 0) return "";
        i = raw.indexOf('\n', i);
        if (i < 0) return "";
        int j = raw.indexOf("\n###", i + 1);
        String s = (j < 0) ? raw.substring(i + 1) : raw.substring(i + 1, j);
        return s.trim();
    }

    private static String firstLine(String s) {
        int i = s.indexOf('\n');
        return (i < 0 ? s : s.substring(0, i)).trim();
    }

    private Preflight preflight(boolean forKsu) {
        Preflight pf = new Preflight();

        if (!ShizukuShell.binderAlive()) {
            pf.reason = "Shizuku server is not running.";
            return pf;
        }

        int perm;
        try {
            perm = Shizuku.checkSelfPermission();
        } catch (Throwable t) {
            pf.reason = "Shizuku client is not attached (" + t
                    + "). Start Shizuku over ADB, then close and reopen this app.";
            return pf;
        }
        if (perm != PackageManager.PERMISSION_GRANTED) {
            pf.reason = "Shizuku permission is not granted.";
            return pf;
        }

        int serverUid;
        try {
            serverUid = Shizuku.getUid();
        } catch (Throwable t) {
            pf.reason = "Cannot query the Shizuku server: " + t;
            return pf;
        }
        if (serverUid != 2000) {
            pf.reason = "Shizuku server runs as uid " + serverUid
                    + ", expected 2000 (ADB shell). Restart Shizuku over ADB,"
                    + " not with root.";
            return pf;
        }

        ShizukuShell.Result r = ShizukuShell.sh(PREFLIGHT_SCRIPT, 25000, null);
        pf.raw = r.stdout;
        if (r.channelDead) {
            pf.reason = "Shell channel died during preflight: " + r.error;
            return pf;
        }
        if (r.timedOut) {
            pf.reason = "Preflight command timed out.";
            return pf;
        }

        pf.id = firstLine(section(pf.raw, "id"));
        pf.idZ = firstLine(section(pf.raw, "idz"));
        pf.enforce = firstLine(section(pf.raw, "enf"));
        pf.device = firstLine(section(pf.raw, "dev"));
        pf.bootId = firstLine(section(pf.raw, "boot"));
        String up = firstLine(section(pf.raw, "uptime"));
        try {
            pf.uptime = Long.parseLong(up.trim());
        } catch (NumberFormatException ignored) {
        }
        String ksu = section(pf.raw, "ksu").toLowerCase(Locale.US);
        pf.ksuLoaded = ksu.contains("kernelsu");

        boolean triggerW = false, tracingW = false, pipeR = false, uhid = false;
        String trace = section(pf.raw, "trace").toLowerCase(Locale.US);
        String[] traceLines = trace.split("\n");
        boolean pathTrigger = false, pathTracing = false, pathPipe = false;
        for (String rawLine : traceLines) {
            String line = rawLine.trim();
            if (line.startsWith("path=")) {
                if (pathTrigger && pathTracing && pathPipe) {
                    triggerW = true;
                    tracingW = true;
                    pipeR = true;
                }
                pathTrigger = pathTracing = pathPipe = false;
            } else if (line.equals("trigger=w")) {
                pathTrigger = true;
            } else if (line.equals("tracing=w")) {
                pathTracing = true;
            } else if (line.equals("pipe=r")) {
                pathPipe = true;
            } else if (line.equals("uhid=yes")) {
                uhid = true;
            }
        }
        if (pathTrigger && pathTracing && pathPipe) {
            triggerW = tracingW = pipeR = true;
        }

        List<String> problems = new ArrayList<>();
        if (!pf.id.contains("uid=2000(shell)")) {
            problems.add("shell is not uid 2000 (" + pf.id + ")");
        }
        if (!pf.idZ.contains("u:r:shell:s0")) {
            problems.add("SELinux domain is not u:r:shell:s0 (" + pf.idZ + ")");
        }
        if (!"Enforcing".equals(pf.enforce)) {
            problems.add("SELinux is '" + pf.enforce + "', not Enforcing");
        }
        if (!"diting".equals(pf.device)) {
            problems.add("ro.product.device='" + pf.device + "', not diting");
        }
        if (pf.uptime < 60) {
            problems.add("uptime is " + pf.uptime + "s, need >= 60s after boot");
        }
        if (pf.bootId.isEmpty()) {
            problems.add("cannot read boot_id");
        }
        if (!(triggerW && tracingW && pipeR)) {
            problems.add("tracefs rss_stat trigger / tracing_on / trace_pipe_raw not usable");
        }
        if (!uhid) {
            problems.add("/dev/uhid missing");
        }
        if (forKsu && pf.ksuLoaded) {
            problems.add("KernelSU is already loaded (/proc/modules); reboot first");
        }

        pf.ok = problems.isEmpty();
        pf.reason = pf.ok ? "" : join(problems, "; ");
        return pf;
    }

    private static String join(List<String> items, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(sep);
            sb.append(items.get(i));
        }
        return sb.toString();
    }

    private void doCheck() {
        append("========== Check ==========");
        if (!ShizukuShell.binderAlive()) {
            append("[X] Shizuku is not running. Start it over ADB, then reopen the app.");
            return;
        }
        int perm;
        try {
            perm = Shizuku.checkSelfPermission();
        } catch (Throwable t) {
            append("[X] Shizuku client not attached: " + t);
            append("    Start Shizuku over ADB, then close and reopen this app.");
            return;
        }
        if (perm != PackageManager.PERMISSION_GRANTED) {
            append("[!] Shizuku permission not granted.");
            if (!permissionRequestedThisSession) {
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        requestShizukuPermission();
                    }
                });
            } else {
                append("    Tap 'Grant Shizuku' and Allow the request.");
            }
            return;
        }

        try {
            append("Shizuku uid=" + Shizuku.getUid()
                    + " api=" + Shizuku.getVersion()
                    + " selinux=" + Shizuku.getSELinuxContext());
        } catch (Throwable t) {
            append("[X] Shizuku query failed: " + t);
            return;
        }

        Preflight pf = preflight(false);
        append("raw device report:");
        for (String line : pf.raw.split("\n")) {
            if (!line.trim().isEmpty()) append("  " + line);
        }
        if (pf.ok) {
            append("[+] Preflight PASS: diting, Enforcing, shell domain, uid 2000,"
                    + " uptime " + pf.uptime + "s, tracefs/uhid usable.");
        } else {
            append("[-] Preflight FAIL: " + pf.reason);
            append("[!] Reboot to a clean, settled boot before attempting the exploit.");
        }
    }

    // --------------------------------------------------------------- root flows

    private void confirmRoot(final boolean ksu) {
        String msg = "This runs a kernel use-after-free exploit (CVE-2026-99491) on diting.\n\n"
                + "- Memory only: no boot/system/vendor writes, gone after reboot.\n"
                + "- A reclaim miss can PANIC/REBOOT the device.\n"
                + "- There is NO automatic retry. After any failure or if SELinux is not"
                + " Enforcing, reboot and wait >= 60 s before trying again.\n"
                + "- Requires: diting, Enforcing, uptime >= 60 s, Shizuku started over ADB.\n\n"
                + (ksu ? "Variant: full chain + KernelSU late-load (su -c id proof)."
                : "Variant: in-process euid 0 rootserver + rootcmd.")
                + "\n\nRun once now?";
        new AlertDialog.Builder(this)
                .setTitle(ksu ? "Root + KernelSU" : "Temporary root")
                .setMessage(msg)
                .setPositiveButton("Run once", (dialog, which) ->
                        runInBackground(ksu ? "ksu" : "root", () -> doRoot(ksu)))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void doRoot(boolean ksu) {
        append("========== " + (ksu ? "Root + KernelSU" : "Root (non-KSU)") + " ==========");
        writeMarker("STARTED " + now() + " mode=" + (ksu ? "ksu" : "exp"));

        Preflight pf = preflight(ksu);
        if (!pf.ok) {
            append("[-] Preflight FAIL: " + pf.reason);
            append("[!] Aborting without touching the kernel. Reboot to a clean,"
                    + " settled boot before trying again.");
            writeMarker("DONE aborted-preflight " + now());
            return;
        }
        append("[+] Preflight PASS: boot=" + pf.bootId + " uptime=" + pf.uptime
                + "s selinux=" + pf.enforce);
        append("[*] shell: " + pf.id);
        append("[*] domain: " + pf.idZ);

        try {
            ensureChannelFiles();

            if (ksu) {
                ShizukuShell.pushAsset(getAssets(), "exp-ksu", WORK + "/exp-ksu", 0755,
                        this::append);
                ShizukuShell.pushAsset(getAssets(), "ksu-a12.ko", KO_DEV, 0644, this::append);
                ShizukuShell.pushAsset(getAssets(), "ko-syms-5.10.246-diting.txt",
                        SYMS_DEV, 0644, this::append);
                ShizukuShell.pushAsset(getAssets(), "libksud.so", LIBKSUD_DEV, 0644,
                        this::append);
            } else {
                ShizukuShell.pushAsset(getAssets(), "exp", WORK + "/exp", 0755,
                        this::append);
            }

            String cmd = (ksu ? WORK + "/exp-ksu" : WORK + "/exp")
                    + " --spread 8192 600 --cpu 0"
                    + (ksu ? " --syms " + SYMS_DEV : "");
            append("[*] exec: " + cmd);
            append("[!] If the device reboots or this log stops now, the run FAILED.");
            long timeout = ksu ? 330000L : 270000L;
            ShizukuShell.Result r = ShizukuShell.exec(
                    new String[]{"/system/bin/sh", "-c", cmd},
                    WORK, null, timeout, this::append);

            if (r.channelDead) {
                saveLastOutput(r.all());
                append("[X] Shizuku channel died while exp was running: " + r.error);
                append("[X] Device likely rebooted/panicked. This run FAILED;"
                        + " do not retry without a clean boot.");
                writeMarker("DONE channel-dead " + now());
                return;
            }
            if (r.timedOut) {
                saveLastOutput(r.all());
                append("[X] exp did not finish within " + (timeout / 1000)
                        + "s (destroyed). Treat as FAILED; reboot before retrying.");
                writeMarker("DONE timeout " + now());
                return;
            }
            append("[*] exp exit code=" + r.code);

            PostState post = checkPostState(pf.bootId);
            dumpProofs();

            if (!post.reachable) {
                saveLastOutput(lastProofDump);
                append("[X] Cannot reach the shell after the run. This run FAILED;"
                        + " reboot and verify a clean boot.");
                writeMarker("DONE unreachable " + now());
                return;
            }
            if (!post.bootSame) {
                saveLastOutput(lastProofDump);
                append("[X] boot_id changed or uptime went backwards: the device"
                        + " rebooted during the run. FAILED.");
                writeMarker("DONE rebooted " + now());
                return;
            }
            append("[*] post_enforce=" + (post.enforcing ? "Enforcing" : "NOT Enforcing"));

            boolean proofRoot;
            if (ksu) {
                proofRoot = doKsuProof();
            } else {
                proofRoot = doRootcmdProof();
            }

            if (!post.enforcing) {
                append("[!] SELinux is not Enforcing after the run. REBOOT NOW"
                        + " before any retry; a permissive leftover breaks the"
                        + " setenforce check.");
            }
            if (proofRoot && post.enforcing) {
                append("[+] SUCCESS: uid 0 proof obtained and SELinux is Enforcing.");
                append("[*] Root is memory-only and will disappear on reboot.");
                if (ksu) {
                    append("[*] KernelSU manager package: "
                            + (managerInstalled() ? "me.weishu.kernelsu installed"
                            : "me.weishu.kernelsu NOT installed"));
                }
                writeMarker("DONE success " + now());
            } else {
                append("[X] FAILED: no valid uid 0 proof"
                        + (post.enforcing ? "" : " (and SELinux is not Enforcing)") + ".");
                append("[!] Do not retry on this boot. Reboot, wait for"
                        + " boot_completed=1 and >= 60 s uptime, then try once.");
                saveLastOutput(lastProofDump);
                writeMarker("DONE failed " + now());
            }
        } catch (Throwable t) {
            saveLastOutput(lastProofDump);
            append("[X] Run failed with exception: " + t);
            append("[!] If the exception mentions a dead binder/process, the device"
                    + " likely rebooted. Reboot and retry once from a clean boot.");
            writeMarker("DONE exception " + now());
        }
    }

    private void ensureChannelFiles() throws Exception {
        String script = "mkdir -p " + WORK + "; "
                + "rm -f " + RS_CMD + " " + RS_OUT + " " + RS_STATUS
                + " /data/local/tmp/cve99491.srv.log; "
                + "touch " + RS_CMD + " " + RS_OUT + " " + RS_STATUS
                + " /data/local/tmp/cve99491.srv.log; "
                + "chmod 666 " + RS_CMD + " " + RS_OUT + " " + RS_STATUS
                + " /data/local/tmp/cve99491.srv.log";
        ShizukuShell.Result r = ShizukuShell.sh(script, 20000, null);
        if (r.channelDead || r.timedOut || r.code != 0) {
            throw new IllegalStateException("cannot prepare rootserver channel files: "
                    + r.code + " " + r.error + " " + r.stderr);
        }
        append("[*] rootserver channel files pre-created (0666, shell-owned).");
    }

    private PostState checkPostState(String bootBefore) {
        PostState ps = new PostState();
        ShizukuShell.Result r = ShizukuShell.sh(
                "echo '###boot'; cat /proc/sys/kernel/random/boot_id; "
                        + "echo '###up'; cut -d. -f1 /proc/uptime; "
                        + "echo '###enf'; getenforce; "
                        + "echo '###mod'; grep -i kernelsu /proc/modules 2>/dev/null || true",
                20000, null);
        ps.raw = r.stdout;
        if (r.channelDead || r.timedOut) {
            ps.reachable = false;
            append("[X] post-state query failed: " + (r.error.isEmpty() ? "timeout" : r.error));
            return ps;
        }
        ps.reachable = true;
        String boot = firstLine(section(ps.raw, "boot"));
        String enf = firstLine(section(ps.raw, "enf"));
        ps.enforcing = "Enforcing".equals(enf);
        ps.ksuLoaded = section(ps.raw, "mod").toLowerCase(Locale.US).contains("kernelsu");
        ps.bootSame = !boot.isEmpty() && boot.equals(bootBefore);
        append("[*] post boot=" + boot + " (before=" + bootBefore + ")"
                + " ksu_loaded=" + ps.ksuLoaded);
        return ps;
    }

    private void dumpProofs() {
        try {
            ShizukuShell.Result r = ShizukuShell.sh(
                    "for f in " + PROOF_OUT + " " + PROOF_EXEC + " " + PROOF_SH + " "
                            + PROOF_KSU + "; do "
                            + "echo \"###file $f\"; cat \"$f\" 2>/dev/null || echo '(missing)'; done; "
                            + "echo '###srvlog'; tail -n 40 /data/local/tmp/cve99491.srv.log 2>/dev/null || true",
                    30000, null);
            lastProofDump = r.stdout;
            append("---- proof files ----");
            for (String line : r.stdout.split("\n")) {
                append("  " + line);
            }
        } catch (Throwable t) {
            append("[X] could not read proof files: " + t);
        }
    }

    private boolean doRootcmdProof() {
        if (!lastProofDump.contains("ROOTSERVER")) {
            append("[-] No ROOTSERVER proof; the rootserver did not come up."
                    + " Skipping rootcmd proof.");
            return false;
        }
        String id = runRootCommand("/system/bin/id");
        String enf = runRootCommand("/system/bin/getenforce");
        boolean root = id.contains("uid=0(root)");
        boolean enforcing = enf.trim().contains("Enforcing");
        if (root && enforcing) {
            append("[+] rootcmd proof: uid 0 in shell domain, SELinux Enforcing.");
        } else {
            append("[-] rootcmd proof incomplete: id0=" + root
                    + " enforcing=" + enforcing);
        }
        return root && enforcing;
    }

    private boolean doKsuProof() {
        ShizukuShell.Result r = ShizukuShell.sh(
                "echo '###mod'; grep -i kernelsu /proc/modules 2>/dev/null || echo none; "
                        + "echo '###ksud'; ls -l /data/adb/ksud 2>&1; "
                        + "echo '###su'; su -c id 2>&1 || PATH=/data/adb/ksu/bin:$PATH su -c id 2>&1 "
                        + "|| /data/adb/ksu/bin/su -c id 2>&1; "
                        + "echo '###suenf'; su -c getenforce 2>&1 "
                        + "|| PATH=/data/adb/ksu/bin:$PATH su -c getenforce 2>&1 "
                        + "|| /data/adb/ksu/bin/su -c getenforce 2>&1",
                60000, null);
        append("---- KernelSU proof ----");
        for (String line : r.stdout.split("\n")) {
            if (!line.trim().isEmpty()) append("  " + line);
        }
        if (!r.stderr.trim().isEmpty()) append("  stderr: " + r.stderr.trim());
        boolean root = section(r.stdout, "su").contains("uid=0(root)");
        boolean enforcing = section(r.stdout, "suenf").trim().contains("Enforcing");
        boolean module = section(r.stdout, "mod").toLowerCase(Locale.US).contains("kernelsu");
        append("[*] su_proof=" + root + " su_enforce=" + enforcing
                + " module_loaded=" + module);
        return root && enforcing && module;
    }

    private boolean managerInstalled() {
        try {
            getPackageManager().getPackageInfo("me.weishu.kernelsu", 0);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    // -------------------------------------------------------------- rootcmd

    private void showCommandDialog() {
        final EditText input = new EditText(this);
        input.setInputType(InputType.TYPE_CLASS_TEXT);
        input.setText("/system/bin/id");
        input.setHint("/system/bin/id");
        new AlertDialog.Builder(this)
                .setTitle("Run command via rootserver")
                .setMessage("The command is executed by the in-process rootserver"
                        + " (euid/fsuid 0, shell domain). Single command,"
                        + " no shell pipeline.")
                .setView(input)
                .setPositiveButton("Run", (dialog, which) -> {
                    final String cmd = input.getText().toString().trim();
                    if (cmd.isEmpty()) return;
                    runInBackground("rootcmd", () -> runRootCommand(cmd));
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private String runRootCommand(String command) {
        append("[*] rootcmd: " + command);
        try {
            ShizukuShell.sh(": > " + RS_OUT + "; : > " + RS_STATUS, 10000, null);

            byte[] payload = (command + "\n").getBytes(StandardCharsets.UTF_8);
            ShizukuShell.Result w = ShizukuShell.exec(
                    new String[]{"/system/bin/sh", "-c", "cat > " + RS_CMD},
                    null, payload, 15000, null);
            if (w.channelDead || w.timedOut || w.code != 0) {
                append("[X] could not write root command: " + w.error + " rc=" + w.code);
                return "";
            }

            ShizukuShell.Result r = ShizukuShell.sh(
                    "i=0; while [ ! -s " + RS_STATUS + " ] && [ $i -lt 200 ]; do "
                            + "sleep 0.1; i=$((i+1)); done; "
                            + "echo '###out'; cat " + RS_OUT + " 2>/dev/null; "
                            + "echo '###status'; cat " + RS_STATUS + " 2>/dev/null",
                    30000, null);
            if (r.channelDead || r.timedOut) {
                append("[X] rootcmd wait failed: " + r.error);
                return "";
            }
            String status = section(r.stdout, "status");
            String out = section(r.stdout, "out");
            for (String line : r.stdout.split("\n")) {
                if (!line.trim().isEmpty()) append("  " + line);
            }
            if (status.isEmpty()) {
                append("[!] rootserver did not answer (not running, or command failed).");
            }
            return out;
        } catch (Throwable t) {
            append("[X] rootcmd failed: " + t);
            return "";
        }
    }

    private void sendQuit() {
        append("[*] sending quit to rootserver");
        try {
            ShizukuShell.sh(": > " + RS_STATUS, 10000, null);
            ShizukuShell.Result w = ShizukuShell.exec(
                    new String[]{"/system/bin/sh", "-c", "cat > " + RS_CMD},
                    null, "quit\n".getBytes(StandardCharsets.UTF_8), 15000, null);
            if (w.channelDead || w.timedOut || w.code != 0) {
                append("[X] quit write failed: " + w.error + " rc=" + w.code);
            } else {
                append("[*] quit sent; the rootserver exits without a status file.");
            }
        } catch (Throwable t) {
            append("[X] quit failed: " + t);
        }
    }

    // -------------------------------------------------------------- markers

    private File markerFile() {
        return new File(getFilesDir(), "last_run.txt");
    }

    private void writeMarker(String text) {
        try {
            FileOutputStream out = new FileOutputStream(markerFile());
            try {
                out.write(text.getBytes(StandardCharsets.UTF_8));
            } finally {
                out.close();
            }
        } catch (Throwable ignored) {
        }
    }

    private void checkPreviousRun() {
        File f = markerFile();
        if (!f.isFile()) return;
        String text = "";
        try {
            FileInputStream in = new FileInputStream(f);
            try {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[1024];
                int n;
                while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
                text = new String(out.toByteArray(), StandardCharsets.UTF_8).trim();
            } finally {
                in.close();
            }
        } catch (Throwable ignored) {
        }
        if (text.startsWith("STARTED")) {
            append("[!] The previous run did not finish (" + text + ").");
            append("[!] The device may have panicked/rebooted, or the app was killed.");
            append("[!] Treat that attempt as FAILED. Reboot and wait for a settled"
                    + " boot before trying again.");
            appendLastOutput();
            writeMarker("ACKNOWLEDGED " + now());
        } else if (text.startsWith("DONE success")) {
            append("[*] last completed run: " + text);
        } else if (text.startsWith("DONE")) {
            append("[!] The previous run ended without success: " + text);
            append("[!] Do not retry on that boot; reboot and wait for a settled"
                    + " boot (SELinux Enforcing, uptime >= 60 s).");
            appendLastOutput();
            writeMarker("ACKNOWLEDGED " + now());
        }
    }

    /** Last exploit stdout captured before the Shizuku channel died. */
    private File lastOutputFile() {
        return new File(getFilesDir(), "exp_last.log");
    }

    private void saveLastOutput(String text) {
        if (text == null || text.isEmpty()) return;
        try {
            FileOutputStream out = new FileOutputStream(lastOutputFile());
            try {
                byte[] b = text.getBytes(StandardCharsets.UTF_8);
                int start = Math.max(0, b.length - 200_000);
                out.write(b, start, b.length - start);
            } finally {
                out.close();
            }
        } catch (Throwable ignored) {
        }
    }

    private String readLastOutput() {
        File f = lastOutputFile();
        if (!f.isFile()) return "";
        try {
            FileInputStream in = new FileInputStream(f);
            try {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
                return new String(out.toByteArray(), StandardCharsets.UTF_8);
            } finally {
                in.close();
            }
        } catch (Throwable t) {
            return "";
        }
    }

    private void appendLastOutput() {
        String last = readLastOutput();
        if (last.isEmpty()) return;
        String[] lines = last.split("\n");
        int from = Math.max(0, lines.length - 40);
        append("---- last captured exploit output (tail) ----");
        for (int i = from; i < lines.length; i++) {
            if (!lines[i].trim().isEmpty()) append("  " + lines[i]);
        }
    }

    private static String now() {
        return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
    }
}
