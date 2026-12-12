# Diting Temp Root — Android app

One-screen Android front end for the diting (Redmi K50 Ultra / 22081212C)
CVE-2026-99491 temporary-root tool. Everything runs through a **Shizuku
server started over ADB**, i.e. as uid 2000 / `u:r:shell:s0`. Once Shizuku is
running, no PC is needed for the exploit itself.

- Package: `com.kris.cve99491`
- App label: **Diting Temp Root**
- minSdk 26, target/compileSdk 34, Java only (no Gradle, no Kotlin)
- Memory-only: no boot/system/vendor/recovery writes, no AVB changes,
  nothing survives a reboot.

The exploit itself and its source live in [`../tool`](../tool). This app
carries the built binaries and the KernelSU assets.

## Build

Requirements:

- Android SDK with `build-tools/34.0.0` and `platforms/android-34`
- JDK 21
- Android NDK r29 (only needed when the tool binaries are not built yet)
- `curl`, `unzip`

```sh
export ANDROID_SDK=$HOME/Android/Sdk
export ANDROID_NDK=$HOME/Android/Sdk/ndk/29.0.14206865   # your r29 path
sh build.sh
```

`build.sh` verifies the pinned KernelSU assets and downloads the Shizuku
13.1.5 AARs and R8 9.6.1 from Maven. If `assets/` is incomplete it runs
[`../scripts/fetch-assets.sh`](../scripts/fetch-assets.sh), which builds
`exp`/`exp-ksu` with the NDK and fetches the official KernelSU v3.3.1 LKM and
manager APK. Output: `DitingTempRoot.apk`, signed with the generated debug
keystore.

## Install

```sh
SERIAL=<your-diting-serial>
adb -s "$SERIAL" install -r -t DitingTempRoot.apk
```

Each clean build generates a debug keystore, so an APK built on another
machine has a different signature. If Android reports
`INSTALL_FAILED_UPDATE_INCOMPATIBLE`, uninstall the old package first
(`adb uninstall com.kris.cve99491`); the Shizuku permission then has to be
granted again, and the Shizuku server restarted so it re-reads the new UID.

HyperOS may refuse with `INSTALL_FAILED_USER_RESTRICTED`. The following
settings were used on the test device and persisted:

```sh
adb -s "$SERIAL" shell settings put secure adb_install_need_confirm 0
adb -s "$SERIAL" shell settings put global adb_install_need_confirm 0
adb -s "$SERIAL" shell settings put secure install_non_market_apps 1
adb -s "$SERIAL" shell settings put global verifier_verify_adb_installs 0
adb -s "$SERIAL" install -r -t DitingTempRoot.apk
```

Alternatively enable Developer options → **Install via USB**.

## Start Shizuku as the ADB shell

The Shizuku manager ships a native starter named `libshizuku.so` (it is an
executable despite the name):

```sh
P=$(adb -s "$SERIAL" shell pm path moe.shizuku.privileged.api | tr -d '\r' | cut -d: -f2)
LIB=$(dirname "$P")/lib/arm64/libshizuku.so
adb -s "$SERIAL" shell "$LIB"
```

Expected output includes `info: starting server...` and
`info: shizuku_starter exit with 0`. Verify:

```sh
adb -s "$SERIAL" shell 'ps -A -o PID,USER,NAME | grep shizuku_server'
# <pid> shell shizuku_server
```

Do **not** start Shizuku with root. The exploit path and its euid oracle
assume the shell credential and `u:r:shell:s0`; the app refuses a
root-started server.

## Grant the Shizuku permission

Grant before starting the server, or restart the server afterwards:

```sh
adb -s "$SERIAL" shell pm grant com.kris.cve99491 moe.shizuku.manager.permission.API_V23
```

The app also has a **Grant Shizuku** button; the visible Shizuku dialog needs
one tap.

## Use

1. Launch **Diting Temp Root**. The status box shows the binder, permission,
   server uid, API version and SELinux context.
2. Tap **Check**. It runs `id`, `id -Z`, `getenforce`, uptime, boot_id,
   `ro.product.device`, `/proc/modules`, and probes tracefs and `/dev/uhid`.
3. Wait **5–10 minutes after boot** (the app requires uptime ≥ 60 s, but the
   measured reliable window is much later), then tap **Root + KernelSU** and
   confirm **Run once**.
4. The app pushes the assets, runs
   `exp-ksu --spread 8192 600 --cpu 0 --syms /data/local/tmp/ko-syms-5.10.246-diting.txt`,
   then checks `boot_id`, `getenforce`, `/proc/modules`, `su -c id` and
   `su -c getenforce`. It prints **SUCCESS** only if the module is live, `su`
   returns uid 0, and SELinux is Enforcing.
5. **Run root cmd** sends one command to the live in-process rootserver.
6. **Quit rootserver** stops the server; the KernelSU module and `su` stay
   live until reboot.
7. **Root (non-KSU)** runs the same chain with `assets/exp` and proves root
   through the in-process server, without loading KernelSU.

## Limits

- If a run fails, **reboot**. Do not retry on the same boot; the app does not
  retry automatically.
- A reclaim miss can panic the device. This happened on the first test run at
  ~90 s uptime; the retry on a settled boot succeeded.
- Never run with SELinux `Permissive`. The setenforce AVC check becomes a
  no-op and a second run can deadlock the kernel.
- The KernelSU manager stays installed after reboot, but the module does not;
  `su` only works after a successful run on the current boot.
- The app must stay alive during the run; it keeps the screen on.
