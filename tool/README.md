# diting (Redmi K50 Ultra) CVE-2026-99491 temp-root tool

Target only: `diting` / 22081212C, kernel
`5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`. `run.sh` verifies
`ro.product.device` is `diting` before touching the device, and refuses to run
unless SELinux is `Enforcing`.

Memory-only temporary root. No boot/system/vendor/recovery writes, no AVB
changes, no persistent modules. `exp` provides euid/uid 0 + capabilities in a
live process plus a reusable root command entry. `exp-ksu` additionally
late-loads the official KernelSU v3.3.1 `android12-5.10` LKM into the running
kernel; the module is memory-only and disappears on reboot.

## Build

Fixed toolchain: Android NDK r29. Point `ANDROID_NDK` at it, or extract it as
`../toolchain/android-ndk-r29`:

```sh
export ANDROID_NDK=$HOME/Android/Sdk/ndk/29.0.14206865
sh build.sh
```

`build.sh` regenerates the diting source set from the pristine 5.15 reference
via `patch.py` (every substitution is asserted), then builds:

- `build/exp` — patched chain, KernelSU disabled (`-DDITING_NO_KSU`)
- `build/exp-ksu` — same chain, KernelSU late-load enabled
- `build/poc` — unmodified wacom UAF PoC
- `build/leakgen` — unmodified leak harness

## KSU assets

`run.sh ksu` needs the official KernelSU v3.3.1 LKM, its `libksud.so`, and the
226-symbol table for this exact kernel:

```sh
sh ../scripts/fetch-assets.sh
```

That builds `exp`/`exp-ksu`, fetches the LKM and manager APK from the official
release (SHA-256 pinned), extracts `libksud.so`, and copies
`ksu/ko_syms_5.10.246-diting.txt`. Nothing from KernelSU is committed here.

## Usage

```sh
export DITING_SERIAL=<serial>
sh run.sh check      # id/getenforce/auxv/tracefs probe
sh run.sh leak       # ToolSerial OOB -> worker.func + KASLR slide only
sh run.sh full       # full chain, no post-root command
sh run.sh root [cmd] # full chain, then run cmd (default: id + getenforce)
sh run.sh ksu        # full chain + KernelSU late-load, then su proof
sh run.sh rootcmd <cmd>   # send another command to a live rootserver
sh run.sh quitroot   # stop the rootserver
```

`run.sh` requires a settled boot (`sys.boot_completed=1`, uptime ≥ 60 s) and
defaults to a spray of 8192 messages over 600 ms. Operationally wait 5–10
minutes after boot; the measured reliable run was at ~633 s uptime.

## Verified on diting (2026-12-12)

- KASLR leak: `worker.func = 0xffffffe346c3eaf8`, slide `0x233d400000`
  (link-time `uhid_device_add_worker.cfi_jt` = `0xffffffc00983eaf8`).
- First full run: 8 cred/blob pairs, euid oracle hit on the first candidate;
  `CapEff=0x0005000e0005000e`, `CapBnd=0xe`; AVC node found and `setenforce`
  granted. In-process proof: `uid=2000 euid=0`, `ctx=u:r:shell:s0`.
- KSU late-load: `finit_module=0`, `ksud` installed, `GRANT_ROOT rc=0`,
  `su -c id` → `uid=0(root) ... u:r:ksu:s0`, `getenforce` → `Enforcing`.

## Safety

- A reclaim miss can panic the device. There is no automatic retry; reboot and
  wait for a settled boot before trying again.
- Never run with SELinux `Permissive`: the setenforce AVC check becomes a
  no-op, and a second run can deadlock the kernel.
- Do not run the exploit twice on the same boot after a failure.
- The tool refuses a non-diting product and a non-Enforcing target.
