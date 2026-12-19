# Diting Temp Root

Memory-only temporary root, and optional KernelSU late-load, for the
**Redmi K50 Ultra** (`diting`, model 22081212C) on HyperOS
`OS3.0.4.0.VLFCNXM`, kernel
`5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`.

The chain uses **CVE-2026-99491** (wacom HID sibling `touch_input` UAF,
reachable from the `shell` SELinux domain through `/dev/uhid`) together with
**CVE-2026-98499** (ToolSerial out-of-bounds read) for the KASLR leak. It was
ported from the public 5.15 reference to this exact 5.10.246 build.

> **This is exploit code.** A failed heap reclaim can panic and reboot the
> phone. It supports one kernel build only — the offsets below will not work
> on another firmware. Nothing is written to boot, system, vendor, recovery or
> AVB; the root disappears on reboot. Do not run it on a device you cannot
> afford to lose, and do not run it while SELinux is `Permissive`.

**中文摘要**：仅支持 Redmi K50 Ultra（diting / 22081212C）上述内核版本。内存
临时 root，重启失效。首次冷启动直接运行可能 panic，建议开机后等 5–10 分钟；
SELinux 必须为 Enforcing，失败后先重启，不要在 Permissive 下重试。

> 想把临时 root 适配到自己的设备或不同内核构建？见中文教程
> [`docs/PORTING.md`](docs/PORTING.md)（含 GitHub issue #1/#2 分析与通用移植
> 流程及跨内核代际经验）。

## Status

| Item | Value |
|---|---|
| CVE | CVE-2026-99491 (+ CVE-2026-98499 for the leak) |
| Class | LPE — UAF write, fixed 8-byte store |
| Target | `diting` / 22081212C, Android 15 userspace, HyperOS OS3.0.4.0.VLFCNXM |
| Kernel | `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`, built 2026-07-14 |
| Patch state | vulnerable; the fix first landed in 5.10.275 |
| SELinux | Enforcing, before and after the run |
| Persistence | none; KernelSU LKM is memory-only |
| Verified | 2026-12-12 on a retail device with a locked bootloader |
| Result | euid 0 + caps in a live process, `setenforce` granted, KernelSU `su` works |

## What it does

`exp` (non-KSU):

1. Leaks the KASLR slide from a forged wacom ToolSerial usage array.
2. Finds the post-exec `cred` and its LSM blob through tracefs.
3. Frees a sibling `input_dev`, reclaims it with an skb spray, and turns the
   pad's switch report into a controlled 8-byte kernel write.
4. Patches the current process's credential and capabilities, and the
   `avc_node` flags that block `setenforce`.
5. Starts an in-process command server that keeps euid 0 and the capability
   set, so commands can be run without losing caps across `exec`.

`exp-ksu` runs the same chain and then:

6. Patches the official KernelSU v3.3.1 `android12-5.10` LKM against the
   226-symbol table for this build, loads it with `finit_module`, installs
   `ksud`, and grants root. SELinux returns to `Enforcing`.

The rootserver and the KernelSU module both live only in RAM.

## Requirements

- Redmi K50 Ultra / `diting` / 22081212C with the exact kernel release above.
  The app and `run.sh` both refuse any other `ro.product.device`.
- SELinux `Enforcing`.
- A shell context with uid 2000 / `u:r:shell:s0`: either `adb shell`, or
  Shizuku started over ADB (the app uses this).
- `/sys/kernel/tracing` writable for `events/kmem/rss_stat/trigger` and
  `tracing_on`; `per_cpu/cpu0/trace_pipe_raw` readable; `/dev/uhid` present.
- A settled boot. The runner requires `sys.boot_completed=1` and uptime ≥ 60 s,
  but 5–10 minutes after boot is the reliable window.
- To build: Android NDK r29 for the tool; Android SDK 34 + JDK 21 for the app.

## Quick start — Android app

Prebuilt debug-signed APK:
[v1.0.0](https://github.com/KrisTHL181/diting-temp-root/releases/download/v1.0.0/DitingTempRoot.apk)
(SHA-256 `15a627f2808e48a5e50f8e00e098bac56be23e85db22311649e85b58f60440f6`).

```sh
git clone https://github.com/KrisTHL181/diting-temp-root.git
cd diting-temp-root

export ANDROID_SDK=$HOME/Android/Sdk
export ANDROID_NDK=$HOME/Android/Sdk/ndk/29.0.14206865
sh app/build.sh                 # builds the tool and fetches KSU assets as needed
adb -s "$SERIAL" install -r -t app/DitingTempRoot.apk
```

Start Shizuku **as the ADB shell** (not as root), grant the app the Shizuku
permission, open **Diting Temp Root**, tap **Check**, wait for a settled boot,
then tap **Root + KernelSU** and confirm **Run once**. Details and the
HyperOS install workaround are in [`app/README.md`](app/README.md).

## Quick start — CLI

```sh
export ANDROID_NDK=$HOME/Android/Sdk/ndk/29.0.14206865
sh scripts/fetch-assets.sh      # builds exp/exp-ksu, fetches official KSU v3.3.1

export DITING_SERIAL=<serial>
sh tool/run.sh check            # preconditions only
sh tool/run.sh root             # full chain; then id + getenforce
sh tool/run.sh ksu              # full chain + KernelSU late-load
sh tool/run.sh rootcmd /system/bin/id
sh tool/run.sh quitroot
```

`run.sh` refuses a non-diting device and a non-Enforcing target. It also
refuses a boot that has not settled. Do not run the chain twice on the same
boot after a failure; reboot first.

## How it works

### 1. KASLR leak (CVE-2026-98499)

A uhid device's descriptor carries a forged ToolSerial usage array.
`wacom_wac_pen_serial_enforce()` reads 32 bits at `uhid + 0x58 + 4*index` and
delivers them as `EV_MSC/MSC_SERIAL` on a shell-readable evdev node. Indices
2288/2289 return `uhid_device_add_worker.cfi_jt`
(`0xffffffc00983eaf8` link-time), giving the slide.

### 2. Credential discovery

The shell is in `readtracefs` and can write the `kmem/rss_stat/trigger`, which
enables `kmem_cache_alloc`/`kmalloc` events. A child is forked with an exec
handshake; its post-exec committed `cred` (`bytes_req 0xa8`, `prepare_creds`
call-site low21 `0x18585c`) and the following LSM blob (`0xbc868`) appear as
pairs in the per-CPU raw ring.

### 3. Write primitive

`wacom_wac_shared` caches the sibling `input_dev` in `shared->touch_input`;
removing the sibling frees it without clearing the pointer. A pad report still
calls `input_event()` on the freed object. An skb spray reclaims the
kmalloc-2048 slot with a fake `input_dev` whose `vals` pointer is arbitrary;
`input_handle_event()` then stores a fixed 8-byte `input_value` there.

### 4. Credentials, capabilities, setenforce

A SYN word clears `fsuid/fsgid`; a switch word sets the capability fields.
The chain then patches the `avd.flags` byte of the AVC node that denies
`security:setenforce` for the shell domain, so SELinux can return to
`Enforcing` after the module load.

### 5. KernelSU

`ko_patch.c` rewrites the LKM's undefined symbols to absolute addresses
(`link_addr + slide`), fixes the vermagic, and appends `init_cred` for the
`track_throne` rewrite. `ksu_boot.c` loads it with `finit_module`, runs
`ksud`, and installs the manager. The LKM is not kept anywhere.

### diting-specific offsets

| Item | Value |
|---|---|
| `input_dev` num/max/vals | 1504 / 1508 / 1512 |
| `sizeof(struct input_dev)` | 1584 (kmalloc-2048) |
| `sizeof(struct cred)` | 0xa8 |
| `prepare_creds` cred alloc site (low21) | 0x18585c |
| LSM blob alloc site (low21) | 0xbc868 |
| `avc_alloc_node` site (low21) | 0xc44e0 |
| `selinux_state` | `0xffffffc00aa53b90` |
| `uhid_device_add_worker.cfi_jt` | `0xffffffc00983eaf8` |

The full derivation, including the 5.15→5.10.246 mapping and the KSU symbol
table, is in [`port/REPORT.md`](port/REPORT.md) and
[`ksu/REPORT.md`](ksu/REPORT.md) (both in Chinese).

## Verified result (2026-12-12)

| Step | Result |
|---|---|
| `Check` at uptime 80 s | diting, uid 2000, `u:r:shell:s0`, Enforcing, tracefs + uhid writable |
| First `Root + KernelSU` at ~90 s uptime | **panic/reboot** during the credential stage — the reclaim-miss risk is real |
| Retry at uptime 633 s, no other root apps | **SUCCESS** |
| Proof | `su -c id` → `uid=0(root) ... u:r:ksu:s0`; `getenforce` → `Enforcing`; `kernelsu` Live in `/proc/modules` |
| Root command | `/system/bin/id` through the live rootserver, `rc=0` |

Screenshot: [`docs/screenshot-success.png`](docs/screenshot-success.png).

## Repository layout

```
app/                      Android front end (Java, no Gradle)
docs/                     screenshot, Chinese porting tutorial (PORTING.md)
ksu/                      diting 5.10.246 KernelSU symbol table + report
port/                     offset profile + static port report
scripts/fetch-assets.sh   build exp/exp-ksu, fetch official KSU v3.3.1 bits
tool/                     CLI exploit, patch.py, runner
upstream/CVE-2026-99491/  pristine 5.15 reference used by patch.py (GPL-2.0)
```

## Risks and limits

- **Panic risk.** A reclaim miss panics the kernel. There is no retry and no
  recovery from a hard brick on a locked bootloader.
- **Exact build only.** The offsets, call sites and KSU symbol table are tied
  to `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`. A firmware update
  that includes the 5.10.275 fix closes the vulnerability.
- **Fresh boot is unreliable.** Wait 5–10 minutes after boot; the first
  attempt in the test happened too early and rebooted the phone.
- **Never use Permissive.** The `setenforce` AVC check becomes a no-op, and a
  second run can deadlock the kernel. A leftover permissive state requires a
  physical reboot.
- **No persistence.** The KSU manager remains installed, but the module is
  gone after reboot; `su` only works after a new successful run.
- **Your responsibility.** Rooting may void warranties and violate local law
  or service terms. Use it on your own device, with intent to modify it.

## Credits

- CVE-2026-99491 5.15 reference: [woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491) (GPL-2.0-only)
- 6.18 port and retained reference tree: [Yunnijian/CVE-2026-99491](https://github.com/Yunnijian/CVE-2026-99491) (GPL-2.0-only)
- `ko_patch.c`: Copyright (c) 2026 woshigenm, MIT; see [`upstream/CVE-2026-99491/THIRD_PARTY_NOTICES.md`](upstream/CVE-2026-99491/THIRD_PARTY_NOTICES.md)
- [KernelSU](https://github.com/tiann/KernelSU) (GPL-3.0) and [Shizuku](https://github.com/RikkaApps/Shizuku) (Apache-2.0) are fetched at build time, not vendored
- Linux kernel symbols and the wacom/uhid code paths: GPL-2.0

## License

GPL-2.0-only. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
