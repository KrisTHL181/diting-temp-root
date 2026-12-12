# CVE-2026-99491 → diting (Redmi K50 Ultra) 5.10.246 profile report

> 注：本文是移植阶段的技术记录；`artifacts/` 与真机日志未随仓库分发，最终真机结果见根 `README.md`。

- 日期：2026-12-12
- 目标：Redmi K50 Ultra / `diting` / 22081212C，内核 `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`（2026-07-14 构建），HyperOS `OS3.0.4.0.VLFCNXM`
- 依据：`Yunnijian/CVE-2026-99491` 的 5.15 reference port、5.10.246/5.10.262 源码、kallsyms 重建的 `diting-vmlinux.elf`（vmlinux-to-elf，143,275 符号，base `0xffffffc008000000`；未随仓库分发）
- 性质：**静态推导，未在真机上验证**（profile 里 `verified: 0`）。运行时结论见“真机检查”。

## 结论

**可以移植。** 5.15 链的两半在 diting 内核里都存在，而且 `uhid_device` 布局与 OOB 泄漏公式完全相同：

- `wacom_remove_shared_data`（`0xffffffc00916ebe0`）只清 `shared->touch` / `pen`，从不清 `shared->touch_input`（`shared+0x10`）。
- `wacom_wac_pen_serial_enforce()` 在 5.10.246 的 `wacom_sys.c:90`（不在 `wacom_wac.c`），被内联进 `wacom_raw_event`（`0xffffffc00916a55c`）：`maxusage` 循环、`madd size*j+offset`、`ldrb [raw_data+1+off/8]`。
- Pad UAF 触发在 `wacom_wac_event`（`0xffffffc0091604a0`）：`shared@wacom_wac+0x328`、`touch_input@shared+0x10`，随后 `input_event(EV_SW, SW_MUTE_DEVICE)` + `input_sync`。
- `prepare_creds` / `commit_creds` / `cap_capable` 给出的 cred 布局与 reference 一致；`input_handle_event` 给出同样的固定 8 字节 `vals` 写。

## 补丁状态

CVE-2026-99491 的修复只进了 **5.10.275**（5.10.262 仍是裸访问；275 才改成 `rcu_dereference` / `guard(rcu)`）。diting 是 5.10.246 基线、2026-07 构建，**未修复**。

## 5.15 → diting 5.10.246 映射（证据来自 ELF 反汇编）

| 项 | 5.15 | diting 5.10.246 |
|---|---|---|
| leak base | `uhid+0x58+4*idx` | **相同**（input_buf@0x50, input2.size@0x54, data@0x56；enforce 读 `data+2+4j`） |
| worker.func | `+0x2418`，idx 2288/2289 | **相同**（INIT_WORK 存 `0xffffffc00983eaf8` = `uhid_device_add_worker.cfi_jt`） |
| waitq self idx | 1096（`0x1178`） | **相同** |
| input_dev evbit/keybit/relbit/absbit/mscbit/swbit | 40/48/144/152/160/200 | **相同** |
| input_dev sw[] / event / grab / event_lock | 464/496/504/512 | **相同** |
| h_list | 1488 | **1472**（`0x5c0`） |
| num/max/vals | 1520/1524/1528 | **1504/1508/1512**（`0x5e0/0x5e4/0x5e8`） |
| sizeof input_dev | 1576 | **1584**（`0x630`，kmalloc-2048） |
| cred 大小 / 偏移 | 0xb0；uid4…security0x78 | **0xa8**；偏移相同 |
| task cred/real_cred/comm | 0x780/0x778/0x790 | **相同** |
| cred site low21 | 0x18a128 | **0x18585c** |
| blob site / req | 0xa4af8 / 24 | **0xbc868** / 24（分配 32） |
| AVC site / req | 0xaca00 | **0xc44e0** / 72 |
| selinux_state | `0xffffffc00ad99cf0` | **`0xffffffc00aa53b90`**；enforcing@0, checkreqprot@1, initialized@2, policycap@3, avc@0x48, policy@0x50 |
| SYM_INJECT_EVENT | — | `0xffffffc008f64dc4` |
| init_cred / init_task / __per_cpu_offset / runqueues / input_dev_list | — | `0xffffffc00a7c0a60` / `0xffffffc00a7abe80` / `0xffffffc00a79a558` / `0xffffffc00a77ce40` / `0xffffffc00a8dded8` |

diting 的 `CONFIG_CFI_CLANG=y` 是经典 `.cfi_jt`，不是 KCFI；`kcfi_*` / `c_off_*` / `rq_off_*` 均不适用（记为 UNKNOWN）。

## PoC 需要改什么

- `poc.c` 的字段偏移 40/200/464/504/512 在 diting 上全部精确命中；只有注释里的 h_list 是 1472 而非 1488。**poc.c 本身不需要改**，payload mode 2 仍然 NULL-walk 一个清零的 h_list。
- `exp.c` 只需改：num/max/vals → **1504/1508/1512**；以及上表的符号/站点：`SYM_UHID_WORKER=0xffffffc00983eaf8`、`CRED_REQ=0xa8`、`CRED_SITE=0x18585c`、`BLOB_SITE=0xbc868`、`AVC_SITE=0xc44e0`、`SYM_SELINUX_STATE=0xffffffc00aa53b90`；把 diting release 加进 `vuln_precheck_known[]`。
- **spray 不用改**：`SPRAY_LEN=1664` 仍正确。`__alloc_skb` 计算 `(1664+0x1bf)&~63 = 2048`（kmalloc-2048，与 1584 字节的 `input_dev` 同一 cache）；`sizeof(skb_shared_info)=384`（`__alloc_skb` 里的 `ksize-0x180`），数据区正好 1664；`unix_stream_sendmsg` 在对象偏移 0 处拷贝（无 `skb_reserve`）。保持 1664 / 24 pairs / 4096 / 300 ms。
- **descriptor 注意**：用 exp 的 `TOUCHONOFF`（0x0454）pad descriptor，report `{0x02,0x02}`，写入字是 `05 00 0e 00 00 00 00 00`。PoC 的 `MUTE_DEVICE` descriptor 会得到 value 1（`is_touch_on` 初值为 true），把字变成 `…01 00…`，破坏 reference 的 cap/AVC 常量。

## 真机检查（2026-12-12，adb shell，只读）

- `AT_HWCAP2 = 0x22181`，**bit 18（`HWCAP2_MTE`）为 0** → MTE 未暴露 → `system_supports_mte()` 为 false → `kasan_init_hw_tags()` 提前返回 → **CONFIG_KASAN_HW_TAGS 实际未启用**。此前标记的“最大阻塞点”解除。
- `/proc/cmdline`、`/proc/bootconfig`、`dmesg` 对 shell 都是 Permission denied，无法从这些来源复核；auxv 是决定性证据。
- tracefs 已挂载，SELinux 允许 shell 对 `debugfs_tracing` 文件 read/write；`events/kmem/rss_stat/enable` 实测可写。`/trigger` 本身尚未实测。
- `/dev/uhid` 0666；SELinux 明确允许 `shell` 访问 `uhid_device`（`untrusted_app` 不允许）；`perf_event_paranoid=-1`。
- `CONFIG_KFENCE=y sample_interval=500` 仍然存在：低概率采样可能上报 stale `input_dev`，不是功能阻塞，但增加了 panic 风险。

## 剩余未知项

1. `events/kmem/rss_stat/trigger` 的实际可写性与 `tracing_on` / `per_cpu/*/trace_pipe_raw` 行为（`/enable` 已确认）。
2. shell 是否能读 wacom pen 的 evdev 节点（`MSC_SERIAL` 泄漏用）。
3. fsuid=0 后能否通过 owner DAC 打开/写 `/sys/fs/selinux/enforce`。
4. 没有 Android-12/5.10 的 KernelSU KO 符号表；`ko_syms_5.15.178.txt` 不能复用。cred patch/root 不依赖它，持久 `su`/KSU 依赖它。
5. `selinux_state` 直接写路线仍然危险（可能破坏 netport）；保留 reference 的 AVC 节点路线。

## 移植步骤

1. 把 `upstream/CVE-2026-99491/src/` 复制到新的 port 目录。
2. 按上表打补丁：num/max/vals → 1504/1508/1512（必要时 h_list 1472）、`SYM_UHID_WORKER`、`CRED_REQ/SITE`、`BLOB_SITE`、`AVC_SITE`、`SYM_SELINUX_STATE`，并把 diting release 加进 `vuln_precheck_known[]`。
3. 保持 spray 1664 / 24 pairs / 4096 / 300 ms；保持 reference 的 `TOUCHONOFF` descriptor。
4. 真机测试顺序（未来、经授权）：KASAN/MTE 检查（已完成）→ tracefs trigger 检查 → uhid probe → payload 0 → 泄漏 2288/2289（期望 `0xffffffc00983eaf8+slide`）→ cred/blob trace → euid oracle → caps → AVC flags → setenforce → KSU（单独 KO 表）。
5. 在 KASAN/MTE 状态落定前不要跑 cred/AVC 阶段；reclaim 失败或 HW-tag KASAN 开启都可能 panic 设备。

## 风险

- 全部是临时 root，重启失效；BL 锁定，panic/硬砖无法靠刷机恢复。
- 需要移植和真机调试，不是一手可用的二进制。
- 若固件升级到含 5.10.275 的版本，此洞关闭。
