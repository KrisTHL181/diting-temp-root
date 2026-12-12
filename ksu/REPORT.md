# KernelSU LKM 符号表 — diting (5.10.246-android12-9)

> 注：本文是符号表生成阶段的技术记录；`work/`、`artifacts/` 与下载的二进制未随仓库分发。符号表本身在 `ko_syms_5.10.246-diting.txt`。

生成对象：Redmi K50 Ultra（diting），内核
`5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`，KMI `android12-5.10`。
本报告只做主机侧静态/逆向分析，未使用 adb，未接触设备，未执行任何下载的二进制。

## 0. 结论

- KernelSU LKM 的 **226 个未定义符号全部在 diting vmlinux 中精确解析**，未解析 0 个。
- 输出表含 **227 行** = 226 个模块导入符号 + 1 个 `init_cred`
  （`ko_patch` 的 `track_throne` 改写会追加该符号，见第 2 节）。
- 用参考仓库的 `ko_patch.c` 在本机编译后对 KO 副本做端到端打补丁验证：
  `TRACK_THRONE=patched`、`PATCHED=227`、`MISSING=0`，
  补丁后 `SHN_UNDEF` 符号为 0、`SHN_ABS` 符号为 227，vermagic 与 diting 完全一致。
- 所有地址落在 `0xffffffc008016128`–`0xffffffc00aa6bb18`，无 0 地址、无重名、无重复地址。
- KO 来源为 KernelSU 官方 v3.3.1 release 的 `lkm-aarch64-android12-5.10_kernelsu.ko`，
  sha256 与官方 release asset 的 digest 完全一致（见第 1 节）。

## 1. 输入、来源与校验

| 项目 | 值 |
|---|---|
| 内核 release | `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348` |
| 内核 vermagic（从镜像中提取） | `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348 SMP preempt mod_unload modversions aarch64` |
| 符号 ELF | kallsyms 重建的 `diting-vmlinux.elf`（未随仓库分发） |
| 符号 ELF 链接基址 | `0xffffffc008000000`（`.kernel` 段起始） |
| 符号 ELF 规模 | 143,274 个符号；`.kernel` PROGBITS 大小 `0x2cc0f54`，另有 `.bss` NOBITS |
| KernelSU KO | `lkm-aarch64-android12-5.10_kernelsu.ko`（官方 v3.3.1 release asset） |
| KO 下载 URL | `https://github.com/tiann/KernelSU/releases/download/v3.3.1/lkm-aarch64-android12-5.10_kernelsu.ko` |
| KO 大小 / sha256 | 379,016 B / `11373ebe84e2ff1848b0e075f6ad325b96f298f19c45db5c180a48119e476256` |
| KO 构建 ID | `94a8c0f53ed0d89dd135c4761ebd8f5f92793b77` |
| KO 类型 | ELF64 LSB `ET_REL`，AArch64，not stripped |
| KO vermagic（打补丁前） | `5.10.252-dirty SMP preempt mod_unload modversions aarch64` |
| KO KMI | `android12-5.10`（文件名 + modinfo；`__versions` 为空） |
| KernelSU APK（本机校验） | `KernelSU_v3.3.1_32680-release.apk`，13,637,206 B |
| APK sha256 | `b4a059ace71de2fa65cc7f12b1c58d55fc23ab25e057ee4230ce779742abe450` |
| APK 校验 | 与 GitHub release API 返回的 `sha256` **完全一致** |
| ksud（APK 内） | `lib/arm64-v8a/libksud.so`，sha256 `4f7d5fd65631915ea579ff406bd9cbe58217f2c91dac6527f5b2f28ad4508171` |

说明：

- `diting-vmlinux.elf` 只有 6 个 section、`.kernel` 为 WAX，符号类型几乎全是
  函数类（`t`/`T`/`W`/`V`，与 kallsyms 重建一致），且不含 `__crc_*`。
  这是一个**从 kallsyms 重建的符号 ELF**，不是原始 vmlinux；
  其符号值是链接期虚拟地址，足以用于本任务的按名解析，但不能用于读取 section/relocation。
- `diting-vmlinux.elf` 与 `kernel.bin` 中都能直接找到上面那条完整 vermagic 字符串，
  因此 `ko_patch.c` 里硬编码的后缀 `" SMP preempt mod_unload modversions aarch64"`
  对 diting 是精确匹配的，无需修改。
- APK 中 `libkernelsu.so` 只是 JNI shim；真正的 `ksud` 是 `libksud.so`。
  `libksud.so` 的字符串里包含 `extract-binary` 以及
  `android12-5.10_kernelsu.ko` … `android17-6.18_kernelsu.ko` 等内嵌 KMI 名称。
  这些下载/解包文件都放在 `work/`，仅用 `strings`/`readelf` 读取，未执行。

## 2. 参考格式与工具如何消费

参考表：`src/upstream/CVE-2026-99491/src/ko_syms_5.15.178.txt`（230 行 =
229 个模块未定义符号 + 末尾追加的 `init_cred`）。每行格式：

```
<name> 0x<link_addr>
```

消费链：

1. `ko_patch.c: patch_symbols()` 用 `sscanf(line, "%255s %llx", name, &link)` 读取；
   运行时地址 = `link_addr + slide`（slide 由 exp 的 KASLR 泄漏得到）。
   它扫描 KO `.symtab` 中 `st_shndx == SHN_UNDEF` 且名字相同的符号，
   改写为 `st_shndx = SHN_ABS`、`st_value = link_addr + slide`。
2. `ko_patch.c: patch_track_throne()` 把 `track_throne` 内引用 `ksu_cred` 的
   `adrp+ldr` 改写成 `adrp+add init_cred`，并在 KO 的 `.strtab`/`.symtab` 末尾
   追加一个名为 `init_cred` 的 GLOBAL/UNDEF 符号；随后必须由 syms 表把它解析成
   绝对地址。因此 syms 表要**额外包含 `init_cred`**（参考表就是这么做的）。
3. `ko_patch.c: patch_noenforce()` 只处理 `R_AARCH64_CALL26` 且符号名为
   `setenforce` 的重定位；本 KO 没有这类重定位，输出 `NOENFORCE=absent`（见第 5 节）。
4. `ko_patch.c: patch_vermagic()` 把旧 `vermagic=` 改名 `zermagic=`，
   追加 `vermagic=<kernel_release> SMP preempt mod_unload modversions aarch64`。
5. `ksu_boot.c` 把 syms 路径、KO 路径、打补丁后的 KO 路径分别作为参数传给
   `ko_patch_cli()`。

本表沿用同一格式：前 226 行按 C locale 字节序排序，最后一行是 `init_cred`。

## 3. 完整映射表（227 行）

地址为**链接地址**；设备上运行时地址 = 该地址 + KASLR slide。

| # | symbol | link address | vmlinux nm type |
|---:|---|---|---|
| 1 | `___ratelimit` | `0xffffffc008a79a68` | T |
| 2 | `__alloc_pages_nodemask` | `0xffffffc0084b5c0c` | T |
| 3 | `__arch_copy_from_user` | `0xffffffc00801ecc0` | T |
| 4 | `__arch_copy_to_user` | `0xffffffc00801f280` | T |
| 5 | `__arm64_sys_close` | `0xffffffc0085415e0` | T |
| 6 | `__arm64_sys_setns` | `0xffffffc00818139c` | T |
| 7 | `__cfi_slowpath` | `0xffffffc0083d2c50` | T |
| 8 | `__check_object_size` | `0xffffffc00853c0bc` | T |
| 9 | `__cpu_online_mask` | `0xffffffc00a799dd8` | T |
| 10 | `__flush_dcache_area` | `0xffffffc0080162c0` | T |
| 11 | `__flush_icache_range` | `0xffffffc008016128` | T |
| 12 | `__free_pages` | `0xffffffc0084b75ac` | T |
| 13 | `__get_task_comm` | `0xffffffc008555420` | T |
| 14 | `__hashtab_insert` | `0xffffffc0088dca94` | T |
| 15 | `__init_waitqueue_head` | `0xffffffc0081cf17c` | T |
| 16 | `__kmalloc` | `0xffffffc0084e826c` | T |
| 17 | `__list_add_valid` | `0xffffffc0089ff69c` | T |
| 18 | `__list_del_entry_valid` | `0xffffffc0089ff5c8` | T |
| 19 | `__mutex_init` | `0xffffffc0081e4864` | T |
| 20 | `__num_online_cpus` | `0xffffffc00a799de0` | T |
| 21 | `__put_cred` | `0xffffffc008184cf8` | T |
| 22 | `__put_task_struct` | `0xffffffc008126920` | T |
| 23 | `__rcu_read_lock` | `0xffffffc008242114` | T |
| 24 | `__rcu_read_unlock` | `0xffffffc008241e6c` | T |
| 25 | `__set_fixmap` | `0xffffffc0080aed1c` | T |
| 26 | `__stack_chk_fail` | `0xffffffc009771014` | T |
| 27 | `__task_pid_nr_ns` | `0xffffffc00817681c` | T |
| 28 | `__tracepoint_sys_enter` | `0xffffffc00a92dcb8` | T |
| 29 | `__wake_up` | `0xffffffc0081cef8c` | T |
| 30 | `_copy_to_iter` | `0xffffffc0089dc5bc` | T |
| 31 | `_raw_read_lock` | `0xffffffc009a0fd38` | T |
| 32 | `_raw_read_unlock` | `0xffffffc009a0f980` | T |
| 33 | `_raw_spin_lock` | `0xffffffc009a0f6e8` | T |
| 34 | `_raw_spin_lock_irq` | `0xffffffc009a0f5a8` | T |
| 35 | `_raw_spin_lock_irqsave` | `0xffffffc009a0f4e4` | T |
| 36 | `_raw_spin_unlock` | `0xffffffc009a0f298` | T |
| 37 | `_raw_spin_unlock_irq` | `0xffffffc009a0f1c4` | T |
| 38 | `_raw_spin_unlock_irqrestore` | `0xffffffc009a0f124` | T |
| 39 | `_raw_write_lock_irq` | `0xffffffc009a0ef5c` | T |
| 40 | `_raw_write_unlock_irq` | `0xffffffc009a0ec18` | T |
| 41 | `abort_creds` | `0xffffffc008185768` | T |
| 42 | `alloc_anon_inode` | `0xffffffc0085a88ac` | T |
| 43 | `alloc_file_pseudo` | `0xffffffc008549710` | T |
| 44 | `alloc_uid` | `0xffffffc00814d0a4` | T |
| 45 | `anon_inode_getfile` | `0xffffffc0085f74c4` | T |
| 46 | `arm64_const_caps_ready` | `0xffffffc00a9a0ac0` | T |
| 47 | `arm64_use_ng_mappings` | `0xffffffc00a9a0ab8` | T |
| 48 | `avc_has_perm` | `0xffffffc0088c563c` | T |
| 49 | `avc_ss_reset` | `0xffffffc0088c2ed8` | T |
| 50 | `avtab_alloc` | `0xffffffc0088dfa7c` | T |
| 51 | `avtab_destroy` | `0xffffffc0088df980` | T |
| 52 | `avtab_insert_nonunique` | `0xffffffc0088df44c` | T |
| 53 | `avtab_search_node` | `0xffffffc0088df7d0` | T |
| 54 | `avtab_search_node_next` | `0xffffffc0088df908` | T |
| 55 | `bcmp` | `0xffffffc008a7dae8` | T |
| 56 | `bin2hex` | `0xffffffc0089eadbc` | T |
| 57 | `change_pid` | `0xffffffc00817770c` | T |
| 58 | `commit_creds` | `0xffffffc008185f4c` | T |
| 59 | `cond_compute_av` | `0xffffffc0088f1d38` | T |
| 60 | `copy_from_user_nofault` | `0xffffffc00841a03c` | T |
| 61 | `copy_to_kernel_nofault` | `0xffffffc008419ddc` | T |
| 62 | `copy_to_user_nofault` | `0xffffffc00841a32c` | T |
| 63 | `cpu_hwcap_keys` | `0xffffffc00a9a05f8` | T |
| 64 | `cpu_hwcaps` | `0xffffffc00a9a05e8` | T |
| 65 | `crypto_alloc_shash` | `0xffffffc008903300` | T |
| 66 | `crypto_destroy_tfm` | `0xffffffc0088f728c` | T |
| 67 | `crypto_shash_digest` | `0xffffffc008902ec8` | T |
| 68 | `current_is_single_threaded` | `0xffffffc008a71174` | T |
| 69 | `d_path` | `0xffffffc0085c553c` | T |
| 70 | `dentry_open` | `0xffffffc008542d94` | T |
| 71 | `down_read` | `0xffffffc009a09d80` | T |
| 72 | `down_write` | `0xffffffc009a08a34` | T |
| 73 | `ebitmap_cmp` | `0xffffffc0088db988` | T |
| 74 | `ebitmap_contains` | `0xffffffc0088dc050` | T |
| 75 | `ebitmap_destroy` | `0xffffffc0088dbb38` | T |
| 76 | `ebitmap_get_bit` | `0xffffffc0088dbfe0` | T |
| 77 | `ebitmap_set_bit` | `0xffffffc0088dbda8` | T |
| 78 | `ext4_unregister_sysfs` | `0xffffffc008736e80` | T |
| 79 | `fd_install` | `0xffffffc00858e130` | T |
| 80 | `fget` | `0xffffffc00858e104` | T |
| 81 | `filp_close` | `0xffffffc0085420d8` | T |
| 82 | `filp_open` | `0xffffffc008541fa4` | T |
| 83 | `find_next_bit` | `0xffffffc0089e1e40` | T |
| 84 | `find_pid_ns` | `0xffffffc008176764` | T |
| 85 | `find_task_by_vpid` | `0xffffffc00817667c` | T |
| 86 | `find_vpid` | `0xffffffc0081765ac` | T |
| 87 | `finish_wait` | `0xffffffc0081ce238` | T |
| 88 | `fput` | `0xffffffc008548adc` | T |
| 89 | `free_uid` | `0xffffffc00814ccd8` | T |
| 90 | `fsnotify_add_mark` | `0xffffffc0085ed2ac` | T |
| 91 | `fsnotify_alloc_group` | `0xffffffc0085ebb54` | T |
| 92 | `fsnotify_destroy_mark` | `0xffffffc0085ece24` | T |
| 93 | `fsnotify_init_mark` | `0xffffffc0085ecd20` | T |
| 94 | `fsnotify_put_group` | `0xffffffc0085eb854` | T |
| 95 | `fsnotify_put_mark` | `0xffffffc0085ec190` | T |
| 96 | `generic_file_llseek` | `0xffffffc008547adc` | T |
| 97 | `get_pid_task` | `0xffffffc00817617c` | T |
| 98 | `get_random_bytes` | `0xffffffc008bd8568` | T |
| 99 | `get_task_cred` | `0xffffffc008184c00` | T |
| 100 | `get_unused_fd_flags` | `0xffffffc00858e0bc` | T |
| 101 | `gic_nonsecure_priorities` | `0xffffffc00aa6bb18` | T |
| 102 | `groups_alloc` | `0xffffffc00818cea0` | T |
| 103 | `groups_free` | `0xffffffc00818d548` | T |
| 104 | `groups_sort` | `0xffffffc00818d594` | T |
| 105 | `ihold` | `0xffffffc008586a08` | T |
| 106 | `init_mm` | `0xffffffc00a860ab0` | T |
| 107 | `init_pid_ns` | `0xffffffc00a7c0720` | T |
| 108 | `init_task` | `0xffffffc00a7abe80` | T |
| 109 | `init_wait_entry` | `0xffffffc0081ce208` | T |
| 110 | `iput` | `0xffffffc008583718` | T |
| 111 | `iterate_dir` | `0xffffffc00856f63c` | T |
| 112 | `kallsyms_lookup` | `0xffffffc0082aeecc` | T |
| 113 | `kallsyms_lookup_name` | `0xffffffc0082af84c` | T |
| 114 | `kallsyms_lookup_size_offset` | `0xffffffc0082afbd0` | T |
| 115 | `kasan_flag_enabled` | `0xffffffc00a9d5900` | T |
| 116 | `kasprintf` | `0xffffffc0089d623c` | T |
| 117 | `kern_path` | `0xffffffc008565548` | T |
| 118 | `kernel_read` | `0xffffffc008547f3c` | T |
| 119 | `kernel_write` | `0xffffffc008548264` | T |
| 120 | `kfree` | `0xffffffc0084e2a20` | T |
| 121 | `kick_all_cpus_sync` | `0xffffffc0082a010c` | T |
| 122 | `kmalloc_caches` | `0xffffffc00a2fa0e0` | T |
| 123 | `kmem_cache_alloc_trace` | `0xffffffc0084e4b98` | T |
| 124 | `kmemdup` | `0xffffffc0084522d0` | T |
| 125 | `kmemdup_nul` | `0xffffffc008452230` | T |
| 126 | `kobject_del` | `0xffffffc008a74308` | T |
| 127 | `krealloc` | `0xffffffc008467a1c` | T |
| 128 | `kstrdup` | `0xffffffc008452188` | T |
| 129 | `kstrtouint` | `0xffffffc0089eb400` | T |
| 130 | `kstrtoull` | `0xffffffc0089eb1f0` | T |
| 131 | `ksys_unshare` | `0xffffffc0081292f8` | T |
| 132 | `ktime_get` | `0xffffffc00826da10` | T |
| 133 | `kvfree` | `0xffffffc008451fc4` | T |
| 134 | `kvfree_call_rcu` | `0xffffffc0082416fc` | T |
| 135 | `kvmalloc_node` | `0xffffffc008451338` | T |
| 136 | `memchr` | `0xffffffc00801f498` | W |
| 137 | `memcpy` | `0xffffffc00801f680` | W |
| 138 | `memset` | `0xffffffc00801f980` | W |
| 139 | `memstart_addr` | `0xffffffc00a2f9ec8` | T |
| 140 | `mls_compute_context_len` | `0xffffffc0088f24fc` | T |
| 141 | `mls_context_to_sid` | `0xffffffc0088f2e40` | T |
| 142 | `mls_sid_to_context` | `0xffffffc0088f2838` | T |
| 143 | `mntns_operations` | `0xffffffc00a162d60` | T |
| 144 | `module_put` | `0xffffffc0082a9a10` | T |
| 145 | `mutex_lock` | `0xffffffc009a08158` | T |
| 146 | `mutex_lock_interruptible` | `0xffffffc009a07f9c` | T |
| 147 | `mutex_unlock` | `0xffffffc009a047b0` | T |
| 148 | `noop_llseek` | `0xffffffc008547740` | T |
| 149 | `ns_get_path` | `0xffffffc0085c9744` | T |
| 150 | `override_creds` | `0xffffffc008186470` | T |
| 151 | `param_ops_bool` | `0xffffffc00a14c5e0` | T |
| 152 | `path_get` | `0xffffffc0085658c0` | T |
| 153 | `path_mount` | `0xffffffc008598dfc` | T |
| 154 | `path_put` | `0xffffffc008565080` | T |
| 155 | `path_umount` | `0xffffffc008591428` | T |
| 156 | `policydb_context_isvalid` | `0xffffffc0088e2474` | T |
| 157 | `policydb_destroy` | `0xffffffc0088e09b4` | T |
| 158 | `policydb_filenametr_search` | `0xffffffc0088e067c` | T |
| 159 | `policydb_load_isids` | `0xffffffc0088e2280` | T |
| 160 | `policydb_read` | `0xffffffc0088e2688` | T |
| 161 | `policydb_write` | `0xffffffc0088e65c0` | T |
| 162 | `prepare_creds` | `0xffffffc008185838` | T |
| 163 | `prepare_to_wait_event` | `0xffffffc0081cddf8` | T |
| 164 | `printk` | `0xffffffc0081f9904` | T |
| 165 | `put_unused_fd` | `0xffffffc00858dd18` | T |
| 166 | `queue_work_on` | `0xffffffc00816ac4c` | T |
| 167 | `refcount_warn_saturate` | `0xffffffc0089e85f0` | T |
| 168 | `register_kprobe` | `0xffffffc0082f6f0c` | T |
| 169 | `register_kretprobe` | `0xffffffc0082f6ae0` | T |
| 170 | `revert_creds` | `0xffffffc00818660c` | T |
| 171 | `schedule` | `0xffffffc009a02ae4` | T |
| 172 | `scnprintf` | `0xffffffc008a85244` | T |
| 173 | `seccomp_filter_release` | `0xffffffc0082fd160` | T |
| 174 | `security_bounded_transition` | `0xffffffc0088e9354` | T |
| 175 | `security_inode_init_security_anon` | `0xffffffc0088ba270` | T |
| 176 | `security_release_secctx` | `0xffffffc0088bee40` | T |
| 177 | `security_secctx_to_secid` | `0xffffffc0088bed84` | T |
| 178 | `security_secid_to_secctx` | `0xffffffc0088becd0` | T |
| 179 | `selinux_blob_sizes` | `0xffffffc00a2fac40` | T |
| 180 | `selinux_state` | `0xffffffc00aa53b90` | T |
| 181 | `selinux_status_update_policyload` | `0xffffffc0088db870` | T |
| 182 | `selnl_notify_policyload` | `0xffffffc0088da2c4` | T |
| 183 | `set_fs_pwd` | `0xffffffc0085c5d74` | T |
| 184 | `set_groups` | `0xffffffc00818d700` | T |
| 185 | `sidtab_context_to_sid` | `0xffffffc0088ddb54` | T |
| 186 | `sidtab_destroy` | `0xffffffc0088ded40` | T |
| 187 | `sidtab_search_entry` | `0xffffffc0088dd9e4` | T |
| 188 | `sidtab_sid2str_get` | `0xffffffc0088df2dc` | T |
| 189 | `sidtab_sid2str_put` | `0xffffffc0088defb4` | T |
| 190 | `snprintf` | `0xffffffc008a8499c` | T |
| 191 | `sprintf` | `0xffffffc008a84910` | T |
| 192 | `sscanf` | `0xffffffc008a84890` | T |
| 193 | `static_key_count` | `0xffffffc008402f24` | T |
| 194 | `static_key_disable` | `0xffffffc008402908` | T |
| 195 | `static_key_enable` | `0xffffffc00840274c` | T |
| 196 | `stop_machine` | `0xffffffc0082dbc28` | T |
| 197 | `strchr` | `0xffffffc00801fb08` | W |
| 198 | `strchrnul` | `0xffffffc008a7d7cc` | T |
| 199 | `strcmp` | `0xffffffc00801fb30` | W |
| 200 | `strcpy` | `0xffffffc008a7d7ac` | T |
| 201 | `strlen` | `0xffffffc00801fc88` | W |
| 202 | `strncmp` | `0xffffffc00801fd10` | W |
| 203 | `strncpy_from_user` | `0xffffffc008a61b14` | T |
| 204 | `strncpy_from_user_nofault` | `0xffffffc00841a61c` | T |
| 205 | `strnlen` | `0xffffffc00801ff1c` | W |
| 206 | `strrchr` | `0xffffffc00801ffe0` | W |
| 207 | `strscpy` | `0xffffffc008a7d2d8` | T |
| 208 | `strscpy_pad` | `0xffffffc008a7d1a0` | T |
| 209 | `strsep` | `0xffffffc008a7d134` | T |
| 210 | `strstr` | `0xffffffc008a7d054` | T |
| 211 | `symtab_insert` | `0xffffffc0088dcf64` | T |
| 212 | `symtab_search` | `0xffffffc0088dd11c` | T |
| 213 | `synchronize_rcu` | `0xffffffc00823ea88` | T |
| 214 | `synchronize_srcu` | `0xffffffc008233f8c` | T |
| 215 | `system_wq` | `0xffffffc00a799e00` | T |
| 216 | `task_work_add` | `0xffffffc008177f18` | T |
| 217 | `tasklist_lock` | `0xffffffc00a795040` | T |
| 218 | `tracepoint_probe_register_prio` | `0xffffffc008301698` | T |
| 219 | `tracepoint_probe_unregister` | `0xffffffc00830109c` | T |
| 220 | `tracepoint_srcu` | `0xffffffc00a8439b0` | T |
| 221 | `try_module_get` | `0xffffffc0082ab564` | T |
| 222 | `unregister_kprobe` | `0xffffffc0082f68a0` | T |
| 223 | `unregister_kretprobe` | `0xffffffc0082f637c` | T |
| 224 | `up_read` | `0xffffffc0081e60a4` | T |
| 225 | `up_write` | `0xffffffc0081e5324` | T |
| 226 | `vmalloc` | `0xffffffc0084ad55c` | T |
| 227 | `init_cred` | `0xffffffc00a7c0a60` | T |

## 4. 未解析项

**无。** 226 个 KO `SHN_UNDEF` 符号全部精确命中 diting vmlinux，且名字唯一。

备注：

- 其中 9 个符号在 vmlinux 中是弱符号（nm 类型 `W`），但地址有效且唯一：
  `memchr`、`memcpy`、`memset`、`strchr`、`strcmp`、`strlen`、`strncmp`、
  `strnlen`、`strrchr`。
- diting 有 `__cfi_slowpath`（`0xffffffc0083d2c50`），没有参考 5.15 内核里的
  `__cfi_slowpath_diag`；本 KO 需要的正是 `__cfi_slowpath`，已解析。
- 本 KO 需要 `__alloc_pages_nodemask`（不是参考表的 `__alloc_pages`），已解析。
- KO 的 226 个未定义符号在 `.symtab` 中全部是 `GLOBAL` / `NOTYPE`；
  KO 的 `__versions` section 大小为 0（没有逐符号 CRC 条目）。

## 5. 主机侧端到端验证

验证方式：把 `tool/src/ko_patch.c` **只读复制**到 `work/hosttool/`，加一个
`main()` 包装，用宿主 gcc 编译；对 `work/patchtest/in.ko`（KO 副本）执行：

```
ko_patch in.ko out.ko ko_syms_5.10.246-diting.txt 0x200000 5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348
```

结果：

```
TRACK_THRONE=patched track=0x7264 adrp=0x72a8 ldr=0x72ac rd=x0
NOENFORCE=absent
PATCHED=227 MISSING=0 VERMAGIC=5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348 SMP preempt mod_unload modversions aarch64
```

对 `out.ko` 的静态检查：

- 剩余 `SHN_UNDEF`（有名字）符号数：**0**。
- `SHN_ABS` 符号数：**227**。
- `.modinfo` section header 已指向新 blob，其中新 `vermagic=` 与 diting 完全一致；
  原 `vermagic=5.10.252-dirty` 已改为 `zermagic=`。
- `init_cred` 已作为 ABS 符号写入（slide=0x200000 时为
  `0xffffffc00a9c0a60`；链接地址 `0xffffffc00a7c0a60`）。

为什么 `NOENFORCE=absent` 是正常的：KernelSU v3.3.1 的 `setenforce()` 函数在
本 KO 中只有定义、没有任何 `CALL26` 重定位（编译后为空/被内联）；而 `setenforce(true)`
只在 **late-load** 路径且 `!getenforce()` 时调用。`ksu_boot.c` 走的是普通
`finit_module` 加载路径，不经过该分支，因此不需要这条补丁。参考工具对该 KO
输出 `absent` 并继续，行为正确。

## 6. 集成建议（diting）

### 6.1 设备侧文件放置

| 文件 | 设备路径 | 说明 |
|---|---|---|
| 本目录 `ko_syms_5.10.246-diting.txt` | `/data/local/tmp/ko-syms-5.10.246-diting.txt` | exp/ksu_boot 的 `--syms` / 默认 syms |
| 本目录 `lkm-aarch64-android12-5.10_kernelsu.ko` | `/data/local/tmp/ksu-a12.ko` | 未打补丁的原始 KO；运行时由 `ko_patch` 按当次 slide 生成 |
| （运行时生成） | `/data/local/tmp/ksu-patched.ko` | `KSU_KO_PATCHED`，保持默认即可 |

建议保持 `chmod 644` 可读。注意 `/data/local/tmp` 的 owner 写权限问题：
`ksu_boot.c` 的设计是父进程先 patch 出 `ksu-patched.ko`，子进程只 reopen，
这一点对 diting 同样适用。

### 6.2 `ksu_boot.c` 需要改的常量

```c
- #define KSU_SYMS_DEFAULT "/data/local/tmp/ko-syms-5.15.178.txt"
+ #define KSU_SYMS_DEFAULT "/data/local/tmp/ko-syms-5.10.246-diting.txt"
- #define KSU_KO_DEFAULT   "/data/local/tmp/ksu-a13.ko"
+ #define KSU_KO_DEFAULT   "/data/local/tmp/ksu-a12.ko"
```

`KSU_KO_PATCHED`、`KSU_WORKDIR`、`KSU_KSud`、`GRANT_ROOT` 的 magic/ioctl 均无需改动。

`extract_module()` 的 KMI 推导**已经适配 diting**：对
`5.10.246-android12-9-...` 会得到 `android12-5.10`，拼出
`android12-5.10_kernelsu.ko`，与官方 ksud 内嵌名一致。
但设备上已安装的管理器版本可能不是 v3.3.1；**更稳妥的做法是直接推送本目录的
官方 v3.3.1 KO 到 `/data/local/tmp/ksu-a12.ko`**，让 `KSU_KO_DEFAULT` 命中，
从而完全绕过 `extract_module()`。

### 6.3 `exp.c` 需要改的默认路径/文案

- 默认 syms（约第 999 行与第 1733 行）：
  `/data/local/tmp/ko-syms-5.15.178.txt` → `/data/local/tmp/ko-syms-5.10.246-diting.txt`
- usage/帮助文案（约第 1672–1673 行）同步改成 diting 的 KO/syms 名称。
- 头部注释（约第 51–52 行）可改成 `android12-5.10_kernelsu.ko`（仅注释）。

已核对：`exp.c` 里与 diting 相关的符号常量本身已经正确，不需要再改：

| 常量 | exp.c 值 | diting vmlinux 实测 |
|---|---|---|
| `SYM_UHID_WORKER` | `0xffffffc00983eaf8` | `uhid_device_add_worker.cfi_jt` = `0xffffffc00983eaf8` |
| `SYM_SELINUX_STATE` | `0xffffffc00aa53b90` | `selinux_state` = `0xffffffc00aa53b90` |
| `SYM_SELINUX_BLOB_SIZES` | `0xffffffc00a2fac40` | `selinux_blob_sizes` = `0xffffffc00a2fac40` |

### 6.4 `ko_patch.c`

**不需要修改。** 理由：

- syms 行格式与 `sscanf("%255s %llx")` 完全对齐；
- 硬编码 vermagic 后缀与 diting 镜像中的字符串逐字节一致；
- `track_throne` 的 `ksu_cred` 改写在本 KO 上实测命中
  （`track=0x7264 adrp=0x72a8 ldr=0x72ac`），`init_cred` 追加与解析成功；
- `patch_noenforce` 对本 KO 是无操作，不影响加载。

### 6.5 构建/Makefile（若沿用参考仓库的 `make push`）

```make
- KSU_SYMS := $(SRC)/ko_syms_5.15.178.txt
+ KSU_SYMS := $(SRC)/ko_syms_5.10.246-diting.txt
...
- $(ADB) push $(KSU_SYMS) $(DEVICE_DIR)/ko-syms-5.15.178.txt
+ $(ADB) push $(KSU_SYMS) $(DEVICE_DIR)/ko-syms-5.10.246-diting.txt
```

另需把 KO 推成 `/data/local/tmp/ksu-a12.ko`（Makefile 目前没有 KO 的 push 规则）。

### 6.6 加载参数与用户态

- `finit_module(fd, "allow_shell=1", 0)`：本 KO 的 `.modinfo` 明确声明
  `parmtype=allow_shell:bool`，参数有效。
- `ksud install` / `GRANT_ROOT`（`reboot(0xdeadbeef, 0xcafebabe, ...)` +
  `ioctl 0x4b01`）依赖管理器的用户态 `ksud`；建议使用 v3.3.1 管理器，
  或预先放置与内核模块同版本的 `ksud`。

## 7. 风险与未验证项

1. **跨构建版本**：KO 由 v3.3.1 针对 `5.10.252-dirty` GKI 构建，diting 是
   `5.10.246`。KMI 都是 `android12-5.10`，且 KO 的 `__versions` 为空、
   `module_layout` 未被导入，因此 loader 不会做逐符号 CRC 校验；所有导入符号又被
   本表强制成 `SHN_ABS`。主要残余风险是 vendor 内核对某些导出符号/结构体
   （尤其 SELinux 内部结构）的语义或布局有偏差，可能导致模块加载后异常。
2. **仅按名解析**：静态验证保证“名字唯一、地址存在、打补丁后无 UND”，
   但没有在设备上实际 `finit_module`。设备侧加载/`ksud install`/`su` 行为
   需要另一个子代理在真机上确认。
3. **签名**：镜像中未找到 `Loading of unsigned module is rejected` /
   `module verification failed` / `not signed with a trusted key` 等强制拒绝字符串，
   预期允许加载未签名模块（可能被 taint）；但未在真机验证。
4. **slide 必须来自同一次 boot**：`link_addr + slide` 的 slide 错误会直接 panic。
5. **符号表只对本次 release 有效**：OTA/内核变更后必须重新从新的
   `vmlinux`/`kernel.bin` 生成；不要跨版本复用。
6. **`NOENFORCE=absent`**：本 KO 的普通加载路径不会调用 `setenforce()`；
   若改用 late-load 路径，需重新评估该补丁是否必要。

## 8. 工作目录

- `work/lkm/`：下载的官方 android12-5.10 KO。
- `work/apk_unpack/`：从本机 v3.3.1 APK 解包的 `libkernelsu.so`、`libksud.so`
  （只读检查，未执行）。
- `work/KernelSU-v3.3.1/`：KernelSU 源码 tag v3.3.1（只读，未编译）。
- `work/hosttool/`：`ko_patch.c` 副本、`main.c`、宿主编译的 `ko_patch`、报告生成脚本。
- `work/patchtest/`：主机侧打补丁测试的 `in.ko` / `out.ko`（slide=0x200000，仅用于验证，
  不要直接推到设备使用）。
