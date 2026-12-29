# Sesame Device Values — `SM-X216B` (`X216BXXU9EYL5`)

Values extracted using `sesame-project`'s extractor ([ghostlock-extract](file:///home/ubuntu/faltu/ghostlock-extract), source in [sesame-project/tools/extract_rs](file:///home/ubuntu/faltu/sesame-project/tools/extract_rs)) against:
- Kernel image: [boot.img](file:///home/ubuntu/faltu/boot.img)
- Bootloader (`BL_X216BXXU9EYL5_...tar.md5` → [bl_extracted/](file:///home/ubuntu/faltu/bl_extracted)):
  - `--xbl-config` [xbl_config.elf](file:///home/ubuntu/faltu/bl_extracted/xbl_config.elf) (no FDT `NOMAP`/`Kernel` map)
  - `--uefi` [xbl.elf](file:///home/ubuntu/faltu/bl_extracted/xbl.elf) (contains [uefiplat.cfg](file:///home/ubuntu/faltu/bl_extracted/uefiplat.cfg) with `"Kernel"` memory-map entry)

Generated outputs:
- HOCON profile: [sesame_offsets.conf](file:///home/ubuntu/faltu/bl_extracted/sesame_offsets.conf)
- JSON profile: [sesame_offsets.json](file:///home/ubuntu/faltu/bl_extracted/sesame_offsets.json)

---

## Core & Physical Load Values

| Field | Value (Decimal) | Value (Hex) | Source / Notes |
|---|---:|---|---|
| `release` | `6.1.128-android14-11-32532371-abX216BXXU9EYL5` | — | `boot.img` kernel banner |
| `kernel_major` | `6` | — | Kernel 6.1.128 |
| `schema_version` | `1` | — | HOCON schema |
| `recommend_shizuku` | `0` | — | — |
| `kernel_phys_load` | `2684354560` | `0xA0000000` | `uefiplat.cfg` in `xbl.elf` (`"Kernel"` entry) |
| `kernel_phys_offset` | `0` | `0x0` | `sesame_offsets.conf` (not overridden by `vendor_boot`/`dtbo`) |
| `kimage_text_base` | `18446743798965862400` | `0xffffffc008000000` | `_text` from embedded `kallsyms` (103,010 symbols) |
| `btf_size` | `5747205` | `0x57b205` | Embedded BTF |

---

## Route & Heap Geometry

| Field | Value | Notes |
|---|---:|---|
| `route.select_stack.waiter_shift` | `1` | Derived `3 - 2` (`buffer=0x50`, `waiter=0x98`; `__arm64_sys_pselect6 -> core_sys_select`) |
| `compact_waiter` | `1` | `rt_mutex_waiter` compact layout (`CVE-2026-43499` present at `remove_waiter@0x106ff10`) |
| `fallback.to` | `"none"` | — |
| `kernelsnitch.collisions` | `4` | — |
| `kernelsnitch.mm_struct_sz` | `1024` | `0x400` (BTF `struct_mm_struct = 960` / `0x3C0`) |

---

## `task_struct` & `cred` / `waiter` / `seccomp` Offsets

| Field | Offset (Decimal) | Offset (Hex) |
|---|---:|---:|
| `task_struct.prio` | `132` | `0x84` |
| `task_struct.normal_prio` | `140` | `0x8c` |
| `task_struct.sched_task_group` | `840` | `0x348` |
| `task_struct.tasks` | `1360` | `0x550` |
| `task_struct.atomic_flags` | `1520` | `0x5f0` |
| `task_struct.pid` | `1584` | `0x630` |
| `task_struct.tgid` | `1588` | `0x634` |
| `task_struct.real_cred` | `2096` | `0x830` |
| `task_struct.cred` | `2104` | `0x838` |
| `task_struct.comm` | `2120` | `0x848` |
| `task_struct.seccomp` | `2304` | `0x900` |
| `task_struct.pi_lock` | `2340` | `0x924` |
| `task_struct.pi_waiters` | `2360` | `0x938` |
| `task_struct.pi_top_task` | `2376` | `0x948` |
| `task_struct.pi_blocked_on` | `2384` | `0x950` |
| `cred.copy_size` | `136` | `0x88` |
| `cred.caps_offset` | `48` | `0x30` |
| `cred.caps_count` | `5` | — |
| `cred.caps_value` | `-1` | `0xffffffff` |
| `cred_uid` / `cred_securebits` / `cred_caps` / `cred_security` | `4` / `36` / `40` / `120` | `0x4` / `0x24` / `0x28` / `0x78` |
| `seccomp_mode` / `seccomp_filter_count` / `seccomp_filter` | `0` / `4` / `8` | `0x0` / `0x4` / `0x8` |
| `waiter_tree` / `waiter_pi_tree` / `waiter_task` / `waiter_lock` / `waiter_wake_state` / `waiter_ww_ctx` | `0` / `24` / `48` / `56` / `64` / `80` | `0x0` / `0x18` / `0x30` / `0x38` / `0x40` / `0x50` |
| `struct_page_size` / `struct_page_compound_head` / `struct_slab_cache` / `struct_page_type` | `64` / `8` / `24` / `48` | `0x40` / `0x8` / `0x18` / `0x30` |

---

## Kernel Symbol Offsets (Relative to `_text`)

| Symbol | Offset (Decimal) | Offset (Hex) |
|---|---:|---:|
| `init_task` | `34338432` | `0x20bf680` |
| `init_cred` | `34413352` | `0x20d1b28` |
| `empty_zero_page` | `36311040` | `0x22a1000` |
| `root_task_group` | `36347264` | `0x22a9d80` |
| `selinux_enforcing` | `37216120` | `0x237df78` |
| `selinux_blob_sizes` | `23337928` | `0x1641bc8` |
| `security_hook_heads` | `23336120` | `0x16414b8` |
| `slide_nfulnl_logger` | `34286024` | `0x20b29c8` |
| `slide_loggers_0_1` | `34285848` | `0x20b2918` |
| `slide_boot_id` | `38144608` | `0x2460a60` |

---

## Live Device Verification (`adb shell su`, `SM-X216B` / `X216BXXU9EYL5`)

Captured on-device with `uname -r = 6.1.128-android14-11-32532371-abX216BXXU9EYL5`, `ro.product.device = gta9p`, `ro.product.model = SM-X216B`, `ro.build.PDA = X216BXXU9EYL5`:

### Physical Memory (`/proc/iomem`)

| Region | Range | Notes |
|---|---|---|
| First `System RAM` | `0x80600000–0x806fffff` | `MEMSTART_ADDR = 0x80000000` |
| `Kernel code` | `0xa0010000–0xa1c6ffff` | `KERNEL_PHYS_LOAD = 0xa0000000` (`slide = 0x0` on captured boot) |
| `Kernel data` | `0xa20a0000–0xa253ffff` | — |

### Live `/proc/kallsyms` (`_text = 0xffffffc008000000`, `slide = 0x0`)

| Symbol | Live Address | Offset from `_text` |
|---|---|---|
| `call_usermodehelper_exec_work` | `0xffffffc0080d2d30` | `0x000d2d30` |
| `defex_get_features` | `0xffffffc008680d18` | `0x00680d18` |
| `anon_pipe_buf_ops` | `0xffffffc009166290` | `0x01166290` |
| `kmalloc_caches` | `0xffffffc009640ff8` | `0x01640ff8` |
| `creds_fast_hash_ready` | `0xffffffc00964ba88` | `0x0164ba88` |
| `system_unbound_wq` | `0xffffffc00a0aae60` | `0x020aae60` |
| `init_task` | `0xffffffc00a0bf680` | `0x020bf680` |
| `init_cred` | `0xffffffc00a0d1b28` | `0x020d1b28` |
| `root_task_group` | `0xffffffc00a2a9d80` | `0x022a9d80` |
| `selinux_state` | `0xffffffc00a37df78` | `0x0237df78` |

### SLUB Object Sizes (`/proc/slabinfo`)

| Cache | `objsize` (Decimal) | `objsize` (Hex) | `objperslab` | `pagesperslab` |
|---|---:|---|---:|---:|
| `posix_timers_cache` | `264` | `0x108` | `31` | `2` |
| `task_struct` | `4800` | `0x12c0` | `6` | `8` |
| `cred_jar` | `192` | `0xc0` | `21` | `1` |
| `mm_struct` | `1024` | `0x400` | `32` | `8` |
| `kmalloc-2k` | `2048` | `0x800` | `16` | `8` |

### Additional Live `/proc/kallsyms` Symbols (`_text = 0xffffffc008000000`)

| Symbol | Live Address | Offset from `_text` |
|---|---|---|
| `security_hook_heads` | `0xffffffc0096414b8` | `0x016414b8` |
| `selinux_blob_sizes` | `0xffffffc009641bc8` | `0x01641bc8` |
| `panic_on_warn` | `0xffffffc00a0aae08` | `0x020aae08` |
| `init_user_ns` | `0xffffffc00a0d0570` | `0x020d0570` |
| `root_user` | `0xffffffc00a0d0800` | `0x020d0800` |
| `init_groups` | `0xffffffc00a0d1b20` | `0x020d1b20` |
| `init_ucounts` | `0xffffffc00a0d2088` | `0x020d2088` |
| `ashmem_miscs` | `0xffffffc00a21d1a0` | `0x0221d1a0` |
| `empty_zero_page` | `0xffffffc00a2a1000` | `0x022a1000` |
| `creds_fast_hash` | `0xffffffc00a402538` | `0x02402538` |

### Route & Fops Symbols (`_text = 0xffffffc008000000`)

| Symbol | Live Address | Offset from `_text` |
|---|---|---|
| `__arm64_sys_rt_sigreturn` | `0xffffffc00801e3ac` | `0x0001e3ac` |
| `do_futex` | `0xffffffc00819ee6c` | `0x0019ee6c` |
| `futex_wait_requeue_pi` | `0xffffffc0081a1a00` | `0x001a1a00` |
| `noop_llseek` | `0xffffffc00839885c` | `0x0039885c` |
| `core_sys_select` | `0xffffffc0083b9b88` | `0x003b9b88` |
| `__arm64_sys_pselect6` | `0xffffffc0083ba954` | `0x003ba954` |
| `configfs_read_iter` | `0xffffffc0084658dc` | `0x004658dc` |
| `configfs_bin_write_iter` | `0xffffffc008465e0c` | `0x00465e0c` |
| `skb_copy_datagram_iter` | `0xffffffc008d8cd2c` | `0x00d8cd2c` |
| `tcp_recvmsg` | `0xffffffc008eb343c` | `0x00eb343c` |
| `ashmem_fops` | `0xffffffc0092e4dd0` | `0x012e4dd0` |

### Additional SLUB Caches (`/proc/slabinfo`)

| Cache | `objsize` | `objperslab` | `pagesperslab` |
|---|---:|---:|---:|
| `skbuff_head_cache` | `256` | `32` | `2` |
| `filp` | `320` | `25` | `2` |
| `vm_area_struct` | `200` | `20` | `1` |
| `anon_vma` | `128` | `32` | `1` |
| `kmalloc-1k` | `1024` | `32` | `8` |
| `kmalloc-512` | `512` | `32` | `4` |

### Kernel Config & Cmdline Flags

- `/proc/cmdline` highlights: `nokaslr`, `kpti=off`, `kasan=off`, `kvm-arm.mode=protected`, `cgroup.memory=nokmem,nosocket` (explains why `kmalloc-cg-*` caches are absent in `/proc/slabinfo` even with `CONFIG_MEMCG_KMEM=y`)
- `/proc/version`: `Linux version 6.1.128-android14-11-32532371-abX216BXXU9EYL5 (Android clang 17.0.2, LLD 17.0.2)`
- `/proc/config.gz`: `CONFIG_MEMCG_KMEM=y`, `CONFIG_SLUB=y`, `CONFIG_ARM64_PAGE_SHIFT=12`, `CONFIG_ARM64_VA_BITS=39`, `CONFIG_RANDOMIZE_BASE=y`, `CONFIG_MODVERSIONS=y`, `CONFIG_SECURITY_SELINUX=y`, `CONFIG_FUTEX=y`, `CONFIG_FUTEX_PI=y`, `CONFIG_COMPAT=y`, `CONFIG_ARM64_SVE=y`, `CONFIG_NET=y`, `CONFIG_INET=y`, `CONFIG_ASHMEM=y`, `CONFIG_CONFIGFS_FS=y` (`CONFIG_MODULE_FORCE_LOAD` not set)

### Tracefs & CPU Topology

- `events/kmem/kmem_cache_alloc/id`: `258` (`call_site` off `8`, `ptr` off `16`, `bytes_req` off `24`, `bytes_alloc` off `32`, `gfp_flags` off `40`, `node` off `48`, `accounted` off `52`)
- `events/kmem/*`: `kfree`, `kmalloc`, `kmem_cache_alloc`, `kmem_cache_free`, `mm_alloc_contig_migrate_range_info`, `mm_page_alloc`, `mm_page_alloc_extfrag`, `mm_page_alloc_zone_locked`, `mm_page_free`, `mm_page_free_batched`, `mm_page_pcpu_drain`, `rss_stat`
- CPUs (`online = 0-7`): `cpu0–cpu5` max `1804800` kHz, `cpu6–cpu7` max `2208000` kHz
- `/proc/modules`: `kernelsu 212992 0 - Live 0xffffffc002a5d000 (O)`
- `getenforce`: `Enforcing`
