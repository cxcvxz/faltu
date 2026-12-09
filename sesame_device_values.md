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
| `init_task` | `34338432` | `0x20bfb40` |
| `init_cred` | `34413352` | `0x20d1f28` |
| `empty_zero_page` | `36311040` | `0x22a1000` |
| `root_task_group` | `36347264` | `0x22a9d80` |
| `selinux_enforcing` | `37216120` | `0x237de78` |
| `selinux_blob_sizes` | `23337928` | `0x1641bc8` |
| `security_hook_heads` | `23336120` | `0x16414b8` |
| `slide_nfulnl_logger` | `34286024` | `0x20b29c8` |
| `slide_loggers_0_1` | `34285848` | `0x20b2918` |
| `slide_boot_id` | `38144608` | `0x2460660` |
