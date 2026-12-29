# `SM-X216B` (`gta9p` / `X216BXXU9EYL5`) — Organized Artifacts

- **`firmware_bl/`** — Extracted from `BL_X216BXXU9EYL5_X216BXXU9EYL5_MQB104313032_REV00_user_low_ship_MULTI_CERT.tar.md5`:
  - `xbl.elf`, `xbl_config.elf`, `abl.elf`, `LinuxLoader.efi`, `uefiplat.cfg` (`KernelBaseAddr = 0xA0000000`, `PHYS_OFFSET = 0x80000000`)
- **`kernel/`** — Extracted from `boot.img` and live `kdump`:
  - `kernel` (raw ARM64 Image, `text_offset = 0x0`), `vmlinux.elf` (with `kallsyms`), `vmlinux.btf`, `vmlinux.h`, `config.txt`, `ramdisk.img`
  - `build_id.txt`, `proc_version.txt`, `kallsyms.txt` (live device dump; `stock.config` and `vmlinux.btf` sha256 match `config.txt` and `vmlinux.btf` identically)
- **`profiles/`** — Verified device profiles:
  - `offsets_v3.conf` (schema v3 profile, validated)
  - `offsets.json`, `sesame_offsets.conf`, `sesame_offsets.json`
- **`binaries/`** — Rebuilt target binaries:
  - `cve-2026-43499-app.so`, `cve-2026-43499-root`, `cve-2026-43499`
  - `android14-6.1_kernelsu-gta9p-X216BXXU9EYL5.ko` (`vermagic: 6.1.128-android14-11-32532371-abX216BXXU9EYL5`, `CONFIG_KSU_SAMSUNG_DEFEX=y`, empty `__versions`)
  - `ksud-gta9p-X216BXXU9EYL5` (embeds the `.ko` above; push to `/data/local/tmp/ksud-s25u-kdp`)
- **`docs/`** — Verification & diagnostic reports:
  - `sesame_device_values.md` (offline BTF/ELF values + live `adb shell su` verification)
  - `diagnostic_report.md` (static analysis + live `/proc/iomem`, `/proc/kallsyms`, `/proc/slabinfo`)

## Verified Target Summary (`SM-X216B` / `X216BXXU9EYL5`)
- **Build ID**: `BP2A.250605.031.A3.X216BXXU9EYL5`
- **Kernel release**: `6.1.128-android14-11-32532371-abX216BXXU9EYL5` (`aarch64`, `gta9p`, `#1 SMP PREEMPT`)
- **Toolchain**: `Android (10087095, +pgo, +bolt, +lto, -mlgo, based on r487747c) clang version 17.0.2, LLD 17.0.2`
- **Physical layout**: `MEMSTART_ADDR = 0x80000000`, `KERNEL_PHYS_LOAD = 0xa0000000`
- **Config**: `CONFIG_ARM64_VA_BITS=39`, `CONFIG_ARM64_PAGE_SHIFT=12`, `CONFIG_MEMCG_KMEM=y`, `CONFIG_SLUB=y`, `CONFIG_LTO_NONE=y`, `CONFIG_MODVERSIONS=y`, `CONFIG_TRIM_UNUSED_KSYMS=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_DEBUG_INFO_BTF_MODULES=y`, `CONFIG_SECURITY_SELINUX=y`
- **Hook / Samsung security flags**: `CONFIG_TRACEPOINTS=y`, `CONFIG_KPROBES=y`, `CONFIG_KRETPROBES=y`, `CONFIG_HAVE_REGS_AND_STACK_ACCESS_API=y`, `CONFIG_SECURITY_DEFEX=y`, `CONFIG_SECURITY_DEFEX_USER=y`, `CONFIG_SECURITY_DEFEX_IMR_V2=y` (no `CONFIG_FPROBE`, `DYNAMIC_FTRACE`, `KDP`, or `RKP`; `defex_*` present in `kallsyms.txt`, zero `kdp_`/`rkp_` symbols)
- **SLUB (`objsize`)**: `posix_timers_cache = 264`, `task_struct = 4800`, `cred_jar = 192`, `mm_struct = 1024`, `kmalloc-2k = 2048`
- **Tracefs**: `events/kmem/kmem_cache_alloc/id = 258`
- **DEFEX-only KSU builds**: `/workspaces/faltu/eyl5-ksu-builds/` (`kernelsu-v3.3.2`, `kernelsu-next-v3.4.2`, `bakasu-v1.0.0`, all verified against `kallsyms.txt` with `0` missing symbols)

## KSU Runtime, Hardening & Anchor Safety Notes (`X216BXXU9EYL5`)
- **Static usermodehelper disabled**: `CONFIG_STATIC_USERMODEHELPER=y` with `CONFIG_STATIC_USERMODEHELPER_PATH=""` disables kernel-spawned `call_usermodehelper()`. Late-load `ksud` handoff must execute from userspace (via permissive window + `/system/bin/logcat` or `/system/bin/lmkd` bind mount).
- **Live kprobe inspection**: `CONFIG_DEBUG_FS=y` and `CONFIG_DEBUG_FS_ALLOW_ALL=y` allow mounting `debugfs` after root to verify active hooks via `/sys/kernel/debug/kprobes/list`.
- **Heap & runtime hardening**: `CONFIG_SLAB_FREELIST_RANDOM=y`, `CONFIG_SLAB_FREELIST_HARDENED=y`, `CONFIG_SLAB_MERGE_DEFAULT` disabled, `CONFIG_INIT_STACK_ALL_ZERO=y`, `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`, `CONFIG_UBSAN_TRAP=y` (`UBSAN_BOUNDS=y`), `CONFIG_KFENCE=y`, `CONFIG_KASAN_HW_TAGS=y` (inactive on non-MTE Snapdragon 695).
- **Samsung security**: Only `CONFIG_SECURITY_DEFEX=y`, `CONFIG_SECURITY_DEFEX_USER=y`, and `CONFIG_SECURITY_DEFEX_IMR_V2=y` are enabled — no `KDP`, `RKP`, `UH`, `PROCA`, or `FIVE`.
- **Safe anchors**: `__dump_skip.zeroes` (used by `6.1.128-android14-11-32532371-abX216BXXU9EYL5.conf`), `bm_pmd`, and `serial8250_ports` are safe.
- **Unsafe anchor**: `s3c24xx_serial_ports` is **red/dangerous** because `stock.config` enables `CONFIG_SERIAL_SAMSUNG=y` (`CONFIG_SERIAL_SAMSUNG_UARTS=4`), so the Samsung serial driver array may be live in memory. Never pick a plan using `s3c24xx_serial_ports` when a safe anchor exists.
