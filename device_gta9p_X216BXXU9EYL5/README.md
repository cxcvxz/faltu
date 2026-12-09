# `SM-X216B` (`gta9p` / `X216BXXU9EYL5`) — Organized Artifacts

- **`firmware_bl/`** — Extracted from `BL_X216BXXU9EYL5_X216BXXU9EYL5_MQB104313032_REV00_user_low_ship_MULTI_CERT.tar.md5`:
  - `xbl.elf`, `xbl_config.elf`, `abl.elf`, `LinuxLoader.efi`, `uefiplat.cfg` (`KernelBaseAddr = 0xA0000000`, `PHYS_OFFSET = 0x80000000`)
- **`kernel/`** — Extracted from `boot.img`:
  - `kernel` (raw ARM64 Image, `text_offset = 0x0`), `vmlinux.elf` (with `kallsyms`), `vmlinux.btf`, `vmlinux.h`, `config.txt`, `ramdisk.img`
- **`profiles/`** — Verified device profiles:
  - `offsets_v3.conf` (schema v3 profile, validated)
  - `offsets.json`, `sesame_offsets.conf`, `sesame_offsets.json`
- **`binaries/`** — Rebuilt target binaries:
  - `cve-2026-43499-app.so`, `cve-2026-43499-root`, `cve-2026-43499`
  - `android14-6.1_kernelsu-gta9p-X216BXXU9EYL5.ko` (`vermagic: 6.1.128-android14-11-32532371-abX216BXXU9EYL5`, `CONFIG_KSU_SAMSUNG_DEFEX=y`, empty `__versions`)
  - `ksud-gta9p-X216BXXU9EYL5` (embeds the `.ko` above; push to `/data/local/tmp/ksud-s25u-kdp`)
- **`docs/`** — Verification & diagnostic reports:
  - `sesame_device_values.md`, `diagnostic_report.md`
