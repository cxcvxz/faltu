# EYL5 (`6.1.128-android14-11-32532371-abX216BXXU9EYL5`) Samsung KDP/RKP/DEFEX KSU Builds

- `kernelsu-v3.3.2/`: `tiann/KernelSU` v3.3.2 (`KSU_VERSION=33200`), built in `ghcr.io/ylarod/ddk-min:android14-6.1-20260313` with exact EYL5 `vermagic`, `check_symbol` exit 0 vs EYL5 `vmlinux.elf`.
- `kernelsu-next-v3.4.2/`: `KernelSU-Next` v3.4.2 (`33355`), embedding stripped `gta9p-ksu/kernelsu.ko` (Samsung DEFEX).
- `bakasu-v1.0.0/`: `Baka-SU` v1.0.0 (`30700` / `CONFIG_KSU_TRACEPOINT_HOOK=y`), built in `ghcr.io/ylarod/ddk-min:android14-6.1-20260313` with exact EYL5 `vermagic`, `check_symbol` exit 0 vs EYL5 `vmlinux.elf`.

See `SHA256SUMS.txt` for checksums.
