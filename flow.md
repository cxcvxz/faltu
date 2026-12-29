Your umh-kdp.log shows samtimer ran ksud late-load directly from /data/local/tmp/samtimer/ksud and immediately swept credentials. Here is what was missing or out of order for Samsung:

Step A: Prepare /data/adb & Install ksud to its Permanent Path

ksud expects its working directory and binary at /data/adb/—not /data/local/tmp/. If it stays in /data/local/tmp/, post-exploit SELinux rules and su_compat redirects break.
bash
# 1. Create the standard KernelSU directory structure
mkdir -p /data/adb/ksu/bin /data/adb/modules

# 2. Move/copy ksud to its expected permanent path
cp /data/local/tmp/samtimer/ksud /data/adb/ksud
chmod **0755** /data/adb/ksud
chown 0:0 /data/adb/ksud

# 3. Fix SELinux contexts on /data/adb so system/ksu domains can read/exec them later
chcon -R u:object_r:adb_data_file:s0 /data/adb
Use code with caution.

Step B: Insert kernelsu.ko & Initialize late-load

Load the **LKM** and immediately run late-load from /data/adb/ksud (while SELinux is still Permissive so ksud can inject live SELinux policy rules into the kernel):
bash
# 1. Load the LKM (if not already loaded via finit_module)
insmod /data/local/tmp/samtimer/kernelsu.ko

# 2. Run late-load from /data/adb/ksud
/data/adb/ksud late-load --kmi android14-6.1 --allow-shell --package-name me.weishu.kernelsu
Use code with caution.
What late-load must do here:
- Inject live SELinux rules (allow su ..., allow ksu ..., and rules allowing untrusted_app / shell to transition or connect to su).
- Crown me.weishu.kernelsu as the Manager **UID** in the kernel's allowlist / manager slot.
- Create /data/adb/ksu/bin/su and /data/adb/ksu/bin/ksud.

Step C: Explicitly Verify su_compat & boot-completed

In late-load mode, normal Android init triggers (post-fs-data, services, boot-completed) already happened before KernelSU existed. You must trigger them manually or verify su_compat is active:
bash
# 1. Ensure su_compat is actively enabled in the kernel driver
/data/adb/ksud feature set su_compat 1

# 2. Trigger late userspace stages if needed
/data/adb/ksud boot-completed
Use code with caution.

Step D: Handle Samsung **DEFEX** / **RKP** (Crucial on Samsung)

Samsung kernels enforce **DEFEX** (Device Exploit Protection), which kills or blocks any process spawned from /data/adb/ or escalating from untrusted_app (me.weishu.kernelsu) to uid=0—even if SELinux allows it.
- Your **LKM** (kernelsu.ko) or exploit payload must bypass Samsung **DEFEX** checks on execve / commit_creds (for example, marking the ksu / su task flags or patching defex_syscall_ente
## How Major Samsung Temp-Root Projects Solve It


| Project / Lineage | Exploit Chain | Samsung **KSU** Solution | Manager & Handoff Strategy |
| --- | --- | --- | --- |
| Root My Galaxy & Root-My-Galaxy-Next | **CVE**-**2026**-**98260**, **CVE**-**2026**-**43284** (DirtyFrag), **CVE**-**2026**-**43499** | Maintains the canonical KernelSU-v3.2.5-samsung-kdp-rkp-defex.patch (also ported to **KSU** 3.3.0, **KSU**-Next 3.4.2, and BakaSU/ReSukiSU). | Stages via .ksud-stage and su_daemon.c, pairs exact per-firmware ksud/kernelsu.ko, and uses ksud soft-reboot to initialize modules without dropping the kernel. |
| SamTimer & Time-My-Galaxy | **CVE**-**2026**-**98260** (timerfd **UAF**) + DirtyFrag fallback via Shizuku (uid=**2000**) | Leaks child cred via kmem trace, clears **DEFEX** creds_hash, writes selinux_state at offset -7 (preserving the initialized byte so property writes don't break), then runs call_usermodehelper -> ksud late-load. | Time-My-Galaxy adds a *Repair manager* action that pins the hash-checked Manager **APK** for the selected provider (me.weishu.kernelsu vs com.rifsxd.ksunext) without touching /data/adb. |
| Sesame (GhostLock r12) | **CVE**-**2026**-**43499** (GhostLock) + **CVE**-**2026**-**43284** (DirtyFrag required on Samsung) + **CVE**-**2026**-**98260** | Automatically detects DirtyFrag on Samsung and falls back if needed. Strictly enforces post-root SELinux policycap repair (load_policy)—if repair fails, it flags *Reboot recommended* because networking breaks. | Requires a Samsung-specific late-load manager/ksud (verified with BakaSU/ReSukiSU and KernelSU-Next 3.4.2) and explicitly warns that standard managers fail on Samsung. |
| GhostLock-Samsung-**S25** | GhostLock (Write 1: selinux_enforcing=0, Write 2: task->cred=init_cred) | Uses a Samsung **KDP**-safe ReSukiSU module, an external GhostLock root daemon, and an in-memory /system/bin/su overlay. | Runs ksud late-load -> su -c load_policy (fixes SELinux policycap) -> dynamic manager registration with a patched Manager **APK**. |

## How Major Samsung Temp-Root Projects Solve ItExport to Sheets

## Critical Engineering Tricks Discovered Across These Projects

If you are building or debugging your own Samsung late-load chain, these are the non-obvious fixes that separate a working root from Failed to grant root!:
## Never zero all 8 bytes of selinux_state at offset 0. As documented in SamTimer, writing 8 zero bytes at offset 0 wipes the initialized flag, which breaks Android property writes and networking. The write must land at -7 so initialized survives.
## Preventing hard-reboots on ksud soft-reboot. In RiosWesley's SamTimer fork, the parked exploit process holds a stale timerqueue_node in posix_cputimers. When you run ksud soft-reboot (needed to make Zygisk/LSPosed and overlay modules work), init reaps the process and cleanup_posix_cputimers() triggers a kernel panic. The fix is to null the three CPU-clock timerqueue_heads in signal_struct via pipe physrw and detach the holder (setsid) before parking.
## Exact ksud + kernelsu.ko + Manager APK pairing. Every working Samsung project—Root-My-Galaxy-Payloads, Time-My-Galaxy, and Sesame—treats ksud, kernelsu.ko, and the Manager APK as a locked trio. Mixing a locally compiled debug LKM (32767) with a release-signed Manager APK (v3.2.5) or an unpatched ksud causes the exact symptom you saw (Working <LKM> [Jailbreak mode], Superuser: 1, Failed to grant root!).r / task_defex_enforce).
- Without a **DEFEX** bypass in the **LKM**, adb shell (uid=**2000**) might get su, while normal Android apps (untrusted_app like KernelSU Manager) get blocked with Failed to grant root!, Here’s a clear research summary of how the major Samsung temporary-root / KernelSU late-load projects handle **clean late-loading** and **on-device patching** of the module/manager.

### 1. Core Pattern Used by Almost Every Major Repo

All serious projects treat these three things as a **locked trio**:

| Component | Role | Critical rule |
|-----------|------|---------------|
| `kernelsu.ko` (LKM) | The actual kernel module | Must be built with Samsung KDP/RKP/DEFEX patches |
| `ksud` | The late-load binary | Embeds the matching `.ko` or loads a pre-patched one |
| Manager APK | UI + grant control | Exact versionCode + package name that the LKM expects |

Mixing versions (e.g. debug **LKM** **32767** + release Manager 3.2.5) is the #1 cause of “Working <**LKM**> [Jailbreak mode]” + “Failed to grant root!”.

### 2. How They Do Clean Late-Load (App / On-Device)

#### A. Root My Galaxy / Root-My-Galaxy-Next / Root-My-Galaxy-Payloads
- App downloads a **per-firmware signed payload** (keyed on **PDA** / build string).
- Stages `ksud-*` (the binary that already embeds the correct Samsung-patched `.ko`).
- Runs:
  ```bash
  ksud late-load --allow-shell --package-name me.weishu.kernelsu   # or com.rifsxd.ksunext
  ```
- Important detail: they stage the daemon **before** any SELinux/**UID** transition so the copy doesn’t inherit the wrong context.
- Many builds also force `--allow-shell` so uid **2000** (shell) can use `su`.

#### B. SamTimer / Time-My-Galaxy (RiosWesley, yoro1836, MocLG forks)
- Runs entirely through **Shizuku** (uid **2000**).
- Downloads / stages a pre-built `ksud-*-kdp` that already contains the Samsung-patched module.
- Calls `ksud late-load` with the exact manager package.
- Has a **“Repair manager”** button that pins the hash-checked matching Manager **APK** without touching `/data/adb`.
- Optional soft-reboot after load so modules/Zygisk actually start.

#### C. gta9p-ksu (your current chain – cxcvxz)
- Different approach: does **on-device runtime patching**.
- Dumps live `/proc/kallsyms`.
- Runs `patch-module.py` on the device to resolve undefined symbols + clear `__versions`.
- Then `insmod` the patched `.ko` and later calls the manager with the correct app ID.
- This is one of the few projects that still does live symbol patching instead of shipping a fully pre-relocated module.

#### D. Sesame / GhostLock / GhostSam style
- Exploit gets uid 0 → stages `.ksud-stage` → runs `ksud late-load`.
- Explicitly creates the stage file **before** the rename (many people hit **ENOENT** and think it is **DEFEX**).
- Some variants bind-mount `ksud` over a system binary so **DEFEX** path checks stay happy.
- After late-load they often force `ksud soft-reboot` or manually trigger `boot-completed`.

### 3. On-Device Patching Strategies

| Project | Patching style | Where it runs |
|---------|----------------|---------------|
| **gta9p-ksu** | Live kallsyms → `patch-module.py` → resolve UNDEF symbols + clear CRC | On-device (Termux) |
| **Root My Galaxy family** | Pre-built, pre-relocated, no-patch-text modules | Server / CI → download |
| **SamTimer / Time-My-Galaxy** | Pre-built KDP/RKP/DEFEX modules embedded in `ksud` | Download once |
| **KernelSU-Next samsung-lateload branch** | Kernel shims + userspace `stage_daemon()` before domain switch | Built into ksud |
| **Official KernelSU late-load** | Detects KMI, loads embedded asset, runs late-load scripts | `ksud late-load` |

The trend in **2026** is **away from live text patching** on Samsung (**EL2** / **RKP** often rejects it) and toward fully pre-relocated “no-patch-text” modules that only need `insmod` or `ksud late-load`.

### 4. Clean Order That Actually Works (Consensus Across Repos)

## Exploit → temporary uid 0 + SELinux Permissive
## Create `/data/adb` structure + copy `ksud` to permanent path **with correct SELinux label**
## Stage daemon **before** any domain/UID change
4. `ksud late-load --kmi <correct> --allow-shell --package-name <exact manager>`
5. (Optional) `ksud feature set su_compat 1` + `ksud boot-completed`
## Restore SELinux Enforcing
## Open the **exact matching Manager** and grant apps

### 5. Practical Take-away for Your gta9p Setup

Your current chain already does the hardest part (live kallsyms patching). The missing pieces that the other major apps solve cleanly are:

- Moving `ksud` to `/data/adb/ksud` with proper context
- Calling late-load with the exact package name the **LKM** was built for
- Using a Manager whose versionCode matches the **LKM** (KernelSU-Next 3.4.2 / **33355** in your case)
- Ensuring the stage file exists before `ksud` tries to rename it

Would you like me to turn the consensus clean flow into an updated `agent.md` checklist that specifically adapts the gta9p-ksu scripts + the best practices from Root-My-Galaxy / SamTimer / Sesame?Here’s a clean, actionable **agent.md-style guide** tailored to the **Sesame / Samsung late-load workflow**. It adapts the steps you listed, incorporates the critical Samsung-specific fixes (**DEFEX**, SELinux state, exact binary pairing, etc.), and turns them into a verifiable checklist you can follow or hand to an agent.

```markdown
# Sesame / Samsung KernelSU Late-Load Agent Guide
## Goal
Turn a successful **LKM** load (“Working <**LKM**> [Jailbreak mode]”) into a fully functional root that can grant Superuser to normal apps (especially the Manager) without “Failed to grant root!”.

Target environment:
- Samsung device with locked bootloader
- Temporary root via **CVE** (e.g. **2026**-**98260** / DirtyFrag / GhostLock)
- KernelSU / KernelSU-Next / BakaSU / ReSukiSU **LKM** loaded after boot
- SELinux starts Permissive during exploit, must end Enforcing

---

## Critical Pre-conditions (Always Check First)

- [ ] Exact trio is paired:
  - `kernelsu.ko` (or equivalent) built with Samsung **DEFEX** / **RKP** / **KDP** patches
  - `ksud` binary that matches the **LKM** version
  - Manager **APK** that matches the same version (e.g. KernelSU-Next 3.4.2 = **33355**, or the exact build the **LKM** expects)
- [ ] Never mix a debug **LKM** (e.g. **32767**) with a release Manager (v3.2.5) or vice-versa.
- [ ] Exploit left SELinux **Permissive** and a working root shell (uid=0) is available.
- [ ] `/proc/modules` shows the KernelSU module loaded.

---

## Step A — Prepare Permanent Paths & ksud

ksud **must** live under `/data/adb/`, not `/data/local/tmp/`.

```bash
# 1. Create standard structure
mkdir -p /data/adb/ksu/bin /data/adb/modules

# 2. Place ksud in the expected location
cp /data/local/tmp/samtimer/ksud /data/adb/ksud   # or wherever your payload put it
chmod **0755** /data/adb/ksud
chown 0:0 /data/adb/ksud

# 3. Fix SELinux labels so later domains can use it
chcon -R u:object_r:adb_data_file:s0 /data/adb
```

**Verify**
```bash
ls -Z /data/adb/ksud
# should show u:object_r:adb_data_file:s0
```

---

## Step B — Load LKM + Run late-load (while still Permissive)

```bash
# 1. Load the module if not already present
insmod /data/local/tmp/samtimer/kernelsu.ko   # or your patched .ko path

# 2. Run late-load from the permanent ksud
/data/adb/ksud late-load \
  --kmi android14-6.1 \
  --allow-shell \
  --package-name com.rifsxd.ksunext     # or me.weishu.kernelsu / the exact package you use
```

**What late-load must achieve**
- Inject live SELinux rules (su, ksu, untrusted_app → su transitions)
- Register the Manager **UID** in the kernel allowlist / manager slot
- Create `/data/adb/ksu/bin/su` and related helpers

**Verify**
```bash
ls /data/adb/ksu/bin/
# su and ksud should exist
```

---

## Step C — Activate su_compat & Finish Userspace Stages

Because the device already booted before KernelSU existed:

```bash
# Enable su_compat
/data/adb/ksud feature set su_compat 1

# Trigger late stages
/data/adb/ksud boot-completed
```

**Verify**
```bash
/data/adb/ksud feature get su_compat
# should report enabled / 1
```

---

## Step D — Samsung DEFEX / RKP / KDP Handling (Most Common Failure Point)

Samsung’s **DEFEX** will kill or block the transition from the Manager (untrusted_app) to uid=0 even when SELinux allows it.

Required:
- The **LKM** itself must contain the Samsung **DEFEX** / **RKP** bypass (task flags, commit_creds, defex_syscall_enter, etc.).
- Pure stock KernelSU **LKM** will show “Working” but still produce “Failed to grant root!” for normal apps.

If your **LKM** does **not** have the Samsung patches, stop and obtain the correct one (Root-My-Galaxy / Time-My-Galaxy / Sesame style Samsung-kdp-rkp-defex patched build).

---

## SELinux State Write Rule (Do Not Break Networking)

When the exploit or ksud writes `selinux_state`:

- **Never** write 8 zero bytes at offset 0 (this clears the `initialized` flag → property service and networking break).
- Correct pattern (as used by SamTimer / Sesame): write at offset **-7** so the initialized byte survives.

---

## Soft-Reboot Safety (Modules / Zygisk / LSPosed)

If you need `ksud soft-reboot`:

## Before parking the exploit process, null the three CPU-clock timerqueue_heads in `signal_struct` (via pipe physrw or equivalent).
## Detach the holder with `setsid`.
## Only then run soft-reboot.

Otherwise `cleanup_posix_cputimers()` panics when init reaps the parked process.

---

## Final Verification Checklist

Run these in order after the steps above:

```bash
# 1. Module still loaded
grep kernelsu /proc/modules

# 2. SELinux back to Enforcing
getenforce          # must be Enforcing

# 3. su works from shell
su -c id            # uid=0(root) context=u:r:ksu:s0 (or equivalent)

# 4. Manager can obtain root
# Open the exact Manager APK that matches the LKM
# Superuser tab → toggle the Manager itself or Termux ON
# Then from Termux:
su -c id
```

If the Manager still shows “Failed to grant root!”:
- Confirm Manager package name matches what was passed to `late-load --package-name`
- Confirm Manager versionCode matches the **LKM**
- Re-run `late-load` once more while still Permissive
- Check `dmesg | grep -i defex` / `ksu` for denials

---

## One-Line Status Summary for Agents

```
**LKM** loaded → ksud moved to /data/adb/ksud → late-load (Permissive) → su_compat 1 + boot-completed → **DEFEX**-patched **LKM** + matching Manager → SELinux Enforcing → grant works
```

Any deviation from the above order or missing Samsung-specific patches is the usual reason “Working <**LKM**> [Jailbreak mode]” still produces “Failed to grant root!”.
```

### Is this the correct flow?
Yes. The sequence you outlined (A → B → C → D) is the correct high-level flow used by the working Samsung projects (Sesame, Time-My-Galaxy, Root-My-Galaxy, etc.). The agent guide above just makes each step explicit, adds the verification commands, and highlights the non-obvious Samsung gotchas (**DEFEX**, SELinux `initialized` flag, exact binary pairing, soft-reboot panic).

You can copy the markdown into an `agent.md` (or `sesame-workflow.md`) and use it as a checklist or as instructions for an automated agent. If you want a shorter “runbook” version or a version that also includes the exact gta9p-ksu.sh integration points, tell me and I’ll produce that next.