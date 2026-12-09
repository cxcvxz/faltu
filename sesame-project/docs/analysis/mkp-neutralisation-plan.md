# MediaTek MKP — the gate, the credential budget, and an MKP-safe neutralisation (plan, 2026-11-30)

Level: **L** (attack-critical path — device behaviour, handoff, guard neutralisation). Plan first,
then code, per `AGENTS.md`. Slice 1 and 2 are small and independent; slice 3 is research with no
committed design and is **not** approved by this document.

## What the 2026-11-29 device run proved

On the Realme Neo7 (RMX5060, `6.1.134-android14-11-o-gd252f36df142`), build 980 — the first build
that stages and loads `sgpatch` — two fresh boots completed the whole chain (W1, W1p, W2 → `uid=0`,
W3-0, W3; `sigreturn` route clean on every call), started the handoff's root script as uid 0, and
then **panicked the phone** at `sgpatch`'s first text write, twice, at the same instruction:

```text
Unable to handle kernel unknown 63 at virtual address fedcba9876543210
Internal error: Oops: 000000009600003f [#1] PREEMPT SMP
pc : patch_words+0x64/0xc0 [sgpatch]     <- str x9,[x0,x8], the vmap-alias memcpy
lr : patch_words+0x58/0xc0 [sgpatch]
     init_module+0x138/0xf78 [sgpatch]  <- __arm64_sys_finit_module
```

- ESR `0x9600003f`: DABT, FSC `0x3f` (implementation-defined), `WnR=0` for a store, FAR the same
  firmware sentinel in both boots although the alias and page differed. The kernel's fault path
  cannot attribute it — it is injected below EL1.
- The target was the retail `oplus_secure_guard.ko`'s `.text` page: `oplus_exe_block_ret_handler`
  at `.text+4`, KCFI hash at `.text+0`; the register dump's page matches the retail blob byte for
  byte. Resolve/read/alias all worked; only the store failed.
- The unit loads **MediaTek MKP** (`mkp.ko`, `CONFIG_MTK_MKP=m`, `kvm-arm.mode=protected`).
  Extracted from the official flash package (bytes, not the phone): its policy table, its
  `/chosen` configuration, and the module/DT that make the abort explainable.
- QEMU on the exact Image and the same module passes the same patch — QEMU has no MKP.

## What MKP actually protects (from the device's own module + DT)

- Kernel image: `_stext.._etext` (code) and `_etext..__init_begin` (rodata), read-only in the
  secure monitor (`KERNEL_CODE`, `KERNEL_RODATA`; `NO_UPGRADE_TO_WRITE`).
- Every module (`DRV` policy; the OEM skip list is empty on this unit): `.text`, `.rodata` and
  `.data..ro_after_init` are made **read-only**; **`.data`/`.bss` are only execute-never
  (writable)**.
- The unit's `/chosen` sets `mkp_panic = "on"` (warning policies panic on the 4th violation) and
  enables every built-in policy except `SELINUX_STATE`.

Two consequences matter here:

1. **No kernel VA can write a protected page.** The protection is attached to the physical range
   in EL3, not to the kernel's page tables, so a temporary writable alias (`vmap`, our current
   mechanism) is rejected by hardware and the rejection is a kernel oops → panic. This is a
   platform block, not a failed patch.
2. **Module writable data is not protected.** On the byte-identical guard blob the kretprobe
   objects and the tracepoint pointers live in `.data`/`.bss`; only a few state objects are in
   `.data..ro_after_init`/`.rodata`.

## A second, independent MKP behaviour: the credential watch

MKP keeps a per-pid snapshot of the credential **contents** and refreshes it from the kernel's
`commit_creds`/`override_creds` hooks; it compares at **file open / mmap / bpf**. W2 repoints the
victim's `cred` at `init_cred` without those hooks, so the rooted **victim** mismatches. Policy 4
is `ACTION_WARNING`, `mkp_panic="on"` panics on the **4th** warning. One warning was measured on
the phone, 6 s before the sgpatch panic:

```text
MKP: MKP_ERR: check_cred:831: cred is not matched
do_policy_action_warning for policy:4        (T16799 = the W2-rooted victim)
```

Forked children are clean (their snapshot is recorded with the already-root cred), as are real
credential transitions through `commit_creds`. This is **not SecureGuard** and `sgpatch` does not
fix it.

## Is skipping `sgpatch` acceptable? For the load, yes; for the product, no

Measured on the same unit on 2026-11-26 (build 912, guard armed, MKP on): `ksud late-load` exit 0,
`KernelSU module loaded`, `enforce=1`, `KernelSU ready`; the 11-27 and 11-28 runs found it already
loaded. The handoff shell starts at uid 0 and `ksud` runs from `/data/local/tmp` (the guard's
exempt prefix), so neither the late-load nor the handoff trips the guard. What skipping leaves
broken is the **use** of root: an app-uid `su` is a credential decrease inside a syscall, which
the guard turns into the type-0 report + `SIGKILL` (measured on this exact Image in QEMU). That is
the reason `sgpatch` exists (Scope B), so the gate is a stop-gap, not the answer.

## Goals

1. No build can panic an MKP unit: `sgpatch_load` must not `insmod` there.
2. The chain, handoff and KernelSU late-load keep working on MKP units.
3. The rooted victim consumes **zero** MKP credential warnings after W2 (it currently spends one).
4. A neutralisation that MKP permits, so that root is usable again — design deferred to a
   decision after slice 3's first experiment.

Non-goals: EL3/boot-chain work; changing how MKP itself is configured; anything on the
non-MTK rigs, whose behaviour must stay byte-identical.

## Slice 1 — the gate (small, independent)

**Where:** `src/core/handoff/handoff.sh`, `sgpatch_load()` — one definition, two call sites (the
GhostLock prologue and `handoff_run`, which is also the timer tool's only call site), so a single
check covers every path.

**Design:**

```sh
sg_mkp=''
command grep -q '^mkp ' /proc/modules 2>/dev/null && sg_mkp=mkp
...
if [ -n "$sg_mkp" ]; then
  sg_log "[*] sgpatch: present=$sg_present $sg_tag kmi=$sg_kmi skip=mkp"
  return 0
fi
```

- Placed after the existing guard-present / unlocked / already-loaded / asset checks and before
  `insmod`, so the log still names the guard and the KMI.
- `skip=mkp` is the recorded reason; `sgpatch.force` does **not** override it (the only purpose of
  force is an armed guard on an unlocked unit; here the platform would panic).
- No native change, so `cmp_disasm` is not applicable to this slice.

**Gates:** `make -C src ghostlock` (zero warnings), `make -C src lint-tidy`, host tests; one run on
a non-MKP rig (diting) showing the existing `skip=no-guard` path unchanged; one run on the Neo7
with a gated build showing `skip=mkp` and a completed handoff.

## Slice 2 — keep the rooted victim out of the file hooks (small, independent)

The victim currently performs two post-W2 file operations, both of which MKP watches:

1. `park_child_process_forever()` opens `/proc/self/oom_score_adj` (O_WRONLY) — called by the
   victim at the end of the handoff and in the `'P'` (park) command. This is the measured warning.
2. The `'M'` verification probe opens `/proc/self/comm` to report the task name — used to tell
   which side a leaf write landed; if it runs after the swap, it is a second spend.

**Design:**

- Set `oom_score_adj = -1000` **before** W2 (the victim is about to be rooted; there is no reason
  to defer it), and leave the park path with no file open.
- Replace the `'M'` probe's `/proc/self/comm` open with `prctl(PR_GET_NAME)` — a syscall with no
  file hook and no credential transition — or run the probe in a forked child, whose snapshot
  matches. Prefer `prctl`: fewer moving parts.
- Add a comment at the victim's post-W2 exit asserting the invariant ("no file operations after
  W2; MKP counts them and panics on the 4th"), and a one-line log if a future edit re-introduces
  one (compile-time or test-only, not a syscall in the window).
- Audit the rest of the victim's post-W2 path: `fork`, `setsid`, `write`, `close`, `execl`
  (worker only), `pause` — none hit the three check sites. The worker's script open and the
  worker's `exec` happen in a task whose snapshot is already root; they are clean.

**Gates:** the attack-path set; host tests for the park/probe paths; a device run on the Neo7
showing **zero** `check_cred` lines across the run; non-MTK rigs unchanged.

## Slice 3 — an MKP-safe neutralisation (research; no design committed)

The goal: remove the guard's ability to kill the user's `su` on an MKP unit. Option A (destroy
the covering handle, then patch) is **validated on the POCO testbench**; Option B (data-only)
remains a fallback. Neither is approved as a product change: integrating A is an L-level design
that needs operator approval and a device gate.

**New fact (2026-11-30, second pass): the enforcer is readable.** The ROM's `gz.img` is the MTK GZ
secure container; the MKP service inside it is an unstripped, DWARF-bearing ELF
(`mkp_hvc_handler`, `mkp_set_mapping_ro/rw/nx/x`, `gz_mm_el1s2pgt_map`, `merge_s2el1_pte`,
`emi_kp_set_protection`, handle/ticket authentication, `FIX_START`/`FIX_END`). It applies a
**stage-2 mapping** — plus the EMI KP hardware block for kernel code/rodata — so a writable
stage-1 alias (vmap *or* fixmap) of a protected IPA faults. The earlier fixmap-window idea is
demoted: the fixmap parameters MKP receives serve some other purpose, and a fixmap write to a
protected module page should fault exactly like ours did. The kernel module only sends HVCs; the
service cannot be reproduced in QEMU, but it can be read.

### Option A — unprotect the text via DESTROY_HANDLE (validated on the POCO testbench, 2026-11-30)

The static read answered the transition questions, and a device bench on the POCO (a second MKP
unit we own, MKP active) confirmed the mechanism:

1. **RW upgrades are refused.** `SET_MAPPING_RW` passes the `DRV` policy check (the service's
   built-in DRV char, `0x400001`, has no `NO_UPGRADE_TO_WRITE`) but the GZ stage-2 remap denies
   the upgrade; the service injects the sentinel fault (`x0="mkppanic"`). Measured: `LOOKUP` on
   the kernel's own handle succeeds (`perm=0x5`), the following `RW` panics. `CLEAR_MAPPING`
   (mask `-1`) is refused for any nonzero policy char.
2. **DESTROY_HANDLE is accepted and resets the mapping.** The kernel itself calls
   `mkp_destroy_handle_hvc_call` at module load/free; for `DRV` the `HANDLE_PERMANENT` mask is
   clear and the kernel-created handle's `0x8000` grant flag is clear, so the service accepts it,
   runs `reset_to_s2_mapping_attrs()` (GZ remap to `0x26`: normal memory, RW, NX bits clear), and
   frees the handle. On the POCO a test module read `mkp.ko`'s rbtree through the module
   kallsyms, destroyed the handle covering its own `.text` page, and the same `vmap` write
   `sgpatch` does then succeeded (`before=52824688 after=d2800000`), with no panic, no reboot.
3. **The fixmap is not a separate route, and the kprobe "success" was a false positive.**
   `arch_arm_kprobe()` ignores `aarch64_insn_patch_text()`'s error and
   `copy_to_kernel_nofault()` swallows the stage-2 fault, so a `kprobe_events` registration on
   protected module text reports success while the BRK is never written. The vmap `memcpy` has no
   fixup, which is why it panics.

Mechanism to carry into the product design:

- resolve the guard handler's VA (existing kprobe symbol resolution), compute its IPA;
- find `mkp`, read its `core_kallsyms` (struct module layout from the Image BTF: list@8, name@24,
  core_layout@384, core_kallsyms@712), resolve `mkp_rbtree`;
- walk the rbtree (`rb_node`@0, addr@0x18, size@0x20, handle@0x28) for the node covering the
  handler's page; take the handle;
- call `mkp_destroy_handle_hvc_call(DRV, handle)` through mkp.ko's own wrapper (kprobe-resolved;
  KCFI `0x6da45e1` matches);
- **fail closed** if it does not return 0: the write would panic the phone;
- then patch through the existing vmap alias.

Open for the design/bench: the guard's handle grant flag (if set, destroy returns `-0x4004`
cleanly and the mechanism must abort); whether the handler's page and the handle's range coincide
(the handle covers the contiguous `.text` range; the target is `.text+4`); the stale rbtree node
left behind; whether the guard's `rodata` handle matters (it does not for the text patch).

**Neo7 parity.** The Neo7's `gz-os.elf` has `destroy_handle` (`0x2f802d64`),
`reset_to_s2_mapping_attrs` (`0x2f804474`) and `validate_handle` (`0x2f802740`) at the same
addresses as the POCO's, and its `mkp.ko` has the same wrapper (`0x6e4`, KCFI `0x6da45e1`) and
rbtree layout, so the bench result transfers.

The bench record (console, module source and the service disassembly notes) is kept in the
private repo's MKP evidence; the mechanism above is self-contained.

### Option B — neutralise the guard through its data (fallback)

MKP leaves module `.data`/`.bss` writable. The guard's registration lives there:

- the kretprobe objects (`socket`, `socket_ip6`, `sepolicy_reload`, `cpuinfo`, `setxattr`), and
  the hook arrays and the `p_tp_sys_enter`/`p_tp_sys_exit` pointers;
- a kprobe with a NULL `pre_handler` is inert (the kernel checks the pointer before calling), and
  the tracepoint pointers can be cleared the same way.

Unknowns: the runtime addresses (module-local symbols are in kallsyms with `KALLSYMS_ALL`, or the
module base + the blob's section map can be used — the device's blob is byte-identical); whether
the guard has a second registration path; whether clearing the pointers is sufficient for the
*type-0* pair (the kill and the report) as well as the exec handler; and whether the module's
`.data..ro_after_init` objects (`g_boot_state`, `oplus_security_family`) are consulted on the
paths we need.

**Falsifier:** if the guard re-registers or checks its own pointers, or if the kill path does not
depend on the pointer we clear, option B is insufficient.

### What is *not* on the table

- Issuing the MKP HVCs blindly: the service's handle authentication is now understood — RW
  upgrades are refused by the GZ remap, and DESTROY is accepted only on a handle the kernel
  created, with the grant flag clear. The working path (Option A) uses the kernel's own wrapper
  and handle, never a forged call.
- `rmmod` of the guard: the documented vendor anti-tamper precedent for OPPO/ColorOS.
- Skipping the guard as the shipping answer: it leaves `su` dead.

## Slice 4 — approved: the MKP unprotect stage in sgpatch (L-level)

**Approval:** the operator approved the integration on 2026-11-30 ("You can do it"), after the
POCO bench validated the mechanism. Work on `feat/mkp-neutralisation`.

**Scope.** `tools/secureguard_patch/sgpatch.c` and `src/core/handoff/handoff.sh`.

**Module design.**

- New parameter `mkp_unprotect` (bool, default 1). The existing `symbol`/`force` overrides stay;
  `force` never bypasses the unprotect.
- Before `patch_words()` for each target, `mkp_unprotect_page(addr)`:
  1. `find_module("mkp")` by walking `THIS_MODULE->list` (the KMI `struct module`; no new
     imports). Absent -> return 0 (non-MKP units unchanged).
  2. Resolve `mkp_rbtree` from `mkp->core_kallsyms` (`KALLSYMS_ALL`). Not found -> fail closed.
  3. IPA = `page_to_phys(vmalloc_to_page(addr)) + offset_in_page(addr)`; walk the rbtree
     (`rb_node@0`, `addr@0x18`, `size@0x20`, `handle@0x28`) for the covering node. Not found ->
     fail closed.
  4. Resolve `mkp_destroy_handle_hvc_call` by kprobe (prototype matches; KCFI `0x6da45e1`) and
     call it with `(1 /* DRV */, handle)`.
  5. Return its result. Any non-zero -> the target is **not** patched (fail closed) and the
     failure is logged; the load still fails if nothing was patched.
- The offsets are the MTK 6.1 (`android14-6.1`) service's, so the MKP path and the
  `mkp_unprotect` parameter are compiled **only for `LINUX_VERSION_CODE` 6.1.x**. The 5.10/6.6
  assets omit the parameter, so the loader's capability gate skips them on an MKP unit; on their
  (Qualcomm) units the path was absent anyway. This keeps the unprotect from ever running against
  a different service layout.

**Loader design (`handoff.sh`).** The `skip=mkp` gate becomes capability-gated: compute `$sg_ko`
and its existence first, then `command grep -a -q 'parm=mkp_unprotect' "$sg_ko"`. On an MKP unit
with an asset that lacks the parameter, skip as today (`skip=mkp-no-unprotect`); with it, proceed
and log `mkp=unprotect`. `sgpatch.force` keeps its meaning and does not override a missing
capability.

**Gates.**

- `sh tools/secureguard_patch/build-assets.sh` (all three KMIs); the 6.1
  `.gnu.linkonce.this_module` size check against the retail guard; zero warnings.
- `make -C src ghostlock`, `make -C src lint-tidy`, `make -C src native-host-tests`.
- POCO end-to-end on an MKP unit: the built 6.1 asset with `symbol=<a late-loaded module
  function> force=1` -> unprotect + patch completes; `rmmod` restores; no panic.
- Non-MKP smoke: diting 5.10.236 and the 6.6.66 unit -> the guard path unchanged; the capability
  gate does not skip when `mkp` is absent.
- The reporter's Neo7: the real gate; the run's log must show `mkp=unprotect`, `destroy ret=0`,
  `patched=`, and a surviving app-uid `su`.
- **Bench result (2026-11-30): the POCO end-to-end passed.** With the 6.1 asset and
  `symbol=put_perm_data force=1`, the handle was destroyed over the target page and the patch
  applied (`readback=d2800000 d65f03c0`); `rmmod` restored it; no panic. The staged 6.1 asset
  (built from the 6.1.134 config) repeated this on a fresh mali target. A second load against
  the already-destroyed `put_perm_data` page failed closed (`destroy returned -1`, nothing
  written) — the stale rbtree node behaves as designed. Capability probe on the device shell:
  0 for the new 6.1 asset, 1 for the old.
- **Multi-KMI build (2026-11-30):** all three assets build and their
  `.gnu.linkonce.this_module` sizes match the retail guards (5.10 `0x400`, 6.1 `0x440`, 6.6
  `0x600`). The KMI gate compiled the unprotect only for 6.1.x: `parm=mkp_unprotect` is present
  in the 6.1 asset and absent from the 5.10/6.6 assets, so the loader's capability probe skips
  those on an MKP unit.
- **App build (2026-11-30):** `:app:assembleDebug` succeeded — versionCode 982,
  `Sesame-v1.2(982)-arm64-v8a-debug.apk` (sha256 `b5e88428…`), published to the NAS under
  `ghostlock-builds/2026-11-30-mkp-unprotect/` with a BUILD.txt.
- **Non-MKP smoke (OnePlus 13T, 6.6.66, guard armed) — passed 2026-11-30.** The rebuilt 6.6
  asset (no capability marker) and the old asset each loaded against the live
  `oplus_secure_guard_new` and patched the same three handlers at the same addresses with the
  same readback (`d2800000 d65f03c0`); `su` was root, `rmmod` restored all three, no panic.
  The loader's gate on this unit: `mkp` absent, both assets' capability probe 1, so the
  non-MKP branch proceeds — the new asset is not skipped and behaves exactly like the old.

**Risks.**

- The guard's handle may refuse the destroy (grant flag set / policy difference): fail closed;
  `su` stays killed and Option B is the fallback.
- The destroy leaves `mkp.ko`'s rbtree node stale; the unload's MKP calls fail best-effort.
- The reset maps the whole handle range to the default (RWX); the guard's text stays executable.
- Rollout: an asset without the parameter keeps the old skip; with it on a non-MKP unit the
  absent-`mkp` branch is a no-op.

## Order, ownership, and what "done" means

1. Slice 1 and 2 remain the safe fallback; Slice 4 supersedes the `skip=mkp` stop-gap for assets
   that carry the unprotect.
2. Slice 3's question is settled (Option A validated on the POCO, same service/module on the
   Neo7); Slice 4 is the approved implementation of Option A.
3. Done for the stop-gap: a gated build that completes the chain, logs `skip=mkp` (asset without
   the capability) or `mkp=unprotect`, keeps the victim out of the file hooks, and never panics.
4. Done for the neutralisation: an MKP unit on which the user's `su` survives, with the guard's
   text patched through the destroy path and a device record that shows the unpatched control
   still kills.

## Risks

- **A wrong slice-3 device probe costs a panic and a reboot**, and must not be attempted on a
  unit whose data is not backed up; the static read exists to make any such probe unnecessary or
  one-shot.
- **The gate hides a capability loss**: a build with `skip=mkp` gives root that the user cannot
  use; the release note for any build that contains it must say so.
- **The credential budget is a hard panic, not a retry**: any new post-W2 file operation anywhere
  in the native or the script is a regression of slice 2 and needs the same treatment.

## Decisions (2026-11-30)

1. The next build carries Slice 4 (the unprotect) plus Slice 2; the pure `skip=mkp` stop-gap
   remains for assets without the capability and as the fallback if the reporter's handle refuses
   the destroy.
2. The static read and the POCO bench are done; the device A/B is the POCO end-to-end (this
   worktree) plus the reporter's Neo7.
3. Option B stays the fallback; MTK-only scope for the unprotect is acceptable — the non-MTK rigs
   keep the text patch and the `mkp`-absent branch is a no-op.
