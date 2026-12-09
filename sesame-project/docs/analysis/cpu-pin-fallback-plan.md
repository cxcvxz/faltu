# The CPU-pin fallback (both carriers)

Status: **part 1 implemented and device-gated** (2026-11-19, the AArch32 helper); **part 2
implemented 2026-11-28** (the native 64-bit race, build 973); **part 3 implemented 2026-11-28**
(the shared `support/cpu_pin.h` core with `cpu_affinity.hpp` as its C++ wrapper).

**Why, shared.** The vendor's WALT `core_ctl` keeps only `min_cpus` of a cluster in
`cpu_active_mask` and rotates which. A pin to a paused CPU returns `EINVAL` (the reachable one is
`sched_setaffinity`'s empty `cpumask_any_and_distribute`), and a pin that succeeded can later be
**silently rewritten**: a thread pinned to a deactivated CPU is migrated with no signal and no
error (`external/port/cpu-pair-2026-11-23/pin-migration-cpu7.txt`,
`cluster-drop-gold.txt`). On the diting, CPU 7 (the picker's first choice) is unavailable ~99 % of
idle time. A verified pin therefore guarantees the CPU only at the instant it is checked.

## Part 1 — the AArch32 compat helper (implemented)

**Why.** The 6.1.134 Realme Neo7 report on the r10 build (versionCode 756, 2026-11-17) shows every
compat run ending at the pre-dance CPU pair handshake:
`status=1 step=34 err=22 route=0 calls=0`, with the consumer's preferred CPU refused and the
retry reporting `target=-1`. This is not a same-CPU dance (the handshake correctly refused); the
resolver had no alternative.

**Root cause.** Two defects in `src/core/compat/carrier_engine.cpp`'s fallback:

1. Its candidate universe was the calling thread's `sched_getaffinity` mask. The 32-bit helper is
   `fork()`ed from the native main thread after `pin_to_core(main_cpu)`, so the helper's threads
   inherit a single-CPU mask even when the cgroup's cpuset still permits others. Once the
   preferred consumer CPU was refused, the fallback's world was that one CPU minus the waiter's,
   i.e. empty.
2. Its usability test was `sched_setaffinity() == 0`, while `pin_cpu()` requires the readback to
   be exactly the requested CPU. A vendor affinity override (setaffinity returns success, the
   readback differs) makes those disagree, so the fallback could return the CPU `pin_cpu` had
   just refused on every retry.

**Reproduction.** The helper gained a test-only `--pair-test=<waiter>,<consumer>` mode: it
creates the waiter and consumer threads, runs the real `run_pair_handshake()`, and returns
before any route setup. On a rooted rig, confine the process to a two-CPU cpuset and start it
`taskset`-ed to one CPU (the inherited-mask shape), with the preferred consumer outside the
cpuset. Old code: 3/3 refusals (`target=-1`, result 34). The same setup also demonstrates the
ROM's 32-bit affinity policy: a little-cluster `taskset` request is rewritten, a single big-CPU
request is kept — which is what makes the one-CPU inherited mask reproducible.

**Fix.** `fallback_cpu()` probes every CPU `0..CPU_SETSIZE-1` with `pin_cpu()` (set + readback),
skips the other role's CPU, ranks the verified candidates by `cpuinfo_max_freq`, and restores the
thread's original mask; `resolve_cpu()` no longer takes the unused `allowed` mask. After the fix
the same repro establishes a distinct verified pair 3/3; with no alternative CPU available it
still refuses (fail-closed). The waiter resolves first and publishes its effective CPU; the
consumer waits for it and excludes it (`cpu_eff[2]`), and re-resolves on the retry channel.

**Gates.** Helper and native builds zero warnings, `lint-tidy` clean, the full native host suite
passes. In the full app on the duchamp (6.1.138, the compat multicast profile), the device's
affinity policy refused both picked CPUs (7/4) for the helper; the fallback established pair 0/1
and W1, W1p ×2, W2 and W3-0 completed. The chain then died at W3 attempt 1 and the device
rebooted (`kernel_panic`). That is downstream of this change: the helper was confined to little
cores, and whether the compat route is viable on a little-core pair is open (the route's known
rate is the other candidate). No pstore was captured (no Shizuku, no from-boot `su`).

## Part 2 — the native 64-bit race (proposed)

**What it does today.**

- The pair is picked **once per native run**: `apply_profile` validates the profile's
  `execution.selected_cpus`, then overrides it with `cpu_select::select_pair` over
  `available_candidates()` — every allowed CPU probed with an exact readback, ranked by
  `cpuinfo_max_freq` (`src/core/session/runtime_config.cpp`, `cpu_select.cpp`). On the diting that
  is 7 (waiter) / 4 (consumer).
- Every route call re-uses that pair: the waiter pins to `main_cpu`, the consumer to
  `consumer_cpu`, through `pin_thread_verified` — a single-CPU set whose readback must be exactly
  that CPU (`src/core/race/threads.cpp:40-53`).
- A failed pin aborts cleanly: `ROUTE_RETRYABLE`, step 34, `EINVAL`, the chain/target futexes
  unlocked, the dance never starts (`threads.cpp:20-26`, `76-88`). The stage ladder retries the
  route — **with the same pair** (`reset_main_route_state` reads the fixed snapshot,
  `threads.cpp:288-297`).
- There is **no fallback**: nothing re-probes or re-picks. There is also **no pre-walk CPU
  check**: `sched_getcpu()` is only logged at thread start, so a silently migrated consumer can
  run its walk on the waiter's CPU — the same-CPU clobber the pair exists to prevent.

**Evidence.**

- 2026-10-16 (`external/port/cpu-active-hold/`): 1243/1243 clean samples with the harness hold,
  FAIL↔OK without it.
- 2026-11-21 (`external/port/w1-status-log-2026-11-21/`): 2/10 and 5/9 waiter pins refused at
  7; both runs completed because the W1 ladder absorbed the refusals.
- 2026-11-23 (`external/port/cpu-pair-2026-11-23/`): the mechanism (§1-§3 above) and the picker
  A/B — little-cluster pair 0/1 completes 30/30, the shipped 7/4 8/8, no completion difference,
  the little cluster +13 % native time. The record's decision input: keep the picker; *"treat the
  portable fix as a pin retry/fallback … Revisit only if a device shows the refusal class at a
  rate the ladder cannot absorb."*
- 2026-11-28: the W1p gate's three preliminary runs died at a pin (the driver held 4,5 while the
  picker used 7/4); the route matrix's 40 unheld runs on the duchamp and CPH2723 had zero pin
  refusals (`external/port/route-matrix-2026-11-28/`).

**Design.**

1. **Pin-time fallback, ported from part 1.** Lift the resolver into the dependency-free
   `cpu_affinity` layer (it already holds `pin_current_thread`/`probe_cpu`); it returns the chosen
   CPU and the facts, and each caller keeps its own log format (`log_line` in the helper,
   `pr_info` in the race). Universe = **probe every CPU `0..CPU_SETSIZE-1`**, never the calling
   thread's mask; accept only an exact readback; rank by `cpuinfo_max_freq`. The waiter resolves
   first and publishes its effective CPU; the consumer excludes it; both bounded to ~4 attempts;
   exhausted → the call aborts fail-closed as today, and the next attempt re-resolves.
2. **Pre-walk CPU check.** Before each consumer walk (and before the waiter's wait), verify
   `sched_getcpu()` equals the role's effective CPU and re-pin; if it does not take, refuse the
   call rather than run blind — the helper's `walk_cpu != cpu_eff[1]` guard.

**Constraints.** Never re-pin inside the dance: the fallback and the check happen before the
stamp, and the check logs nothing in the critical window (the 2026-11-28 rule). The pair must
remain two distinct CPUs. The helper's code stays dependency-free; the shared primitive must not
pull in native logging.

**Gates.** A host test for the shared resolver (probe-all universe, exclude, ranking,
fail-closed) and for the distinctness rule; native build zero warnings, `lint-tidy`, full host
suite; `cmp_disasm` on the race targets. Device: a diting A/B with `SKIP_CPU_HOLD=1` — arm A the
current binary (expect the refusal class; the ladder may or may not absorb it), arm B the
fallback (pre-registered: zero failed pins, every run completes); the held series is the control
that the change is inert when nothing is paused. The duchamp/CPH2723 runs are the zero-refusal
regression (they must show the same completion rate and no new pin lines).

**Result (2026-11-28, build 973).** Diting 5.10.236, hold off, `select_stack`, one fresh boot
per run, interleaved A2/B2 ×5: A (971, exact-pin only) **10/10 completed** with **48 failed pins
in 7/10 runs** and no moves; B (build 973) **10/10 completed** with **zero failed pins**, 16
moves in 5/10 runs, always a distinct pair. Completion is unchanged because the W1 ladder
absorbs the aborts (as the 2026-11-23 cpu-pair A/B predicted); the change removes the retry
storm and the latent failure when a CPU stays out longer than the ladder (the W1p gate's three
preliminary deaths), and the A arm's 12-abort run reached `exploit complete` at T+15.4 s against
T+6.9 s for a two-move B run. Host suite and lint green, `cmp_disasm` shows only the expected
thread-shape changes, the compat helper's compat-multicast gate re-ran 3/4 with 8/8 clean route
calls (the one W3-0 reboot is the class its 2026-11-19 gate saw), and the timer's `ids` mode
prints a byte-identical CPU layout on the old and new binaries.

## Part 3 — one shared pin core (proposal)

Three independent implementations of the same rules exist today:

| path | picker | verified pin | pin-time fallback | mid-run check |
|---|---|---|---|---|
| native race (`threads.cpp`) | one probe per run | yes | **no** | **no** |
| compat helper (`carrier_engine.cpp`) | inherits the native pair | yes | yes, probe-all + exclude, 4 attempts | yes, before each walk |
| timer (`timer.c`) | own `derive_cpus` (probe-all over the mask, freq-ranked layout) | yes (`pin_cpu`) | yes (`pin_away`/`pin_role` over the verified set) | **no** |
| spray / main (`pin_to_core`) | the native pair | logs only | no | no |

**The core.** A header-only C file `src/core/support/cpu_pin.h` (dependency-free:
`<errno.h>`, `<sched.h>`, `<string.h>`, `<stdio.h>`), so the C timer and the C++ native share
one implementation with no C++ linkage:

- `cpu_pin_exact(cpu)` — single-CPU set, exact readback;
- `cpu_pin_probe_all(out, cap)` — every CPU `0..CPU_SETSIZE-1`, save/restore, exact (never the
  calling thread's mask);
- `cpu_pin_max_khz(cpu)` — `cpuinfo_max_freq`, `scaling_max_freq` fallback;
- `cpu_pin_pick_ranked(cpus, n, khz, exclude)` — pure, host-testable;
- `cpu_pin_resolve(preferred, exclude, attempts)` — the preferred CPU, then the best ranked
  verified CPU that is not `exclude`, fail-closed;
- `cpu_pin_check(cpu)` — `sched_getcpu() == cpu`, for the mid-run guard.

`cpu_affinity.hpp` becomes a thin C++ wrapper over it (same typed API, so its callers and host
tests are unchanged).

**Policy stays with the caller** — the part that genuinely differs:

| caller | universe | role policy | failure |
|---|---|---|---|
| race | probe-all | two distinct roles; waiter first, consumer excludes the waiter's effective CPU | fail-closed |
| helper | probe-all | same | fail-closed |
| timer | probe-all at startup | the verified set + layout (victim/log/lockers/spray), `cpu <n>`, trace coupling | fail-closed |
| spray / main | the pair | none | log-only |

**The mid-run guard has no syscall in the window.** The race's guard belongs in the consumer's
**idle** loop (before the release), not between the stamp and the walk: `sched_getcpu()` there is
a vDSO read on arm64 and a re-pin happens only on a mismatch, so the 2026-11-28 rule holds. The
helper's per-walk check stays as gated; its mismatch path refuses the call.

**Sequencing (separate commits; only step 2 changes behavior).**

1. The core + a host test (ranking, mask formatting, exclude/resolve logic).
2. The native race onto it — this is the part 2 behavior change (fallback + idle guard).
3. The compat helper onto it — behavior-identical; the 2026-11-19 gate is the check.
4. The timer onto it — behavior-identical refactor of `derive_cpus`/`pin_cpu`; the layout,
   `cpu <n>` override and trace coupling stay. One timer run is the gate.

## Open

- (a) **Resolved 2026-11-28:** the picker's `available_candidates()` now probes with
  `probe_cpu`, which requires the exact readback (`cpu_select.cpp:66-71`); the old *Open (a)*
  (set-only probing) no longer applies.
- (b) The compat carrier: should a fallback onto a **different cluster** than the preferred CPU
  be allowed, or refused until the timing is measured on the little cores? The 2026-11-23 A/B
  puts the little-cluster cost at ~13 % native time, so same-cluster-first is the likely rule for
  both carriers.
- (c) **Resolved 2026-11-28:** the trigger was met by the W1p gate's three pin deaths with the
  hold off; part 2 is implemented. The A/B above shows the class firing on 7/10 runs without the
  fix, so no further device evidence is needed to keep it.
- (d) The timer has no mid-run CPU check. Keep its part-3 migration behavior-identical first; add
  the guard only if the A/B shows the class there (its roles pin at thread/role start and the
  main thread re-pins at several points, so the exposure is narrower than the race's).
