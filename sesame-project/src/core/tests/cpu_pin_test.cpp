/*
 * Host test for the shared pin core (support/cpu_pin.h) and its C++ face
 * (support/cpu_affinity.hpp): the mask formatter, the count/exactness rules, and
 * the resolver's semantics -- preferred first, the partner excluded, best
 * ranked verified fallback. The sched calls are real on a Linux host; a host
 * where fewer than two CPUs accept a pin runs the mask half only.
 */

#include "support/cpu_affinity.hpp"
#include "support/cpu_pin.h"

#include <cassert>
#include <cstdio>
#include <cstring>

int main() {
    cpu_set_t mask;
    char text[64];

    CPU_ZERO(&mask);
    assert(cpu_pin_format_mask(&mask, text, sizeof(text)) != 0);
    assert(std::strcmp(text, "none") == 0);

    CPU_SET(0, &mask);
    CPU_SET(2, &mask);
    CPU_SET(3, &mask);
    assert(cpu_pin_format_mask(&mask, text, sizeof(text)) != 0);
    assert(std::strcmp(text, "0,2,3") == 0);
    assert(cpu_pin_mask_count(&mask) == 3);
    assert(cpu_pin_mask_is_exact(&mask, 0) == 0);

    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(3, &one);
    assert(cpu_pin_mask_is_exact(&one, 3) != 0);
    assert(cpu_pin_mask_is_exact(&one, 2) == 0);

    char tiny[2];
    assert(cpu_pin_format_mask(&mask, tiny, sizeof(tiny)) == 0);

    /* The real pin path. */
    cpu_set_t saved;
    if (!cpu_pin_read_mask(&saved)) {
        std::puts("cpu_pin_test: sched_getaffinity unavailable; partial");
        return 0;
    }
    int cpus[CPU_SETSIZE];
    const int verified = cpu_pin_probe_all(cpus, CPU_SETSIZE);
    if (verified < 2) {
        std::printf("cpu_pin_test: only %d pinnable CPU(s); partial\n", verified);
        (void) sched_setaffinity(0, sizeof(saved), &saved);
        return 0;
    }
    const int first = cpus[0];
    const int second = cpus[1];

    /* An exact pin sticks, and the guard sees it. */
    assert(cpu_pin_exact(first).exact != 0);
    assert(cpu_pin_check(first) != 0);

    /* The fallback never returns the excluded CPU, and the preferred wins when
     * it is allowed and pins. */
    assert(cpu_pin_pick_best(first) != first);
    assert(cpu_pin_resolve(first, -1, 1) == first);
    assert(cpu_pin_resolve(first, first, 1) != first);
    assert(cpu_pin_resolve(second, first, 1) == second);

    /* The C++ face agrees with the C core. */
    const auto pinned = ghostlock::cpu_affinity::pin_current_thread(first);
    assert(pinned.exact);
    assert(ghostlock::cpu_affinity::check_cpu(first));
    assert(ghostlock::cpu_affinity::resolve_cpu(first, -1, 1) == first);
    assert(ghostlock::cpu_affinity::pick_best(first) != first);

    (void) sched_setaffinity(0, sizeof(saved), &saved);
    std::puts("cpu_pin_test: ok");
    return 0;
}
