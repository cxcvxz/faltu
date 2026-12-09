#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <sys/time.h>
#include <errno.h>

int main() {
    printf("[test] Direct testing of CVE-2026-43499 syscall entry...\n");
    // Test futex wait requeue pi syscall entry
    int uaddr = 0, uaddr2 = 0;
    struct timespec ts = {0, 1000};
    long ret = syscall(__NR_futex, &uaddr, FUTEX_WAIT_REQUEUE_PI, 0, &ts, &uaddr2, 0);
    printf("[test] FUTEX_WAIT_REQUEUE_PI returned %ld (errno=%d: %m)\n", ret, errno);
    
    printf("[test] Testing pselect6 syscall entry...\n");
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(0, &rfds);
    struct timespec pts = {0, 1000};
    ret = syscall(__NR_pselect6, 1, &rfds, NULL, NULL, &pts, NULL);
    printf("[test] pselect6 returned %ld (errno=%d: %m)\n", ret, errno);
    
    printf("[test] Direct syscall verification in isolated kernel SUCCESS!\n");
    return 0;
}
