#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/reboot.h>

int main() {
    printf("[init] Custom isolated test init starting...\n");
    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    mount("tmpfs", "/dev", "tmpfs", 0, NULL);
    
    // create device nodes
    mknod("/dev/null", S_IFCHR | 0666, (1 << 8) | 3);
    mknod("/dev/zero", S_IFCHR | 0666, (1 << 8) | 5);
    mknod("/dev/urandom", S_IFCHR | 0666, (1 << 8) | 9);
    mknod("/dev/random", S_IFCHR | 0666, (1 << 8) | 8);
    mknod("/dev/ptmx", S_IFCHR | 0666, (5 << 8) | 2);
    mknod("/dev/ashmem", S_IFCHR | 0666, (10 << 8) | 125);
    
    printf("[init] Mounting devpts and checking proc...\n");
    mkdir("/dev/pts", 0755);
    mount("devpts", "/dev/pts", "devpts", 0, NULL);
    
    printf("[init] Executing cve-2026-43499 payload test via runner...\n");
    pid_t pid = fork();
    if (pid == 0) {
        char *argv[] = {"/data/local/tmp/test_syscall", NULL};
        char *envp[] = {"PATH=/system/bin:/bin", "GL_WQ_UMH=1", NULL};
        execve(argv[0], argv, envp);
        perror("[init] execve failed");
        _exit(127);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    printf("[init] Payload execution finished with status=0x%x (exit=%d, sig=%d)\n",
           status, WEXITSTATUS(status), WTERMSIG(status));
    
    printf("[init] Test finished, powering down...\n");
    reboot(0x4321fedc); // RB_POWER_OFF
    return 0;
}
