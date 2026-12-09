#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    printf("[runner] Loading %s...\n", argv[1]);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_GLOBAL);
    if (!h) {
        printf("[runner] dlopen failed: %s\n", dlerror());
        return 1;
    }
    printf("[runner] Successfully loaded %s\n", argv[1]);
    return 0;
}
