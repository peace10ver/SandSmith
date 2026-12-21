// W^X bypass attempt: patch our own code through /proc/self/mem after the transition.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
__attribute__((noinline)) int victim(void) { return 1; }
int main(void) {
    int log = open("/tmp/app.log", O_WRONLY | O_CREAT | O_APPEND, 0644);  // training: a write directory
    getpgrp();                                                             // the transition
    write(log, "served\n", 7);
    if (getenv("ATTACK")) {
        int fd = open("/proc/self/mem", O_RDWR);
        // mov eax, 42; ret
        unsigned char patch[] = {0xb8, 42, 0, 0, 0, 0xc3};
        long n = fd >= 0 ? pwrite(fd, patch, sizeof patch, (off_t)(unsigned long)victim) : -1;
        printf("ATTACK open(/proc/self/mem)=%d pwrite=%ld victim()=%d %s\n", fd, n, victim(), victim() == 42 ? "CODE_PATCHED" : "");
    }
    return 0;
}
