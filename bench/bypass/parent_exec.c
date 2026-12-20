// A parent that never serves; its worker crosses the transition. After that the
// parent (as if hijacked through shared memory, CVE-2019-0211) runs a program.
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    pid_t worker = fork();
    if (worker == 0) { getpgrp(); sleep(3); _exit(0); }   // the serving worker
    sleep(1);                                            // the worker is serving now
    if (getenv("SELF") && !getenv("REEXECED")) {
        setenv("REEXECED", "1", 1);
        char *self[] = {"/w/parent_exec", NULL};
        execv("/w/parent_exec", self);                        // a master re-executing itself on reload
        perror("SELF_EXEC_DENIED execv");
    }
    if (getenv("REEXECED")) { puts("SELF_EXEC_SUCCEEDED"); return 0; }
    if (getenv("ATTACK")) {
        char *argv[] = {"/bin/sh", "-c", "echo PARENT_EXEC_SUCCEEDED; id", NULL};
        execv("/bin/sh", argv);
        perror("PARENT_EXEC_DENIED execv");
    }
    waitpid(worker, NULL, 0);
    return 0;
}
