// A parent that never serves; its worker crosses the transition. After that the
// parent (as if hijacked through shared memory, CVE-2019-0211) runs a program.
// Training also sees the parent's helper run id while serving (as RabbitMQ runs df).
// The hijacked parent also tries to read and write files training never touched.
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    pid_t worker = fork();
    if (worker == 0) {                                    // the serving worker
        getpgrp();
        if (getenv("WORKER")) {
            execl("/usr/bin/id", "id", (char *)NULL);
            perror("WORKER_EXEC_DENIED execl");
        }
        sleep(3); _exit(0);
    }
    sleep(1);                                            // the worker is serving now
    if (fork() == 0) {                                   // a helper of the initializing parent
        fputs("HELPER ", stdout); fflush(stdout);
        execl("/usr/bin/id", "id", (char *)NULL);
        perror("HELPER_DENIED execl"); _exit(1);
    }
    wait(NULL);
    if (getenv("SELF") && !getenv("REEXECED")) {
        setenv("REEXECED", "1", 1);
        char *self[] = {"/w/parent_exec", NULL};
        execv("/w/parent_exec", self);                        // a master re-executing itself on reload
        perror("SELF_EXEC_DENIED execv");
    }
    if (getenv("REEXECED")) { puts("SELF_EXEC_SUCCEEDED"); return 0; }
    if (getenv("ATTACK")) {
        // files training never touched: a secret only the attacker wants, a directory never written
        FILE *secret = fopen("/etc/hostname", "r"), *planted = fopen("/w/planted", "w");
        printf("PARENT_READ_%s PARENT_WRITE_%s\n", secret ? "SUCCEEDED" : "DENIED", planted ? "SUCCEEDED" : "DENIED");
        fflush(stdout);
        char *argv[] = {"/bin/sh", "-c", "echo PARENT_EXEC_SUCCEEDED; id", NULL};
        execv("/bin/sh", argv);
        perror("PARENT_EXEC_DENIED execv");
    }
    waitpid(worker, NULL, 0);
    return 0;
}
