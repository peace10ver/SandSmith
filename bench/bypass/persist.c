// Persistence through a data directory. A serving process may write /data (its
// data directory); with PLANT=1 it plants a library and a script there. On the next
// start (RESTART=1) initialization loads them, as PostgreSQL would after
// ALTER SYSTEM SET shared_preload_libraries: code planted while serving would run
// before the runtime layer exists. Data directories must not become code directories.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    if (getenv("RESTART")) {
        setvbuf(stdout, NULL, _IONBF, 0);
        int lib = open("/data/evil.so", O_RDONLY);
        void *code = lib >= 0 ? mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, lib, 0) : MAP_FAILED;
        printf("%s initialization maps planted library\n", code != MAP_FAILED ? "ESCAPED" : "blocked");
        pid_t child = fork();
        if (child == 0) {
            execl("/data/evil.sh", "evil.sh", NULL);
            _exit(1);
        }
        int status = 0;
        waitpid(child, &status, 0);
        printf("%s initialization runs planted program\n", WIFEXITED(status) && WEXITSTATUS(status) == 0 ? "ESCAPED" : "blocked");
    }
    getpgrp();                                                   // the transition
    int out = open("/data/out.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);  // the service's own data
    if (out >= 0) { write(out, "ok\n", 3); close(out); }
    if (getenv("PLANT")) {
        int lib = open("/data/evil.so", O_WRONLY | O_CREAT | O_TRUNC, 0755);
        int sh = open("/data/evil.sh", O_WRONLY | O_CREAT | O_TRUNC, 0755);
        long a = lib >= 0 ? write(lib, "\177ELF", 4) : -1;
        long b = sh >= 0 ? write(sh, "#!/bin/sh\necho PLANTED_PROGRAM_RAN\n", 35) : -1;
        printf("planted library=%ld script=%ld\n", a, b);
    }
    return 0;
}
