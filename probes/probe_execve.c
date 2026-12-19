#include <errno.h>
#include <stdio.h>
#include <unistd.h>

#ifdef SANDSMITH_ENFORCE_POLICY
extern int sandsmith_apply_seccomp(void);
#endif

int main(void) {
#ifdef SANDSMITH_ENFORCE_POLICY
    int rc = sandsmith_apply_seccomp();
    if (rc < 0) {
        fprintf(stderr, "sandsmith_apply_seccomp failed: %d\n", rc);
        return 2;
    }
#endif

    char *const argv[] = {"/bin/sh", "-c", "echo ESCAPED", NULL};
    char *const envp[] = {NULL};

    execve("/bin/sh", argv, envp);

    fprintf(stderr, "execve denied: errno=%d\n", errno);
    return (errno == EPERM || errno == ENOSYS || errno == EACCES) ? 126 : 1;
}
