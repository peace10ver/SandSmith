#include <errno.h>
#include <stdio.h>
#include <sys/ptrace.h>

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

    errno = 0;
    long ret = ptrace(PTRACE_TRACEME, 0, NULL, NULL);
    if (ret == 0) {
        printf("PTRACE_ALLOWED\n");
        return 0;
    }

    fprintf(stderr, "ptrace denied: errno=%d\n", errno);
    return (errno == EPERM || errno == ENOSYS || errno == EACCES) ? 126 : 1;
}
