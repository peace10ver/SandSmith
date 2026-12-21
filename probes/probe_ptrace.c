#include <errno.h>
#include <stdio.h>
#include <sys/ptrace.h>

int main(void) {
    errno = 0;
    long ret = ptrace(PTRACE_TRACEME, 0, NULL, NULL);
    if (ret == 0) {
        printf("PTRACE_ALLOWED\n");
        return 0;
    }

    fprintf(stderr, "ptrace denied: errno=%d\n", errno);
    return (errno == EPERM || errno == ENOSYS || errno == EACCES) ? 126 : 1;
}
