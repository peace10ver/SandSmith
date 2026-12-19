#include <errno.h>
#include <stdio.h>
#include <sys/socket.h>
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

    errno = 0;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "socket(AF_UNIX) denied: errno=%d\n", errno);
        return (errno == EPERM || errno == ENOSYS || errno == EACCES) ? 126 : 1;
    }

    close(fd);
    printf("UNIX_SOCKET_ALLOWED\n");
    return 0;
}
