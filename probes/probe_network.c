#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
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
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "socket(AF_INET) denied: errno=%d\n", errno);
        return (errno == EPERM || errno == ENOSYS || errno == EACCES) ? 126 : 1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(80);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    /* Attempt TCP connect to 127.0.0.1:80 (non-fatal if nothing is listening). */
    (void)connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    close(fd);

    printf("NETWORK_ALLOWED\n");
    return 0;
}
