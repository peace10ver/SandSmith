#include <errno.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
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
