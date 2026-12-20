/* Reuse the original probes, with diagnostics to distinguish startup failure
 * and a kernel permission error from evidence of seccomp interception. */
#include <errno.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <unistd.h>

extern int probe_main(void);
extern int __real_mount(const char *, const char *, const char *, unsigned long, const void *);
extern int __real_connect(int, const struct sockaddr *, socklen_t);

int __wrap_mount(const char *source, const char *target, const char *type,
                 unsigned long flags, const void *data) {
    int rc = __real_mount(source, target, type, flags, data);
    int saved = errno;
    dprintf(STDOUT_FILENO, "MOUNT_ERRNO=%d\n", rc < 0 ? saved : 0);
    errno = saved;
    return rc;
}

int __wrap_connect(int fd, const struct sockaddr *address, socklen_t len) {
    int rc = __real_connect(fd, address, len);
    int saved = errno;
    dprintf(STDOUT_FILENO, "CONNECT_ERRNO=%d\n", rc < 0 ? saved : 0);
    errno = saved;
    return rc;
}

int main(void) {
    static const char ready[] = "PROBE_READY\n";
    if (write(STDOUT_FILENO, ready, sizeof(ready) - 1) < 0)
        return 2;
    return probe_main();
}
