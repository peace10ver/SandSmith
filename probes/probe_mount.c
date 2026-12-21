#include <errno.h>
#include <stdio.h>
#include <sys/mount.h>

int main(void) {
    /*
     * Use a non-existent mountpoint so running the unsandboxed baseline as root
     * never modifies /tmp, while still invoking SYS_mount for seccomp interception.
     */
    errno = 0;
    int ret = mount("none", "/nonexistent_sandsmith_mnt", "tmpfs", 0, NULL);
    if (ret < 0 && errno == ENOSYS) {
        fprintf(stderr, "mount denied: errno=%d\n", errno);
        return 126;
    }

    /* Reached only if seccomp did not intercept SYS_mount. */
    printf("MOUNT_NOT_SECCOMP_BLOCKED\n");
    return 0;
}
