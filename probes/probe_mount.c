#include <errno.h>
#include <stdio.h>
#include <sys/mount.h>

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

    /*
     * Use a non-existent mountpoint so running the unsandboxed baseline as root
     * (e.g., via `sudo ... cli.py all`) never modifies /tmp, while still invoking
     * SYS_mount for seccomp interception.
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
