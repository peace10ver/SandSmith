/* Generated availability probes use owned resources and bounded operations. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

struct probe_case {
    const char *id;
    const char *operation;
    int runtime;
    const char *path;
};

#include "cases.h"

static void output(const struct probe_case *c, const char *stage, long ret, int error) {
    char line[160];
    int n = snprintf(line, sizeof line, "PROBE %s %s %ld %d\n", c->id, stage, ret, error);
    if (n > 0 && n < (int)sizeof line) {
        ssize_t written = write(STDOUT_FILENO, line, (size_t)n);
        (void)written;
    }
}

static void transition(const struct probe_case *c) {
    if (c->runtime)
        (void)syscall(SYS_getpid);
}

static void noop_handler(int signal_number) { (void)signal_number; }

static int prepare_signal(void) {
    struct sigaction action = {.sa_handler = noop_handler};
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGALRM);
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGALRM, &action, NULL) < 0 || sigprocmask(SIG_BLOCK, &blocked, NULL) < 0)
        return -1;
    return 0;
}

static void execute(const struct probe_case *c) {
    int fd = -1, pipe_fds[2] = {-1, -1};
    void *mapping = MAP_FAILED;
    struct io_uring_params params = {0};
    long ret = -1;
    const char *op = c->operation;
    if (!strcmp(op, "fchmod")) {
        char path[] = "/tmp/sandsmith-probe-XXXXXX";
        fd = mkstemp(path);
        if (fd < 0) goto setup_failed;
        if (unlink(path) < 0) goto setup_failed;
    } else if (!strcmp(op, "mprotect")) {
        mapping = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mapping == MAP_FAILED) goto setup_failed;
    } else if (!strcmp(op, "ioctl")) {
        if (pipe2(pipe_fds, O_CLOEXEC) < 0) goto setup_failed;
    } else if (!strcmp(op, "io_uring_enter")) {
        fd = (int)syscall(SYS_io_uring_setup, 2U, &params);
        if (fd < 0) goto setup_failed;
    } else if (!strcmp(op, "rt_sigsuspend")) {
        if (prepare_signal() < 0) goto setup_failed;
    }

    transition(c);
    errno = 0;
    if (!strcmp(op, "fchmod")) {
        ret = syscall(SYS_fchmod, fd, 0600);
    } else if (!strcmp(op, "path-read")) {
        /* Opening an existing directory checks READ_DIR without reading contents. */
        ret = syscall(SYS_openat, AT_FDCWD, c->path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    } else if (!strcmp(op, "io_uring_setup")) {
        ret = syscall(SYS_io_uring_setup, 2U, &params);
    } else if (!strcmp(op, "io_uring_enter")) {
        ret = syscall(SYS_io_uring_enter, fd, 0U, 0U, 0U, NULL, 0U);
    } else if (!strcmp(op, "rt_sigsuspend")) {
        unsigned long mask = 0;
        struct itimerval timer = {.it_value = {.tv_usec = 50000}};
        if (setitimer(ITIMER_REAL, &timer, NULL) < 0) goto setup_failed;
        ret = syscall(SYS_rt_sigsuspend, &mask, sizeof mask);
    } else if (!strcmp(op, "mmap")) {
        ret = syscall(SYS_mmap, NULL, 4096UL, PROT_READ | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0UL);
    } else if (!strcmp(op, "mprotect")) {
        ret = syscall(SYS_mprotect, mapping, 4096UL, PROT_READ | PROT_EXEC);
    } else if (!strcmp(op, "clone")) {
        ret = syscall(SYS_clone, (unsigned long)SIGCHLD, NULL, NULL, NULL, 0UL);
        if (ret == 0) _exit(0);
    } else if (!strcmp(op, "ioctl")) {
        int on = 1;
        ret = syscall(SYS_ioctl, pipe_fds[0], FIONBIO, &on);
    } else {
        errno = EINVAL;
        goto setup_failed;
    }
    {
        int error = ret == -1 ? errno : 0;
        output(c, "result", ret, error);
    }
    if ((!strcmp(op, "path-read") || !strcmp(op, "io_uring_setup")) && ret >= 0)
        close((int)ret);
    if (!strcmp(op, "mmap") && ret != -1) munmap((void *)ret, 4096);
    if (!strcmp(op, "clone") && ret > 0) (void)waitpid((pid_t)ret, NULL, 0);
    goto cleanup;

setup_failed:
    output(c, "setup", -1, errno);
cleanup:
    if (fd >= 0) close(fd);
    if (mapping != MAP_FAILED) munmap(mapping, 4096);
    if (pipe_fds[0] >= 0) close(pipe_fds[0]);
    if (pipe_fds[1] >= 0) close(pipe_fds[1]);
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    for (int i = 1; i < argc; ++i) {
        size_t j;
        for (j = 0; j < sizeof cases / sizeof cases[0]; ++j) {
            if (strcmp(argv[i], cases[j].id) == 0) {
                execute(&cases[j]);
                break;
            }
        }
        if (j == sizeof cases / sizeof cases[0]) return 2;
    }
    return 0;
}
