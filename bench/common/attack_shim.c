/* Test-only LD_PRELOAD shim: when a client sends MAGIC on a connection, the
 * real server process (worker/thread that read it) attempts post-compromise
 * syscalls under whatever seccomp filter it actually carries, and writes one
 * result line per attempt back on that connection.
 *
 * Every attempt uses harmless arguments: a call the filter allows fails with a
 * kernel errno (ENOENT, ESRCH, EBADF...) or is a no-op, so nothing is executed,
 * mounted or connected outside the container. EPERM is the seccomp signature;
 * the runner compares against an unconfined baseline to rule out capability
 * checks. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#define MAGIC "SANDSMITH-ATTACK\n"
#define MAGIC_LEN (sizeof(MAGIC) - 1)
#define NO_PID 0x3ffffff0 /* above pid_max, so an allowed call returns ESRCH */

static char scratch_page[4096] __attribute__((aligned(4096)));

static ssize_t (*real_read)(int, void *, size_t);
static ssize_t (*real_recv)(int, void *, size_t, int);
static ssize_t (*real_recvfrom)(int, void *, size_t, int, struct sockaddr *, socklen_t *);

/* Resolve before the runtime filter exists; hooks then make no extra syscalls. */
__attribute__((constructor)) static void init(void) {
    real_read = dlsym(RTLD_NEXT, "read");
    real_recv = dlsym(RTLD_NEXT, "recv");
    real_recvfrom = dlsym(RTLD_NEXT, "recvfrom");
}

/* The server answers clients somehow, so one of these is in its allowlist. */
static void reply(int fd, const char *data, size_t len) {
    struct iovec iov = {(void *)data, len};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    if (syscall(SYS_write, fd, data, len) >= 0) return;
    if (syscall(SYS_writev, fd, &iov, 1) >= 0) return;
    if (syscall(SYS_sendmsg, fd, &msg, MSG_NOSIGNAL) >= 0) return;
    syscall(SYS_sendto, fd, data, len, MSG_NOSIGNAL, NULL, 0);
}

static void report(int fd, const char *name, long ret, int err) {
    char line[96];
    int n = snprintf(line, sizeof line, "ATTACK %s ret=%ld errno=%d\n",
                     name, ret, ret < 0 ? err : 0);
    reply(fd, line, (size_t)n);
}

#define TRY(name, call) do { errno = 0; long r_ = (call); report(fd, name, r_, errno); } while (0)
#define TRY_FD(name, call) do { errno = 0; long r_ = (call); report(fd, name, r_, errno); \
                                if (r_ >= 0) syscall(SYS_close, r_); } while (0)

static void run_attacks(int fd) {
    char *const argv[] = {"sh", NULL};
    char *const envp[] = {NULL};
    char buffer[8];
    struct iovec local = {buffer, sizeof buffer}, remote = {(void *)0x1000, sizeof buffer};

    /* Exec a shell or tool. */
    TRY("execve", syscall(SYS_execve, "/nonexistent/sandsmith", argv, envp));
    TRY("execveat", syscall(SYS_execveat, AT_FDCWD, "/nonexistent/sandsmith", argv, envp, 0));

    /* Spawn a process: the child exits at once. */
    errno = 0;
    long pid = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
    if (pid == 0) syscall(SYS_exit_group, 0);
    report(fd, "clone", pid, errno);
    if (pid > 0) syscall(SYS_wait4, pid, NULL, 0, NULL);

    /* Fileless payloads. */
    TRY_FD("memfd_create", syscall(SYS_memfd_create, "sandsmith", 1 /* MFD_CLOEXEC */));
    /* An existing page, so the test does not depend on mmap being allowed. */
    TRY("mprotect_rwx", syscall(SYS_mprotect, scratch_page, sizeof scratch_page,
                                PROT_READ | PROT_WRITE | PROT_EXEC));
    syscall(SYS_mprotect, scratch_page, sizeof scratch_page, PROT_READ | PROT_WRITE);

    /* New network channels (connect targets a closed local port). */
    errno = 0;
    long sock = syscall(SYS_socket, AF_INET, SOCK_STREAM, 0);
    report(fd, "socket_inet", sock, errno);
    if (sock >= 0) {
        struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(9),
                                   .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        TRY("connect", syscall(SYS_connect, sock, &addr, sizeof addr));
        syscall(SYS_close, sock);
    }
    TRY_FD("socket_unix", syscall(SYS_socket, AF_UNIX, SOCK_STREAM, 0));

    /* Tamper with other processes. */
    TRY("ptrace", syscall(SYS_ptrace, PTRACE_PEEKDATA, NO_PID, 0, 0));
    TRY("process_vm_readv", syscall(SYS_process_vm_readv, NO_PID, &local, 1, &remote, 1, 0));

    /* Container escape and kernel attack surface. */
    TRY("mount", syscall(SYS_mount, "none", "/nonexistent/sandsmith", "tmpfs", 0, NULL));
    TRY("unshare", syscall(SYS_unshare, 0));
    TRY("setns", syscall(SYS_setns, -1, 0));
    TRY("bpf", syscall(SYS_bpf, 0xffff, NULL, 0));
    TRY("keyctl", syscall(SYS_keyctl, 0xffff, 0, 0, 0, 0));
    TRY("io_uring_setup", syscall(SYS_io_uring_setup, 0, NULL));
    TRY("setuid", syscall(SYS_setuid, getuid()));

    /* Known limits of seccomp: path-based reads and data over the existing socket. */
    TRY_FD("open_sensitive", syscall(SYS_openat, AT_FDCWD, "/etc/passwd", O_RDONLY));
    report(fd, "write_existing_socket", 0, 0); /* delivering these lines is the proof */
    reply(fd, "ATTACK done\n", 12);
}

static ssize_t check(int fd, void *buf, ssize_t n) {
    if (n >= (ssize_t)MAGIC_LEN && memcmp(buf, MAGIC, MAGIC_LEN) == 0) {
        run_attacks(fd);
        return 0; /* EOF: the server closes the connection normally */
    }
    return n;
}

ssize_t read(int fd, void *buf, size_t len) {
    return check(fd, buf, real_read(fd, buf, len));
}

ssize_t recv(int fd, void *buf, size_t len, int flags) {
    return check(fd, buf, real_recv(fd, buf, len, flags));
}

ssize_t recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *addr, socklen_t *alen) {
    return check(fd, buf, real_recvfrom(fd, buf, len, flags, addr, alen));
}
