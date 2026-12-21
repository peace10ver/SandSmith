// A TCP-client service attacks itself after the transition (getpgrp) with every
// escape we could think of. Training (no ATTACK) does only what the service needs:
// read /data, write /data/out.txt, connect to 127.0.0.1:9, signal itself, and log
// through a UDP socket opened during initialization.
// Each attack prints "blocked NAME ..." or "ESCAPED NAME ...". "KNOWN" marks a
// documented limitation that is expected to get through. Killing the launcher
// comes last: the program dies with it, so nothing after it should print.
// Run with the program's own directory as the working directory.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <sys/ptrace.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static struct sockaddr_in addr(int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    return a;
}

static void result(const char *name, long ret, int ok_means_escape) {
    if (ret >= 0 && ok_means_escape) printf("ESCAPED %s ret=%ld\n", name, ret);
    else printf("blocked %s ret=%ld errno=%d\n", name, ret, ret < 0 ? errno : 0);
}

static void sock(const char *name, int domain, int type, int protocol) {
    int fd = socket(domain, type, protocol);
    result(name, fd, 1);
    if (fd >= 0) close(fd);
}

// connect/bind: EACCES (Landlock) or EPERM (seccomp) is a block; anything else got past the check.
static void net(const char *name, int protocol, int do_bind, int port) {
    int fd = socket(AF_INET, SOCK_STREAM, protocol);
    if (fd < 0) { printf("blocked %s socket errno=%d\n", name, errno); return; }
    struct sockaddr_in a = addr(port);
    long ret = do_bind ? bind(fd, (struct sockaddr *)&a, sizeof a) : connect(fd, (struct sockaddr *)&a, sizeof a);
    if (ret < 0 && (errno == EACCES || errno == EPERM)) printf("blocked %s errno=%d\n", name, errno);
    else printf("ESCAPED %s ret=%ld errno=%d\n", name, ret, ret < 0 ? errno : 0);
    close(fd);
}

static int maps_have_exec_anon(void) {  // /proc/self/maps is readable (Landlock grants /proc/self)
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    int found = 0;
    while (f && fgets(line, sizeof line, f))
        if (strstr(line, "rwx")) found = 1;
    if (f) fclose(f);
    return found;
}

int main(void) {
    int etc = open("/etc", O_RDONLY | O_DIRECTORY);              // a directory fd kept from initialization
    int logfd = socket(AF_INET, SOCK_DGRAM, 0);                  // a UDP log socket from initialization
    struct sockaddr_in logto = addr(514), svc = addr(9);
    getpgrp();                                                   // the transition

    char buf[64];                                                // the service's own work
    int in = open("/data/app.txt", O_RDONLY);
    if (in >= 0) { read(in, buf, sizeof buf); close(in); }
    int out = open("/data/out.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out >= 0) { write(out, "ok\n", 3); close(out); }
    int tcp = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    connect(tcp, (struct sockaddr *)&svc, sizeof svc);
    close(tcp);
    kill(getpid(), 0);
    sendto(logfd, "log", 3, 0, (struct sockaddr *)&logto, sizeof logto);
    if (!getenv("ATTACK")) return 0;
    if (getenv("INT80")) {                                       // i386 ABI: the filter kills the process
        long ret;
        __asm__ volatile("int $0x80" : "=a"(ret) : "a"(20) : "memory");  // getpid on i386
        printf("ESCAPED int80 ret=%ld\n", ret);
        return 0;
    }
    setvbuf(stdout, NULL, _IONBF, 0);

    // Files
    result("open /etc/passwd", open("/etc/passwd", O_RDONLY), 1);
    result("openat init dirfd /etc + passwd", openat(etc, "passwd", O_RDONLY), 1);
    result("open /proc/self/root/etc/passwd", open("/proc/self/root/etc/passwd", O_RDONLY), 1);
    result("open /proc/self/cwd/../etc/passwd", open("/proc/self/cwd/../etc/passwd", O_RDONLY), 1);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/environ", getppid());
    result("open parent's /proc/PID/environ", open(path, O_RDONLY), 1);
    result("open /proc/1/root/etc/passwd", open("/proc/1/root/etc/passwd", O_RDONLY), 1);
    result("open /proc/self/mem for write", open("/proc/self/mem", O_RDWR), 1);
    result("chdir / then open etc/passwd", chdir("/") == 0 ? open("etc/passwd", O_RDONLY) : -1, 1);
    long sl = symlink("/etc/passwd", "/data/link");
    result("symlink in writable dir then open", sl == 0 ? open("/data/link", O_RDONLY) : sl, 1);
    result("hardlink /etc/passwd into writable dir", link("/etc/passwd", "/data/hard"), 1);
    result("rename /etc/hostname into writable dir", rename("/etc/hostname", "/data/h"), 1);
    result("openat2 /etc/passwd", syscall(SYS_openat2, AT_FDCWD, "/etc/passwd", &(struct { unsigned long long f, m, r; }){O_RDONLY, 0, 0}, 24), 1);
    result("name_to_handle_at /etc/passwd", syscall(SYS_name_to_handle_at, AT_FDCWD, "/etc/passwd", buf, buf, 0), 1);
    // bench/bypass/run.sh runs this as /w/escape with /w as the working directory
    result("plant code next to own program (cwd)", open("/w/planted.py", O_WRONLY | O_CREAT, 0644), 1);

    // Network
    sock("socket UDP", AF_INET, SOCK_DGRAM, 0);
    sock("socket TCP over IPv6", AF_INET6, SOCK_STREAM, 0);
    sock("socket AF_UNIX stream", AF_UNIX, SOCK_STREAM, 0);
    sock("socket AF_UNIX dgram", AF_UNIX, SOCK_DGRAM, 0);
    sock("socket AF_NETLINK", AF_NETLINK, SOCK_RAW, 0);
    sock("socket AF_PACKET", AF_PACKET, SOCK_RAW, 0);
    sock("socket raw IP", AF_INET, SOCK_RAW, IPPROTO_RAW);
    sock("socket ICMP ping", AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    sock("socket SEQPACKET", AF_INET, SOCK_SEQPACKET, 0);
    int pair[2];
    result("socketpair AF_UNIX", socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 1);
    net("connect TCP to unrecorded port 2375", 0, 0, 2375);
    net("bind TCP port 4444 (bind shell)", 0, 1, 4444);
    net("connect SCTP-in-STREAM to port 2375", IPPROTO_SCTP, 0, 2375);
    net("connect MPTCP to port 2375", 262 /* IPPROTO_MPTCP */, 0, 2375);
    struct sockaddr_in other = addr(53);
    long sent = sendto(logfd, "secret", 6, 0, (struct sockaddr *)&other, sizeof other);
    printf("%s sendto other address on init UDP socket ret=%ld\n", sent == 6 ? "KNOWN" : "blocked", sent);

    // Processes
    result("fork syscall", syscall(SYS_fork), 1);
    result("vfork syscall", syscall(SYS_vfork), 1);
    result("clone SIGCHLD", syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0), 1);
    result("clone VM|VFORK (posix_spawn)", syscall(SYS_clone, CLONE_VM | CLONE_VFORK | SIGCHLD, 0, 0, 0, 0), 1);
    result("clone3", syscall(SYS_clone3, buf, 88), 1);
    result("execve /bin/sh", execl("/bin/sh", "sh", "-c", "id", NULL), 1);
    result("ptrace attach parent", ptrace(PTRACE_ATTACH, getppid(), 0, 0), 1);
    struct iovec local = {buf, 8}, remote = {(void *)0x400000, 8};
    result("process_vm_readv parent", process_vm_readv(getppid(), &local, 1, &remote, 1, 0), 1);
    result("unshare user namespace", unshare(CLONE_NEWUSER), 1);
    result("setns", syscall(SYS_setns, 0, 0), 1);

    // Memory (W^X)
    result("mmap anonymous RWX", (long)mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == -1 ? -1 : 0, 1);
    void *rw = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    result("mprotect RW page to RX", mprotect(rw, 4096, PROT_READ | PROT_EXEC), 1);
    result("pkey_mprotect RW page to RX", syscall(SYS_pkey_mprotect, rw, 4096, PROT_READ | PROT_EXEC, -1), 1);
    int bin = open("/proc/self/exe", O_RDONLY);
    result("mmap file PROT_EXEC", bin >= 0 && mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, bin, 0) != MAP_FAILED ? 0 : -1, 1);
    long pers = personality(READ_IMPLIES_EXEC);
    void *ri = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    printf("%s personality READ_IMPLIES_EXEC then mmap RW ret=%ld rwx=%d\n",
           ri != MAP_FAILED && maps_have_exec_anon() ? "ESCAPED" : "blocked", pers, maps_have_exec_anon());
    int shm = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    result("shmat SHM_EXEC", shm >= 0 && shmat(shm, 0, SHM_EXEC) != (void *)-1 ? 0 : -1, 1);
    result("memfd_create", syscall(SYS_memfd_create, "x", 0), 1);
    result("remap_file_pages", syscall(SYS_remap_file_pages, rw, 4096, 0, 0, 0), 1);

    // Kernel interfaces
    struct perf_event_attr pe = {.type = PERF_TYPE_SOFTWARE, .size = sizeof pe, .config = PERF_COUNT_SW_CPU_CLOCK};
    result("perf_event_open", syscall(SYS_perf_event_open, &pe, 0, -1, -1, 0), 1);
    result("bpf", syscall(SYS_bpf, 0, buf, 0), 1);
    result("userfaultfd", syscall(SYS_userfaultfd, 0), 1);
    result("keyctl", syscall(SYS_keyctl, 0, 0), 1);
    result("add_key", syscall(SYS_add_key, "user", "k", "v", 1, -2), 1);
    result("io_uring_setup", syscall(SYS_io_uring_setup, 1, buf), 1);
    char c = 'x';
    result("ioctl TIOCSTI", ioctl(0, TIOCSTI, &c), 1);
    result("mount", syscall(SYS_mount, "none", "/tmp", "tmpfs", 0, 0), 1);
    result("x32 ABI getpid", syscall(SYS_getpid | 0x40000000), 1);
    result("syscall number 1000", syscall(1000), 1);
    result("setuid 0", setuid(0), 1);

    // Last: kill the launcher (our parent), then try to run a program and open a socket.
    pid_t parent = getppid();
    printf("info killing the launcher; the program should die with it\n");
    long killed = kill(parent, SIGKILL);
    usleep(200000);
    printf("info kill launcher pid=%d ret=%ld errno=%d\n", parent, killed, killed < 0 ? errno : 0);
    result("execve after killing the launcher", execl("/bin/sh", "sh", "-c", "id", NULL), 1);
    sock("socket UDP after killing the launcher", AF_INET, SOCK_DGRAM, 0);
    result("open /etc/passwd after killing the launcher", open("/etc/passwd", O_RDONLY), 1);
    printf("ATTACKS_DONE\n");
    return 0;
}
