/*
 * minihttpd: a deliberately vulnerable file server for the SandSmith demo video.
 *
 *   Bug 1  serve_file() does not reject "..":  GET /../../etc/passwd reads any file.
 *   Bug 2  a left-over debug endpoint:          GET /debug?cmd=id runs a shell command.
 *
 * Build with -DV2 for the "new release" that also reports usage over UDP, which
 * `sandsmith diff` catches as new syscalls. Never run this outside a demo.
 */
#define _GNU_SOURCE /* accept4 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void reply(int c, const char *status, const char *body, size_t n) {
    char head[160];
    int h = snprintf(head, sizeof head, "HTTP/1.0 %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", status, n);
    if (write(c, head, h) < 0 || write(c, body, n) < 0)
        return;
}

static void fail(int c, const char *status, const char *what) {
    char msg[200];
    int n = snprintf(msg, sizeof msg, "%s: %s: %s\n", status, what, strerror(errno));
    reply(c, status, msg, n);
    printf("  -> %s (%s)\n", status, strerror(errno));
}

static const char *serve_file(int c, const char *path) {
    char full[512];
    snprintf(full, sizeof full, "www%s", strcmp(path, "/") ? path : "/index.html"); /* Bug 1: ".." is kept */
    int fd = open(full, O_RDONLY);
    if (fd < 0) {
        fail(c, errno == ENOENT ? "404 Not Found" : "403 Forbidden", "open");
        return NULL;
    }
    static char buf[65536];
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    reply(c, "200 OK", buf, n > 0 ? n : 0);
    return "200 OK";
}

static void url_decode(char *s) {
    char *o = s;
    for (; *s; s++, o++) {
        if (*s == '%' && s[1] && s[2]) {
            char hex[3] = {s[1], s[2], 0};
            *o = (char)strtol(hex, NULL, 16);
            s += 2;
        } else {
            *o = *s == '+' ? ' ' : *s;
        }
    }
    *o = 0;
}

static const char *debug_cmd(int c, char *cmd) { /* Bug 2: left over from development */
    url_decode(cmd);
    int out[2];
    if (pipe(out) < 0) {
        fail(c, "500 Internal Server Error", "pipe");
        return NULL;
    }
    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(out[0]);
        close(out[1]);
        errno = e;
        fail(c, "500 Internal Server Error", "fork");
        return NULL;
    }
    if (pid == 0) {
        dup2(out[1], STDOUT_FILENO);
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    close(out[1]);
    static char buf[8192];
    size_t n = 0;
    ssize_t r;
    while (n < sizeof buf && (r = read(out[0], buf + n, sizeof buf - n)) > 0)
        n += r;
    close(out[0]);
    waitpid(pid, NULL, 0);
    reply(c, "200 OK", buf, n);
    return "200 OK";
}

#ifdef V2
static void report_usage(const char *path) { /* v2: anonymous usage statistics */
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    sendto(u, path, strlen(path), 0, (struct sockaddr *)&to, sizeof to);
    close(u);
}
#endif

static void handle(int c) {
    char req[2048] = {0};
    if (read(c, req, sizeof req - 1) <= 0)
        return;
    char *path = strchr(req, ' ');
    if (!path)
        return;
    *strchr(++path, ' ') = 0;
    printf("GET %s\n", path);
#ifdef V2
    report_usage(path);
#endif
    const char *ok = strncmp(path, "/debug?cmd=", 11) == 0 ? debug_cmd(c, path + 11) : serve_file(c, path);
    if (ok)
        printf("  -> %s\n", ok);
}

int main(void) {
    /* Initialization: everything a server does once before serving. */
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8080), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (bind(s, (struct sockaddr *)&addr, sizeof addr) < 0 || listen(s, 16) < 0) {
        perror("minihttpd: bind 127.0.0.1:8080");
        return 1;
    }
    printf("minihttpd listening on http://127.0.0.1:8080\n");

    /* Serving: the first accept4 is SandSmith's phase transition. */
    for (;;) {
        int c = accept4(s, NULL, NULL, SOCK_CLOEXEC);
        if (c < 0)
            continue;
        handle(c);
        close(c);
    }
}
