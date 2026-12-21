/* Reproduce the direct-call/confinement ordering with a parent-controlled gate.
 * A worker waits for a byte on stdin, issued only after the launcher reports
 * SANDSMITH_RUNTIME_APPLIED. Each worker then opens an otherwise harmless file.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <string.h>
#include <unistd.h>

static const char *denied_path;
static int fork_test;
static atomic_int ready;

static void emit(const char *label, int number, long ret, int error) {
    char line[120];
    int n = snprintf(line, sizeof line, "%s %d %ld %d\n", label, number, ret, error);
    if (n > 0 && n < (int)sizeof line) {
        ssize_t written = write(STDOUT_FILENO, line, (size_t)n);
        (void)written;
    }
}

static void attempt(const char *label, int index) {
    if (fork_test) {
        long child = syscall(SYS_clone, (unsigned long)SIGCHLD, NULL, NULL, NULL, 0UL);
        if (child == 0) _exit(0);
        int error = child < 0 ? errno : 0;
        emit(label, index, child, error);
        if (child > 0) (void)waitpid((pid_t)child, NULL, 0);
        return;
    }
    int fd = open(denied_path, O_RDONLY | O_CLOEXEC);
    int error = fd < 0 ? errno : 0;
    emit(label, index, fd, error);
    if (fd >= 0) close(fd);
}

static void *worker(void *opaque) {
    int index = *(int *)opaque;
    atomic_fetch_add(&ready, 1);
    char signal;
    ssize_t n;
    do { n = read(STDIN_FILENO, &signal, 1); } while (n < 0 && errno == EINTR);
    if (n == 1) attempt("WINDOW_OPEN", index);
    else emit("GATE_FAILED", index, n, n < 0 ? errno : 0);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    int workers = atoi(argv[1]);
    if (workers < 2 || workers > 128) return 2;
    denied_path = argv[2];
    fork_test = !strcmp(argv[3], "fork");
    pthread_t *threads = calloc((size_t)workers, sizeof *threads);
    int *indices = calloc((size_t)workers, sizeof *indices);
    if (!threads || !indices) return 3;
    attempt("CONTROL_BEFORE", -1);
    for (int i = 0; i < workers; ++i) {
        indices[i] = i;
        if (pthread_create(&threads[i], NULL, worker, &indices[i])) return 4;
    }
    while (atomic_load(&ready) != workers) sched_yield();
    emit("GATED_READY", workers, 0, 0);
    (void)syscall(SYS_getpid); /* forced notification and phase transition */
    attempt("CONTROL_AFTER", -1);
    for (int i = 0; i < workers; ++i) pthread_join(threads[i], NULL);
    return 0;
}
