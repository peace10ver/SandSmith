#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
/* Simulated initialization phase: read host configuration file. */
void init_config(void) {
    int fd = open("/etc/hostname", O_RDONLY);
    if (fd >= 0) {
        char buf[64] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        (void)n;
        close(fd);
    }
}

void open_udp_socket(void) {
      int fd = socket(AF_INET, SOCK_DGRAM, 0);
      if (fd >= 0) close(fd);
  }

/* Simulated steady-state runtime phase: append periodic heartbeat logs. */
void write_heartbeat(int count) {
    FILE *fp = fopen("/tmp/watchdog.log", "a");
    if (fp != NULL) {
        fprintf(fp, "Heartbeat check #%d\n", count);
        fclose(fp);
    }
}

/*
 * Phase-transition marker for SandSmith's eBPF uprobe.
 * Marked noinline with a compiler barrier so the symbol is always preserved
 * and operations cannot be reordered across the init -> runtime boundary.
 */
__attribute__((noinline)) void enter_runtime_phase(void) {
    __asm__ volatile("" ::: "memory");
}

int main(void) {
    printf("Watchdog starting (PID: %d)...\n", getpid());
    init_config();

    /* Flush init-phase stdout before crossing into runtime phase. */
    fflush(stdout);
    enter_runtime_phase();

    for (int i = 1; i <= 3; i++) {
        write_heartbeat(i);
        open_udp_socket();
        sleep(1);
    }

    printf("Watchdog finished.\n");
    return 0;
}

