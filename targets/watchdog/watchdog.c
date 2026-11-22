#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>

// 模擬啟動初始化階段：讀取設定檔
void init_config() {
    int fd = open("/etc/hostname", O_RDONLY);
    if (fd >= 0) {
        char buf[64] = {0};
        read(fd, buf, sizeof(buf) - 1);
        close(fd);
    }
}

// 模擬常態執行階段：定期寫入健康檢查紀錄
void write_heartbeat(int count) {
    FILE *fp = fopen("/tmp/watchdog.log", "a");
    if (fp) {
        fprintf(fp, "Heartbeat check #%d\n", count);
        fclose(fp);
    }
}

int main() {
    printf("Watchdog starting (PID: %d)...\n", getpid());
    init_config();

    for (int i = 1; i <= 3; i++) {
        write_heartbeat(i);
        sleep(1);
    }

    printf("Watchdog finished.\n");
    return 0;
}
