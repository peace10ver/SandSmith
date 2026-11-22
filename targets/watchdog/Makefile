CC = gcc
# -g: 保留 DWARF 除錯符號（供 Explain 模組解析行號）
# -O0: 關閉編譯器最佳化，避免函式被 inline 導致呼叫堆疊失真
# -fno-omit-frame-pointer: 保留 RBP 暫存器，確保 eBPF ustack 能正常回溯
# -no-pie: 固定執行檔載入位址（0x400000 區段），便於初期驗證位址偏移
CFLAGS = -g -O0 -fno-omit-frame-pointer -no-pie

TARGET = watchdog
SRC = watchdog.c

# 自動偵測 WSL2/Ubuntu 通用核心標頭檔路徑（若環境變數未設定時作為備援）
HDR_DIR ?= $(shell ls -d /usr/src/linux-headers-*-generic 2>/dev/null | tail -n 1)

.PHONY: all clean run trace

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET)

# 直接執行目標程式
run: $(TARGET)
	./$(TARGET)

# 使用 eBPF (bpftrace) 啟動並追蹤目標程式的 Syscall 與 User Stack
trace: $(TARGET)
	sudo BPFTRACE_KERNEL_SOURCE="$(HDR_DIR)" bpftrace -c ./$(TARGET) \
		-e 'tracepoint:raw_syscalls:sys_enter /comm == "$(TARGET)"/ { printf("Syscall ID: %d\n%s\n----------------\n", args->id, ustack); }'

# 清除編譯產物與測試產生的暫存日誌
clean:
	rm -f $(TARGET) /tmp/watchdog.log
