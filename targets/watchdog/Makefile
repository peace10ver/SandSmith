CC = gcc
# -g: 保留 DWARF 除錯符號（供 Explain 模組解析行號）
# -O0: 關閉編譯器最佳化，避免函式被 inline 導致呼叫堆疊失真
# -fno-omit-frame-pointer: 保留 RBP 暫存器，確保 SandSmith 能正常回溯呼叫堆疊
# -no-pie: 固定執行檔載入位址（0x400000 區段），便於初期驗證位址偏移
CFLAGS = -g -O0 -fno-omit-frame-pointer -no-pie

TARGET = watchdog
SRC = watchdog.c

.PHONY: all clean run

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET)

# 直接執行目標程式
run: $(TARGET)
	./$(TARGET)

# 清除編譯產物與測試產生的暫存日誌
clean:
	rm -f $(TARGET) /tmp/watchdog.log
