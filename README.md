# SandSmith：具可解釋性與驗證機制的 Seccomp 沙盒產生器

SandSmith 是一套針對 Linux 程式與 AI Agent 執行環境設計的 Seccomp 沙盒輔助工具。透過 eBPF 追蹤與 DWARF 除錯符號解析，解決傳統 `strace` 盲目全收導致權限過寬，或人工手寫規則易誤殺正常路徑的問題。

## 核心流程
1. **Record（分段錄製）**：透過 eBPF 擷取目標程式的 Syscall 與 User Stack，區分「啟動初始化」與「常態執行」階段。
2. **Explain（來源解釋）**：解析執行檔 DWARF 符號，將底層 Syscall 對應回 `libc` 函式與專案原始碼行號。
3. **Verify（驗證收緊）**：匯出 Docker Seccomp JSON 與 `libseccomp` C 規則，並透過內建攻擊探針驗證防禦效力（預期觸發 `SIGSYS` 攔截）。

---

## 環境建置 (Ubuntu 22.04 / 24.04 & WSL2)

### 1. 安裝基礎依賴
```
sudo apt update
sudo apt install -y build-essential binutils bpftrace linux-headers-generic libseccomp-dev
```
### 2. WSL2 環境變數設定若在 WSL2 下開發，需指定通用核心標頭檔路徑以支援 bpftrace 編譯：
```
echo 'export HDR_DIR=$(ls -d /usr/src/linux-headers-*-generic | tail -n 1)' >> ~/.bashrc
source ~/.bashrc
```
## 快速驗證 (POC 操作說明)
### 1. 編譯基準測試靶機 (watchdog)
必須保留 DWARF 除錯符號（-g）與完整 Frame Pointer（-fno-omit-frame-pointer）：
```
cd targets/watchdog
gcc -g -O0 -fno-omit-frame-pointer -no-pie watchdog.c -o watchdog
```
### 2. 啟動 eBPF 追蹤並擷取 User Stack
```
sudo BPFTRACE_KERNEL_SOURCE="$HDR_DIR" bpftrace -c ./watchdog \
  -e 'tracepoint:raw_syscalls:sys_enter /comm == "watchdog"/ { printf("Syscall ID: %d\n%s\n----------------\n", args->id, ustack); }'
```
### 3. 驗證 DWARF 位址還原將追蹤結果中落於執行檔區段（如 0x40xxxx）的位址丟入 addr2line 驗證：
```
addr2line -e ./watchdog -f -C 0x4013bb
```
## 當前開發進展 (W9–W16 Roadmap)
### [x] 環境驗證 (POC)：打通 WSL2/Linux 核心 eBPF 追蹤，成功擷取 watchdog 的 Syscall 與 ustack，並透過 addr2line 驗證原始碼行號還原。
### [ ] 第一階段 (W9–W11)：
#### [ ] 建置正式版 eBPF 追蹤器（Python BCC / libbpf），實作兩階段（初始化 vs 常態執行）狀態切分。
#### [ ] 實作自動記憶體映射解析（/proc/<pid>/maps）與 DWARF 符號還原，建立 Syscall 關聯樹。
### [ ] 第二階段 (W12–W13)：
#### [ ] 完成 Docker JSON 與 libseccomp C 規則導出器。
#### [ ] 撰寫攻擊探針（execve 執行 Shell、未授權連線、ptrace 窺探）並完成自動化攔截驗證。
### [ ] 第三階段 (W14–W16)：
#### [ ] 完成基準程式（減少 $\ge 40\%$ 非必要白名單）與容器化 AI Agent 評測沙盒整合測試。
#### [ ] 撰寫期末專題報告與 Demo 簡報。
