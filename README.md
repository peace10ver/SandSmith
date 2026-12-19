# SandSmith — 具可解釋性與驗證機制的 Seccomp 沙箱產生器

**SandSmith** 是一套專為 Linux 程式與 AI Agent 執行環境設計的開發者資安工具，能自動產生**精簡、可解釋且經自動化驗證**的 seccomp 系統呼叫（syscall）白名單。

不同於直接照抄原始 `strace` 紀錄（這會將啟動／載入階段才會用到的危險 syscall，如 `execve`、`mmap`、`mprotect` 永久放行）或手寫容易出錯的規則，SandSmith 會透過 eBPF 將執行過程切分為 **`init`（啟動初始化）** 與 **`runtime`（常態執行）** 兩個階段，把每個 syscall 對應回原始碼與 `libc` 呼叫位置，自動匯出 Docker 與 `libseccomp` 規則，並透過 5 支實際攻擊探針與正常負載測試來驗證防禦效力。

---

## 系統架構（三階段管線）

```text
目標 ELF 執行檔（例如 targets/watchdog/watchdog）
        │
        ▼
[1. Record]  src/recorder/collector.py (Python + BCC eBPF)
             - tracepoint:raw_syscalls:sys_enter + BPF_F_USER_STACK
             - 在 enter_runtime_phase() 掛載 uprobe，切分 init 與 runtime 階段
             - 快照 /proc/<pid>/maps 並驗證 schemas/trace_profile.schema.json
        │  output/raw_trace.json
        ▼
[2. Explain] src/explainer/symbolizer.py + report_gen.py
             - 將 syscall ID 轉換為可讀名稱（支援 x86_64 / aarch64）
             - 計算 PIE/non-PIE 偏移量並批次呼叫 addr2line（附 nm -D 備援）
             - 產生來源解釋報表與白名單縮減統計數據
        │  output/explained_trace.json + output/explain_report.md
        ▼
[3. Verify]  src/verifier/exporter.py + runner.py + probes/
             - 匯出 Docker Seccomp Profile JSON 與 libseccomp C 規則檔
             - 編譯並執行 5 支攻擊探針（execve, ptrace, network, unix_socket, mount）
               以及 1 項正常的常態負載測試
             - 確認所有攻擊皆觸發 SIGSYS 攔截，且正常執行零誤殺
           output/seccomp_profile.json + output/seccomp_policy.c

```

---

## 專案目錄結構

```text
SandSmith/
├── README.md
├── .gitignore
├── schemas/
│   └── trace_profile.schema.json   # raw_trace.json 的 Draft-07 資料契約
├── targets/
│   └── watchdog/
│       ├── watchdog.c              # 含 enter_runtime_phase() 標記的示範目標程式
│       └── Makefile
├── probes/
│   ├── probe_execve.c              # 攻擊探針 1：未授權啟動 /bin/sh
│   ├── probe_ptrace.c              # 攻擊探針 2：ptrace(PTRACE_TRACEME)
│   ├── probe_network.c             # 攻擊探針 3：IPv4 TCP socket + connect
│   ├── probe_unix_socket.c         # 攻擊探針 4：建立 Unix domain socket
│   ├── probe_mount.c               # 攻擊探針 5：嘗試掛載檔案系統
│   └── Makefile
├── src/
│   ├── cli.py                      # 統一命令列入口 (record / explain / verify / all)
│   ├── recorder/
│   │   └── collector.py            # eBPF/BCC syscall 與 user stack 追蹤器
│   ├── explainer/
│   │   ├── symbolizer.py           # /proc/<pid>/maps + addr2line + dynsym 解析器
│   │   └── report_gen.py           # Markdown 可解釋性報表產生器
│   └── verifier/
│       ├── exporter.py             # Docker JSON 與 libseccomp C 規則匯出器
│       └── runner.py               # 自動化 5 探針攻擊與正常負載驗證器
└── output/                         # 產出的追蹤紀錄、報表與規則檔（已加入 gitignore）

```

---

## 快速開始（Ubuntu 22.04 / 24.04 與 WSL2）

### 1. 安裝系統依賴套件

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential \
  binutils \
  python3 \
  python3-bpfcc \
  python3-jsonschema \
  libseccomp-dev \
  linux-headers-generic

```

> **WSL2 環境注意事項**：Microsoft 的 WSL2 核心未內建 `/sys/kernel/btf/vmlinux` 與對應版本標頭檔。執行時請務必將 `HDR_DIR` 指向 `linux-headers-generic`，並使用 `sudo -E /usr/bin/python3` 呼叫系統 Python（避免 Conda 或虛擬環境遮蔽系統安裝的 `python3-bpfcc` 與 `python3-jsonschema`）。

### 2. 下載專案並編譯示範目標與攻擊探針

```bash
git clone <your-repo-url> SandSmith
cd SandSmith

make -C targets/watchdog clean all
make -C probes clean all

```

### 3. 一鍵執行完整端到端管線（`src/cli.py all`）

```bash
export HDR_DIR=$(ls -d /usr/src/linux-headers-*-generic 2>/dev/null | tail -n 1)

sudo -E /usr/bin/python3 src/cli.py all \
  --target targets/watchdog/watchdog \
  --duration 5 \
  --transition-func enter_runtime_phase

```

### 4. 或分階段單獨執行

```bash
# 階段 1：Record 錄製（需要 root / CAP_BPF 權限）
export HDR_DIR=$(ls -d /usr/src/linux-headers-*-generic 2>/dev/null | tail -n 1)
sudo -E /usr/bin/python3 src/cli.py record \
  --target targets/watchdog/watchdog \
  --duration 5 \
  --output output/raw_trace.json

# 階段 2：Explain 符號解析與報表產生（不需 root）
/usr/bin/python3 src/cli.py explain \
  --input output/raw_trace.json \
  --explained-output output/explained_trace.json \
  --report-output output/explain_report.md

# 階段 3：Verify 規則匯出與攻擊驗證（不需 root；透過 libseccomp PR_SET_NO_NEW_PRIVS 套用）
/usr/bin/python3 src/cli.py verify \
  --input output/explained_trace.json \
  --docker-output output/seccomp_profile.json \
  --c-output output/seccomp_policy.c

```

---

## PoC 實測結果（`targets/watchdog/watchdog`，WSL2 核心 `6.18.x`）

### 白名單縮減量化成果

| 策略範圍 | 不重複 Syscall 數量 | 說明 |
| --- | --- | --- |
| 傳統 `strace` 全收策略（`init` ∪ `runtime`） | **21** | 將啟動與 ELF 載入器的 syscall 永久放行 |
| 僅 `init` 階段 | **18** | 啟動、動態連結器與讀取設定檔（`watchdog.c:38`） |
| 僅 `runtime` 階段（SandSmith 白名單） | **7** | `write`、`close`、`lseek`、`clock_nanosleep`、`exit_group`、`openat`、`newfstatat` |
| 成功移除的啟動期專用 syscall | **14** | `read`、`mmap`、`mprotect`、`munmap`、`brk`、`pread64`、`access`、`getpid`、`arch_prctl`、`set_tid_address`、`set_robust_list`、`prlimit64`、`getrandom`、`rseq` |
| **常態執行期白名單縮減率** | **66.7%** | 遠超 `>= 40%` 之預期目標 |

### 自動化資安與功能驗證（7/7 全數通過）

| 檢查項目 | 類別 | 未套用規則（Baseline） | 套用 SandSmith 規則後 | 結果 |
| --- | --- | --- | --- | --- |
| `docker_seccomp_json` | 規則檔稽核 | N/A | 合法（7 個 syscall、`SCMP_ARCH_X86_64`、預設 `ERRNO`） | **PASS** |
| `probe_execve` | 攻擊探針 | `ALLOWED (ESCAPED)` | `BLOCKED (SIGSYS)` | **PASS** |
| `probe_ptrace` | 攻擊探針 | `ALLOWED (PTRACE_ALLOWED)` | `BLOCKED (SIGSYS)` | **PASS** |
| `probe_network` | 攻擊探針 | `ALLOWED (NETWORK_ALLOWED)` | `BLOCKED (SIGSYS)` | **PASS** |
| `probe_unix_socket` | 攻擊探針 | `ALLOWED (UNIX_SOCKET_ALLOWED)` | `BLOCKED (SIGSYS)` | **PASS** |
| `probe_mount` | 攻擊探針 | `ALLOWED (MOUNT_NOT_SECCOMP_BLOCKED)` | `BLOCKED (SIGSYS)` | **PASS** |
| `runtime_heartbeat` | 正常負載 | `ALLOWED (RUNTIME_OK)` | `ALLOWED (RUNTIME_OK)` | **PASS** |

---

## 開發進度

* [x] **環境 PoC**：於 Ubuntu / WSL2 驗證 eBPF syscall + user-stack 追蹤與 `addr2line` DWARF 符號解析。
* [x] **階段 1（Record）**：建立 Draft-07 schema（`schemas/trace_profile.schema.json`）、`enter_runtime_phase()` uprobe 標記，以及具 WSL2 PID namespace 相容 `comm` 過濾與 `/proc/<pid>/maps` 快照功能的 Python+BCC 追蹤器（`src/recorder/collector.py`）。
* [x] **階段 2（Explain）**：完成 ELF/DWARF + `.dynsym` 符號解析器（`src/explainer/symbolizer.py`）與 Markdown 報表產生器（`src/explainer/report_gen.py`），達成 **66.7%** 白名單縮減率（`21 -> 7` 個 syscall）。
* [x] **階段 3（Verify）**：完成 Docker JSON 與 `libseccomp` C 規則匯出器（`src/verifier/exporter.py`）、5 支攻擊探針（`probes/`）及自動化驗證器（`src/verifier/runner.py`），7/7 檢查全數通過。
* [x] **階段 4（CLI 與文件）**：整合統一命令列工具（`src/cli.py`）、`.gitignore`、程式碼資安審查與可重現操作文件。

---

## 資安與工程規範

* **防止命令注入**：全專案零使用 `shell=True`、`os.system()` 或字串拼接指令；所有外部工具（`addr2line`、`nm`、`gcc`、`ausyscall`）皆透過明確的參數列表呼叫。
* **輸入與路徑驗證**：所有執行檔、追蹤紀錄、schema 與輸出路徑皆經 `os.path.abspath`/`os.path.realpath` 正規化與權限檢查；匯出 C 規則前皆以 `^[a-z][a-z0-9_]*$` 驗證 syscall 名稱並清理註解內容，防止程式碼注入。
* **無硬編碼機密**：儲存庫內不含任何 token、帳號密碼或 API key。
