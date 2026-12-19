<<<<<<< HEAD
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
=======
# SandSmith — Explainable & Verifiable Seccomp Sandbox Generator

**SandSmith** is a Linux developer security tool that automates generating **tight, explainable, and automatically verified** seccomp syscall whitelists for Linux binaries and AI Agent execution environments.

Instead of blindly copying raw `strace` logs (which permanently admit dangerous startup/loader syscalls such as `execve`, `mmap`, and `mprotect`) or hand-writing brittle rules, SandSmith splits execution into **`init`** and **`runtime`** phases using eBPF, attributes every syscall back to its source/libc call site, exports Docker & `libseccomp` policies, and verifies them with live attack probes.

---

## Architecture (3-Stage Pipeline)

```text
Target ELF Binary (e.g. targets/watchdog/watchdog)
        │
        ▼
[1. Record]  src/recorder/collector.py (Python + BCC eBPF)
             - tracepoint:raw_syscalls:sys_enter + BPF_F_USER_STACK
             - uprobe on enter_runtime_phase() splits init vs. runtime
             - snapshots /proc/<pid>/maps & validates schemas/trace_profile.schema.json
        │  output/raw_trace.json
        ▼
[2. Explain] src/explainer/symbolizer.py + report_gen.py
             - resolves syscall IDs (x86_64 / aarch64)
             - maps PIE/non-PIE offsets & runs batched addr2line (+ nm -D fallback)
             - generates human-readable attribution & whitelist reduction stats
        │  output/explained_trace.json + output/explain_report.md
        ▼
[3. Verify]  src/verifier/exporter.py + runner.py + probes/
             - exports Docker Seccomp Profile JSON & libseccomp C policy
             - compiles & runs attack probes (execve, ptrace) + normal runtime workload
             - confirms blocked attacks trigger SIGSYS with zero false positives
           output/seccomp_profile.json + output/seccomp_policy.c
```

---

## Directory Structure

```text
SandSmith/
├── README.md
├── .gitignore
├── schemas/
│   └── trace_profile.schema.json   # Draft-07 data contract for raw traces
├── targets/
│   └── watchdog/
│       ├── watchdog.c              # Demo target with enter_runtime_phase() marker
│       └── Makefile
├── probes/
│   ├── probe_execve.c              # Attack probe: unauthorized /bin/sh spawn
│   ├── probe_ptrace.c              # Attack probe: ptrace(PTRACE_TRACEME)
│   └── Makefile
├── src/
│   ├── cli.py                      # Unified CLI (record / explain / verify / all)
│   ├── recorder/
│   │   └── collector.py            # eBPF/BCC syscall & ustack collector
│   ├── explainer/
│   │   ├── symbolizer.py           # /proc/<pid>/maps + addr2line + dynsym resolver
│   │   └── report_gen.py           # Markdown explainability report generator
│   └── verifier/
│       ├── exporter.py             # Docker JSON & libseccomp C policy exporter
│       └── runner.py               # Automated attack & runtime verification runner
└── output/                         # Generated traces, reports & profiles (gitignored)
```

---

## Quick Start (Ubuntu / WSL2)

### 1. Prerequisites

Install required system packages on Ubuntu / WSL2:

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

> **WSL2 Note**: Microsoft's WSL2 kernel does not ship `/sys/kernel/btf/vmlinux` or matching kernel-specific headers. Always export `HDR_DIR` pointing to `linux-headers-generic` and invoke `/usr/bin/python3` under `sudo -E` (so system `python3-bpfcc` and `python3-jsonschema` are used even if a virtual environment or Conda is active).

### 2. Clone & Build Demo Target and Probes

```bash
git clone <your-repo-url> SandSmith
cd SandSmith

make -C targets/watchdog clean all
make -C probes clean all
```

### 3. Run the Full End-to-End Pipeline (`src/cli.py all`)

```bash
export HDR_DIR=$(ls -d /usr/src/linux-headers-*-generic 2>/dev/null | tail -n 1)

sudo -E /usr/bin/python3 src/cli.py all \
  --target targets/watchdog/watchdog \
  --duration 5 \
  --transition-func enter_runtime_phase
```

### 4. Or Run Each Stage Individually

```bash
# Stage 1: Record (requires root / CAP_BPF)
export HDR_DIR=$(ls -d /usr/src/linux-headers-*-generic 2>/dev/null | tail -n 1)
sudo -E /usr/bin/python3 src/cli.py record \
  --target targets/watchdog/watchdog \
  --duration 5 \
  --output output/raw_trace.json

# Stage 2: Explain (unprivileged)
/usr/bin/python3 src/cli.py explain \
  --input output/raw_trace.json \
  --explained-output output/explained_trace.json \
  --report-output output/explain_report.md

# Stage 3: Verify (unprivileged; uses libseccomp PR_SET_NO_NEW_PRIVS)
/usr/bin/python3 src/cli.py verify \
  --input output/explained_trace.json \
  --docker-output output/seccomp_profile.json \
  --c-output output/seccomp_policy.c
```

---

## Verified PoC Results (`targets/watchdog/watchdog` on WSL2 Kernel `6.18.x`)

### Quantitative Whitelist Reduction

| Policy Scope | Distinct Syscalls | Notes |
| --- | ---: | --- |
| Naive `strace`-all policy (`init` ∪ `runtime`) | **21** | Admits startup & ELF loader syscalls forever |
| `init` phase only | **18** | Startup, dynamic linker, config read (`watchdog.c:38`) |
| `runtime` phase only (SandSmith whitelist) | **7** | `write`, `close`, `lseek`, `clock_nanosleep`, `exit_group`, `openat`, `newfstatat` |
| Eliminated startup-only syscalls | **14** | `read`, `mmap`, `mprotect`, `munmap`, `brk`, `pread64`, `access`, `getpid`, `arch_prctl`, `set_tid_address`, `set_robust_list`, `prlimit64`, `getrandom`, `rseq` |
| **Runtime Whitelist Reduction** | **66.7%** | Exceeds target of `>= 40%` |

### Automated Security & Functional Verification

| Check | Category | Baseline (No Policy) | With SandSmith Policy | Result |
| --- | --- | --- | --- | --- |
| `docker_seccomp_json` | Profile Audit | N/A | Valid (7 syscalls, `SCMP_ARCH_X86_64`, `default=ERRNO`) | **PASS** |
| `probe_execve` | Attack Probe | `ALLOWED (ESCAPED)` | `BLOCKED (SIGSYS)` | **PASS** |
| `probe_ptrace` | Attack Probe | `ALLOWED (PTRACE_ALLOWED)` | `BLOCKED (SIGSYS)` | **PASS** |
| `runtime_heartbeat` | Normal Workload | `ALLOWED (RUNTIME_OK)` | `ALLOWED (RUNTIME_OK)` | **PASS** |

---

## Security & Engineering Hygiene

- **No shell injection**: Zero uses of `shell=True`, `os.system()`, or string-concatenated shell commands; all external tools (`addr2line`, `nm`, `gcc`, `ausyscall`) are invoked via explicit argument lists.
- **Input & path validation**: All binary, trace, schema, and output paths are normalized with `os.path.abspath`/`os.path.realpath` and validated before use; syscall names are checked against `^[a-z][a-z0-9_]*$` before C code generation.
- **No hardcoded secrets**: Zero tokens, credentials, or API keys anywhere in the repository.
>>>>>>> 4e0dc54 (feat: complete Stage 4 unified CLI, security audit, and README)
