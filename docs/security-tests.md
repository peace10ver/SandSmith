# 安全測試與限制

## 公開漏洞重現

環境為 Linux 7.0 x86-64、Docker。`bench/cve.py` 以錄好的規則啟動服務，先送 5 次正常 workload，再發送 exploit。只計入 baseline 可利用的案例，啟動失敗及無結果不算攔截。共 7 個 exploit（PostgreSQL 兩版分別計入），v0.8.3、v0.8.6、v0.8.7 結果一致。

| 漏洞 | 攻擊 | 不設防 | Docker 預設 | SPO | Kubescape | SandSmith |
| --- | --- | --- | --- | --- | --- | --- |
| Apache 2.4.49 CVE-2021-41773 | 路徑穿越讀 `/etc/passwd` | 打穿 | 打穿 | 打穿 | 打穿 | **擋下** |
| 同上 | mod_cgid RCE（`/bin/sh`） | 打穿 | 打穿 | 擋下 | 擋下 | 擋下 |
| Apache 2.4.50 CVE-2021-42013 | 路徑穿越讀 `/etc/passwd` | 打穿 | 打穿 | 打穿 | 打穿 | **擋下** |
| 同上 | mod_cgid RCE | 打穿 | 打穿 | 擋下 | 擋下 | 擋下 |
| Ubuntu redis 5.0.7 CVE-2022-0543 | Lua 沙箱逃逸 `io.popen("id")` | 打穿 | 打穿 | 擋下 | 擋下 | 擋下 |
| PostgreSQL 16.4／16.5 | `COPY ... FROM PROGRAM 'id'`（CVE-2019-9193，有爭議） | 打穿 | 打穿 | 擋下 | 擋下 | 擋下 |

Apache 讀檔由 Landlock 路徑授權擋下。RCE 類由限制 fork、socket 或 exec 擋下；Redis 的 Lua exploit 改用已載入的 liblua soname 後繞過開檔限制，但 fork 仍須匹配 BGSAVE 的 allow-from 呼叫鏈。

規則已附在 `demo/profiles/`。`benchmark.py` 這一步用來建置映像：

```bash
CGO_ENABLED=0 go build -o output/sandsmith ./cmd/sandsmith
python3 bench/benchmark.py --target apache-cve --target redis-cve --target postgres \
  --methods default --output output/cve-images
python3 bench/cve.py --target apache-cve --target redis-cve --target postgres \
  --output output/cve/recheck
```

## 自我攻擊

| 版本 | 發現的問題 | 修正 |
| --- | --- | --- |
| v0.8.3 | /etc 授權過寬 | 直屬檔案採逐檔授權 |
| v0.8.3 | 注入遭中斷的 accept 提早放行 | 未完成 confinement 的程序通知暫存；io_uring kernel worker 略過以免卡在 syscall entry |
| v0.8.3 | io_uring 可繞過 seccomp 開 UDP socket | 配對 profile 預設移除 io_uring 介面 |
| v0.8.3–4 | 被劫持的初始化 master 可 exec shell；helper exec 被誤算為 runtime | 透過 Landlock exec lock 允許目標、interpreter 與觀察到的 init/helper exec |
| v0.8.4–6 | 初始化 signal storm 導致 EINTR，Gunicorn arbiter 退出 | WAIT_KILLABLE_RECV、ERESTARTSYS、RuntimeBase、每程序 fork filter |
| v0.8.7 | 只檢查 socket family 可開 UDP；只檢查 type 仍可開 SCTP/MPTCP | 檢查 family、type、protocol |
| v0.8.7 | 工作目錄被錯當資料目錄 | 已載入程式碼或設定的工作目錄需有實際寫入才授權 |
| v0.8.7 | 可寫資料目錄植入 script/.so 後於重啟執行 | `write_code` 控制可執行映射及 exec |
| v0.8.7 | 被劫持的 master 讀寫未錄製路徑 | `init_read` 與 write、現有寫入 fd 目錄的 Landlock 限制 |
| v0.8.7 | Landlock overlayfs whiteout 路徑（CVE-2026-89560，既有調查） | renameat2 帶 RENAME_WHITEOUT 送 supervisor，預設拒絕 |

CI 的 `bench/bypass/run.sh` 編譯六支自我攻擊程式，先錄製，再於 `sandsmith run` 下攻擊自己。12 項全部通過，包括 io_uring、parent exec 及讀寫、helper reload、/proc/self/mem、UDP、約 60 種 escape、foreign ABI、launcher 失效與重啟持久化。

```bash
CGO_ENABLED=0 go build -o output/sandsmith ./cmd/sandsmith
docker build -t sandsmith-bench-base:1 -f bench/common/Dockerfile .
bench/bypass/run.sh output/sandsmith
```

Escape 項目見 [escape.c](../bench/bypass/escape.c)。

## 已知的安全邊界

- **並行 confinement**：切換後、Landlock/fork filter 注入完成前，其他 thread 仍可能直接執行 base BPF 放行的呼叫。已有 kernel 重現及通知 interleaving 的抽象反例，見 [formal verification](filter-verification.md#phase-與-concurrency-verification)。
- **已授權資源**：可讀資料、既有 fd 與連線仍可能被濫用。Landlock 網路規則限 TCP；初始化階段開啟且被繼承的 UDP socket 可用於外洩。初始化程序也可能使用 UDP。
- **合法 exec 與 JIT**：正常 workload 若允許建立程序或執行指令，RCE 防護範圍會放寬。已有可寫程式碼的 JIT 可建立可執行記憶體；仍受其餘規則限制。
- **持久化防護**：write_code 依錄製時的路徑判斷 exec 與可執行 mmap，指標記憶體可發生 TOCTOU，mprotect 變更現有 file mapping 為 executable 亦不在其檢查範圍。
- **呼叫鏈例外**：stack 由 tracee 控制，有效 call-preceded gadget 可能偽造來源。應限定每個函式的 syscall 清單。顯式 allow-from 也能擴充 guarded syscall 的權限。
- **io_uring**：使用 --allow-io-uring 會恢復 ring 操作，部分不進入 seccomp/ptrace 的開檔可能未被錄製。
- **路徑與相容性**：未知路徑、更新後的新目錄及低頻功能可能被拒絕。已開啟 fd 的權限與 kernel 版本也會影響防護。
- **Kernel 與環境**：容器 capabilities、DAC、外層 seccomp 與 kernel 實作共同影響結果。Launcher 若失效，需通知的呼叫無法繼續；base BPF 的直接放行路徑仍取決於程序是否終止。

功能誤擋、官方 Redis 測試與長時間負載結果見[評測結果](testing.md)。
