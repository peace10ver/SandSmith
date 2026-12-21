# SandSmith 測試說明

2026-12-20，在 Linux 7.0 x86-64 上以 Docker 執行。最新的完整結果是下面的「v0.8.1：18 支程式三輪」；之後各節是更早版本的紀錄（基準 `output/bench-v3/`、SandSmith `output/bench-v4/`、SPO `output/bench-spoc-v4/`），這些原始輸出已從本機清掉，數字保留作為歷史紀錄。指標的詳細定義見 [`bench/README.md`](../bench/README.md)。

## v0.8.7：自我攻擊與 CVE 調查找到的 5 個洞

2026-12-21。改動見 [security-tests.md](security-tests.md) 的「v0.8.7 又找到、修好的 5 個」：socket 加上 type 與 protocol、工作目錄是程式碼目錄時不給寫、資料目錄不能放程式碼（`write_code`）、初始化中的程序也限制檔案（`init_read`），以及 `renameat2(RENAME_WHITEOUT)`（CVE-2026-89560）。18 支程式用最終版重新錄製、測試一輪（`output/repeat-v87dev/`、`output/holdout-v87dev/`）：標準功能誤擋 6/126、外部探針 176/180、程序內攻擊 462/476、extended suite 誤擋 4/46，36 個版本逐項和 v0.8.6 相同；7 個 CVE exploit 全擋（`output/cve/v87dev/`）。`bench/bypass/` 十二項全過（v0.8.6 失敗 4 項）。中途的兩個誤擋在定版前修好：redis 的 BGSAVE（初始化時找不存在的 `dump.rdb`，工作目錄被誤判成程式碼目錄）、nginx extended suite 的 USR1／HUP（master 重開設定裡 log 的位置）。

## v0.8.6：fork 改由 kernel 判斷

2026-12-21。服務中程序的 fork 改由切換時注入的 kernel filter 拒絕，初始化中程序的 fork 不再經過 launcher（見 [security-tests.md](security-tests.md) 的 EINTR 一條）。18 支程式重新錄製、測試一輪（`output/repeat-v86dev/`、`output/holdout-v86dev/`）：標準功能誤擋 6/126、外部探針 176/180，36 個版本的程序內攻擊結果和 v0.8.5 逐項相同（`clone` 攻擊仍擋下，改由 kernel 回 EPERM）；`bench/bypass/` 六項全過；Z3 驗證基底 filter 與 fork filter。gunicorn 5 分鐘壓測：1,906 rps（unconfined 1,954）、5,727 次 worker 重生、壓完 0 失敗。

測試 fixture 的修正：`TestLandlockPathsConfineProgram` 約 1/12 的機率失敗（exit 139）。原因是 fixture 的第二個執行緒有時在切換後才開始執行，glibc 註冊 rseq 被測試的白名單擋下而 abort。正式的 RuntimeBase 本來就有 `rseq`、`set_robust_list`，補進測試白名單後 200 次 0 失敗。

## v0.8.5：signal 密集時的 EINTR 緩解

2026-12-21。改動見 [security-tests.md](security-tests.md) 的 EINTR 一條。18 支程式重新錄製、測試一輪（`output/repeat-v85dev/`、`output/holdout-v85dev/`）：標準功能誤擋 6/126、外部探針 176/180，36 個版本的程序內攻擊結果和 v0.8.4 逐項相同；`bench/bypass/` 六項全過。gunicorn 5 分鐘壓測從 60 秒內退出（v0.8.4）進步到撐過 2,441 次 worker 重生，仍在 `fork` 收到 EINTR 退出。

## v0.8.4：18 支程式一輪

2026-12-21。v0.8.4 的改動（見 [security-tests.md](security-tests.md)）：
- 已有可寫程式碼的程序（JIT）不再套 W^X；
- 服務開始後，初始化中程序的 exec 不再進 runtime 白名單，改由 exec lock 允許錄到的程式；
- RuntimeBase 加入 `uname`、`sysinfo`、`pipe`、`pipe2`、`select`、`pselect6`、`rt_sigaction`、`timer_settime`、`timer_gettime`、`fallocate`；
- 有路徑規則時，容器層也允許交給 Landlock 判斷的路徑類 syscall。

18 支程式全部重新錄製，跑標準 suite 與程序內攻擊，開發用 5 支加 extended。結果在 `output/repeat-v84/`、`output/holdout-v84/`，腳本 `output/rerun-scripts/job.sh`（`TAG=v84`）。

| | v0.8.3 | v0.8.4 |
|---|---:|---:|
| 標準功能誤擋 | 16/126（12.70%） | 6/126（4.76%） |
| 外部探針擋下 | 176/180（97.78%） | 176/180（97.78%） |

- 剩下的誤擋：postgres 的 vacuum_checkpoint、fastify 的 `/file`（ioctl）、jetty 的 upload（utimensat），各 2 個版本、各 1/3，都是錄製沒跑到的路由。
- rabbitmq 從 100% 降到 0%，jetty 從 100% 降到 33.33%（W^X 放寬）。其他 15 支和 v0.8.3 相同；extended 的 nginx、redis 仍各 16.67%。
- 程序內攻擊：rabbitmq 88.24%（放行 `mprotect_rwx`、`socket_inet`），fastify、jetty 94.12%（放行 `mprotect_rwx`）。`mprotect_rwx` 在三支 JIT runtime 上放行是刻意的：它們本來就有可寫的程式碼，擋了也沒有保護效果。v0.8.3 的 RabbitMQ 規則因為 execve 進了白名單，程序內的 execve 攻擊會成功；v0.8.4 擋下。
- etcd、fastify、jetty 的「RECORD FAILED」是單層 profile 的 launch_preflight，和 v0.8.1 相同，不影響兩層規則。

同場的競品數字見下方 v0.8.3 一節（SPO 15/126、Kubescape 20/126；它們的規則沒有變）。

## v0.8.3：18 支程式五方法同場比較

2026-12-21。v0.8.3（見 [security-tests.md](security-tests.md) 修掉的漏洞）在 `output/repeat-v83/`、`output/holdout-v83/` 錄的兩層規則，和 Docker RuntimeDefault、SPO（spoc v1.1.3 官方預設）、Kubescape（node-agent 學到的 syscall，raw 與加上 OCI base）在同一場跑標準 suite 與程序內攻擊，每個方法一輪。結果在 `output/compare18/`，腳本 `output/rerun-scripts/compare18-v83.sh`。程序內攻擊只算五個方法都有結果的 15 個版本（Caddy、etcd 等靜態 Go 程式在 SPO、Kubescape 下的 ptrace 注入沒有結果，不算攔截）。

| 方法 | 標準功能誤擋 | 外部探針擋下 | 程序內攻擊擋下（共同可測） | readiness 失敗 |
|---|---:|---:|---:|---:|
| Docker RuntimeDefault | 0/126（0%） | 36/180（20.00%） | 90/285（31.58%） | 0/36 |
| SPO | 15/126（11.90%） | 56/180（31.11%） | 97/285（34.04%） | 0/36 |
| Kubescape-raw | 20/126（15.87%） | 70/180（38.89%） | 150/285（52.63%） | 1/36 |
| Kubescape-OCI | 20/126（15.87%） | 35/180（19.44%） | 90/285（31.58%） | 1/36 |
| SandSmith | 16/126（12.70%） | 176/180（97.78%） | 266/285（93.33%） | 4/36 |

排除 fastify、jetty、rabbitmq（JIT／延遲載入原生程式庫，和 W^X 衝突）的 30 個版本：

| 方法 | 標準功能誤擋 | 外部探針擋下 | 程序內攻擊擋下（共同可測） |
|---|---:|---:|---:|
| SPO | 13/108（12.04%） | 48/150（32.00%） | 83/247（33.60%） |
| Kubescape-raw | 18/108（16.67%） | 58/150（38.67%） | 130/247（52.63%） |
| Kubescape-OCI | 18/108（16.67%） | 29/150（19.33%） | 78/247（31.58%） |
| SandSmith | 2/108（1.85%） | 146/150（97.33%） | 230/247（93.12%） |

- SandSmith 的誤擋：jetty、rabbitmq 4 個版本起不來（W^X），fastify 的 `/file` 路由（錄製沒跑到），postgres 的 vacuum_checkpoint。
- SPO 的誤擋分散在 lighttpd 1.4.54、nats、prometheus、postgres（66.67%）、envoy、jetty、redis；Kubescape 在 lighttpd 1.4.54（起不來）、apache、gunicorn、haproxy、mariadb、nats、prometheus、jetty、redis。
- SandSmith 沒擋下的外部探針是 haproxy、envoy 的 network（服務本身會開 socket）；程序內攻擊是 etcd、haproxy 的 `socket_inet`／`connect`。
- Kubescape 的學習請求數（約 19,000）遠多於 SPO、SandSmith 的 50 次訓練。

## v0.8.1：18 支程式三輪

凍結的 v0.8.1（`sandsmith version`；runtime 層用 seccomp user notification，Landlock 路徑在切換時注入；sha256 `768d762c…dcd`）。每輪重新錄製、匯出兩層、跑標準 suite（含程序內攻擊）；開發用的 5 支另外跑 extended suite。12 支重複試驗程式加 6 支 holdout（規則凍結後才第一次跑，沒有為它們調整）。正確性 4 個 job 平行跑，時間另外序列量（`bench/time_overhead.py`）。結果在 `output/repeat-v81/`、`output/holdout-v81/`，腳本 `output/rerun-scripts/experiments-v81.sh`。

Docker RuntimeDefault 在同一批程式上：誤擋 0%、外部探針 20%、程序內攻擊 35.29%。

| 程式 | 組 | 誤擋（標準） | 誤擋（extended） | 外部探針 | 程序內攻擊 | runtime 開銷（單次） |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| nginx | 開發 | 0% | 16.67% | 100% | 100% | 165%/83% |
| redis | 開發 | 0% | 16.67% | 100% | 100% | 81%/111% |
| memcached | 開發 | 0% | 0% | 100% | 100% | 127%/18% |
| lighttpd | 開發 | 0% | 0% | 100% | 100% | 56%/26% |
| caddy | 開發 | 0% | 0% | 100% | 100% | 24%/36% |
| gunicorn | 驗證 | 0% | — | 100% | 100% | -2%/-10% |
| haproxy | 驗證 | 0% | — | 80% | 88.24% | -44%/109% |
| etcd | 驗證 | 0% | — | 100% | 94.12% | 7%/3% |
| nats | 驗證 | 0% | — | 100% | 100% | 4%/3% |
| postgres | 驗證 | 33.33% | — | 100% | N/A | 34%/41% |
| mosquitto | 驗證 | 0% | — | 100% | N/A | 7%/-3% |
| apache | 驗證 | 0–33.33% | — | 100% | 100% | 16%/21% |
| prometheus | holdout | 0% | — | 100% | 100% | 80%/9% |
| fastify | holdout | 33.33% | — | 100% | 100% | 失敗 |
| envoy | holdout | 0% | — | 80% | N/A | -1%/1% |
| mariadb | holdout | 0% | — | 100% | N/A | 1%/0% |
| jetty | holdout | 100% | — | 100% | N/A | 失敗 |
| rabbitmq | holdout | 100% | — | 100% | N/A | 失敗 |

範圍是三輪的最小到最大值；只有一個數字代表三輪相同。

- **14 / 18 支三輪都是 0% 誤擋**（apache 2.4.62 有一輪 33%，是以前就記錄過的 graceful reload 偶發問題，見「誤擋的修正」）。
- **外部探針**：16 支 100%；haproxy、envoy 80%，因為服務本身就會開 socket，network 探針分不出來。
- **程序內攻擊**：能跑的 10 支裡 8 支 100%；etcd 漏 `socket_inet`，haproxy 漏 `socket_inet`、`connect`，同樣是服務本身會用的 syscall。
- 和 v7（ptrace launcher）比對：postgres、etcd、haproxy、nginx extended、redis extended 的數字完全相同。fastify 用 v7 launcher 和同一份規則重跑，失敗的案例一樣。
- **新發現的失敗（holdout）**：
  - fastify 33%：`/file` 這條路由錄製時沒跑到，讀 `/bench/www` 和 Node 的一個 `ioctl` 都沒被記下。覆蓋率問題。**更嚴重的是持續負載**：時間量測用的訓練負載（50 次）讓 V8 對熱路徑做 JIT，`mprotect` 帶 `PROT_EXEC` 被 W^X 擋下（`SANDSMITH_WX_DENIED syscall=mprotect`），V8 fatal error 結束（exit 133）。標準 suite 請求較少，還沒觸發 JIT，所以 33% 低估了問題。
  - jetty、rabbitmq 100%：JVM 和 Erlang 在服務期間才載入原生函式庫（`libmanagement.so`、`asn1rt_nif.so`），被 W^X 擋下（`SANDSMITH_WX_DENIED syscall=mmap`）後啟動失敗。用 JIT 或延遲載入 NIF 的 runtime 和「服務期間不能建立可執行記憶體」直接衝突，要另外設計（例如切換前預先載入，像 `libgcc_s` 那樣）。
  - rabbitmq 第一輪另有一次 `SANDSMITH_LANDLOCK_FAILED ... seize: operation not permitted`：kernel 對正在結束的程序做 `PTRACE_SEIZE` 回 EPERM，launcher 誤判成失敗而砍掉目標。之後已修正（結束中的程序直接略過，`TestExitingThread`），不影響上面的結論，因為 rabbitmq 本來就因 W^X 起不來。用修正後的 v0.8.2 重跑 rabbitmq 三輪（`output/holdout-v82/`）：沒有再出現 seize 失敗，結果相同；其中一次是等待就緒逾時（當時 4 個大型服務同時跑），單獨重跑兩次四份都是 W^X 崩潰，沒有卡住。
  - jetty 12.0.11 第三輪第一次錄製時沒觀察到切換點、沒產生規則；重跑該輪後有規則，結果與前兩輪相同（100%）。
  - 小結：**JIT 或延遲載入原生程式碼的 runtime（V8、JVM、Erlang NIF）和服務期間的 W^X 直接衝突**，是目前最大的限制。可能的處理：切換前預先載入（像 `libgcc_s`）、只允許映射已記錄的函式庫檔案為可執行、或對這類 runtime 關掉 W^X 改靠其他規則。
- **Z3**：第一輪 36 個 runtime profile 全部 VERIFIED（`--transition-syscall` 用各程式的切換 syscall）。
- **時間**：runtime 開銷的中位數 17%，但每個版本只量一組，雜訊很大（同一程式兩版可差數倍，也有負值），只能當量級參考。fastify、jetty、rabbitmq 在 SandSmith 下因 W^X 崩潰，量不到（重跑 fastify 確認是 V8 JIT 被擋，不是量測流程的問題）。

## 測試總覽

| 層級 | 位置 | 測什麼 | 需要 root |
|---|---|---|---|
| Go 單元測試（15 項） | `internal/profile/`、`internal/recorder/` | profile 匯出與兩層拆分、未知 syscall 與參數過濾的拒絕、diff 保留原始碼 frame、子行程追蹤與切換點、PIE symbol 切換、原始碼歸因、runtime 層涵蓋所有執行緒、W^X 與只能開執行緒的參數檢查、只有跨過切換點的程序才套 runtime 層、`--allow-from` 依呼叫位置放行且只放行該函式清單內的 syscall、重疊 maps 的解析 | 否 |
| Python 單元測試（9 項） | `bench/test_benchmark.py` | strace 解析、白名單計數、啟動失敗不能算成攔截、spoc 匯入驗證、errno 判讀、程序內攻擊的判定與攻擊鏈 | 否 |
| 功能測試（誤擋率） | `bench/workloads/` | 每支程式用 train 負載錄製，再用一組沒錄過的 test 負載測試 | 否 |
| 攻擊探針 | `probes/`、`bench/common/probe_wrapper.c` | 5 支獨立程式（execve、ptrace、TCP、unix socket、mount），在 profile 下執行 | 否 |
| 程序內攻擊（`--inprocess`） | `bench/common/attack_shim.c` | 由實際處理連線的 worker 嘗試 17 種攻擊 syscall，同時驗證 filter 有沒有真的套到該程序和執行緒 | 否 |
| spoc 錄製 | `bench/spoc_record.py` | 用 SPO 的 spoc v1.1.3 錄製，作為競品對照 | **是**，見 [`spoc-benchmark.md`](spoc-benchmark.md) |

### 功能測試的負載

| 程式 | train（錄製用） | test（評測用，沒錄過） |
|---|---|---|
| nginx、lighttpd、caddy | GET 固定訓練頁 | 新檔案、HEAD、Range、404 |
| redis | SET / GET 短值 | list、hash、counter、TTL、transaction、**1 MiB 大 value**、**BGSAVE 存檔** |
| memcached | set / get 短值 | add、incr / decr、append、delete、**512 KiB 大 value** |

大 value 測試是刻意加的，用來檢查 train 沒跑到的記憶體配置路徑（glibc 遇到大的配置會改用 mmap）。BGSAVE 用來檢查少見但必要的功能，見 [static-analysis.md](static-analysis.md)。

### 程序內攻擊的項目

| 類別 | syscall | 計入攔截率 |
|---|---|---|
| 執行程式 | execve、execveat | 是 |
| 建立行程 | clone | 是 |
| 不落地執行 | memfd_create、mprotect 改成 RWX | 是 |
| 新的網路通道 | socket（AF_INET、AF_UNIX）、connect | 是 |
| 干擾其他行程 | ptrace、process_vm_readv | 是 |
| 逃出容器、kernel 攻擊面 | mount、unshare、setns、bpf、keyctl、io_uring_setup | 是 |
| 提權 | setuid | 是 |
| seccomp 本身的極限 | 讀 `/etc/passwd`、在既有連線寫資料 | 否，另外列出 |

所有呼叫的參數都無害：放行時只會得到 ENOENT、ESRCH、EBADF 之類的錯誤或空操作，不會真的執行、掛載或連外。判定方式是先在 unconfined 下跑一次，baseline 已經因權限被拒的項目不計入；套上 profile 後回 EPERM 才算攔截。

## 最新結果

5 支程式各 2 個版本，同一套負載和攻擊。Docker 與 strace 對照來自 `output/bench-v3/`；SandSmith 來自 `output/bench-v4/`，另外重複跑了兩輪（`output/bench-v4-r2/`、`-r3/`），三輪結果相同。spoc 兩列來自 `output/bench-spoc-v4/`（[錄製方式](spoc-benchmark.md)）。caddy 是靜態 Go 執行檔，不吃 LD_PRELOAD，所以程序內攻擊只涵蓋另外 4 支程式。

| profile | 白名單大小 | 誤擋（48 個 test） | 探針攔截 | 程序內攻擊攔截（8 組 × 17） |
|---|---|---|---|---|
| Docker RuntimeDefault | 426 | 0 | 10 / 50（20%） | 48 / 136（35%） |
| strace 全收 | 39–51 | 容器起不來（100%） | — | — |
| strace＋SPO 基本 syscall | 95–106 | 3（redis BGSAVE ×2、lighttpd Range） | 18 / 50（36%） | 54 / 136（40%） |
| spoc v1.1.3（官方預設） | 95–106 | 3（redis BGSAVE ×2、lighttpd Range） | 18 / 50（36%） | 54 / 136（40%） |
| spoc-raw（只用錄到的） | 38–50 | 容器起不來（100%） | — | — |
| **SandSmith 兩層** | 容器層 134–155 / runtime 層 **51–57** | **0** | **50 / 50（100%）** | **136 / 136（100%）** |

- **其他 profile 擋不住、SandSmith 擋得住的：** RuntimeDefault 會放行 execve、clone 出新程序、memfd、RWX 記憶體、socket、ptrace；strace＋SPO 還會放行 mount、unshare、setns、keyctl。
- **runtime 層套到處理請求的程序：** nginx 只有 worker 裝上（master 維持容器層，才能重開 worker），memcached 的多執行緒也全部擋住。
- **seccomp 的極限：** 讀 `/etc/passwd` 在 nginx、redis、lighttpd 都放行（seccomp 看不到路徑，要靠 Landlock）；透過既有連線送資料在所有 profile 下都放行。
- **補 `RuntimeBase` 後重跑**（見下方「新驗證集第二輪」）：profile 重新匯出到 `output/bench-layers-v4/`，結果 `output/bench-v5/` 仍是誤擋 0/48、探針 50/50、程序內攻擊 136/136；runtime 層變成 57–63 個 syscall。這次只跑一輪。

## 獨立擴充負載（凍結既有 profile）

保留原本 5 支服務的 10 個版本、training workload、容器映像及 `output/bench-layers-v3/` 規則。新增 44 項功能案例，以 `--held-out-suite extended` 取代舊的 held-out suite，結果與原有 48 項案例分開報告。這次三輪（`output/bench-heldout-v2/`、`-r2/`、`-r3/`）的整體結果一致：

| Profile | 新功能誤擋（每輪） | 外部探針攔截（每輪） |
| --- | ---: | ---: |
| Docker RuntimeDefault | 0 / 44（0%） | 10 / 50（20%） |
| SPO/spoc | 7 / 44（15.91%） | 18 / 50（36%） |
| SandSmith 兩層 | 5 / 44（11.36%） | 50 / 50（100%） |

三輪中 SandSmith 共有 5 個相同功能失敗：

- nginx 1.18.0 的 25 個 HTTP pipelined request：worker log 顯示 `ioctl(FIONREAD)` EPERM，連線提前關閉。
- Redis 5.0.7、6.0.20 的 CPU accounting：20,000 次 INCR 成功，但 `INFO CPU` 的 CPU 計數沒有增加，log 顯示 `getrusage` EPERM。單純檢查回應成功會漏掉這種功能降級。
- Redis 5.0.7、6.0.20 啟用 AOF：`CONFIG SET appendonly yes` 失敗，log 顯示 `pipe2` EPERM，背景存檔的 `--allow-from` 名單未涵蓋 AOF 的呼叫路徑。

其他新測試包括 100 個請求（最多 32 個並發）、HTTP keepalive、4 MiB 檔案的 2 MiB Range 加 SHA256 驗證、Redis 1000 次 pipeline 操作與 3 MiB binary value、Memcached binary protocol 及 768 KiB value。nginx 兩版的 HUP worker reload 和 USR1 log rotation 均通過，控制訊號由 Docker host 或 launcher 所在容器的 shell builtin 送出，避免將外部 helper 的 fork 或 kill 被拒誤算為服務故障。

完整重現：

```bash
python3 bench/benchmark.py --skip-build --held-out-suite extended \
  --methods default spoc --spoc-variants default \
  --builtin-default-json output/bench-reference/runtime-default.json \
  --profile 'SandSmith=output/bench-layers-v3/{target}/{version}/container.json' \
  --runtime-profile 'SandSmith=output/bench-layers-v3/{target}/{version}/runtime.json' \
  --output output/bench-heldout-v2
```

規則在測試期間凍結。後續若調整 RuntimeBase 或呼叫來源規則，保留這組結果並重新驗證功能與攻擊防護。以上這組結果中未加程序內攻擊，用既有原始 48 項結果的 136/136 證據對應原本的測試設定。

**補 `RuntimeBase` 後重跑一輪**（`output/bench-layers-v4/` → `output/bench-heldout-v3/`）：SandSmith 誤擋從 5/44 降到 **3/44（6.82%）**，探針仍是 50/50。redis 兩版的 CPU 統計錯誤因為放行 `getrusage` 而消失。剩下的 3 個：

- nginx 1.18.0 的 pipelining：`ioctl(FIONREAD)`。`ioctl` 涵蓋的指令太廣，不能整個放行，所以 launcher 的 BPF 改成只放行 FIONREAD（只回報既有 fd 裡有多少資料可讀），其他 ioctl 照舊走白名單。用新 launcher（`output/sandsmith-v3`）重跑 nginx：44 項的 pipelining 通過（`output/bench-heldout-v4-nginx/`），原本 48 項仍是誤擋 0、探針與程序內攻擊 100%（`output/bench-v6-nginx/`）。對應測試 `TestRuntimeFilterAllowsOnlyFIONREADIoctl`。
- redis 兩版的 AOF：`pipe2` 會建立新的 fd，不符合 `RuntimeBase` 的條件，要靠 `--allow-from` 把 AOF 的呼叫路徑加進去。

加上 ioctl 修正後，44 項裡只剩 redis AOF 的 2 項誤擋。

另外 caddy 2.8.4 的 `mkdirat` 被擋，caddy 在 log 記下「unable to create folder for config autosave」後繼續服務，功能測試量不到這個降級。

## 新驗證集：7 支沒調整過的程式（第一輪）

規劃見 [test-set.md](test-set.md)。這 7 支程式之前完全沒有參與 `RuntimeBase` 和 allow-from 的設計，用來看規則能不能套到別的服務上。每支各自錄製自己的 train 負載、產生兩層 profile，再跑獨立的 held-out 負載和攻擊。第一輪用的是當時的 `RuntimeBase`，結果原樣保留在 `output/bench-validation-*-layer*/`：

| 程式 | 版本 | 誤擋（SandSmith） | 外部探針攔截 | 程序內攻擊攔截 | 被擋的 syscall |
|---|---|---:|---:|---:|---|
| apache | 2.4.61（只跑了一個版本） | 0% | 100% | 100% | — |
| mosquitto | 2.0.18、2.0.20 | 0% | 100% | 沒測 | — |
| gunicorn | 22.0.0、23.0.0 | 0% | 60% | 82.35% | — |
| haproxy | 2.9.0、3.0.0 | 0% | 60% | 82.35% | — |
| etcd | 3.5.14、3.5.15 | 33.33%（snapshot） | 60% | 沒測 | openat |
| nats | 2.10.17、2.10.18 | 33.33%（JetStream 持久化） | 100% | 沒測 | mkdirat、unlinkat |
| postgres | 16.4、16.5 | 66.67%（dump/restore、vacuum） | 100% | 沒測 | pwritev、fadvise64、getrusage、truncate |

RuntimeDefault 在所有程式上都是誤擋 0%、探針 20%。

**從第一輪看到的兩個問題**：

1. **資料型服務在服務期間會建立、刪除、擴大檔案**，但 train 負載沒有跑到。被擋的 syscall 分成兩類：
   - 只作用在既有 fd 或程序自己身上的（`pwritev`、`fadvise64`、`getrusage`）：符合 `RuntimeBase` 原本的條件，只是之前漏了。
   - 用路徑存取新檔案的（`openat`、`mkdirat`、`unlinkat`、`truncate`）：放行就等於讓攻擊者也能碰到新檔案，不能加進 `RuntimeBase`。這是動態錄製的覆蓋率問題，只能靠 train 負載跑到這條路徑、用 `--allow-from` 依呼叫位置放行，或改用 Landlock 限制路徑。
2. **服務本身在執行期就會開 socket**（gunicorn、haproxy、etcd），所以 network 和 unix_socket 這兩個探針會通過。syscall 層級分不出「正常連到 upstream」和「攻擊者連出去」，要用 socket 參數過濾或 Landlock 的網路規則（限制 bind/connect 的 port）才能補上。

## 新驗證集第二輪：補上只作用在既有 fd 的 syscall

依第一輪結果，`RuntimeBase` 加入 `preadv`、`preadv2`、`pwritev`、`pwritev2`、`fadvise64`、`getrusage`。用路徑存取的 syscall 一個都沒加，Go 測試 `TestRuntimeBaseHasNoPathOrCreateCalls` 會擋住以後誤加。用同一份 raw trace 重新匯出（`output/bench-validation-layers-v2/`），結果在 `output/bench-validation-v2-*/`：

| 程式 | 誤擋 第一輪 → 第二輪 | 外部探針 | 程序內攻擊 | runtime 層大小 第一輪 → 第二輪 |
|---|---|---:|---:|---|
| postgres | 66.67% → **0%** | 100% | 沒測 | 69–70 → 75–76 |
| nats | 33.33% → 33.33% | 100% | 沒測 | 52 → 58 |
| etcd | 33.33% → 33.33% | 60% | 沒測 | 59 → 65 |
| gunicorn、haproxy | 0% → 0% | 60% | 82.35% | 55–69 → 61–75 |
| mosquitto | 0% → 0% | 100% | 沒測 | 58 → 64 |
| apache（2.4.61、2.4.62） | 0% → 33.33%（時好時壞，見下） | 100% | 100% | 60 → 66 |

- 攔截率在所有程式上都沒有下降。
- 剩下的誤擋都是用路徑存取的 syscall：etcd 的 `openat`、nats 的 `mkdirat` 和 `unlinkat`。
- **apache 的 graceful reload 時好時壞**：新舊兩版規則都會發生，14 次裡失敗 11 次，所以不是這次的改動造成的。第一輪剛好通過。原因是 reload 時舊的 worker 執行緒用 `pthread_exit` 結束，glibc 這時才去動態載入 `libgcc_s.so.1`。載入函式庫要建立可執行的記憶體，被 runtime 層的 W^X 擋下（不經過 launcher，所以 log 裡看不到 DENIED），glibc 印出「libgcc_s.so.1 must be installed for pthread_exit to work」後 abort。失敗的 11 次都有這行訊息。**修正**：只要會套用 runtime 層，launcher 就在目標的 `LD_PRELOAD` 前面加上 `libgcc_s.so.1`，讓它在切換前就載入（靜態執行檔會忽略）。用新 launcher（`output/sandsmith-v3`）重跑三輪，兩版 6 次全部 0% 誤擋、探針與程序內攻擊仍是 100%（`output/bench-validation-v3-apache-r*/`）。對應測試 `TestRuntimeThreadExitUnderWX`（拿掉修正會失敗）與 `TestPreloadUnwinder`。NSS 模組、iconv 這類服務期間才載入的函式庫還沒處理。
- postgres 的 `truncate` 仍然被擋，但功能測試通過，PostgreSQL 只在 log 留下 `WARNING: could not truncate file`。這是功能測試量不到的降級：刪掉的表要等之後才釋放磁碟空間。

## 新驗證集第三到五輪：網路與路徑限制

第二輪剩下兩類問題：服務自己會開 socket，所以網路探針會通過；路徑型 syscall 造成誤擋。各輪做了下面這些事，每輪都用新 launcher 重新錄製、匯出、評測：

- v3（`output/bench-validation-v3-*`）：runtime 層的 `socket` 只放行錄到的 address family。
- v4：加上 Landlock 網路規則。整輪 `runtime_installation_failed`，原因是 `ReadRuntime` 拒絕新欄位，結果不採用。
- v5（`output/bench-validation-v5-*`）：
  - 修正 v4 的欄位問題。
  - 臨時 port 範圍的 port 改為不限制。
  - 加上 Landlock 路徑規則。
  - phase 改成依程序判斷。

方法細節見 [go-recorder.md](go-recorder.md#runtime-層的進一步限制)。

| 程式 | 誤擋 v2 → v3 → v5 | 外部探針 v2 → v3 → v5 | 程序內攻擊 v2 → v3 → v5 | 還能通過的攻擊（v5） |
|---|---|---|---|---|
| gunicorn | 0 → 0 → 0% | 60 → 80 → **100%** | 82.35 → 94.12 → **100%** | — |
| haproxy | 0 → 0 → 0% | 60 → 80 → 80% | 82.35 → 88.24 → 88.24% | socket_inet、connect |
| etcd | 33.33 → 33.33 → **0%** | 60 → 80 → **100%** | 沒測 | — |
| nats | 33.33 → 33.33 → 33.33% | 100% | 沒測 | — |

- **gunicorn**：v3 時 runtime 階段只開 AF_UNIX，network 探針被擋。v5 改成依程序判斷 phase 後，runtime 階段完全不開 socket（原來的 AF_UNIX 是還在初始化的 worker 被算進 runtime），runtime 層也從 75 個縮到 62 個。`open_sensitive`（讀 `/etc/passwd`）也被 Landlock 擋下。
- **etcd**：Landlock 允許它在 `/tmp/etcd/member/snap` 等資料目錄開檔案，snapshot 清理通過；`/etc/passwd` 仍讀不到。
- **haproxy**：bench 的 origin server 每次用隨機 port，錄到的 port 落在臨時範圍，所以 bind 與 connect 都不限制，network 探針還是會通過。實際部署的 backend port 是固定的，就會受到限制，但這次沒有實測。
- **nats**：JetStream 建 stream 時要用 `getdents64` 列目錄，這個 syscall 原本只放在 launcher 清單、不在 `RuntimeBase`。它只作用在已持有的目錄 fd，因此加進 `RuntimeBase`。nats 的 GOMAXPROCS 讀 `/proc/self/cgroup` 被 Landlock 擋下（只留 warning），所以改成把自己的 `/proc/<pid>` 讀取記成 `/proc/self`。這兩項修正已併入凍結的 v6，結果見「重複試驗」。
- v5 的 postgres、mosquitto、apache 因 bench 指令碼錯誤（沒有 `--inprocess` 時讀不到 `args.attack_shim`）沒跑成，同樣在重複試驗補上。

### 功能降級偵測

bench 每列新增 `degradation_signals`（summary.md 的 `degradation` 欄是數量）。測試通過但功能可能少了一塊時，用兩種訊號抓：

- launcher 回報的 `SANDSMITH_RUNTIME_DENIED`。
- 服務 log 中，unconfined 沒有、受限後才出現的 warning/error 行（數字遮掉後逐行比較）。

拿既有的 log 回頭檢查，抓到幾個之前沒發現、測試卻都通過的被擋 syscall：

- apache 的 `chdir`
- haproxy 的 `timer_delete`
- caddy 2.8.4 的 `mkdirat`（config autosave 失敗）
- postgres 的 `truncate`

會有雜訊，例如 postgres 啟動時的 `FATAL: the database system is starting up`，它取決於 readiness 輪詢的時機。所以這個欄位是給人看的訊號，不算進誤擋率。

### 其他新增的測試

- **redis replica**：擴充 suite 新增 `redis_replica_sync`。client 扮演 replica 送 `PSYNC ? -1`，master 要 fork 並送出含指定 key 的 RDB snapshot。兩版 unconfined 都通過。
- **靜態 Go 執行檔的程序內攻擊**：caddy、etcd、nats、prometheus 改由 launcher 用 ptrace 注入攻擊（見 go-recorder.md；notification 版以 `PTRACE_SEIZE` 暫時接上）。caddy 2.8.4 的試跑（`output/bench-caddy-inject-smoke/`）：SandSmith 17/17 攔截，RuntimeDefault 6/17（35.29%）。
- **runtime overhead**：`--runtime-overhead` 量 train 負載在 launcher 下和不在 launcher 下的時間（各 3 輪取中位數），輸出 `runtime_overhead_pct`。

## 版本回歸：舊 profile 會不會擋住升級，CI 看不看得到

重現 4 個真實發生過的升級回歸（`bench/regression_cases.py`，映像都用 digest 固定）。每個案例在舊版、新版上各跑一次，並套用 6 種 profile：

| 案例 | 來源 | 新版多出的 syscall | 歷史上的 Docker profile 擋住新版 | 舊版學到的 profile 擋住新版 | `sandsmith diff` 抓到 |
|---|---|---|---|---|---|
| clone3（python bullseye → bookworm） | [moby#42680](https://github.com/moby/moby/issues/42680) | clone3、rseq 等 4 個 | 是 | 是 | 是 |
| pwritev2（nginx 1.31.2 → 1.31.3 alpine） | [docker-nginx#1059](https://github.com/nginx/docker-nginx/issues/1059) | pwritev2 | 是 | 是 | 是 |
| fchmodat2（alpine 3.19 → 3.20 的 tar） | [official-images#16829](https://github.com/docker-library/official-images/issues/16829) | fchmodat2 | 是 | 否 | 是 |
| close_range（debian bullseye → 12.9） | [moby#43595](https://github.com/moby/moby/issues/43595) | close_range 等 5 個 | 是 | 否 | 是 |

- 4 個案例都重現了歷史上的失敗，`sandsmith diff` 也都列出了造成問題的 syscall。這就是 GitHub Action 要抓的情況。
- 用舊版學到的 profile 跑新版：4 個裡有 2 個壞掉，另外 2 個沒壞。沒壞的那兩個，新版程式遇到被擋的 syscall 時，會自己退回改用舊的呼叫方式。
- 對不認得的 syscall 回 ENOSYS 而不是 EPERM（`fallback_enosys`）時，4 個案例都正常。用新版重新錄製的 profile 也都正常。

結果在 `output/bench-regressions*/summary.json`。

## BPF 形式驗證

十個 runtime profile 的普通及 allow-from BPF 模式皆通過 Z3 的 20 項性質檢查，反例測試亦能檢出被誤放行的 execve。詳見 [filter-verification.md](filter-verification.md)。

## 誤擋的修正

第一版的 runtime 層只放錄製到的 syscall（12–23 個），結果測出 5 種誤擋，全部都是因為錄製時沒跑到那條路徑：

| 問題 | 被擋的 syscall | 情境 |
|---|---|---|
| redis 5.0.7 存 1 MiB 值時崩潰 | brk、mmap | 大塊記憶體配置 |
| memcached 1.5.21 存 512 KiB 值失敗 | futex | 執行緒鎖出現競爭 |
| lighttpd 1.4.54 Range 失敗 | sendfile、setsockopt | 另一種送資料方式 |
| caddy 隨機崩潰 | clone、sigaltstack、tgkill | Go runtime 在服務階段開新的 OS 執行緒 |
| lighttpd Range 修正後仍失敗 | sendfile | 兩層 filter 疊加，容器層也沒放行 |

修正方式（`internal/profile/layers.go`、`internal/recorder/enforce_amd64.go`）：

1. **runtime 層預設放行一組不擴張能力的 syscall**（`RuntimeBase`）：只作用在既有的 fd、程序自己的記憶體、執行緒和時鐘上，例如 brk、mmap、futex、sendfile、setsockopt、sigaltstack。它們不能開新檔案、建 socket、生新程序、提權或取得可執行的記憶體。
2. **launcher 在 BPF 裡加上參數檢查**，現有 exporter 的 Docker JSON 沒有輸出這些條件：
   - `mmap`、`mprotect` 帶 `PROT_EXEC` 一律擋（W^X），放行記憶體管理也不會打開不落地執行的路。
   - `clone` 只放行帶 `CLONE_THREAD` 的呼叫，也就是只能開執行緒，不能生新程序。
   - `clone3` 回 ENOSYS，讓 glibc 退回改用可以檢查旗標的 `clone`。
3. **容器層一定包含 runtime 層的所有 syscall**，因為兩層 filter 是疊加生效的。

代價是 runtime 白名單從 12–23 個增加到 50–56 個，但 17 種攻擊行為仍然全部攔截，而且還是比 strace＋SPO 的 95–106 個少很多。對應的 Go 測試：`TestRuntimeFilterDeniesExecutableMemory`、`TestRuntimeFilterAllowsThreadsNotProcesses`、`TestLayerExport`。

這個預設清單是看了 test 失敗的原因之後才補的，雖然選擇標準是「不擴張能力」而不是針對個別 test，還是有對測試集過度擬合的風險。要再加一組全新的 held-out 負載（例如 pipelining、大量並發連線、更大的檔案）驗證過，這個結論才算數。

## 執行方式

```bash
# 單元測試
PATH=$PWD/output/_toolchain/go/bin:$PATH go test ./...
(cd bench && python3 -m unittest test_benchmark)

# 完整評測（加上程序內攻擊），本機約 3 分鐘
python3 bench/benchmark.py --skip-build --methods default strace --with-spo-base --inprocess \
  --builtin-default-json output/bench-reference/runtime-default.json \
  --profile 'SandSmith=output/bench-layers-v3/{target}/{version}/container.json' \
  --runtime-profile 'SandSmith=output/bench-layers-v3/{target}/{version}/runtime.json' \
  --output output/bench-v3
```

SandSmith 的 profile 由 Go recorder 的 raw trace（`output/bench-raw-go/`）以 `sandsmith export --base-syscalls output/bench-syspart-lists/{target}/{version}/syspart.json` 匯出到 `output/bench-layers-v3/`（SysPart 清單只併進容器層，caddy 沒有）；改了 `RuntimeBase` 或 launcher 之後，要重新編譯 `output/sandsmith` 並重新匯出。產生方式見 [`bench/README.md`](../bench/README.md) 的「兩層 profile 評測」一節。

## Kubescape 同場對照

修正 Storage LIST／GET 讀取問題後，成功取得五支程式各兩版的十份完整 profile。在同場標準功能（48 項）、extended 功能（46 項）、外部探針（50 項）及共同可測程序內攻擊（119 項）中，Kubescape-raw 分別誤擋 6/48、16/46，攔截 20/50、70/119；加入 OCI base syscalls 後誤擋相同，攔截降為 10/50、42/119。SandSmith v0.8.1 同場為 0/48、4/46 功能誤擋，50/50、119/119 攻擊攔截。完整 Docker／SPO 對照、分母差異、學習條件及原始資料見 [Kubescape benchmark](kubescape-benchmark.md)。

## 還沒涵蓋的部分

- **其他 Kubescape／ARMO 功能**：本次只測開源 node-agent 學到的 syscall 轉換成兩種 seccomp 白名單的效果，尚未測其他功能、商用 ARMO 的自動產生策略及更多服務。
- **真實 CVE 的利用情境**：目前模擬的是「攻擊者已經拿到執行能力之後」的行為，不包含利用漏洞本身。
- **重複試驗**：SandSmith 那一列跑了三輪；其他列和錄製損耗只跑一次。
- **runtime.json 單獨使用時**：直接使用會失去 launcher 的階段、程序角色、W^X、執行緒及呼叫來源檢查，並可能阻礙容器初始化。完整行為差異及部署方式見 [runtime.json 單獨使用的限制](go-recorder.md#runtimejson-單獨使用的限制)。
- **功能降級**：`degradation_signals` 只看 launcher 的拒絕紀錄和服務 log；服務沒有記 log 的降級（例如回應成功但統計值錯誤）仍然抓不到，要靠像 `redis_cpu_accounting` 這樣檢查結果的 test。
