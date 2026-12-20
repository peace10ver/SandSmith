# SandSmith 測試說明

2026-12-20。基準結果來自 `output/bench-v3/`，SandSmith 最新結果來自 `output/bench-v4/`，SPO 來自 `output/bench-spoc-v4/`，在 Linux 7.0 x86-64 上以 Docker 執行。指標的詳細定義見 [`bench/README.md`](../bench/README.md)。

## 測試總覽

| 層級 | 位置 | 測什麼 | 需要 root |
|---|---|---|---|
| Go 單元測試（15 項） | `internal/profile/`、`internal/recorder/` | profile 匯出與兩層拆分、未知 syscall 與參數過濾的拒絕、diff 保留原始碼 frame、子行程追蹤與切換點、PIE symbol 切換、原始碼歸因、TSYNC 套到所有執行緒、W^X 與只能開執行緒的參數檢查、只有跨過切換點的程序才套 runtime 層、`--allow-from` 依呼叫位置放行且只放行該函式清單內的 syscall、重疊 maps 的解析 | 否 |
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

## 還沒涵蓋的部分

- **Kubescape 的結果**：本機 node-agent 收不到事件，profile 全空，尚未取得結果。spoc 的列來自 `output/bench-spoc-v4/`。
- **caddy 的程序內攻擊**：要改用 ptrace 從外部注入。
- **真實 CVE 的利用情境**：目前模擬的是「攻擊者已經拿到執行能力之後」的行為，不包含利用漏洞本身。
- **重複試驗**：SandSmith 那一列跑了三輪；其他列和錄製損耗只跑一次。
- **runtime.json 單獨使用時**：直接使用會失去 launcher 的階段、程序角色、W^X、執行緒及呼叫來源檢查，並可能阻礙容器初始化。完整行為差異及部署方式見 [runtime.json 單獨使用的限制](go-recorder.md#runtimejson-單獨使用的限制)。
- **其他少見功能**：redis replica、nginx 日誌輪替還沒有對應的 test。
- **功能降級**：redis `INFO` 的 `getrusage` 在 runtime 層被擋，回應仍然成功但 CPU 統計不正確，誤擋率算不到這種情況。
