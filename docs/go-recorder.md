# 使用指南

## 環境與建置

- Launcher 需 Linux 5.8+；Landlock 檔案規則需 ABI 1（5.13+），TCP port 規則需 ABI 4（6.7+）。
- amd64 支援完整 enforcement；arm64 不支援 `run`。

```bash
tools/install-deps.sh go
export PATH="$PWD/output/_toolchain/go/bin:$PATH"
CGO_ENABLED=0 go build -o output/sandsmith ./cmd/sandsmith
go test ./...
```

[install-deps.sh](../tools/install-deps.sh) 固定 Go、spoc、kind、kubectl、helm 的版本及 SHA-256。評測另需 Docker、Python 3、GCC。工具與測試輸出位於 `output/`。

## CLI

| 命令 | 用途與主要選項 |
| --- | --- |
| `record` | ptrace 追蹤 fork／clone／exec，`--output` 輸出 raw trace，`--explained-output` 同時輸出 rich trace |
| `explain --input RAW` | 以 DWARF CFI、frame pointer、Go PCLN 解析呼叫鏈，`--report-output` 產生 Markdown |
| `export --input TRACE` | `--output` 輸出 OCI JSON，`--runtime-output` 產生配對的兩層規則，`--c-output` 選擇性輸出 C policy |
| `run --runtime-profile RUNTIME` | 套用 runtime filter 與 Landlock |
| `diff --base A --head B` | 比較 syscall，包含已解析的原始碼位置；`--phase` 選 all、init、runtime，`--format json` 保留完整來源 |
| `recommend --trace TRACE --runtime-profile RUNTIME` | 從額外錄製提出 `--allow-from` 候選 |

- 切換點用 `--transition-syscall accept4`（以程序為單位）或 `--transition-after 2s`（`run` 在期限後各程序的下一次通知觸發）；`record` 在 amd64 另支援 `--transition-func SYMBOL`。錄製與執行應使用相應的切換點。
- `export`、`diff`、`recommend` 可讀 raw 與 rich trace。
- 呼叫鏈解析可能因符號、CFI 或訊號堆疊而不完整。
- `record --scalar-evidence` 另記錄 guard 相關純量（socket、clone、mmap、mprotect、ioctl、renameat2）與 syscall 的成功／errno，供 [availability verification](filter-verification.md#availability-verification) 使用，不含指標內容及應用資料。

## 兩層規則與 phase transition

- **容器層**由 OCI seccomp 從啟動套用，包含 init/runtime 觀察集合、OCI 與 launcher 需求及 RuntimeBase。
- **runtime 層**在目標 exec 前安裝 cBPF，直接放行符合條件的服務 syscall，其餘以 seccomp user notification 交給 supervisor：初始化程序放行，服務程序依白名單及參數判斷。
- **切換點**由 syscall 或時間觸發。以 PID 與 start time 辨識程序，子程序沿用最近已知祖先的 phase；找不到已知祖先而服務已啟動時採 runtime。
- **Confinement** 在切換時以 ptrace 逐執行緒注入 Landlock 與 fork filter。通知暫存至注入完成；注入失敗時嘗試終止目標。仍有[已重現的並行風險](filter-verification.md#phase-與-concurrency-verification)。
- **exec lock** 在首次服務開始後限制其他初始化程序可執行的程式及檔案路徑，仍允許 master reload 及已錄製的 helper。

部署時，容器層傳給 OCI runtime，runtime 層傳給 launcher。兩層會疊加，外層需涵蓋內層直接放行的 syscall。不要把 runtime JSON 直接用於 Docker：它會在初始化時就生效，且缺少階段、呼叫來源、W^X、fork 注入及 Landlock 控制。

### Runtime policy

| 限制 | 行為 |
| --- | --- |
| RuntimeBase | 放行既有 fd、記憶體、執行緒與時鐘等基礎操作 |
| W^X、clone | 可執行記憶體交由 supervisor 判斷，已有 JIT 可寫程式碼時放寬；服務 fork 由注入的 filter 或 `--allow-from` 判斷，clone3 回 ENOSYS |
| Socket | 限制錄到的 family、type、protocol，忽略 NONBLOCK/CLOEXEC；inet 預設 TCP／UDP protocol 與 0 等價 |
| TCP | 整棵程序樹共用錄到的 bind/connect port；使用動態 port 的方向不限制 |
| Landlock 路徑 | `read` 為服務期讀取路徑；`write` 為錄到的寫入目錄或純資料工作目錄。/etc 逐檔授權，/proc 不授權寫入；runtime 的路徑 syscall 由 Landlock 判斷 |
| 初始化程序 | `init_read` 記錄未服務程序的讀取路徑；首次服務開始後只允許 init_read、read、write 及當下開啟寫入的檔案所在目錄 |
| 持久化 | `write_code` 記錄訓練時載入程式碼的可寫目錄，其他可寫目錄中的 exec／可執行檔 mmap 由 launcher 拒絕 |
| Whiteout | 帶 RENAME_WHITEOUT 的 renameat2 走 supervisor，預設拒絕 |
| io_uring | 預設從兩層規則移除三個 io_uring syscall；`export --allow-io-uring` 可保留 |

缺少 type／protocol 或 `init_read` 欄位的 profile，不套用對應的檢查。防護邊界及測試見[安全測試](security-tests.md)。

### Docker 部署

應在與部署一致的容器內錄製，以保留相同路徑及環境。以 watchdog 為例：

```bash
mkdir -p output/docker-demo
CGO_ENABLED=0 go build -o output/docker-demo/sandsmith ./cmd/sandsmith
gcc -g -O0 -static -fno-omit-frame-pointer targets/watchdog/watchdog.c -o output/docker-demo/watchdog
docker build -t sandsmith-bench-base:1 -f bench/common/Dockerfile .

docker run --rm --network none --cap-drop=ALL --user=65534:65534 \
  --security-opt no-new-privileges --security-opt seccomp=unconfined \
  --mount "type=bind,source=$PWD/output/docker-demo,target=/bench,readonly" \
  sandsmith-bench-base:1 /bench/sandsmith record --transition-syscall clock_nanosleep \
  --output - -- /bench/watchdog > output/docker-demo/trace.json
output/docker-demo/sandsmith export --input output/docker-demo/trace.json \
  --output output/docker-demo/container.json --runtime-output output/docker-demo/runtime.json

docker run --rm --network none --cap-drop=ALL --user=65534:65534 \
  --security-opt no-new-privileges --security-opt "seccomp=$PWD/output/docker-demo/container.json" \
  --mount "type=bind,source=$PWD/output/docker-demo,target=/bench,readonly" \
  sandsmith-bench-base:1 /bench/sandsmith run --runtime-profile /bench/runtime.json \
  --transition-syscall clock_nanosleep -- /bench/watchdog
```

容器層允許 launcher 所需的 ptrace 等 syscall，launcher 為目標祖先，通常無需 CAP_SYS_PTRACE。Kubernetes Localhost profile 與 demo 見[操作方式](../demo/README.md)。

## 少見功能與靜態分析

低頻功能（Redis BGSAVE、AOF rewrite、nginx reload 等）若未錄到，可能被拒絕。針對該功能額外錄製後，以推薦器提出例外：

```bash
output/sandsmith recommend --trace extra-trace.json --runtime-profile output/runtime.json
```

審核後把 `--allow-from FUNC=SYSCALL,...` 傳給 `run`，可重複。函式與 syscall 清單同時匹配才放行。Stack 檢查會驗證 syscall/call 指令，但 call-preceded ROP 仍可能偽造呼叫鏈。execve、socket、ptrace 等高風險呼叫只列為人工審閱項目。推薦與驗證應使用不同的 workload。

SysPart 靜態分析可作為覆蓋率線索，或透過 `export --base-syscalls` 補容器層：

```bash
docker build -t sandsmith-syspart:1 tools/syspart
tools/syspart/analyze.sh ./redis-server aeMain > redis.txt
```

分析環境的函式庫須與目標相同（建置 ARG `BASE`）。實測結果見[評測](testing.md#靜態分析)。

## GitHub Action

[action.yml](../action.yml) 比較兩份以相同 workload 錄出的 trace。新增 syscall 時 check 失敗，job summary 的報告附原始碼位置。

```yaml
name: Syscall review
on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled]
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
      - name: Extract baseline
        env:
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: git show "$BASE_SHA:security/trace.json" > "$RUNNER_TEMP/base-trace.json"
      - uses: peace10ver/SandSmith@REF
        with:
          base: ${{ runner.temp }}/base-trace.json
          head: security/trace.json
          phase: runtime
          fail-on-added: ${{ contains(github.event.pull_request.labels.*.name, 'syscall-change-approved') && 'false' || 'true' }}
```

將 REF 改為 commit SHA。審核後加上 `syscall-change-approved` label 即放行。`base`、`head` 必填，`phase` 預設 all；輸出為 `added-count`、`removed-count`、`report-path`。Repo 自身的 CI 另有 [formal 檢查](filter-verification.md#ci)。
