# 使用指南

## 環境與建置

Linux 的 ptrace recorder 使用 `PTRACE_GET_SYSCALL_INFO`；launcher 需 Linux 5.8+。amd64 支援完整 enforcement，arm64 可編譯 recorder／explainer／exporter。Landlock 檔案規則需 ABI 1（5.13+），TCP port 規則需 ABI 4（6.7+）。

```bash
tools/install-deps.sh go
export PATH="$PWD/output/_toolchain/go/bin:$PATH"
CGO_ENABLED=0 go build -o output/sandsmith ./cmd/sandsmith
go test ./...
```

[install-deps.sh](../tools/install-deps.sh) 固定 Go、spoc、kind、kubectl、helm 的版本及 SHA-256。評測另需 Docker、Python 3、GCC，工具與測試輸出位於 `output/`。

## CLI

| 命令 | 用途與主要選項 |
| --- | --- |
| `record` | ptrace 追蹤 fork／clone／exec，`--output` 輸出 raw trace，`--explained-output` 同時輸出 rich trace |
| `explain --input RAW` | 以 DWARF CFI、frame pointer、Go PCLN 解析呼叫鏈，`--report-output` 產生 Markdown |
| `export --input TRACE` | `--output` 輸出 OCI JSON，`--runtime-output` 產生配對的兩層規則，`--c-output` 選擇性輸出 C policy |
| `run --runtime-profile RUNTIME` | 套用 runtime filter 與 Landlock |
| `diff --base A --head B` | 比較 syscall，包含已解析的原始碼位置；`--phase` 選 all、init、runtime，`--format json` 保留完整來源 |
| `recommend --trace TRACE --runtime-profile RUNTIME` | 從額外錄製提出 `--allow-from` 候選 |

`record` 支援 `--transition-syscall accept4`、`--transition-func SYMBOL`（amd64）及 `--transition-after 2s`。使用 `run` 時選 syscall 或 time transition；錄製與執行應使用相應的切換點。Syscall transition 以程序為單位；時間切換在 recorder 依時間標記 runtime，launcher 則於各程序期限後的通知觸發。Raw trace 保持 v1.0／v1.1 相容，rich trace 為 v2.0。呼叫鏈解析可能因符號、CFI 或訊號堆疊而不完整。

`--scalar-evidence` 可選擇記錄 guard 相關純量（socket、clone、mmap、mprotect、ioctl、renameat2）與完成的 syscall 成功／errno，聚合至 `scalar_observations`。供[availability verification](filter-verification.md#availability-verification) 使用，指標內容及應用資料不會納入。

## 兩層規則與 phase transition

- **容器層**由 OCI seccomp 從啟動套用，包含 init/runtime 觀察集合、OCI 與 launcher 需求及 RuntimeBase。
- **runtime 層**在目標 exec 前安裝 cBPF，直接放行符合條件的服務 syscall，其餘交由 seccomp user notification supervisor 判斷。初始化程序的通知可繼續執行；服務程序受白名單及參數檢查限制。
- **切換點**由 syscall 或時間觸發。以 PID 與 start time 辨識程序，子程序沿用最近已知祖先的 phase，程序孤立而服務已啟動時採 runtime。
- **Confinement** 在切換時使用 ptrace 逐執行緒注入 Landlock 與 fork filter。通知暫存至注入完成；注入失敗嘗試終止目標。此過程仍有[已重現的並行風險](filter-verification.md#phase-與-concurrency-verification)。
- **exec lock** 在首次服務開始後限制其他初始化程序可執行的程式及檔案權限，維持 master reload 及已錄製 helper 的需求。

Docker 規則會疊加，外層需涵蓋內層直接放行的 syscall。部署完整防護時，將容器層傳給 OCI runtime，將 runtime 層傳給 launcher。直接把 runtime JSON 用於 Docker 會在初始化時生效，缺少階段、呼叫來源、W^X、fork 注入及 Landlock 控制。

### Runtime policy

| 限制 | 行為 |
| --- | --- |
| RuntimeBase | 放行既有 fd、記憶體、執行緒與時鐘等基礎操作 |
| W^X、clone | 可執行記憶體交由 supervisor 判斷，已有 JIT 可寫程式碼時放寬；服務 fork 由注入的 filter 或 `--allow-from` 判斷，clone3 回 ENOSYS |
| Socket | 限制錄到的 family、type、protocol，忽略 NONBLOCK/CLOEXEC；inet 預設 TCP／UDP protocol 與 0 等價，舊版 family-only profile 維持原語意 |
| TCP | 整棵程序樹共用錄到的 bind/connect port；動態 port 方向維持不限制 |
| Landlock 路徑 | `read` 為服務期讀取路徑；`write` 為錄到的寫入目錄或純資料工作目錄。/etc 逐檔授權、/proc 避免寫入；runtime 路徑 syscall 由 Landlock 判斷 |
| 初始化程序 | `init_read` 記錄未服務程序讀取路徑，首次服務開始後允許 init_read、read、write 及當下開啟的寫入檔案目錄；舊 profile 維持 exec-only 規則 |
| 持久化 | `write_code` 記錄訓練時載入程式碼的可寫目錄，其他可寫目錄中的 exec／可執行檔 mmap 由 launcher 拒絕 |
| Whiteout | 帶 RENAME_WHITEOUT 的 renameat2 走 supervisor，在一般 runtime 規則下拒絕 |
| io_uring | 預設從配對規則移除三個 io_uring syscall，`--allow-io-uring` 可保留以滿足特殊 workload |

詳細防護邊界及測試見[安全測試](security-tests.md)。

### Docker 部署

在與部署一致的容器內錄製，以保留相同路徑及執行環境。以下使用 watchdog 作為最小範例。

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

以正常 train/held-out 分離驗證低頻功能（Redis BGSAVE、AOF rewrite、nginx reload 等）。額外錄製後使用推薦器：

```bash
output/sandsmith recommend --trace extra-trace.json --runtime-profile output/runtime.json
```

審核後可重複傳入 `--allow-from FUNC=SYSCALL,...`。函式與 syscall 清單同時匹配才能放行。Stack 檢查驗證 syscall/call 指令，但特製 call-preceded ROP 可能偽造呼叫鏈。推薦器將 execve、socket、ptrace 等高風險呼叫列為人工審閱項目。

SysPart 靜態分析作為覆蓋率線索，或透過 `export --base-syscalls` 補容器層。

```bash
docker build -t sandsmith-syspart:1 tools/syspart
tools/syspart/analyze.sh ./redis-server aeMain > redis.txt
```

分析時使用與目標相同的函式庫環境（建置 ARG `BASE`），實測結果見[評測](testing.md#靜態分析)。

## GitHub Action

根目錄 [action.yml](../action.yml) 比較兩份在相同 workload 錄出的 trace。新增 syscall 預設令 check 失敗，Markdown 報告附原始碼位置。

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

將 REF 改為已發布的 commit SHA。輸入 `base`、`head` 必填，`phase` 預設 all。輸出為 `added-count`、`removed-count`、`report-path`。報告寫入 job summary。Repo 自身的 [syscall-review workflow](../.github/workflows/syscall-review.yml) 另執行 policy refinement 與 availability 檢查；審核後可用上述 label 核准新增權限。
