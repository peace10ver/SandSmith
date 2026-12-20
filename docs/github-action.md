# GitHub Action

根目錄的 `action.yml` 將 `sandsmith diff` 包成可重複使用的 composite action。Linux runner 提供兩份 syscall trace，即可在 PR 的 job summary 看到新增／移除的 syscall 及觀察到的原始碼位置。預設新增 syscall 會令 check 失敗，移除 syscall 仍會列入報告。

## PR workflow 範例

專案先以相同 workload 產生 baseline 與更新版的 rich trace（`sandsmith record --explained-output ...`）。以下範例假設兩份 trace 各自存入版本控制的 `security/trace.json`，由 PR 更新檔案。將 `REF` 替換為已發布的 SandSmith commit SHA。

```yaml
name: Syscall review
on: pull_request
permissions:
  contents: read
jobs:
  syscall-review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
      - name: Extract baseline trace
        env:
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: git show "$BASE_SHA:security/trace.json" > "$RUNNER_TEMP/base-trace.json"
      - uses: peace10ver/SandSmith@REF
        id: review
        with:
          base: ${{ runner.temp }}/base-trace.json
          head: security/trace.json
          phase: runtime
          fail-on-added: 'true'
```

### 審核後放行

新增 syscall 不一定是問題（例如本來就要加網路功能）。讓 reviewer 用標籤核准：workflow 監聽 `labeled`／`unlabeled`，PR 帶有 `syscall-change-approved` 標籤時把 `fail-on-added` 設成 `false`。報告照樣產生，check 轉綠，PR 時間軸留下誰在何時核准。

```yaml
on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled]
...
          fail-on-added: ${{ contains(github.event.pull_request.labels.*.name, 'syscall-change-approved') && 'false' || 'true' }}
```

本 repo 的 [`.github/workflows/syscall-review.yml`](../.github/workflows/syscall-review.yml) 就是這樣設定：PR 改到 `targets/watchdog/` 或錄製器時，錄製 base 與 head 兩版 watchdog 並比較。要讓核准真的有約束力，在 branch protection 把這個 check 設為必要，並限制誰能加標籤（有 triage 以上權限的人才能加）。

在 SandSmith 自己的 checkout 可用 `uses: ./`。若 trace 在 CI 內生成，先 checkout 並建置兩個版本，各自錄製同一 workload，再將檔案路徑傳給 action。使用 rich trace 可保留目標建置時的 ELF/DWARF 歸因結果。僅有 raw trace 時，runner 必須能存取對應二進位與符號。

| 輸入 | 說明 |
| --- | --- |
| `base`、`head` | 必填，baseline 與更新版 trace JSON |
| `phase` | `all`（預設）、`init`、`runtime` |
| `fail-on-added` | `true`（預設）或 `false`（只報告） |

輸出為 `added-count`、`removed-count`、`report-path`。報告寫入 Actions job summary，新增 syscall 造成失敗時報告仍可查看。可將該 job 設為 branch protection required check。Action 比較的是已錄製的 syscall 集合，workload 覆蓋率及 trace 生成流程仍需由呼叫端維護。

## 本機測試

action 的邏輯都在 `tools/action-review.sh`，`action.yml` 只負責傳入環境變數。本機可以直接執行它（下例用 redis 5.0.7 → 6.0.20，預期新增 1 個 syscall，因此以 exit 1 結束）：

```bash
PATH=$PWD/output/_toolchain/go/bin:$PATH RUNNER_TEMP=/tmp GITHUB_STEP_SUMMARY=/dev/stdout GITHUB_OUTPUT=/dev/stdout \
TRACE_BASE=output/bench-go/redis/5.0.7/go-trace.json TRACE_HEAD=output/bench-go/redis/6.0.20/go-trace.json \
TRACE_PHASE=runtime FAIL_ON_ADDED=true ACTION_DIRECTORY=$PWD bash tools/action-review.sh
```

參考 [GitHub composite action 文件](https://docs.github.com/en/actions/tutorials/create-actions/create-a-composite-action)。
