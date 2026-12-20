# Go recorder、explainer 與兩層 seccomp

## 建置

```bash
# 本機可使用已下載的 Go toolchain
export PATH="$PWD/output/_toolchain/go/bin:$PATH"
CGO_ENABLED=0 go build -o output/sandsmith ./cmd/sandsmith
go test ./...
```

需要 Go 1.23 以上，可用 `tools/install-deps.sh go` 安裝固定版本（見 [setup.md](setup.md)）。Linux ptrace backend 使用 `PTRACE_GET_SYSCALL_INFO`（Linux 5.3 以上）辨識 syscall entry/exit，並追蹤 fork、vfork、clone、exec 等事件。ptrace 操作與 wait 維持在同一 OS thread。執行環境允許一般使用者追蹤自啟動的子行程即可使用。

## Raw trace 相容性

```bash
output/sandsmith record --output output/raw_trace.json \
  --explained-output output/go-trace.json \
  -- /bin/true
```

主輸出符合原有的 `schemas/trace_profile.schema.json` v1.0.0，包含 syscall ID、名稱、phase、count、user_stack 及實際 executable mappings。若不同程式重用相同虛擬位址，v1.1.0 在相關 event 補上自己的 `memory_maps`；既有 v1.0.0 欄位與資料維持可讀。

選用的完整 Go trace 符合 `schemas/go_trace.schema.json` v2.0.0，另提供行程、tasks、切換點、階段統計和已解析 frames。從 Docker 擷取的 trace 在原映像中解析來源，以保留與目標版本相符的 ELF/DWARF 資料。

Go 的主要流程：

```bash
output/sandsmith explain --input output/raw_trace.json \
  --output output/explained_trace.json --report-output output/explain_report.md
```

Go explainer 使用 DWARF call-frame information（CFI）處理最佳化 ELF 的使用者呼叫堆疊，並在適用時使用 frame pointer。ELF/DWARF 及 Go PCLN table 提供函式與行號。複雜 CFI expression、特殊訊號堆疊或缺少符號的映像可能造成堆疊縮短或只有位址資訊。`unwind` 和 `source` 欄位記錄解析方法。

## Phase transition 與兩層規則

```bash
output/sandsmith record --transition-func enter_runtime_phase \
  --output output/raw_trace.json --explained-output output/go-trace.json \
  -- output/go-watchdog-target

output/sandsmith export --input output/raw_trace.json \
  --output output/seccomp_profile.json \
  --runtime-output output/seccomp_runtime.json \
  --c-output output/seccomp_policy.c
```

也可以使用 `--transition-syscall accept4` 或 `--transition-after 2s`，兩者的觀察時刻以第一個符合條件的 syscall entry 為準。

外層規則名單為 init/runtime 聯集、OCI/launcher 必需的 syscall 及 `RuntimeBase`（兩層疊加生效，外層必須涵蓋內層）；內層規則為 runtime 名稱集合加上 `RuntimeBase`，也就是一組只作用於既有 fd、自身記憶體與執行緒的 syscall。launcher 安裝內層時另外在 BPF 中檢查參數：`mmap`/`mprotect` 不得帶 `PROT_EXEC`，`clone` 必須帶 `CLONE_THREAD`，`clone3` 回 ENOSYS。說明與評測見 [testing.md](testing.md)。outer 的 OCI 基礎規則取自固定版本的 SPO 清單，附加 ptrace launcher 自身的必要 syscall。Go exporter 另外支援舊有 linkable C `sandsmith_apply_seccomp()` 介面。

`sandsmith run --runtime-profile file.json --transition-syscall accept4 -- command ...` 在 amd64 上使用 ptrace 於下一個 application syscall entry 暫時取消該 syscall，注入 `PR_SET_NO_NEW_PRIVS` 及 `seccomp(SECCOMP_SET_MODE_FILTER, TSYNC)`，然後重播原 syscall。只有自己跨過切換點的行程（及其子行程）會在下一個 syscall entry 安裝 filter，例如 nginx 只有 worker 安裝，master 維持容器層；用 `--transition-after` 時沒有個別行程的事件，所以套到全部行程。同一行程的所有執行緒以 TSYNC 同步，其後 fork/exec 繼承 filter。在切換之前已進入 kernel 的 syscall 沿用進入時的規則。安裝錯誤會結束追蹤並終止目標。launcher 本身仍受到容器層限制，持續追蹤目標行程樹並記錄實際拒絕。注入使用一個小型映射儲存 BPF 指令，該映射在行程退出時釋放。

`--allow-from FUNC=SYSCALL,...`（可重複）讓 runtime 白名單外的 syscall 交給 launcher 判斷：call stack 上有 FUNC 且 syscall 在它的清單內才放行。用途與限制見 [static-analysis.md](static-analysis.md)。

Docker 實際套用兩層規則（先依 README 建置並匯出 watchdog profile）：

```bash
docker build -t sandsmith-bench-base:1 -f bench/common/Dockerfile .

docker run --rm --network none --cap-drop=ALL --user=65534:65534 \
  --security-opt no-new-privileges \
  --security-opt "seccomp=$PWD/output/seccomp_profile.json" \
  --mount "type=bind,source=$PWD/output/sandsmith,target=/bench/sandsmith,readonly" \
  --mount "type=bind,source=$PWD/output/watchdog,target=/bench/watchdog,readonly" \
  --mount "type=bind,source=$PWD/output/seccomp_runtime.json,target=/bench/runtime.json,readonly" \
  sandsmith-bench-base:1 \
  /bench/sandsmith run --runtime-profile /bench/runtime.json \
  --transition-func enter_runtime_phase -- /bench/watchdog
```

runtime profile 接受 SandSmith 匯出的簡單 ALLOW/ERRNO 白名單 JSON。具有參數條件、架構不符或其他 action 的規則會回報錯誤。amd64 實際 enforcement 已測過；arm64 目前可編譯 recorder/explainer/exporter，暫待原生硬體的 runtime injection 驗證。

## runtime.json 單獨使用的限制

`runtime.json` 是 launcher 的 serving-phase 白名單輸入，所有 ALLOW rule 都只有 syscall 名稱。若直接以 Docker `--security-opt seccomp=.../runtime.json` 或 Kubernetes Localhost seccomp profile 套用，規則會從容器啟動時生效，可能缺少動態載入器、初始化及 worker 建立所需的 syscall。

| 保護項目 | `sandsmith run` + 容器層 | 直接套用 `runtime.json` |
| --- | --- | --- |
| 階段與程序角色 | 跨過切換點的程序安裝 runtime 層，master 可保留容器層 | 全容器從啟動套用 |
| `mmap`、`mprotect` | 禁止 `PROT_EXEC` | 名稱列入白名單時所有參數可通過 |
| `clone` | 檢查 `CLONE_THREAD`，`clone3` 回 ENOSYS | 名稱列入白名單時不檢查 flags，未列入的 `clone3` 回 EPERM |
| `--allow-from` | 白名單外的 syscall 依呼叫者與各函式清單判斷 | 白名單外的 syscall 一律回 EPERM |
| 兩層疊加、TSYNC | 容器層及已安裝的 runtime 層共同限制，TSYNC 同步執行緒 | 單一靜態 profile |

正式使用時，容器啟動套用 `container.json`（或 `seccomp_profile.json`），命令使用 `sandsmith run --runtime-profile runtime.json --transition-… -- …`。如只需要一份靜態 OCI seccomp profile，可使用 exporter 產生的容器層。一般 OCI seccomp 格式支援部分 syscall 參數條件，但現有 SandSmith exporter 的 runtime JSON 未包含 launcher 的這些條件；呼叫鏈與階段切換也由 launcher 執行。評測中的兩層攔截率適用於完整 launcher 流程。

## PR 差異

```bash
output/sandsmith diff \
  --base output/bench-raw-go/redis/5.0.7/go-trace.json \
  --head output/bench-raw-go/redis/6.0.20/go-trace.json \
  --output output/bench-layers/redis-pr-diff.md
```

新增或移除的 syscall 以 Markdown 表呈現，包含已解析的原始碼行號。缺少行號時顯示已知函式或標示來源未解析。使用 `--format json` 可保留完整來源列表，`--phase runtime` 比較 serving-phase 差異。

## 本機驗證

10 個 raw trace 全部通過 v1 schema 驗證，raw 和 rich trace 的每個 phase/syscall 計數一致。最新評測結果見 [testing.md](testing.md)。

Redis 5.0.7 → 6.0.20 的 PR 差異顯示新增 prctl（bio.c:159、162、165）和 umask；後者僅解析到 libc 函式。

## 後續

Go eBPF backend 暫緩，產品主流程使用 ptrace；Python 版 CLI（recorder、explainer、exporter、verifier）已全部移除。

Go 函式庫包括 [x/sys/unix](https://pkg.go.dev/golang.org/x/sys/unix)、[go-seccomp-bpf syscall table](https://github.com/elastic/go-seccomp-bpf) 與 [Delve DWARF frame parser](https://pkg.go.dev/github.com/go-delve/delve/pkg/dwarf/frame)。
