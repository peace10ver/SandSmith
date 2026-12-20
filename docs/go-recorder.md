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

runtime profile 接受 SandSmith 匯出的 ALLOW/ERRNO 白名單 JSON；參數條件只接受 exporter 自己產生的 `socket(family)` 相等條件，其他參數條件、架構不符或其他 action 的規則會回報錯誤。amd64 實際 enforcement 已測過；arm64 目前可編譯 recorder/explainer/exporter，暫待原生硬體的 runtime injection 驗證。

## Runtime 層的進一步限制

以下都由錄製結果自動產生，不需要手動設定。

- **socket 只能開錄到的 address family**：錄製時記下 runtime 階段 `socket()` 的第一個參數（`runtime_socket_families`）。匯出時 runtime profile 改成每個 family 一條 `SCMP_CMP_EQ` 條件規則，launcher 的 BPF 也依此檢查（Z3 性質「socket outside recorded families cannot pass directly」）。舊 trace 沒有這個欄位時，socket 照舊不分 family。
- **Landlock 網路規則**：錄製時記下所有 phase 的 `bind`、`connect` 目標 port（`net_ports`）。`sandsmith run` 在啟動目標之前，先讓自己的執行緒套用 Landlock（ABI 4 以上），只允許這些 TCP port；Landlock 會由子程序繼承，launcher 自己不會 bind/connect。錄到落在 kernel 臨時 port 範圍（`ip_local_port_range`）的 port 時，因為每次執行都不同，該方向標成 `bind_any`／`connect_any`，不做限制。UDP 不受 Landlock 管。
- **Landlock 路徑規則**：錄製時記下任何 phase 建立、寫入、刪除檔案所在的目錄，以及 runtime 階段讀取檔案所在的目錄（`paths`）。`/proc/<自己的 pid>/…` 的讀取記成 `/proc/self/…`；`/proc` 底下一律不給寫入權（寫 `/proc/self/mem` 可以繞過 W^X），`/sys` 和 `/` 不記。Landlock 只作用在單一執行緒，所以 launcher 在每個 runtime 執行緒第一次進入 syscall 時注入 `landlock_restrict_self`，之後建立的執行緒和子程序會繼承。程序開始服務時，它的工作目錄也記成可寫入目錄：redis 的 `--dir` 這類設定，只在 BGSAVE 這種訓練沒跑到的功能才會在那裡寫檔。`/dev/shm`、`/dev/mqueue` 底下每次執行名稱都不同（例如 `PostgreSQL.<亂數>`），所以記錄整個目錄。注入時依路徑當下的種類決定權限：目錄保留目錄權限；一般檔案與裝置只給檔案權限；不存在的路徑，或 `/dev/stderr` 背後的 pipe 這類無法設規則的東西，就略過並印出 `SANDSMITH_LANDLOCK_RULE_SKIPPED`。少一條規則只會讓權限更小，所以略過不會放寬限制。有路徑規則時，runtime 層才另外放行 `openat`、`mkdirat`、`unlinkat`、`renameat2`、`truncate` 等路徑型 syscall（`recorder.LandlockPathCalls`），路徑由 Landlock 判斷。
- **phase 依程序判斷**：每個 syscall 記在發出它的程序自己的 phase 底下。某個 worker 開始服務時，其他還在初始化的程序不會被算進 runtime。這和 runtime 層的安裝範圍一致（`TestPhaseFollowsProcess`）。
- **`--allow-from` 的呼叫鏈檢查**：
  - 停下的位置必須是一條 `syscall` 指令。
  - 每一層呼叫者的返回位址前面必須是 `call` 指令（E8 或 FF /2）。
  - 不符合時拒絕，並印出 `SANDSMITH_CALLCHAIN_REJECTED`。
  - call stack 上找不到允許的函式時，印出 `SANDSMITH_CALLCHAIN_NO_MATCH`，列出看到的 frame，方便判斷要補哪個函式。
  - 用任意 gadget 組成的 ROP chain 通常過不了這一關，但只用 call-preceded gadget 組成的 chain 仍然可以通過。
- **CET shadow stack**：執行緒開了 shadow stack 時（`PTRACE_GETREGSET NT_X86_SHSTK` 讀得到 SSP），呼叫者改從 shadow stack 讀取，不再做 stack unwinding。ROP 偽造不了 shadow stack。不過本機 Ubuntu 24.04 的 glibc 2.39 不是以 CET 編譯，`GLIBC_TUNABLES=glibc.cpu.x86_shstk=on` 也不會啟用，所以目前只有自己用 `arch_prctl(ARCH_SHSTK_ENABLE)` 開啟的程式受惠（`TestAllowFromUsesShadowStack`）。
- **自動推薦 allow-from**：`sandsmith recommend --trace trace.json --runtime-profile runtime.json`。功能被擋時，錄一次跑過該功能的 trace，對每個不在 runtime 白名單裡的 runtime syscall，找出 call stack 上離它最近的主程式函式，輸出 `--allow-from FUNC=SYSCALL,...`。下列情況只會列在 stderr 的 `review:` 讓人確認，不會推薦：
  - execve、socket、ptrace 這類會給攻擊者新能力的 syscall。
  - 找不到主程式 frame 的 syscall。
  - fork 用的 `clone`（不帶 CLONE_THREAD）視為不在白名單內，會一起推薦。
- **測試用的注入攻擊**（只給 bench 用）：設定 `SANDSMITH_TEST_ATTACKS=1` 時，launcher 收到 SIGUSR2 後，會在下一個 runtime 執行緒的 syscall entry 用 ptrace 注入 17 種攻擊加上 `open_sensitive`，結果以 `ATTACK name ret=… errno=…` 印到 stderr。這是給不吃 LD_PRELOAD 的靜態執行檔（caddy、etcd、nats、prometheus）用的。

## runtime.json 單獨使用的限制

`runtime.json` 是 launcher 的 serving-phase 白名單輸入，所有 ALLOW rule 都只有 syscall 名稱。若直接以 Docker `--security-opt seccomp=.../runtime.json` 或 Kubernetes Localhost seccomp profile 套用，規則會從容器啟動時生效，可能缺少動態載入器、初始化及 worker 建立所需的 syscall。

| 保護項目 | `sandsmith run` + 容器層 | 直接套用 `runtime.json` |
| --- | --- | --- |
| 階段與程序角色 | 跨過切換點的程序安裝 runtime 層，master 可保留容器層 | 全容器從啟動套用 |
| `mmap`、`mprotect` | 禁止 `PROT_EXEC` | 名稱列入白名單時所有參數可通過 |
| `clone` | 檢查 `CLONE_THREAD`，`clone3` 回 ENOSYS | 名稱列入白名單時不檢查 flags，未列入的 `clone3` 回 EPERM |
| `--allow-from` | 白名單外的 syscall 依呼叫者與各函式清單判斷 | 白名單外的 syscall 一律回 EPERM |
| 兩層疊加、TSYNC | 容器層及已安裝的 runtime 層共同限制，TSYNC 同步執行緒 | 單一靜態 profile |
| `socket` family | 只放行錄到的 family | Docker 也會套用 JSON 裡的 `SCMP_CMP_EQ` 條件 |
| Landlock port 與路徑 | launcher 套用；有路徑規則時才放行路徑型 syscall | `sandsmith_landlock_*` 欄位會被忽略；路徑型 syscall 不在白名單時一律 EPERM |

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
