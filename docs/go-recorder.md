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

外層規則名單為 init/runtime 聯集、OCI/launcher 必需的 syscall 及 `RuntimeBase`（兩層疊加生效，外層必須涵蓋內層）；內層規則為 runtime 名稱集合加上 `RuntimeBase`，也就是一組只作用於既有 fd、自身記憶體與執行緒的 syscall。launcher 安裝內層時另外在 BPF 中檢查參數：`mmap`/`mprotect` 不得帶 `PROT_EXEC`，`clone` 必須帶 `CLONE_THREAD`，`clone3` 回 ENOSYS。說明與評測見 [testing.md](testing.md)。outer 的 OCI 基礎規則取自固定版本的 SPO 清單，附加 launcher 自身的必要 syscall（ptrace 錄製、`pidfd_getfd`、`process_vm_readv` 等）。Go exporter 另外支援舊有 linkable C `sandsmith_apply_seccomp()` 介面。

`sandsmith run --runtime-profile file.json --transition-syscall accept4 -- command ...` 在 amd64 上以 seccomp user notification 執行 runtime 層（錄製仍用 ptrace）：

1. launcher 以 `sandsmith-stage2` 重新執行自己當 helper（Go 無法在 fork 與 exec 之間執行程式碼）。helper 設定 `PR_SET_NO_NEW_PRIVS`，以 `SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` 安裝 filter（舊 kernel 不支援後者時只用前者；後者讓 launcher 收走的呼叫不會被 signal 打斷），然後 exec 目標。
2. launcher 用 `pidfd_getfd` 從 helper 取得 listener。`execve` 一律送通知，所以 helper 的 exec 會等到 launcher 拿到 listener 才繼續。
3. filter 直接放行 runtime 白名單（含參數檢查）；其他 syscall，以及切換用的 syscall 與 `execve`，回 `SECCOMP_RET_USER_NOTIF` 交給 launcher。
4. launcher 用一個 goroutine 接收通知，交給多個 worker 平行判斷（CPU 數，2 到 8 個），慢的 `--allow-from` stack walk 不會擋住其他執行緒。
5. 判斷依程序的 phase：還在初始化的程序一律放行（`SECCOMP_USER_NOTIF_FLAG_CONTINUE`）；自己呼叫了切換 syscall 的程序轉為 runtime，之後白名單外的呼叫回 EPERM，或依 `--allow-from` 放行。新程序繼承最近的已知祖先的 phase；祖先都已結束的孤兒，只要已有程序在服務就算 runtime（fail closed）。`/proc/<pid>/stat` 的啟動時間用來分辨重複使用的 PID。
6. 有 Landlock 路徑規則或 fork filter 時，程序跨過切換點的那個通知先不回覆，發出它的執行緒就停在那裡。另一個 goroutine（不佔 worker，注入的 syscall 要靠 worker 回覆）以 `PTRACE_SEIZE` + `PTRACE_INTERRUPT` 逐一接上這個程序的每個執行緒，跑到下一個 syscall 入口，注入建立並套用 Landlock 的 syscall，重放原本的 syscall 後 detach。被中斷的通知由 kernel 重新發出，這時已是 runtime。注入期間該執行緒的通知直接放行。重複掃描 `/proc/<pid>/task` 直到沒有新執行緒：已套用的執行緒建立的新執行緒會繼承規則。注入失敗就砍掉整個目標（`SANDSMITH_LANDLOCK_FAILED`），不在少了路徑規則的狀態下服務。注入期間，這個程序所有執行緒的通知（包括被中斷後重新發出的切換 syscall）都排隊不回覆，等每個執行緒都套上 Landlock 才一起判斷：v0.8.3 以前被中斷的 listener 會先被放行，把連線交給還沒套上 Landlock 的 worker（見 [security-tests.md](security-tests.md)）。io_uring 的 kernel worker 執行緒（`PF_IO_WORKER`）不會停在 syscall 入口，略過不注入；ring 上的請求仍以提交者的 Landlock 判斷。同一次注入也裝上一層只擋 fork 的 seccomp filter（clone 缺少 CLONE_THREAD 回 EPERM，子程序繼承），所以基底 filter 可以直接放行 clone，初始化中的程序 fork 時不必等 launcher；有 `--allow-from` 函式列出 clone 時不裝，改由 launcher 看呼叫鏈。沒有路徑規則時也會注入這層 filter。filter 以 `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` 安裝，執行緒停在已被 launcher 收走的通知上時 ptrace 停不下它：注入時先 `PTRACE_INTERRUPT`，再把它排隊中的通知回覆 ERESTARTSYS，kernel 停下後自動重新執行那個呼叫。
7. 第一個程序開始服務時，其他還在初始化的程序（master、PostgreSQL 的背景程序）各被注入一層只管「執行」的 Landlock，只允許執行目標本身和它的 ELF interpreter：master 仍可在 reload 時重新執行自己（HAProxy），但被 worker 透過共用記憶體劫持（CVE-2019-0211 的手法）後不能執行 shell。路徑由 kernel 判斷，不讀 execve 的參數，沒有 TOCTOU。訓練時服務開始後，初始化中的程序 exec 過的程式（RabbitMQ 的磁碟監控經 `dash` 執行 `df`）記在 runtime profile 的 `sandsmith_landlock_paths.exec`，這一層也允許執行它們和它們的 interpreter；只有服務中的程序自己 exec（CGI）時，exec 才會進 runtime 白名單，這一層就不套用。
8. 判斷只看 kernel 已複製的純量參數與 phase，不讀 syscall 指標指向的記憶體，所以 CONTINUE 不會有 TOCTOU 問題。W^X 也由 launcher 判斷：serving 程序要求可執行記憶體一律拒絕，並印出 `SANDSMITH_WX_DENIED`；例外是 `/proc/PID/maps` 裡已有可寫程式碼的程序（JIT：同時 rwx，或同一個檔案同時映射成可寫和可執行），W^X 對它們沒有保護效果，放行並印 `SANDSMITH_WX_RELAXED`。

和舊的 ptrace launcher 相比：每個 syscall 不再需要 ptrace 停下來；不在白名單的才會有一次通知往返。ptrace 只在每個程序切換時短暫使用一次（以及測試用的攻擊 hook）；已有 debugger 接著的程序無法注入 Landlock，會被砍掉。容器要允許 `ptrace`（容器層已包含），launcher 是目標的祖先，不需要 `CAP_SYS_PTRACE`。filter 從 exec 開始生效，所以容器層的拒絕（ERRNO）優先於通知。目標在自己的 process group，launcher 收到 SIGTERM 會轉送給整個 group，目標結束時清掉 group 裡剩下的程序。需要 Linux 5.8 以上（`pidfd_getfd`、listener 的 POLLHUP）。`--transition-func` 只能用在 record：notification 不能下中斷點。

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
  --transition-syscall clock_nanosleep -- /bench/watchdog
```

runtime profile 接受 SandSmith 匯出的 ALLOW/ERRNO 白名單 JSON；參數條件只接受 exporter 自己產生的 `socket(family)` 相等條件，其他參數條件、架構不符或其他 action 的規則會回報錯誤。amd64 實際 enforcement 已測過；arm64 可編譯 recorder/explainer/exporter，`run` 只支援 amd64。

## Runtime 層的進一步限制

以下都由錄製結果自動產生，不需要手動設定。

- **socket 只能開錄到的種類**：錄製時記下 runtime 階段 `socket()` 的 family、type（去掉 `SOCK_NONBLOCK`、`SOCK_CLOEXEC`）和 protocol（`runtime_sockets`，v0.8.7 起；舊欄位 `runtime_socket_families` 照舊寫）。inet 的 STREAM 明寫 `IPPROTO_TCP`、DGRAM 明寫 `IPPROTO_UDP` 時記成 0，兩種寫法都放行。匯出時每個種類一條規則：family `SCMP_CMP_EQ`、type `SCMP_CMP_MASKED_EQ`（mask 0xf）、protocol `SCMP_CMP_EQ`（預設 protocol 有兩種寫法時拆成兩條）；launcher 的 BPF 也依此檢查（Z3 性質「socket outside recorded (family, type, protocol) cannot pass directly」）。只檢查 family 不夠：TCP 的 `AF_INET` 也能開 UDP，`SOCK_STREAM` 也能是 SCTP 或 MPTCP，這些 Landlock 的 port 規則都管不到。只有 family 的舊 profile 照舊不分 type、protocol；更舊、沒有 family 的 trace，socket 不加條件。
- **io_uring**：ring 上的 openat、socket、sendmsg 不經過 seccomp。實測一個服務程序在 `socket()` 被拒絕後，仍能經 ring 開 UDP socket 並送出封包（Landlock 只管 TCP）。所以 `sandsmith export` 預設從兩層都拿掉 `io_uring_setup`/`io_uring_enter`/`io_uring_register`，程式庫在 `io_uring_setup` 失敗時改用一般 syscall（和 Docker 預設 profile 相同）；一定要 io_uring 的程式用 `--allow-io-uring`。
- **Landlock 網路規則**：錄製時記下所有 phase 的 `bind`、`connect` 目標 port（`net_ports`）。`sandsmith run` 在啟動目標之前，先讓自己的執行緒套用 Landlock（ABI 4 以上），只允許這些 TCP port；Landlock 會由子程序繼承，launcher 自己不會 bind/connect。錄到落在 kernel 臨時 port 範圍（`ip_local_port_range`）的 port 時，因為每次執行都不同，該方向標成 `bind_any`／`connect_any`，不做限制。UDP 不受 Landlock 管。
- **Landlock 路徑規則**：程序跨過切換點時才套用（上面第 6 步），初始化不受限制，設定檔改成在新目錄寫 log 也能啟動。（2026-12-20 試過在 exec 前就套用、初始化讀取記確切檔案的版本 v0.8.0：設定一改就啟動失敗，nginx 的 extended suite 全部誤擋，所以改回在切換時套用。）錄製時記下（`paths`）：
  - `write`：任何 phase 建立、寫入、刪除檔案所在的目錄，以及程序開始服務時的工作目錄（redis 的 `--dir` 這類設定，只在 BGSAVE 這種訓練沒跑到的功能才會在那裡寫檔）。v0.8.7 起，初始化時從工作目錄底下讀過（存在的）檔案或執行過程式的話（`WORKDIR /app` 裡的 `app.py`），工作目錄不因這條規則而可寫。不存在的檔案不算：redis 啟動時找工作目錄裡的 `dump.rdb`，第一版把它算進去，BGSAVE 因此被誤擋：worker 改寫自己的程式碼後，下一個 worker 會在初始化階段執行它。
  - `read`：runtime 階段讀取檔案所在的目錄（檔案伺服器會讀訓練沒讀過的檔案）。
  - `/proc/<自己的 pid>/…` 記成 `/proc/self/…`；別的程序的 `/proc/<pid>` 不記；`/proc` 底下一律不給寫入權（寫 `/proc/self/mem` 可以繞過 W^X）。`/dev/shm`、`/dev/mqueue` 底下每次執行名稱都不同（例如 `PostgreSQL.<亂數>`），所以記錄整個目錄。
  - 套用時依路徑當下的種類決定權限：目錄保留目錄權限；一般檔案與裝置只給檔案權限。規則在目標程序裡開啟路徑，所以 `/proc/self` 指向該程序自己。錄製時存在、執行時不存在的路徑，以及 `/dev/stderr` 背後的 pipe 這類無法設規則的東西，略過並印出 `SANDSMITH_LANDLOCK_RULE_SKIPPED`（每個執行緒各印一次）。少一條規則只會讓權限更小。程式之後才建立的目錄，會落在已記錄的可寫父目錄底下。
  - 有路徑規則時，runtime 層才另外放行 `openat`、`mkdirat`、`unlinkat`、`renameat2`、`truncate` 等路徑型 syscall（`recorder.LandlockPathCalls`），路徑由 Landlock 判斷。
  - `init_read`（v0.8.7 起）：不在服務中的程序讀過的地方（初始化，以及服務開始後 master、helper 的讀取）。規則和 `read` 一樣以目錄為單位、`/etc` 逐檔；`/proc` 底下一律記成整個 `/proc`（`/proc/self` 的規則只涵蓋開啟它的程序，不涵蓋它之後 fork 的 helper），`/sys` 逐檔。開始服務時，launcher 給初始化中的程序的那一層（exec lock）同時限制檔案：讀 `init_read`、`read`，寫 `write` 以及該程序當下開著寫入的一般檔案所在目錄（設定改過、log 放在訓練沒見過的地方時，master 收到 USR1 重開 log、HUP reload 仍然可以；第一版沒有這條，nginx extended suite 的這兩項因此誤擋），這些目錄都沒有執行權；只有 exec lock 的程式能執行。沒有 `init_read` 的舊 profile 照舊只鎖執行。
  - `write_code`（v0.8.7 起）：可寫目錄裡，訓練時有程式從那裡執行或以 PROT_EXEC 映射檔案的（JVM 把 native 函式庫解壓到 `/tmp`）。launcher 在任何階段看到 `execve`、`execveat` 或可執行的檔案 `mmap` 指向其他可寫目錄時回 EACCES（像 noexec 掛載），印 `SANDSMITH_PLANTED_CODE_DENIED`。資料目錄因此不會變成程式碼目錄：服務期間植入的 `.so` 或 script，下次啟動時在初始化階段也載入不了。`mprotect` 把檔案映射改成可執行不在檢查範圍內；`execve` 的路徑從呼叫者記憶體讀，理論上可以在檢查後換掉，但這時呼叫者是載入被植入檔案的正常程式，不是攻擊者的程式碼。
  - 已知限制：服務期間才寫的新目錄（log rotation 換到沒錄過的目錄）會被擋，例如 nginx extended suite 的 `nginx_log_rotation`。
- **phase 依程序判斷**：每個 syscall 記在發出它的程序自己的 phase 底下。某個 worker 開始服務時，其他還在初始化的程序不會被算進 runtime。這和 runtime 層的安裝範圍一致（`TestPhaseFollowsProcess`）。
- **`--allow-from` 的呼叫鏈檢查**：
  - 停下的位置必須是一條 `syscall` 指令。
  - 每一層呼叫者的返回位址前面必須是 `call` 指令（E8 或 FF /2）。
  - 不符合時拒絕，並印出 `SANDSMITH_CALLCHAIN_REJECTED`。
  - call stack 上找不到允許的函式時，印出 `SANDSMITH_CALLCHAIN_NO_MATCH`，列出看到的 frame，方便判斷要補哪個函式。
  - 用任意 gadget 組成的 ROP chain 通常過不了這一關，但只用 call-preceded gadget 組成的 chain 仍然可以通過。
  - notification 只帶 IP；SP 從 `/proc/<tid>/syscall` 讀，記憶體用 `process_vm_readv` 讀，不需要 ptrace。拿不到 RBP，所以以 frame pointer 求 CFA 的函式（Ubuntu 的 glibc 用 frame pointer 編譯，例如 `fork`）改從 stack 推回 RBP：SP 以上第一個能連成兩段 frame link 的位置（存的 RBP 在更高處、旁邊是 call 之後的返回位址）。函式自己存了 RBP 時，以它的 CFI 為準。
- **CET shadow stack**：舊 ptrace launcher 會用 `PTRACE_GETREGSET NT_X86_SHSTK` 讀 shadow stack；notification 拿不到 SSP，這條已移除。本機 Ubuntu 24.04 的 glibc 2.39 不是以 CET 編譯，原本也只有自己開啟 shadow stack 的程式受惠。
- **自動推薦 allow-from**：`sandsmith recommend --trace trace.json --runtime-profile runtime.json`。功能被擋時，錄一次跑過該功能的 trace，對每個不在 runtime 白名單裡的 runtime syscall，找出 call stack 上離它最近的主程式函式，輸出 `--allow-from FUNC=SYSCALL,...`。下列情況只會列在 stderr 的 `review:` 讓人確認，不會推薦：
  - execve、socket、ptrace 這類會給攻擊者新能力的 syscall。
  - 找不到主程式 frame 的 syscall。
  - fork 用的 `clone`（不帶 CLONE_THREAD）視為不在白名單內，會一起推薦。
- **測試用的注入攻擊**（只給 bench 用）：設定 `SANDSMITH_TEST_ATTACKS=1` 時，launcher 收到 SIGUSR2 後，以 `PTRACE_SEIZE` 接上一個 runtime 執行緒，在它下一個 syscall entry 注入 17 種攻擊加上 `open_sensitive`，完成後 detach。注入的 syscall 和平常一樣經過 filter 與 launcher 判斷。結果以 `ATTACK name ret=… errno=…` 印到 stderr。這是給不吃 LD_PRELOAD 的靜態執行檔（caddy、etcd、nats、prometheus）用的。設定 `SANDSMITH_COLOR=1` 時，被拒絕（EPERM、EACCES）的行印成綠色，成功的印成紅色，給 k9s 這類 log 檢視器看（[demo](../demo/README.md)）。

## runtime.json 單獨使用的限制

`runtime.json` 是 launcher 的 serving-phase 白名單輸入，所有 ALLOW rule 都只有 syscall 名稱。若直接以 Docker `--security-opt seccomp=.../runtime.json` 或 Kubernetes Localhost seccomp profile 套用，規則會從容器啟動時生效，可能缺少動態載入器、初始化及 worker 建立所需的 syscall。

| 保護項目 | `sandsmith run` + 容器層 | 直接套用 `runtime.json` |
| --- | --- | --- |
| 階段與程序角色 | 白名單外的呼叫在跨過切換點之前一律放行，master 不跨過就保留容器層的權限 | 全容器從啟動套用 |
| `mmap`、`mprotect` | 禁止 `PROT_EXEC` | 名稱列入白名單時所有參數可通過 |
| `clone` | 檢查 `CLONE_THREAD`，`clone3` 回 ENOSYS | 名稱列入白名單時不檢查 flags，未列入的 `clone3` 回 EPERM |
| `--allow-from` | 白名單外的 syscall 依呼叫者與各函式清單判斷 | 白名單外的 syscall 一律回 EPERM |
| 兩層疊加 | 容器層從啟動、runtime 層的 filter 從 exec 起共同限制，所有執行緒與子程序繼承；Landlock 路徑在切換時注入 | 單一靜態 profile |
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

Go eBPF backend 暫緩，錄製使用 ptrace，`run` 使用 seccomp user notification；Python 版 CLI（recorder、explainer、exporter、verifier）已全部移除。

Go 函式庫包括 [x/sys/unix](https://pkg.go.dev/golang.org/x/sys/unix)、[go-seccomp-bpf syscall table](https://github.com/elastic/go-seccomp-bpf) 與 [Delve DWARF frame parser](https://pkg.go.dev/github.com/go-delve/delve/pkg/dwarf/frame)。
