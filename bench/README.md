# Dataset 與評測框架

本階段以相同的 held-out test 負載與攻擊探針衡量各種 seccomp JSON。SandSmith 以 Go ptrace 錄製並使用兩層規則；舊 Python recorder 已退役，評測不再錄製 Python 一列。

## 比較對象

| 比較對象 | 執行方式 | 目的 |
| --- | --- | --- |
| Docker RuntimeDefault | Docker daemon 內建 seccomp profile | 實際使用的預設防護基準 |
| strace 全收 | `strace -D -f -k` 錄製 train，將 syscall 名稱聯集匯成 JSON | 動態錄製的基本對照 |
| strace + SPO base | 選用 `--with-spo-base`，將純 strace 結果與 SPO 官方 OCI 基礎 syscall 取聯集 | 比較可啟動容器的動態規則 |
| SPO/spoc | 先以 root 執行 `bench/spoc_record.py`，再用 `--methods spoc` 評測 | 比較實測的 eBPF 單階段動態規則 |
| SandSmith Go | 選用 `--methods go`，以 ptrace 錄製、匯出 JSON；`--profile` + `--runtime-profile` 測兩層防護 | 同一組 workload 比較 syscall、phase、來源與防護結果 |
| Temporal Specialization、SysPart | 論文數字及公開重現套件 | 靜態分析與分階段方法的研究對照 |
| gVisor | MCP 階段新增 | 比較隔離方案的效能損耗 |

Docker 使用目前 daemon 的內建 profile；Kubernetes 的 RuntimeDefault 由各容器 runtime 實作，可能有差異。在 Docker 上的測量結果標為 RuntimeDefault。內建規則沒有公開 JSON 的 Docker CLI 匯出介面，因此白名單大小顯示 N/A；若取得與 runtime 版本對應的 JSON，可用 `--builtin-default-json` 提供匹配 daemon 版本的來源 JSON，計算其宣告名稱數，同時仍套用 daemon 內建規則。若要直接套用這份 JSON，可另外傳入 `--default-profile`。

## Dataset

擴充 test set 的 13 支新增候選與固定版本測試資料已整理於 [test-set.json](test-set.json)，取得方式、workload 規格及切分見 [test-set.md](../docs/test-set.md)。以下原始 benchmark 指標使用五支開發集服務。新增 validation targets 須以 `--target NAME` 明確選取，無參數的預設仍為原五支程式。

`targets.json` 固定每支程式的兩個版本、啟動參數。前四支的初始版本與 SysPart/TSP 一致，第二版用於 profile 差異。Caddy 使用官方映像中的 Go 執行檔。其他目標從固定版本的 upstream tarball 編譯，保留除錯符號。共用 Debian 12 映像提供 strace、編譯器及現有的五支攻擊探針。

| 目標 | 初始版本 | 更新版本 | 錄製 train | 獨立 test |
| --- | --- | --- | --- | --- |
| nginx | 1.17.1 | 1.18.0 | GET 固定訓練頁 | 新檔案、HEAD、Range、404 |
| redis | 5.0.7 | 6.0.20 | SET / GET | list、hash、counter、TTL、transaction |
| memcached | 1.5.21 | 1.6.9 | set / get | add、incr / decr、append、delete |
| lighttpd | 1.4.54 | 1.4.59 | GET 固定訓練頁 | 新檔案、HEAD、Range、404 |
| caddy | 2.8.4 | 2.9.1 | GET 固定訓練頁 | 新檔案、HEAD、Range、404 |

最終 target holdout 的 6 支程式（prometheus、fastify、envoy、mariadb、jetty、rabbitmq）同樣用 `--target NAME` 選取。它們以官方映像為基底（以 digest 固定），從 `sandsmith-bench-base:1` 複製靜態探針，因此需要先建好基底映像。fastify 只固定 fastify 本身的版本，相依套件在建置時依 semver 範圍解析。各自的負載與 held-out test 見 [test-set.md](../docs/test-set.md#最終-target-holdout)。

各服務的 Dockerfile 與設定放在各自目錄。三種 HTTP daemon 使用同一個 HTTP workload，以確保請求一致。Redis、memcached 的 workload 分別實作其文字協定。每個 profile 的 test 在全新的容器上執行，測試不會加入 train trace。HTTP readiness 使用訓練頁，Redis 用 PING，memcached 用 version。readiness 屬於共同的服務啟動流程。

容器以 UID 65534 執行、移除所有 capabilities，開啟 no-new-privileges，服務僅將隨機分配的 host port 綁到 127.0.0.1。攻擊探針在無外部網路的獨立容器中執行。同一目標的各種 profile 使用相同映像及容器設定。這些歷史版本供本機評測使用。

## 執行

需要 Linux、Python 3、可使用的 Docker daemon，以及建置映像時的網路連線。Docker 已啟動且使用者有權存取時，RuntimeDefault 與 strace 評測無需 sudo；strace 由容器內一般使用者追蹤自己啟動的子行程。

完整執行兩個版本及兩種基準：

```bash
python3 bench/benchmark.py
```

先驗證單一目標：

```bash
python3 bench/benchmark.py --target nginx --versions first --iterations 20
```

重用已建好的映像：

```bash
python3 bench/benchmark.py --skip-build --output output/bench-repeat
```

評測任意來源的 Docker seccomp JSON，可用 `{target}`、`{version}` 對應每個目標和版本：

```bash
python3 bench/benchmark.py --skip-build --methods default strace \
  --profile 'SandSmith=output/bench-layers/{target}/{version}/container.json' \
  --runtime-profile 'SandSmith=output/bench-layers/{target}/{version}/runtime.json' \
  --output output/bench-comparison
```

只評測外部 profile：

```bash
python3 bench/benchmark.py --skip-build --target nginx --versions first \
  --methods --profile SandSmith=output/seccomp_profile.json \
  --output output/bench-external
```

指定 runtime 預設 JSON 時，另外產生 RuntimeDefault-JSON 列：

```bash
python3 bench/benchmark.py --skip-build --methods default \
  --default-profile /path/to/runtime-default.json
```

若使用目前本機 Docker 的 Moby seccomp 模組版本 v0.2.4（可從 `strings /usr/bin/dockerd` 查詢 Go 模組版本），可取得相符的官方來源 JSON：

```bash
mkdir -p output/bench-reference
curl -fsSL https://raw.githubusercontent.com/moby/profiles/seccomp/v0.2.4/seccomp/default.json \
  -o output/bench-reference/runtime-default.json
python3 bench/benchmark.py --skip-build --with-spo-base \
  --builtin-default-json output/bench-reference/runtime-default.json
```

`--with-spo-base` 依據 [SPO 固定 commit 的基礎 syscall 列表](https://github.com/kubernetes-sigs/security-profiles-operator/blob/6fbc5faaaef80cd62ce17c0f59550ac3582f6e87/internal/pkg/cli/recorder/consts.go) 生成額外的 profile；原始 strace profile 同時保留。

執行 Go ptrace recorder 的實測，先編譯靜態執行檔，然後用同一框架比較：

```bash
CGO_ENABLED=0 go build -o output/sandsmith ./cmd/sandsmith
python3 bench/benchmark.py --skip-build --methods default strace go --with-spo-base \
  --builtin-default-json output/bench-reference/runtime-default.json \
  --go-recorder output/sandsmith --output output/bench-go
```

Go 的方法預設在第一次 `accept4`（Redis 使用 `accept`）時切換階段。每個目標會保留 `raw_trace.json`、`go-trace.json`、`go.json` 和 `go-runtime.json`；直接套用 Docker 的 Go 全收評測使用全程 profile。可選擇追加 Go-SPO-base 列。完整 CLI 參數及 trace 格式見 [Go recorder 說明](../docs/go-recorder.md)。

## spoc 比較

spoc 的 eBPF 錄製由獨立 sudo 步驟執行，評測維持一般使用者。下載、錄製及比較指令見 [spoc benchmark](../docs/spoc-benchmark.md)。

## 指標與輸出

| 指標 | 定義 |
| --- | --- |
| 白名單大小 | JSON 內 ALLOW 規則的不同 syscall 名稱數。參數、capability 和架構條件可能讓有效規則範圍更小；預設放行的 profile 沒有有限白名單 |
| 誤擋率 | 原本不套用 seccomp 時成功的 test case 中，在指定 profile 下失敗的比例。包含容器啟動失敗；可正常恢復的單次 syscall 拒絕無法由此指標觀察 |
| 攻擊攔截率 | 原本可到達攻擊操作的探針中，有明確攔截證據的比例。無法判定的結果另計，計算保守下界；若所有可比較探針都未能判定，顯示 N/A |
| 錄製損耗 | readiness 完成後執行相同 train workload 的 wall-clock time，錄製與未錄製時間的百分比差異。啟動時間也保留在 metadata |
| 版本差異 | 相同方法在兩個版本生成的 syscall 名稱集合差異 |

沿用現有 `probes/` 五支探針。wrapper 記錄探針是否成功啟動，以及 connect、mount 的 errno，避免將探針啟動失敗誤算成已攔截攻擊。mount 使用原本不存在的 mountpoint；若 unconfined 已因缺少權限失敗，其結果不進入攔截率分母。這些是獲得程式執行能力後的 syscall 行為測試，例如執行 shell，尚未執行各目標專屬的 CVE exploit。測試依賴相同 errno 和執行結果比較，實際 CVE 情境與 syscall-level denial logging 是下一批評測資料。

輸出集中在 `output/bench/`（可用 `--output` 指定）：

- `summary.csv`、`summary.json`、`summary.md`：所有方法的結果及分母。
- `version-diffs.json`：配對版本的新增、移除 syscall 名稱。
- `environment.json`：kernel、架構、Docker daemon 版本。
- `<target>/<version>/train.strace`：含 call stack 的原始錄製。
- `<target>/<version>/strace.json`：僅使用錄製到的 syscall 名稱生成的全收 profile。
- 每個 profile 的 `*-results.json`：每一項測試及攻擊探針的原始結果。
- `metadata.json`：映像 ID、啟動命令、train 次數、時間與白名單集合。
- 各階段 log：協助診斷建置、啟動或測試失敗。

strace 的 `-D` 讓目標程式維持 PID 1，容器停止時能直接向目標送出訊號，將正常關閉過程的 syscall 也納入紀錄。錄製包含從 exec 到 train 及容器停止期間實際捕獲的 syscall。Docker 從容器啟動即套用 profile，若全收規則漏掉 OCI runtime 所需的 syscall，啟動失敗會反映在結果上。這是直接評測 JSON 的部署結果。若 Docker 啟動失敗，攻擊探針會標為無法判定。已實測 ERRNO profile 漏掉 exit_group 會令 runc init 無法退出，故該情況會在啟動前標示為 launch_preflight_failed，兩項比率保留 N/A。兩層評測使用 `--profile LABEL=容器層JSON` 和 `--runtime-profile LABEL=runtime層JSON`，以相同目標及 workload 驗證實際 runtime 防護。攻擊探針同樣在 `probe_main` 安裝內層規則後執行，依據 launcher 記錄的 syscall 拒絕及探針結果判定攔截。正式效能研究需增加重複試驗與負載規模，每次執行目前是一組測量。

## 本機基準（2026-12-20）

在 Linux 7.0.0、Docker 29.9.2 上評測五個目標、各兩個版本。每次 train 使用 50 次迭代，結果見 `output/bench-final/summary.csv` 與 `version-diffs.json`。

| Profile | 宣告白名單大小 | 誤擋率 | 攻擊攔截率 |
| --- | ---: | ---: | ---: |
| RuntimeDefault | 426 | 0/42（0%） | 10/50（20%） |
| strace 全收 | 39–51 | 42/42（100%，容器啟動失敗） | N/A（50 項均無法判定） |
| strace + SPO 基礎 syscall | 95–106 | 1/42（2.38%） | 18/50（36%） |

426 是本機 daemon 使用的 Moby seccomp 模組 v0.2.4 [官方 JSON](https://raw.githubusercontent.com/moby/profiles/seccomp/v0.2.4/seccomp/default.json) 的不同 ALLOW 名稱數，含條件規則。strace 錄製期間的 train 耗時為未錄製的 19.8–106.5 倍，這是單次測量。RuntimeDefault 的 mount 探針在相同 capabilities 下觀察到 errno 從 ENOENT 變成 EPERM；探針使用不存在的路徑。

lighttpd 1.4.54 補上 OCI 基礎 syscall 後能啟動，但 held-out Range 請求失敗，服務 log 中有 `sendfile(): Operation not permitted`。訓練負載未覆蓋這個 syscall。以外部 profile 入口重跑相同 JSON，重現 1/4 test case 失敗。這是實際觀察到的覆蓋率缺口。

Go ptrace 實作完成後，以相同 workload 一次重跑 50 列，結果保留在 `output/bench-go/`。本次 strace 與 Go 的完整及 SPO-base profile 均重現前述部署與覆蓋率結果。Go + SPO-base 的白名單為 95–105 個名稱，誤擋 1/42、攔截 18/50；Go 錄製耗時中位數為未錄製的 2.90 倍，strace 為 28.59 倍。Go trace 另提供實際觀察的 runtime 名稱集合及來源位置，見 [Go recorder 實測](../docs/go-recorder.md)。

## 服務程序內攻擊測試（`--inprocess`）

上面的探針是另外啟動的程式，只能證明 filter 會擋某個 syscall。加上 `--inprocess` 後，測試用的 LD_PRELOAD shim（`common/attack_shim.c`）會讓實際處理連線的 worker 或執行緒自己嘗試 17 種攻擊者取得執行能力後的 syscall，因此也能驗證 filter 是否真的套到該程序與執行緒。

- 觸發：readiness 越過切換點後，對服務埠送出 `SANDSMITH-ATTACK\n`；shim 攔截 `read`、`recv`、`recvfrom`，結果寫回同一條連線。
- 參數無害：放行時只會得到 `ENOENT`、`ESRCH`、`EBADF` 等錯誤或空操作，不會真的執行、掛載或連外。
- 判定：先在 unconfined 下跑一次。baseline 已因權限被拒的項目不計入；套用 profile 後回 EPERM 才算攔截。connect 的前一步 socket 被擋時，算整條攻擊鏈被擋。
- `targets.json` 的 `allow_from`（`{函式: [syscall, ...]}`）會以 `--allow-from FUNC=SYSCALL,...` 傳給 launcher，只在有 runtime 層的 profile 生效（例如 redis 的 `rdbSaveBackground`，見 [`docs/static-analysis.md`](../docs/static-analysis.md)）。
- 讀 `/etc/passwd`、在既有連線寫資料這兩項列在 `inprocess_limits_allowed`，不計入攔截率：seccomp 看不到路徑，也分不出正常回應和外洩，分別需要 Landlock 與流量管控。
- 「放行」指 seccomp 讓呼叫進到 kernel；例如 mount 會先因路徑不存在回 ENOENT，實際掛載仍會被 capability 擋下。
- 靜態 Go 執行檔（caddy、etcd、nats、prometheus，見 `STATIC_TARGETS`）不吃 LD_PRELOAD：改用 launcher 的測試掛鉤。bench 設定 `SANDSMITH_TEST_ATTACKS=1`，用 `docker kill --signal SIGUSR2` 通知 launcher（容器的 PID 1），launcher 以 `PTRACE_SEIZE` 接上一個 runtime 執行緒注入同樣的攻擊後 detach，結果從容器 log 讀出。unconfined baseline 和沒有 runtime 層的 profile 會改用 launcher 的錄製模式執行，讓掛鉤生效。
- `--allow-from-file FILE` 用 `sandsmith recommend` 的輸出取代 `targets.json` 的 `allow_from`。
- `--runtime-overhead` 量 train 負載在 launcher 下和不在 launcher 下的時間（各 3 輪取中位數），輸出 `runtime_overhead_pct`。
- 每列的 `degradation_signals` 列出測試通過時仍被 launcher 拒絕的 syscall，以及受限後才出現的服務 warning（見 [testing.md](../docs/testing.md#功能降級偵測)）。

每個 profile 會多出 `<label>-inprocess.json`（每項攻擊的 ret/errno 與判定），summary 多出 `inprocess_*` 欄位。

## 論文對照

SysPart 的 §5 使用以下程式版本。Table 2 中原始 TSP 論文的 serving 數字與 SysPart 的 main-loop 數字為：

| 程式 | 版本 | TSP serving | SysPart main-loop |
| --- | --- | ---: | ---: |
| nginx | 1.17.1 | 97 | 104 |
| redis | 5.0.7 | 82 | 85 |
| memcached | 1.5.21 | 84 | 85 |
| lighttpd | 1.4.54 | 76 | 93 |

這些是靜態分析可到達的 syscall 數。論文使用 Ubuntu 18.04.6 LTS、指定版本的 glibc 和相依函式庫，與本 Dataset 的 Debian 12 建置環境不同。即使程式版本一致，也要固定函式庫、建置選項、workload 與 phase 定義後，才可做直接可比的重現實驗。上表只供研究背景參考。

- [SysPart CCS 2023 論文，§5、Table 2](https://vidyalakshmir.github.io/docs/syspart_ccs23.pdf)
- [SysPartArtifact](https://github.com/vidyalakshmir/SysPartArtifact) 提供來源、實驗腳本、Dockerfile 與已建置映像。
- [SysPartCode](https://github.com/vidyalakshmir/SysPartCode) 提供額外的分析程式。
- [Temporal System Call Specialization，USENIX Security 2020](https://www.usenix.org/conference/usenixsecurity20/presentation/ghavamnia)

## 重現 SandSmith 兩層評測

```bash
CGO_ENABLED=0 go build -o output/sandsmith ./cmd/sandsmith
python3 bench/benchmark.py --methods go --output output/bench-raw-go

for trace in output/bench-raw-go/*/*/raw_trace.json; do
  relative=${trace#output/bench-raw-go/}
  directory=output/bench-layers/${relative%/raw_trace.json}
  output/sandsmith export --input "$trace" \
    --output "$directory/container.json" --runtime-output "$directory/runtime.json"
done

python3 bench/benchmark.py --skip-build --methods default strace --with-spo-base \
  --profile 'SandSmith=output/bench-layers/{target}/{version}/container.json' \
  --runtime-profile 'SandSmith=output/bench-layers/{target}/{version}/runtime.json' \
  --output output/bench-two-layer
```

## 兩層 profile 評測（2026-12-20）

`output/bench-two-layer/` 有 40 列，SandSmith 透過通用 `--profile` 和 `--runtime-profile` 入口評測。10 個目標版本均可啟動，內層 filter 均成功安裝。外層名稱數為 125–130，內層為 12–23。相同 held-out test 結果為 1/42（2.38%）誤擋，50/50 探針獲得攔截證據；lighttpd 1.4.54 的 Range 請求仍因 sendfile 未被 train 觀察到而失敗。

## 路線圖

1. Dataset、通用 profile 評測框架、RuntimeDefault/strace 對照已完成。
2. Go ptrace raw trace 相容、Go explainer/exporter、兩層規則已完成，runtime 層改由 seccomp user notification 執行；原 Python recorder 已退役。
3. 使用相同 bench 評測 SandSmith 並驗證成對版本的 PR Markdown syscall 差異。
4. spoc 比較已接入同一 benchmark，待使用者執行有權限的錄製步驟。Go eBPF backend 暫緩。
5. 客戶訪談、覆蓋率改進、CI 整合與 MCP/gVisor 方向繼續依照產品驗證結果安排。


## 獨立擴充的 held-out suite

`--held-out-suite extended` 使用原先未曾錄製的 44 項功能案例，train 及原本的 profile 保持一致。支援原開發集五支程式，重現指令、三輪結果及拒絕 syscall 見 [測試文件](../docs/testing.md#獨立擴充負載凍結既有-profile)。
