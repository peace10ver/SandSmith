# 擴充 test set

2026-12-20。現有 SandSmith benchmark 已覆蓋 5 支服務、10 個版本。這次蒐集 13 支額外服務、26 個 upstream release commit 及對應測試材料，總規模可達 **18 支服務、36 個版本**。已下載並以 SHA256 驗證 52 個 upstream 檔案（3,606,154 bytes），新增 13 組 train、39 組 held-out workload 規格與 4 個有公開 issue 的升級回歸情境。

機器可讀的資料在 [bench/test-set.json](../bench/test-set.json)，每個 target 具有版本、tag、40 字元 Git commit、固定 commit 的檔案 URL、SHA256、檔案大小、測試群組、建議設定與切換點、train/held-out 操作及預期結果。目前已蒐集上游測試檔案，服務的 Dockerfile、fixture 與 benchmark workload adapter 仍待接入。以下為後續實測的設計，尚無新增 profile 的效果數字。

## 資料集切分

| 群組 | 目標數 × 版本 | 用途 |
| --- | ---: | --- |
| 開發集 | 5 × 2 | nginx、redis、memcached、lighttpd、caddy；之前已用於 RuntimeBase 及 allow-from 調整 |
| 新驗證集 | 7 × 2 | 在不同服務測試規則泛化，分析失敗並以此組調整設計 |
| 最終 target holdout | 6 × 2 | 凍結 policy 生成邏輯、預設清單、參數過濾和人工 allow-from 規則後才執行 |
| 版本回歸情境 | 4 組 | 回答舊 profile 會不會阻礙升級，以及 CI 是否看得到新 syscall |

最終組的測試規格事先公開，重點在執行結果與 syscall trace 不回流至調整階段。每個 target 仍獨立錄製自己的 train，才產生該 target 的 profile。所有 held-out 都在 profile 產生後的新容器執行。若根據最終組結果修正設計，應保留此次原始結果，並另蒐集一批未參與設計的 target 作下一輪最終驗證。

## 新驗證集（優先接入）

| Target / 版本 | 官方負載或測試來源 | Train | Held-out 與低頻行為 | 接入估時 |
| --- | --- | --- | --- | ---: |
| **PostgreSQL 16.4 → 16.5** | [pgbench](https://www.postgresql.org/docs/16/pgbench.html)、[SQL regression suite](https://www.postgresql.org/docs/16/regress.html) | TPC-B 類 pgbench 短交易 | transaction rollback、VACUUM/CHECKPOINT、pg_dump/restore | 5 h |
| **HAProxy 2.9.0 → 3.0.0** | [regression testing](https://github.com/haproxy/haproxy/blob/fddb8c13b6811b3b34eba0ad58d1f5fd5a3c7f60/doc/regression-testing.txt)、VTC cases | HTTP proxy GET | keepalive、backend 故障切換、graceful reload | 4 h |
| **Mosquitto 2.0.18 → 2.0.20** | [MQTT broker test 套件](https://github.com/eclipse-mosquitto/mosquitto/tree/3923526c6b4c048bbecad2506c4c9963bc46cd36/test/broker) | QoS 0 pub/sub | QoS 1、retained message、持久 session 後重連 | 3 h |
| **NATS 2.10.17 → 2.10.18** | [JetStream 文件](https://docs.nats.io/concepts/jetstream)、[上游 JetStream tests](https://github.com/nats-io/nats-server/blob/b91de0356018b56dc423f9598f3d5b2ce4c53ac9/server/jetstream_test.go) | Core pub/sub | request/reply、file storage durable consumer、128 KiB payload | 3 h |
| **etcd 3.5.14 → 3.5.15** | [Performance / benchmark](https://etcd.io/docs/v3.5/op-guide/performance/)、[clientv3 integration tests](https://github.com/etcd-io/etcd/tree/bf51a53a7e0452a7e44783c24ec048e6981dd2d7/tests/integration/clientv3) | PUT/GET | watch/transaction、lease expiry、snapshot/compact/defrag | 4 h |
| **Apache httpd 2.4.61 → 2.4.62** | [ApacheBench](https://httpd.apache.org/docs/2.4/programs/ab.html)（固定版本的 ab.c 已收錄） | ab 請求靜態頁面 | Range、keepalive、graceful reload | 4 h |
| **Gunicorn 22.0.0 → 23.0.0** | [上游 tests](https://github.com/benoitc/gunicorn/tree/f63d59e4d73a8ee28748d2c700fb81c8780bc419/tests) | 兩個 sync worker 的 WSGI GET | 大 POST、worker recycle、HUP | 3 h |

上述版本來自上游實際 release tag，並已解析成 immutable commit。優先接入順序建議 Mosquitto、HAProxy、NATS、PostgreSQL、etcd、Gunicorn、Apache；前四支先增加 MQTT、反向代理、Go 持久佇列與關聯式資料庫。預估共 26 工程小時，包含基本容器建置、客戶端 adapter、phase smoke test 和 oracle；為規劃估算，尚無實測工時。

## 最終 target holdout

| Target / 版本 | 官方負載或測試來源 | Train | Held-out 與低頻行為 | 接入估時 |
| --- | --- | --- | --- | ---: |
| **MariaDB 10.11.7 → 10.11.8** | [mysql-test-run](https://mariadb.org/get-involved/getting-started-for-developers/writing-good-test-cases-mariadb-server/)、[mariadb-slap](https://mariadb.com/docs/server/clients-and-utilities/testing-tools/mariadb-slap) | INSERT/SELECT/UPDATE | RANGE partition、rollback、FLUSH LOGS | 6 h |
| **RabbitMQ 3.13.6 → 3.13.7** | [PerfTest](https://perftest.rabbitmq.com/)、[核心測試](https://github.com/rabbitmq/rabbitmq-server/tree/ba0c0dc8b8d236e5156225653ecd0bc018381a39/deps/rabbit/test) | AMQP publish/consume | publisher confirms、TTL/dead-letter、priority queue | 8 h |
| **Prometheus 2.53.1 → 2.53.2** | [HTTP API](https://prometheus.io/docs/prometheus/latest/querying/api/)、[上游 API tests](https://github.com/prometheus/prometheus/blob/14cfec3f6048b735e08c1e9c64c8d4211d32bab4/web/api/v1/api_test.go) | scrape + instant query | range query、reload、TSDB snapshot | 4 h |
| **Jetty 12.0.11 → 12.0.12** | [Jetty 12 文件](https://jetty.org/docs/jetty/12/index.html)、[ServerTest](https://github.com/jetty/jetty.project/blob/9f90cedce372142f30c744a16a38d2c6bf634ab6/jetty-core/jetty-server/src/test/java/org/eclipse/jetty/server/ServerTest.java) | Java servlet GET | upload、大量並發、HotSpot JIT warm-up | 6 h |
| **Fastify 4.28.0 → 4.28.1** | [testing guide](https://fastify.dev/docs/latest/Guides/Testing/)、[close-pipelining tests](https://github.com/fastify/fastify/blob/4212551b3b34ca9554e4168a6a395e0d0fdd2c5f/test/close-pipelining.test.js) | Node.js JSON GET | 檔案 stream、HTTP pipelining、V8 JIT | 4 h |
| **Envoy 1.31.0 → 1.31.1** | [integration test suite](https://github.com/envoyproxy/envoy/tree/7b8baff1758f0a584dcc3cb657b5032000bcb3d7/test/integration)、[admin API](https://www.envoyproxy.io/docs/envoy/latest/operations/admin) | HTTP proxy GET | retry、upstream 並發、TLS handshake | 6 h |

**接入狀態（2026-12-20）：** 6 支都已接入 bench（`bench/<target>/`、`bench/workloads/<target>.py`、`targets.json`）。映像以官方映像 digest 固定，兩版 unconfined 下所有 held-out test 都通過。與上表不同的地方：

- RabbitMQ 用 management HTTP API 操作，不實作 AMQP client。publisher confirms 改成 durable queue 加 persistent message，並在 broker 重新讀取時檢查。
- MariaDB 以 `--skip-grant-tables` 啟動，bench 只實作最小的 MySQL 協定 client。
- Fastify 的 test 是 file stream、HTTP pipelining、POST echo，沒有專門測 V8 JIT 的 test；JIT 是否在 phase transition 後建立可執行記憶體，要看 `degradation_signals` 與 launcher 的拒絕紀錄。
- Jetty 與 RabbitMQ 的服務執行緒只呼叫 `accept`，不呼叫 `accept4`，所以 phase transition 設為 `accept`。Jetty 在錄製下 JVM 啟動約 55 秒，readiness 等候時間放寬到 180 秒。

holdout 用凍結的 v0.8.1（`output/sandsmith-v81`，seccomp user notification 加上切換時注入 Landlock，`sandsmith version` 印出版本，sha256 記在 `output/sandsmith-v81.sha256`）跑三輪，結果見 [testing.md](testing.md)。

預估共 34 工程小時。選擇 Jetty 與 Fastify 是為了測量 JIT 在 phase transition 後建立可執行記憶體的合法行為。SandSmith 現有 BPF 會直接拒絕 executable mmap/mprotect，應記錄實際功能結果及 errno。RabbitMQ 則可檢驗 BEAM 與多型態工作程序。這些服務的失敗也應進入指標，人工放寬或改用其他 phase 定義後的結果須另外報告。

## 上游測試資料如何取得

在 repo 根目錄：

```bash
# 取得缺少的固定版本測試材料，逐一比對 manifest 內的 SHA256/bytes。
python3 bench/collect_test_set.py --fetch

# 離線驗證已有檔案。
python3 bench/collect_test_set.py
```

已實際下載到 `output/test-set-sources/<target>/<version>/<upstream path>`，共 52 個檔案。包括 PostgreSQL SQL/expected output、MariaDB MTR、HAProxy VTC、Mosquitto protocol tests、NATS JetStream、etcd integration、RabbitMQ Erlang common tests、Apache ab 原始碼、Prometheus API/TSDB tests、Jetty server tests、Gunicorn arbiter/HTTP tests、Fastify pipelining/stream 和 Envoy integration。這些檔案供選擇及移植工作負載使用，有些原始測試依賴完整上游 test runner、helper、fixture、或會自行重啟 server。若需執行完整上游套件，使用 manifest 指定 commit checkout 並遵循該版本 test runner 的需求。上游原始檔仍保留原授權，下載 cache 置於已忽略的 output 目錄。

取得指定原始碼完整版本的通用方式（以 PostgreSQL 為例）：

```bash
git clone https://github.com/postgres/postgres.git output/test-set-checkout/postgresql
git -C output/test-set-checkout/postgresql checkout --detach 2caa85f4aae689e6f6721d7363b4c66a2a6417d6
```

後續應固定容器基底 digest、編譯旗標、runtime/dependency 版本和下載 checksum，保存映像 ID。在同一程式的兩個版本間優先使用相同的編譯及執行環境，保留 ELF/DWARF 等原始碼歸因資料。第三方完整 suite 的版本由服務 release commit 固定，獨立發行的客戶端工具則在接入時固定版本。上述歷史版本均在本機隔離環境評測。

## 和現有 benchmark 接軌

目前 `bench/benchmark.py` 使用每個 target 的 Dockerfile、`targets.json` 啟動命令與 `transition_syscall`，透過 `workloads/*.py` 的 `ready()`、`train()`、`test()` 執行。新增 HTTP 類型可先沿用共同 HTTP 介面；SQL、AMQP、MQTT、NATS、gRPC 需新增 protocol adapter。測試 client、fixture upstream 與被測服務需要分開啟動及隔離，避免 client 自身的 syscall 混入服務 trace。

1. 服務仍採用 non-root、cap-drop=ALL、no-new-privileges、loopback host port；每個 test 在新的 disposable container/data dir 執行。
2. 先確認 unconfined 兩個版本可執行同一規格。若既有 workload runner 的 20 秒 readiness 期限不夠，調整該 target 的期限並對所有方法一致套用。
3. Train trace 只覆蓋預先約定的普通操作。資料庫初始化、建立 schema、TLS fixture 設定等在錄製前完成，並於相同 profile 測試的啟動環境重現。若初始化須由目標服務執行，將這部分視為 init trace。
4. phase 候選通常是服務 listener 的第一次 accept/accept4；PostgreSQL、Gunicorn、HAProxy 等需要檢查 parent/worker 的 filter 繼承。etcd、RabbitMQ、Envoy 等可能在真正對外服務前就有內部 listener，先以 traces 對照 readiness。CLI 支援 function/time transition，目前 bench 僅傳 syscall transition，需先確認可用時再決定接入方式。若無法可靠切分，報告 phase 不適用或未驗證。
5. 基礎 smoke 通過後，使用相同 train/held-out 比較 RuntimeDefault、strace+SPO base、spoc 與 SandSmith；獨立執行現有 attack probes。只有確定受測 worker 已安裝 runtime filter，且 LD_PRELOAD shim 或其他測試能於 worker 執行，才將程序內測試納入分母。靜態 Go、BEAM、JVM、Node.js 需先驗證 shim 能否觸發。
6. 所有 workload 驗證用外部 observable oracle，例如資料內容 CRC/SHA256、消息 ID、ACK、狀態碼、備份還原結果、reload 前後 PID 和服務狀態。檢查服務日誌及被拒 syscall，避免以 HTTP 200 推定完整成功。具體操作與 oracle 已在 JSON 中列出。

### 開發集也需要新的負載

| 原有服務 | 未加入前一輪 train/test 的候選測試 |
| --- | --- |
| nginx | graceful reload、重新開啟 access log、100 個並發連線與 4 MiB Range |
| lighttpd | HTTP keepalive/pipelining、較大檔案範圍、多路並發 |
| caddy | HTTPS 握手、100 個新連線、reload 並持續 GET |
| redis | pipeline 1000 commands、replica sync、AOF rewrite |
| memcached | binary protocol、100 client contention、128 KiB 值並確認 hash |

這些可增加 held-out workload 規模，但仍應獨立於 13 個新增 target 的泛化測量。

## 真實版本回歸情境

沿用 [市場研究中的 issue 調查](seccomp-upgrade-issues.md)。以下為固定 fixture 的重現計畫，待鎖定執行環境及實際 baseline 後才可標為重現成功。

| Issue / syscall | 版本配對或候選環境 | 行為與驗證 |
| --- | --- | --- |
| [moby#42680](https://github.com/moby/moby/issues/42680) / clone3 | glibc 2.33 vs 2.34 | 同一 pthread_create/join 程式，新版本比較 EPERM 與 ENOSYS fallback |
| [moby#43595](https://github.com/moby/moby/issues/43595) / close_range | glibc 2.34+、GLib 2.70.x vs 2.72.x | spawn fixture helper，檢查 stdout、exit code、fallback |
| [official-images#16829](https://github.com/docker-library/official-images/issues/16829) / fchmodat2 | Alpine 3.19 vs 3.20 | 解壓含一般檔、symlink 的固定 tar，檢查 mode 與結果 |
| [nginx#1059](https://github.com/nginx/docker-nginx/issues/1059) / pwritev2 | nginx 1.31.2-alpine vs 1.31.3-alpine | 啟動時寫 PID 檔與 Web readiness，對比 pwrite64/pwritev2 |

各案例依原報告鎖定 image digest、架構、舊 profile 或同等 errno 規則。現代 kernel/runtime 可能已有修正，因此先確認 unconfined 正常及歷史 profile 的失敗可重現。預期檢查 SandSmith diff 是否顯示實際新增的 syscall、舊生成 profile 是否擋住更新版本，以及更新 profile 後 held-out 功能是否仍正常。未重現或沒有新增 syscall 的情形保留結果並列出原因。

## 評估標準及規模

- **Profile 生成與部署成功率** — 以所有預先選定的 target-version 為分母，列出 build、trace、export、phase、啟動各階段失敗數及原因。
- **功能錯殺** — unconfined 成功的 held-out case 中套用 profile 後失敗比例，包含啟動失敗。新資料集 39 個案例 × 2 版本，規劃新增 78 個可比較項目；現有 48 個案例維持原分母，不能把預定案例計成成功。
- **規則自動化** — 分別報告零人工調整的結果、每版本手動增加 syscall 數、allow-from 例外數、修復耗時，以及是否減弱 W^X/clone 限制。
- **攻擊防護** — 保留既有 attack probes 的 eligible/blocked/inconclusive 判定。逐組報告程序內注入成功率，避免把不支援注入的目標算為攔截。
- **版本回歸** — baseline profile 套用 head 版本及重新生成 head profile 的功能結果，diff 新增 syscall 數、能對應到來源位置的比例、四組已知回歸的偵測結果。
- **效率** — profile size、recording wall time、ready time、測試 throughput/error count。每個 target/version/profile 至少重複三輪，單獨報告中位數及離散程度，記錄完整測試設定。各種方法使用同一批固定輸入與 timeout。
- **資源估算** — 現有 10 個版本每輪約 3 分鐘（見 [testing.md](testing.md)），36 個版本若直接線性外推約 11 分鐘。新增 DB、JVM、BEAM 往往有較長初始化與備份操作，先預留每輪 30–60 分鐘，三輪約 1.5–3 小時，另計下載與建置。初次接入需約 60 工程小時，以上均為尚未實跑的預估。

完成條件為所有 26 個新版本至少有可重現的 unconfined baseline、固化 train/held-out、成功或有原因的 profile 生成及防護測量紀錄，再依預定 split 產出獨立統計。
