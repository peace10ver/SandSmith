# 評測結果

實驗於 2026-12-20 至 21 日在 Linux 7.0 x86-64 與 Docker 執行。每個目標各兩版，先用 train 錄製，再於新容器執行獨立 held-out workload 與攻擊。資料集、指標定義及重現方式見 [bench](../bench/README.md)。

文中 `output/` 路徑是本機的原始資料，clone 不含這些檔案。

## 18 支服務同場比較

SandSmith v0.8.3 與四種對照在 36 個版本上跑同一組 workload，每種方法一輪（`output/compare18/`）。

- **SPO**：spoc v1.1.3 官方預設。
- **Kubescape**：開源 node-agent 的學習結果；raw 為原始 syscall 集合，OCI 再加上 SPO OCI base。
- **錄製量**：Kubescape 學習階段約 19,000 次請求，SandSmith／SPO 為 50 次。
- **程序內攻擊**：限五種方法均可取得結果的 15 個版本，每版 19 項：17 項攻擊 syscall，加上敏感讀檔與既有連線寫入。

| 方法 | 標準功能誤擋 | 外部探針擋下 | 程序內攻擊擋下（共同可測） | readiness 失敗 |
|---|---:|---:|---:|---:|
| Docker RuntimeDefault | 0/126（0%） | 36/180（20.00%） | 90/285（31.58%） | 0/36 |
| SPO | 15/126（11.90%） | 56/180（31.11%） | 97/285（34.04%） | 0/36 |
| Kubescape-raw | 20/126（15.87%） | 70/180（38.89%） | 150/285（52.63%） | 1/36 |
| Kubescape-OCI | 20/126（15.87%） | 35/180（19.44%） | 90/285（31.58%） | 1/36 |
| SandSmith | 16/126（12.70%） | 176/180（97.78%） | 266/285（93.33%） | 4/36 |

SandSmith 未擋下的 19 項程序內攻擊，是 15 個版本的既有連線寫入，以及 HAProxy 兩版的 socket 與 connect。

v0.8.3 的主要誤擋來自 JIT 與延遲載入程式碼（Fastify、Jetty、RabbitMQ）。排除這三支後的 30 個版本：

| 方法 | 標準功能誤擋 | 外部探針擋下 | 程序內攻擊擋下 |
|---|---:|---:|---:|
| SPO | 13/108 | 48/150 | 83/247 |
| Kubescape-raw | 18/108 | 58/150 | 130/247 |
| SandSmith | 2/108 | 146/150 | 230/247 |

### 後續版本

| 版本 | 標準功能誤擋 | 外部探針攔截 | 主要差異 |
| --- | ---: | ---: | --- |
| v0.8.4 | 6/126 | 176/180 | JIT 放寬、隔離 helper exec，補 RuntimeBase 及外層 path syscall |
| v0.8.5 | 6/126 | 176/180 | WAIT_KILLABLE_RECV、ERESTARTSYS 降低初始化訊號干擾 |
| v0.8.6 | 6/126 | 176/180 | 服務 fork 改由 kernel filter 拒絕 |
| v0.8.7 | 6/126 | 176/180 | Socket type/protocol、程式碼目錄、初始化程序的路徑限制及 whiteout |

v0.8.7 為單輪結果，另測得程序內攻擊 462/476、extended suite 誤擋 4/46，7 個公開 exploit 全部擋下（`output/repeat-v87dev/`、`output/holdout-v87dev/`、`output/cve/v87dev/`）。462/476 是 28 個版本各 17 項攻擊 syscall，不能與 v0.8.3 的 266/285 直接比較。

這些數字量自加入 formal 工具前的 v0.8.7 binary。目前的程式已重新通過單元測試、12 項 bypass 及 36 組 filter/stack verification，但尚未重跑完整的 36 版本 workload。

剩餘的限制：

- 標準誤擋為 PostgreSQL vacuum_checkpoint、Fastify /file 的 ioctl、Jetty upload 的 utimensat，各兩版。這些缺口需補 workload，也可用 [availability verification](filter-verification.md#availability-verification) 分析。
- HAProxy、Envoy 的服務本身需要 socket，外部 network probe 仍可通過。

v0.8.1 跑三輪（12 支重複試驗 + 6 支凍結後的 holdout；`output/repeat-v81/`、`output/holdout-v81/`）。Runtime overhead 中位數 17%，單次量測的波動很大。當時 JIT 造成啟動及壓測失敗。各版本的數字應依各自實驗條件解讀。

## 五支開發集同場比較

v0.8.1 在 nginx、redis、memcached、lighttpd、caddy 各兩版上比較。程序內攻擊限七個共同可測版本，排除兩版 Caddy 及未就緒的 Lighttpd 1.4.54。

| 方法 | 標準功能誤擋（48 項） | Extended 功能誤擋（46 項） | 標準外部探針（50 項） | 程序內攻擊（共同可測的 119 項） | 標準服務 readiness 失敗 |
|---|---:|---:|---:|---:|---:|
| Docker RuntimeDefault | 0/48（0%） | 0/46（0%） | 10/50（20%） | 42/119（35.29%） | 0/10 |
| SPO 官方預設 | 3/48（6.25%） | 9/46（19.57%） | 18/50（36%） | 47/119（39.50%） | 0/10 |
| Kubescape-raw | 6/48（12.50%） | 16/46（34.78%） | 20/50（40%） | 70/119（58.82%） | 1/10 |
| Kubescape-OCI | 6/48（12.50%） | 16/46（34.78%） | 10/50（20%） | 42/119（35.29%） | 1/10 |
| SandSmith | 0/48（0%） | 4/46（8.70%） | 50/50（100%） | 119/119（100%） | 0/10 |

Kubescape 的 Lighttpd readiness、Redis BGSAVE 與 reload 等功能失敗仍計入誤擋；無法注入的攻擊不計為攔截。Kubescape 的 [逐版本結果與錄製規則](../bench/results/kubescape-2026-12-20/) 已納入版本控制。

## 官方測試與壓測

Redis v5.0.7、6.0.20 使用官方 Tcl tests，以 unconfined 可通過的案例為分母（`bench/official_tests.py`，`output/official-redis/`）。

| | 5.0.7 誤擋 | 6.0.20 誤擋 |
|---|---:|---:|
| Docker RuntimeDefault | 0/905（0%） | 0/1051（0%） |
| SPO | 170/905（18.78%） | 184/1051（17.51%） |
| Kubescape | 180/905（19.89%） | 195/1051（18.55%） |
| SandSmith v0.8.3 | 24/905（2.65%） | 28/1051（2.66%） |

v0.8.4 補上 uname、pipe、pipe2、sysinfo 後，AOF rewrite 改在下一個 fork 操作失敗，總誤擋不變。實際使用 AOF 時需審核其 `--allow-from`。

v0.8.6 長時間壓測使用 12 支服務、受限 5 分鐘與未受限 1 分鐘（HTTP wrk 4 threads、64 connections；Redis 使用 redis-benchmark）。`output/load-v86/`：

| | unconfined rps | SandSmith rps | 壓完失敗 | 拒絕 |
|---|---:|---:|---:|---|
| nginx | 81,306 | 68,183 | 0 | — |
| lighttpd | 68,603 | 60,040 | 0 | — |
| caddy | 70,818 | 68,313 | 0 | — |
| apache | 75,701 | 69,952 | 0 | — |
| gunicorn | 1,971 | 1,890 | 0 | — |
| haproxy | 2,057 | 2,065 | 0 | — |
| envoy | 1,537 | 1,545 | 0 | — |
| prometheus | 63,625 | 54,912 | 0 | `socket`（自我抓取重連） |
| fastify | 60,729 | 60,752 | 1（`/file`，標準測試就有） | `ioctl` |
| jetty | 113,486 | 110,582 | 1（upload，標準測試就有） | `utimensat` |
| etcd | 87,023 | 85,579 | 0 | — |
| redis（最慢指令） | 63,898 | 66,911 | 0 | — |

12 支都撐過 5 分鐘。Gunicorn 在 v0.8.4 因 EINTR 退出，v0.8.6 單獨測試撐過 5,727 次 worker 重生。rps 為本機粗略比較；HAProxy/Gunicorn 受 fixture 限制。

## 版本回歸

`bench/regression_cases.py` 重現四個公開的 seccomp 升級 issue，以 image digest 固定環境：

| 案例 | 來源 | 新版多出的 syscall | 歷史上的 Docker profile 擋住新版 | 舊版學到的 profile 擋住新版 | `sandsmith diff` 抓到 |
|---|---|---|---|---|---|
| clone3（python bullseye → bookworm） | [moby#42680](https://github.com/moby/moby/issues/42680) | clone3、rseq 等 4 個 | 是 | 是 | 是 |
| pwritev2（nginx 1.31.2 → 1.31.3 alpine） | [docker-nginx#1059](https://github.com/nginx/docker-nginx/issues/1059) | pwritev2 | 是 | 是 | 是 |
| fchmodat2（alpine 3.19 → 3.20 的 tar） | [official-images#16829](https://github.com/docker-library/official-images/issues/16829) | fchmodat2 | 是 | 否 | 是 |
| close_range（debian bullseye → 12.9） | [moby#43595](https://github.com/moby/moby/issues/43595) | close_range 等 5 個 | 是 | 否 | 是 |

四個歷史失敗皆重現。舊版學到的 profile 沒擋住新版的兩個案例：fchmodat2 由程式自行 fallback；close_range 本來就在合併進 profile 的 SPO OCI base 內。讓未知 syscall 回 ENOSYS，或重新錄製新版 profile，四個案例都能恢復。

2026-12-20 另在九個 GitHub repo 搜尋 seccomp + EPERM / operation not permitted 的公開 issue，108 筆候選中納入 9 筆，交叉連結補 1 筆。已關閉 8 筆，結案天數中位數 7 天（1–213 天）。其他例子包括 [time64](https://github.com/moby/moby/issues/40734)、[Alpine Python](https://github.com/docker-library/python/issues/637) 和 [PostgreSQL Alpine](https://github.com/docker-library/postgres/issues/1417)。缺乏總升級次數及受影響組織數，因此無法估計實際發生率。

## 靜態分析

以 SysPart（[CCS 2023](https://vidyalakshmir.github.io/docs/syspart_ccs23.pdf)）對 4 支服務的 loop 做靜態分析，產生 runtime 白名單：

| | 白名單大小 | 功能誤擋 | 程序內攻擊攔截 |
|---|---:|---|---:|
| SysPart | 71–99 | memcached 的 5 項測試全部失敗（漏掉 libevent 間接呼叫的 sendmsg） | 12–13/17 |
| 同期 SandSmith | 50–55 | 0 | 17/17 |

靜態清單含動態錄製未觸發的 brk、futex、mmap 等，也可能包含 execve、socket、connect；可用來找待補的測試與補容器層。

Redis AOF 依 `recommend` 結果追加呼叫例外後，extended 誤擋由 20% 降至 0%，但該次推薦與驗證使用同一功能。

## 解讀限制

- 未涵蓋的功能可能缺少 syscall、路徑或參數，`degradation_signals` 會顯示受限後新增的服務警告與拒絕紀錄；仍需檢查實際功能（例如 Redis CPU 統計）。
- 版本、輪數、錄製時間不同，以及無法注入的 probe，都影響分母與可比性。真實漏洞及自我攻擊見[安全測試](security-tests.md)。
- 競品範圍限 Docker、SPO 與 Kubescape 開源錄製轉換的 seccomp profile；未評測 ARMO 商用功能、KubeArmor、Inspektor Gadget 或其他 sandbox。
- 分階段 syscall specialization 的研究背景見 [SPEAKER](https://rd.springer.com/chapter/10.1007/978-3-319-60876-1_11)、[Temporal System Call Specialization](https://www.usenix.org/conference/usenixsecurity20/presentation/ghavamnia) 及 SysPart。
