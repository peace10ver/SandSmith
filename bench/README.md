# Dataset 與評測

本目錄提供固定版本的服務映像、train/held-out workloads、外部探針、程序內攻擊及競品錄製器。數字與實驗限制見 [評測結果](../docs/testing.md)，公開 CVE 與自我攻擊見 [安全測試](../docs/security-tests.md)。

## Dataset

| 組別 | 服務（各兩版） |
| --- | --- |
| 開發 5 支 | nginx、redis、memcached、lighttpd、caddy |
| 驗證 7 支 | postgres、haproxy、mosquitto、nats、etcd、apache、gunicorn |
| 原始 target holdout 6 支 | mariadb、rabbitmq、prometheus、jetty、fastify、envoy |

[targets.json](targets.json) 固定版本、啟動方式、切換 syscall、命令與 allow-from。[test-set.json](test-set.json) 記錄驗證與 holdout 服務的 upstream release commit、52 個測試材料的 URL/SHA-256、測試設計和 oracle。

```bash
python3 bench/collect_test_set.py --fetch    # 下載並核對；不加 --fetch 只核對
```

- 預設只選五支開發集，其他服務用重複的 `--target` 指定。
- 訓練使用 50 次正常請求；held-out 不納入訓練。
- 每種方法使用相同映像、新容器、UID 65534、cap-drop=ALL、no-new-privileges、loopback host port。

## 重現兩層評測

需要 Linux、Docker、Python 3、Go（見[建置方式](../docs/go-recorder.md#環境與建置)）。

```bash
CGO_ENABLED=0 go build -o output/sandsmith ./cmd/sandsmith

# 錄製（可用 --target nginx --versions first 先驗證）
python3 bench/benchmark.py --methods go --output output/bench-raw-go

for trace in output/bench-raw-go/*/*/raw_trace.json; do
  relative=${trace#output/bench-raw-go/}
  directory=output/bench-layers/${relative%/raw_trace.json}
  output/sandsmith export --input "$trace" \
    --output "$directory/container.json" --runtime-output "$directory/runtime.json"
done

python3 bench/benchmark.py --skip-build --methods default strace --with-spo-base --inprocess \
  --profile 'SandSmith=output/bench-layers/{target}/{version}/container.json' \
  --runtime-profile 'SandSmith=output/bench-layers/{target}/{version}/runtime.json' \
  --output output/bench-two-layer
```

- `--held-out-suite extended` 改用開發集的獨立擴充負載；`--runtime-overhead` 量測有無 launcher 的 train 時間（各 3 輪取中位數）。
- RuntimeDefault 使用 daemon 內建規則。`--builtin-default-json` 提供相符版本的 Moby JSON，只用來計算名稱數；`--default-profile` 則把指定 JSON 另列一列評測。

## 競品錄製

### SPO / spoc

```bash
tools/install-deps.sh spoc
sudo python3 bench/spoc_record.py --binary output/spoc-tools/spoc-v1.1.3 --resume
python3 bench/benchmark.py --skip-build --methods spoc --inprocess \
  --spoc-recordings output/bench-spoc-recordings --output output/bench-spoc
```

錄製需 rootful Docker、host PID namespace 及相應 BPF 權限；目標仍降權執行。輸出為 `spoc.json`（官方 OCI base）、`spoc-raw.json`（no-base-syscalls）及 metadata。spoc 依程序名稱過濾，應避免同名工作負載同時錄製。評測時加 `--spoc-variants default` 只比較官方預設。

### Kubescape 叢集

```bash
tools/install-deps.sh k8s
export PATH="$PWD/output/_toolchain/k8s:$PATH"
export KUBECONFIG="$PWD/output/_toolchain/k8s/kubeconfig"
kind create cluster --name sandsmith-ks
kind get kubeconfig --name sandsmith-ks > "$KUBECONFIG"
helm repo add kubescape https://kubescape.github.io/helm-charts/
helm upgrade --install kubescape kubescape/kubescape-operator --version 1.43.0 \
  -n kubescape --create-namespace -f bench/kubescape-values.yaml --wait --timeout 10m
python3 bench/kubescape_record.py --output output/bench-kubescape-recordings
```

- 服務映像需先由 `benchmark.py` 建好。
- 學習設定為 3 分鐘初始、6 分鐘最大、1 分鐘更新；腳本至少等待 7.5 分鐘。
- Storage LIST 可能只傳回精簡物件，腳本另以精確名稱 GET 完整的 spec.syscalls，見 [LIST/GET 診斷與十份實際錄製](results/kubescape-2026-12-20/)。
- 輸出 `kubescape.json`（learned）和 `kubescape-oci.json`（learned + SPO base），由開源 node-agent 資料轉換而成。

```bash
python3 bench/benchmark.py --skip-build --methods default spoc --spoc-variants default --inprocess \
  --profile 'Kubescape-raw=output/bench-kubescape-recordings/{target}/{version}/kubescape.json' \
  --profile 'Kubescape-OCI=output/bench-kubescape-recordings/{target}/{version}/kubescape-oci.json' \
  --profile 'SandSmith=output/bench-layers/{target}/{version}/container.json' \
  --runtime-profile 'SandSmith=output/bench-layers/{target}/{version}/runtime.json' \
  --output output/bench-compare
```

若使用已提交的錄製，把兩個 `output/bench-kubescape-recordings` 換成 `bench/results/kubescape-2026-12-20/recordings`。完成後以 `kind delete cluster --name sandsmith-ks` 清理叢集。

## 指標及輸出

| 指標 | 定義 |
| --- | --- |
| 白名單大小 | 宣告 ALLOW 的不同 syscall 名稱數 |
| 功能誤擋 | unconfined 成功的 held-out case 中，套用 profile 後失敗的比例，含 readiness 失敗 |
| 攻擊攔截 | baseline 可到達攻擊操作且有明確拒絕證據的比例；無法注入或無結果須列為不可判定 |
| 錄製開銷 | readiness 後同一個 train 的 wall time 差異 |
| 版本差異 | 同方法的配對版本 syscall 集合差異 |

外部探針來自 [probes](../probes/)，涵蓋 execve、ptrace、TCP、Unix socket、mount。

`--inprocess` 由服務中的 worker 執行 17 項攻擊：一般服務用 LD_PRELOAD shim，靜態 Go 執行檔由 launcher 以 ptrace 注入（SIGUSR2 觸發）。參數用無害的 fixture，依 baseline 與 errno 判斷。敏感讀檔及既有連線寫入另行記錄，不計入攔截率。更多攻擊方式見 [bypass](bypass/)。

每次測試輸出 `summary.json/csv/md`、`environment.json`、`version-diffs.json`、個別 profile 的結果及日誌；`--methods go` 另輸出 `raw_trace.json`、`go-trace.json`。`degradation_signals` 列出受限後新增的拒絕與 warning 供檢查。

其他入口（Python 腳本均支援 `--help`）：

| 工具 | 用途 |
| --- | --- |
| `python3 bench/cve.py --target apache-cve` | 公開 exploit 對照，完整指令見 [安全測試](../docs/security-tests.md#公開漏洞重現) |
| `python3 bench/official_tests.py` | Redis 官方 Tcl suite |
| `python3 bench/load_test.py` | 5 分鐘 sustained load |
| `python3 bench/regression_cases.py` | 4 個公開升級回歸 |
| `bench/bypass/run.sh output/sandsmith` | 自我攻擊回歸 |

官方測試與壓測預設讀 `output/bench-layers/` 的規則，並需要另外兩種映像：

```bash
for v in 5.0.7 6.0.20; do docker build -t sandsmith-redis-tests:$v --build-arg VERSION=$v bench/redis-tests; done
docker build -t sandsmith-wrk:1 bench/wrk
```

單元測試：

```bash
python3 -m unittest discover -s bench -p 'test_*.py'
```
