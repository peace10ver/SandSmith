# Dataset 與評測

本目錄提供固定版本的服務映像、train/held-out workloads、外部探針、程序內攻擊及競品錄製器。數字與實驗限制集中在 [評測結果](../docs/testing.md)，公開 CVE 與自我攻擊見 [安全測試](../docs/security-tests.md)。

## Dataset

| 組別 | 服務（各兩版） |
| --- | --- |
| 開發 5 支 | nginx、redis、memcached、lighttpd、caddy |
| 驗證 7 支 | postgres、haproxy、mosquitto、nats、etcd、apache、gunicorn |
| 原始 target holdout 6 支 | mariadb、rabbitmq、prometheus、jetty、fastify、envoy |

[targets.json](targets.json) 固定版本、啟動方式、切換 syscall、命令與 allow-from。 [test-set.json](test-set.json) 保留新增服務的 upstream release commit、52 個測試材料的 URL/SHA-256、測試設計和 oracle。

```bash
python3 bench/collect_test_set.py --fetch
python3 bench/collect_test_set.py
```

預設只選五支開發集，其他服務用重複的 --target 指定。訓練使用 50 次正常請求；held-out 不納入訓練。每種方法使用相同映像、新容器、UID 65534、cap-drop=ALL、no-new-privileges、loopback host port。靜態 Go 服務使用注入攻擊，其他使用 LD_PRELOAD shim。歷史 holdout 之後若用於調整規則，需保留調整前的結果。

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

- 評測其他增量規則用 --profile LABEL=...；與同 label 的 --runtime-profile 配對時會呼叫 SandSmith launcher。
- --held-out-suite extended 使用開發集的獨立擴充負載。--runtime-overhead 序列量測 runtime 負載（各 3 輪取中位數），--allow-from-file 可試用推薦規則。
- Docker 的 RuntimeDefault 使用 daemon 內建規則；--builtin-default-json 可提供相符版號的 Moby JSON 計算名稱數，--default-profile 則直接新增該 JSON 的評測列。
- 完成錄製後可用 --skip-build 重用既有映像。校驗資料集時保留 unconfined baseline、映像 ID、phase 及所有不確定結果。

## 競品錄製

### SPO / spoc

```bash
tools/install-deps.sh spoc
sudo python3 bench/spoc_record.py --binary output/spoc-tools/spoc-v1.1.3 --resume
python3 bench/benchmark.py --skip-build --methods spoc --inprocess \
  --spoc-recordings output/bench-spoc-recordings --output output/bench-spoc
```

錄製需 rootful Docker、host PID namespace 及相應 BPF 權限；目標仍降權執行。輸出分為 spoc.json（官方 OCI base）、spoc-raw.json（no-base-syscalls）及 metadata。建議使用 --target nginx --versions first 驗證錄製。spoc 依程序名稱過濾，應避免同名工作負載同時錄製。--spoc-variants default 只比較官方預設。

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

學習設定為 3 分鐘初始、6 分鐘最大、1 分鐘更新；腳本至少等待 7.5 分鐘。Kubescape Storage LIST 可能僅傳回精簡物件，須以 namespace 與精確名稱 GET 完整 spec.syscalls 並檢查 completion/status。2026-12-20 的 [LIST/GET 診斷與十份實際錄製](results/kubescape-2026-12-20/) 已納入版本控制。錄製完成會產生 kubescape.json（learned）和 kubescape-oci.json（learned + SPO base）。這是開源 node-agent 資料轉換的測量。

```bash
python3 bench/benchmark.py --skip-build --methods default spoc --spoc-variants default --inprocess \
  --profile 'Kubescape-raw=output/bench-kubescape-recordings/{target}/{version}/kubescape.json' \
  --profile 'Kubescape-OCI=output/bench-kubescape-recordings/{target}/{version}/kubescape-oci.json' \
  --profile 'SandSmith=output/bench-layers/{target}/{version}/container.json' \
  --runtime-profile 'SandSmith=output/bench-layers/{target}/{version}/runtime.json' \
  --output output/bench-compare
```

若使用已提交的 Kubescape 記錄，將兩個路徑換成 `bench/results/kubescape-2026-12-20/recordings`。完成後可用 `kind delete cluster --name sandsmith-ks` 清理實驗叢集。

## 指標及輸出

| 指標 | 定義 |
| --- | --- |
| 白名單大小 | 宣告 ALLOW 的不同 syscall 名稱數 |
| 功能誤擋 | unconfined 成功的 held-out case 中，套用 profile 後失敗的比例，含 readiness 失敗 |
| 攻擊攔截 | baseline 可到達攻擊操作且有明確拒絕證據的比例；無法注入或無結果須列為不可判定 |
| 錄製開銷 | readiness 後同一個 train 的 wall time 差異 |
| 版本差異 | 同方法的配對版本 syscall 集合差異 |

外部探針來自 [probes](../probes/)，涵蓋 execve、ptrace、TCP、Unix socket、mount。--inprocess 由 worker 執行 17 項攻擊，靜態執行檔經 SIGUSR2 讓 launcher 以 ptrace 注入。攻擊參數用無害的 fixture，依 baseline 與 errno 判斷；敏感讀檔及既有連線寫入另行記錄。更多攻擊方式見 [bypass](bypass/)。

每次測試輸出 summary.json/csv/md、environment.json、version-diffs.json、個別 profile 的結果及日誌；Go 錄製輸出 raw_trace.json、go-trace.json。degradation_signals 提供受限後新增的拒絕與 warning 供檢查。

其他入口（均支援 --help）：

| 工具 | 用途 |
| --- | --- |
| `python3 bench/cve.py` | 公開 exploit 對照 |
| `python3 bench/official_tests.py` | Redis 官方 Tcl suite |
| `python3 bench/load_test.py` | 5 分鐘 sustained load |
| `python3 bench/regression_cases.py` | 4 個公開升級回歸 |
| `bench/bypass/run.sh output/sandsmith` | 自我攻擊回歸 |

```bash
go test ./...
python3 -m unittest discover -s bench -p 'test_*.py'
```
