# Kubescape benchmark

## 2026-12-20：ContainerProfile 的 LIST 與 GET 差異

環境：本機 kind 叢集 `sandsmith-ks`、Kubernetes v1.37.0、Linux 7.0.0-43-generic x86-64。Kubescape Helm chart 1.43.0、node-agent v0.3.474、storage v0.0.451。

### 重要發現

原本的 `bench/kubescape_record.py` 使用 `kubectl get containerprofiles -o json` 取得清單，直接讀取清單物件的 `spec.syscalls`。這個版本的 Kubescape Storage 在 LIST API 回傳精簡物件，`spec.syscalls` 可以是 `null`，即使同一份 profile 已經記錄到 syscall。以名稱對同一物件執行 GET 才會取得完整 spec。

在重新啟動原叢集、storage 與 node-agent 就緒後，以四個現存 profile 進行 LIST／GET 對照：

| Profile | LIST syscall 數 | GET syscall 數 | resource-size |
|---|---:|---:|---:|
| local-path-provisioner | 0 | 23 | 26 |
| Demo nginx-unprotected | 0 | 0 | 3 |
| Demo nginx-sandsmith | 0 | 0 | 3 |
| Demo curl client | 0 | 45 | 89 |

LIST 結果不足以判定 node-agent 是否收到事件。兩個舊 nginx profile 在 GET 中仍是空的，其收集狀況需以新的測試 Pod 驗證。先前「所有 profile 都是空的」的判斷因此不成立。

### 重現與診斷

```bash
export PATH="$PWD/output/_toolchain/k8s:$PATH"
export KUBECONFIG="$PWD/output/_toolchain/k8s/kubeconfig"

# 先查看 annotation、工作負載名稱及 profile 名稱。
kubectl get containerprofiles -A -o json

# 使用同一 namespace 及精確名稱取出完整 spec。
kubectl get containerprofile <profile-name> -n <namespace> -o json
```

確認 `kubescape.io/workload-name`、`creationTimestamp` 與本次 Pod 一致。判斷 syscall 數量要看單筆 GET 的 `spec.syscalls`，並核對 completion/status 和學習時間。`resource-size` 還包含其他行為資料，不能直接當作 syscall 數量。

本次已存下兩種 API 的原始 JSON 及對照結果，路徑為 `output/bench-kubescape-diagnosis/existing-profiles.json`、`get-*.json`、`list-vs-get.json`。

另外以 bench 的 nginx 和 redis 各兩版進行一次短時錄製，再為套用修正停止這四個 Pod。四份 profile 均標為 partial，LIST 仍全部回傳 0 個 syscall，單筆 GET 分別得到 nginx 1.17.1／1.18.0 各 88 個、redis 5.0.7／6.0.20 各 81／82 個。這些資料證實新測試 Pod 也能取得 syscall，但學習期限尚未跑完，因此不納入完整競品評測。證據在 `output/bench-kubescape-diagnosis/pilot-list-vs-get.json`。

另一個環境問題是叢集重啟後 storage 一度未就緒，aggregated API 回傳 ServiceUnavailable。等待 storage 及 node-agent Ready 後，從宿主機經 kind node IP 的 hostPort 發出 HTTP 與 Redis PING 均成功。這個問題與 LIST 精簡回傳是兩個獨立的現象。

### 修正

`bench/kubescape_record.py` 先 LIST 尋找本次 workload 的最新物件，再以名稱 GET 完整 profile；若物件已刪除就繼續等待。只有學習完成且 GET 含有 syscall 才匯出 Docker seccomp 規則。單元測試以 LIST 的 `null` 與 GET 的非空清單重現此差異。

學習時間維持 3 分鐘初始、6 分鐘最大、1 分鐘更新週期，至少等待 7.5 分鐘才輸出規則。

## 評測方法

依 [setup.md](setup.md#kubescape-叢集) 啟動叢集，執行：

```bash
python3 bench/kubescape_record.py --output output/bench-kubescape-recordings
```

預設五支服務（nginx、redis、memcached、lighttpd、caddy），各兩版，以原本 bench 的 train workload 持續發送請求。每個成功 profile 保留原始 `containerprofile.json`、學習時間及請求數，以及兩種由評測腳本轉換的 Docker 規則：

- `kubescape.json`：只允許實際錄到的 syscall。
- `kubescape-oci.json`：同一清單加上 SPO 公開的 OCI base syscalls。

這兩列評估開源 Kubescape node-agent 實際學到的行為資料及其轉換成 seccomp 白名單的效果。ARMO 商用版的自動產生與部署策略另有實作，未包含在本實驗。學習完成狀態只代表學習程序完成，仍需獨立測試驗證相容性。相關限制見 [node-agent #912](https://github.com/kubescape/node-agent/issues/912)。

## 完整學習結果

同一輪十個 Pod 的 profile 均取得 `completed / complete`，單筆 GET 含有實際 syscall。原始結果位於 `output/bench-kubescape-recordings/`。

| 服務 | 版本 | 學到的 syscall 數 | 完成的 train 請求數 |
|---|---|---:|---:|
| nginx | 1.17.1 | 84 | 19,300 |
| nginx | 1.18.0 | 84 | 19,300 |
| redis | 5.0.7 | 78 | 19,250 |
| redis | 6.0.20 | 82 | 19,250 |
| memcached | 1.5.21 | 83 | 19,200 |
| memcached | 1.6.9 | 86 | 19,200 |
| lighttpd | 1.4.54 | 79 | 未取得計數，見下文 |
| lighttpd | 1.4.59 | 81 | 19,300 |
| caddy | 2.8.4 | 87 | 19,100 |
| caddy | 2.9.1 | 90 | 19,100 |

其中 lighttpd 1.4.54 在學習完成後的持續訓練發生逾時，服務 log 出現 `fdevent_poll failed: Invalid argument`。從同一 Pod 的已完成 profile 單筆 GET 回收 79 個 syscall，其 `metadata.json` 明確標記為回收結果與請求數未知。其餘九個版本皆由腳本正常匯出，約 451–452 秒。後續亦修正腳本：只有在等待時間達標且 profile 已完成時，才保留後期訓練異常與完整錄製；提早失敗仍會回報錯誤。

十份學習資料的內嵌 seccomp profile `defaultAction` 為空，故 Docker 評測使用上述兩種轉換方式。Kubescape 的學習請求數明顯多於先前 SandSmith／SPO 各版本的 50 次 train 設定，這是一項實驗條件差異。

## Docker 同場對照結果

使用五支服務各兩版、固定映像與現有 benchmark 的標準及 extended held-out 套件。SandSmith 使用凍結的 v0.8.1 binary 和 `output/repeat-v81/r1/layers/` 的兩層規則；SPO 使用 spoc v1.1.3 官方預設錄製，評測器核對映像、kernel 與訓練 metadata。每個版本另外實測 Docker RuntimeDefault 和 unconfined 基準。每個方法跑一輪。

可在完成錄製後用以下指令重跑標準 suite：

```bash
python3 bench/benchmark.py --skip-build --methods default spoc --spoc-variants default \
  --go-recorder output/sandsmith-v81 --inprocess \
  --profile 'Kubescape-raw=output/bench-kubescape-recordings/{target}/{version}/kubescape.json' \
  --profile 'Kubescape-OCI=output/bench-kubescape-recordings/{target}/{version}/kubescape-oci.json' \
  --profile 'SandSmith=output/repeat-v81/r1/layers/{target}/{version}/container.json' \
  --runtime-profile 'SandSmith=output/repeat-v81/r1/layers/{target}/{version}/runtime.json' \
  --output output/bench-kubescape-standard
```

Extended suite 將 `--inprocess` 換成 `--held-out-suite extended` 並使用不同的輸出目錄。實際本次以每個 target 分開執行，腳本 `output/bench-kubescape-diagnosis/evaluate.sh`，所有十個 suite 的 100 筆結果及個別行為 log 位於 `output/bench-kubescape-comparison/{std,ext}-<target>/`。

版本庫也保留 [100 筆逐版本評測結果](../bench/results/kubescape-2026-12-20/summary.json)、[LIST／GET 對照](../bench/results/kubescape-2026-12-20/list-vs-get.json) 與 [10 份實際學習後的兩種 Docker 規則及錄製 metadata](../bench/results/kubescape-2026-12-20/recordings/)，供重算結果及重用規則。重用時將上述兩個 Kubescape profile 路徑中的 `output/bench-kubescape-recordings` 換成 `bench/results/kubescape-2026-12-20/recordings`。

| 方法 | 標準功能誤擋（48 項） | Extended 功能誤擋（46 項） | 標準外部探針（50 項） | 程序內攻擊（共同可測的 119 項） | 標準服務 readiness 失敗 |
|---|---:|---:|---:|---:|---:|
| Docker RuntimeDefault | 0/48（0%） | 0/46（0%） | 10/50（20%） | 42/119（35.29%） | 0/10 |
| SPO 官方預設 | 3/48（6.25%） | 9/46（19.57%） | 18/50（36%） | 47/119（39.50%） | 0/10 |
| Kubescape-raw | 6/48（12.50%） | 16/46（34.78%） | 20/50（40%） | 70/119（58.82%） | 1/10 |
| Kubescape-OCI | 6/48（12.50%） | 16/46（34.78%） | 10/50（20%） | 42/119（35.29%） | 1/10 |
| SandSmith | 0/48（0%） | 4/46（8.70%） | 50/50（100%） | 119/119（100%） | 0/10 |

本次程序內攻擊共同可測的七個版本排除兩版 Caddy（SPO、Kubescape 的測試用 ptrace 注入無法完成）及 Lighttpd 1.4.54（Kubescape 規則下服務未就緒）。其餘可取得結果的完整原始分母為 Docker 60/170、SPO 54/136、Kubescape-raw 70/119、Kubescape-OCI 42/119、SandSmith 170/170。無結果的攻擊不得計為成功攔截。Extended suite 未執行程序內攻擊。

### 功能失敗

- 兩版 Redis 的 `background_save` 都失敗，實際服務 log 記錄背景持久化時 `Write error saving DB on disk: Operation not permitted`。
- Lighttpd 1.4.54 在兩種 Kubescape 規則下均未通過 readiness，四個標準功能、四個 extended 功能計入失敗。未限制容器、Docker 預設、SPO 和 SandSmith 同場均能通過 readiness。
- Extended suite 的其他 Kubescape 失敗包含兩版 nginx 的 log rotation、reload，兩版 Redis 的 AOF rewrite、CPU accounting、replica sync，以及 Lighttpd 1.4.59、Caddy 2.9.1 各一項。

### 討論

在這組實驗中，Kubescape-raw 的外部探針攔截率高於 SPO 官方預設，且共同可測的程序內攻擊攔截率也較高。將 OCI base syscalls 併入 Kubescape 清單之後，兩種攻擊的攔截率下降，但本次功能誤擋數沒有改善。SandSmith 的兩層 enforcement 在同場取得較高攻擊攔截率、較少功能誤擋。這些結果限於五支服務與本次 workload，尚未涵蓋 Kubescape 的告警、其他資安功能、商用 ARMO 策略及獨立 holdout 服務。
