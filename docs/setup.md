# 開發環境

版本和 SHA-256 以 [`tools/install-deps.sh`](../tools/install-deps.sh) 為準，本文件只說明用途。所有東西都放在 `output/` 底下，已被 `.gitignore` 排除（`output/*`），不會 commit。

```bash
tools/install-deps.sh            # 全部安裝；已裝好且版本正確的會跳過
tools/install-deps.sh go k8s     # 只裝指定項目
```

## 工具

| 項目 | 位置 | 用途 | 需要 root |
|---|---|---|---|
| Go | `output/_toolchain/go/` | 編譯 `output/sandsmith`、跑 Go 測試。使用時加上 `PATH=$PWD/output/_toolchain/go/bin:$PATH` | 否 |
| spoc | `output/spoc-tools/spoc-v1.1.3` | 競品對照：SPO 的錄製 CLI，見 [spoc-benchmark.md](spoc-benchmark.md) | 錄製時要 |
| kind、kubectl、helm | `output/_toolchain/k8s/` | 競品對照：在本機 kind 叢集裡跑 Kubescape | 否（要能用 Docker） |
| SysPart | Docker 映像 `sandsmith-syspart:1` | 靜態分析，`docker build -t sandsmith-syspart:1 tools/syspart`，見 [static-analysis.md](static-analysis.md) | 否 |
| bench 映像 | `sandsmith-bench-*` | `python3 bench/benchmark.py` 不加 `--skip-build` 時自動建置 | 否 |

另外需要系統本身有：Docker、Python 3、gcc、curl。

## Kubescape 叢集

```bash
export PATH=$PWD/output/_toolchain/k8s:$PATH KUBECONFIG=$PWD/output/_toolchain/k8s/kubeconfig
kind create cluster --name sandsmith-ks
kind get kubeconfig --name sandsmith-ks > "$KUBECONFIG"   # kubeconfig 不見時用這行重新取得，不用重建叢集
helm repo add kubescape https://kubescape.github.io/helm-charts/
helm upgrade --install kubescape kubescape/kubescape-operator --version 1.43.0 \
  -n kubescape --create-namespace -f bench/kubescape-values.yaml --wait --timeout 10m
python3 bench/kubescape_record.py        # 10 個版本同時學習，約 10 分鐘
```

Kubescape Storage 回傳精簡 LIST 結果的診斷及完整 profile 的取得方式，見 [Kubescape benchmark](kubescape-benchmark.md)。
## 刪除

```bash
kind delete cluster --name sandsmith-ks      # 叢集（一個 Docker container）
rm -rf output/_toolchain output/spoc-tools   # 下載的工具
docker image rm sandsmith-syspart:1          # SysPart 映像
docker image ls 'sandsmith-bench-*' -q | xargs -r docker image rm   # bench 映像
```
