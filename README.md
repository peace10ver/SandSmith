# SandSmith

SandSmith 是 Linux syscall 行為分析與 seccomp 加固工具。透過正常 workload 錄製程式的啟動與服務階段，產生容器層及 runtime 層規則，並以 CI 檢查版本間的 syscall 權限變動。

## Quick start

需要 Linux 5.8+、Go 1.26+、GCC。完整 Landlock 路徑及 TCP 防護分別需要 Linux 5.13+、6.7+；runtime launcher 目前支援 amd64。

```bash
mkdir -p output
CGO_ENABLED=0 go build -o output/sandsmith ./cmd/sandsmith
gcc -g -O0 -fno-omit-frame-pointer targets/watchdog/watchdog.c -o output/watchdog

output/sandsmith record --transition-syscall clock_nanosleep \
  --explained-output output/trace.json --output output/trace-raw.json -- output/watchdog
output/sandsmith export --input output/trace.json \
  --output output/container.json --runtime-output output/runtime.json
output/sandsmith run --runtime-profile output/runtime.json \
  --transition-syscall clock_nanosleep -- output/watchdog
```

部署至 Docker／Kubernetes 時，外層使用 `container.json` 作為 OCI seccomp profile，容器命令使用 `sandsmith run`。詳細部署方式見[使用指南](docs/go-recorder.md)。

```bash
output/sandsmith diff --base baseline.json --head updated.json --phase runtime
```

## 評測

18 支服務、36 個版本的 v0.8.3 同場實驗中，SandSmith 攔截 176/180 項外部探針及 266/285 項共同可測的程序內攻擊。後續 v0.8.7 的功能誤擋為 6/126，外部探針仍為 176/180。各版本的實驗條件、競品對照及已知限制見[評測結果](docs/testing.md)。

## 文件

- [使用指南、架構與 GitHub Action](docs/go-recorder.md)
- [評測結果與版本回歸](docs/testing.md)
- [安全測試與已知限制](docs/security-tests.md)
- [Formal verification](docs/filter-verification.md)
- [Dataset 與重現指令](bench/README.md) · [Kubernetes demo](demo/README.md)
