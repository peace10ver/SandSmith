# SandSmith

SandSmith 是 Linux syscall 行為分析與 seccomp 加固工具，支援分階段錄製、原始碼歸因、兩層 seccomp filter，以及 CI 版本差異檢查。

## Quick Start

需要 Linux 5.8+（`run` 的 Landlock 路徑規則需 5.13+、網路規則需 6.7+）、Go 1.23+ 及 GCC。一般使用者可直接錄製自己啟動的程式。

```bash
CGO_ENABLED=0 go build -ldflags "-X main.version=v0.8.7" -o output/sandsmith ./cmd/sandsmith

gcc -g -O0 -fno-omit-frame-pointer targets/watchdog/watchdog.c -o output/watchdog

output/sandsmith record --transition-syscall clock_nanosleep -- output/watchdog
output/sandsmith explain
output/sandsmith export --runtime-output output/seccomp_runtime.json
```

在切換點套用 runtime filter：

```bash
output/sandsmith run --runtime-profile output/seccomp_runtime.json \
  --transition-syscall clock_nanosleep -- output/watchdog
```

`run` 以 seccomp user notification 執行 runtime 層，只在程序開始服務時短暫用 ptrace 注入 Landlock，可直接當成 Kubernetes pod 的命令（容器需允許 ptrace，容器層已包含）；k9s demo 見 [demo/README.md](demo/README.md)。

比較兩次錄製並輸出 PR Markdown：

```bash
output/sandsmith diff --base baseline.json --head updated.json
```

## Benchmark

| Profile | Runtime syscall | 誤擋率 | 攔截率 |
| --- | ---: | ---: | ---: |
| Docker RuntimeDefault | — | 0% | 20% |
| strace + OCI base | — | 2.38% | 36% |
| **SandSmith 兩層** | **12–23** | **2.38%** | **100%** |

評測涵蓋 nginx、redis、memcached、lighttpd、caddy 各兩個版本，以及 42 項 held-out test、50 項攻擊探針。

## Documentation

- [定位、優勢與競品比較](docs/positioning.md)
- [測試結果（最新：v0.8.1 18 支程式三輪）](docs/testing.md)
- [安全測試：真實漏洞、官方測試套件、壓測與自我攻擊（v0.8.7）](docs/security-tests.md)
- [Go CLI、Docker 兩層規則與 trace 格式](docs/go-recorder.md)
- [Formal verification、Z3 與 policy refinement](docs/filter-verification.md)
- [Dataset、評測方法與重現指令](bench/README.md)

```bash
go test ./...
python3 -m unittest discover -s bench
```
