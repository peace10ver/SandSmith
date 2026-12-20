# SandSmith

SandSmith 是 Linux syscall 行為分析與 seccomp 加固工具，支援分階段錄製、原始碼歸因、兩層 seccomp filter，以及 CI 版本差異檢查。

## Quick Start

需要 Linux 5.3+、Go 1.23+ 及 GCC。一般使用者可直接錄製自己啟動的程式。

```bash
CGO_ENABLED=0 go build -o output/sandsmith ./cmd/sandsmith

gcc -g -O0 -fno-omit-frame-pointer targets/watchdog/watchdog.c -o output/watchdog

output/sandsmith record --transition-func enter_runtime_phase -- output/watchdog
output/sandsmith explain
output/sandsmith export --runtime-output output/seccomp_runtime.json
```

在切換點套用 runtime filter：

```bash
output/sandsmith run --runtime-profile output/seccomp_runtime.json \
  --transition-func enter_runtime_phase -- output/watchdog
```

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

- [Go CLI、Docker 兩層規則與 trace 格式](docs/go-recorder.md)
- [Dataset、評測方法與重現指令](bench/README.md)

```bash
go test ./...
python3 -m unittest discover -s bench
```
