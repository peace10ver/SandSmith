https://github.com/user-attachments/assets/fa5d94be-2ac5-47f6-a6d0-7d1e721e607c

# SandSmith

SandSmith 是 Linux syscall 行為分析與 seccomp 加固工具。透過正常 workload 錄製程式的啟動與服務階段，產生容器層及 runtime 層規則，並以 CI 檢查版本間的 syscall 權限變動。

[Demo 影片（3 分半）](demo/video/sandsmith-demo.mp4) · [簡報](slides/deck.pdf) · [評測結果](docs/testing.md)

![SandSmith 架構](docs/architecture.png)

- **外層 seccomp**（`container.json`）：標準 OCI 格式，從容器啟動就生效。
- **內層 seccomp**（`runtime.json`）：第一次 `accept4`（開始服務）後收緊，移除只有啟動才需要的 syscall。
- **Landlock**：服務期間只能碰錄製時用過的檔案路徑和 TCP port，補上 seccomp 看不到路徑的缺口。
- **CI 檢查**：PR 多了 syscall 就失敗，並指出函式與行號。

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

## Demo

三個 demo 都能從乾淨的 clone 執行，規則附在 [demo/profiles/](demo/profiles)，步驟見 [demo/README.md](demo/README.md)：

| Demo | 內容 | 入口 |
| --- | --- | --- |
| 升級把關 | 新版多了哪些 syscall、來自哪一行 | `demo/upgrade/udp-heartbeat.patch` |
| 真實 CVE | Apache CVE-2021-41773 讀 `/etc/passwd`：Docker 預設被打穿，SandSmith 回 403 | `demo/cve/start.sh` |
| Kubernetes + k9s | 對兩個 nginx pod 注入 17 種入侵動作 | `demo/k8s/setup.sh`、`demo/k8s/k9s.sh` |

## 測試

```bash
go vet ./... && go test ./...                              # 錄製、規則、runtime enforcement
python3 -m unittest discover -s bench -p 'test_*.py'       # 評測工具
docker build -t sandsmith-bench-base:1 -f bench/common/Dockerfile .
bench/bypass/run.sh output/sandsmith                       # 12 項自我攻擊
```

[CI](.github/workflows/ci.yml) 在每次 push 執行以上測試及 Z3 形式驗證。

## 專案結構

| 路徑 | 內容 |
| --- | --- |
| `cmd/sandsmith`、`internal/recorder`、`internal/profile` | CLI、ptrace 錄製與 runtime enforcement、規則產生與比較 |
| `action.yml`、`tools/` | GitHub Action、安裝固定版本工具、形式驗證 |
| `bench/` | 18 支服務的 workload、攻擊、競品錄製與對照 |
| `demo/`、`slides/`、`docs/` | demo 與影片、簡報、文件 |

## 評測

18 支服務、36 個版本的 v0.8.3 同場實驗中，SandSmith 攔截 176/180 項外部探針及 266/285 項共同可測的程序內攻擊。後續 v0.8.7 的功能誤擋為 6/126，外部探針仍為 176/180。各版本的實驗條件、競品對照及已知限制見[評測結果](docs/testing.md)。

## 文件

- [使用指南、架構與 GitHub Action](docs/go-recorder.md)
- [評測結果與版本回歸](docs/testing.md)
- [安全測試與已知限制](docs/security-tests.md)
- [Formal verification](docs/filter-verification.md)
- [Dataset 與重現指令](bench/README.md) · [Demo](demo/README.md)

## 授權

[Apache License 2.0](LICENSE)
