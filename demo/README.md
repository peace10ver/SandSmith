# Demo

三個 demo 對應影片 [`video/sandsmith-demo.mp4`](video/sandsmith-demo.mp4) 的三段（1080p，中文字幕、沒有聲音，每個指令都真的執行）。需要 Linux amd64、Docker、Go、gcc 和 curl，指令都在 repo 根目錄執行。先建置：

```bash
CGO_ENABLED=0 go build -o output/sandsmith ./cmd/sandsmith
```

`profiles/<服務>/<版本>/` 是以 v0.8.7 錄製的規則：`container.json`（外層 seccomp）、`runtime.json`（內層 seccomp 與 Landlock）；CVE 目標另附同場錄製的 `spoc.json`（SPO）、`kubescape.json` 供比較。

## 1. 升級把關

watchdog 新版用 UDP 回報心跳（[`upgrade/udp-heartbeat.patch`](upgrade/udp-heartbeat.patch)），比較兩版用到的 syscall：

```bash
record() { gcc -g -O0 -fno-omit-frame-pointer -o output/watchdog targets/watchdog/watchdog.c &&
  output/sandsmith record --transition-func enter_runtime_phase --explained-output "output/$1.json" -- output/watchdog; }
record base
git apply demo/upgrade/udp-heartbeat.patch && record head
git apply -R demo/upgrade/udp-heartbeat.patch
output/sandsmith diff --base output/base.json --head output/head.json
```

結果多了 `socket`（第 31 行）和 `sendto`（第 37 行），都來自 `report_heartbeat()`。在 PR 上由 [syscall-review.yml](../.github/workflows/syscall-review.yml) 執行同樣的比較：多了 syscall 就失敗，加上 `syscall-change-approved` label 才放行。

## 2. 真實 CVE：Apache 2.4.49（CVE-2021-41773）

```bash
docker build -t sandsmith-bench-base:1 -f bench/common/Dockerfile .
for v in 2.4.49 2.4.50; do
  docker build -t sandsmith-bench-apache-cve:$v --build-arg VERSION=$v -f bench/apache-cve/Dockerfile .
done

demo/cve/start.sh    # 18091：Docker 預設；18092：SandSmith
curl -s --path-as-is http://127.0.0.1:18091/icons/.%2e/.%2e/.%2e/.%2e/etc/passwd | head -4   # 容器裡的帳號檔被讀走
curl -s --path-as-is http://127.0.0.1:18092/icons/.%2e/.%2e/.%2e/.%2e/etc/passwd | head -4   # 403
docker rm -f ss-apache-default ss-apache-sandsmith

python3 bench/cve.py --target apache-cve    # 不設防、Docker 預設、SPO、Kubescape、SandSmith
```

讀檔攻擊只有 SandSmith 擋下，執行指令的攻擊 SPO、Kubescape 和 SandSmith 都擋下。

## 3. Kubernetes + k9s

```bash
demo/k8s/setup.sh    # 下載固定版本的 kind、kubectl、k9s，建置映像，部署到 kind 叢集
demo/k8s/k9s.sh      # 用 demo 專用設定開 k9s，不動你自己的設定
output/_toolchain/k8s/kind delete cluster --name sandsmith-ks    # 結束後清除
```

同一個 nginx 1.18.0 跑兩份，`client` 每 3 秒對兩邊各送一次請求：

- `nginx-sandsmith`：容器層是節點上的 Localhost seccomp profile，命令是 `sandsmith run`。
- `nginx-unprotected`：RuntimeDefault，只用 `sandsmith record` 執行，不加 runtime 層。

部署後等約 10 秒讓 nginx 進入服務階段。選一個 nginx pod 按 `Shift-Z`，會送 SIGUSR2，由測試功能（`SANDSMITH_TEST_ATTACKS=1`）讓一個服務中的執行緒依序嘗試 17 種入侵後常見的 syscall，再按 `l` 看 log：

- **綠色**：kernel 拒絕（EPERM、EACCES）。`nginx-sandsmith` 17 種全部如此。
- **紅色**：攻擊成功。`nginx-unprotected` 的 memfd、可執行記憶體、兩種 socket、setuid（只是設回自己的 uid）、讀 `/etc/passwd` 會成功；mount、unshare 等也是綠色，那是 drop ALL capabilities 或 RuntimeDefault 擋下的，不是 SandSmith。
- **白色**：其他原因失敗，或對照用的 `write_existing_socket`：在已有的連線上寫資料是正常行為，不會被擋。

`client` 的 log 應該一直是 HTTP 200。`sandsmith run` 進入服務階段時以短暫的 `PTRACE_SEIZE` 對每個執行緒注入 Landlock，所以 pod 需要允許 ptrace（容器層已包含，不需要 `CAP_SYS_PTRACE`）。

## 重新錄製影片

另需 ffmpeg、Chrome 和 Node.js；第 3 段要在 `demo/k8s/setup.sh` 剛部署完約 10 秒後錄。

```bash
demo/video/setup.sh    # 一次：xterm.js 與 Playwright 裝到 output/demo-video
for part in 1 2 3; do output/demo-video/venv/bin/python demo/video/record_video.py $part $part.mp4; done
printf "file '%s'\n" 1.mp4 2.mp4 3.mp4 > list.txt
ffmpeg -f concat -safe 0 -i list.txt -c copy sandsmith-demo.mp4
```
