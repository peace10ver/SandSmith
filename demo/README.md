# Kubernetes demo（k9s）

同一個 nginx 1.18.0 跑兩份，在 k9s 裡比較：

- `nginx-sandsmith`：容器層以 Localhost seccomp profile 安裝在節點上，命令是 `sandsmith run`（seccomp user notification ＋ Landlock）。
- `nginx-unprotected`：RuntimeDefault，只用 `sandsmith record` 錄製，不加 runtime 層。
- `client`：每 3 秒對兩個 Service 各送一次 HTTP 請求。

兩個 nginx 都設定 `SANDSMITH_TEST_ATTACKS=1`。k9s 的 plugin `Shift-Z` 對選取的 pod 執行 `kill -USR2 1`，launcher 收到後讓一個服務中的執行緒依序嘗試 17 種入侵後常見的 syscall（bench 的程序內攻擊）。`nginx-sandsmith` 全部回 EPERM，`/etc/passwd` 由 Landlock 回 EACCES；`nginx-unprotected` 的 memfd、RWX 記憶體、socket、setuid、讀 `/etc/passwd` 都成功。期間 HTTP 一直回 200。

兩個 pod 都設定 `SANDSMITH_COLOR=1`，k9s 的 log 會上色：綠色是 kernel 拒絕（EPERM、EACCES），紅色是攻擊成功，白色是其他原因失敗（例如找不到檔案）。`nginx-unprotected` 的 mount、unshare 等也是綠色，那是 drop ALL capabilities 擋下的，不是 SandSmith。bench 解析 ATTACK 行，所以預設不上色。

`sandsmith run` 在程式啟動時不限制檔案，進入服務階段時才以短暫的 `PTRACE_SEIZE` 對每個執行緒注入 Landlock，所以 pod 需要允許 ptrace（容器層已包含；launcher 是目標的父行程，不需要 `CAP_SYS_PTRACE`）。

容器層也擋掉互動式 bash（job control 需要的 `getpgrp` 不在 nginx 的 profile 裡），所以 plugin 用 `sh -c` 而不是 k9s 的 shell。

## 執行

需要 Docker，以及 `output/_toolchain/` 下的 kind、kubectl、k9s、asciinema、agg（版本與 sha256 見 `versions.env`）。profile 來自以 v0.8.7 錄製的 bench nginx 1.18.0（`output/repeat-v87dev/r1/layers/nginx/1.18.0/`）。

```bash
demo/k8s/setup.sh     # 建 image、載入 kind、安裝 seccomp profile、部署
demo/k8s/record.sh    # 重新部署並錄製：output/demo/sandsmith-k9s.{cast,gif,mp4}
```

`record.sh` 以 `drive.py` 在 pseudo-terminal 裡按固定節奏輸入指令與 k9s 按鍵，asciinema 以 headless 模式錄製，agg 轉成 GIF，ffmpeg（`imageio-ffmpeg`）轉成 MP4。k9s 的設定與 plugin 寫在 `output/demo/k9s-home/`，不動使用者自己的設定。

# 實機操作 demo 影片

[`video/sandsmith-demo.mp4`](video/sandsmith-demo.mp4)：3 分 26 秒的 1080p 影片，中文字幕、沒有聲音。每個指令都在真的 bash 裡輸入、真的執行。

1. **升級把關**：watchdog 新版加了 UDP 心跳，`sandsmith diff` 列出新增的 `socket`、`sendto` 及行號。
2. **真實 CVE**：Apache 2.4.49（CVE-2021-41773）路徑穿越。Docker 預設被讀走容器裡的 `/etc/passwd`，SandSmith 回 403；再用 `bench/cve.py` 比較五種方法。
3. **Kubernetes + k9s**：上面的 k9s demo。沒保護的 nginx 有 6 種攻擊成功，SandSmith 17 種全部擋下，HTTP 一直回 200。

錄影時的版本：第 1、3 段是 v0.8.7 之後的 main（第 3 段用 v0.8.1 錄製的 profile），第 2 段是 v0.8.6。

```bash
demo/video/setup.sh                                           # 一次：xterm.js 與 Playwright 裝到 output/demo-video
output/demo-video/venv/bin/python demo/video/record_segments.py a a.mp4 output/sandsmith   # c、d 同樣；d 要先跑 demo/k8s/setup.sh
printf "file '%s'\n" a.mp4 c.mp4 d.mp4 > list.txt && ffmpeg -f concat -safe 0 -i list.txt -c copy sandsmith-demo.mp4
```

需要 Docker、gcc、ffmpeg 和 Chrome，以及 `output/` 下的 profile 與執行檔（不在 git 裡）。

# minihttpd 情境的錄影腳本

[`video/record_video.py`](video/record_video.py) 錄製另一支約 3 分鐘的影片（先前的 `sandsmith-demo.mp4`，在 git 歷史裡）：左邊兩個真的終端機，右邊流程圖標出現在在哪一步，下方字幕。

1. **情境一：沒有防護**：示範伺服器 [`video/minihttpd.c`](video/minihttpd.c) 故意留了兩個漏洞。curl 路徑穿越讀到 `/etc/passwd`，除錯後門執行 `id`。
2. **導入 SandSmith**：`record` 一邊錄一邊跑正常測試（`train.sh`），`explain` 列出服務階段的 syscall 與原始碼行號，`export` 產生兩層規則。
3. **情境二：SandSmith 保護**：`run` 下同樣的攻擊，路徑穿越回 403（Landlock），執行指令回 `fork: Operation not permitted`；`SANDSMITH_TEST_ATTACKS` 注入的 17 種入侵動作全部被擋，正常請求照常 200。
4. **升級把關**：v2（`-DV2`）多了 UDP 使用統計，`diff --phase runtime` 列出新增的 `socket`、`sendto` 及行號。

```bash
demo/video/setup.sh                                           # 一次：xterm.js 與 Playwright 裝到 output/demo-video
output/demo-video/venv/bin/python demo/video/record_video.py  # -> output/demo/minihttpd-demo.mp4
```

需要 Linux 5.13+（Landlock）、Go、gcc、curl、jq、ffmpeg 和 Chrome。腳本先建置 sandsmith，在暫存目錄開兩個真的 bash（pseudo-terminal），逐字輸入每個指令：編譯、啟動伺服器、curl、sandsmith 的每個子命令都真的執行，畫面上的終端機是這兩個 pseudo-terminal 的 xterm.js 畫面。字幕裡的數字（syscall 數、行號）從終端機輸出讀出來。[`video/stage.html`](video/stage.html) 只負責流程圖、步驟和字幕；錄影方式是 Chrome screencast 轉 30 fps H.264。

`export` 用的是 `record --explained-output` 的 trace：`explain` 輸出的 `explained_trace.json` 不含 Landlock 的 `paths`、`net_ports`，用它匯出的 runtime 層不會限制路徑。
