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

需要 Docker，以及 `output/_toolchain/` 下的 kind、kubectl、k9s、asciinema、agg（版本與 sha256 見 `versions.env`）。profile 來自以 v0.8.1 錄製的 bench nginx 1.18.0（`output/demo/layers/nginx/1.18.0/`）。

```bash
demo/k8s/setup.sh     # 建 image、載入 kind、安裝 seccomp profile、部署
demo/k8s/record.sh    # 重新部署並錄製：output/demo/sandsmith-k9s.{cast,gif,mp4}
```

`record.sh` 以 `drive.py` 在 pseudo-terminal 裡按固定節奏輸入指令與 k9s 按鍵，asciinema 以 headless 模式錄製，agg 轉成 GIF，ffmpeg（`imageio-ffmpeg`）轉成 MP4。k9s 的設定與 plugin 寫在 `output/demo/k9s-home/`，不動使用者自己的設定。
