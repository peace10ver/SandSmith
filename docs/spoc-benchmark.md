# spoc benchmark

使用 Kubernetes Security Profiles Operator 的獨立 CLI spoc v1.1.3，對現有 5 支程式、各 2 個版本執行相同的 train workload。每個目標分別錄製：

- `spoc`：官方預設模式，包含其 OCI base syscalls。
- `spoc-raw`：使用 `--no-base-syscalls`，保留純錄製 profile。

兩列皆使用相同的 held-out tests 與五項攻擊探針，完整保留容器啟動失敗與無法判定的結果。

## 取得 spoc

`tools/install-deps.sh spoc`：下載官方 x86-64 靜態執行檔 v1.1.3 到 `output/spoc-tools/spoc-v1.1.3`，並驗證 SHA-256（見 [setup.md](setup.md)）。其他架構從同一個 [release](https://github.com/kubernetes-sigs/security-profiles-operator/releases/tag/v1.1.3) 下載，再用 `--binary` 傳入。

## 需要 root 的錄製步驟

10 個版本已錄好（`output/bench-spoc-recordings/`），結果在 `output/bench-spoc-v4/`，摘要見 [testing.md](testing.md)。重錄時：

先測 nginx 的第一個版本：

```bash
sudo python3 bench/spoc_record.py \
  --binary output/spoc-tools/spoc-v1.1.3 \
  --target nginx --versions first --resume
```

成功後執行全部 10 個版本，`--resume` 會重用已成功、且映像及參數一致的錄製：

```bash
sudo python3 bench/spoc_record.py \
  --binary output/spoc-tools/spoc-v1.1.3 --resume
```

錄製器以 rootful Docker 在同一批固定版本的 bench container 中執行，使用 host PID namespace 讓 kernel BPF 的 PID 與 spoc 對應。錄製容器授予 BPF、PERFMON、SYS_ADMIN、SYS_RESOURCE、SYS_PTRACE、DAC_READ_SEARCH、CHOWN、SETUID、SETGID、KILL capabilities，並使用 unconfined seccomp/AppArmor。tracefs 以唯讀方式掛載。目標仍透過 spoc 的 sudo privilege dropping 功能以 UID/GID 65534 啟動，容器維持 no-new-privileges，並使用隨機 host port 綁定 127.0.0.1。

腳本先跑相同未錄製的 train workload，再分別執行兩種 spoc 錄製。完成後送 SIGTERM，等待 recorder 處理 BPF events 並寫出 profile。每個版本的結果可在 `output/bench-spoc-recordings/<target>/<version>/` 找到：

- `spoc.json`、`spoc-raw.json`：實際錄製的 Docker seccomp JSON。
- `metadata.json`：spoc 版本及 SHA-256、映像 ID、kernel、train 設定、耗時、profile SHA-256。
- `spoc-train.log`、`spoc-raw-train.log`：spoc 與目標程式日誌。

腳本將產出檔案所有權交還 sudo 呼叫者。若遇到 BPF attach 或 kernel 權限問題，請檢視這兩個 log；失敗的錄製不會被視為成功 profile。

spoc 的 recording API、OCI base 選項及 sudo 降權行為見 [官方 CLI 文件](https://github.com/kubernetes-sigs/security-profiles-operator/blob/v1.1.3/doc/cli.md)。目前使用同一容器的 mount namespace、目標名稱及其子行程進行錄製，對應 SPO CLI 的設計。

## 一般使用者的評測步驟

錄製完成後，可以只評估新加入的兩列：

```bash
python3 bench/benchmark.py --skip-build --methods spoc --inprocess \
  --spoc-recordings output/bench-spoc-recordings \
  --output output/bench-spoc-v4
```

若只需官方預設的一列，追加 `--spoc-variants default`。

重新產生含原有比較方法的完整表格：

```bash
python3 bench/benchmark.py --skip-build --methods default strace spoc --inprocess \
  --with-spo-base --builtin-default-json output/bench-reference/runtime-default.json \
  --spoc-recordings output/bench-spoc-recordings \
  --profile 'SandSmith=output/bench-layers-v3/{target}/{version}/container.json' \
  --runtime-profile 'SandSmith=output/bench-layers-v3/{target}/{version}/runtime.json' \
  --output output/bench-with-spoc
```

評測器會核對映像 ID、kernel、架構、train 次數與 profile metadata，並將錄製階段實際量測的 overhead 填入表格。SPO profile 來自有權限環境的真實錄製，錄製或載入失敗會顯示對應的狀態。

`summary.csv`、`summary.md` 和 `version-diffs.json` 與原有 benchmark 一致。
