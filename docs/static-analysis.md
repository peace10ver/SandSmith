# 靜態分析與少見路徑

2026-12-20。

## SysPart 實測

用 SysPart（CCS 2023）分析 4 支程式的服務迴圈，把結果當作 runtime 層丟進 bench（`output/bench-syspart/`，第一個版本）：

| | runtime 白名單 | 誤擋 | 程序內攻擊攔截 |
|---|---|---|---|
| SysPart 靜態分析 | 71–99 | memcached 5/5 全壞 | 12–13 / 17 |
| SandSmith | 50–55 | 0 | 17 / 17 |

- **靜態分析抓得到動態漏掉的：** `brk`、`mmap`、`futex`、`sendfile`、`setsockopt` 都在 SysPart 的清單裡。
- **靜態分析也會漏：** memcached 的 `sendmsg` 經過 libevent callback，SysPart 分析不到，結果每個回應都被擋。
- **靜態分析偏寬：** 清單裡有 `execve`、`socket`、`connect`、`clone`，攔截率因此較低。

結論：**靜態分析只當安全網，不直接產生規則。** 動態錄製給下限，靜態分析給上限，兩者的差異就是「程式會用、但測試沒跑到」的 syscall。

## 少見但必要的 syscall

有些功能平常不會觸發，一旦觸發就需要危險的 syscall。擋掉會讓服務出錯（誤擋），放行又等於開放給攻擊者（漏擋）：

| 程式 | 功能 | 需要的 syscall |
|---|---|---|
| redis | BGSAVE 存檔 | clone（新程序）、openat、rename、fsync |
| redis | 設成 replica | socket、connect |
| nginx | master 重開崩潰的 worker | clone（新程序） |
| nginx | 日誌輪替 | openat |

bench 已加入 redis BGSAVE 測試（`background_save`）。加入前 SandSmith 在這裡誤擋（`pipe2` 被擋），strace＋SPO 也一樣誤擋。

處理方式，依優先順序：

1. **依程序角色給規則（已實作）：** 只有自己跨過切換點的程序，以及它的子程序，才套 runtime 層。nginx master 不處理請求，維持在容器層。用時間切換（`--transition-after`）時沒有個別程序的事件，所以仍然套到全部程序。
2. **依呼叫位置放行（已實作，`--allow-from FUNC=SYSCALL,...`）：** 清單外的 syscall 改回傳 `SECCOMP_RET_TRACE`，交給 launcher 判斷。call stack 上要有指定函式，而且這個 syscall 在該函式的清單裡，才放行；否則回 EPERM 並記錄。W^X 永遠不交給 launcher 判斷。
   - 每個函式只配自己的清單，所以就算攻擊者用 ROP 偽造出這個 frame，也只拿得到這份清單（redis 是 6 個，沒有 execve、socket）。
   - 清單不能直接用 SysPart 產生：SysPart 從 `rdbSaveBackground` 可達的 syscall 有 80 多個，包括 execve、socket、connect、bind（log 和 crash handler 是共用路徑）。做法是先讓功能跑一次，從 launcher 的 `SANDSMITH_RUNTIME_ALLOWED` log 取得清單，再確認清單是 SysPart 可達集合的子集。
3. **用參數或 Landlock 縮小範圍（已實作）：** socket 只能開錄到的 address family，bind/connect 只能用錄到的 TCP port，路徑型 syscall 只能碰錄到的目錄。見 [go-recorder.md](go-recorder.md#runtime-層的進一步限制)。

兩層必須同時放行，所以功能需要的 syscall 也要在容器層。做法是把 SysPart 清單用 `sandsmith export --base-syscalls` 併進容器層：靜態分析只放寬外層，runtime 層仍然只有錄製結果加上 `RuntimeBase`。

結果（`output/bench-v3/`，三輪相同）：

| | 誤擋（48 個 test） | 探針 | 程序內攻擊 | 容器層 / runtime 層 |
|---|---|---|---|---|
| SandSmith | 0 | 50/50 | 136/136 | 134–155 / 51–57 |
| strace＋SPO | 3（redis BGSAVE ×2、lighttpd Range） | 18/50 | 54/136 | 95–106 |

redis 的清單是 `rdbSaveBackground = clone, fsync, pipe2, rename, rt_sigaction, set_robust_list`，寫在 `bench/targets.json`。改成每個函式配自己的清單後重跑三輪（`output/bench-v4{,-r2,-r3}/`），結果不變。

`getrusage` 被擋，因為它不是 BGSAVE 呼叫的：測試用 `INFO` 輪詢存檔狀態，而 redis 的 `INFO` 一開頭就會呼叫 `getrusage`。它被擋下時 `INFO` 仍然會回應，只是 CPU 統計數字不正確。這是功能降級，誤擋率算不到。

**自動推薦（`sandsmith recommend`）：** 錄一次跑過被擋功能的 trace，對不在 runtime 白名單裡的每個 runtime syscall，取 call stack 上最近的主程式函式。redis AOF rewrite 的 trace（`output/recommend-redis-aof/`）推薦出：

```
--allow-from aofCreatePipes=pipe2
--allow-from backgroundRewriteDoneHandler=rename,unlink
--allow-from bioProcessBackgroundJobs=fdatasync
--allow-from openChildInfoPipe=pipe2
--allow-from prepareForShutdown=fdatasync
--allow-from rewriteAppendOnlyFile=fsync,rename
--allow-from rewriteAppendOnlyFileBackground=clone,set_robust_list   # 6.0.20 是 redisFork=clone,rt_sigaction,set_robust_list
```

- 用推薦清單取代手寫的 `rdbSaveBackground` 清單後，獨立擴充 suite 的 redis 結果如下（`output/bench-recommend-redis-{hand,recommend}/`）：
  - 誤擋 20%→0%（AOF rewrite 通過）。
  - 功能降級訊號 3→0。
  - 外部探針維持 100%。
- 推薦清單來自同一個 AOF 功能，所以這只證明流程可行，不是泛化能力的證據。
- 推薦器不會推薦 execve、socket、ptrace 這類 syscall，會改列在 `review:` 讓人確認。
- 手寫清單仍保留在 `bench/targets.json`，評測預設用它。

## 補覆蓋率的流程

1. SysPart 加上動態錄製，得到差異清單。
2. 針對差異清單裡的 syscall，用 KLEE 或 angr 產生能觸發它的輸入（較難的路徑可以先試 directed fuzzing）。
3. 把產生的輸入變成新的 held-out 測試，再錄製一次。
4. 剩下觸發不到的 syscall：屬於安全類的就放行，危險的用上面第 1–3 種方式處理，或先用觀察模式跑一段時間。

## 使用 SysPart

```bash
docker build -t sandsmith-syspart:1 tools/syspart            # 從固定版本的原始碼建置，約 1–2 分鐘
tools/syspart/analyze.sh ./redis-server aeMain > redis.txt    # 每行一個 syscall
```

- 建置時的 `BASE` 映像必須帶有目標程式執行時用的同一套函式庫，因為 SysPart 也會分析 libc。預設是 `sandsmith-bench-base:1`（Debian 12）。
- Dockerfile 會自動修補上游的一個限制：上游的 syscall 編號只支援到 350，但新版 glibc 會用到 `clone3`（435）。
- SysPart 和 Egalito 都是 GPLv3。從 Dockerfile 在使用者自己的機器上建置沒有問題；如果要發佈建好的映像，需要遵守 GPL 提供原始碼的義務。
