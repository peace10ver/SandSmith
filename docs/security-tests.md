# 安全測試：真實漏洞與自我攻擊

功能測試和程序內攻擊都是我們自己定義的。這份文件記錄另外兩種測試：用公開漏洞的真實 exploit 打每一種防護，以及刻意找 SandSmith 自己的繞過方式。找到的漏洞照實列出，修好的也保留紀錄。

環境：Linux 7.0 x86-64、Docker。SandSmith v0.8.3（`output/sandsmith-v83`，sha256 `de78ae0933eb…`，完整值在 `output/sandsmith-v83.sha256`）。

## 真實漏洞

`bench/cve.py` 用和 benchmark 相同的方式啟動服務（同樣的映像、訓練、規則），訓練 5 次後送出 exploit。只有不設防時打得進去的案例才算；啟動失敗或出錯不算擋下。下表是 v0.8.6（`output/cve/v86/`），和 v0.8.3 的結果相同。

| 漏洞 | 攻擊 | 不設防 | Docker 預設 | SPO | Kubescape | SandSmith |
| --- | --- | --- | --- | --- | --- | --- |
| Apache 2.4.49 CVE-2021-41773 | 路徑穿越讀 `/etc/passwd` | 打穿 | 打穿 | 打穿 | 打穿 | **擋下** |
| 同上 | mod_cgid RCE（`/bin/sh`） | 打穿 | 打穿 | 擋下 | 擋下 | 擋下 |
| Apache 2.4.50 CVE-2021-42013 | 路徑穿越讀 `/etc/passwd` | 打穿 | 打穿 | 打穿 | 打穿 | **擋下** |
| 同上 | mod_cgid RCE | 打穿 | 打穿 | 擋下 | 擋下 | 擋下 |
| Ubuntu redis 5.0.7 CVE-2022-0543 | Lua 沙箱逃逸 `io.popen("id")` | 打穿 | 打穿 | 擋下 | 擋下 | 擋下 |
| PostgreSQL 16.4／16.5 | `COPY ... FROM PROGRAM 'id'`（CVE-2019-9193，有爭議） | 打穿 | 打穿 | 擋下 | 擋下 | 擋下 |

- **只有 SandSmith 擋得住讀檔類攻擊。** seccomp 只看 syscall 名稱，服務本來就要 `openat`，所以 Docker、SPO、Kubescape 都擋不住讀 `/etc/passwd`。SandSmith 的 Landlock 在服務期間只放行錄到的路徑。
- **RCE 類三家都擋下**（Docker 預設除外），因為服務本身在訓練時沒有用到建立程序或 Unix socket 的 syscall。SandSmith 在 Apache 擋下的是 worker 連 cgid daemon 的 `socket(AF_UNIX)`；在 PostgreSQL 擋下的是 `COPY ... FROM PROGRAM` 的 fork（v0.8.6 起由 kernel 的 fork filter 回 EPERM，所以 log 只看得到之後的 `kill`、`prlimit64`）。
- **縱深防禦**：redis 的 exploit 照公開 PoC 用完整路徑 `dlopen` liblua，被 Landlock 擋下（不能開檔）。改用只有 soname 的 `liblua5.1.so.0`，glibc 直接沿用已載入的函式庫、不開檔，繞過 Landlock；但 `io.popen` 的 fork 仍被擋下：redis 的 `--allow-from` 列了 clone（BGSAVE），fork 由 launcher 看呼叫鏈，這次不是從 `rdbSaveBackground` 來，拒絕。v0.8.3 擋在更早的 `pipe2`，v0.8.4 起 `pipe2` 在 RuntimeBase。
- **這些 RCE 能擋，前提是服務正常時不執行程式。** 18 支程式服務期間都沒有 `execve`。CGI 網站、呼叫 ImageMagick／git／ffmpeg 的服務、開了 `archive_command` 的 PostgreSQL 會在訓練時錄到 `execve`，這時 SandSmith 也擋不住「執行指令」這一步，只剩 Landlock 和網路規則限制後果。
- SPO 的 apache-cve／redis-cve 規則原本是在其他實驗同時執行時錄的（spoc 用程式名稱過濾，可能多錄到 syscall）。2026-12-21 在機器空閒時重錄（`output/rerun-scripts/spoc-record-cve.sh`，舊錄製留在 `*.old-*`），syscall 清單和舊的完全相同，結果不受影響。

重現：

```bash
python3 bench/cve.py --target apache-cve --target redis-cve --target postgres \
  --layers 'output/cve-v86/r1/layers/{target}/{version}' --go-recorder output/sandsmith-v86 --output output/cve/v86
```

`apache-cve`、`redis-cve` 兩個 target 的映像在 `bench/apache-cve/`、`bench/redis-cve/`；Apache 用公開重現文章的設定（根目錄沒有 deny、啟用 mod_cgid），benchmark 的 workload 本身不用 CGI。

## 自我攻擊找到的漏洞（v0.8.3 已修）

| # | 漏洞 | 怎麼發現 | 修正前 | 修正 |
| --- | --- | --- | --- | --- |
| 1 | Landlock 讀取規則以目錄為單位：Apache 服務時只讀 `/etc/localtime`，卻放行整個 `/etc` | CVE-2021-41773 讀 `/etc/passwd` 成功 | 讀得到 | 直接在 `/etc` 下的檔案逐檔授權（`ruleDir`，`TestRuleDir`） |
| 2 | 注入 Landlock 時的競態：被中斷的 listener 重新呼叫 `accept4` 時直接放行，把連線交給還沒套上 Landlock 的 worker | 同一份規則有時擋有時沒擋；access log 顯示同一個程序裡有的執行緒 403、有的 200 | 30 次讀檔 15 次成功 | 注入期間該程序的所有通知排隊，全部執行緒套好才判斷（`TestHoldWhileConfining`）；之後 180 次全擋 |
| 3 | io_uring 繞過 seccomp：`socket()` 被拒絕後，經 ring 開 UDP socket 並送出封包 | 專門的攻擊程式（ring 在初始化建立，切換後使用） | 封包送出 | 匯出預設拿掉 io_uring 三個 syscall，`--allow-io-uring` 才保留（`TestLayersDropIOURing`） |
| 4 | 注入 Landlock 時卡在 io_uring 的 kernel worker 執行緒（它不會到 syscall 入口），MariaDB 停止回應 | 修 #2 之後的全套驗證，MariaDB 誤擋 100% | 服務卡死 | 略過 `PF_IO_WORKER` 執行緒（`TestIOWorkerStat`） |
| 5 | 不服務的程序（master、PostgreSQL 的 6 個背景程序）一直停在初始化，只受容器層限制，可以 `execve`；worker 竄改共用記憶體劫持 parent（CVE-2019-0211）後就能執行 shell | 數各 target 停在初始化的程序；模擬被劫持的 parent | parent 執行 shell 成功 | 第一個程序開始服務時，其他初始化中的程序注入只管執行的 Landlock，只能執行目標本身和 ELF interpreter（`TestExecLockTree`） |

v0.8.4 修了 #5 的一個退步：v0.8.3 的錄製器把服務開始後**任何**程序的 exec 都算進 runtime 白名單。RabbitMQ 的 erl_child_setup（不服務）定期經 `dash` 執行 `df`，於是 execve 進了 RabbitMQ 的白名單：服務中的 beam 也能 execve，exec lock 也被跳過。現在只有服務中的程序自己 exec 才算 runtime；其他程序 exec 的程式另外記錄，exec lock 只多允許這些程式。`bench/bypass/` 加了兩項：初始化中的輔助程序能執行訓練時看過的程式、服務中的 worker 不能執行同一個程式，v0.8.3 在「parent 執行 shell」這項失敗。

#5 的第一版直接在 seccomp 拒絕初始化程序的 `execve`，結果 HAProxy 的 graceful reload（master 重新執行自己）誤擋 33%；改成 Landlock 的版本 HAProxy 回到 0%，parent 執行 `/bin/sh` 得到 EACCES，重新執行自己仍可以。用 seccomp 判斷 execve 的路徑參數會有 TOCTOU（路徑在呼叫者記憶體裡，檢查後可以換掉），Landlock 由 kernel 判斷沒有這個問題。

回歸測試：`bench/bypass/run.sh [sandsmith binary]` 編譯三個攻擊程式（io_uring、parent exec、`/proc/self/mem`），用 SandSmith 錄製、匯出後在 `sandsmith run` 下攻擊自己，CI 的 `bypass` job 每次 push 都會跑。v0.8.3 四項全過；v0.8.1 在 io_uring 和 parent exec 兩項失敗。

## 檢查過、已經防住的

- **換 ABI**：runtime filter 先檢查 `AUDIT_ARCH_X86_64`，`int 0x80` 的 i386 呼叫直接 kill；x32 呼叫號碼帶 `0x40000000`，不符合任何白名單項目，交給 launcher 時在服務期間被拒絕。容器層只列 `SCMP_ARCH_X86_64`。
- **io_uring 讀檔**：在切換前建立的 ring 和 worker，切換後開 `/etc/passwd` 仍得到 EACCES：Landlock 以提交者的身分判斷 ring 上的請求。
- **經 `/proc/self/mem` 改寫自己的程式碼**（kernel 以 FOLL_FORCE 寫入，不需要 `mprotect`，可繞過 W^X）：不設防時改寫成功，SandSmith 下 `open("/proc/self/mem", O_RDWR)` 失敗，因為 Landlock 對 `/proc/self` 只給讀取。
- **殺掉或暫停 launcher**：容器裡 launcher 是 PID 1，同一 namespace 送來的 SIGKILL／SIGSTOP 會被 kernel 忽略；即使 launcher 不是 PID 1 而被殺，沒有 listener 的通知回 ENOSYS，等於 fail closed（只會造成 DoS）。
- **危險 syscall**：18 支程式的 runtime 白名單沒有 `ptrace`、`process_vm_writev`、`memfd_create`、`execve`、`unshare`、`mount`、`bpf`、`userfaultfd`、`personality`、`pkey_mprotect`、`shmat`。常見的 `mremap`（保留原本的權限，做不出可執行記憶體）和 `tgkill`（同 uid 的程序能收到訊號，最多 DoS）沒有注入或逃逸能力。

## 還沒解決的限制

- **被劫持的 parent 仍能讀檔、送 UDP。** #5 只擋執行新程式。TCP 的 bind／connect 由 launcher 在啟動前套用的 Landlock 網路規則限制，整棵程序樹都適用；但初始化中的程序沒有路徑規則，能讀容器裡的任何檔案，UDP 也不受 Landlock 管。master 啟動時本來就讀 `/etc/passwd`（`User nobody`），重新執行自己時又要重讀，所以替它加路徑規則的效果有限，還沒做。
- **正常會執行程式的服務**：見上面 RCE 的說明。Landlock 的執行權限可以做成路徑白名單（只准 `/usr/bin/convert`），v0.8.0 試過在 exec 前套用 Landlock 但破壞了啟動流程，還沒做。
- **io_uring 開檔不會被錄到**：ring 上的操作不經過 ptrace，用 `--allow-io-uring` 的程式若在服務時經 ring 開新檔案，路徑不在 Landlock 規則裡，會被誤擋。MariaDB 只用 ring 讀寫已開的 fd，不受影響（而且預設已不用 io_uring）。
- **初始化中的程序在 signal 密集時收到 EINTR（v0.8.1 起就有，v0.8.6 修好）。** 不在 runtime 白名單的 syscall 要等 launcher 回覆，等待中收到 signal 時，kernel 讓這個 syscall 回 EINTR（signal handler 沒有 SA_RESTART 時）。`umask`、`fork` 這類本來不會回 EINTR 的呼叫，程式通常不處理這個錯誤。gunicorn 設 `--max-requests 100` 加壓測時 worker 每秒重生多次，arbiter 不斷收到 SIGCHLD，v0.8.4 在 60 秒內就因 `os.umask` 失敗退出。修正分兩步：
  - v0.8.5：filter 加上 `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`，launcher 收走之後只有致命 signal 能打斷等待。注入 Landlock 前先 PTRACE_INTERRUPT，再把被暫扣的呼叫回覆 ERESTARTSYS，kernel 在停下後自動重新執行（等待不能被中斷之後，ptrace 也停不下它）。`umask` 與身分查詢放進 RuntimeBase。gunicorn 撐到第 2,441 次 worker 重生，最後在 `fork` 收到 EINTR。
  - v0.8.6：fork 不再經過 launcher。基底 filter 直接放行 clone；程序開始服務時，launcher 注入 Landlock 的同時注入一層只擋 fork 的 kernel filter（clone 缺少 CLONE_THREAD 回 EPERM，子程序繼承），Z3 驗證見 [filter-verification.md](filter-verification.md)。代價是服務中程序的 fork 由 kernel 拒絕，不再印 `SANDSMITH_RUNTIME_DENIED syscall=clone`；有 `--allow-from` 函式列出 clone 時仍由 launcher 判斷。gunicorn 5 分鐘壓測撐過 5,727 次 worker 重生：1,906 rps（unconfined 1,954）、socket 錯誤 0、壓完 0 失敗。
  
  仍經過 launcher 的只剩初始化中的程序呼叫沒錄到、也不在 RuntimeBase 的 syscall，以及 execve 和切換 syscall（accept 本來就可能回 EINTR，程式會處理）。
- **JIT：W^X 對 JIT runtime 沒有保護效果，v0.8.4 起對它們放寬。** fastify（V8）、jetty（JVM code cache）服務時有同時可寫又可執行的記憶體，rabbitmq（Erlang JIT）把同一個 memfd 同時映射成可寫和可執行（18 支程式中只有這三支）。攻擊者把程式碼寫進這些區域就能執行，不需要新的可執行記憶體，W^X 只會擋到它們下一次編譯（jetty、rabbitmq 因此起不來）。launcher 第一次要拒絕某程序的可執行記憶體時先看 `/proc/PID/maps`：已有可寫的程式碼就放行並印 `SANDSMITH_WX_RELAXED`。沒有這種 mapping 的程序無法自己造一個（造需要可執行記憶體，會被拒絕），所以一般服務的 W^X 不變。

## 官方測試套件與長時間壓測

`bench/official_tests.py` 對每個方法起一個新的 Redis，跑 Redis 自己的 Tcl 測試套件（`runtest --host --port --single unit/...`，每個 unit 檔一次），以 unconfined 會過的測試為分母。結果在 `output/official-redis/`：

| | 5.0.7 誤擋 | 6.0.20 誤擋 |
|---|---:|---:|
| Docker RuntimeDefault | 0/905（0%） | 0/1051（0%） |
| SPO | 170/905（18.78%） | 184/1051（17.51%） |
| Kubescape | 180/905（19.89%） | 195/1051（18.55%） |
| SandSmith v0.8.3 | 24/905（2.65%） | 28/1051（2.66%） |

SandSmith 的誤擋全是訓練沒跑到的功能：`uname`（INFO）、`pipe2`（BGREWRITEAOF 與 fork 的 pipe）、`sysinfo`（SORT）、`kill`（SHUTDOWN、DEBUG）。v0.8.4 把前三個（加上 `pipe`）放進 RuntimeBase：它們只讀系統資訊或建匿名 pipe，Docker 預設也允許；`kill` 能對其他程序送訊號，不放。重跑（`output/official-redis-v84/`）後誤擋數不變（24/905、28/1051）：同一批 AOF 測試改在下一步被擋，也就是 BGREWRITEAOF 的 fork（`rewriteAppendOnlyFileBackground`，benchmark 的 `--allow-from` 只設了 BGSAVE 的 `rdbSaveBackground`）。用 AOF 的部署要把這個函式加進 `--allow-from`；benchmark 的設定沒有事後修改。

`bench/load_test.py` 用 wrk（4 執行緒、64 連線）壓 5 分鐘（unconfined 對照 1 分鐘），壓完再跑 ready 與標準測試。結果在 `output/load/`：

| | unconfined rps | SandSmith rps | 壓完失敗 | 拒絕 |
|---|---:|---:|---:|---|
| nginx | 83,340 | 70,414 | 0 | — |
| lighttpd | 71,654 | 60,833 | 0 | `sysinfo`（已放進 RuntimeBase） |
| caddy | 71,950 | 69,404 | 0 | — |
| apache | 75,975 | 71,305 | 0 | `pselect6`（已放進 RuntimeBase） |
| haproxy | 2,034 | 2,068 | 0 | `rt_sigaction`、`timer_settime`（已放進 RuntimeBase） |
| etcd | 88,967 | 86,551 | 0 | — |
| gunicorn | 1,901 | 104 | 4（arbiter 退出） | 見上面 EINTR |

補跑的 5 支（v0.8.4 binary，規則仍是 v0.8.3 錄的，`output/load-v84/`）：

| | unconfined rps | SandSmith rps | 壓完失敗 | 拒絕 |
|---|---:|---:|---:|---|
| envoy | 1,532 | 1,545 | 0 | — |
| redis（redis-benchmark，5 種指令） | 62,716（最慢指令） | 67,653（最慢指令） | 0 | — |
| fastify | 62,926 | 61,594 | 1（`/file` 的 ioctl，標準測試就有） | `ioctl` |
| jetty | 117,560 | 111,593 | 1（upload 的 utimensat，標準測試就有） | `utimensat` |
| prometheus | 65,130 | 退出 | 4 | `socket` |

Prometheus 找到兩個只有長時間執行才會碰到的問題。TSDB 跑幾分鐘、head chunk 滿了才寫磁碟：先是 `fallocate` 沒錄到，連容器層都不允許（容器層在 kernel 內判斷，拒絕不會印 `SANDSMITH_RUNTIME_DENIED`）；補上之後是 `renameat`。launcher 套 Landlock 時本來就把路徑類 syscall 加進 runtime 白名單、交給 Landlock 判斷，但容器層只有錄到的 syscall，沒錄到的 `renameat` 先在 kernel 被擋了。v0.8.4 把 `fallocate` 放進 RuntimeBase，有路徑規則時容器層也允許那些路徑類 syscall（`TestOuterAllowsLandlockPathCalls`）。重匯出後（`output/load-v84-prom/`）Prometheus 撐過 5 分鐘：53,699 rps、壓完 0 失敗。剩下的 `socket` 拒絕是它每秒抓取自己的連線斷掉後重連，抓取失敗但服務不受影響；`socket` 會給新能力，不放。

**v0.8.6 最終版重跑（12 支，v0.8.6 錄的規則，`output/load-v86/`）：全部撐過 5 分鐘。**

| | unconfined rps | SandSmith rps | 壓完失敗 | 拒絕 |
|---|---:|---:|---:|---|
| nginx | 81,306 | 68,183 | 0 | — |
| lighttpd | 68,603 | 60,040 | 0 | — |
| caddy | 70,818 | 68,313 | 0 | — |
| apache | 75,701 | 69,952 | 0 | — |
| gunicorn | 1,971 | 1,890 | 0 | — |
| haproxy | 2,057 | 2,065 | 0 | — |
| envoy | 1,537 | 1,545 | 0 | — |
| prometheus | 63,625 | 54,912 | 0 | `socket`（自我抓取重連，見上） |
| fastify | 60,729 | 60,752 | 1（`/file`，標準測試就有） | `ioctl` |
| jetty | 113,486 | 110,582 | 1（upload，標準測試就有） | `utimensat` |
| etcd | 87,023 | 85,579 | 0 | — |
| redis（最慢指令） | 63,898 | 66,911 | 0 | — |

壓完失敗的兩項都是錄製沒跑到的路由，和短測試一樣，不是長時間執行才出現的問題。

haproxy、gunicorn 的 rps 受限於後端 fixture。rps 只是同一台機器上的粗略比較，不是效能測量。

## v0.8.3 的回歸驗證

最終版 binary 對 18 支程式加 CVE target 各跑一輪（錄製、匯出、標準 suite 與程序內攻擊，開發用 5 支加 extended）。結果在 `output/repeat-v83/`、`output/holdout-v83/`、`output/cve-v83/`，腳本 `output/rerun-scripts/experiments-v83.sh`。

誤擋率、外部探針、程序內攻擊和 v0.8.1 三輪的結果相同：14 支 0%；postgres 33.33%（vacuum_checkpoint）、fastify 33.33%、jetty 和 rabbitmq 100%（W^X）；extended 的 nginx、redis 各 16.67%。MariaDB（修 #4）和 HAProxy（#5 第二版）都是 0%。新的 apache-cve 0%、redis-cve 14.29%（BGSAVE）。當時以為是 Ubuntu 套件的 redis-server 沒有符號、`--allow-from` 比對不到，實際上呼叫鏈有比對到 `rdbSaveBackground`（符號由同一個 binary 的 `redis-check-rdb` 提供），被擋的是 `pipe`：這個版本開 child-info pipe 用 `pipe` 而不是 `pipe2`，`--allow-from` 清單只列了 `pipe2`。v0.8.4 起 `pipe` 在 RuntimeBase，v0.8.6 重錄後 redis-cve 0%（`output/cve-v86/`）。
