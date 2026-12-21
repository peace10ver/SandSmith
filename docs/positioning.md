# SandSmith 的定位與優勢

2026-12-20。實測數字見 [testing.md](testing.md)。競品資訊來自公開資料（2024–2026），文末附來源；標示「推論」的是判斷，不是證據。

## 一句話

錄一次程式跑正常工作的樣子，SandSmith 產生兩層規則：容器層是標準 OCI seccomp JSON，runtime 層在程式開始服務後才收緊，並在 CI 裡把每次升級多出來的 syscall 連同原始碼行號擋在 PR 上。

## 少見的功能

| 功能 | 狀態 | 誰也有 |
|---|---|---|
| **兩階段 enforcement**：啟動時寬鬆、開始服務後收緊（依程序判斷 phase） | 已實作，18 支程式實測 | 產品裡沒找到。學術上有 SPEAKER（2017）、Temporal System Call Specialization（USENIX Security 2020）[1][2]，但都是研究原型 |
| **CI syscall diff + 原始碼行號**：PR 多了 `socket` 就失敗，並指出 `watchdog.c:31`；標籤核准放行 | 已實作（GitHub Action、`syscall-review.yml`） | 沒找到現成工具。現有做法是錄製後把 profile commit 回 repo [3] |
| **依呼叫位置放行（`--allow-from`）**：某些 syscall 只有特定函式能呼叫 | 已實作，`sandsmith recommend` 自動建議清單 | 產品沒有；OpenBSD 有 kernel 層的 syscall pinning [4] |
| **服務期間 W^X**：不能建立可執行記憶體 | 已實作 | 少見 |
| **Landlock 路徑與 port**：切換時注入每個執行緒 | 已實作 | runc 的 Landlock 支援還在 PR [5] |
| **Z3 驗證產生的 BPF filter** | 已實作，36 個 profile 全過 | 學術上有 Jitk [6]；產品沒有 |
| **不需要節點上的 profile 檔**：`sandsmith run` 自己在程序內安裝 runtime 層 | 已實作（k9s demo） | 推論：可能可用在禁止自訂 profile 的 GKE Autopilot [7]，尚未實測 |

## 和競品比較：有實測的

18 支程式、36 個版本，同一場跑同一套負載和攻擊（v0.8.3，[testing.md](testing.md)）。Kubescape 是 ARMO 的開源引擎（node-agent 學到的 syscall 轉成 Docker 規則，raw＝只用學到的，OCI＝加上 OCI 啟動需要的 syscall）：

| | 標準功能誤擋 | 外部探針擋下 | 程序內攻擊擋下（共同可測） |
|---|---:|---:|---:|
| Docker RuntimeDefault | 0/126（0%） | 20.00% | 31.58% |
| SPO（spoc v1.1.3，官方預設） | 15/126（11.90%） | 31.11% | 34.04% |
| Kubescape-raw | 20/126（15.87%） | 38.89% | 52.63% |
| Kubescape-OCI | 20/126（15.87%） | 19.44% | 31.58% |
| **SandSmith** | 16/126（12.70%） | **97.78%** | **93.33%** |
| 排除 JIT runtime（fastify、jetty、rabbitmq）：SPO | 13/108（12.04%） | 32.00% | 33.60% |
| 排除 JIT runtime：Kubescape-raw | 18/108（16.67%） | 38.67% | 52.63% |
| 排除 JIT runtime：**SandSmith** | **2/108（1.85%）** | **97.33%** | **93.12%** |

- **攔截率三倍左右，而且不分程式。** SPO、Kubescape 只有一層：為了讓容器起得來，啟動要的 syscall 在服務期間也一直開著。SandSmith 的 runtime 層只留服務需要的。
- **誤擋：一般服務遠低於競品，JIT runtime 反過來。** 排除 3 支 JIT runtime 後 SandSmith 只有 2 項誤擋（postgres 的 vacuum_checkpoint），SPO 13 項、Kubescape 18 項。但 fastify、jetty、rabbitmq 和 W^X 衝突（jetty、rabbitmq 起不來），把 SandSmith 的總誤擋拉到 12.70%，和 SPO 差不多。這是 v0.8.3 最大的弱點。**v0.8.4 的總誤擋降到 6/126（4.76%）**，低於 SPO 的 15/126 和 Kubescape 的 20/126：JIT 程序不再套 W^X、RuntimeBase 補上壓測找到的 syscall（見 [testing.md](testing.md)）。v0.8.4 只跑了 SandSmith，競品沿用 v0.8.3 同場的數字（它們的規則沒有變）。
- **真實漏洞**：Apache 路徑穿越讀 `/etc/passwd` 只有 SandSmith 擋下，見下方。
- Kubescape 的學習請求數（約 19,000）遠多於 SPO 和 SandSmith 的 50 次訓練，這個條件對 Kubescape 有利。ARMO 商用 seccomp 產生功能 [8] 尚無測試管道。
- **Inspektor Gadget、KubeArmor：沒測過。** Inspektor Gadget 的 `advise seccomp-profile` 和 SPO 一樣是錄製產生單層 profile [9]，推論結果會接近 SPO。

### 真實漏洞

用公開 exploit 實測（[security-tests.md](security-tests.md)）：Apache CVE-2021-41773／42013 的路徑穿越讀 `/etc/passwd`，Docker 預設、SPO、Kubescape 都擋不住，只有 SandSmith 的 Landlock 擋下；RCE（Apache mod_cgid、redis CVE-2022-0543、PostgreSQL COPY FROM PROGRAM）SPO、Kubescape、SandSmith 都擋下，Docker 預設全部被打穿。自我攻擊另外找到並修好 5 個 SandSmith 自己的漏洞，包括 io_uring 繞過 seccomp 和被劫持的 master 執行 shell。

## AccuKnox／KubeArmor 和我們一樣嗎

目標相近（least privilege），做法不同：

| | KubeArmor／AccuKnox | SandSmith |
|---|---|---|
| 管什麼 | 程序、檔案、網路存取（AppArmor／BPF-LSM）[10] | syscall（seccomp）＋ Landlock 路徑與 port |
| 規則怎麼來 | `karmor discover` 觀察後產生 policy | 錄製後產生兩層規則 |
| 啟動／服務分階段 | 否 | 是 |
| CI 上 diff | 否 | 是，附原始碼行號 |
| 呼叫位置、W^X | 否 | 是 |
| 型態 | 開源 + 商業 CNAPP（累計募資約 1000 萬美元）[11] | 開源工具 |

兩者可以互補：KubeArmor 管「能碰哪些檔案和程式」，SandSmith 管「能用哪些 kernel 功能、什麼時候能用」。

## 呼叫鏈會被偽造嗎

`--allow-from` 讀的是目標程式自己的 stack，攻擊者控制了程式就能改 stack，所以**只靠讀 stack 無法完全避免偽造**。但風險是有範圍的：

- 只有「不在 runtime 白名單、又列在某個函式清單」的 syscall 會走這條路。每個函式只配自己的清單（redis 的 BGSAVE 只有 6 個，沒有 execve、socket），偽造成功也只拿得到這份清單。
- W^X 不看呼叫者，偽造也拿不到可執行記憶體；白名單、W^X 的參數檢查和 Landlock 都在 kernel 裡判斷，不受影響。
- launcher 只看 kernel 已經複製好的數值參數，不讀指標內容，沒有 TOCTOU 問題。seccomp user notification 文件提醒的 TOCTOU [12] 是針對讀指標的判斷。

能更進一步縮小的方法，依成本排序：

1. **在 kernel 裡檢查 syscall 指令位置**（BPF 的 `instruction_pointer`）：無法偽造，但攻擊者仍可跳到那個位置，只能擋掉一部分。
2. **用 CET shadow stack 驗證返回位址**：硬體保護的 stack，攻擊者寫不到。需要 CPU、kernel 6.6+ 和 glibc 都支援，而且讀 shadow stack 要靠 ptrace，比較慢。舊的 ptrace 版曾經做過，換成 notification 時拿掉了。
3. **文件和預設值**：`--allow-from` 標成 best-effort，只建議給低風險的 syscall；高風險的（execve、socket）`sandsmith recommend` 已經不會自動推薦。

## 靜態分析有用嗎

有用，但不是拿來直接產生規則：

- 單獨用 SysPart（CCS 2023）的結果當 runtime 層：memcached 全壞（`sendmsg` 經過 libevent callback，靜態分析看不到），程序內攻擊只擋 12–13 / 17（清單裡有 execve、socket、connect）。SandSmith 的錄製結果是 0 誤擋、17 / 17。
- 實際用途有三個：
  1. **放寬容器層**：`sandsmith export --base-syscalls` 把 SysPart 清單併進容器層，降低罕見功能把容器弄壞的機率；runtime 層仍然只用錄製結果。
  2. **找覆蓋率缺口**：靜態清單減掉錄到的，就是「程式會用、但測試沒跑到」的 syscall，可以拿來決定要補哪些測試。
  3. **檢查 `--allow-from` 清單**：推薦的清單必須是 SysPart 可達集合的子集。

細節見 [static-analysis.md](static-analysis.md)。

## 如果對手推出一樣的功能

推論。SPO、ARMO 要補上兩階段或 PR diff 的成本不高，所以不能靠「別人沒有」當護城河：

- **跟 SPO 互通，而不是競爭**：輸出 SPO 的 `SeccompProfile` CRD 和 OCI artifact，讓 runtime 層成為 SPO 生態裡的加值選項。被大型開源專案採用，比單打獨鬥更難被取代。
- **評測就是護城河**：18 支程式、三輪、holdout、公開的負載和攻擊，對手要證明自己一樣好就得跑同一套。公開 bench、投稿論文，讓這套評測成為比較的標準。
- **先佔住 CI 這個位置**：CI 檢查導入阻力低、不會讓 production 壞掉，而且一旦進了團隊的 PR 流程就不容易被換掉。
- **被吸收也是一種好結果**：如果大廠推出一樣的功能，代表需求被驗證了；SandSmith 的實作和評測可以成為合作、授權或被收購的籌碼。
- **持續做難的部分**：JIT／NIF 延遲載入的處理、覆蓋率自動化、跨架構，這些是會讓單純複製者卡住的地方。

## 最大的限制

JIT 或延遲載入原生程式碼的 runtime（Node.js 的 V8、JVM、Erlang NIF）和服務期間的 W^X 衝突：holdout 的 fastify、jetty、rabbitmq 都因此崩潰（[testing.md](testing.md#v081：18-支程式三輪)）。C、C++、Go、Python 這類程式不受影響。要賣給以 Node 或 Java 為主的團隊，這是第一個要解決的問題。

## 還沒有的

- 觀察模式（只記錄、不阻擋），讓團隊先觀察再切到強制。
- 覆蓋率報告與自動補測試。
- arm64 的 enforcement。
- 與 SPO CRD 互通、SARIF 輸出。
- 實際採用者與第三方安全審查。

## 來源

1. SPEAKER（2017）：https://rd.springer.com/chapter/10.1007/978-3-319-60876-1_11
2. Temporal System Call Specialization（USENIX Security 2020）：https://www.usenix.org/conference/usenixsecurity20/presentation/ghavamnia
3. 錄製後 commit 的 CI 做法（2022）：https://securityboulevard.com/2022/04/securing-containers-with-seccomp-part-2/
4. OpenBSD pinsyscalls：https://man.openbsd.org/pinsyscalls.2
5. Landlock 整合狀態：https://landlock.io/integrations/
6. Jitk：https://css.csail.mit.edu/jitk
7. GKE seccomp（Autopilot 禁止自訂 profile）：https://docs.cloud.google.com/kubernetes-engine/docs/concepts/seccomp-in-gke
8. ARMO 自動產生 seccomp（2024-09）：https://www.armosec.io/blog/auto-generation-of-seccomp-profiles/
9. Inspektor Gadget advise seccomp：https://inspektor-gadget.netlify.app/docs/latest/gadgets/advise_seccomp
10. KubeArmor discovery engine：https://github.com/kubearmor/KubeArmor/wiki/v0.7-Release-Blog
11. AccuKnox 募資：https://accuknox.com/press-release/accuknox-raises-6m-seed-prime-funding
12. seccomp_unotify(2)：https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html
