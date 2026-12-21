---
marp: true
paginate: true
headingDivider: 2
---

<style>
:root, section { --body-size: 17px !important; --table-size: 14px !important; --code-size: 13px !important; }
</style>

# SandSmith: Record Once, Lock Down at Serving Time

Two-phase seccomp + Landlock hardening for Linux services, with a CI syscall gate
Group 9 · 許博智 · 黃冠穎 · 蔡正新
PPC Final Project · github.com/peace10ver/SandSmith · Dec. 2026

<style scoped>
section.title { background-image: none !important; background: #ffffff !important; }
section.title h1 { text-align: center; font-size: 34px; }
</style>

<!--
（約 30 秒）
大家好，我們是第九組，組員有許博智、黃冠穎、蔡正新。

我們的專題叫 SandSmith，處理的是 Linux 容器的權限控管：讓每個服務只拿到它真正需要的系統權限，而且這些權限能跟著軟體改版一起更新、一起被審查。

接下來會依序講：問題、我們的解法、和競品的比較、市場、技術可行性，最後是 demo 和實驗數據。
-->

## Problem
### seccomp profiles are either too loose to matter or too strict to survive an upgrade

<!--
（約 1 分 50 秒）
先交代背景。現在大部分的服務都跑在容器裡：82% 的容器使用者已經在生產環境用 Kubernetes，而將近九成的組織一年內遇過容器相關的資安事件。

容器裡的程式要做任何事，例如開檔案、連網路、執行另一個程式，都不能自己做，必須透過 system call，也就是 syscall，請 Linux kernel 代為執行。seccomp 是 kernel 內建的 syscall 過濾器：可以替每個程式設一份白名單，不在名單上的 syscall 會直接被 kernel 拒絕。所以就算攻擊者利用漏洞控制了程式，也只能做白名單允許的事。這是容器最後一道防線。

問題是這份白名單很難設，而且卡在兩難。
第一，太寬。Docker 預設允許 426 個 syscall，為了相容所有程式，我們實測它只擋下 20% 的攻擊。就算用錄製工具把名單縮到大約 100 個，程式啟動時才需要的 execve、socket 這些高風險 syscall，在整個服務期間也一直開著，就是左圖那兩條水平的灰線。另外 seccomp 只看 syscall 的名稱，看不到檔案路徑，所以擋不了讀 /etc/passwd 這種攻擊。
第二，太嚴。只要漏掉一個 syscall，升級就會壞。真實案例：Debian 升級後 glibc 改用新的 clone3，被舊規則擋下，Python 服務開不了執行緒，很多團隊最後乾脆把 seccomp 關掉。我們整理了 10 個公開案例，結案中位數要 7 天。
第三，沒人審。每次改版多要了哪些權限，目前沒有人會在 PR 階段看到。

所以我們的目標使用者，是管理 Kubernetes 的平台團隊，以及在 CI/CD 流程裡把關的 DevSecOps 團隊。
-->

<style scoped>
.stat { font-size: 32px; font-weight: bold; color: #257de0; line-height: 1.1; margin: 0; }
.area-a p, .area-b p, .area-c p, .area-d p { text-align: center; }
</style>

<!-- _layout: "a b c d" "e e f f" / 1.15fr 1.15fr 1fr 1fr middle -->

::: a
<p class="stat">82%</p>

of container users run Kubernetes in production[^cncf]
:::

::: b
<p class="stat">~9 / 10</p>

orgs had a container / K8s security incident in a year[^rh]
:::

::: c
<p class="stat">20%</p>

of our attack probes stopped by Docker's default profile
:::

::: d
<p class="stat">7 days</p>

median to close a seccomp upgrade-breakage issue (10 public cases)[^issues]
:::

::: e middle
![](figures/privilege.svg)
:::

::: f middle
1. **Too loose**: one layer keeps startup syscalls (`execve`, `socket` …) open **while serving**; no file paths, so `/etc/passwd` is readable
2. **Too strict**: one missing syscall breaks an upgrade: glibc's `clone3` → "can't start new thread" → team **turns seccomp off**
3. **No review**: nobody sees which syscall a release adds

**Who**: platform / SRE and DevSecOps teams on Kubernetes with CI/CD
:::

[^cncf]: CNCF Annual Cloud Native Survey 2025
[^rh]: Red Hat, State of Kubernetes Security Report 2024
[^issues]: moby#42680 (clone3), docker-nginx#1059, official-images#16829, moby#43595 … issue close time, not downtime

## Solution
### Record once → two layers of rules → enforce at serving time → gate every PR

<!--
（約 1 分 40 秒）
針對這三個問題，SandSmith 的核心想法是：錄一次程式正常運作的樣子，讓工具自動產生規則，不用人手寫。流程有五步，對照圖上的編號。

第一步 record：我們用 ptrace，也就是 Linux 給除錯器用的介面，一邊跑這個服務正常的測試流量，一邊記下它呼叫的每個 syscall，以及這個 syscall 發生在啟動階段還是服務階段、是從哪個函式呼叫的、碰到哪些檔案和網路 port。
第二步 explain：利用編譯時留下的除錯資訊，把每個 syscall 對應回原始碼的檔案和行號。
第三步 export：產生兩層規則。外層是標準的 OCI seccomp 格式，也就是 Docker 和 Kubernetes 本來就能直接使用的格式，涵蓋啟動加服務的全部 syscall。內層只包含服務期間真正需要的 syscall，再加上 Landlock 規則。Landlock 也是 kernel 內建的機制，可以限制程式能碰哪些檔案路徑和 TCP port，剛好補上 seccomp 看不到路徑的缺點。
第四步 sandsmith run：在 pod 裡把這兩層規則套上去。
第五步 diff：放在 CI。每個 PR 都用同一組測試重新錄製，和舊版比較，多了 syscall 就讓檢查失敗，並指出是哪一行程式造成的。例如 Redis 從 5.0.7 升到 6.0.20 多了 prctl，直接指到 bio.c 第 159 行；審核者確認合理後加上標籤才放行。

所以「太寬」由兩階段規則加 Landlock 解決，「太嚴」和「沒人審」由 PR 檢查解決。
-->

<!-- _layout: middle -->

```dot
digraph G {
  rankdir=LR; nodesep=0.3; ranksep=0.5;
  node [shape=box, style="rounded,filled", fillcolor="#f2f6fc", color="#9fb6d8", fontname="Times New Roman", fontsize=15, margin="0.15,0.08"];
  edge [color="#666666", fontname="Times New Roman", fontsize=12];
  rec [label="① record\nyour service + its test workload\n(ptrace: syscalls, phase, stacks,\npaths, ports)", fillcolor="#ffffff"];
  exp [label="② explain\nDWARF / Go PCLN\n→ file:line"];
  c   [label="Container layer\nstandard OCI seccomp JSON\n(startup ∪ serving)", fillcolor="#e3efff"];
  r   [label="Runtime layer\nserving allowlist + W^X\n+ Landlock paths / ports", fillcolor="#e3efff"];
  run [label="④ sandsmith run\nlauncher in the pod", fillcolor="#257de0", fontcolor="white", color="#257de0"];
  ci  [label="⑤ sandsmith diff\nGitHub Action on every PR", fillcolor="#fff4e5", color="#f2a600"];
  pr  [label="PR blocked until labelled:\n+prctl  bio.c:159\n(Redis 5.0.7 → 6.0.20)", shape=note, fillcolor="#ffffff", color="#f2a600"];
  rec -> exp;
  exp -> c [label="③ export"]; exp -> r [label="③ export"];
  c -> run; r -> run;
  exp -> ci [style=dashed, label="base vs head"]; ci -> pr;
}
```

- Too loose → **two phases** + **Landlock** paths. Too strict / no review → **PR diff with the source line**, approved by a `syscall-change-approved` label.
- Every rule is generated from the recording; nothing is hand-written.

## Solution
### How `sandsmith run` switches to the tight layer, and what it then blocks

<!--
（約 1 分 25 秒）
上一頁的第四步，這頁說明部署之後規則在什麼時候、怎麼收緊。

一個服務的生命週期分兩段。啟動時要載入函式庫、讀設定檔、建立 worker，需要比較多權限；開始服務之後，其實只需要處理請求。我們把程式第一次呼叫 accept4，也就是開始接收連線的那一刻，當作切換點。

看圖：程式的每個 syscall 先經過 kernel 裡的過濾器，這個過濾器是我們產生的，並用 Z3 這個形式化驗證工具證明它和規格完全一致。在服務白名單上的 syscall 在 kernel 裡就判斷完、直接執行，不用切換到我們的程式。其他的透過 seccomp 的 user notification 機制，暫停下來交給我們的 launcher 判斷。launcher 看這個程序目前在哪個階段：還在啟動，就放行；一到切換點，就把 Landlock 和禁止 fork 的規則注入到每個執行緒；之後白名單外的 syscall 一律回傳 EPERM，也就是拒絕。

下面的表整理服務期間每一層擋什麼：白名單擋掉開 shell、反向連線這類行為；W^X 的意思是記憶體不能同時可寫又可執行，加上禁止 fork，可以擋住注入 shellcode 和開新程式；Landlock 擋住讀 /etc/passwd 這種路徑攻擊。
-->

<style scoped>table { font-size: 15px !important; }</style>

<!-- _layout: middle -->

```dot {scale=0.9}
digraph G {
  rankdir=LR; nodesep=0.3; ranksep=0.4;
  node [shape=box, style="rounded,filled", fillcolor="#f2f6fc", color="#9fb6d8", fontname="Times New Roman", fontsize=15, margin="0.12,0.06"];
  edge [color="#666666", fontname="Times New Roman", fontsize=12];
  sc  [label="worker calls\na syscall", fillcolor="#ffffff"];
  bpf [label="in-kernel filter\n(Z3-verified)", shape=diamond, fillcolor="#e3efff", margin="0.02,0.02"];
  ok  [label="run directly\n(stays in kernel)", fillcolor="#e6f4ea", color="#7bbf8a"];
  ln  [label="launcher\n(seccomp user notification)"];
  ph  [label="phase?", shape=diamond, margin="0.02,0.02"];
  init[label="allow\n(startup)", fillcolor="#e6f4ea", color="#7bbf8a"];
  tr  [label="first accept4: inject\nLandlock + fork filter\ninto every thread", fillcolor="#fff4e5", color="#f2a600"];
  deny[label="EPERM", fillcolor="#fdeaea", color="#ec4647"];
  sc -> bpf;
  bpf -> ok  [label="on serving list"];
  bpf -> ln  [label="other"];
  ln -> ph;
  ph -> init [label="starting"];
  ph -> tr   [label="first serve"];
  ph -> deny [label="serving"];
}
```

| Once serving | Blocks | Real attack it stops |
| :-- | :-- | :-- |
| Serving allowlist (seccomp) | `execve`, `ptrace`, `mount`, `bpf`, unrecorded `socket` types | RCE spawning `/bin/sh`, reverse shell |
| W^X + fork filter | new executable memory, `fork` | shellcode, `io.popen("id")` |
| Landlock paths / ports | files and TCP ports never used while serving | CVE-2021-41773 reading `/etc/passwd` |

## Solution
### vs. competitors: nobody else combines PR review with serving-time least privilege

<!--
（約 1 分鐘）
了解做法之後，來看現有工具做到哪裡。

SPO 是 Kubernetes 官方社群的 seccomp profile 管理工具，Kubescape 會自動學習程式的 profile。這兩個都能從錄製產生 seccomp 規則，但只有一層，啟動需要的權限整段開著，也沒有對應到原始碼。SPO 另外能管理 SELinux 和 AppArmor 規則來限制檔案，這部分我們沒有測。KubeArmor 能限制檔案路徑，但不分啟動和服務階段。Aqua、Sysdig、Tetragon 主要是執行期偵測，看到異常行為再告警，而不是事先限制權限。Harden-Runner 保護的是 CI 機器本身；Capslock 只做 Go 的靜態分析。

能在 PR 階段指出「這次改版多要了哪個 syscall、來自哪一行」，同時在服務期間把權限收緊的，目前只有 SandSmith。我們也誠實標出弱點：還沒有 Kubernetes operator 和管理介面，是新專案。所以我們的定位是和 SPO 生態整合、輸出它的格式，而不是取代它。
-->

<style scoped>table { font-size: 14px !important; } td, th { padding: 3px 5px !important; }</style>

<!-- _layout: middle -->

| | Docker default | SPO | Kubescape / ARMO | KubeArmor | Aqua / Sysdig / Tetragon | Harden-Runner | Capslock | **SandSmith** |
| :-- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| Main strength | default profile | K8s profile mgmt | auto-learned profile | LSM policies | runtime detection | CI network monitor | static capability analysis | **PR review + least privilege** |
| PR diff with source line | — | — | — | — | — | — (not app level) | partial (Go only) | **yes (bio.c:159)** |
| Startup vs serving phases | — | — | — | — | — | — | — | **yes** |
| Restricts paths / ports | — | via SELinux / AppArmor | — | yes | detect only | network only | — | **yes (Landlock)** |
| Kubernetes operator / UI | built-in | yes | yes | yes | yes | — | — | not yet |
| Maturity | everywhere | K8s SIG | open source | CNCF | enterprise | commercial | Google | new project |

> [!NOTE] Positioning
> Plug into the SPO ecosystem (export `SeccompProfile` CRDs) instead of replacing it. Research roots: SPEAKER (DIMVA 2017), Temporal Specialization (USENIX Sec. 2020), SysPart (CCS 2023).

## Market Size
### A $3B market growing ~21% a year; we enter through a free CI check

<!--
（約 1 分 05 秒）
接著是市場規模，我們由大到小分三層估。

TAM 是整個容器安全市場。根據 Mordor Intelligence，2025 年約 30.6 億美元，2031 年 94.2 億，年成長約 21%。
SAM 是我們實際能服務的那一塊，也就是 Kubernetes 執行期安全，2025 年 4.9 億美元，年成長約 24%，比整體還快。
SOM 我們用保守的切入情境估：先鎖定 109 家 CNCF 終端使用者組織，每家 20 個席位、每席每月 16 美元，就算全部轉換，大約每年 42 萬美元。這是起點，不是上限。

商業模式是 open core。第一步，CLI 和 GitHub Action 免費開源；因為 PR 檢查只是多一個 CI 檢查，不會弄壞線上服務，團隊最容易先試用。第二步，在測試和正式環境啟用執行期防護。第三步，對大規模使用的組織收費，提供集中管理、只記錄不阻擋的觀察模式，以及稽核報表。
-->

<style scoped>table { font-size: 14.5px !important; }</style>

<!-- _layout: img-left middle -->

::: a
![](figures/market.svg)
:::

::: b
| | 2025 | 2031 | CAGR |
| :-- | --: | --: | --: |
| **TAM** container security[^mcs] | $3.06B | $9.42B | 20.7% |
| **SAM** Kubernetes runtime security[^mk8s] | $0.49B | $1.77B | 23.8% |
| **SOM** beachhead (our estimate) | — | ~$0.42M / yr | — |

**SOM**: 109 CNCF end-user orgs × 20 seats × $16 / month ≈ $418,560 / yr, if all convert: a starting point, not a ceiling

**Open core go-to-market**

1. Free CLI + GitHub Action: a PR check never breaks production → easy first step
2. Free runtime enforcement in staging, then production
3. Paid: org-level management, observe-only mode, audit reports
:::

[^mcs]: Mordor Intelligence, Container Security Market (2025 base year)
[^mk8s]: Mordor Intelligence, Kubernetes Runtime Security Market (2025 base year)

## Feasibility
### Built only on mainline Linux features, formally verified, and fast enough under load

<!--
（約 55 秒）
市場有了，再來是技術上做不做得出來。

我們全部只用 Linux 原生功能，不需要修改 kernel，也不需要裝 eBPF agent。錄製用 ptrace，一般使用者權限就能做；執行期用 seccomp user notification 和 Landlock；整個工具是一支 Go 的靜態執行檔，直接當 pod 的啟動命令。

實作上的瓶頸也解掉了，例如 Landlock 原本只能由程式自己套用，我們用 ptrace 把它注入到每個執行緒。

正確性方面，36 個產生出來的過濾器都用 Z3 證明和規格一致，不會偷偷多放權限。效能方面，右圖是 12 支服務壓測 5 分鐘，全部存活，吞吐量是不設防時的 84% 到 105%。

限制也列出來：沒錄到的功能會被擋、目前只支援 amd64、還沒有真實使用者回饋。
-->

<style scoped>table { font-size: 14.5px !important; }</style>

<!-- _layout: two middle -->

::: a
| Piece | Technology | Linux |
| :-- | :-- | :-- |
| Recorder | ptrace (no root, no eBPF) | 5.3+ |
| Source lines | DWARF CFI, Go PCLN | — |
| Runtime layer | seccomp user notification | 5.8+ |
| Paths / ports | Landlock, injected per thread | 5.13+ / 6.7+ |
| Verification | Z3 over the real BPF bytes | — |
| Delivery | one static Go binary | — |

- **Z3: 36 / 36** filters match their spec: no silent privilege growth
- **Bottlenecks solved**: per-thread Landlock injection; `clone3` → ENOSYS so glibc falls back to checkable `clone`; W^X relaxed for JIT
- **Limits**: untrained features get blocked; amd64 only; no user feedback yet
:::

::: b
![](figures/throughput.svg)

[wrk 4 threads × 64 connections, 5 min, v0.8.6; rough single-run numbers]{.faint}
:::

## PoC · Demo
### An upgrade check, a real CVE, and a Kubernetes pod under attack

<!--
（約 4 分鐘，含 3 分半影片）
接下來用 demo 實際展示，影片分三段，對照上面的圖。

第一段是升級把關：工程師幫 watchdog 加了用 UDP 回報心跳的功能，SandSmith 比較新舊兩版，指出多了 socket 和 sendto，來自 report_heartbeat 的第 31 和 37 行。
第二段是真實漏洞：Apache 2.4.49 的路徑穿越。Docker 預設規則下，容器裡的 /etc/passwd 直接被讀走；換成 SandSmith 就回 403，網站照常服務。接著用五種方法跑同樣的攻擊，讀檔這一項只有 SandSmith 擋下。
第三段在 Kubernetes 上：假設攻擊者已經控制 nginx，在裡面嘗試 17 種動作。沒保護的 pod 有 6 種成功，SandSmith 保護的全部被拒絕，兩邊網站都一直回 200。下方截圖就是這一段。

（播放影片）
-->

<!-- _layout: "a a" "b c" / 1.25fr 1fr middle -->

::: a
```dot {scale=0.9}
digraph G {
  rankdir=LR; nodesep=0.3; ranksep=0.35;
  node [shape=box, style="rounded,filled", fontname="Times New Roman", fontsize=15, margin="0.14,0.08", color="#9fb6d8", fillcolor="#f2f6fc"];
  edge [color="#666666"];
  s1 [label="① Upgrade check\nv2 adds a UDP heartbeat\ndiff: +socket +sendto\nwatchdog.c:31, 37", fillcolor="#fff4e5", color="#f2a600"];
  s2 [label="② Real CVE (Apache 2.4.49)\ntraversal to /etc/passwd\nDocker default → leaked\nSandSmith → 403"];
  s3 [label="③ Kubernetes (k9s)\n17 attacks injected into nginx\nunprotected: 6 succeed\nSandSmith: 17 / 17 blocked", fillcolor="#e6f4ea", color="#7bbf8a"];
  s1 -> s2 -> s3;
}
```
:::

::: b
![h:300](figures/demo-k9s.jpg)
:::

::: c
- Frame from ③: every injected attack is refused, `errno=1` (EPERM) or `13` (EACCES), while both sites keep answering HTTP 200
- Real terminals, every command really runs
- Reproduce from a clone: `demo/k8s/setup.sh`, then `demo/k8s/k9s.sh`
:::

## PoC · Results
### 18 real services, same run: 98% of attack probes blocked, next best 39%

<!--
（約 1 分 10 秒）
Demo 是單一程式，接著用大規模實驗驗證。

我們挑了 18 支真實的開源服務，像 nginx、redis、postgres、etcd、envoy，每支兩個版本，共 36 個版本。其中 6 支是規則都定好之後才第一次測，避免我們針對它們調整。SandSmith 和 SPO 只用 50 次正常請求錄製，Kubescape 學習時用了約 19,000 次，條件對它比較有利。接著用三種測試：第一，126 項錄製時沒跑過的功能，看會不會誤擋正常功能；第二，180 次從外部發動的攻擊；第三，17 種直接在服務程序內部發出的攻擊 syscall，模擬已經被 RCE、也就是遠端執行程式碼之後的情況。五種方法在同一場、同樣的容器設定下跑。

結果看三張圖：外部攻擊，競品擋 19% 到 39%，SandSmith 擋 97.8%；程序內攻擊，競品最高 53%，SandSmith 93.3%。誤擋方面，SandSmith 是 12.7%，和 SPO 的 11.9% 相近，主要來自 JIT 類服務。
-->

<!-- _layout: middle -->

![](figures/compare.svg)

- **Setup**: 18 services × 2 versions (nginx, redis, postgres, etcd, envoy …), 6 held out until rules were frozen; 50 training requests (Kubescape ~19,000); then **126 unseen feature tests, 180 attack probes, 19 in-process checks per version**; same image, fresh container, UID 65534, all caps dropped.
- vs SPO: **3.1×** the external probes and **2.7×** the in-process attacks blocked; vs the best competitor (Kubescape-raw): **2.5×** and **1.8×**

[Data: docs/testing.md (output/compare18), SandSmith v0.8.3, all five methods in the same run.]{.faint}

## PoC · Results
### Real exploits and real upgrade incidents

<!--
（約 1 分鐘）
最後是兩種真實案例：真實的漏洞，和真實的升級事故。

上表是 7 個公開漏洞的實際攻擊程式。Apache 的路徑穿越漏洞可以讀 /etc/passwd，Docker 預設、SPO、Kubescape 全部被打穿。原因是它們只看 syscall 名稱，而讀檔本來就是網頁伺服器正常要做的事；這幾種 seccomp 規則裡，只有 SandSmith 另外用 Landlock 限制了路徑，所以擋下來。SPO 的 AppArmor 和 SELinux 功能我們沒有測。另外三種遠端執行指令的攻擊，Docker 預設全部被打穿，錄製類的工具都擋下。

下表是 4 個真實的升級事故，都是新版多用了一個 syscall，結果被舊規則擋壞，例如 clone3、pwritev2。sandsmith diff 4 個全部在升級前就抓到，重新錄製之後也都恢復正常。這對應到問題頁的「太嚴」。

另外，Redis 官方測試套件我們只誤擋 2.7%，競品約 18%。
-->

<style scoped>table { font-size: 13.5px !important; }</style>

<!-- _layout: "a a" "b c" / 1.25fr 1fr middle -->

::: a
| Public exploit (7 cases) | Docker default | SPO | Kubescape | **SandSmith** |
| :-- | :-: | :-: | :-: | :-: |
| Apache CVE-2021-41773 / 42013: path traversal → `/etc/passwd` | [owned]{.alert} | [owned]{.alert} | [owned]{.alert} | **blocked**{.best} |
| Apache mod_cgid RCE · Redis CVE-2022-0543 Lua escape · PostgreSQL `COPY … FROM PROGRAM` | [owned]{.alert} | blocked | blocked | **blocked** |
:::

::: b
| Real upgrade incident | New syscall | Broke Docker / old learned profile | `sandsmith diff` |
| :-- | :-- | :-: | :-: |
| python bullseye → bookworm (moby#42680) | `clone3` … | yes / yes | **caught** |
| nginx 1.31.2 → 1.31.3 alpine | `pwritev2` | yes / yes | **caught** |
| alpine 3.19 → 3.20 tar | `fchmodat2` | yes / no | **caught** |
| debian bullseye → 12.9 | `close_range` … | yes / no | **caught** |
:::

::: c
- **Only SandSmith stops the file read**: seccomp cannot see paths, Landlock can (SPO's SELinux / AppArmor not tested)
- **Upgrades: 4 / 4 caught**; re-recording fixes all 4
- **Redis's own test suite**: 2.7% broken vs 18% (SPO), 19% (Kubescape)
- **Self-attack**: 12 / 12 bypass tests blocked in CI (io_uring, `/proc/self/mem` …)
:::

## Summary
### Where each rubric item is answered

<!--
（約 30 秒）
最後總結，對照評分項目：
第 2 頁是問題：seccomp 規則不是太寬、就是太嚴，而且沒有人審查。
第 3 到 5 頁是解法，以及和競品的比較。
第 6 頁是市場規模。第 7 頁是技術可行性。
第 8 到 10 頁是 demo 和實驗數據。
程式碼都在 GitHub 上，有 CI 和 README，demo 用到的規則也附在裡面，下載後就能重跑。

謝謝大家，歡迎提問。
-->

<style scoped>table { font-size: 15.5px !important; } td, th { padding: 4px 8px !important; }</style>

<!-- _layout: middle -->

| Rubric item | Slide | Key evidence |
| :-- | :-: | :-- |
| Problem | 2 | Profiles are too loose (Docker stops 20%) or too strict (`clone3` broke upgrades, teams turned seccomp off); no PR review |
| Solution | 3–5 | Two-phase seccomp + W^X + Landlock, PR diff with source lines; no competitor combines both |
| Market size | 6 | TAM $3.06B, SAM $0.49B (+23.8% / yr), SOM beachhead ~$0.42M / yr; open core, free CI check first |
| Feasibility | 7 | Mainline Linux only, Z3 36 / 36, 12 services survive 5-min load at 84–105% throughput |
| PoC demo & data | 8–10 | Demo video; 18 services: **97.8%** probes, **93.3%** in-process attacks blocked vs ≤ 53% (v0.8.3); **4.76%** features broken (v0.8.7); 7 / 7 exploits, 4 / 4 upgrade incidents |
| PoC code | GitHub | Modular Go CLI, CI with 12 bypass tests, README, Docker and k9s demos run from a clone |

## Appendix (Q&A)
### A1. Version history: fewer features broken, same attacks blocked

<!--
（QA 用）
如果被問到「誤擋為什麼從 12.7% 變 4.76%」：這頁是每一版的改動。v0.8.3 是同場比較的基準；v0.8.4 對 JIT 放寬 W^X、隔離輔助程式，誤擋就從 16 降到 6；之後 v0.8.5 到 v0.8.7 主要是補安全漏洞，誤擋維持 6/126，外部攻擊攔截一直是 176/180，表示修正沒有犧牲防護。
-->

<style scoped>table { font-size: 16px !important; } td, th { padding: 5px 10px !important; }</style>

<!-- _layout: middle -->

| Version | Held-out features broken | External probes blocked | Main change |
| :-- | --: | --: | :-- |
| v0.8.3 | 16 / 126 | 176 / 180 | baseline of the 18-service comparison |
| v0.8.4 | 6 / 126 | 176 / 180 | relax W^X for JIT, isolate helper exec, extend RuntimeBase |
| v0.8.5 | 6 / 126 | 176 / 180 | `WAIT_KILLABLE_RECV` + `ERESTARTSYS`: fewer signal interruptions at startup |
| v0.8.6 | 6 / 126 | 176 / 180 | serving-process `fork` denied by an in-kernel filter |
| v0.8.7 | **6 / 126 (4.76%)** | **176 / 180** | `socket` family + type + protocol, code directories, init-process path limits, whiteout |

[docs/testing.md; v0.8.7 also: in-process attacks 462 / 476, 7 / 7 public exploits blocked]{.faint}

## Appendix (Q&A)
### A2. Experiment design and Redis's official test suite

<!--
（QA 用）
如果被問到實驗公不公平：18 支服務分成開發 5 支、驗證 7 支、保留 6 支，保留組是規則凍結後才第一次跑。訓練只用 50 次正常請求，測試用另一組沒錄過的負載。攻擊只計入不設防時真的會成功的，所有方法用同樣的映像和容器設定。右表是 Redis 官方的 Tcl 測試套件，兩個版本加起來近 2,000 項，SandSmith 誤擋約 2.7%，SPO 和 Kubescape 約 18% 到 20%。
-->

<style scoped>table { font-size: 16px !important; } td, th { padding: 5px 10px !important; }</style>

<!-- _layout: two middle -->

::: a
**Design**

- 18 services × 2 versions = 36 versions
- 5 development · 7 validation · 6 holdout (first run after rules were frozen)
- **Train**: 50 normal requests, recorded
- **Test**: separate held-out workload, never recorded
- Attacks count only if they succeed unconfined
- Same image, fresh container, UID 65534, all capabilities dropped
:::

::: b
| Redis official Tcl tests broken | 5.0.7 (905) | 6.0.20 (1,051) |
| :-- | --: | --: |
| Docker default | 0% | 0% |
| SPO | 18.78% | 17.51% |
| Kubescape | 19.89% | 18.55% |
| **SandSmith v0.8.3** | **2.65%** | **2.66%** |
:::

## Appendix (Q&A)
### A3. Attacking ourselves: holes found and fixed, risks we disclose

<!--
（QA 用）
如果被問到 SandSmith 自己安不安全：我們每一版都會自己找洞。CI 裡有 12 項繞過測試，包括 io_uring、/proc/self/mem 改寫記憶體、UDP 外洩等，全部擋下。左邊是找到並修好的洞，例如 io_uring 可以繞過 seccomp，所以預設停用。右邊是我們主動揭露、仍存在的風險：切換瞬間到 Landlock 注入完成前有一個短暫的並行視窗；已經授權的檔案和連線仍可能被濫用；呼叫鏈例外可以被偽造。
-->

<!-- _layout: two middle -->

::: a
**CI bypass suite: 12 / 12 blocked**

io_uring, parent exec / read / write, helper reload, `/proc/self/mem`, UDP, ~60 escape attempts, foreign ABI, launcher failure and restart persistence

**Holes we found and fixed**

- io_uring opening sockets around seccomp → dropped by default
- hijacked master running a shell → Landlock exec lock
- `socket` checked by family only → family + type + protocol
- planted script / `.so` in a writable dir → `write_code` rule
- overlayfs whiteout path → denied by default
:::

::: b
**Known risks (disclosed)**

- **Concurrency window**: between the switch and the end of Landlock injection, other threads may still use base-filter calls (kernel reproduction exists)
- **Authorized resources**: readable data, open fds, inherited UDP sockets can still be abused
- **Call-chain exceptions**: the stack is attacker-controlled; call-preceded gadgets can forge `--allow-from`
- **Legit exec / JIT** widen what RCE can do
:::

## Appendix (Q&A)
### A4. Glossary

<!--
（QA 用）
名詞解釋：syscall 是程式請 kernel 做事的入口；seccomp 是過濾 syscall 的機制；Landlock 限制檔案路徑和 TCP port；OCI 是 Docker 和 Kubernetes 共用的容器標準格式；W^X 是記憶體不能同時可寫又可執行；RCE 是遠端執行程式碼；Z3 是我們用來證明過濾器正確的形式化驗證工具。
-->

<style scoped>table { font-size: 17px !important; } td, th { padding: 6px 12px !important; }</style>

<!-- _layout: middle -->

| Term | Meaning |
| :-- | :-- |
| syscall | how a program asks the Linux kernel to do something (open a file, start a process …) |
| seccomp | kernel filter that allows or blocks syscalls per process |
| Landlock | kernel mechanism that limits which file paths and TCP ports a process may use |
| OCI seccomp profile | the standard JSON format Docker and Kubernetes accept |
| W^X | memory is never writable and executable at the same time |
| RCE | remote code execution: the attacker runs code inside the service |
| Z3 | SMT solver we use to prove the generated BPF filter matches its spec |

## Appendix (Q&A)
### A5. Sources

<!--
（QA 用）
資料來源分四類：學術研究背景，例如分階段收緊權限的 SPEAKER 和 Temporal Specialization；機制的官方文件；真實的升級事故與 CVE；以及市場報告和我們自己的實驗紀錄，實驗數據都在 repo 的 docs 和 bench 資料夾裡。
-->

<!-- _layout: two middle -->

::: a
**Research background**

- Lei et al., SPEAKER, DIMVA 2017
- Ghavamnia et al., Temporal System Call Specialization, USENIX Security 2020
- Rajagopalan et al., SysPart, ACM CCS 2023
- Wang et al., Jitk, OSDI 2014

**Mechanisms**

- seccomp_unotify(2) man page (TOCTOU notes)
- Landlock documentation · OpenBSD pinsyscalls(2)
- GKE seccomp docs (Autopilot limits)
:::

::: b
**Real incidents**

- moby#42680 (clone3) · docker-nginx#1059 (pwritev2)
- official-images#16829 (fchmodat2) · moby#43595 (close_range)
- CVE-2021-41773 / 42013 · CVE-2022-0543

**Market and our data**

- CNCF Annual Cloud Native Survey 2025 · Red Hat State of Kubernetes Security 2024
- Mordor Intelligence: Container Security; Kubernetes Runtime Security
- This repo: `docs/testing.md`, `docs/security-tests.md`, `bench/README.md`
:::
