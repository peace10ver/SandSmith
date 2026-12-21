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
大家好，我們是第九組，組員有許博智、黃冠穎、蔡正新。今天介紹的專題是 SandSmith：只要錄一次程式正常運作的樣子，就自動產生兩層 seccomp 與 Landlock 規則，在服務開始之後把權限收到最小，並且在 CI 裡把關每一次升級。
-->


## Problem
### After an RCE, today's container profiles still let the attacker do almost anything

<!--
先看問題。根據 CNCF 2024 年調查，80% 的組織已經在生產環境跑 Kubernetes；Red Hat 2024 年報告指出，將近九成的組織過去一年遇過容器或 Kubernetes 的資安事件，67% 因此延後部署，46% 因此損失營收或客戶。

我們關心的情境是：攻擊者已經透過 RCE 或路徑穿越進到一個正在服務的 worker，這時它還能叫 kernel 做什麼？左邊這張圖就是答案。Docker 預設允許 426 個 syscall；SPO、Kubescape 這類錄製工具大約 100 個，但這 100 個必須包含程式啟動時要用的 execve、socket、clone，而且整個服務期間都一直開著。

這就是第一個缺口：只有一層規則。第二個缺口是 seccomp 只看 syscall 名稱、看不到路徑，所以擋不了讀 /etc/passwd。第三個是升級時多出來的 syscall 沒有人審查。我們的目標客群是在 Kubernetes 上跑 C、C++、Go、Python 服務的平台與 DevSecOps 團隊。
-->

<style scoped>
.stat { font-size: 32px; font-weight: bold; color: #257de0; line-height: 1.1; margin: 0; }
.area-a p, .area-b p, .area-c p, .area-d p { text-align: center; }
</style>

<!-- _layout: "a b c d" "e e f f" / 1.15fr 1.15fr 1fr 1fr middle -->

::: a
<p class="stat">80%</p>

of orgs run Kubernetes in production[^cncf]
:::

::: b
<p class="stat">~9 / 10</p>

had a container / K8s security incident in 12 months[^rh]
:::

::: c
<p class="stat">67%</p>

delayed deployments over container security[^rh]
:::

::: d
<p class="stat">46%</p>

lost revenue or customers after an incident[^rh]
:::

::: e middle
![](figures/privilege.svg)
:::

::: f middle
**Three gaps in today's seccomp profiles**

1. **One layer**: startup needs `execve`, `socket`, `clone` …, so the profile keeps them open **while serving**
2. **No paths**: seccomp cannot stop reading `/etc/passwd`
3. **No review**: upgrades add syscalls silently

**Who**: platform / DevSecOps teams running C, C++, Go, Python services on Kubernetes
:::

[^cncf]: CNCF Annual Survey 2024, cncf.io/reports/cncf-annual-survey-2024
[^rh]: Red Hat, The State of Kubernetes Security Report 2024 (600 respondents)

## Solution
### Record once → two layers of rules → enforce at serving time → gate every PR

<!--
我們的解法是一條流程。第一步 record：用 ptrace 一邊跑正常的訓練流量，一邊記下每個 syscall、它屬於啟動還是服務階段、呼叫堆疊，以及碰到的路徑和 port。第二步 explain：用 DWARF 除錯資訊把每個 syscall 對應到原始碼的檔案和行號。第三步 export：產生兩層規則，外層是標準的 OCI seccomp JSON，涵蓋啟動和服務；內層是服務期間的白名單，加上 W^X 和 Landlock 的路徑與 port 規則。

第四步 sandsmith run 在 pod 裡套用這兩層。第五步 diff 做成 GitHub Action，每個 PR 比較前後兩次錄製，多了 syscall 就讓 check 失敗並指出原始碼行號，例如 watchdog.c 第 31 行多了 socket。

前面三個缺口分別對應：兩階段、Landlock、PR 把關。而且所有規則都是錄製自動產生，不用手寫。
-->

<!-- _layout: middle -->

```dot
digraph G {
  rankdir=LR; nodesep=0.3; ranksep=0.5;
  node [shape=box, style="rounded,filled", fillcolor="#f2f6fc", color="#9fb6d8", fontname="Times New Roman", fontsize=15, margin="0.15,0.08"];
  edge [color="#666666", fontname="Times New Roman", fontsize=12];
  rec [label="① record\nyour service + its training workload\n(ptrace: syscalls, phase, stacks,\npaths, ports)", fillcolor="#ffffff"];
  exp [label="② explain\nDWARF / CFI\n→ file:line"];
  c   [label="Container layer\nstandard OCI seccomp JSON\n(startup ∪ serving)", fillcolor="#e3efff"];
  r   [label="Runtime layer\nserving allowlist + W^X\n+ Landlock paths / ports", fillcolor="#e3efff"];
  run [label="④ sandsmith run\nlauncher in the pod", fillcolor="#257de0", fontcolor="white", color="#257de0"];
  ci  [label="⑤ sandsmith diff\nGitHub Action on every PR", fillcolor="#fff4e5", color="#f2a600"];
  pr  [label="PR fails: +socket\nwatchdog.c:31", shape=note, fillcolor="#ffffff", color="#f2a600"];
  rec -> exp;
  exp -> c [label="③ export"]; exp -> r [label="③ export"];
  c -> run; r -> run;
  exp -> ci [style=dashed, label="base vs head"]; ci -> pr;
}
```

- Gap ① → **two phases**: loose while starting, tight once serving. Gap ② → **Landlock** paths. Gap ③ → a **PR check that names the source line**.
- Every rule is generated from the recording; nothing is hand-written.

## Solution
### How `sandsmith run` switches to the tight layer, and what it then blocks

<!--
這頁說明 run 怎麼切換。每個 syscall 先經過 kernel 裡的 BPF filter，這個 filter 用 Z3 驗證過；在服務白名單上的直接全速執行，其他的才透過 seccomp user notification 交給 launcher。

launcher 看這個程序目前的階段：還在啟動就放行；第一次呼叫 accept4、也就是開始服務的那一刻，launcher 對每個執行緒注入 Landlock 和擋 fork 的 filter；之後白名單外的 syscall 一律回 EPERM。

下面的表是服務期間各層擋什麼：白名單擋 execve、ptrace、mount 等，對應 RCE 開 shell 或反向連線；W^X 和 fork filter 擋 shellcode 和 io.popen；Landlock 擋服務期間沒用過的檔案和 port，例如 CVE-2021-41773 讀 /etc/passwd。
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
  ok  [label="run at full speed", fillcolor="#e6f4ea", color="#7bbf8a"];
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
| Serving allowlist (seccomp) | `execve`, `ptrace`, `mount`, `bpf`, new `socket` families | RCE spawning `/bin/sh`, reverse shell |
| W^X + fork filter | new executable memory, `fork` | shellcode, `io.popen("id")` |
| Landlock paths / ports | files and TCP ports never used while serving | CVE-2021-41773 reading `/etc/passwd` |

## Solution
### vs. competitors: the only tool that tightens after startup and reviews each PR

<!--
和競品比較。Docker 預設、SPO、Kubescape／ARMO、Inspektor Gadget、KubeArmor 大多都能從錄製產生規則，KubeArmor 也能限制路徑。但是區分啟動與服務兩階段、CI 上附原始碼行號的 diff、W^X 與依呼叫位置放行，以及用 Z3 驗證 filter，目前只有 SandSmith 有。

我們也誠實列出弱點：還沒有 Kubernetes operator 和管理介面，成熟度是原型。所以我們的定位是補上它們缺少的服務期間那一層，未來輸出 SPO 的 CRD 跟它們整合，而不是取代。學術上 SPEAKER 和 Temporal System Call Specialization 有類似概念，但都停在研究原型。
-->

<style scoped>table { font-size: 15px !important; }</style>

<!-- _layout: middle -->

<style scoped>td, th { padding: 3px 6px !important; }</style>

| | Docker default | SPO | Kubescape / ARMO | Inspektor Gadget | KubeArmor | **SandSmith** |
| :-- | :-: | :-: | :-: | :-: | :-: | :-: |
| Profile from recording | — | yes | yes | yes | yes | **yes** |
| Startup vs serving phases | — | — | — | — | — | **yes** |
| Restricts file paths | — | — | — | — | yes | **yes** |
| CI diff with source lines | — | — | — | — | — | **yes** |
| W^X, per-call-site allow, Z3-verified filter | — | — | — | — | — | **yes** |
| Kubernetes operator / fleet UI | built-in | yes | yes | yes | yes | not yet |
| Maturity | default everywhere | Kubernetes SIG | CNCF | CNCF | CNCF | prototype |

> [!NOTE] Positioning
> The others are mature platforms with one layer of rules. We add the missing serving-time layer and plan to plug into them (export SPO `SeccompProfile` CRDs) rather than replace them. Research precedents (SPEAKER 2017, Temporal Syscall Specialization, USENIX Sec. 2020) stayed prototypes.

## Market Size
### A $3B market growing ~21% a year; we enter its $0.49B runtime slice through a free CI check

<!--
市場規模。根據 Mordor Intelligence，容器安全市場 2025 年約 30.6 億美元，2031 年 94.2 億，年成長約 21%，這是 TAM。我們實際切入的是其中的 Kubernetes runtime security，2025 年 4.9 億美元，2031 年 17.7 億，年成長約 24%，這是 SAM。

SOM 是我們自己的假設，用兩種方式估：取 2031 年 SAM 的 1%，約 1,770 萬美元；或由下而上，500 個團隊、每年 3.6 萬美元，約等於 3,000 個節點、每節點每月 1 美元，也是 1,800 萬。

進入市場分三步：先免費提供 CLI 和 GitHub Action，PR 檢查不會弄壞 production，導入阻力最低；再免費在 staging 和 production 啟用 runtime 防護；最後對大規模使用的團隊收費，提供集中管理、SPO CRD 匯出與稽核報告。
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
| **SOM** our 2031 target | — | ~$18M | — |

**SOM, two ways (our assumption)**: 1% of 2031 SAM = $17.7M; 500 teams × $36k / yr (≈ 3k nodes at $1 / node / month) = $18M

**Go-to-market**

1. Free CLI + GitHub Action: a PR check never breaks production → easy first step
2. Free runtime enforcement in staging, then production
3. Paid team / enterprise: fleet profile manager, SPO CRD export, audit reports
:::

[^mcs]: Mordor Intelligence, Container Security Market (2025 base year)
[^mk8s]: Mordor Intelligence, Kubernetes Runtime Security Market (2025 base year)

## Feasibility
### Built only on mainline Linux features, verified, and fast enough under load

<!--
技術可行性。所有元件都只用主線 Linux 的功能：錄製用 ptrace，原始碼對應用 DWARF，runtime 層用 Linux 5.8 的 seccomp user notification，路徑和 port 用 Landlock，分別需要 5.13 和 6.7 以上。不需要 kernel module 或 eBPF agent，整個是一支靜態 Go 執行檔，直接當 pod 的命令執行。36 個 runtime filter 全部用 Z3 證明和白名單等價。

右邊是效能：12 支服務用 wrk 壓 5 分鐘，全部撐過，吞吐量是不設防時的 84% 到 105%。

已知限制：訓練沒跑到的功能會被擋；JIT runtime 像 V8、JVM 無法套用 W^X；目前只支援 amd64。
-->

<style scoped>table { font-size: 14.5px !important; }</style>

<!-- _layout: two middle -->

::: a
| Piece | Technology | Linux |
| :-- | :-- | :-- |
| Recorder | ptrace | 5.3+ |
| Source lines | DWARF CFI, Go pclntab | — |
| Runtime layer | seccomp user notification | 5.8+ |
| Paths / ports | Landlock, injected per thread | 5.13+ / 6.7+ |
| Verification | Z3 over the real BPF bytes | — |
| Delivery | one static Go binary | — |

- No kernel module, no eBPF agent; runs as the pod's command
- **Z3: 36 / 36** runtime filters proven equal to the allowlist
- **Known limits**: untrained routes stay blocked; JIT runtimes (V8, JVM) get no W^X; amd64 only
:::

::: b
![](figures/throughput.svg)

[wrk 4 threads × 64 connections, 5 min, v0.8.6]{.faint}
:::

## PoC · Demo
### Live demo: the same exploits, before and after SandSmith

<!--
接下來播 demo 影片，大約三分鐘。流程分四步。第一步沒有防護時，用 curl 路徑穿越讀到 /etc/passwd，後門可以執行 id。第二步導入 SandSmith：record、explain、export。第三步用 sandsmith run 保護之後，同樣的路徑穿越回 403，後門的 fork 被拒絕，注入的 17 種入侵動作全部被擋，正常請求照樣回 200，左邊截圖就是這一段。第四步升級到 v2，diff 列出新增的 socket 和 sendto 以及行號。我們也在 Kubernetes 上用 k9s 做了有保護和沒保護的 nginx 對照。

（播放影片）
-->

<!-- _layout: "a a" "b c" / 1fr 1fr middle -->

::: a
```dot {scale=0.9}
digraph G {
  rankdir=LR; nodesep=0.3; ranksep=0.35;
  node [shape=box, style="rounded,filled", fontname="Times New Roman", fontsize=15, margin="0.14,0.08", color="#9fb6d8", fillcolor="#f2f6fc"];
  edge [color="#666666"];
  s1 [label="① Unprotected\ncurl ../../etc/passwd → leaked\nbackdoor → runs id", fillcolor="#fdeaea", color="#ec4647"];
  s2 [label="② Adopt\nrecord → explain\n→ export two layers"];
  s3 [label="③ Protected (sandsmith run)\ntraversal → 403\nbackdoor → fork: EPERM\n17/17 injected attacks blocked\nnormal requests → 200", fillcolor="#e6f4ea", color="#7bbf8a"];
  s4 [label="④ Upgrade v2\ndiff shows +socket +sendto\nwith line numbers", fillcolor="#fff4e5", color="#f2a600"];
  s1 -> s2 -> s3 -> s4;
}
```
:::

::: b
![h:300](figures/demo-protected.jpg)
:::

::: c
- Frame from step ③: traversal → **403**, backdoor → **fork: Operation not permitted**, every injected attack `errno=1` (EPERM), pages still served
- Real terminals, every command really runs
- Also on Kubernetes (k9s): protected vs unprotected nginx side by side
:::


## PoC · Results
### 18 real services: ~3× the attacks blocked, fewer features broken than SPO / Kubescape

<!--
接著是實驗數據。我們用 18 支真實服務、各兩個版本，其中 6 支在規則凍結後才第一次跑。每種方法都只用 50 次訓練請求錄製，再用 126 項沒錄過的功能測試、180 次外部攻擊探針，以及 17 種從服務 worker 內部發出的攻擊 syscall 來測，五種方法在同一場跑。

結果：外部探針，競品擋 19% 到 39%，SandSmith 擋 97.8%；程序內攻擊，競品 32% 到 53%，SandSmith 93.3%，大約是三倍。誤擋方面，v0.8.3 是 12.7%，主要是 JIT runtime 和 W^X 衝突；v0.8.6 修正後降到 4.76%，低於 SPO 的 11.9% 和 Kubescape 的 15.9%。

另外 Kubescape 用了大約 19,000 次請求學習，條件對它比較有利，SandSmith 仍然勝出。
-->

<!-- _layout: middle -->

![](figures/compare.svg)

- **Setup**: 18 services × 2 versions (nginx, redis, postgres, etcd, envoy …), 6 held out until rules were frozen; 50 training requests; then **126 unseen feature tests, 180 attack probes, 17 in-process attack syscalls**, all five methods in the same run.
- Kubescape learned from ~19,000 requests (vs 50): the comparison favours it, and SandSmith still wins.

[Data: docs/testing.md. Competitor rules are unchanged after v0.8.3, so their numbers carry over.]{.faint}

## PoC · Results
### Real exploits and real test suites

<!--
再來是真實漏洞和真實測試套件。用公開 exploit 測試：Apache CVE-2021-41773 和 42013 的路徑穿越讀 /etc/passwd，Docker 預設、SPO、Kubescape 全部被打穿，只有 SandSmith 用 Landlock 擋下，因為 seccomp 看不到路徑。mod_cgid RCE、Redis CVE-2022-0543 的 Lua 沙箱逃逸、PostgreSQL 的 COPY FROM PROGRAM，Docker 預設都被打穿，三種錄製工具都擋下。

左下是 Redis 自己的官方測試套件，共 1,956 項：SandSmith 只誤擋 52 項，大約 2.7%，SPO 是 354 項、Kubescape 375 項。

我們也自己攻擊 SandSmith，找到 5 個繞過方式，例如 io_uring，全部修好並加進 CI 每次重跑。
-->

<style scoped>table { font-size: 14px !important; }</style>

<!-- _layout: "a a" "b c" / 1fr 1fr middle -->

::: a
| Public exploit | Docker default | SPO | Kubescape | **SandSmith** |
| :-- | :-: | :-: | :-: | :-: |
| Apache CVE-2021-41773 / 42013: path traversal → `/etc/passwd` | [owned]{.alert} | [owned]{.alert} | [owned]{.alert} | **blocked**{.best} |
| Apache CVE-2021-41773 / 42013: mod_cgid RCE | [owned]{.alert} | blocked | blocked | **blocked** |
| Redis CVE-2022-0543: Lua escape `io.popen("id")` | [owned]{.alert} | blocked | blocked | **blocked** |
| PostgreSQL `COPY … FROM PROGRAM 'id'` | [owned]{.alert} | blocked | blocked | **blocked** |
:::

::: b
![](figures/redis_suite.svg)
:::

::: c
- **Only SandSmith stops the file read**: seccomp cannot see paths, Landlock can
- **Redis's own test suite**: 52 / 1,956 broken vs 354 (SPO), 375 (Kubescape)
- **Self-attack** found 5 bypasses in SandSmith (e.g. io_uring); all fixed and re-run in CI
:::

## Summary
### Where each rubric item is answered

<!--
最後對照評分項目做總結：問題在第 2 頁；解法在第 3 到 5 頁，包含和競品的比較；市場規模在第 6 頁；技術可行性在第 7 頁；PoC 的 demo 和實驗數據在第 8 到 10 頁；程式碼都在 GitHub 上，模組化、有 CI，README 有完整的重現指令。謝謝大家，歡迎提問。
-->

<style scoped>table { font-size: 15.5px !important; }</style>

<!-- _layout: middle -->

<style scoped>td, th { padding: 4px 8px !important; }</style>

| Rubric item | Slide | Key evidence |
| :-- | :-: | :-- |
| Problem | 2 | One-layer profiles keep startup syscalls open; seccomp cannot see paths; 9 / 10 orgs had an incident |
| Solution | 3–5 | Two-phase seccomp + W^X + Landlock, CI diff with source lines; only tool with serving-time phases |
| Market size | 6 | TAM $3.06B, SAM $0.49B (+23.8% / yr), SOM ~$18M two ways; free-CI-first go-to-market |
| Feasibility | 7 | Mainline Linux only, Z3-verified filters, 84–105% throughput under 5-min load |
| PoC demo & data | 8–10 | Live demo; 18 services: **97.8%** probes and **93.3%** in-process attacks blocked vs ≤ 53%; **4.76%** features broken vs 11.9–15.9%; only tool stopping CVE-2021-41773's file read |
| PoC code | GitHub | Modular Go CLI, CI with self-attack job, README with reproduce commands |
