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
（約 20 秒）大家好，我們是第九組。我們的專題是 SandSmith：錄一次程式正常運作的樣子，就自動產生 Linux 容器的最小權限規則，服務開始後收緊權限，並在每次改版的 PR 裡把關。
-->

## Problem
### seccomp profiles are either too loose to matter or too strict to survive an upgrade

<!--
（約 1 分 30 秒）先講問題。82% 的容器使用者已經在生產環境跑 Kubernetes，Red Hat 調查也指出將近九成組織一年內遇過容器資安事件。

最後一道防線是 seccomp，但它卡在兩難。太寬：Docker 預設允許 426 個 syscall，我們實測只擋下 20% 的攻擊；錄製工具像 SPO 大約 100 個，但啟動要用的 execve、socket 整個服務期間都開著，而且 seccomp 看不到路徑，擋不了讀 /etc/passwd。

太嚴：漏一個 syscall，升級就壞。真實案例是 Debian 升級後 glibc 改用 clone3，被舊規則擋下，Python 服務起不來，團隊只好把 seccomp 關掉。我們調查 10 個公開案例，結案中位數 7 天。

而且沒有人在 PR 階段審查這次改版多要了什麼權限。我們的目標是 Kubernetes 上的平台團隊和 DevSecOps 團隊。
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
（約 1 分鐘）解法是一條流程。第一步 record，用 ptrace 跑正常的測試流量，記下每個 syscall、屬於啟動還是服務階段、呼叫堆疊和路徑。第二步 explain，用 DWARF 把 syscall 對應到原始碼行號。第三步 export 產生兩層規則：外層是標準 OCI seccomp，內層是服務期間的最小白名單加上 Landlock 路徑與 port。第四步 run 在 pod 裡套用。

第五步是 CI：每個 PR 重新錄製並比較，多了 syscall 就讓 check 失敗，例如 Redis 升級多了 prctl，直接指到 bio.c 第 159 行；審核者加 label 才放行。三個問題分別對應：兩階段、Landlock、PR 把關。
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
（約 1 分鐘）這頁是執行期怎麼切換。每個 syscall 先過 kernel 裡的 BPF filter，這個 filter 用 Z3 驗證過；在白名單上的直接執行，沒有額外開銷，其他的交給 launcher。launcher 看程序的階段：啟動中放行；第一次 accept4、開始服務的那一刻，對每個執行緒注入 Landlock 和 fork filter；之後白名單外的 syscall 一律 EPERM。

下面的表是服務期間各層擋什麼：白名單擋開 shell 和反向連線，W^X 和 fork filter 擋 shellcode 和 popen，Landlock 擋讀 /etc/passwd。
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
  ok  [label="run directly\n(no overhead)", fillcolor="#e6f4ea", color="#7bbf8a"];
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
（約 1 分鐘）和競品比較。SPO 和 Kubescape 能錄製產生規則，但只有一層、也沒有原始碼歸因；KubeArmor 能限制路徑，但不分階段；Aqua、Sysdig、Tetragon 是執行期偵測；Harden-Runner 保護的是 CI runner 本身；Capslock 是 Go 的靜態能力分析。在應用層做 syscall 的 PR 審查加上原始碼行號，同時在服務期間收緊權限，目前沒有工具同時做到。我們也誠實標出弱點：沒有 Kubernetes operator、還是新專案，所以定位是和 SPO 生態整合，而不是取代。
-->

<style scoped>table { font-size: 14px !important; } td, th { padding: 3px 5px !important; }</style>

<!-- _layout: middle -->

| | Docker default | SPO | Kubescape / ARMO | KubeArmor | Aqua / Sysdig / Tetragon | Harden-Runner | Capslock | **SandSmith** |
| :-- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| Main strength | default profile | K8s profile mgmt | auto-learned profile | LSM policies | runtime detection | CI network monitor | static capability analysis | **PR review + least privilege** |
| PR diff with source line | — | — | — | — | — | — (not app level) | partial (Go only) | **yes (bio.c:159)** |
| Startup vs serving phases | — | — | — | — | — | — | — | **yes** |
| Restricts paths / ports | — | — | — | yes | detect only | network only | — | **yes (Landlock)** |
| Kubernetes operator / UI | built-in | yes | yes | yes | yes | — | — | not yet |
| Maturity | everywhere | K8s SIG | open source | CNCF | enterprise | commercial | Google | new project |

> [!NOTE] Positioning
> Plug into the SPO ecosystem (export `SeccompProfile` CRDs) instead of replacing it. Research roots: SPEAKER (DIMVA 2017), Temporal Specialization (USENIX Sec. 2020), SysPart (CCS 2023).

## Market Size
### A $3B market growing ~21% a year; we enter through a free CI check

<!--
（約 1 分鐘）市場規模。根據 Mordor Intelligence，容器安全市場 2025 年 30.6 億美元，2031 年 94.2 億，年成長約 21%，這是 TAM；其中 Kubernetes runtime security 是 4.9 億美元，這是我們的 SAM。SOM 我們用保守的切入情境：109 家 CNCF 終端使用者組織，每家 20 個席位，每席每月 16 美元，就算全部轉換也大約每年 42 萬美元，這是起點，不是上限。商業模式是 open core：CLI 和 GitHub Action 開源，先用不會弄壞 production 的 PR 檢查進入團隊，再收費提供組織級管理、觀察模式和稽核報表。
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
（約 50 秒）技術可行性。全部只用 Linux 原生功能：錄製用 ptrace，不需要 root 或 eBPF；執行期用 seccomp user notification 和 Landlock；整個是一支 Go 靜態執行檔。36 個 filter 全部用 Z3 證明和規格一致。右邊是 12 支服務壓測 5 分鐘，全部存活，吞吐量是不設防的 84% 到 105%。限制我們也列出來：沒錄到的功能會誤擋、目前只支援 amd64，而且還沒有真實使用者回饋。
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
### Live demo: the same exploits, before and after SandSmith

<!--
（約 3 分鐘，含影片）接下來播 demo 影片。第一步沒有防護時，路徑穿越讀到 /etc/passwd，後門能執行 id。第二步導入 SandSmith：record、explain、export。第三步保護之後，同樣的攻擊回 403、fork 被拒絕，17 種入侵動作全部被擋，正常請求照樣回 200。第四步升級到 v2，diff 指出新增的 socket 和 sendto 與行號。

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
- Also on Kubernetes (k9s): protected vs unprotected nginx, HTTP 200 throughout
:::

## PoC · Results
### 18 real services: ~3× the attacks blocked, fewer features broken than SPO / Kubescape

<!--
（約 1 分 15 秒）實驗數據。18 支真實服務、36 個版本，其中 6 支在規則凍結後才第一次測。每種方法都只用 50 次正常請求錄製，再用沒錄過的 126 項功能測試、180 次外部攻擊和 17 種程序內攻擊來測，五種方法同一場跑。外部攻擊競品擋 19% 到 39%，SandSmith 擋 97.8%；程序內攻擊競品最高 53%，SandSmith 93.3%，大約三倍。誤擋在 v0.8.3 是 12.7%，主要來自 JIT 服務；v0.8.7 降到 4.76%，低於 SPO 和 Kubescape。Kubescape 學了約 19,000 次請求，條件對它有利，SandSmith 仍然勝出。
-->

<!-- _layout: middle -->

![](figures/compare.svg)

- **Setup**: 18 services × 2 versions (nginx, redis, postgres, etcd, envoy …), 6 held out until rules were frozen; 50 training requests; then **126 unseen feature tests, 180 attack probes, 17 in-process attack syscalls**; same image, fresh container, UID 65534, all caps dropped.
- Kubescape learned from ~19,000 requests (vs 50): the comparison favours it, and SandSmith still wins.

[Data: docs/testing.md (output/compare18). Competitor rules are unchanged after v0.8.3, so their numbers carry over.]{.faint}

## PoC · Results
### Real exploits and real upgrade incidents

<!--
（約 1 分 15 秒）最後是真實案例。7 個公開 exploit：Apache 路徑穿越讀 /etc/passwd，Docker、SPO、Kubescape 全部被打穿，只有 SandSmith 用 Landlock 擋下；RCE 類的 mod_cgid、Redis Lua 逃逸、PostgreSQL COPY FROM PROGRAM 也全部擋下。

下面是 4 個真實的升級事故：clone3、pwritev2、fchmodat2、close_range。舊規則都會把新版擋壞，而 sandsmith diff 4 個全部抓到新增的 syscall，重新錄製後 4 個都恢復正常。另外 Redis 官方測試套件我們只誤擋 2.7%，競品約 18%；CI 裡 12 項自我攻擊測試全部擋下。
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
- **Only SandSmith stops the file read**: seccomp cannot see paths, Landlock can
- **Upgrades: 4 / 4 caught**; re-recording fixes all 4
- **Redis's own test suite**: 2.7% broken vs 18% (SPO), 19% (Kubescape)
- **Self-attack**: 12 / 12 bypass tests blocked in CI (io_uring, `/proc/self/mem` …)
:::

## Summary
### Where each rubric item is answered

<!--
（約 30 秒）總結對照評分項目：問題在第 2 頁，解法和競品比較在第 3 到 5 頁，市場在第 6 頁，可行性在第 7 頁，demo 和實驗數據在第 8 到 10 頁，程式碼在 GitHub，有 CI 和完整 README。謝謝大家，歡迎提問。
-->

<style scoped>table { font-size: 15.5px !important; } td, th { padding: 4px 8px !important; }</style>

<!-- _layout: middle -->

| Rubric item | Slide | Key evidence |
| :-- | :-: | :-- |
| Problem | 2 | Profiles are too loose (Docker stops 20%) or too strict (`clone3` broke upgrades, teams turned seccomp off); no PR review |
| Solution | 3–5 | Two-phase seccomp + W^X + Landlock, PR diff with source lines; no competitor combines both |
| Market size | 6 | TAM $3.06B, SAM $0.49B (+23.8% / yr), SOM beachhead ~$0.42M / yr; open core, free CI check first |
| Feasibility | 7 | Mainline Linux only, Z3 36 / 36, 12 services survive 5-min load at 84–105% throughput |
| PoC demo & data | 8–10 | Live demo; 18 services: **97.8%** probes, **93.3%** in-process attacks blocked vs ≤ 53%; **4.76%** broken; 7 / 7 exploits, 4 / 4 upgrade incidents |
| PoC code | GitHub | Modular Go CLI, CI with 12 bypass tests, README with reproduce commands |

## Appendix (Q&A)
### A1. Version history: fewer features broken, same attacks blocked

<!--
QA 用：v0.8.3 到 v0.8.7，誤擋從 16/126 降到 6/126，外部攻擊攔截一直維持 176/180。每一版改了什麼列在右欄。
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
QA 用：18 支服務分成開發 5、驗證 7、保留 6；訓練只用 50 次正常請求；測試用沒錄過的獨立負載；攻擊只計入不設防時能成功的。Redis 官方 Tcl 測試：SandSmith 約 2.7%，SPO、Kubescape 約 18% 到 20%。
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
QA 用：我們每一版都自己攻擊 SandSmith，找到洞就修，CI 裡 12 項繞過測試全部擋下。仍存在的風險主動揭露：注入 Landlock 完成前的短暫並行視窗、已經授權的資源被濫用、呼叫鏈可被偽造。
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
QA 用：名詞解釋。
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
QA 用：資料來源，分成學術論文、官方文件、真實案例、市場與本專案數據。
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
