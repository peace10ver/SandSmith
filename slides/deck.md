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
PPC Final Project · github.com/peace10ver/SandSmith · Dec. 2026

<!-- 15 min talk + 5 min Q&A. Each slide's category names the rubric item it answers. -->

## Problem (3 pts)
### After an RCE, today's container profiles still let the attacker do almost anything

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

## Solution (5 pts)
### Record once → two layers of rules → enforce at serving time → gate every PR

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

## Solution (5 pts)
### How `sandsmith run` switches to the tight layer, and what it then blocks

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

## Solution (5 pts)
### vs. competitors: the only tool that tightens after startup and reviews each PR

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

## Market Size (5 pts)
### A $3B market growing ~21% a year; we enter its $0.49B runtime slice through a free CI check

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

## Feasibility (5 pts)
### Built only on mainline Linux features, verified, and fast enough under load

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

## PoC · Demo (6 pts)
### Live demo: the same exploits, before and after SandSmith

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

<!-- Play the demo video here (about 3 minutes). -->

## PoC · Results (6 pts)
### 18 real services: ~3× the attacks blocked, fewer features broken than SPO / Kubescape

<!-- _layout: middle -->

![](figures/compare.svg)

- **Setup**: 18 services × 2 versions (nginx, redis, postgres, etcd, envoy …), 6 held out until rules were frozen; 50 training requests; then **126 unseen feature tests, 180 attack probes, 17 in-process attack syscalls**, all five methods in the same run.
- Kubescape learned from ~19,000 requests (vs 50): the comparison favours it, and SandSmith still wins.

[Data: docs/testing.md. Competitor rules are unchanged after v0.8.3, so their numbers carry over.]{.faint}

## PoC · Results (6 pts)
### Real exploits and real test suites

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

## PoC · Code (6 pts)
### Modular Go code, tests in CI, every result reproducible from the README

<!-- _layout: two middle -->

::: a
```text {.no-lines}
cmd/sandsmith/      CLI: record explain export run diff
internal/recorder/  ptrace recorder, launcher, Landlock
internal/profile/   two-layer export, diff, filter gen
bench/              18 targets, workloads, CVE, load tests
probes/             5 standalone attack programs
tools/              Z3 verifier, GitHub Action script
demo/               k9s demo + demo video script
```

- CI on every push: Go unit tests, Python bench tests, and a **bypass** job that attacks SandSmith itself
- Every number is documented: `docs/testing.md`, `docs/security-tests.md`
:::

::: b
```bash {.no-lines}
go build -o output/sandsmith ./cmd/sandsmith
sandsmith record --transition-syscall accept4 -- ./svc
sandsmith explain
sandsmith export --runtime-output runtime.json
sandsmith run --runtime-profile runtime.json \
  --transition-syscall accept4 -- ./svc
go test ./...
python3 -m unittest discover -s bench
```

- No API keys or secrets in the repo
:::

## Summary
### Where each rubric item is answered

<style scoped>table { font-size: 15.5px !important; }</style>

<!-- _layout: middle -->

<style scoped>td, th { padding: 4px 8px !important; }</style>

| Rubric item | Slide | Key evidence |
| :-- | :-: | :-- |
| Problem (3) | 2 | One-layer profiles keep startup syscalls open; seccomp cannot see paths; 9 / 10 orgs had an incident |
| Solution (5) | 3–5 | Two-phase seccomp + W^X + Landlock, CI diff with source lines; only tool with serving-time phases |
| Market size (5) | 6 | TAM $3.06B, SAM $0.49B (+23.8% / yr), SOM ~$18M two ways; free-CI-first go-to-market |
| Feasibility (5) | 7 | Mainline Linux only, Z3-verified filters, 84–105% throughput under 5-min load |
| PoC demo (6) | 8–10 | Live demo; 18 services: **97.8%** probes and **93.3%** in-process attacks blocked vs ≤ 53%; **4.76%** features broken vs 11.9–15.9%; only tool stopping CVE-2021-41773's file read |
| PoC code (6) | 11 | Modular Go CLI, CI with self-attack job, README with reproduce commands |
