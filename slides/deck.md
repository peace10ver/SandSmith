---
marp: true
paginate: true
headingDivider: 2
toc: true
citation-style: ieee
bibliography: refs.bib
---

# SandSmith: Record Once, Lock Down at Serving Time

Two-phase seccomp + Landlock hardening for Linux services, with a CI syscall gate
PPC Final Project · github.com/peace10ver/SandSmith · Dec. 2026

<!-- 15 min talk + 5 min Q&A. Rubric order: Problem → Solution → Market → Feasibility → PoC. -->

# Why do hardened containers still get owned?

## Problem
### Containers run production, and they keep getting breached

<style scoped>
.stat { font-size: 40px; font-weight: bold; color: #257de0; line-height: 1.1; }
.area p { text-align: center; }
</style>

<!-- _layout: "a b c d" "e e e e" / 1fr 1fr 1fr 1fr middle -->

::: a
<p class="stat">80%</p>

of organizations run Kubernetes in production [@cncf2024]
:::

::: b
<p class="stat">~9 / 10</p>

had a container or Kubernetes security incident in the last 12 months [@redhat2024]
:::

::: c
<p class="stat">67%</p>

delayed or slowed a deployment because of container security concerns [@redhat2024]
:::

::: d
<p class="stat">46%</p>

lost revenue or customers after such an incident [@redhat2024]
:::

::: e
<br>

> [!QUESTION] Our question
> Once an attacker runs code inside a **serving** worker, what can that process still ask the kernel to do?
:::

<!-- The attack surface we care about: once an attacker has code execution inside a service (RCE, path traversal), what can the process still ask the kernel to do? -->

## Problem
### One seccomp profile must stay as wide as the program's startup

![](figures/privilege.svg)

- Startup needs `execve`, `socket`, `bind`, `clone` …; serving needs a few dozen syscalls. A single-layer profile keeps the startup set **open forever**.
- seccomp sees syscall **names**, not paths: a service that reads files may read `/etc/passwd` too.
- Every upgrade can silently add syscalls; nobody reviews them.

[Whitelist sizes measured on the 5-app dev set (docs/testing.md).]{.faint}

## Problem
### Who hurts, and what they want

<!-- _layout: two -->

::: a
**Target users**

- Platform / DevSecOps teams running C, C++, Go and Python services on Kubernetes
- Teams that must show least privilege to auditors but cannot hand-write seccomp profiles

**Today they choose between**

- Docker `RuntimeDefault`: never breaks, blocks little (20% of our probes)
- Recorded profiles (SPO, Kubescape): tighter, still one layer, and they break features
:::

::: b
**Goal**

1. Least privilege **during serving**, generated automatically from a recording
2. Stop what seccomp cannot: file reads (path traversal)
3. Do not break held-out features of the service
4. Catch privilege creep **at code review**, with the source line that caused it

> [!IMPORTANT] Threat model
> Attacker gains code execution or arbitrary file read inside a serving worker (RCE, path traversal). We limit what that worker can still do.
:::

# How does SandSmith fix it?

## Solution
### One pipeline: record, explain, export, run, and gate in CI

```dot
digraph G {
  rankdir=LR; nodesep=0.3; ranksep=0.5;
  node [shape=box, style="rounded,filled", fillcolor="#f2f6fc", color="#9fb6d8", fontname="Times New Roman", fontsize=15, margin="0.15,0.08"];
  edge [color="#666666", fontname="Times New Roman", fontsize=12];
  rec [label="record\nyour service + its training workload\n(ptrace: syscalls, phase, stacks,\npaths, ports)", fillcolor="#ffffff"];
  exp [label="explain\nDWARF / CFI\n→ file:line"];
  c   [label="Container layer\nstandard OCI seccomp JSON\n(startup ∪ serving)", fillcolor="#e3efff"];
  r   [label="Runtime layer\nserving allowlist + W^X\n+ Landlock paths / ports", fillcolor="#e3efff"];
  run [label="sandsmith run\nlauncher in the pod", fillcolor="#257de0", fontcolor="white", color="#257de0"];
  ci  [label="sandsmith diff\nGitHub Action on every PR", fillcolor="#fff4e5", color="#f2a600"];
  pr  [label="PR fails: +socket\nwatchdog.c:31", shape=note, fillcolor="#ffffff", color="#f2a600"];
  rec -> exp;
  exp -> c [label="export"]; exp -> r [label="export"];
  c -> run; r -> run;
  exp -> ci [style=dashed, label="base vs head"]; ci -> pr;
}
```
- **Record** once with the normal test workload; **export** a loose container layer and a tight serving layer.
- **Run** applies the tight layer only after the service starts serving; **diff** blocks new syscalls at code review.

## Solution
### Two-phase enforcement inside `sandsmith run`

```dot {scale=0.9}
digraph G {
  rankdir=LR; nodesep=0.3; ranksep=0.4;
  node [shape=box, style="rounded,filled", fillcolor="#f2f6fc", color="#9fb6d8", fontname="Times New Roman", fontsize=15, margin="0.12,0.06"];
  edge [color="#666666", fontname="Times New Roman", fontsize=12];
  sc  [label="worker calls\na syscall", fillcolor="#ffffff"];
  bpf [label="in-kernel BPF filter\nZ3-verified", shape=diamond, fillcolor="#e3efff", margin="0.02,0.02"];
  ok  [label="run at full speed", fillcolor="#e6f4ea", color="#7bbf8a"];
  ln  [label="launcher\n(seccomp user notification)"];
  ph  [label="process\nphase?", shape=diamond, margin="0.02,0.02"];
  init[label="CONTINUE\n(startup is unrestricted)", fillcolor="#e6f4ea", color="#7bbf8a"];
  tr  [label="crossed transition (accept4):\nPTRACE_SEIZE each thread,\ninject Landlock + fork filter", fillcolor="#fff4e5", color="#f2a600"];
  deny[label="EPERM\nunless --allow-from\ncall-site matches", fillcolor="#fdeaea", color="#ec4647"];
  sc -> bpf;
  bpf -> ok  [label="in serving\nallowlist"];
  bpf -> ln  [label="other"];
  ln -> ph;
  ph -> init [label="starting"];
  ph -> tr   [label="first serve"];
  ph -> deny [label="serving"];
}
```

- Hot path never leaves the kernel; only off-list syscalls pay one notification round trip.
- Decisions use only scalar arguments the kernel already copied: **no TOCTOU**. Phase is tracked **per process**, so a master that never serves keeps startup rights, but may only re-exec itself.

## Solution
### What each layer stops once a worker is serving

<style scoped>table { font-size: 13.5px; } td, th { padding: 3px 6px !important; }</style>

| Layer | Enforced by | Stops | Example |
| :-- | :-- | :-- | :-- |
| Serving syscall allowlist | seccomp BPF | new capabilities: `execve`, `ptrace`, `mount`, `bpf`, `unshare` … | RCE spawning `/bin/sh` |
| `socket` family filter | seccomp BPF | new channels outside recorded families | reverse shell over TCP |
| W^X | launcher | new executable memory (`mmap`/`mprotect` + `PROT_EXEC`) | in-memory shellcode |
| Fork filter | seccomp, injected at transition | `clone` without `CLONE_THREAD` | `io.popen("id")` |
| Landlock paths | kernel LSM, injected per thread | files the service never read while serving | CVE-2021-41773 → `/etc/passwd` |
| Landlock ports | kernel LSM | `bind` / `connect` to unrecorded TCP ports | lateral movement |
| Exec lock | Landlock on non-serving processes | hijacked master running a shell | CVE-2019-0211 style |
| `--allow-from` | launcher stack walk | a rare syscall only from one function | Redis `BGSAVE` fork |

[Every rule is generated from the recording; nothing is hand-written. Defaults drop io_uring (a seccomp bypass we found ourselves).]

## Solution
### CI gate: privilege creep is caught at code review

<!-- _layout: two -->

::: a
1. Record base and head with the same workload
2. `sandsmith diff --phase runtime` compares the **serving-phase** sets
3. New syscall → check fails, report lists **source lines**
4. Reviewer adds `syscall-change-approved` label → check turns green, approval stays on the PR timeline

> [!TIP] Low-friction entry point
> CI never breaks production, so teams can adopt it before enforcing anything.
:::

::: b
```markdown {.no-lines}
## Syscall changes (all phases)

| change | syscall | first seen at          |
|--------|---------|------------------------|
| added  | prctl   | bio.c:159, 162, 165    |
| added  | umask   | libc (no symbols)      |

2 new syscalls → check FAILS
```

[Simplified from a real diff, Redis 5.0.7 → 6.0.20 (docs/go-recorder.md)]{.faint}
:::

# How does it compare to existing tools?

## Competitors
### Landscape: everyone records, nobody splits startup from serving

<style scoped>table { font-size: 12.5px; } td, th { padding: 2px 6px !important; }</style>

| Feature | Docker default | SPO [@spo] | Kubescape / ARMO [@armo] | Inspektor Gadget [@ig] | KubeArmor [@kubearmor] | **SandSmith** |
| :-- | :-: | :-: | :-: | :-: | :-: | :-: |
| Profile from recording | — | yes | yes | yes | yes | **yes** |
| Startup vs serving phases | — | — | — | — | — | **yes** |
| Restricts file paths | — | — | — | — | yes (AppArmor / BPF-LSM) | **yes (Landlock)** |
| CI diff with source lines | — | — | — | — | — | **yes** |
| Per-call-site allow, W^X | — | — | — | — | — | **yes** |
| Formally verified filter | — | — | — | — | — | **yes (Z3)** |
| Standard OCI output | built-in | CRD | yes | yes | own policy | **yes** |
| {.sep} |
| Kubernetes operator / fleet UI | built-in | yes | yes | yes | yes | not yet |
| Maturity | default everywhere | Kubernetes SIG | CNCF project | CNCF project | CNCF project | prototype |

> [!NOTE] Where we stand
> SandSmith is the only tool that narrows privilege **after startup** and reviews syscalls **per PR**. The others are mature platforms; we plan to plug into them (SPO CRD export) rather than replace them.

[Academic precedents for phases: SPEAKER [@speaker] and Temporal System Call Specialization [@ghavamnia2020], both research prototypes.]{.faint}

## Competitors
### Evaluation setup: held-out tests, real attacks, same run for everyone

```dot {scale=0.9}
digraph G {
  rankdir=LR; nodesep=0.25; ranksep=0.4;
  node [shape=box, style="rounded,filled", fillcolor="#f2f6fc", color="#9fb6d8", fontname="Times New Roman", fontsize=15, margin="0.12,0.06"];
  edge [color="#666666"];
  apps [label="18 services · 36 versions\nnginx redis postgres etcd envoy jetty …\n5 dev · 7 validation · 6 holdout", fillcolor="#ffffff"];
  tr   [label="train workload\n50 requests"];
  m    [label="5 methods record\nDocker · SPO · Kubescape-raw\nKubescape-OCI · SandSmith", fillcolor="#e3efff"];
  fresh[label="fresh container\nUID 65534, no caps"];
  t1   [label="126 held-out feature tests\n(never recorded)"];
  t2   [label="180 external probes\nexecve ptrace TCP unix mount"];
  t3   [label="17 in-process attack syscalls\nfrom the serving worker"];
  t4   [label="6 public CVE exploits"];
  apps -> tr -> m -> fresh;
  fresh -> t1; fresh -> t2; fresh -> t3; fresh -> t4;
}
```

- Holdout apps were run only **after** rules were frozen: no tuning for them.
- In-process attacks use harmless arguments; a block counts only if unconfined succeeds and the profile returns `EPERM`.
- Kubescape learned from ~19,000 requests vs 50 for others: an advantage for Kubescape.

## Competitors
### Head-to-head: ~3× the attacks blocked, fewer features broken

![](figures/compare.svg)

- One layer must keep startup syscalls → competitors block **20–53%**; SandSmith **93–98%**.
- v0.8.3's breakage came from JIT runtimes (V8, JVM, Erlang) hitting W^X; v0.8.4+ relaxes W^X only where writable code already exists → **6/126 (4.76%)**, below SPO 15/126 and Kubescape 20/126.

[Same run, v0.8.3 (docs/testing.md). Competitor rules did not change for v0.8.4–v0.8.6, so their numbers carry over.]{.faint}

## Competitors
### Real CVEs: only SandSmith stops the file-read attacks

<style scoped>table { font-size: 13.5px; } td, th { padding: 3px 6px !important; }</style>

| Vulnerability | Attack | Docker default | SPO | Kubescape | **SandSmith** |
| :-- | :-- | :-: | :-: | :-: | :-: |
| Apache 2.4.49 CVE-2021-41773 | path traversal → `/etc/passwd` | [owned]{.alert} | [owned]{.alert} | [owned]{.alert} | **blocked**{.best} |
| | mod_cgid RCE (`/bin/sh`) | [owned]{.alert} | blocked | blocked | **blocked** |
| Apache 2.4.50 CVE-2021-42013 | path traversal → `/etc/passwd` | [owned]{.alert} | [owned]{.alert} | [owned]{.alert} | **blocked**{.best} |
| | mod_cgid RCE | [owned]{.alert} | blocked | blocked | **blocked** |
| Redis 5.0.7 CVE-2022-0543 | Lua sandbox escape `io.popen("id")` | [owned]{.alert} | blocked | blocked | **blocked** |
| PostgreSQL 16.4 / 16.5 | `COPY … FROM PROGRAM 'id'` | [owned]{.alert} | blocked | blocked | **blocked** |

- seccomp alone cannot tell `/var/www/index.html` from `/etc/passwd`; Landlock in the serving phase can.
- Self-attack found **5 bypasses in SandSmith itself** (io_uring, Landlock injection race, hijacked master …), all fixed with regression tests in CI.

[Public exploits, v0.8.6 (bench/cve.py, docs/security-tests.md)]{.faint}

# Is there a market?

## Market Size
### A $3B market growing ~21% a year; we target its runtime slice

<!-- _layout: img-left -->

::: a
![](figures/market.svg)
:::

::: b
<style scoped>table { font-size: 12.5px; }</style>

| | 2025 | 2031 | CAGR |
| :-- | --: | --: | --: |
| **TAM** container security [@mordor_cs] | $3.06B | $9.42B | 20.7% |
| **SAM** Kubernetes runtime security [@mordor_k8s] | $0.49B | $1.77B | 23.8% |
| **SOM** our 2031 target (assumption) | — | ~$18M | — |

**SOM, two ways (our estimate)**

- Top-down: 1% of 2031 SAM = $17.7M
- Bottom-up: 500 teams × $36k / year (≈ 3k nodes at $1 / node / month) = $18M

**Why now**

- 80% of organizations run Kubernetes in production [@cncf2024]
- No node-side profile needed for the runtime layer: may fit GKE Autopilot, which forbids custom profiles (untested)
:::

## Market Size
### Go-to-market: free CI gate first, runtime enforcement after

<!-- _layout: "a a" "b c" "d d" / 1fr 1fr -->

::: a
```dot {scale=0.95}
digraph G {
  rankdir=LR; nodesep=0.4; ranksep=0.6;
  node [shape=box, style="rounded,filled", fontname="Times New Roman", fontsize=15, margin="0.18,0.1", color="#9fb6d8"];
  edge [color="#666666", fontname="Times New Roman", fontsize=12];
  a [label="1. Open-source CLI\n+ GitHub Action\n(free)", fillcolor="#f2f6fc"];
  b [label="2. Runtime enforcement\nin staging, then prod\n(free, self-serve)", fillcolor="#e3efff"];
  c [label="3. Team / Enterprise\nfleet profile manager, SPO CRD export,\nSARIF, audit reports, support (paid)", fillcolor="#257de0", fontcolor="white", color="#257de0"];
  a -> b [label="trust: no prod risk"];
  b -> c [label="scale: many services"];
}
```
:::

::: b
**Moat**

- The benchmark: 18 apps, holdout, public attacks. Rivals must run the same suite to claim parity.
- Owning the PR check: once in the review flow, hard to replace.
:::

::: c
**If SPO / ARMO copy the idea**

- Interoperate: emit SPO `SeccompProfile` CRDs, become an add-on in their ecosystem.
- Keep doing the hard parts: JIT runtimes, coverage, arm64.
:::

::: d
> [!TIP] Pricing hypothesis (to validate)
> Team plan ≈ $1 / node / month; Enterprise by contract. Same assumption as the bottom-up SOM.
:::

# Can it actually be built and deployed?

## Feasibility
### Built only on mainline Linux primitives: no kernel module, no eBPF agent

<!-- _layout: two -->

::: a
<style scoped>table { font-size: 12.5px; }</style>

| Piece | Technology | Kernel |
| :-- | :-- | :-- |
| Recorder | ptrace + `PTRACE_GET_SYSCALL_INFO` | 5.3+ |
| Source attribution | DWARF CFI, Go pclntab | — |
| Runtime layer | seccomp user notification, `pidfd_getfd` | 5.8+ |
| Paths / ports | Landlock (injected per thread) | 5.13+ / 6.7+ |
| Verification | Z3 over the real BPF bytes | — |
| Delivery | one static Go binary, GitHub Action | — |

- Z3: all **36** runtime filters VERIFIED equivalent to the allowlist
- CI on every push: Go unit tests, Python bench tests, **bypass** job (attacks SandSmith itself)
:::

::: b
![](figures/throughput.svg)

[wrk, 4 threads × 64 connections, 5 min, v0.8.6 rules (docs/security-tests.md)]{.faint}
:::

## Feasibility
### It survives real test suites, and we know where it still breaks

<!-- _layout: img-left -->

::: a
![](figures/redis_suite.svg)
:::

::: b
**Works**

- Redis's own Tcl suite: 52 / 1,956 broken vs 354 (SPO), 375 (Kubescape)
- 14 / 18 apps: 0% broken in all three v0.8.1 rounds
- gunicorn, 5,727 worker respawns under load: 0 failures

**Limits, stated plainly**

- **Coverage**: a route the training never hit stays blocked (postgres `vacuum`, fastify `/file`)
- **JIT runtimes**: W^X cannot protect writable code, so it is relaxed there
- **amd64 only** for enforcement; pods must allow `ptrace` (already in the container layer)
- Programs that `execve` while serving (CGI) keep `execve`: only Landlock limits them
:::

# Does it work? (PoC)

## PoC
### Demo: the same exploit, before and after SandSmith

<!-- _layout: "a a" "b c" / 3fr 2fr -->

::: a
```dot {scale=0.9}
digraph G {
  rankdir=LR; nodesep=0.3; ranksep=0.35;
  node [shape=box, style="rounded,filled", fontname="Times New Roman", fontsize=15, margin="0.14,0.08", color="#9fb6d8", fillcolor="#f2f6fc"];
  edge [color="#666666"];
  s1 [label="① Unprotected\ncurl ../../etc/passwd → leaked\nbackdoor → runs id", fillcolor="#fdeaea", color="#ec4647"];
  s2 [label="② Adopt\nrecord (train.sh) → explain\n→ export two layers"];
  s3 [label="③ Protected (sandsmith run)\ntraversal → 403 (Landlock)\nbackdoor → fork: EPERM\n17/17 injected attacks blocked\nnormal requests → 200", fillcolor="#e6f4ea", color="#7bbf8a"];
  s4 [label="④ Upgrade v2\ndiff --phase runtime\n+socket +sendto, with line numbers", fillcolor="#fff4e5", color="#f2a600"];
  s1 -> s2 -> s3 -> s4;
}
```
:::

::: b
![h:290](figures/demo-protected.jpg)
:::

::: c
- Frame from the recorded demo (step ③): path traversal → **403**, backdoor → **fork: Operation not permitted**, all 17 injected attacks `errno=1` (EPERM), normal pages still served
- Every command really runs in two real terminals; no mock-ups
- Also on Kubernetes: k9s, `nginx-sandsmith` vs `nginx-unprotected`, attacks triggered with `Shift-Z`
- Reproduce: `demo/video/setup.sh`, then `record_video.py`
:::

<!-- Play the demo video here (about 3 minutes). -->

## PoC
### Code: modular, tested, reproducible from the README

<!-- _layout: two -->

::: a
```text {.no-lines}
cmd/sandsmith/      CLI: record explain export run diff recommend
internal/recorder/  ptrace recorder, launcher, Landlock injection
internal/profile/   two-layer export, diff, Z3-checked filter gen
bench/              18 targets, workloads, probes, CVE + load tests
probes/             5 standalone attack programs
tools/              verify_filter.py (Z3), action-review.sh
demo/               k9s demo + terminal video
action.yml          GitHub Action wrapping sandsmith diff
```
:::

::: b
```bash {.no-lines}
go build -o output/sandsmith ./cmd/sandsmith
sandsmith record --transition-syscall accept4 -- ./svc
sandsmith explain
sandsmith export --runtime-output runtime.json
sandsmith run --runtime-profile runtime.json \
  --transition-syscall accept4 -- ./svc
```

- `go test ./...` and `python3 -m unittest discover -s bench`
- Every number in this deck links to a doc and a reproduce command in the repo
:::

# Conclusion

## Summary
### Takeaways

<!-- _class: prose -->

1. **Problem**: one seccomp profile has to allow everything a service does at startup, for as long as it runs; seccomp cannot see file paths; upgrades widen privilege silently.
2. **Solution**: record once → a loose container layer plus a tight serving layer (seccomp + W^X + Landlock), applied at the moment the service starts serving, and a CI gate that names the source line.
3. **Evidence**: 18 apps, same run as SPO and Kubescape: **97.8%** of probes and **93.3%** of in-process attacks blocked (competitors 19–53%), **4.76%** features broken (theirs 11.9–15.9%), the only tool that stops CVE-2021-41773's file read.
4. **Market**: $0.49B Kubernetes runtime security slice growing ~24% a year, entered through a free CI check.
