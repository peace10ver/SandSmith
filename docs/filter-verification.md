# Formal verification

SandSmith 的 Z3 驗證涵蓋 amd64 runtime cBPF、seccomp stack、runtime policy refinement、Landlock 規則及 supervisor 的抽象 phase model。每個 solver query 都尋找違反指定性質的反例。UNSAT 代表在該模型及假設下不存在反例，SAT 會輸出 witness，UNKNOWN 視為驗證失敗。

## 模組

| 檔案 | 職責 |
| --- | --- |
| `tools/formal/seccomp.py` | 符號化 `seccomp_data`、cBPF interpreter、kernel action precedence |
| `tools/formal/generator.py` | 呼叫實際 Go filter generator |
| `tools/formal/policy.py` | 從原始 JSON 建立獨立 runtime/OCI specification，以及 supervisor scalar decision model |
| `tools/formal/proof.py` | Solver 假設檢查、反例、permission set difference |
| `tools/formal/filter.py` | BPF translation validation |
| `tools/formal/stack.py` | Compositional verification |
| `tools/formal/refinement.py` | Runtime scalar permission inclusion |
| `tools/formal/capability.py` | Landlock TCP port、lexical path rule inclusion |
| `tools/formal/phase.py` | Phase inheritance、inductive invariant、bounded model checking |
| `tools/formal/requirements.py` | 從 trace、SysPart 清單及 explicit workload contract 取得需求 |
| `tools/formal/availability.py` | 驗證需求與有效 sandbox policy 的誤擋反例 |

## 執行

需要 `go.mod` 指定的 Go 版本與 Python 3。Go generator 透過 launcher 共用的 `ReadRuntime` 與 `BuildRuntimeFilters` 取得實際 BPF bytes，Z3 specification 獨立讀取原始 JSON。

```bash
python3 -m venv output/_toolchain/z3-venv
output/_toolchain/z3-venv/bin/pip install -r tools/formal/requirements.txt
go build -o output/filter-bpf ./tools/filter-bpf
```

以下範例假設已有 paired runtime/container profile。省略 `--bpf-tool` 時會透過 `go run` 編譯 generator。

### 1. Translation validation

```bash
output/_toolchain/z3-venv/bin/python tools/verify_filter.py \
  output/bench-layers-v3/redis/5.0.7/runtime.json \
  --bpf-tool output/filter-bpf --transition-syscall accept \
  --allow-from-clone
```

對所有 32-bit syscall number、audit architecture、64-bit instruction pointer 與六個 64-bit arguments 驗證完整 BPF return action。涵蓋：

- runtime JSON 與 Go parser 產生的 allowlist 一致。
- 非 x86-64 architecture 回 KILL_PROCESS，`clone3` 回 ENOSYS。
- `ioctl(FIONREAD)`、`mmap`/`mprotect(PROT_EXEC)`、clone flags、socket family/type/protocol、exec 與 transition syscall 的通知行為。
- fork filter 僅針對缺少 CLONE_THREAD 的 clone 回 EPERM。
- 以 Go `decide()` 的 scalar decision model 檢查 parser metadata 與獨立 policy predicate 的一致性。

Socket type 取低四個 bit，inet 預設 TCP/UDP protocol 接受 0 與對應編號。舊版只有 family 或 type 的 profile 也能驗證。Landlock 路徑規則啟用時，specification 含 launcher 所加的 path syscall。驗證器支援目前 generator 使用的 LD、JEQ、JSET、JA、AND、RET，遇到未知指令或超出 BPF instruction limit 會失敗。

### 2. Compositional verification

```bash
output/_toolchain/z3-venv/bin/python tools/verify_stack.py \
  --bpf-tool output/filter-bpf output/bench-layers-v3/redis/5.0.7

# 移除 outer profile 一個必要 syscall，確認 solver 能找出反例。
output/_toolchain/z3-venv/bin/python tools/verify_stack.py \
  --bpf-tool output/filter-bpf --self-test output/bench-layers-v3/redis/5.0.7
```

依照 seccomp action precedence 合成 outer OCI、runtime cBPF、fork filter，再加入 supervisor 的 scalar decision。從 `bench/targets.json` 讀取每個 target 的 transition syscall 和 allow-from 設定，可用 `--targets` 指定其他設定。驗證 serving policy 等價、outer denial 無法被內層覆寫、fork/clone3/foreign architecture/x32，以及 caller/JIT 例外的權限邊界。

OCI 層使用 JSON 比較運算的 64-bit 語意，foreign architecture、x32 及 denial errno 採符號化 deny action。此模型涵蓋 SandSmith 產生的單一 amd64 default-deny profile，遇到未知 syscall 或未支援的規則即拒絕驗證。實際 libseccomp 編譯的 outer bytecode 仍需進一步驗證。

### 3. Policy refinement

```bash
output/_toolchain/z3-venv/bin/python tools/verify_refinement.py \
  --base baseline-runtime.json --head updated-runtime.json \
  --bpf-tool output/filter-bpf --include-landlock
```

先對兩份 profile 驗證 translation equivalence，再查詢 `Allowed(head) ∧ ¬Allowed(base)` 與反方向的集合差異。預設以 Markdown 輸出每個方向一個 witness，可用 `--format json` 輸出機器可讀結果。若參數權限擴張，即使 syscall 名稱集合相同，仍會以狀態 1 結束。例如只允許 TCP 的 socket rule 改為允許任意 protocol 時，solver 會提供一組新增的 socket arguments。

加上 `--include-landlock` 時，同時比較 TCP bind/connect port 與 path read/write rule 的權限集合；任一層新增權限即視為該層的擴張。Path model 使用穩定 canonical directory 的 subtree 語意；兩個 subtree 聯集的差集若非空，至少有一個 allowed subtree 的根可以當 witness，因此只需檢查兩個 profile 的 rule roots（以及 `/`）。實際 symlink、mount、inode、文件類型、已開啟的 descriptor、kernel ABI 與 supervisor 的動態 exec lock 需要額外模型。`--report-only` 允許已審核的擴張，UNKNOWN 和 translation validation failure 仍會失敗。

預設的 scalar refinement 限於 serving-phase syscall 判斷（無 JIT 或 allow-from 例外）；Landlock 的 rule inclusion 為獨立的 policy-level capability 比較。PR 的 watchdog syscall review 自動 export base/head runtime profiles，將 scalar 差異附至 job summary，並沿用 `syscall-change-approved` label 處理已審核的擴張。

### 4. Temporal verification

```bash
output/_toolchain/z3-venv/bin/python tools/verify_phase.py

output/_toolchain/z3-venv/bin/python tools/verify_phase.py --audit --bound 8 \
  --runtime-profile output/bench-layers-v3/redis/5.0.7/runtime.json \
  --container-profile output/bench-layers-v3/redis/5.0.7/container.json \
  --transition-syscall accept --allow-from-clone --bpf-tool output/filter-bpf
```

`verify_phase.py` 對每次 phase 更新驗證 PID/start-time identity、nearest matching ancestor、orphan fallback，並以 induction 檢查具有兩個 thread 的抽象 confinement protocol。模型中 successful completion 需要每個 thread 已安裝 confinement；failure 抽象為終止事件。Phase 的 `CONFINING` 對應 Go supervisor 已標記 runtime、`held` 尚存在的區間。

`--audit` 額外用 bounded model checking 尋找較強時序性質的反例，預設最多 8 個事件，SAT 時回傳狀態 1。指定 profile 可用實際 BPF 及 OCI model 確認 counterexample 所需的 syscall action。

目前模型找到兩個可能的 interleaving：

| 性質 | 最短 schedule | 模型假設 |
| --- | --- | --- |
| Confinement 完成前沒有未受限的 direct call | TRIGGER → DIRECT | 另一 thread 尚未安裝 Landlock/fork filter，base BPF 直接 ALLOW |
| Serving phase 的通知使用最新 phase | OBSERVE → TRIGGER → INSTALL_FIRST → INSTALL_SECOND → COMPLETE → REPLY | notification 保持有效，且 worker 在 phase() 與 hold()/reply 間被暫停 |

以 Envoy 1.31.0 的 paired profile 驗證，兩個 audit precondition 均可滿足，例如 clone 與 setsid。反例是模型中的可行 schedule，實際 syscall 執行仍取決於 kernel、ptrace interruption 與 notification validity；尚未透過 kernel integration test 重現。這些時序風險需要另外檢查及修正。預設 CI 驗證 inductive properties 及反例搜尋器的回歸行為，`--audit` 提供更強性質的獨立檢查。

### 5. Availability verification

```bash
output/_toolchain/z3-venv/bin/python tools/verify_availability.py \
  --runtime-profile output/bench-layers-v3/redis/5.0.7/runtime.json \
  --container-profile output/bench-layers-v3/redis/5.0.7/container.json \
  --trace held-out-trace.json --static-syscalls redis.txt \
  --target redis --bpf-tool output/filter-bpf
```

使用與 stack verification 共用的 `EffectiveStack` 模型，直接執行 Go generator 的 BPF bytecode，合成 OCI、runtime 與 fork filter，再加入 phase、allow-from 與 JIT scalar decision。`--target` 讀取 benchmark 的 transition 和 allow-from；自訂執行方式可用 `--transition-syscall` 與重複的 `--allow-from FUNC=SYSCALL,...`。

對每個獨立需求查詢 `Required ∧ ¬Allowed` 與 `Required ∧ Allowed`，以區分：

| Status | 意義 |
| --- | --- |
| `allowed` | 所有符合需求 domain 的輸入均被放行 |
| `blocked` | 所有符合 domain 的輸入都被拒絕 |
| `conditional` | domain 中存在允許及拒絕的輸入 |
| `fallback` | trace/static 的 clone3 嘗試一律回 ENOSYS，符合已知 fallback 行為 |
| `unknown` / `invalid` | solver 無法判定或需求 domain 為空 |

反例包含 syscall、64-bit arguments、effective phase、各層 seccomp action、可能造成拒絕的 OCI/runtime BPF/fork/supervisor（OCI errno 為模型的自由變數），並附 trace 中代表性的 recorded stack。TCP bind/connect port 和 path read/write 另以 Landlock policy-level capability model 驗證。

支援三種可同時提供的需求來源：

- `--trace` 讀 raw/explained JSON，依 init/runtime syscall 建立需求並使用已記錄的 socket kind、TCP port、path metadata。尚未執行的路徑仍需其他證據。現有 trace 在 syscall entry 記錄，缺少每次呼叫的完整 arguments、return value、live caller/JIT verdict。未紀錄的欄位採符號化 domain，因而 `conditional` 是誤擋候選；`blocked` 代表已觀察到的 syscall 嘗試在模型內無法通過，是否影響功能仍需確認。Socket 預設 protocol 的不同表示合併為同一個 kind 的可能輸入。
- `--static-syscalls` 使用每行一個 syscall 的 SysPart 輸出，或既有 `{"names": [...]}` JSON，列為待確認的可達路徑候選，可用 `--static-phase init` 變更 phase。
- `--requirements` 使用應用程式開發者確認的 workload JSON contract，可指定 OCI argument comparison（索引、operation、value、valueTwo）、phase、已通過 allow-from 驗證的 caller 與 JIT process flag，以及確切 TCP port 或 path。例如：

```json
{
  "syscalls": [
    {"name": "socket", "phase": "runtime", "args": [
      {"index": 0, "op": "SCMP_CMP_EQ", "value": 2},
      {"index": 1, "op": "SCMP_CMP_MASKED_EQ", "value": 15, "valueTwo": 1},
      {"index": 2, "op": "SCMP_CMP_EQ", "value": 6}
    ]},
    {"name": "clone", "phase": "runtime", "caller": "rdbSaveBackground", "args": [
      {"index": 0, "op": "SCMP_CMP_MASKED_EQ", "value": 65536, "valueTwo": 0}
    ]}
  ],
  "tcp": [{"direction": "connect", "port": 6379}],
  "paths": [{"right": "write", "path": "/data/dump.rdb"}]
}
```

預設只要 explicit contract 有 blocked 或 conditional、或 trace 有 blocked，就以狀態 1 結束。Static 與 conditional trace 候選供 review；`--strict` 也會將這些候選視為失敗。`--report-only` 允許產生含候選的報告，unknown/invalid 仍失敗。`--format json --output report.json` 可供 CI 或其他工具讀取完整 evidence 和 witness。TCP `*_any` metadata 表示動態 port，domain 採全部 16-bit port，因 trace 沒有原本的 ephemeral range；write path metadata 包含初始化寫入，且 port metadata 可能包含非 TCP 呼叫，這些額外候選需要 workload review。Path model 假設 canonical directory 與穩定檔案系統。Exec lock、planted-code 判斷、pointer 指向資料及並行 confinement 的行為仍需其他模型和測試。上述 verifier 證明 sandbox policy 是否放行指定需求，應用程式是否真正成功仍由 workload/held-out tests 確認。PR review 會使用 head policy 驗證 base/head watchdog traces，將候選附到 job summary。

#### 實際 benchmark traces 與 SysPart 結果

2026-12-21 使用先前保存的 36 組 profile，擷取同版本及相鄰版本的 workload recording 各 36 組。另讀取 8 組既有 SysPart JSON 清單。Profile 與 trace 快照位於 `output/formal-inputs` 及 `output/formal-availability-traces`。

| 需求來源 | Profiles | Allowed | Blocked | Conditional | Fallback |
| --- | ---: | ---: | ---: | ---: | ---: |
| 對應版本錄製 | 36 | 3,355 | 6 | 37 | 22 |
| 相鄰版本錄製 | 36 | 3,303 | 57 | 38 | 22 |
| SysPart runtime 候選 | 8 | 446 | 194 | 29 | 2 |

以上統計單位為需求項目（依 phase、syscall/socket kind、port、path 彙整），應透過 workload tests 確認功能是否受影響。MariaDB 10.11.7/10.11.8 的 blocked 項目是 OCI 層刻意禁止的 `io_uring_setup` 與 `io_uring_enter`。跨版本使用 Caddy 2.8.4 profile 驗證 2.9.1 trace 時，額外找到 runtime 的 `fchmod` 被 OCI 拒絕；代表性 call chain 包含 `certmagic/internal/atomicfile.newFile` 與 `FileStorage.Store`。這提供了可進一步重現的憑證儲存功能回歸候選。RabbitMQ 的跨版本檢查另外發現 49 個 Erlang 版本相關的讀取目錄規則，以及 1 個初始化的 `rt_sigsuspend` 需求被擋。這些結果仍需透過實際 workload 確認功能影響。

詳細報告：`output/formal-availability-benchmark.json`、`output/formal-availability-static.json`、`output/formal-availability-caddy.md`。

並行安全性和更精確的 availability trace evidence 工作見 [Formal Verification TODO](formal-verification-todo.md)。

### CI 與回歸測試

```bash
PYTHONPATH=tools SANDSMITH_BPF_TOOL=output/filter-bpf \
  output/_toolchain/z3-venv/bin/python -m unittest discover -s tools/formal -p 'test_*.py'
```

CI 自動編譯實際 Go generator，驗證舊版 socket profile、protocol normalization、超過 255 指令的 socket guard、BPF bytes 與 metadata mutation、outer denial、policy widening、Landlock rule inclusion、temporal model 與 availability regression。2026-12-21 使用共用 `BuildRuntimeFilters` 重新驗證 12 組 v0.8.7 和 24 組 v0.8.6 profiles，36 組全部通過 translation validation 和 stack verification。驗證紀錄位於 `output/formal-benchmark-final.log`。

Formal verification 的信任基礎包含 syscall table、symbolic cBPF evaluator、Linux seccomp precedence 與 Go scalar decision 的模型。Kernel 實際執行、通知和 ptrace 的並行行為、pointer 參數與呼叫鏈及 Landlock 安裝需要 integration test 與進一步 model refinement。

## 既有驗證紀錄

2026-12-20 以 `output/bench-layers-v3/` 十個 runtime profile 驗證兩種模式，20 次皆通過全部 20 個性質。將 `execve` 加入 Redis 5.0.7 的 runtime profile 進行反例測試，Z3 找到 syscall 59 的反例，工具以狀態 1 結束。詳細輸出位於 `output/filter-verification/`。

2026-12-21 加入 socket type、protocol 後（v0.8.7）：etcd 3.5.14 只有 family 的舊 profile、只加 type 的版本、加上 type 與 protocol 的版本，三種都通過。反例測試：filter 不檢查 type 卻宣稱只放行 TCP 時，Z3 找到 `socket(AF_INET, 0, …)`；不檢查 protocol 時找到 protocol 4（IPPROTO_IPIP）。

2026-12-20 加入 FIONREAD 規則後，以 `output/bench-layers-v4/` 十個 runtime profile 重新驗證兩種模式，20 次皆通過。

2026-12-20 加入 socket family 後，`output/bench-validation-layers-v3/` 的 gunicorn（AF_UNIX）、haproxy（AF_INET）四個 profile 兩種模式皆通過，family 性質為 UNSAT。加入 Landlock 路徑型 syscall 後，`output/bench-validation-layers-v5/` 的八個 runtime profile 兩種模式 16 次皆通過（其中 haproxy、etcd 限制 AF_INET）。

2026-12-20 改成 seccomp user notification 後（拒絕改由 launcher 回覆，`--trace-rest` 模式移除），以 `output/bench-layers-v3/` 的 redis runtime profile 加 `--transition-syscall accept4` 驗證，全部性質通過。以上更早的紀錄是 EPERM／TRACE 版本的 filter。
