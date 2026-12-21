# Formal verification

SandSmith 使用 Z3 搜尋違反指定性質的反例。UNSAT 代表在模型與假設內無反例，SAT 提供 witness，UNKNOWN 視為失敗。主要程式位於 [tools/formal](../tools/formal/)。

實驗紀錄在本機的 `output/integrated-check/` 與 `output/formal-verification/`，clone 不含這些檔案。

## 建置與執行

```bash
python3 -m venv output/_toolchain/z3-venv
output/_toolchain/z3-venv/bin/pip install -r tools/formal/requirements.txt
export PATH="$PWD/output/_toolchain/z3-venv/bin:$PWD/output/_toolchain/go/bin:$PATH"
go build -o output/filter-bpf ./tools/filter-bpf
PYTHONPATH=tools python -m unittest discover -s tools/formal -p 'test_*.py'
```

以下範例假設 `layers/` 內有配對的 `container.json` 與 `runtime.json`。省略 `--bpf-tool` 時使用 go run。

## Filter 與 policy refinement

```bash
python tools/verify_filter.py layers/runtime.json --bpf-tool output/filter-bpf \
  --transition-syscall accept4
python tools/verify_stack.py --bpf-tool output/filter-bpf layers/
python tools/verify_stack.py --bpf-tool output/filter-bpf --self-test layers/
python tools/verify_refinement.py --base baseline-runtime.json --head updated-runtime.json \
  --bpf-tool output/filter-bpf --include-landlock
```

| 檢查 | 性質與範圍 |
| --- | --- |
| Translation validation | 比較 Go generator 實際產生的 cBPF bytes 與獨立的 JSON specification，涵蓋所有 32-bit syscall number、architecture、64-bit IP、六個 64-bit arguments，含 clone3 ENOSYS、foreign ABI 及參數規則 |
| Stack verification | 合成 OCI、base、fork filter，檢查 kernel action precedence、outer denial、supervisor scalar decision、caller/JIT 例外 |
| Policy refinement | 比較 head/base 的 serving 權限集合，含 socket 參數與隱含的 Landlock path syscall；參數擴張亦提供 witness |
| Landlock inclusion | `--include-landlock` 比較 TCP port 與服務期 canonical path read/write 子樹集合 |

- Stack 依 `bench/targets.json` 讀取各目標選項；`--self-test` 移除一個外層 syscall，確認能找出反例。
- Redis 等有 fork 呼叫例外的目標，`verify_filter.py` 需加 `--allow-from-clone`。
- Refinement 發現新增權限時結束碼為 1；`--report-only` 只報告。

模型的假設與未涵蓋範圍：

- 信任 syscall table、cBPF interpreter 及 kernel 的 seccomp precedence。
- OCI 以 JSON 語意比較，未驗證 libseccomp 實際產生的 outer bytecode。
- Landlock 比較假設 canonical paths 穩定；動態 init/exec lock、inode、symlink、mount、已開啟 fd 與 pointer 內容仍需其他模型。

以 36 組 v0.8.6／v0.8.7 profiles 驗證，translation 與 stack 各 36/36 通過。

## Phase 與 concurrency verification

```bash
python tools/verify_phase.py
python tools/verify_phase.py --audit --bound 8 --runtime-profile layers/runtime.json \
  --container-profile layers/container.json --transition-syscall accept4
python tools/verify_concurrency.py --mode both --bound 16 --check-expectations \
  --output output/concurrency.md
python tools/reproduce_concurrency.py --sandsmith output/sandsmith --operation all
```

Phase model 檢查 PID/start-time identity、祖先 phase 繼承、orphan fallback 與兩個 thread 的 confinement invariant。`--audit` 另查時序性質，找到兩個可能的 schedule：

- 另一 thread 在 transition 後、注入完成前執行 direct ALLOW syscall。
- notification worker 使用過期的 initializing phase 回覆。

Concurrency verifier 涵蓋六個模型：

| 模型 | 主要反例類型 |
| --- | --- |
| notifications | stale phase、confinement／failure 期間提前 CONTINUE |
| confinement | 未保護 thread、TID 重用、detach 失敗、direct call |
| inheritance | 子程序或 orphan 繼承 runtime phase 卻未繼承 filter |
| identity | 舊 worker 解開新 generation 的 hold；注入 TID 重用 |
| exceptions | exec lock 完成之前允許 exec、JIT cache 或 caller evidence 失效 |
| ptrace | 注入或 register restore 失敗後 resume |

bound 16 的 implementation 與 reference 檢查合計 20 個 SAT、38 個 UNSAT。reference 是候選 protocol，部分性質仍有反例。CI 的 `--check-expectations` 只核對結果與預期一致，SAT 項目仍需修正與重現。

Kernel probe 已重現注入窗內的 path open 與 fork：每種操作 3 輪、每輪 16 次，全部成功進入 kernel；注入完成後 control call 被拒。過期 notification 的 phase/hold/decide 順序另有 Go audit 測試，完整的 kernel notification race 尚待確認。

優先工作：原子化 phase/barrier、正確驗證 process/thread generation、失敗時停止放行、確保 exec lock 安裝及 child inheritance。

`reproduce_concurrency.py` 重現成功時以非零結束碼回報。`verify_concurrency.py` 可用 `--replay` 重播 `--format json` 報告中的抽象 schedule。

## Availability verification

```bash
python tools/verify_availability.py --runtime-profile layers/runtime.json \
  --container-profile layers/container.json --trace held-out-trace.json \
  --static-syscalls redis.txt --target redis --bpf-tool output/filter-bpf \
  --format json --output output/availability.json
python tools/reproduce_availability.py --report output/availability.json \
  --profile-dir layers --output-dir output/repro --run --sandsmith output/sandsmith
```

以 OCI、runtime、fork、supervisor 的合成模型，查詢 workload 的需求是否被放行。需求來源有三種：

- **Trace**（`--trace`）：一般 trace 只有 syscall entry 嘗試，參數以符號化 domain 補足。以 `--scalar-evidence` 錄製的 trace 有 guard 純量與成功/errno，能區分 observed-success 與 failed-attempt。
- **Static**（`--static-syscalls`）：每行一個 syscall，或含 names 的 JSON；為可達路徑候選，預設 runtime。
- **Contract**（`--requirements`）：明確的 syscall phase、OCI 參數比較、caller/JIT 條件、TCP port 與 path，例如：

```json
{
  "syscalls": [
    {"name": "socket", "phase": "runtime", "args": [
      {"index": 0, "op": "SCMP_CMP_EQ", "value": 2},
      {"index": 1, "op": "SCMP_CMP_MASKED_EQ", "value": 15, "valueTwo": 1},
      {"index": 2, "op": "SCMP_CMP_EQ", "value": 6}
    ]}
  ],
  "tcp": [{"direction": "connect", "port": 6379}],
  "paths": [{"right": "write", "path": "/data/dump.rdb"}]
}
```

結果分為 allowed（domain 全部放行）、blocked（全部拒絕）、conditional（部分拒絕）、fallback（clone3 對嘗試類證據回 ENOSYS）、unknown/invalid。

- 預設在 trace/observed-success 為 blocked，或 contract 為 blocked/conditional 時失敗。
- `--strict` 加入其餘候選；`--report-only` 僅報告，但 unknown/invalid 仍失敗。

重現工具將可表達的 witness 生成 C probe，對照 unconfined、OCI 與 runtime stack；應用功能仍需 workload 驗證。

### 已有實驗結果

需求依 phase、syscall/socket kind、port、path 彙整：

| 需求來源 | Profiles | Allowed | Blocked | Conditional | Fallback |
| --- | ---: | ---: | ---: | ---: | ---: |
| 對應版本錄製 | 36 | 3,355 | 6 | 37 | 22 |
| 相鄰版本錄製 | 36 | 3,303 | 57 | 38 | 22 |
| SysPart runtime 候選 | 8 | 446 | 194 | 29 | 2 |

- MariaDB 的 io_uring 由 OCI 刻意拒絕。
- 跨版本的 Caddy fchmod 及 RabbitMQ Erlang 讀取路徑是待確認的功能回歸候選。
- 實際 probe 重現 6 個 OCI denial 及 49 個 runtime path denial，8 個 OCI inconclusive；75 個候選未選取。

## CI

- [CI](../.github/workflows/ci.yml)：Go、bench、formal tests、phase 及 concurrency model。
- [Syscall review](../.github/workflows/syscall-review.yml)：比較 base/head watchdog trace、runtime scalar refinement 及候選 availability。新增權限需加 `syscall-change-approved` label 核准，報告仍列在 job summary。
