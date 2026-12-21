# Runtime BPF 形式驗證

`tools/verify_filter.py` 使用 Z3 檢查 launcher 實際安裝的 amd64 classic BPF 指令。`tools/filter-bpf` 讀取 exporter 的 `runtime.json`，使用同一個 `ReadRuntime` 解析規則，再呼叫與 `sandsmith run` 共用的 filter generator，輸出指令位元組及 syscall 編號。

## 執行

需要 Go 1.23 以上及 Python 的 `z3-solver`。

```bash
python3 -m venv output/_toolchain/z3-venv
output/_toolchain/z3-venv/bin/pip install z3-solver
go build -o output/filter-bpf ./tools/filter-bpf

output/_toolchain/z3-venv/bin/python tools/verify_filter.py \
  output/bench-layers-v3/redis/5.0.7/runtime.json --bpf-tool output/filter-bpf

# 加上 run 使用的切換 syscall（它一律送通知）
output/_toolchain/z3-venv/bin/python tools/verify_filter.py \
  output/bench-layers-v3/redis/5.0.7/runtime.json --bpf-tool output/filter-bpf --transition-syscall accept4
```

也可以省略 `--bpf-tool`，工具會透過 Go 執行 filter generator。驗證任何一項出現反例或 Z3 無法判定時，以非零狀態結束。

## 驗證範圍

Z3 將 syscall number、audit architecture、instruction pointer 及六個 64-bit arguments 視為符號輸入，依 BPF 的 load、conditional jump 和 return 指令求出精確的 return action。每個性質都查詢其否定是否可滿足。UNSAT 表示在模型內不存在反例；SAT 則列出反例。

filter 只有兩種結果：直接放行（ALLOW），或交給 launcher（`SECCOMP_RET_USER_NOTIF`，下稱 NOTIFY）。launcher 依程序 phase 決定，初始化中的程序一律放行，serving 程序才拒絕；這部分在 Go 測試（`TestSupervisorDecide` 和各 fixture），不在 Z3 模型內。

- 完整 runtime 白名單語意等價，包括所有 32-bit syscall 編號及參數。
- 非 x86-64 audit architecture 回 KILL_PROCESS。
- `clone3` 回 ENOSYS。
- `ioctl` 只有 cmd（低 32 位元）等於 FIONREAD 時直接放行；ioctl 不在白名單時，其他 cmd 一律 NOTIFY。
- `mmap`、`mprotect` 帶 PROT_EXEC 不能直接通過（NOTIFY；launcher 對 serving 程序一律拒絕）。
- `clone` 缺少 CLONE_THREAD（建立新程序）：預設情況下基底 filter 直接放行，初始化中的程序 fork 時就不必等 launcher（等待中收到 signal 會讓 fork 回 EINTR）；程序開始服務時，launcher 在注入 Landlock 的同時注入 fork filter，Z3 證明它對缺少 CLONE_THREAD 的 clone 一律回 EPERM，其他一律交給下層。有 `--allow-from` 函式列出 clone 時（Redis 的 BGSAVE），launcher 要看呼叫鏈，改回「不能直接通過」（`--allow-from-clone`）。
- `execve`、`execveat` 與切換 syscall 即使在白名單內也一律 NOTIFY：launcher 要看到每個程序跨過切換點，helper 的 exec 也要等 launcher 拿到 listener。
- runtime profile 限制 socket 種類時，(family, type, protocol) 不符合任何錄到的種類的 `socket` 不能直接通過；這時 socket 從下一項的危險清單移出，改由這條性質檢查。type 取第二個參數的低 4 位元（BPF 的 `ALU AND`，v0.8.7 起直譯器支援）；inet 預設 protocol 的 0 與 6／17 都算。
- 有 Landlock 路徑規則的 profile，`tools/filter-bpf` 會和 launcher 一樣加入 `recorder.LandlockPathCalls`，驗證的是實際安裝的白名單；路徑本身由 Landlock 判斷，不在 Z3 模型內。
- 14 個危險 syscall（execve、execveat、memfd_create、socket、connect、ptrace、process_vm_readv、mount、unshare、setns、bpf、keyctl、io_uring_setup、setuid）不在白名單時一律 NOTIFY。

2026-12-20 以 `output/bench-layers-v3/` 十個 runtime profile 驗證兩種模式，20 次皆通過全部 20 個性質。將 `execve` 加入 Redis 5.0.7 的 runtime profile 進行反例測試，Z3 找到 syscall 59 的反例，工具以狀態 1 結束。詳細輸出位於 `output/filter-verification/`。

驗證涵蓋實際的 runtime BPF 指令及其 return action。NOTIFY 之後 launcher 的 phase 與呼叫鏈判斷、kernel BPF 驗證器、外層 OCI filter、路徑與資料權限，需由其他測試或分析處理。尤其 `--allow-from` 的最終放行結果取決於 launcher 的呼叫堆疊與函式清單。

2026-12-21 加入 socket type、protocol 後（v0.8.7）：etcd 3.5.14 只有 family 的舊 profile、只加 type 的版本、加上 type 與 protocol 的版本，三種都通過。反例測試：filter 不檢查 type 卻宣稱只放行 TCP 時，Z3 找到 `socket(AF_INET, 0, …)`；不檢查 protocol 時找到 protocol 4（IPPROTO_IPIP）。

2026-12-20 加入 FIONREAD 規則後，以 `output/bench-layers-v4/` 十個 runtime profile 重新驗證兩種模式，20 次皆通過。

2026-12-20 加入 socket family 後，`output/bench-validation-layers-v3/` 的 gunicorn（AF_UNIX）、haproxy（AF_INET）四個 profile 兩種模式皆通過，family 性質為 UNSAT。加入 Landlock 路徑型 syscall 後，`output/bench-validation-layers-v5/` 的八個 runtime profile 兩種模式 16 次皆通過（其中 haproxy、etcd 限制 AF_INET）。

2026-12-20 改成 seccomp user notification 後（拒絕改由 launcher 回覆，`--trace-rest` 模式移除），以 `output/bench-layers-v3/` 的 redis runtime profile 加 `--transition-syscall accept4` 驗證，全部性質通過。以上更早的紀錄是 EPERM／TRACE 版本的 filter。
