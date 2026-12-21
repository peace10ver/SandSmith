# Formal Verification TODO

## P1 — Supervisor、Ptrace 與 Landlock 注入的並行安全性

現有 Z3 phase audit 在實際 Envoy profile 的 scalar syscall precondition 下找出兩種可行的抽象 schedule。後續需以 kernel integration test 確認 notification、ptrace stop、thread inheritance 和 phase transition 的實際交錯順序。

- [ ] 重現 transition 後、Landlock/fork filter 安裝完成前，另一 thread 透過 base BPF 直接 ALLOW 的 schedule。確認 path syscall 與非 CLONE_THREAD 的 clone 是否能取得未受限制的權限。
- [ ] 重現 worker 在 `phase()` 與 `hold()`/reply 間被暫停，confinement 完成後使用舊 initializing phase 的 schedule。檢查 seccomp notification ID validity、訊號中斷與 replay 行為。
- [ ] 將實際 notification queue、phase identity（PID/start time）、confinement generation 和 failure handling 納入 model checking；驗證 release 時的 phase 和 kernel confinement 一致。
- [ ] 驗證 thread/process 在 confinement 掃描期間建立、退出、tid/pid 重用及 ancestor 退出的交錯情境。確保 child 正確繼承已套用的 filter，且未受保護的 child 會完成 confinement。
- [ ] 驗證 Landlock 或 fork filter 注入失敗、ptrace attach/detach 失敗以及通知被中斷時，仍滿足安全性質；確認 failure 路徑不會提前放行 held calls。
- [ ] 驗證 exec lock、JIT 判斷及 allow-from call-chain 在多 worker 並行下的狀態一致性。
- [ ] 將確認的反例加入實際 kernel regression test，修正對應的 runtime protocol，更新 `verify_phase.py --audit` 的 model transition 與回歸測試。

## P2 — Availability evidence

- [ ] 規劃 recorder 的成功/失敗回傳值與安全相關 scalar arguments 的可選記錄，讓 Availability Verification 能使用實際成功呼叫的具體參數，縮小目前 trace-derived conditional domain。
- [ ] 對 SysPart 候選路徑建立可重現 held-out workload，以實際功能測試確認被擋 syscall 是否為必要需求。
