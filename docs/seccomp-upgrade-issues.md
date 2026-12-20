# 升級造成 seccomp 相容性問題的公開 issue 統計

調查日期 2026-12-20，涵蓋 2020-01-01 至 2026-12-20。目的為量化新版本程式、基礎映像或主機升級後，既有 seccomp filter 導致應用行為失敗的公開案例。

## 搜尋與篩選方法

在 GitHub REST Search Issues API 對每個 repo 分別執行兩個查詢，取 issue number 聯集：

```text
repo:OWNER/REPO is:issue seccomp "operation not permitted" created:2020-01-01..2026-12-20
repo:OWNER/REPO is:issue seccomp EPERM created:2020-01-01..2026-12-20
```

每次取得最多 100 筆，成功的查詢均未超過此數量且 `incomplete_results=false`。檢閱標題、內容與相關討論，納入有版本差異或更新情境，並提供 syscall errno、變更 seccomp 後恢復、或維護者確認 filter 與新版 syscall 不相容的報告。純 feature request、capability、檔案權限、filter 安裝錯誤和未確認的懷疑案例排除。另從搜尋引擎與交叉連結補充案例。

| repo | 去重後候選 issue | 納入案例（固定查詢） |
| --- | ---: | ---: |
| moby/moby | 74 | 5 |
| opencontainers/runc | 12 | 0 |
| containerd/containerd | 7 | 0 |
| docker-library/official-images | 1 | 1 |
| docker-library/mysql | 6 | 0 |
| docker-library/python | 3 | 1 |
| docker-library/postgres | 3 | 1 |
| nginx/docker-nginx | 2 | 1 |
| redis/docker-library-redis | 0 | 0 |
| **共計** | **108** | **9** |

Redis 官方映像使用 [redis/docker-library-redis](https://github.com/redis/docker-library-redis)，兩個查詢結果均為 0。交叉連結另找到 1 個可納入案例與數個疑似案例。

## 可納入的個案

「結案天數」由 issue 建立與關閉日期相減，作為處理時間的替代指標。部分 issue 由升級主機、替換 profile 或 rollback 解決；即使已關閉，也無法由此推斷每個受影響環境的修復時間。

| 公開 issue | 日期 | 受影響的升級情境 | syscall | 處置或證據 | 結案天數 |
| --- | --- | --- | --- | --- | ---: |
| [moby#40734](https://github.com/moby/moby/issues/40734) | 2020-03-25 | Ubuntu Focal armhf 更新 libc6，安裝套件時 tar 失敗 | time64 系列（具體呼叫未確認） | libseccomp 2.4.3 可恢復 | 未結案 |
| [moby#42680](https://github.com/moby/moby/issues/42680) | 2021-07-27 | Fedora Rawhide 新 glibc 建立執行緒失敗 | clone3 | strace 確認 EPERM；改回 ENOSYS 可 fallback | 3 |
| [python#637](https://github.com/docker-library/python/issues/637) | 2021-08-23 | Alpine armv7 新映像初始化時鐘失敗，舊 Alpine 正常 | time64 系列 | 作者確認更新 seccomp profile 後恢復 | 1 |
| [moby#42876](https://github.com/moby/moby/issues/42876) | 2021-09-24 | OpenSUSE Tumbleweed zypper 異常終止 | clone3 | strace 顯示 EPERM，連結 Docker 修正 PR | 32 |
| [moby#42963](https://github.com/moby/moby/issues/42963) | 2021-10-24 | Ubuntu 21.04 → 21.10，跨架構 QEMU 容器無法啟動 | clone3 相關（維護者連結修正） | 關閉 seccomp 或升級 Docker 20.10.10 可恢復 | 2 |
| [moby#43595](https://github.com/moby/moby/issues/43595) | 2022-05-13 | glibc 2.34+ / GLib 2.72+ 的 build 失敗 | close_range | 系統呼叫 EPERM 阻斷 fallback；libseccomp 版本相關 | 213 |
| [python#837](https://github.com/docker-library/python/issues/837)（補充搜尋） | 2023-06-15 | Python 基礎映像更新至 Debian Bookworm，APT 工作失敗 | 未確認 | 討論中確認 unconfined 可恢復；舊 Bullseye 可用 | 175 |
| [official-images#16829](https://github.com/docker-library/official-images/issues/16829) | 2024-05-23 | Alpine 3.20 解壓 tar 失敗，舊 host profile 缺少新 syscall | fchmodat2 | Docker 26.0.0／25.0.3／24.0.10／23.0.10 加入規則 | 未結案 |
| [postgres#1417](https://github.com/docker-library/postgres/issues/1417) | 2026-06-17 | Alpine 3.23/3.24 新映像初始化 PostgreSQL 失敗，3.22 正常 | 寫入檔案，確切 syscall 未確認 | 作者確認 unconfined 在 Docker 與 Jenkins 都可恢復 | 2 |
| [nginx#1059](https://github.com/nginx/docker-nginx/issues/1059) | 2026-07-20 | nginx 1.31.2-alpine → 1.31.3-alpine 啟動失敗 | pwritev2 | strace 顯示 EPERM，舊版 pwrite64 正常；維護者建議更新 host | 11 |

例如 MySQL [#862](https://github.com/docker-library/mysql/issues/862) 與 [#883](https://github.com/docker-library/mysql/issues/883) 都報告 8.0.29 升級後目錄無法存取，但討論只提出 seccomp 假說，未確認結果，排除。MySQL [#1058](https://github.com/docker-library/mysql/issues/1058) 及 Python [#917](https://github.com/docker-library/python/issues/917) 有升級 Docker 後恢復的回報，但未提供明確 syscall 拒絕證據，列為疑似案例。runc [#2151](https://github.com/opencontainers/runc/issues/2151) 及 Moby [#42871](https://github.com/moby/moby/issues/42871) 提供 EPERM/ENOSYS 的機制說明。

## 年度統計

| 年度 | 固定查詢納入 | 補充搜尋納入 | 共計公開 issue |
| --- | ---: | ---: | ---: |
| 2020 | 1 | 0 | 1 |
| 2021 | 4 | 0 | 4 |
| 2022 | 1 | 0 | 1 |
| 2023 | 0 | 1 | 1 |
| 2024 | 1 | 0 | 1 |
| 2025 | 0 | 0 | 0 |
| 2026（截至 12/20） | 2 | 0 | 2 |
| **合計** | **9** | **1** | **10** |

10 個公開報告分布於 6 個年度，8 個已關閉，結案時間中位數 7 天、範圍 1–213 天。三個 2021 年 Moby clone3 issue 涉及同一類根因，故 issue 個數不等同獨立漏洞或獨立事故數。

這是固定範圍能找到的公開案例下限；搜尋包含漏報與關鍵字偏差，不知道各 repo 執行多少次升級、多少組織遇到相同故障，也沒有客戶層級的分母。它能回答「每年找到多少公開案例」，目前無法估計單一企業一年會遇到幾次 seccomp 回歸。

對 SandSmith 的 CI 功能，clone3、close_range、fchmodat2 和 pwritev2 代表新版本引入或替換 syscall 的具體情境。以相同 workload 錄製升級前後的 trace，有機會在發佈前顯示這類新增 syscall。實際能否預先發現仍取決於錄製是否執行到對應路徑。
