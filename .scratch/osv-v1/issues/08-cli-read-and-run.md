# CLI：Secret Reference 與 run

Status: resolved
Blocked by: 07

`read op://vault/item/field` 與 `run -- <cmd>` 注入環境變數。

驗收：引用解析規則有測試，找不到或不明確時回報錯誤。

## Answer

已完成：`reference.rs`（解析）、`resolve.rs`（解析成值）、`osv read` 與 `osv run`。單元測試 35 項、`cargo clippy --all-targets` 無警告，`dev/e2e.sh` 全過。

Secret Reference
- 格式 `op://<vault>/<item>/<field>` 或 `op://<vault>/<item>/<section>/<field>`；各段可用百分比編碼（`%20`、`%2F`、UTF-8）。空段、段數不對、其他 scheme、錯誤的編碼、非 UTF-8 一律拒絕。
- Vault 與 Item 以 ID、其次名稱（精確，再不分大小寫）比對；多個符合時列出 ID 要求改用 ID，不會猜。
- 欄位以（section, label）精確比對。找不到時錯誤訊息列出可用的標籤，但絕不含任何值（有測試）。
- 一次執行中重複使用已解密的 Vault 與 Item 清單，多個引用不會重複取回。

`osv read <ref> [-n]`：輸出值到標準輸出。

`osv run [--env-file F]... -- <指令>`
- 掃描環境變數，值為 Secret Reference 的就換成實際的值；`--env-file` 支援 `NAME=值`、`export`、註解、單雙引號，檔中的變數覆蓋繼承的環境。
- 以 `exec` 取代本行程，訊號與結束碼完全由子行程決定（測試確認結束碼 7 原樣傳回）。
- 任何引用解析失敗，或在鎖定狀態下需要解析引用，都會在執行指令之前中止（測試確認指令沒有被執行）。沒有引用時鎖定狀態下也能執行。
- 子行程環境中移除 `OSV_TOKEN` 與 `BAO_TOKEN`。

限制
- 只替換「整個值就是引用」的環境變數，不處理嵌在字串中間的引用（例如 `postgres://u:op://...@host`）。
- 沒有 `op run` 的輸出遮蔽（把子行程輸出中的機密換成 `<concealed>`）。
- 沒有 `?attribute=` 之類的引用查詢參數。
- 值是以環境變數傳給子行程，同一使用者的其他行程可從 `/proc/<pid>/environ` 讀到；這是 `op run` 與所有環境變數注入方式共有的限制。
