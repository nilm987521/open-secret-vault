# CLI：Vault 與 Item 指令

Status: resolved
Blocked by: 04, 06

`vault list/create`、`item get/create/edit/delete`，包含 Item Key 包裝、版本衝突時取回最新版再處理、列表與搜尋在本地解密後進行。

驗收：兩個終端同時修改同一 Item，後寫者得到明確的衝突處理。

## Answer

已完成。新增 `vault.rs`、`item.rs`、`session.rs`，擴充 `api.rs`，並在 `main.rs` 加入指令。`cargo test` 全過（單元 30、agent 整合 11），`cargo clippy --all-targets` 無警告。

指令
- `osv vault list`、`osv vault create <名稱>`（同名拒絕）。
- `osv item list <vault>`、`item get`（`--version`、`--field`、`--reveal`）、`item create`、`item edit`、`item delete --yes`。Vault 與 Item 可用名稱（精確、其次不分大小寫）或 ID 指定；多個符合時列出 ID 要求改用 ID。
- 欄位語法 `[類型:]名稱=值`，類型為 text、concealed、url、otp。concealed 省略 `=值` 時以隱藏輸入詢問（標準輸入被導向時改讀一行）；直接在命令列寫 concealed 的值會警告。

密碼學
- Vault Key 以成員公鑰 HPKE 包裝，名稱等 metadata 以 Vault Key 加密；AAD 綁定 Vault ID。
- 每個 Item 版本使用新的 Item Key（以 Vault Key 包裝）；AAD 綁定 Vault、Item、版本號，伺服器無法把舊密文冒充成新版本，也無法跨 Item 搬移。
- Envelope 格式有版本位元組：`0x01 || u16 包裝長度 || 包裝後的 Item Key || 內容密文`。測試確認標題、欄位名稱與值都不會出現在密文中。

衝突處理
- 寫入帶 `expected_version`。收到 409 後取回最新版，對（讀取時的版本、本地修改、最新版）做欄位層級的三方合併：沒有重疊的修改自動合併後重試（最多 3 次）；同一欄位雙方都改成不同值，或一方刪除另一方修改，則回報衝突欄位且不寫入。
- 在真實 OpenBao 上以兩個行程驗證：改不同欄位（site 與 password）兩邊的修改都保留；改同一欄位後寫者被拒絕，先寫者的值不被覆蓋。`dev/e2e.sh` 將此流程固化為回歸測試（會暫時寫入並清除 keyring 項目）。

限制
- 列表與搜尋是在本地逐一取回並解密，Item 很多時會慢；沒有快取。
- Item 沒有 sections 的指令介面（資料模型已有 `section` 欄位，留給 `op://vault/item/section/field` 使用）。
- 沒有 Vault 的刪除與改名指令。
- 欄位標籤不可含 `/`，以便 Secret Reference 解析。
- 只有 Vault 建立者一位成員。
