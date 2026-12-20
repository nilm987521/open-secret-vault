# CLI：osv login（Google SSO）

Status: open
Blocked by: 06

目前 `osv` 只從 `OSV_TOKEN` 或 `BAO_TOKEN` 取得 OpenBao token，使用者必須自己用 `bao login` 取得。

實作 `osv login`：對 OpenBao 的 OIDC auth method（Google）完成瀏覽器流程並取得 token。決策待定：
- token 要不要快取？快取在哪（keyring 或 agent 記憶體）？有效期間如何處理？
- 沒有瀏覽器的環境（SSH）怎麼辦？

驗收：不需手動設定環境變數即可 `osv register` 與 `osv unlock`；token 不寫入設定檔或明文檔案。
