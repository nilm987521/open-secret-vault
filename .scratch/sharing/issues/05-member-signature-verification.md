# 成員簽章與歷史驗證

Status: resolved
Blocked by: 01, 04

客戶端驗證每個 Version：簽章者在當前名單且是 writer 以上，或在 `former_members` 且 `vault_version` 小於其被移除的版本；同一條雜湊鏈上的簽章者變化也要檢查。`osv verify` 與讀取路徑都套用。簽章訊息寫入時帶目前看到的 `vault_version`。

驗收：假伺服器情境測試：reader 簽的版本被拒、非成員簽的被拒、被移除前寫的歷史版本可驗證、被移除後的 `vault_version` 被拒；變異測試確認拿掉檢查會失敗。

## Answer

沒有獨立實作，內容由 issue 04、06、07、08 完成：簽章者規則（`vault::signer_keys`）、讀取路徑與 `osv verify` 都套用、`vault_version` 帶進簽章、假伺服器情境（reader、非成員、被移除之前與之後）有單元測試與 `dev/e2e-sharing.sh`，並做過突變測試。
