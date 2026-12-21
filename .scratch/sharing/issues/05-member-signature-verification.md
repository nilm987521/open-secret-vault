# 成員簽章與歷史驗證

Status: open
Blocked by: 01, 04

客戶端驗證每個 Version：簽章者在當前名單且是 writer 以上，或在 `former_members` 且 `vault_version` 小於其被移除的版本；同一條雜湊鏈上的簽章者變化也要檢查。`osv verify` 與讀取路徑都套用。簽章訊息寫入時帶目前看到的 `vault_version`。

驗收：假伺服器情境測試：reader 簽的版本被拒、非成員簽的被拒、被移除前寫的歷史版本可驗證、被移除後的 `vault_version` 被拒；變異測試確認拿掉檢查會失敗。
