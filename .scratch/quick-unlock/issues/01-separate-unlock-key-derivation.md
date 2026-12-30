# 01: 前置整理：把 Account Unlock Key 的推導與使用分開

**What to build:** 使用者看到的行為完全不變。內部把「由 **Master Password** 與 **Secret Key** 推導 **Account Unlock Key**」和「用 **Account Unlock Key** 解開 Account 私鑰」拆成兩步，並讓解鎖成功時能把 **Account Unlock Key** 交給呼叫端，供之後封存。`passwd`、`rotate`、`recover` 寫入新的 Account 時也走同一組函式。

**Blocked by:** None (can start immediately)

**Status:** resolved

- [x] 能以一把 **Account Unlock Key** 直接解開 Account 私鑰，不經過 KDF
- [x] 以 **Master Password** 解鎖時能取得推導出的 **Account Unlock Key**；金鑰型別離開作用域時清除，且不會出現在 Debug 輸出
- [x] 錯誤的 **Account Unlock Key** 與錯誤的 **Master Password** 得到同樣不區分原因的錯誤
- [x] 既有的單元測試、`cargo clippy -D warnings`、`dev/e2e.sh` 全部通過

## Answer

`account` 模組新增 `AccountUnlockKey`（包著會自動清除的對稱金鑰，Debug 只顯示 redacted）、`derive_unlock_key`（先檢查 KDF 參數範圍）與 `unlock_with_key`（不經 KDF；金鑰解不開時回傳可 `downcast_ref` 辨認的 `WrongUnlockKey`，供 Quick Unlock 判斷封存的金鑰已過時）。以 Master Password 解鎖改成「推導，再 `unlock_with_key`」，錯誤訊息仍是不區分原因的「wrong Master Password or Secret Key」。註冊、`passwd`、輪替收尾寫入 `encrypted_private_key` 時共用同一組推導與加密函式。`crypto::codes::RAW_LEN` 改為 pub，讓解析後的 Secret Key 留在會清除的固定長度陣列中。新增 5 個單元測試；`cargo test`、`cargo clippy -D warnings`、`dev/e2e.sh` 全過。
