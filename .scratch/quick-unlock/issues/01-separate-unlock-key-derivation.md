# 01: 前置整理：把 Account Unlock Key 的推導與使用分開

**What to build:** 使用者看到的行為完全不變。內部把「由 **Master Password** 與 **Secret Key** 推導 **Account Unlock Key**」和「用 **Account Unlock Key** 解開私鑰（**Account Key Pair** 與 **Signing Key**）」拆成兩步，並讓解鎖成功時能把 **Account Unlock Key** 交給呼叫端，供之後封存。`passwd`、`rotate`、`recover` 寫入新的 Account 時也走同一組函式。

**Blocked by:** None (can start immediately)

**Status:** resolved

- [x] 能以一把 **Account Unlock Key** 直接解開私鑰，不經過 KDF
- [x] 以 **Master Password** 解鎖時，一次 KDF 就同時得到解開的金鑰與推導出的 **Account Unlock Key**；金鑰型別離開作用域時清除，且不會出現在 Debug 輸出
- [x] 每種錯誤都不透露原因：打錯 **Master Password** 與用錯 **Secret Key** 得到同一句訊息；**Account Unlock Key** 不對時回傳可辨認的錯誤（不說明是密碼錯還是 **Sealed Unlock Key** 已過時），供 Quick Unlock 與資料損毀區分
- [x] 既有的單元測試、`cargo clippy -D warnings`、`dev/e2e.sh` 全部通過

## Answer

`account` 模組新增：

- `AccountUnlockKey`：包著會自動清除的對稱金鑰，Debug 只顯示 redacted，刻意不實作 Clone。
- `derive_unlock_key`：先檢查 KDF 參數範圍，再推導。
- `unlock_returning_key`：以 Master Password 解鎖並交出推導出的 **Account Unlock Key**，只跑一次 KDF；`unlock` 包裝它。打錯密碼的訊息與以前相同。
- `unlock_with_key`：不經 KDF；金鑰不對時回傳可 `downcast_ref` 辨認的 `WrongUnlockKey`，供 Quick Unlock 判斷 **Sealed Unlock Key** 已過時。

註冊、`passwd`、Rotation 收尾寫入兩個加密區塊時，共用 `derive_from_parts`、`encrypt_private_key`、`encrypt_recovery_wrapped`；Rotation 收尾改用解鎖時交出的金鑰，KDF 從三次減為兩次。`crypto::codes::RAW_LEN` 改為 pub，讓推導函式收固定長度的 Secret Key。新增 6 個單元測試。

Code review（Standards + Spec 兩軸）後修正：補上 `unlock_returning_key`（原本呼叫端拿不到金鑰，除非自己組合並重寫錯誤轉換）、拿掉 Clone、三個推導函式改名、抽出 Recovery Code 加密、改正與詞彙表不符的用詞，並把原本「錯誤的 Account Unlock Key 與錯誤的 Master Password 得到同樣錯誤」這條驗收條件改成實作與 Quick Unlock 實際需要的說法。
