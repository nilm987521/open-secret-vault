# 04: 失敗時退回 Master Password

**What to build:** **Quick Unlock** 任何一步不成功時，使用者都還能用 **Master Password** 解鎖，並看到一行原因。取消或暫時無法驗證、被鎖住（可得時附等待時間）→ 保留封存檔；無法解開，或取回的 **Account Unlock Key** 解不開伺服器上的私鑰（**Account Key Pair** 與 **Signing Key**） → 刪除封存檔。新旗標強制本次使用 **Master Password**；`--password-stdin` 永遠不觸發 **Quick Unlock**。

**Blocked by:** 02

**From 02's review:** `try_quick_unlock` 目前把每種失敗都轉成文字並回傳 `None`，而 `unlock_with_key` 的 `WrongUnlockKey` 沒有歸成「無法解開」。這張要讓它回傳失敗類別，再依類別刪除或保留 Sealed Unlock Key。

**Status:** ready-for-agent

- [ ] e2e：取消、鎖住時退回且封存檔仍在；無法解開時退回且封存檔被刪；每種情況印出對應原因
- [ ] e2e：竄改封存檔的中繼資料（例如時間戳）導致無法解開
- [ ] e2e：強制旗標與 `--password-stdin` 都不讀封存檔
- [ ] 失敗類別到使用者訊息的對應有單元測試
- [ ] README 補上失敗時的行為
