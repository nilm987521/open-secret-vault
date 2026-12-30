# 07: WSL：Windows Hello 後端（先接假 helper）

**What to build:** 在 WSL 中，osv 選用 Windows Hello 後端，Linux 端整條路徑可運作並可在 Linux 上驗證：找到 Windows 的使用者本機應用程式資料目錄（先 `wslvar` 再 `cmd.exe`，`wslpath` 轉換）、把 helper 安裝成含內容雜湊的檔名、**每次執行前驗證完整雜湊**（不符就重寫，絕不執行）、產生隨機 challenge 交給 helper 簽章、簽章經 HKDF 導出金鑰並以 AEAD 封存 **Account Unlock Key** 與中繼資料、helper 結束碼對應三種失敗類別。此時內嵌的是測試用假 helper。

**Blocked by:** 03, 04

**From 02's review:** WSL 偵測已改用 `/proc/sys/kernel/osrelease` 是否含 "microsoft"（`WSL_DISTRO_NAME` 只當輔助）。可用性在 `select` 判斷，「沒有內嵌 helper」的檢查也放在那裡。

**Status:** ready-for-agent

- [ ] 以假 helper 測試安裝與雜湊驗證：被換掉的 helper 會被重寫且不會被執行
- [ ] 三種結束碼對應到正確的失敗類別與訊息
- [ ] 同一簽章能來回封存與解封；challenge 或簽章不同時無法解開
- [ ] 不在 WSL 時不選這個後端
