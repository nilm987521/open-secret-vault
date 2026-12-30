# Windows Hello 後端（WSL 的 Linux 端）

Status: ready-for-agent
Blocked by: 01, 03, 05

把 05 的 helper 內嵌進 Linux 版 osv。第一次需要時安裝到 Windows 的使用者本機應用程式資料目錄（找法比照 `dsec`：先 `wslvar`，再 `cmd.exe`；路徑用 `wslpath` 轉換），檔名含內容雜湊；**每次執行前驗證整個檔案的雜湊**，不符就重寫，絕不執行不符的檔案。封存：產生隨機 challenge，請 helper 簽章，簽章經 HKDF 導出金鑰，用既有 crypto 函式庫的 AEAD 加密 **Account Unlock Key** 與中繼資料；解封反之。helper 結束碼對應到三種失敗類別。註冊進後端自動選擇（偵測 WSL）。沒有內嵌 helper 的建置在 WSL 上回報「不可用：這個 osv 沒有內嵌 Windows Hello helper」。

驗收：以假 helper（依參數回應的腳本）測試：安裝、雜湊驗證（被換掉的 helper 會被重寫且不會被執行）、三種結束碼對應的失敗類別、簽章導出的金鑰能來回封存與解封、challenge 或簽章不同時解不開。
