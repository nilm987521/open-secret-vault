# 02: 曳光彈：以假後端打通 enable → Quick Unlock → disable

**What to build:** 使用者執行 `osv quick-unlock enable`（輸入一次 **Master Password**）之後，`osv unlock` 不必再輸入 **Master Password** 與 **Secret Key** 就能解鎖並讀到 **Item**；`osv quick-unlock disable` 之後恢復輸入 **Master Password**。這一張帶進：與平台無關的封存介面（封存、解封、可用性檢查，解封失敗分三類）、每個 profile 一個 **Sealed Unlock Key** 檔案（權限比照 Secret Key 備援檔，中繼資料在封存範圍內）、只編進預設關閉的 cargo feature 的假後端（環境變數選用並模擬本人驗證結果）、後端自動選擇的骨架（此時只有假後端，其他平台回報不可用與原因）。

**Blocked by:** 01

**Status:** ready-for-agent

- [ ] `dev/e2e.sh` 新增「quick unlock」一段（以測試 feature 建置、隔離 keyring 服務名稱、資料目錄與 agent socket）：enable → lock → unlock 不需 **Master Password** → 讀到 **Item** → disable → unlock 又要求 **Master Password**
- [ ] enable 時輸錯 **Master Password** 會失敗且不寫檔；不可用時說明原因
- [ ] **Sealed Unlock Key** 檔案權限 0600、目錄 0700、原子寫入，權限過寬時拒讀
- [ ] 伺服器上沒有任何與 **Quick Unlock** 相關的新資料
- [ ] 不開 feature 時假後端不存在；release 建置不開這個 feature
- [ ] README 新增 **Quick Unlock** 一節的骨架；部署手冊註明伺服器不需任何設定
