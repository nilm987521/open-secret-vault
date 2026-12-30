# 封存介面、Sealed Unlock Key 檔案與測試用假後端

Status: ready-for-agent
Blocked by: 無

建立與平台無關的封存介面：封存（**Account Unlock Key** 加中繼資料 → 不透明的封存資料）、解封（封存資料 → **Account Unlock Key** 加中繼資料）、可用性檢查（可用／不可用與原因）。解封失敗分三類：取消或暫時無法驗證、被鎖住（可附等待時間）、無法解開。中繼資料（格式版本、後端種類、profile、entity id、上次輸入 **Master Password** 的時間）放在封存範圍內，竄改就解不開。每個 profile 一個 **Sealed Unlock Key** 檔案，放在資料目錄，權限比照 Secret Key 備援檔（目錄 0700、檔案 0600、原子寫入、權限過寬就拒讀）。設定檔新增期限天數（預設 14，必須為正整數），提供「是否過期」的判斷。

測試用假後端只編進一個預設關閉的 cargo feature，以環境變數選用，另一個環境變數模擬本人驗證的結果（通過、取消、鎖住、無法解開）。正式 release 不開這個 feature。

驗收：單元測試涵蓋中繼資料編碼與版本檢查、竄改中繼資料後解封回報「無法解開」、期限計算（含設定檔的天數）、檔案權限與原子寫入、權限過寬被拒；不開 feature 時假後端不存在（編譯期確認）；`cargo test`、`cargo clippy -D warnings` 全過。
