# TPM 後端與 Unlock PIN

Status: ready-for-agent
Blocked by: 01, 03

原生 Linux 的 TPM 2.0 實作：每次從 owner hierarchy 以固定範本重建 primary key（不用持久 handle），其下建立 sealed data object，授權值由 **Unlock PIN** 導出；受字典攻擊保護（不設 noDA），不綁定 PCR。封存資料保存物件的 public 與 private 部分。透過 TPM resource manager 裝置存取，沒有權限時的錯誤指出 `tss` 群組。註冊進後端自動選擇。

**Unlock PIN**：enable 時輸入兩次、至少 6 個字元、提醒不要與 **Master Password** 或登入密碼相同（不檢查）；解封時在終端機輸入；不儲存。PIN 錯誤歸為「取消或無法驗證」並提示剩餘行為，TPM 進入鎖定時歸為「被鎖住」並在可得時顯示等待時間。

驗收：對 swtpm 的整合測試：封存後能解封、**Unlock PIN** 錯誤被拒、連續錯誤進入鎖定並回報「被鎖住」、換一個 swtpm 實例就解不開；沒有 swtpm 時跳過並印出原因；CI 安裝 swtpm 並必跑。在使用者的桌機（加入 `tss` 群組後）手動走過 enable → lock → unlock（輸入 **Unlock PIN**）→ 讀取 **Item**，結果記在本 issue。
