# `osv quick-unlock enable/disable/status` 與 `osv status`

Status: ready-for-agent
Blocked by: 01

後端自動選擇：WSL → Windows Hello、原生 Linux 有 TPM → TPM、否則不可用（這張先只接上假後端；TPM 與 Windows Hello 在 04、06 註冊進來，尚未實作時回報不可用與原因）。

- `enable`：檢查可用性（不可用就說明原因與下一步）；要求輸入 **Master Password** 並照一般 **Unlock** 驗證正確；需要時要求設定 **Unlock PIN**（交由後端決定，TPM 會用，見 04）；完成封存並寫入檔案。
- `disable`：刪除這個 profile 的 **Sealed Unlock Key**，不需要解鎖。
- `status` 與 `osv status` 多一行：未啟用／已啟用（後端、到期時間）／不可用（原因）。

驗收：`dev/e2e.sh` 新增「quick unlock」一段（以開啟測試 feature 建置的 osv、隔離 keyring 服務名稱與資料目錄）：enable 後檔案存在且權限正確、status 顯示後端與到期時間、輸錯 **Master Password** 時 enable 失敗且不寫檔、disable 後檔案消失、伺服器上沒有任何新資料。
