# 解鎖流程走 Quick Unlock

Status: ready-for-agent
Blocked by: 02

`osv unlock` 與任何會自動解鎖的指令：已啟用、未過期、後端可用、且不是 `--password-stdin` 時先解封；成功就跳過 KDF，直接用 **Account Unlock Key** 解開 Account 私鑰，後續照舊交給 agent。

- 取消或無法使用、被鎖住 → 印一行原因，退回 **Master Password**（照舊流程，含 **Secret Key**），保留封存資料。
- 無法解開，或取回的 **Account Unlock Key** 解不開伺服器上的 Account 私鑰 → 刪除封存資料、印出原因、退回 **Master Password**。
- 已過期 → 印「已過期」，退回 **Master Password**；成功後立刻重新封存（再提示一次本人驗證）並更新期限；這次驗證被取消就刪除封存資料，提示用 `enable` 重新啟用。
- 新旗標強制本次使用 **Master Password**，不讀封存資料。
- `osv passwd`、`osv rotate`、`osv recover` 成功後刪除這台裝置的封存資料。
- agent 閒置逾時與 `osv lock` 行為不變；`lock` 不刪封存資料。

驗收：`dev/e2e.sh` 的「quick unlock」一段補上：以 **Quick Unlock** 解鎖並讀到 **Item**；取消與鎖住時退回且檔案仍在；無法解開時退回且檔案被刪；過期（設定檔設很短的期限或可注入的時間，不實際等待）退回後重新封存、期限更新；`passwd`／`rotate`／`recover` 之後不再使用舊封存資料；`lock` 後檔案仍在；`--password-stdin` 與強制旗標不觸發解封；每種退回都印出對應原因。
