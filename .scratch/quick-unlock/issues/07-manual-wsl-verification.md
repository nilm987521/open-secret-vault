# 在 WSL 上以真正的 Windows Hello 手動驗證

Status: ready-for-human
Blocked by: 06

需要使用者的 Windows 電腦，agent 無法執行。在 WSL 裡安裝含內嵌 helper 的 osv，走過：enable（跳出 Windows Hello）→ lock → unlock（人臉、指紋、PIN 各試一次）→ 讀取 **Item**；取消驗證時退回 **Master Password**；透過遠端桌面連線時回報不可用並退回；在 Windows 重設 Windows Hello 後，下一次 unlock 回報無法解開、刪除封存資料並退回；升級 osv 後 helper 換成新檔名。

驗收：每一項的結果（含訊息文字）記在本 issue；發現的問題另開 issue。
