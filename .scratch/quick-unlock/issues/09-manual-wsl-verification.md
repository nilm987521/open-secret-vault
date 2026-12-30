# 09: 在 WSL 上以真正的 Windows Hello 手動驗證

**What to build:** 在使用者的 Windows 電腦上確認整條路徑；agent 無法執行。

**Blocked by:** 08

**Status:** ready-for-human

- [ ] enable（跳出 Windows Hello）→ lock → unlock（人臉、指紋、Windows Hello PIN 各一次）→ 讀取 **Item**
- [ ] 取消驗證時退回 **Master Password**
- [ ] 透過遠端桌面時回報不可用並退回
- [ ] Windows 重設 Windows Hello 後，unlock 回報無法解開、刪除封存檔並退回
- [ ] 升級 osv 後 helper 換成新檔名
- [ ] 每一項的結果（含訊息文字）記在本 ticket；發現的問題另開 ticket
