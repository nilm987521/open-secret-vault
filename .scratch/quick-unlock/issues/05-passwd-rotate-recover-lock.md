# 05: 換密碼、Rotation、復原與 lock

**What to build:** 使用者執行 `osv passwd`、`osv rotate`、`osv recover` 成功後，這台裝置的 **Sealed Unlock Key** 被刪除，下次 unlock 要求 **Master Password**；即使舊的封存檔被留下或還原，也因為 **Account Unlock Key** 已改變而解不開並被刪除。`osv lock` 與 agent 閒置逾時只清記憶體，不刪封存檔。

**Blocked by:** 02

**Status:** ready-for-agent

- [ ] e2e：三個指令各自成功後，封存檔消失、unlock 要求 **Master Password**
- [ ] e2e：把舊封存檔放回去，unlock 回報無法解開、刪除它並退回
- [ ] e2e：`lock` 之後封存檔仍在，unlock 仍走 **Quick Unlock**
