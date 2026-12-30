# 03: 狀態顯示與期限

**What to build:** 使用者在 `osv quick-unlock status` 與 `osv status` 看到未啟用／已啟用（後端、到期時間）／不可用（原因）。距離上次輸入 **Master Password** 超過期限（設定檔天數，預設 14，必須為正整數）時，unlock 印出「已過期」並改問 **Master Password**；成功後立刻重新封存（再提示一次本人驗證）並更新期限，取消驗證則刪除 **Sealed Unlock Key** 並提示以 enable 重新啟用。

**Blocked by:** 02

**Status:** ready-for-agent

- [ ] status 三種狀態的輸出都有 e2e 驗證
- [ ] 期限以設定檔的極短期限或可注入的時間測試，不實際等待；過期後退回、重新封存、到期時間更新
- [ ] 重新封存時取消驗證：封存檔被刪除，訊息指向 enable
- [ ] 設定檔期限為 0 或非整數時報錯
- [ ] README 的 **Quick Unlock** 一節補上期限說明
