# 文件收尾

Status: resolved
Blocked by: 08

更新 README（指令表、共享的使用流程、指紋核對的操作指引）、GLOSSARY 與威脅模型的實作與驗證結果（實測時才寫「已驗證」）。確認 ADR-0005 與實作一致；若實作偏離，修改 ADR 並說明原因。ADR-0004 的「共享階段必須另外解決成員簽章公鑰的信任」加上指向 ADR-0005 的連結。

驗收：文件與實際行為一致；README 的範例都跑過。

## Answer

README 補上共享流程、指令表與測試腳本；ADR-0005 補上實作中決定的三件事（成員輪替的等待期、舊簽章公鑰記進 `former_members`、客戶端的異常規則）；ADR-0004 連到 ADR-0005；GLOSSARY 補 **Rekey**。威脅模型在 07 已更新。README 的共享範例就是 `dev/e2e-sharing.sh` 跑過的指令序列（`member add` 與 `invitations accept` 在腳本裡帶 `--fingerprint` 代替互動輸入），單獨在 README 裡沒有另外照貼執行。
