# 文件：README、威脅模型、部署手冊

Status: ready-for-agent
Blocked by: 04, 06

README 新增 **Quick Unlock** 一節：啟用與停用、各平台的驗證方式（WSL 的 Windows Hello 接受人臉、指紋或 PIN；原生 Linux 的 TPM 加 **Unlock PIN**，需要 `tss` 群組）、期限、失敗時的行為、擋得住與擋不住什麼；指令表加上 `quick-unlock`。威脅模型新增一節，分平台寫強度（Windows 上 PIN 也能解鎖；TPM 的猜錯限制且整顆晶片共用鎖定；同 uid 惡意程式、root、你在惡意程式要求時通過驗證都擋不住；**Sealed Unlock Key** 無法從伺服器撤銷）。部署手冊註明伺服器不需任何設定。確認 ADR-0006 與實作一致，偏離就修改並說明。實測過的才寫「已驗證」（07 的結果）。

驗收：文件與實際行為一致；README 的範例都跑過。
