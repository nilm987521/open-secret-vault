# 移除成員、rotation_pending 與 `osv vault rotate-key`

Status: open
Blocked by: 05

`osv member remove`：把成員移到 `former_members`，設 `rotation_pending`，簽新名單，並印出提醒與建議指令。`osv vault list/show` 與每次寫入該 Vault 都提示「尚未輪替」，不阻擋。`osv vault rotate-key <vault>` 只輪替單一 Vault 的 Vault Key（沿用 `rotate` 的 `key_history` 與 `--resume`），完成後清除旗標。

驗收：旗標在簽章內，伺服器移除它會被偵測；rotate-key 之後被移除者的舊 Vault Key 不能解開新版本；中斷後 `--resume` 可接續。
