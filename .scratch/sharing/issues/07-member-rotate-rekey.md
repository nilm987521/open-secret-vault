# 成員 `osv rotate` 與 `osv member rekey`

Status: open
Blocked by: 06

非 owner 成員 `osv rotate` 時，共享 Vault 暫不搬移；舊 x25519 私鑰留在 bundle 的 `legacy`，輸出新的 Share Code。owner 核對新指紋後 `osv member rekey`，重新包裝並簽名單。全部完成後 `rotate --resume` 才移除 `legacy`。`osv status` 列出待認可的 Vault。持舊金鑰的裝置得到明確提示。

驗收：端對端：成員輪替後仍讀得到共享 Vault；owner 未 rekey 前舊私鑰不被移除；新指紋與釘選不符時 owner 被警告；rekey 後成員以新金鑰讀寫。
