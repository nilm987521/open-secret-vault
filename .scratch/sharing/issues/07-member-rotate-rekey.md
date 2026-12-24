# 成員 `osv rotate` 與 `osv member rekey`

Status: open
Blocked by: 06

非 owner 成員 `osv rotate` 時，共享 Vault 暫不搬移；舊 x25519 私鑰留在 bundle 的 `legacy`，輸出新的 Share Code。owner 核對新指紋後 `osv member rekey`，重新包裝並簽名單。全部完成後 `rotate --resume` 才移除 `legacy`。`osv status` 列出待認可的 Vault。持舊金鑰的裝置得到明確提示。

驗收：端對端：成員輪替後仍讀得到共享 Vault；owner 未 rekey 前舊私鑰不被移除；新指紋與釘選不符時 owner 被警告；rekey 後成員以新金鑰讀寫。

## 從 issue 04 帶來的備註

- 簽章金鑰汰換：成員（或 owner）輪替後，名單只有新的簽章公鑰，舊金鑰簽的歷史版本會被其他成員拒絕。解法：owner 重新認可（或 owner 自己輪替）時，在 `former_members` 加一筆（同一個 entity、舊簽章公鑰、`removed_at` = 新版本），客戶端的 `vault::signer_keys` 已按（entity、公鑰）處理。外掛要放寬 append-only 規則：允許「該 entity 仍在名單、但名單裡的簽章公鑰換了」時新增前一把金鑰的紀錄。
- `osv rotate` 目前在有共享 Vault 時被拒絕（`Session::ensure_nothing_is_shared`）；07 實作之後改為依本 issue 的流程處理。
