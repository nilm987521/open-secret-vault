# 外掛：名單驗證、角色檢查與上限

Status: open
Blocked by: 01

`vaults/<id>` PUT 的成員變更只接受 owner 簽章，並帶 `expected_version`。核對名單內每筆公鑰等於該 entity 已註冊的 Account 公鑰（防呆）。Item 寫入要求寫入者目前是 writer 以上，reader 被拒；`vault_version` 不得超過目前版本。每個 Vault 最多 20 位成員；每帳號加入的 Vault 上限 100。`memberships/` 索引隨名單同步增刪。

驗收：Go 單元測試涵蓋非 owner 改名單被拒、reader 寫入被拒、公鑰與 Account 不符被拒、成員數與加入數上限、並行變更只有一個成功（`-race`）。
