# 外掛：名單驗證、角色檢查與上限

Status: resolved
Blocked by: 01

`vaults/<id>` PUT 的成員變更只接受 owner 簽章，並帶 `expected_version`。核對名單內每筆公鑰等於該 entity 已註冊的 Account 公鑰（防呆）。Item 寫入要求寫入者目前是 writer 以上，reader 被拒；`vault_version` 不得超過目前版本。每個 Vault 最多 20 位成員；每帳號加入的 Vault 上限 100。`memberships/` 索引隨名單同步增刪。

驗收：Go 單元測試涵蓋非 owner 改名單被拒、reader 寫入被拒、公鑰與 Account 不符被拒、成員數與加入數上限、並行變更只有一個成功（`-race`）。

## Answer

已完成（外掛端；CLI 還沒有任何成員指令，那是 issue 03 與 04）。

- API：沿用 `vaults/<id>` 的 PUT。owner 帶 `members`（完整新名單，每項有 `entity`、`role`、`wrapped_vault_key`、`public_key`、`signing_public_key`）、選擇性的 `former_members`（完整清單，預設不變）與 `rotation_pending`，加上 `expected_version` 與對整份新紀錄的簽章。`members` 不能與 `wrapped_vault_key` 同時帶；`former_members` 只能和 `members` 一起改。
- 名單規則（`members.go`）：角色限 `owner`、`writer`、`reader`；單一 owner 且必須是提交的人（不能移除、降級或轉移）；同一 entity 不得重複；變動或新增的項目，兩把公鑰必須等於該 entity 已註冊的 Account（沒變動的項目不重查，因此成員之後自己輪替不會卡住 owner 的其他寫入）。
- `former_members`：只增不減、既有項目不能改；新附加的恰好是這次被移除的人，`role` 與簽章公鑰要等於被移除時的項目，`removed_at` 等於新的 Vault 版本。被移除的人可以日後重新加入。
- 上限：每個 Vault 最多 20 位成員；每帳號「建立」100 與「加入」100 分開計算（索引值標記 `owner` 或 `member`）。
- Item 寫入（含刪除標記）要求寫入者目前是 owner 或 writer，reader 回 403；`vault_version` 不得超過目前的 Vault 版本。
- 索引：新增的成員先寫索引再存名單，被移除的人存好之後才刪索引；被移除者立刻讀不到（存取看的是名單）。
- 不在這個 issue：`rotation_pending` 目前只是 owner 簽章的欄位，外掛不要求「移除時必須設為 true」（issue 06）；客戶端對成員簽章者的驗證（issue 05）。

驗證：`go vet ./... && go test -race ./...` 通過；新增 `members_test.go`（15 個情境，含並行變更只有一個成功）。突變測試：逐一拿掉 reader 檢查、公鑰核對、former_members 只增不減、owner 檢查、成員上限、加入上限、`vault_version` 上限、索引清理與索引種類，對應的測試都會失敗。`dev/e2e.sh` 全過，跑完容器與 keyring 項目皆為 0。沒有跑 `dev/e2e-oidc.sh`（這次沒動 OIDC 流程）。
