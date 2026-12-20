# 外掛：vaults 與 items 端點

Status: resolved
Blocked by: 02

Vault 與 Item 的 CRUD，每次寫入新增 Version，必須帶 `expected_version`，不符時拒絕。不提供任何搜尋或預覽端點。

驗收：整合測試涵蓋版本衝突、歷史讀取、刪除。

## Answer

已完成：`path_vaults.go`、`path_items.go`、`common.go`。

路徑
- `LIST vaults`：自己是成員的 Vault ID（以 `memberships/<entity>/<vault>` 索引）。
- `PUT/GET/DELETE vaults/<id>`：Vault Envelope（加密 metadata 與該成員公鑰包裝的 Vault Key）。ID 為客戶端產生的 32 位小寫十六進位字串；`members` 結構已為共享預留，第一版只有一位 owner。
- `LIST vaults/<id>/items`：未刪除的 Item，附 `version`、`size`、`updated_time`。
- `PUT/GET/DELETE vaults/<id>/items/<id>`：寫入新增一個 Version，GET 可用 `version` 參數讀歷史。
- `LIST vaults/<id>/items/<id>/versions`：版本號。

行為
- 新增不可帶 `expected_version`，更新與刪除必須帶且相符，否則 409；不存在 404；非成員 403。
- 刪除 Item 是新增 tombstone 版本，歷史保留，可用 `expected_version` 寫入新版本還原。
- 刪除 Vault 清除其下所有資料與成員索引。
- 每個 Vault 以雜湊分段的 mutex 序列化寫入；20 個並行寫入的測試只有 1 個成功、19 個衝突（`-race` 通過）。
- Envelope 上限 256 KiB（解碼後）。沒有任何搜尋或預覽端點。

驗證：單元測試 15 項（含 `-race`）通過；在真實 OpenBao（userpass 兩位使用者）驗證建立、版本衝突、LIST、他人存取被拒、DELETE 帶 query 參數、刪除後讀歷史、刪除 Vault。

已知限制
- 鎖只在單一 OpenBao 節點內有效；HA 的 standby 不處理寫入，但未來若啟用 performance replication 需重新檢視。
- Item 寫入時 Vault 的存在與成員檢查在鎖內做，Item 本身的 version 檔案若在 head 更新前失敗，會留下一個孤兒版本檔，下次寫入會覆蓋它，不影響讀取。
- 目前所有成員都是 owner；角色與權限等共享階段再設計。
- Vault 的 `expected_version` 只在 metadata 更新與刪除時遞增，Item 變動不影響它。
