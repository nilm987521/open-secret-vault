# schema v3：簽章訊息與測試向量

Status: resolved
Blocked by: 無

Vault 紀錄的成員項目加 `public_key`、`signing_public_key`；Vault 加 `former_members` 與 `rotation_pending`；Version 的簽章訊息加 `vault_version`。`membersDigest` 與 Vault 簽章訊息納入新欄位。Go 與 Rust 同步，schema 升為 v3，不做遷移，重新產生共用測試向量。

驗收：兩邊對同一份向量產生相同的訊息位元組與雜湊；舊的 v2 資料被明確拒絕；`go test -race ./...`、`cargo test`、測試向量新鮮度檢查全過。

## Answer

已完成。Go 與 Rust 同步升為 schema v3，不做遷移。

- 簽章訊息：全部標籤升為 `/v3`。`members/v3` 納入每位成員的 `public_key` 與 `signing_public_key`；新增 `former-members/v3`（依清單順序雜湊，含 `role` 與 `removed_at`）；`vault/v3` 納入 `former_members` 摘要與 `rotation_pending`；`item/v3` 納入 `vault_version`。
- Rust：`crypto::sign` 新增 `FormerMember`、`VaultRecord`、`ItemRecord`（參數超過 clippy 上限，改用結構）。`osv` 的 `SignedVault`、`Member`、`ItemRecord` 與 `Api::put_item`（改收 `ItemWrite`）、`delete_item` 都帶新欄位；寫 Item 時簽入目前的 Vault 版本。
- 外掛：Vault 的成員項目由外掛從已註冊的 Account 填入兩把公鑰（建立與輪替時），回應含 `former_members`、`rotation_pending`；Item 寫入必須帶 `vault_version`（缺少回 400），並記錄與回傳。Account schema 為 3，v2 被拒絕。
- 測試向量重新產生（`testvectors/signing.json`），兩邊逐位元組驗證相同。
- 這個 issue 沒有做：外掛不檢查 `vault_version` 是否超過目前版本（issue 02），名單目前仍只有 owner 一人，`former_members` 與 `rotation_pending` 固定為空與 false。

驗證：`go vet ./... && go test -race ./...`、`cargo clippy --all-targets -- -D warnings`、`cargo test`、測試向量重新產生後無額外差異、`dev/e2e.sh` 與 `dev/e2e-oidc.sh` 全過。跑完 `docker ps | grep -c "osv-dev\|dex"` 與 `secret-tool search service open-secret-vault` 都是 0。`dev/e2e.sh` 一處直接送出的 Item 寫入攻擊請求因為新增必填欄位而補上 `vault_version`。
