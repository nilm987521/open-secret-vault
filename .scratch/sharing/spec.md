# 共享（多人 Vault）

延伸 `/docs/adr/0004-signed-writes.md` 與 `/docs/adr/0005-sharing-trust-model.md`。詞彙見 `/GLOSSARY.md`（Member、Role、Fingerprint、Share Code、Invitation）。威脅模型見 `/docs/threat-model.md` 的「共享」一節。

## 範圍

- 包含：同一個 Mount 內，owner 邀請其他 Account 加入 Vault；三種 Role；雙向指紋核對與本機釘選；移除成員；單 Vault 的 Vault Key 輪替；成員自己 `osv rotate` 後由 owner 重新認可。
- 不含：跨 Mount 共享、伺服器端使用者目錄、轉移 owner、成員自行退出、群組、限制新成員只看邀請之後的歷史。

## 設計要點

- 信任根是指紋比對與本機釘選（釘選與 Seen-state 放一起）。邀請雙向核對：owner 核對被邀請者，被邀請者接受前核對 owner。
- 指紋：`SHA-256("osv/fingerprint/v1" ‖ public_key ‖ signing_public_key)` 前 160 bit，顯示為 8 組、每組 4 個 base32 字元（160 bit 剛好 32 字元，無填充）。
- Share Code：版本字首、entity ID、兩把公鑰、校驗碼的 base32 字串。接收方一律重新計算指紋，不信任字串內附的。
- 名單整份放在 owner 簽章的 Vault 紀錄：每位成員 `role`、`wrapped_vault_key`、`public_key`、`signing_public_key`；另有 `former_members`（簽章公鑰加被移除時的 Vault 版本）與 `rotation_pending`。所有成員變更都走 `vaults/<id>` 的 PUT，由 owner 簽新名單並帶 `expected_version`。
- Role：`owner`、`writer`、`reader`，每個 Vault 單一 owner。reader 的唯讀是外掛加客戶端的政策保證。
- 每個 Version 的簽章訊息多帶 `vault_version`。客戶端接受：簽章者在當前名單且是 writer 以上，或在 `former_members` 且 `vault_version` 小於其被移除的版本。外掛只檢查寫入者目前是 writer 以上、`vault_version` 不超過目前版本，並核對名單公鑰等於該 entity 已註冊的公鑰（防呆，不是信任根）。
- 上限：每個 Vault 最多 20 位成員；每個帳號建立的 Vault 100、加入的 Vault 100。
- 移除成員不強制輪替；簽章內 `rotation_pending` 設為 true，`vault list`、`vault show` 與每次寫入都提醒，不阻擋。`osv vault rotate-key` 輪替單一 Vault 並清除旗標。
- 非 owner 成員 `osv rotate` 後，舊 x25519 私鑰留在 bundle 的 `legacy`；owner 核對新指紋後 `osv member rekey`；全部完成後 `rotate --resume` 才移除舊私鑰；`osv status` 列出待認可的 Vault。
- 新成員看得到全部歷史（Vault Key 與 `key_history`）。
- schema 升為 v3，不做遷移（尚無真實使用者），重新產生測試向量。

## 已知殘餘風險

見威脅模型。最重要的一項：被移除者與惡意伺服器串通，可在未輪替的 Vault 上偽造看起來合法的新版本。

## 新指令（草案）

`osv account share-code`、`osv member add/remove/role/rekey/list`、`osv invitations [accept]`、`osv vault rotate-key`；`vault list/show` 與 `status` 加提示。實作時以 `--help` 為準。

## Issues

見 `issues/`，依編號順序，`Blocked by` 標明依賴。
