# 共享的信任根是指紋比對與本機釘選，移除成員不強制輪替

共享 **Vault** 時，成員的公鑰（**Account Key Pair** 與 **Signing Key**）必須來自伺服器以外的管道。雙方在伺服器以外核對 **Fingerprint** 後，把對方的公鑰釘在本機（與 **Seen-state** 放在一起）；owner 簽章的成員名單再把這些公鑰帶給其他成員。邀請是雙向核對：owner 核對被邀請者，被邀請者在接受前核對 owner。

## Considered Options

- **首次使用就信任（TOFU）**：最順手，但惡意伺服器在第一次就能掉包，與 ADR-0004 的「伺服器不可信」矛盾。
- **只靠 owner 簽署邀請**：只能證明 owner 同意，不能證明那把公鑰屬於對方，不能單獨當信任根。
- **外掛提供使用者目錄（以 email 查公鑰）**：伺服器看得到 entity 與 email 的對應，但這個對應不可信，而且多了列舉使用者的風險。改用 **Share Code**，由本人把自己的公鑰帶給 owner。
- **移除成員時強制輪替 Vault Key**：能擋下被移除者與惡意伺服器串通偽造新版本，但移除變成重量級操作。選擇不強制，改用簽章內的 `rotation_pending` 旗標持續提醒。

## Consequences

- 名單整份放在 owner 簽章的 **Vault** 紀錄內：每位成員的 `role`、`wrapped_vault_key`、`public_key`、`signing_public_key`，以及 `former_members`（簽章公鑰加被移除時的 Vault 版本）與 `rotation_pending`。所有成員變更都由 owner 簽新名單、以 `expected_version` 寫入。
- 角色為 `owner`、`writer`、`reader`，每個 **Vault** 單一 owner。**reader** 的「唯讀」是外掛拒絕寫入加客戶端驗證的政策保證；他持有 **Vault Key**，密碼學上無法阻止。
- 每個 **Version** 的簽章訊息帶 `vault_version`。客戶端接受簽章者在當前名單是 writer 以上，或在 `former_members` 且 `vault_version` 小於他被移除的版本；外掛只檢查寫入者目前是 writer 以上、且 `vault_version` 不超過目前版本。
- 新成員拿得到 **Vault Key** 與 `key_history`，看得到全部歷史（包括邀請之前）。要限制就另建 **Vault** 並複製需要的 **Item**。
- 殘餘風險：被移除者若與惡意伺服器串通，可用舊 **Vault Key** 加密、舊簽章金鑰簽，並謊報舊的 `vault_version`，偽造看起來合法的新版本。只有輪替 **Vault Key**（`osv vault rotate-key`）能擋住；在那之前只靠提醒。
- 非 owner 成員執行 `osv rotate` 後指紋改變，依本 ADR 必須重新核對，所以要由 owner 執行 `osv member rekey`；輪替在共享 **Vault** 上不是一次完成。等待期間成員讀得到（舊私鑰還在）、寫不了（用新金鑰簽的版本別人驗證不過）。owner 自己輪替時，成員看到的是 owner 的 **Pin** 變了，要重新核對新的 **Fingerprint** 再 `invitations accept`。
- 簽章公鑰被換掉時（rekey、owner 輪替），舊的簽章公鑰也記進 `former_members`（`removed_at` 是新的 **Vault** 版本），否則舊金鑰簽的歷史版本會驗證不過。外掛因此接受「仍在名單、但簽章公鑰改變」的成員附帶這樣的紀錄，且只接受這一種。代價：外洩的舊簽章金鑰與惡意伺服器串通，風險與被移除者相同，同樣只有輪替 **Vault Key** 能擋住。
- 客戶端另外有一條異常規則：`rotation_pending` 為 false、本帳號不在輪替中，最新版本卻只能用舊 **Vault Key** 解開，視為被移除者的偽造而拒絕。這讓輪替 **Vault Key** 之後的偽造被擋下，而不只是被提醒。
- 成員這一階段不能自行退出：名單是 owner 簽的，讓外掛接受沒有 owner 簽章的名單變更，會讓被盜的 token 能把受害者踢出自己的 **Vault**（審查 F3 的同類問題）。
- 資料格式升為 schema v3，不做遷移（尚無真實使用者）。
