# 邀請與接受

Status: resolved
Blocked by: 02, 03

`osv member add <vault> <share-code> --role ...`：顯示被邀請者指紋並要求確認，釘選後把 Vault Key 包裝給對方、簽新名單。`osv member list`。被邀請者 `osv invitations` 列出待接受的 Vault（顯示 owner 名稱與指紋，不解密）；`osv invitations accept <id>` 核對 owner 指紋後釘選 owner，之後才解密與顯示內容。

驗收：兩個使用者的端對端流程；伺服器塞入由假 owner 簽的 Vault 時，接受前就被指紋不符擋下；未接受前讀不到任何內容；新成員讀得到全部歷史。

## Answer

- **指令**：`osv member add <vault> <share-code> --role writer|reader [--fingerprint FP]`、`osv member list <vault>`、`osv invitations`、`osv invitations accept <vault-id> [--fingerprint FP]`。`vault list` 對別人擁有的 Vault 附上 `[角色]`，有待接受的邀請時在 stderr 提示。
- **核對方式**：兩個方向都要求使用者「輸入」對方在伺服器以外的管道告訴他的指紋（`--fingerprint` 或提示），而不是對螢幕上的指紋按確定，避免形式化。`member add` 事前不顯示對方的指紋；`invitations` 的清單會顯示 owner 的指紋（可以唸給 owner 聽），`accept` 仍要輸入。輸入不符就什麼都不改、不釘選。
- **客戶端信任**（`vault.rs`、`session.rs`）：
  - 名單必須恰好一位 owner，而且就是簽署者。owner 是別人時，簽章用名單裡 owner 的簽章公鑰驗證，而且那把公鑰必須已被釘選（`open` 的 `owner_pin` 必須是 `Matches`，否則不解密）。名單內其他成員的公鑰因為是 owner 簽的而可信。
  - 還沒釘選（或 owner 金鑰與釘選不同）的 Vault 不解密、不進 `vaults()`，只出現在邀請清單；邀請也要驗 owner 簽章，所以伺服器亂塞的資料不會顯示成邀請。金鑰變了的 owner 會附上「你之前核對過另一組」的警告，不會靜默換掉釘選。
  - 接受時還要確認名單裡自己的兩把公鑰就是現在的金鑰，並先在記憶體中確認解得開，才寫入釘選。
  - Item 簽章者的規則（`vault::signer_keys`，同時適用讀取與 `verify`）：自己簽的用自己的金鑰（含歷史世代）；別人簽的必須是名單中 writer 以上的成員，或被移除前（`vault_version < removed_at`）的前成員；reader 與陌生人被拒。Item 的 `vault_version` 不得超過 Vault 目前版本。世代遞增檢查只對自己簽的版本。這已經涵蓋 issue 05 的大部分；05 剩下的是更多情境與變異測試。
  - reader 在客戶端就被擋下寫入（建立、修改、刪除），不必等外掛回 403。
- **owner 邀請**：`vault::add_member` 只改名單：新成員加上以其公鑰包裝的同一把 Vault Key，版本 + 1，其他欄位（metadata、`key_history`、`former_members`、`rotation_pending`）原樣保留，owner 重簽。不允許邀請自己、重複邀請、`owner` 角色、超過 20 位成員。邀請成功後釘選對方。
- **`osv rotate` 暫時拒絕共享中的帳號**：只要有任何 Vault 的成員不只自己（或自己是別人 Vault 的成員），在動任何東西之前就拒絕。原因：輪替會換新的 Vault Key，其他成員的包裝金鑰會作廢。這一版的重新包裝留給 issue 06（`rotate-key`）與 07。
- **新增 API**：`Api::update_members`（整份新名單連同簽章與 `expected_version`）。

驗證：
- `cargo clippy --all-targets -- -D warnings` 乾淨；`cargo test` 全過（164 個）。新增 `tests/sharing.rs`（10 個情境：邀請與接受、輸入錯誤的指紋、伺服器自己造 Vault、竄改名單、竄改邀請、owner 金鑰變動、reader 與陌生人簽的版本、`vault_version` 超前、rotate 拒絕）與 `vault.rs` 的單元測試。
- 突變測試：拿掉 owner 釘選檢查、接受時的指紋比對、邀請時的指紋比對、reader 簽章檢查、移除邊界（`<` 改 `<=`）、簽章驗證、寫入者檢查、rotate 防護、邀請簽章驗證、`vault_version` 超前檢查，對應的測試都會失敗。「非 owner 邀請」的客戶端檢查拿掉不會讓測試失敗，因為 `vault::add_member` 有同樣的檢查（等價突變）。
- `dev/e2e.sh` 新增「sharing」一段：真外掛、兩個使用者、各自的 agent 與 keyring service，涵蓋指紋輸入錯誤、接受前讀不到、接受後讀寫與 `verify`、writer 不能改名單、共享中 rotate 被拒。`dev/e2e-oidc.sh` 也通過。跑完容器與 keyring 項目皆為 0。

已知缺口（記在後面的 issue）：
- owner 若在共享**之前**做過 `osv rotate`，名單只有目前的簽章公鑰，成員無法驗證被舊簽章金鑰簽的歷史版本（讀取最新版本不受影響，`verify` 與讀舊版本會被拒絕，是拒絕而非放行）。解法放在 issue 07：金鑰汰換時在 `former_members` 記一筆（客戶端的 `signer_keys` 已經按「實體加公鑰」處理這種紀錄），外掛要放寬「只能為被移除的人新增」的限制。
- 沒有 `member role`（改角色）：把 writer 降成 reader 會讓他過去寫的版本變成「reader 簽的」而被拒。要做就得一併記下前一個角色，這一階段不做。
- `osv state reset` 之外沒有「取消釘選」的指令。
