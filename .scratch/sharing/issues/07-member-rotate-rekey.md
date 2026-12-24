# 成員 `osv rotate` 與 `osv member rekey`

Status: resolved
Blocked by: 06

非 owner 成員 `osv rotate` 時，共享 Vault 暫不搬移；舊 x25519 私鑰留在 bundle 的 `legacy`，輸出新的 Share Code。owner 核對新指紋後 `osv member rekey`，重新包裝並簽名單。全部完成後 `rotate --resume` 才移除 `legacy`。`osv status` 列出待認可的 Vault。持舊金鑰的裝置得到明確提示。

驗收：端對端：成員輪替後仍讀得到共享 Vault；owner 未 rekey 前舊私鑰不被移除；新指紋與釘選不符時 owner 被警告；rekey 後成員以新金鑰讀寫。

## 從 issue 04 帶來的備註

- 簽章金鑰汰換：成員（或 owner）輪替後，名單只有新的簽章公鑰，舊金鑰簽的歷史版本會被其他成員拒絕。解法：owner 重新認可（或 owner 自己輪替）時，在 `former_members` 加一筆（同一個 entity、舊簽章公鑰、`removed_at` = 新版本），客戶端的 `vault::signer_keys` 已按（entity、公鑰）處理。外掛要放寬 append-only 規則：允許「該 entity 仍在名單、但名單裡的簽章公鑰換了」時新增前一把金鑰的紀錄。
- `osv rotate` 目前在有共享 Vault 時被拒絕（`Session::ensure_nothing_is_shared`）；07 實作之後改為依本 issue 的流程處理。

## Answer

- **外掛**（`members.go`）：`former_members` 現在也允許記錄「仍在名單、但簽章公鑰被換掉」的成員：新增的紀錄必須恰好是這次被移除的人加上被換金鑰的人，內容是名單裡原本的簽章公鑰與角色，`removed_at` 是新的 Vault 版本。只換 x25519 公鑰、簽章公鑰沒變的不需要記錄。名單裡的新公鑰仍必須等於他已註冊的公鑰（`TestRekeyingAMemberRecordsTheRetiredSigningKey`，含連續兩次輪替）。
- **成員 `osv rotate`**：別人擁有的 Vault 不搬移，也不丟掉舊的 x25519 私鑰。輸出等待中的 Vault 清單、新的 Share Code 與 Fingerprint（要用電話或當面唸給 owner），然後結束；`osv status` 也列出這些 Vault。等待期間成員讀得到（用保留的舊私鑰），但寫入被擋下並說明原因：用新金鑰簽的版本，其他人驗證不過。
- **`osv member rekey <vault> <share-code> [--fingerprint FP]`**（只有 owner）：先顯示「你之前核對過的是這一組」，要求輸入對方告訴你的**新**指紋；符合才把名單裡他的公鑰換成新的、把 Vault Key 用新公鑰重新包裝、把他舊的簽章公鑰記進 `former_members`，並把本機釘選換成新的。已經在用這組金鑰、不是成員、非 owner 都被拒絕。
- **`osv rotate --resume`**：所有共享 Vault 都被認可之後才丟掉舊私鑰（沿用既有的完成步驟）。認可之後，還會把「我自己簽的最新版本還是舊簽章金鑰簽的」Item 用新金鑰重簽一次（內容不變，新的一版）：輪替完成後客戶端要求自己簽的最新版本必須出自目前的金鑰，而 owner 無法替成員簽。
- **owner 自己 `osv rotate`**：共享 Vault 不再被拒絕。`vault::rotate` 改為保留整份名單：換新的 Vault Key、其他成員用名單裡的公鑰重新包裝、owner 的項目換成新公鑰、舊簽章公鑰記進 `former_members`（也補上 issue 04 記下的缺口：共享之前就輪替過的 owner，成員現在驗證得了他的歷史）。解決方式與解釋都放在輸出裡：成員會看到「owner 的金鑰變了」的警告，要核對新指紋後 `osv invitations accept` 重新接受。`PUT` 一律走 `members` 路徑，`Api::update_vault` 移除。成員若有人輪替了還沒被認可，外掛會拒絕 owner 的重新包裝；錯誤訊息提示先 `member rekey`。
- **殘餘風險**（已寫進威脅模型）：外洩的舊簽章金鑰可以謊報舊的 `vault_version`；擋它的是輪替 Vault Key。

驗證：`go vet`、`go test -race ./...` 通過；`cargo clippy --all-targets -- -D warnings` 乾淨、`cargo test` 175 個全過（`tests/sharing.rs` 19 個情境，新增 5 個：成員輪替等待認可、指紋輸入錯誤、認可後讀寫與兩代歷史、外洩舊金鑰被擋、owner 輪替成員重新核對）。突變測試：rekey 不記舊金鑰、不重新包裝、不換釘選、不核對指紋；owner 輪替不記舊金鑰、不重新包裝成員；等待認可時允許寫入；自己的 Item 不重簽；`rotate_all` 碰別人的 Vault；外掛不要求記錄換掉的金鑰，對應的測試都會失敗。唯一沒被抓到的是「認可判斷忽略簽章公鑰」：兩把金鑰總是一起換，實務上構造不出只換一把的情況。`dev/e2e.sh` 新增「a member rotates, the owner approves」與「the owner rotates」兩段（真外掛、兩位使用者、真的 `osv rotate`/`--resume`），一次通過；也拿掉了原本「共享時 rotate 被拒」的檢查（這個限制已不存在）。
