# 安全審查 1：Open Secret Vault v1

日期：2026-12-20
審查對象：commit `7a79249`（`plugin/`、`cli/crypto`、`cli/osv`、`dev/`）
審查方式：由獨立的 subagent 讀完全部原始碼、ADR 與 issue 紀錄，並寫了 PoC 驗證 F1、F2、F4；`cargo test` 與 `go test -race` 全過，未修改 repo。
威脅模型：伺服器完全不可信（可讀、改、重放、回滾所有儲存的資料，並可在 API 回應中說謊）；被動網路攻擊者；同機其他使用者；伺服器儲存備份被盜；惡意的 CSV、環境檔與貼回的網址。

「我查證」欄表示專案作者（主 session）事後對照原始碼確認過。沒有標記的，只依據審查報告與其 PoC，尚未獨立重現。

## 結論

機密性沒有發現破口：伺服器看不到明文、標題或金鑰。
完整性沒有達到「伺服器完全不可信」的目標：Vault 可被偽造、資料可被回滾或隱藏、token 被盜即可不可逆地破壞資料。

## 發現

狀態欄供追蹤使用：open、fixed、wontfix。

| # | 嚴重度 | 狀態 | 問題 | 位置 | 我查證 |
|---|--------|------|------|------|--------|
| F1 | High | fixed | Vault Key 的 HPKE 包裝沒有發送者認證，伺服器可偽造整個 Vault，掌控之後寫入的資料，並在 `read` 與 `run` 注入任意值 | `cli/crypto/src/wrap.rs`、`cli/osv/src/vault.rs`、`session.rs` | 否 |
| F2 | High | partial | 沒有回滾、刪除、隱藏偵測：密文綁定的是伺服器回報的版本號，`deleted` 旗標沒有認證 | `session.rs`、`api.rs` | 否 |
| F3 | High | fixed | 只靠被盜的 token 就能覆寫 Account（不需證明持有私鑰）或硬刪 Vault 與全部歷史 | `plugin/internal/backend/path_accounts.go`、`path_vaults.go` | 否 |
| F4 | Medium | fixed | HTTP 客戶端預設跟隨轉址並把 `X-Vault-Token` 帶給任意主機；https 可被轉到 http | `cli/osv/src/api.rs`、`oidc.rs` | 是 |
| F5 | Medium | fixed | agent 閒置計時用單調時鐘，系統休眠時不走 | `cli/osv/src/agent/server.rs` | 否 |
| F6 | Medium | fixed | 註冊與復原的上傳失敗（含逾時）就刪除 Emergency Kit，可能永久鎖死 | `cli/osv/src/main.rs`（register、recover） | 是 |
| F7 | Medium | fixed | `accounts/me` 的讀改寫沒有鎖，並行更新會 lost update | `path_accounts.go` | 是 |
| F8 | Medium | fixed | Kit 把 Recovery Code 與 Secret Key 放同一張紙；Recovery Code 單獨就能解開私鑰；Kit 還建議寫下 Master Password | `cli/osv/src/kit.rs`、`cli/crypto/src/codes.rs` | 否 |
| F9 | Medium | fixed | `item get` 不遮蔽 `otp` 欄位 | `main.rs`（item get） | 是 |
| F10 | Medium | fixed | Master Password 沒做 Unicode 正規化，換輸入法或平台可能解不開 | `cli/osv/src/account.rs` | 否 |
| F11 | Low | fixed | Vault、Item、版本數與總量沒有上限；OIDC role 不限網域時任何 Google 帳號都能消耗儲存；`LIST items` 有 N+1 讀取 | plugin 全部寫入路徑 | 否 |
| F12 | Low | fixed | OIDC 本機 listener：任何本機請求帶 `?` 就會讓登入中止；只綁 IPv4 但 redirect 用 `localhost`；一次只處理一個連線 | `cli/osv/src/oidc.rs` | 否 |
| F13 | Low | fixed | 伺服器可控的字串（Vault 名稱、tags、備註、網址、`error` 參數）直接印出，可注入 ANSI 逃逸序列 | `oidc.rs`、`main.rs` | 否 |
| F14 | Low | fixed | agent 沒有 `mlock`，私鑰與 token 在多處留有未清除的副本 | `agent/*`、`token.rs` | 否 |
| F15 | Low | accepted | agent 把原始私鑰交給任何同 uid 行程，`PR_SET_DUMPABLE=0` 對同使用者的惡意軟體無效 | `agent/server.rs`、`session.rs` | 否 |
| F16 | Low | fixed | KDF 參數上限過大（1 GiB 乘 100 次），惡意伺服器可讓 `unlock` 長時間耗資源 | `account.rs`、`path_accounts.go` | 否 |
| F17 | Low | fixed | 只信任內建的 webpki 根憑證，無法使用系統 CA 或企業私有 CA | `ureq` 設定 | 否 |
| F18 | Low | documented | 沒有 keyring 時 Secret Key 以明文檔案存在磁碟，不算真正的第二因子 | `cli/osv/src/keystore.rs` | 否 |
| F19 | Low | fixed | `e2e.sh` 與 `e2e-oidc.sh` 會 `secret-tool clear` 整個 service，會清掉真實的 Secret Key（建議最先修） | `dev/e2e.sh`、`dev/e2e-oidc.sh` | 是 |

### 各項說明與建議修法

**F1 偽造 Vault。（已修復，ADR-0004）** HPKE Base 模式下，任何知道公鑰的人都能產生合法的包裝，而伺服器持有每個 Account 的公鑰。伺服器可自選 Vault Key，用它加密同名的 metadata，再用公鑰包裝，`vault::open` 會成功。真的 Vault 若仍在，同名比對會變成「多個符合」而 DoS。
修法擇一：(A) 改用 HPKE Auth 模式，sender 為擁有者自己的 Account key，解開時要求 sender 公鑰等於自己；(B) 用私鑰導出 MAC key，對 `vault_id || wrapped_key || encrypted_metadata` 做 HMAC，由 CLI 驗證。共享階段需要真正的簽章（Ed25519 帳號簽章金鑰）。另可在本機記住已見過的 vault id，新出現的要警告。

**F2 回滾與隱藏。（部分修復，ADR-0004）** 任何曾經合法的舊版本，只要被標成伺服器自己報的版本號就會被接受。伺服器可回滾到已輪替的舊密碼（對 `osv run` 注入特別危險）、把 Item 標為已刪除、從 LIST 隱藏 Item 或 Vault、向不同客戶端呈現不同分支、回滾 Account Envelope。
實作結果見 `design-f1-f3.md`。
修復後驗證：Rust 端 10 個不可信伺服器情境測試（`cli/osv/tests/signed_session.rs`，含變異測試確認拿掉驗證會失敗）、Go 端簽章測試與跨語言向量；`dev/e2e.sh` 用真實 OpenBao 驗證只有 token 的攻擊者寫不進去、回滾會被拒絕。
殘餘風險：全新裝置沒有 Seen-state，無法發現整體回滾（有測試固定這個行為）；伺服器仍可隱藏「這台裝置沒見過的新 Item」（未做 per-vault manifest）。
原始建議：Item 密文內放 `{item_id, version, prev_hash}` 形成 hash chain；本機保存每個 Vault 見過的最高版本與 head hash，收到較低版本就拒絕並警告；加密並簽署的 per-vault manifest，列出 Item id、最新版本與 tombstone 狀態；tombstone 內容要經過認證。可分階段，先做版本單調檢查。

**F3 token 被盜的破壞力。（已修復，ADR-0004）** token 可能從 `OSV_TOKEN`、`/proc/<pid>/environ` 或 shell 歷史外洩。持有者可 `GET accounts/me` 取得 version，再用全新的私鑰與 Recovery 備份覆寫，受害者永久失去所有 Vault Key。`DELETE vaults/<id>` 帶 `expected_version` 即硬刪全部歷史。
實作：所有寫入都要簽章，外掛以已註冊的簽章公鑰驗證。尚未做：保留前 N 個版本（soft-delete）、Vault 刪除延遲生效、縮短 token TTL；握有簽章金鑰的人（解鎖後的 agent）仍可刪除。
原始建議：Account 更新附上對舊公鑰有效的證明（由私鑰導出的簽章金鑰簽 `expected_version || 新 envelope 雜湊`，外掛驗證）；外掛保留 Account 與 Vault 的前 N 個版本（soft-delete 加保留期限）；Vault 刪除延遲生效，並把 `delete` 能力從一般 policy 拆出；縮短 token TTL。

**F4 轉址洩漏 token。（已修復）** ureq 預設最多跟隨 10 次轉址，且只移除 `Authorization`，不移除自訂標頭。PoC 中 A 轉址到 B，B 收到了 `x-vault-token`。PUT 與 DELETE 遇 301、302、303 會被改成 GET 並帶著 token 轉出。
修法：兩個 agent 都設 `.max_redirects(0)`，並把 3xx 視為錯誤。
修復後驗證：`cli/osv/tests/security.rs` 的三個測試（GET、PUT、OIDC 的 PUT）在修復前都失敗，轉出去的請求是 `GET /steal` 並帶著 `x-vault-token`，確認 PUT 遇到 302 確實會被改成 GET 轉出；修復後全部通過。真實的 OpenBao 與 Dex 端對端測試不受影響。

**F5 休眠計時。（已修復）** `Instant` 在系統休眠時不計時，筆電睡 8 小時後金鑰仍有效。token 到期用牆鐘，行為不一致。
實作：`agent/clock.rs` 的 `Stamp` 以 `CLOCK_BOOTTIME` 計時，agent 的閒置判斷與剩餘秒數都改用它；單元測試驗證 8 小時休眠會超過 30 分鐘的閒置上限。
原始建議：用 `CLOCK_BOOTTIME`，或同時比對牆鐘取較大的 elapsed。

**F6 Kit 被刪除。（已修復）** `put_account` 的任何錯誤都會 `remove_file(kit_path)`，包括逾時與連線重設。復原時若伺服器其實已寫入，新的 Secret Key 與 Recovery Code 只存在剛被刪掉的 Kit 內，舊的已失效。
實作：新增 `Api::put_account_settled`。4xx 視為確定沒寫入才刪檔；逾時、斷線、5xx 則重新讀取 Account，若伺服器上已是我們的版本就當成功，連讀取也失敗才保留檔案並說明如何判斷。`cli/osv/tests/settle.rs` 涵蓋四種情況，變異測試確認拿掉判斷會失敗。
原始建議：只在確定伺服器未接受時（明確的 4xx，如 409）才刪；不確定時保留並改名為 `*.pending`，並提示使用者。更好的做法是先 GET 確認伺服器上的版本是否已變。

**F7 Account 無鎖。（已修復）** vaults 與 items 用 `b.locks`，`accountWrite` 沒有。兩台裝置同時復原會有一台的 Kit 變廢紙。
修法：以 `acct:<entity>` 為鍵加鎖，並補並行測試。
修復後驗證：新增 `TestAccountConcurrentWritersExactlyOneWins`（首次註冊與更新各 20 個並行請求）；把鎖拿掉時，首次註冊有 4 到 13 個請求同時成功，加上鎖後恰好 1 個，`-race` 通過。

**F8 Kit 內容集中。（已修復）** Kit 同時含 Secret Key 與 Recovery Code，偷到 Kit 加上伺服器存取（或備份）等於全部淪陷。1Password 的 Kit 只有 Secret Key。
修法：把 Recovery Code 分成獨立檔案或獨立頁；移除「寫下 Master Password」欄位；加上 `osv passwd` 讓使用者不必動用 Recovery Code 換密碼。

**F9 OTP 不遮蔽。（已修復）** 只有 `FieldType::Concealed` 才遮蔽；`otpauth://…secret=` 是長期有效的 2FA 種子，會印在終端機與捲動緩衝區。
修法：`Otp` 也遮蔽。
修復後驗證：`dev/e2e.sh` 檢查預設遮蔽、`--reveal` 與 `--field` 仍可取得。

**F10 Unicode。（已修復）** `master_password.as_bytes()` 直接進 Argon2。同一密碼在 NFC 與 NFD、全形與半形下位元組不同。
修法：KDF 前做 NFKC 正規化，並寫入 `schema_version`。已在 schema v2 實作，NFC 與 NFD、全形與半形都有測試。既有資料是未正規化的，新版本要同時嘗試兩種；趁沒有真實使用者時改最便宜。

**F11 無上限。** 每個 entity 可無限寫入 256 KiB 版本。
修法：每個 entity 設 Vault、Item、版本數與總位元組上限；文件要求 OIDC role 設 `bound_claims`。

**F12 listener。** 只接受 `state` 與 `code` 都存在且 `state` 相符的請求，否則回 404 並繼續等待；同時綁 `[::1]`；每個連線用獨立 thread。

**F13 終端機注入。** 輸出前過濾 C0 與 C1 控制字元（保留 `\n`、`\t`）；印網址時用 `Url::as_str()`；`vault list` 的名稱也要檢查。

**F14 記憶體。** 加 `mlockall(MCL_CURRENT|MCL_FUTURE)`（盡力而為）與 `MADV_DONTDUMP`；請求與回應的 JSON、base64 行、`token.to_string()`、`PrivateKey::to_bytes()` 的副本都包 `Zeroizing`。

**F15 agent 交出私鑰。** 改為像 `ssh-agent`，由 agent 自己 unwrap Vault Key 與解密，不交出私鑰；至少改為保存解開後的 Vault Key，縮小每次洩漏的範圍。

**F16 KDF 上限。** 降到實用值（例如 256 MiB 與 10 次），並在 `unlock` 前顯示將使用的參數；外掛端同步調整。

**F17 憑證。** 加 `platform-verifier` 特性，或提供 `ca_file` 設定。

**F18 檔案儲存。** 寫入方式正確（0700、0600、原子替換），只是沒有 keyring 時不能視為第二因子；文件應講清楚。

**F19 測試腳本清掉真實 keyring。（已修復）** 改用獨立的 service 名稱（以環境變數覆寫），或設旗標讓 `osv` 在測試時不碰 keyring 而走 `OSV_DATA_DIR`。
修復後驗證：`osv` 支援 `OSV_KEYRING_SERVICE`，兩支 e2e 腳本改用 `osv-e2e-*` 的獨立名稱。驗證時先在真正的 service 名稱下放一個 canary 項目，兩支腳本跑完後 canary 仍在，之後我才手動移除。

## 補充觀察

- **I1**：dev 設定都只綁 `127.0.0.1`，root token 固定為 `root` 且註明僅供開發。`openbao:2` 與 `dex:latest` 是浮動標籤，建議釘 digest。
- **I2**：Item 的大小、更新時間、建立者 entity id 與版本數，伺服器看得到。大小可用於指紋辨識，可考慮補齊到固定級距。
- **I3**：名稱比對在同名時要求改用 ID，沒有猜測，行為正確。搭配 F1 時名稱本身不可信，腳本建議一律用 ID。
- **I4**（Vault Key 與 Account Key Pair 的輪替已由 `osv rotate` 解決，見 `design-rotation.md`）：刪除 Item 只新增 tombstone，所有歷史永久保留且沒有 purge；Vault Key 與 Account Key Pair 都不輪替。外洩後輪替密碼無法真正移除舊值。

## 已知限制的重新評級

| 限制 | 原本 | 調整後 | 原因 |
|------|------|--------|------|
| 復原不更換 Account Key Pair（issue 09） | Medium | **High**（已由 `osv rotate` 處理） | 沒有任何路徑能輪替私鑰、Vault Key 或換 Master Password；懷疑 Recovery Code 外洩時沒有補救辦法，舊備份中的 recovery blob 永遠有效 |
| 沒有 `osv passwd`、keyring 未實測 | Low | **Medium**（`osv passwd` 已完成） | 使用者只能走復原流程換密碼 |
| 測試向量由本實作自行產生（issue 01） | Low | **Medium** | 只是回歸測試，沒有跨實作驗證；KDF 組合（HKDF 的 salt 是 Secret Key）是自訂的，應用第二個獨立實作交叉驗證 |
| 沒有 `mlock`（issue 05） | Low | Low | 文件應明講 `PR_SET_DUMPABLE` 對同 uid 惡意軟體無效（見 F15） |
| 鎖只在單節點有效（issue 04） | Low | Low | OpenBao 目前沒有 performance replication，Item 的風險不成立；但 `accounts/me` 根本沒有鎖（F7） |
| 孤兒版本檔（issue 04） | Low | Informational | 先寫版本再更新 head，下次寫入會覆蓋，不影響讀取 |
| `osv run` 以環境變數傳遞機密（issue 08） | — | 維持 | 與 `op run` 相同，已確認移除 `OSV_TOKEN` 與 `BAO_TOKEN` |

## 已檢查且未發現問題的範圍

- **密碼學**：Argon2id 的輸出作為 HKDF 的 IKM、Secret Key 作為 salt，各輸入都影響結果（有測試）；隨機 24-byte nonce；AAD 傳遞正確；過短輸入回 `Error::Decrypt`；Secret Key 與 Recovery Code 前綴不可互換；HPKE 的公鑰只來自自己的私鑰；`SymmetricKey` 有 `ZeroizeOnDrop` 且 `Debug` 已遮蔽。
- **Account**：兩份密文的 AAD 都綁公鑰，換入他人的 blob 會失敗；解出的私鑰必須與公鑰相符；KDF 參數上下限雙向檢查；錯誤不區分密碼或 Secret Key；復原時先在本地驗證。
- **Item**：每版本新的 Item Key；AAD 綁 vault、item、version，跨 Item 與跨 Vault 搬移都失敗；三方合併正確，衝突時不寫入。
- **agent socket**：目錄 0700，以 `symlink_metadata` 檢查擁有者與權限，預先建立的 `/tmp/osv-<uid>` 只會造成失敗而不會被劫持；`SO_PEERCRED`；5 秒逾時、1 MiB 行長上限、256 條目上限；Stop 先移除 socket 再回覆。
- **設定**：loopback 檢查試過 `127.0.0.1@evil.com`、`localhost.evil.com`、`127.0.0.1.evil.com`、`localhost:8200@evil.com`、`#` 與 `?` 尾綴、大小寫 scheme、反斜線與 IPv6 形式，全被拒；設定檔拒絕未知欄位；mount 路徑檢查 `..` 與 `//`。
- **keystore 與 Kit**：`create_new`（O_EXCL，不跟隨 symlink）、不覆蓋既有檔案、讀取時拒絕寬鬆權限、以 `address|mount` 區隔 profile。
- **OIDC**：state 比對、nonce、token 不落地、callback 錯誤訊息不含 code。
- **輸入解析**：引用與環境檔嚴格；CSV 先全部驗證才寫入，錯誤只含行號與欄名；`osv run` 任何引用失敗就不執行。
- **外掛**：每個路徑的 entity 與成員檢查；無 entity（含 root）一律拒絕；id 固定為 32 位小寫十六進位，儲存鍵不會碰撞或穿越前綴；刪除 Vault 先移除成員索引再清除；樂觀鎖在 Vault mutex 內比對；錯誤訊息只含版本號。

## 建議修復順序

1. F19、F4、F9、F7：改動小、風險低，可一次做完。
2. F6。
3. F1 與 F3：需要改資料格式與外掛驗證邏輯。
4. F2：可分階段，先做版本單調檢查。
5. F8、F10、`osv passwd`、金鑰輪替：需要資料格式升級，趁還沒有真實使用者時做最便宜。
6. F5、F13，以及其餘 Low 項。

F1 至 F3、F8、F10 與金鑰輪替都會改變資料格式。

## 建議補的測試

1. 偽造 Vault 被拒絕（F1 修好後，PoC (a) 應轉為失敗）。
2. Item 版本回滾與 tombstone 偽造被拒絕。
3. 轉址不會帶出 token（PoC (c) 可直接改成回歸測試）。
4. `accounts/me` 並行更新只有一個成功（仿照現有的 20 並行 Item 測試）。
5. agent 休眠後的到期行為（用注入式時鐘）。
6. Master Password 的 NFC 與 NFD 等價。
7. `put_account` 失敗與逾時時不刪 Kit。
8. 更新 Account 需要證明持有私鑰。
9. KDF 與 AEAD 向量的跨實作驗證。
10. Item 與 Vault 名稱含 ESC 字元時，終端機輸出被過濾。

## 附註

審查者的 PoC 已複製到 `.scratch/security-review-1/poc/main.rs`，僅供參考，不屬於建置的一部分。三段示範的處理：

- (a) 偽造 Vault（F1）：已轉成 `cli/osv/tests/security.rs` 的 `f1_forged_vault_is_rejected`，標為 `#[ignore]`，用 `cargo test --test security -- --ignored` 執行會失敗（確認它真的偵測得到問題）。F1 修好後移除 `ignore`。
- (b) 版本回滾（F2）：沒有轉成測試。PoC 只證明 `item::open` 信任傳入的版本號，真正的缺口是 `session.rs` 把伺服器回報的版本號傳進去，而期望的行為（「拒絕低於本機見過的最高版本」）需要先設計本機 high-water mark 的介面，才寫得出測試。
- (c) 轉址洩漏（F4）：已轉成三個回歸測試並修復，見上。

## F11 到 F18 處理結果

- **F11**：外掛新增用量上限（每帳號 100 個 Vault、每 Vault 10,000 個 Item、每 Item 1,000 版、每 Vault 512 MiB），含測試；`docs/threat-model.md` 說明部署時要設 `bound_claims`。`LIST items` 的 N+1 讀取因此有上界。
- **F12**：listener 只接受帶有本次 `state` 與 `code` 或 `error` 的 callback，其餘回 404 並繼續等；同時綁 `127.0.0.1` 與 `[::1]`；每個連線一條 thread。
- **F13**：新增 `term` 模組，輸出前把 C0、C1 與雙向文字控制字元換成 U+FFFD；Vault 名稱、Item 標題與欄位、錯誤訊息、授權網址都處理；`--field` 與 `read` 只在標準輸出是終端機時過濾，導入管線時保持原樣。授權網址只接受 http(s)。
- **F14**：agent 對機密 `mlock` 與 `MADV_DONTDUMP`；所有 CLI 行程關閉 core dump 並設 `PR_SET_DUMPABLE=0`；agent 協定的請求與回應緩衝、token、私鑰的 `to_bytes()` 副本都用 `Zeroizing`。
- **F15**：不實作。agent 代為簽章與解密在同 uid 惡意程式面前沒有實質好處，卻讓 agent 變成完整的金鑰後端；理由寫在 `docs/threat-model.md`。
- **F16**：上限降為 256 MiB、10 次、16 路（CLI 與外掛一致）；帳號使用非預設參數時 `unlock` 先顯示。
- **F17**：預設改用作業系統憑證庫（`platform-verifier`）；`OSV_CA_FILE` 可固定信任的 CA，壞檔案直接報錯。
- **F18**：行為本來就正確，補上文件說明沒有 keyring 時 Secret Key 不是獨立因子，並建議無頭環境用 `--ask-secret-key`。
