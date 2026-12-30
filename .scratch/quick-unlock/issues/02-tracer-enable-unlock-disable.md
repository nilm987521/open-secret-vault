# 02: 曳光彈：以假後端打通 enable → Quick Unlock → disable

**What to build:** 使用者執行 `osv quick-unlock enable`（輸入一次 **Master Password**）之後，`osv unlock` 不必再輸入 **Master Password** 與 **Secret Key** 就能解鎖並讀到 **Item**；`osv quick-unlock disable` 之後恢復輸入 **Master Password**。這一張帶進：與平台無關的封存介面（封存、解封、可用性檢查，解封失敗分三類）、每個 profile 一個 **Sealed Unlock Key** 檔案（權限比照 Secret Key 備援檔，中繼資料在封存範圍內）、只編進預設關閉的 cargo feature 的假後端（環境變數選用並模擬本人驗證結果）、後端自動選擇的骨架（此時只有假後端，其他平台回報不可用與原因）。

**Blocked by:** 01

**Status:** resolved

- [x] `dev/e2e.sh` 新增「quick unlock」一段（以測試 feature 建置；與腳本其他段落共用它已隔離的 keyring 服務名稱、資料目錄與 agent socket）：enable → lock → unlock 不需 **Master Password** → 讀到 **Item** → disable → unlock 又要求 **Master Password**
- [x] enable 時輸錯 **Master Password** 會失敗且不寫檔；不可用時說明原因
- [x] **Sealed Unlock Key** 檔案權限 0600、目錄 0700、原子寫入，權限過寬時拒讀
- [x] 伺服器上的 Account 與 Vault 在 enable、Quick Unlock、disable 前後都不變（dev 伺服器沒有開放列出外掛全部儲存的方法，所以只比對這兩者）
- [x] 不開 feature 時假後端不存在；release 建置不開這個 feature
- [x] README 新增 **Quick Unlock** 一節的骨架；部署手冊註明伺服器不需任何設定

## Answer

新增 `quick_unlock` 模組：

- `Sealer` 介面（`seal`、`unseal`、`kind`、`description`）與三類失敗 `SealError`（`Cancelled`、`LockedOut { wait }`、`Unreadable`）。
- `Contents`：profile、上次輸入 Master Password 的時間、Account Unlock Key，以版本化的二進位格式整包交給後端封存，所以中繼資料被竄改就解不開。
- Sealed Unlock Key 檔案（`quick-unlock.<profile 的十六進位>`）沿用 `keystore::FileStore`（加了檔名前綴參數）：0600、原子寫入、權限過寬拒讀。檔案裡只有後端名稱與密文。
- `select`／`backend`：`OSV_TEST_SEALER` 只在 `test-sealer` feature 下選到假後端；WSL 與有 TPM 的 Linux 目前回報「尚未支援」；其他裝置回報沒有可驗證本人的硬體。
- `test_sealer`：資料目錄下的一把隨機金鑰當作「硬體」，`OSV_TEST_SEALER_RESULT` 模擬取消、鎖住、無法解開。

CLI：`osv quick-unlock enable [--password-stdin]` 用 `unlock_returning_key` 驗證 Master Password 並封存；`osv quick-unlock disable` 刪檔。`osv unlock` 有 Sealed Unlock Key 時先走 Quick Unlock（印出「unlocked with Quick Unlock」），任何一步不成功就印出原因並改問 Master Password；`--password-stdin` 與 `--ask-secret-key` 不走 Quick Unlock。

測試：`dev/e2e.sh` 新增「quick unlock (test backend)」一段（沒有後端時拒絕並說明、錯誤密碼不寫檔、0600、檔案不含密碼、unlock 不讀標準輸入也能解鎖並讀到 Item、伺服器上的 Account 與 Vault 不變、權限過寬不讀、disable 後恢復要求密碼）；`quick_unlock` 模組 7 個單元測試（其中一個確認一般建置沒有假後端）。CI 的 e2e 以 `--features osv/test-sealer` 建置；release workflow 不開。手動確認 release 建置設了 `OSV_TEST_SEALER=1` 也選不到假後端。README 新增「Quick Unlock（開發中）」一節與指令表一列，部署手冊註明伺服器不需設定。`cargo test`（兩種建置）、`cargo clippy -D warnings`（兩種建置）、`dev/e2e.sh`、`dev/e2e-sharing.sh`、`dev/e2e-oidc.sh` 全過。

與 spec 的差異與留給後續的事：

- 中繼資料不放 entity id：Account Unlock Key 是否屬於這個帳號，已由 `unlock_with_key` 的 AAD（綁兩把公鑰）與 Envelope 簽章驗證保證；profile 放在封存範圍內，防止把別的 profile 的檔案搬過來。後端名稱放在檔案（封存範圍外），名稱不符時只會拒絕嘗試。
- `--password-stdin` 不走 Quick Unlock 已經實作（簡單且避免腳本跳出驗證），測試留在 04。
- 失敗時目前一律保留 Sealed Unlock Key 並退回；依類別刪除或保留、強制旗標，留給 04。
- `unlock` 改成在回滾檢查之前就把新輸入的 Secret Key 存起來（解鎖已證明它正確），其餘順序不變。
- TDD：e2e 段落先寫並確認紅燈（`unrecognized subcommand 'quick-unlock'`）才實作；`quick_unlock` 的單元測試是與模組一起寫的，沒有逐一先紅燈。

### Code review 後的修正

Standards 與 Spec 兩軸 review 之後：

- 假後端讀出的金鑰改放 `Zeroizing`；它建立資料目錄時也用 0700。
- `FileStore`：暫存檔名包含 profile（原本每個 profile 共用 `quick-unlock.tmp`／`secret-key.tmp`），錯誤訊息不再一律說 "secret key file"，新增不讀內容的 `exists`；`quick_unlock::remove` 用它，權限過寬的檔案也能刪除並正確回報（新增單元測試）。
- 檔案格式版本改用常數；WSL 偵測改看 `/proc/sys/kernel/osrelease`。
- Secret Key 恢復成通過回滾檢查之後才存（02 原本把順序換了）。`unlock` 與 `enable` 共用 `fetch_account`。
- `test-sealer` 在最佳化建置中會 `compile_error!`，不只是註解；CI 另外以這個 feature 跑 clippy 與 `cargo test`。
- e2e：Quick Unlock 成功要看到 "unlocked with Quick Unlock"（原本退回訊息也會符合）；權限過寬要看到原因並改問 Master Password；disable 之後要看到單純的 "Master Password:" 提示；disable 之後再比對一次伺服器。
- Spec 的中繼資料一節改成實際做法（後端種類在封存範圍外、不放 entity id）；`Sealer` 沒有可用性方法、可用性由 `select` 判斷，相關提醒寫進 04、06、07。
- README 註明 `--ask-secret-key` 也不走 Quick Unlock（這比 spec 多做了一點：重新輸入 Secret Key 本來就是要走密碼流程）。
