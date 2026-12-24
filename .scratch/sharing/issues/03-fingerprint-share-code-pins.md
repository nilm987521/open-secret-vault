# 指紋、Share Code 與本機釘選

Status: resolved
Blocked by: 01

Rust：指紋計算與顯示格式、Share Code 編碼與校驗碼（輸入錯誤被擋下）、`osv account share-code`。本機釘選存放在 Seen-state 旁，記錄 entity ID 與已核對的公鑰；公鑰變動時警告並要求重新核對。接收方一律重新計算指紋。

驗收：往返與損毀輸入的單元測試；指紋向量放進共用測試向量；釘選的公鑰被掉包時會被偵測；新裝置沒有釘選（有測試固定這個行為）。

## Answer

- `cli/crypto/src/identity.rs`：`fingerprint`、`format_fingerprint`/`parse_fingerprint`、`ShareCode`（`new`、`encode`、`parse`、`fingerprint`）。
  - **規格修正**：原寫「160 bit、8 組 × 5 字元」互相矛盾（8×5×5 = 200 bit）。採 160 bit，顯示為 8 組 × 4 字元（32 字元，無填充），已改 spec 與 GLOSSARY。
  - Share Code：`OSVS1-` + base32（每 8 字元一組）。內容是 `len(entity):u8 ‖ entity ‖ public_key ‖ signing_public_key ‖ checksum(4 bytes)`，校驗碼為 `SHA-256("osv/share-code/v1" ‖ payload)` 的前 4 bytes。解析時拒絕：版本不符、長度不符、校驗碼錯、非 UTF-8 的 entity、空 entity、不是合法點的簽章公鑰。接收方永遠由公鑰重新計算指紋，字串裡沒有指紋可信任。
- `testvectors/identity.json`（`gen_vectors` 產生，`tests/vectors.rs` 驗證）固定指紋與 Share Code 的格式。
- `cli/osv/src/seen.rs`：`Pin`、`PinStatus {Unpinned, Matches, Changed}`、`pin_status`/`pinned`/`pin`/`unpin`，存在 Seen-state 同一個檔案（0600）。
  - 釘選是使用者的信任決定，不是對伺服器的觀察：`osv state reset` 與 `forget_vault` 不會清掉它。
  - 存檔時把這個行程的釘選變更套用在磁碟內容之上，同時執行的另一個 `osv` 的釘選不會被洗掉，已移除的也不會被救回來。
  - 新裝置（另一個資料目錄）或另一個 profile 沒有釘選，有測試固定。
- `osv account share-code`：印出自己的 Share Code 與 Fingerprint，提醒要用別的管道唸指紋。`Session::share_code()`。
- 這個 issue 沒有釘選的指令：沒有地方可以輸入「我核對過了」，這屬於邀請流程（issue 04）。`Changed` 時要求重新核對的互動也在 04/05 使用 `pin_status`。

驗證：`cargo clippy --all-targets -- -D warnings` 乾淨、`cargo test` 全過。突變測試：拿掉校驗碼檢查、指紋不含簽章公鑰、釘選比對忽略簽章公鑰、釘選移除不套用、不檢查簽章公鑰是合法點、reset 清掉釘選（兩層保護同時拿掉才會失敗），對應的測試都會失敗。沒有跑 e2e（沒動外掛、也沒動任何對伺服器的流程）。
