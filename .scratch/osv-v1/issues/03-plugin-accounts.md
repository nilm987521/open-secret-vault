# 外掛：accounts 端點

Status: resolved
Blocked by: 02

儲存 Account 的公鑰、加密後的私鑰、KDF 參數、Recovery 包裝，皆為不透明 Envelope。每個 OpenBao 身分只能存取自己的 Account。

驗收：整合測試涵蓋建立、讀取、他人無法讀取。

## Answer

已完成：`plugin/internal/backend/path_accounts.go`，路徑 `accounts/me`。

- 以 OpenBao entity ID 識別 Account；沒有 entity 的 token（例如 root）一律 `permission denied`。
- `PUT accounts/me`：Account 不存在時註冊（不可帶 `expected_version`）；已存在時必須帶相符的 `expected_version` 才能更新，成功後 `version` 加一。`GET` 只能讀自己的。
- 儲存欄位：公鑰、加密私鑰、Recovery 包裝私鑰、KDF salt 與參數、時間戳，皆為不透明位元組。有大小與範圍檢查（公鑰 32 bytes、salt 16 bytes、blob 上限 8 KiB、KDF 參數上限）。
- 不使用 `ExistenceCheck`：實測核心執行它時不帶 entity，會一律失敗。所以不分 create 與 update，ACL policy 只需 `read` 與 `update`。
- 驗證：Go 單元測試 16 項通過；在真實 OpenBao（userpass 兩個使用者）驗證註冊、重複註冊被拒、bob 讀不到 alice 的資料、root 被拒。

尚未做：Account 刪除端點，以及讀取他人公鑰的端點（共享階段才需要）。
