# Open Secret Vault 第一版

OpenBao secrets engine 外掛（Go）加 Rust CLI（`osv`），端到端加密，單人使用。詞彙見 `/GLOSSARY.md`，決策見 `/docs/adr/`。

## 範圍

- 包含：註冊（Secret Key、Account Key Pair、Recovery Code、Emergency Kit）、Unlock、Vault 與 Item 的 CRUD、Version 歷史、`read op://` 風格的 Secret Reference、`run --`、CSV 匯入、Recovery Code 復原。
- 不含：共享、群組、service account、附件、`.1pux`、瀏覽器擴充。
- Item 欄位型別：text、concealed、url、otp 設定值。

## 設計要點

- 所有加解密在 CLI 端，外掛只存 Envelope（ADR-0001）。
- Login 走 OpenBao OIDC（Google），Unlock 走 Master Password 加 Secret Key（ADR-0002）；自動化測試用 userpass 或 JWT。
- 復原只靠 Recovery Code（ADR-0003）。
- 金鑰階層：Master Password 加 Secret Key → Argon2id → Account Unlock Key → Account Key Pair → Vault Key → Item Key → Item。
- Argon2id 參數存在 Account Envelope，預設 64 MiB、3 次、並行度 4。
- 密碼學：RustCrypto，XChaCha20-Poly1305、X25519 加 HPKE。
- Vault Key 一律用成員公鑰包裝，即使只有一位成員。
- 外掛路徑：`accounts/`、`vaults/`、`vaults/<id>/items/`、`vaults/<id>/items/<id>/versions/`；寫入帶 `expected_version`；無需明文的端點一律不做。
- Audit 用 OpenBao 內建 audit device。
- 預設 Mount 為 `osv/`。
- 本地 agent（Unix socket，0600）保管解開的金鑰，閒置 30 分鐘清除；Secret Key 存在 OS keyring。
- repo：`plugin/`、`cli/`（Cargo workspace，含獨立的 `crypto` crate）、`dev/`、共用的 test vectors。
