# crypto crate 與測試向量

Status: resolved
Blocked by: 無

無 I/O 的 Rust crate：Argon2id 導出 Account Unlock Key、XChaCha20-Poly1305 加解密、HPKE key wrap、Secret Key 與 Recovery Code 的產生與格式。測試向量放共用目錄。

驗收：單元測試與測試向量全過；KDF 參數可由輸入帶入。

## Answer

已完成：`cli/crypto`（模組 `kdf`、`aead`、`wrap`、`codes`）。`cargo test` 10 項全過，`cargo clippy --all-targets` 無警告。

- KDF：Argon2id 後以 Secret Key 為 salt 經 HKDF-SHA256 混合；參數由呼叫端傳入。
- AEAD：XChaCha20-Poly1305，輸出 `nonce || ct || tag`，AAD 由呼叫端綁定。
- Key wrap：HPKE（X25519、HKDF-SHA256、ChaCha20-Poly1305）。
- Secret Key 前綴 `OSV1`、Recovery Code 前綴 `OSVR1`，各 16 bytes；Recovery Key 由 Recovery Code 經 HKDF 導出。
- 測試向量在 `/testvectors/{kdf,aead}.json`，由 `cargo run -p crypto --example gen_vectors` 產生。

限制：向量由本實作自行產生，只能偵測回歸，尚未用第二個獨立實作交叉驗證。HPKE 的包裝沒有固定向量，因為 `single_shot_seal` 使用隨機數。
