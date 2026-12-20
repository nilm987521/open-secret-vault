# CLI：註冊

Status: resolved
Blocked by: 01, 03, 05

產生 Secret Key、Account Key Pair、Recovery Code，上傳 Envelope，輸出 Emergency Kit。

驗收：註冊後可 unlock；伺服器端資料中不含任何明文或金鑰。

## Answer

已完成：`osv register` 與 `osv unlock`（`account.rs`、`api.rs`、`kit.rs`、`main.rs`）。`cargo test` 與 `cargo clippy --all-targets` 全過。

註冊流程
1. 檢查 OpenBao 上是否已有 Account，有就中止（避免本機 Secret Key 被覆蓋而孤立）。
2. Master Password 至少 10 字元，互動輸入需輸入兩次；`--password-stdin` 供腳本與測試。
3. 產生 Secret Key、Recovery Code、salt、Account Key Pair；以 Argon2id 加 Secret Key 導出 Account Unlock Key，加密私鑰；另以 Recovery Key 再包一份。兩份密文的 AAD 都綁定公鑰，換進別的 Account 的密文會解密失敗。
4. 先寫 Emergency Kit（0600，不覆蓋既有檔案），再上傳；上傳失敗會刪除 Kit。最後才把 Secret Key 存入 keyring。
5. Secret Key 與 Recovery Code 不會印在終端機，只在 Kit 中。

解鎖流程：取 Account、驗證 KDF 參數（下限 19 MiB 與 2 次迭代，上限 1 GiB 與 100 次，防降級與耗盡記憶體）、解出私鑰、確認與公鑰相符，再交給 agent。本機沒有 Secret Key 時會提示輸入並在成功後存起來（新裝置流程）。密碼或 Secret Key 錯誤時訊息不區分。

驗證：在真實 OpenBao 上註冊、重複註冊被拒、伺服器資料中找不到 Secret Key、Recovery Code 或密碼、錯誤密碼被拒、unlock 與 lock 反覆切換、移除本機 Secret Key 後以輸入方式解鎖。測試中寫入真實 keyring 的項目已清除。

連帶修正 agent：`Stop` 現在先移除 socket 再回覆，`lock` 之後立刻 `unlock` 不會連到正在關閉的舊 agent；`osv status` 在 agent 關閉瞬間不再報錯。

限制與後續
- OpenBao token 目前只從 `OSV_TOKEN` 或 `BAO_TOKEN` 取得，沒有 `osv login`，見 issue 11。
- 尚未實作更改 Master Password；復原流程在 issue 09。
- keyring 已實測可用（Secret Service），但在無桌面環境（例如 SSH 伺服器）會退回檔案。
