# CLI：Recovery Code 復原

Status: resolved
Blocked by: 06

用 Recovery Code 取回 Account Key Pair，更換 Secret Key 與 Master Password，舊 Secret Key 作廢。

驗收：復原後舊 Secret Key 無法解鎖，Vault 內容仍可讀。

## Answer

已完成：`osv recover [--kit-path F] [--stdin]`，以及 `account::rekey`。單元測試、`cargo clippy --all-targets`、`dev/e2e.sh` 全過。

流程
1. 取得伺服器上的 Account，先在本地以 Recovery Code 解出私鑰；Recovery Code 錯誤時不對伺服器做任何寫入，也不產生 Emergency Kit（e2e 驗證，且原密碼仍可解鎖）。
2. 設定新的 Master Password（同註冊的長度規則，互動輸入需輸入兩次）。
3. 換掉 Secret Key、Master Password、salt，並產生新的 Recovery Code；Account Key Pair 不變，所以已用公鑰包裝的 Vault Key 不必重新包裝，Vault 內容原樣可讀。
4. 先寫入新的 Emergency Kit，再以 `expected_version` 更新伺服器；失敗則刪除 Kit。成功後新的 Secret Key 存入 keyring，並直接解鎖 agent。

驗證（含真實 OpenBao 與 keyring）
- 復原後：舊密碼、舊 Secret Key、舊密碼加舊 Secret Key、新密碼加舊 Secret Key 全都無法解鎖；新密碼加新 Secret Key 可解鎖並讀回復原前建立的 Item。
- 舊 Recovery Code 對新資料無效，新的有效（單元測試）。

限制
- 復原不更換 Account Key Pair。若舊的 Recovery Code 曾外洩，且攻擊者也曾取得復原前的伺服器資料，他手上有舊的「Recovery 包裝的私鑰」，仍能解出同一把私鑰，進而解開 Vault Key。要真正切斷需要輪替 Account Key Pair 並重新包裝所有 Vault Key，外掛目前沒有更新成員 Vault Key 的端點，現在由 `osv rotate` 處理（見 .scratch/security-review-1/design-rotation.md）。
- 還沒有 `osv passwd`（知道舊密碼時更改密碼）；`account::rekey` 已可直接重用。
- 其他裝置上存的 Secret Key 會失效，那些裝置的 `osv unlock` 會失敗；改用 `osv unlock --ask-secret-key` 輸入新的 Secret Key 即可（成功後會覆蓋本機存放的舊值）。
