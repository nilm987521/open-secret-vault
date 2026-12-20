# CLI：osv login（Google SSO）

Status: resolved
Blocked by: 06

目前 `osv` 只從 `OSV_TOKEN` 或 `BAO_TOKEN` 取得 OpenBao token，使用者必須自己用 `bao login` 取得。

實作 `osv login`：對 OpenBao 的 OIDC auth method（Google）完成瀏覽器流程並取得 token。決策待定：
- token 要不要快取？快取在哪（keyring 或 agent 記憶體）？有效期間如何處理？
- 沒有瀏覽器的環境（SSH）怎麼辦？

驗收：不需手動設定環境變數即可 `osv register` 與 `osv unlock`；token 不寫入設定檔或明文檔案。

## Decisions

- token 只放本地 agent 的記憶體，不寫入 keyring 或檔案。agent 結束（閒置逾時、`osv lock`、重開機）後 token 一併消失，需要重新登入。
- 登入時印出網址，使用者可在任何瀏覽器完成 Google 登入；同時在本機 127.0.0.1 監聽 callback，並可貼回瀏覽器最後停留的網址，兩者先到者為準。
- `osv unlock`、`register`、`recover` 在沒有 token 且在互動終端機時自動進入登入流程，以減輕閒置後重新登入的麻煩。
- `OSV_TOKEN`、`BAO_TOKEN` 環境變數仍優先，供腳本與 CI 使用。

## Answer

已完成：`oidc.rs`、`token.rs`，指令 `osv login`、`osv logout`，`osv status` 顯示 token 狀態。單元測試 51 項、`cargo clippy --all-targets` 無警告，`dev/e2e.sh` 與新增的 `dev/e2e-oidc.sh` 全過。

流程（與 `bao login -method=oidc` 相同的協定）
1. 向 OpenBao 的 OIDC auth method 要授權網址，印在終端機。
2. 使用者在任何瀏覽器完成登入。完成方式有兩種，先到者為準：本機操作時，`osv` 在 127.0.0.1 監聽 redirect_uri 自動接住；遠端（SSH）操作時，瀏覽器最後會停在一個載入失敗的頁面，把該頁的完整網址貼回終端機即可（也接受只貼查詢字串）。
3. 驗證 `state` 與送出的相同（防 CSRF），再把 `state`、`code`、`nonce` 交回 OpenBao 換成 token。

token 的處理
- 只存在 agent 的記憶體（含到期時間），不寫入 keyring 或任何檔案（e2e 驗證資料與設定目錄中沒有任何檔案）。agent 結束、`osv lock`、重開機都會讓它消失；`osv logout` 只移除 token，不鎖定金鑰。
- 來源優先順序：`OSV_TOKEN` 或 `BAO_TOKEN` 環境變數，其次 agent。腳本與 CI 不受影響。
- `register`、`unlock`、`recover` 在沒有 token 且位於互動終端機時，自動進入登入流程；非互動時回報錯誤並提示 `osv login`。其他指令（`vault`、`item`、`read`、`run`）不會自動登入。
- 已過期的 token 會被移除並視為未登入。

設定：`oidc_mount`（預設 `oidc`）、`oidc_role`（省略則用 OpenBao 的 default_role）、`oidc_redirect_uri`（預設 `http://localhost:8250/oidc/callback`，需與 OIDC role 的 allowed_redirect_uris 一致）；可用 config.toml 或 `OSV_OIDC_MOUNT`、`OSV_OIDC_ROLE`、`OSV_OIDC_REDIRECT_URI`。

測試環境：`dev/` 新增 Dex（`docker compose --profile oidc`）代替 Google，`oidc-up.sh` 設定 OpenBao 的 OIDC，`oidc_browser.py` 模擬使用者在瀏覽器登入。`dev/e2e-oidc.sh` 涵蓋：竄改 state 被拒絕且不留 token、貼回網址、本機監聽、用 agent token 註冊與解鎖、logout 後無法存取、lock 一併清除 token、環境變數優先。

連帶修正：一般指令現在恢復 SIGPIPE 預設行為，`osv status | head` 不再 panic（agent 保持忽略，避免客戶端斷線時被殺死）。

尚未驗證與限制
- 沒有用真正的 Google 測試。Dex 驗證了協定與流程，但 Google 的 OIDC role 設定（client ID、secret、允許的 redirect URI、`bound_audiences`、是否限定網域）要在你的 OpenBao 上自行完成；Google Cloud Console 的 OAuth client 也必須允許同一個 redirect URI。
- 沒有自動續期（`renew-self`）。token 到期後需要重新登入。
- 閒置 30 分鐘 agent 結束後，token 與金鑰一起消失，下次 `unlock` 會再引導登入一次（這是選擇「只放記憶體」的代價）。
- 預設 redirect_uri 的埠 8250 被占用時，本機監聽不會啟動，只能用貼回網址的方式。
