# 端對端：兩位使用者與惡意伺服器

Status: resolved
Blocked by: 07

`dev/e2e.sh`（或獨立腳本）用真實 OpenBao 與兩個使用者跑完整流程：邀請、接受、writer 與 reader 的行為、移除與提醒、rotate-key、成員輪替與 rekey。攻擊情境：伺服器掉包公鑰、塞假 Vault、reader 寫入、被移除者偽造新版本（未輪替時被提醒，輪替後被擋）。`dev/e2e-oidc.sh` 以 Dex 驗證兩位使用者的登入。

驗收：兩支腳本全過；跑完 `docker ps | grep -c "osv-dev\|dex"` 與 `secret-tool search service open-secret-vault` 皆為 0；測試用獨立的 keyring service 名稱。

## Answer

- **`dev/e2e-sharing.sh`**（新）：真的 OpenBao 與外掛、四位使用者（alice 是 owner，bob writer，carol reader，mallory 是陌生人）。所有 `osv` 都經過 `dev/evil_proxy.py`：一個沒有任何金鑰的 HTTP 代理，平常原封不動轉發，腳本需要時才打開規則改寫回應。這就是「惡意伺服器」能做的事。
- 涵蓋的攻擊，每一項都是「攻擊真的發生了，客戶端或外掛拒絕」：
  1. reader 寫入：客戶端拒絕，外掛也回 403（直接打 API）。
  2. mallory 自己建一個 Vault 邀請 bob：bob 看到的是 mallory 的指紋而不是 alice 的；用 alice 的指紋接受會被拒；沒接受之前讀不到。
  3. 伺服器掉包成員公鑰：owner、被掉包的成員、第三人都在簽章檢查擋下。
  4. 移除 bob 之後，伺服器清掉 `rotation_pending` 或 `former_members`：簽章不符，提醒不會被藏起來。
  5. 被移除的 bob 偽造新版本，誠實地標示移除之後的 `vault_version`：被擋。
  6. 同一個偽造，謊報舊的 `vault_version`、Vault Key 尚未輪替：**接受**（已知的殘餘風險，見威脅模型），唯一的防線是 `rotation pending` 提醒，腳本也驗證提醒還在。
  7. `osv vault rotate-key` 之後同一個偽造被擋（"forged by a former member"），而且被拒絕的偽造不會污染本機狀態：真版本隨後仍讀得到。
- 偽造工具是 `cli/osv/examples/forge_item.rs`：以被移除者帶走的 Vault Key 與簽章金鑰，用真的加密與簽章做出偽造版本。不是產品的一部分。
- 成員輪替與 rekey、owner 輪替的真外掛流程已在 issue 07 加進 `dev/e2e.sh`。
- `dev/e2e-oidc.sh`：Dex 多了第二個帳號（bob@example.com），腳本以兩個不同的 OIDC 身分登入、各自註冊，確認 Share Code 不同、彼此看不到對方的 Vault。（OIDC 登入後的邀請流程不在這裡重跑：它跟登入方式無關，已由 `e2e-sharing.sh` 以 userpass 涵蓋。）
- CI 的 e2e job 加上 `dev/e2e-sharing.sh`。
- 順手修的一個錯：`verify_item` 以前在解密與異常檢查之前就把版本記進 Seen-state，被拒絕的偽造版本會讓之後的真版本被當成「回滾」而失敗。現在全部檢查通過才記錄。

驗證：突變測試——關掉客戶端的異常規則，腳本在「輪替之後偽造被接受」失敗；關掉簽章者的移除檢查，腳本在「移除之後簽的版本被接受」失敗。`dev/e2e-sharing.sh` 連跑多次通過，`dev/e2e-oidc.sh` 通過兩次，`dev/e2e.sh` 通過；每次結束後 docker、keyring、代理程序都清乾淨。
