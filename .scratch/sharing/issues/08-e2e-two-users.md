# 端對端：兩位使用者與惡意伺服器

Status: open
Blocked by: 07

`dev/e2e.sh`（或獨立腳本）用真實 OpenBao 與兩個使用者跑完整流程：邀請、接受、writer 與 reader 的行為、移除與提醒、rotate-key、成員輪替與 rekey。攻擊情境：伺服器掉包公鑰、塞假 Vault、reader 寫入、被移除者偽造新版本（未輪替時被提醒，輪替後被擋）。`dev/e2e-oidc.sh` 以 Dex 驗證兩位使用者的登入。

驗收：兩支腳本全過；跑完 `docker ps | grep -c "osv-dev\|dex"` 與 `secret-tool search service open-secret-vault` 皆為 0；測試用獨立的 keyring service 名稱。
