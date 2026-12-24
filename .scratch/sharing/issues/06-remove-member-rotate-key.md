# 移除成員、rotation_pending 與 `osv vault rotate-key`

Status: resolved
Blocked by: 05

`osv member remove`：把成員移到 `former_members`，設 `rotation_pending`，簽新名單，並印出提醒與建議指令。`osv vault list/show` 與每次寫入該 Vault 都提示「尚未輪替」，不阻擋。`osv vault rotate-key <vault>` 只輪替單一 Vault 的 Vault Key（沿用 `rotate` 的 `key_history` 與 `--resume`），完成後清除旗標。

驗收：旗標在簽章內，伺服器移除它會被偵測；rotate-key 之後被移除者的舊 Vault Key 不能解開新版本；中斷後 `--resume` 可接續。

## Answer

- **`osv member remove <vault> <entity>`**（只有 owner）：從名單拿掉，記進 `former_members`（`removed_at` 是新的 Vault 版本），`rotation_pending` 設為 true，重新簽章。印出提醒：對方手上還有舊 Vault Key，建議執行 `osv vault rotate-key`。對方立刻讀不到；他的 `vault list` 會說「可能被藏起來、刪除，或 owner 把你移除了」。不能移除 owner 或不在名單的人。
- **外掛**：移除成員的更新必須同時把 `rotation_pending` 設為 true，否則 400（`TestRemovingAMemberRequiresTheRotationPendingFlag`）。旗標在簽章內，伺服器之後拿掉它或拿掉 `former_members` 都會讓簽章對不上（`the_pending_flag_is_signed_so_the_server_cannot_hide_it`）。
- **提醒**：`vault list` 在尚未輪替的 Vault 後面加 `(vault key rotation pending)`；`item create/edit/delete` 與 `import csv` 每次寫入都在 stderr 提醒（不阻擋），owner 看到指令，其他成員看到「請 owner 執行」。
- **`osv vault rotate-key <vault>`**（只有 owner），三步，可以中斷後重跑同一個指令：
  1. 換新的 Vault Key，metadata 重新加密，重新包裝給每位目前的成員，舊 Vault Key 接在 `key_history`，`rotation_pending` 維持 true。
  2. 把每個存活 Item 的最新版本用新的 Vault Key 重新加密成新版本（由 owner 簽章）。
  3. Item 都搬完才清除 `rotation_pending`（版本 + 1）。
  接續：若發現有 Item 還在舊 Vault Key 底下，就跳過第 1 步直接續搬，不會再換一次 Vault Key（`an_interrupted_vault_key_rotation_resumes_without_rotating_again`）。第 2 步與第 3 步之間中斷時，重跑會再完整輪替一次（多一把 `key_history`，無害）。
  `osv rotate` 的搬移現在與它共用同一段重新加密的程式（`reencrypt_items`）。
- **輪替完成後，舊 Vault Key 偽造的新版本被擋下**：ADR-0005 的殘餘風險說「被移除者與惡意伺服器串通，用舊 Vault Key 加密、舊簽章金鑰簽、謊報舊的 `vault_version`」只有輪替能擋。要真的擋住，客戶端新增規則：Vault 不在輪替中（`rotation_pending` 為 false，帳號也不在輪替中）時，最新版本若只能用「舊」Vault Key 解開，就拒絕並說明可能是前成員偽造。未輪替時同樣的偽造會通過，只有提醒（`after_the_key_is_rotated_a_forged_version_under_the_old_key_is_rejected` 兩種情況都測）。取捨：一個持有過期 Vault 資訊的寫入者若在輪替進行到一半時寫入，那個版本會在清除旗標後被拒，需要 owner 再跑一次 `rotate-key`（它會把還在舊 Vault Key 底下的 Item 搬過去）。
- 被移除之前寫的版本仍可驗證；被移除後、誠實申報 `vault_version` 的版本被拒（`signer_keys` 的邊界在 04 已測）。

驗證：`go vet` 與 `go test -race ./...` 通過；`cargo clippy --all-targets -- -D warnings` 乾淨、`cargo test` 全過（169 個，`tests/sharing.rs` 共 15 個情境）。突變測試：移除不設旗標、輪替不重新包裝、輪替丟掉 `key_history`、旗標永不清除、續跑時再換一次金鑰、拿掉舊金鑰異常規則、Item 不搬移、外掛不要求旗標，對應的測試都會失敗。`dev/e2e.sh` 新增「remove and rotate the vault key」段落（真外掛，兩位使用者）並連跑多次通過。

e2e 腳本的修正：共享段落一開始用了 `cmd | grep -q`，在 `pipefail` 下偶爾因為 SIGPIPE 誤判失敗（腳本裡早就記過這個坑），改成先存進變數再比對（`has` 函式）。
