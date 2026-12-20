# 設計：金鑰輪替（`osv rotate`）

日期：2026-12-21　狀態：已實作
延伸：ADR-0004（簽章寫入）。解決審查中的「復原不更換 Account Key Pair」（High）與 I4。

## 目標

懷疑 Recovery Code、Secret Key 或帳號金鑰外洩時，一個指令之後：

1. 換新的 X25519 與 Ed25519 金鑰、新的 Secret Key 與 Recovery Code。
2. 每個 Vault 換新的 Vault Key，所有存活 Item 的最新版本用新金鑰重新加密並簽章。
3. 舊金鑰不再能寫入伺服器，也讀不到輪替後的新內容。

舊的歷史版本仍用舊 Vault Key 加密，所以舊 Vault Key 以新 Vault Key 加密後留在 Vault 的 `key_history`，歷史版本照樣讀得到。已外洩的舊金鑰加上輪替前的伺服器備份，仍能讀到輪替前的內容；這是無法補救的，文件會明說。

## 金鑰 bundle（agent 與加密區塊內）

```
x25519 私鑰(32) || ed25519 種子(32)                      ← 與現在相同，長度 64 時沒有歷史
|| n:u8 || n × ( 舊簽章公鑰(32) || has_legacy:u8 || [舊 x25519 私鑰(32)] )
```

- 歷史的簽章公鑰：客戶端用來驗證輪替前簽署的歷史版本。放在加密區塊內，所以伺服器無法竄改。
- 舊 x25519 私鑰（`legacy`）只在「輪替進行中」存在：讓還沒搬移的 Vault 仍然讀得到，搬移失敗可以續做。全部完成後由收尾步驟移除。

## 外掛

- Account 更新若換了 `signing_public_key`：`signature` 由**新**金鑰簽（持有證明），另需 `rotation_signature`，由**已儲存的舊**金鑰對「`account-rotation/v2` ‖ 舊公鑰 ‖ 帳號訊息」簽章。兩個都驗過才接受。沒換金鑰時行為不變。
- Vault 更新可帶 `wrapped_vault_key`（取代呼叫者的成員項目）與 `key_history`；兩者都在簽章訊息內（`key_history` 的雜湊）。

## 輪替流程

1. 以目前憑證解鎖，產生新金鑰（歷史＝舊的簽章公鑰與舊 x25519 私鑰）、新 Secret Key、新 Recovery Code；先寫出新的 Kit 與 Recovery Code 檔案。
2. 上傳新的 Account（雙重簽章）。此後外掛只認新簽章金鑰。結果不確定時沿用 F6 的處理。
3. 逐個 Vault：新 Vault Key；metadata 重新加密；包裝給新公鑰；`key_history = AEAD(新 VK, 舊 VK 們)`；簽章後更新。再逐個存活 Item 以新 Vault Key 重新加密成新版本（沿用雜湊鏈）。
4. 收尾：把 bundle 內的舊 x25519 私鑰移除，重新加密兩個區塊並上傳。

任何一步失敗都可以續做：`osv rotate --resume` 重新搬移還在舊金鑰下的 Vault 與 Item，再收尾。

## 驗證規則

- 簽章可由目前金鑰或歷史簽章公鑰驗證，但歷史金鑰簽的紀錄只在下列情況被接受為「最新」：輪替進行中（bundle 還有 legacy）。輪替完成後，最新版本與刪除標記必須是目前金鑰簽的，所以洩漏的舊簽章金鑰加上惡意伺服器也不能偽造新的最新版本或刪除標記。
- 讀歷史版本（`item_version`、`osv verify`）接受歷史金鑰，但同一條雜湊鏈上的簽章世代不能倒退。
- Item 與 Vault Key 依序嘗試目前與歷史的 Vault Key（AEAD 驗證決定哪一把）。
- 其他裝置的 agent 還握著舊 bundle：Account 簽章驗證失敗，錯誤訊息要指出「金鑰可能已在別處輪替，請 `osv lock` 後重新 `osv unlock`」。

## 測試

單元：bundle 往返與舊格式相容、Vault 輪替後新舊 Vault Key 都能解、歷史簽章在完成後不被當成最新、外掛的雙重簽章（缺一、錯一都拒絕）。
情境（假伺服器）：輪替前後的讀取、洩漏的舊金鑰簽的最新版本被拒絕。
端對端：真實 OpenBao 上輪替，舊 Secret Key 與舊 Recovery Code 失效，歷史版本仍可讀，舊簽章金鑰寫入被外掛拒絕，中斷後 `--resume`。

## 實作紀錄

- `osv rotate [--resume]`、`osv passwd` 已完成。外掛：帳號更新的雙重簽章（新金鑰簽帳號訊息、舊金鑰簽「同意輪替」），Vault 更新可帶 `wrapped_vault_key` 與 `key_history`（兩者都在簽章內）。
- Vault 簽章訊息新增 `key_history` 的雜湊，測試向量因此重新產生（schema v2 尚無真實資料）。
- 驗證：Rust 與 Go 的單元與情境測試（含中斷續做、洩漏的舊簽章金鑰偽造「最新版本」與刪除標記被拒絕、持舊金鑰的裝置得到明確提示）；`dev/e2e.sh` 在真實 OpenBao 上輪替後驗證舊 Secret Key 與舊 Recovery Code 失效、歷史版本可讀、`osv verify` 通過、新的 Recovery Code 可用。
- 限制：輪替前的伺服器備份加上已外洩的舊金鑰，仍能讀到輪替前的內容；歷史版本不會被重新加密。已刪除 Item 的歷史版本同樣留在舊 Vault Key 底下。
- `osv passwd` 只換 Master Password（新 salt）：Secret Key、Recovery Code 與金鑰都不變。
