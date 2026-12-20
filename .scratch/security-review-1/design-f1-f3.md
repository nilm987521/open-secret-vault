# 設計：簽章寫入（F1、F2、F3）

狀態：已核准（2026-12-21），開始實作
日期：2026-12-21
對應：`report.md` 的 F1（偽造 Vault）、F2（回滾與隱藏）、F3（token 被盜即可破壞資料）
同時搭便車的格式變更：F10（Unicode 正規化）、F8（Emergency Kit 拆分）

## 1. 問題與目標

目前伺服器上的每一筆資料都是「加密但未簽章」。加密只保證伺服器看不到內容，不保證內容是使用者寫的。三個發現是同一個缺口的不同面向：

| 發現 | 缺口 |
|------|------|
| F1 | Vault Key 用 HPKE Base 模式包裝，任何知道公鑰的人都能造出客戶端會接受的 Vault |
| F2 | 伺服器能回報任意版本號、把 Item 標成已刪除、或從清單中隱藏 Item，客戶端無從分辨 |
| F3 | 外掛只檢查 token，所以被盜的 token 能覆寫 Account、刪除 Vault |

目標（驗收用）：

1. **只有 token、沒有解鎖金鑰的人，只能讀密文，不能寫入任何東西**（建立、修改、刪除 Account、Vault、Item 一律需要簽章）。這解決 F3。
2. **客戶端能驗證它讀到的每一筆記錄確實出自使用者本人**，惡意伺服器不能憑空造出 Vault、Item 版本或刪除標記。這解決 F1。
3. **客戶端能偵測回滾與分叉**：對自己見過的資料，伺服器回報較舊的版本、或同一版本出現不同內容時，必須拒絕並明確報錯。這解決 F2 的主要部分。

非目標與殘餘風險見第 8 節。

## 2. 設計概述

引入一把 **Signing Key**（Ed25519），與加密用的 X25519 金鑰對分開：

- 客戶端對每一筆寫入簽章；外掛用已註冊的簽章公鑰驗證，**驗不過就拒絕**。
- 客戶端讀取時也驗證簽章，不信任伺服器回傳的任何欄位。
- Item 的每個版本帶 `prev_hash`，形成每個 Item 的雜湊鏈。
- 客戶端在本機記錄見過的最高版本與雜湊（seen-state），用來偵測回滾與分叉。

```
Account Key Bundle（加密後存放）
 ├─ X25519 私鑰   → 解開 Vault Key（HPKE）
 └─ Ed25519 種子  → 簽章 Account 更新、Vault、Item 版本、刪除

簽章驗證者：
 ├─ 外掛：用 Account 記錄裡的 signing_public_key，擋下沒有簽章的寫入
 └─ 客戶端：用自己解開的金鑰算出的公鑰，驗證所有讀到的記錄
```

第一版只有單人使用，所以客戶端信任的簽章者只有「自己」，由解開的金鑰直接算出，不需要信任伺服器提供的公鑰。共享階段的成員公鑰信任問題見第 8 節。

## 3. 金鑰與格式（schema v2）

### 3.1 Account Key Bundle

加密的私鑰區塊（`encrypted_private_key` 與 `recovery_wrapped_private_key`）的明文由 32 bytes 的 X25519 私鑰，改為 64 bytes 的 bundle：

```
bundle = x25519_private (32) || ed25519_seed (32)
```

- 兩把金鑰獨立產生，不互相推導，之後可以各自輪替。
- 兩份密文的 AAD 仍綁定公鑰；新增綁定 `signing_public_key`。
- 另一個做法是從 X25519 私鑰用 HKDF 推導 Ed25519 種子，省去格式變更，但無法獨立輪替。

### 3.2 Account 記錄新增欄位

| 欄位 | 說明 |
|------|------|
| `signing_public_key` | Ed25519 公鑰，32 bytes |
| `signature` | 對整筆記錄（見 4.1）的簽章，64 bytes |

`schema_version` 升為 2。外掛拒絕 `schema_version != 2` 的寫入。沒有真實使用者，不做資料遷移；開發環境重建即可。

### 3.3 Vault 記錄新增欄位

`signer`（外掛填入，為寫入者的 entity id）與 `signature`。`members` 的每一項已含 `wrapped_vault_key`，一併納入簽章。

### 3.4 Item 版本記錄新增欄位

`signer`、`prev_hash`（32 bytes，第一版為全零）、`signature`。`record_hash = SHA-256(第 4 節的簽章訊息)`，下一版的 `prev_hash` 必須等於前一版的 `record_hash`。

## 4. 簽章訊息

所有訊息使用同一種確定性編碼，外掛（Go）與 CLI（Rust）必須逐位元組一致：

```
msg = "OSV-SIG" 0x00 || len(label):u8 || label || ( len(field):u32-BE || field )*
整數欄位為 8 bytes big-endian；雜湊為 32 bytes 原始值；ID 為 32 字元 ASCII。
```

簽章使用 Ed25519（RFC 8032）。Rust 端用 `verify_strict`；Go 端用標準函式庫 `crypto/ed25519`。兩邊對極端輸入的嚴格程度略有差異，客戶端較嚴格，這個方向是安全的。

### 4.1 Account（label `account/v2`）

欄位依序：`version`、`schema_version`、`public_key`、`signing_public_key`、`SHA-256(encrypted_private_key)`、`SHA-256(recovery_wrapped_private_key)`、`kdf_salt`、`kdf_memory_kib`、`kdf_iterations`、`kdf_parallelism`。

- **註冊**：`version = 1`，由記錄中新的 `signing_public_key` 自己簽（證明持有私鑰）。
- **更新**（換密碼、復原）：`version = expected_version + 1`，由**目前已儲存的**簽章金鑰簽。這讓簽章金鑰將來可以輪替：舊金鑰簽署一筆帶有新公鑰的記錄。

### 4.2 Vault（label `vault/v2`）

欄位依序：`vault_id`、`version`、`SHA-256(encrypted_metadata)`、`members_digest`、`signer`。

`members_digest = SHA-256` 以 entity id 排序後，逐一串接（entity id、role、`SHA-256(wrapped_vault_key)`）。

### 4.3 Vault 刪除（label `vault-delete/v2`）

欄位依序：`vault_id`、`expected_version`、`signer`。

### 4.4 Item 版本（label `item/v2`）

欄位依序：`vault_id`、`item_id`、`version`、`prev_hash`、`envelope_hash`（刪除標記時為全零）、`deleted`（0 或 1）、`signer`。

刪除標記本身也是簽章過的版本，伺服器無法偽造。

## 5. 外掛行為（Go）

所有寫入路徑新增 `signature`（base64）參數；`signer` 一律是呼叫者的 entity id，不接受客戶端指定。

| 路徑 | 外掛檢查 |
|------|---------|
| `PUT accounts/me`（註冊） | `schema_version == 2`；簽章可由記錄內的 `signing_public_key` 驗證 |
| `PUT accounts/me`（更新） | 同上，並且簽章必須能由**已儲存**的 `signing_public_key` 驗證；`expected_version` 相符 |
| `PUT vaults/<id>`（建立與更新） | 簽章可由呼叫者的已註冊簽章公鑰驗證；呼叫者必須是 owner |
| `DELETE vaults/<id>` | 簽章（`vault-delete/v2`）可驗證；`expected_version` 相符 |
| `PUT vaults/<id>/items/<id>` | 簽章（`item/v2`）可驗證；`prev_hash` 等於目前 head 的 `record_hash`（第一版為全零）；版本必須是 head + 1 |
| `DELETE vaults/<id>/items/<id>` | 同上，`deleted = 1`；信封為空 |

讀取路徑額外回傳 `signature`、`signer`、`prev_hash`、`signing_public_key`，客戶端自己驗證，不信任外掛的檢查結果。

結果：**持有 token 但沒有簽章金鑰的人，完全無法寫入。** 他仍然可以讀走所有密文，這是 zero-knowledge 設計本來就接受的。

## 6. 客戶端行為（Rust）

### 6.1 寫入

每次寫入前，從 agent 取得 bundle，對第 4 節的訊息簽章後連同請求送出。agent 中保存的金鑰從「X25519 私鑰」變為「bundle」。

### 6.2 讀取與驗證

| 讀到的東西 | 驗證 |
|-----------|------|
| Account | 簽章可驗證；解密出的 bundle 所含的簽章公鑰必須等於記錄中的 `signing_public_key` |
| Vault | 簽章可由**自己的**簽章公鑰驗證；`members` 中不得有自己以外、未經簽章涵蓋的項目 |
| Item 版本 | 簽章可驗證；`prev_hash` 與前一版的 `record_hash` 吻合（讀取歷史時逐版檢查）；版本號、`deleted` 皆來自已簽章的內容 |

驗證失敗一律視為錯誤，訊息指出是哪一項（Vault、Item、版本），並建議使用者聯絡伺服器管理者；不會靜默忽略。

### 6.3 Seen-state（本機的已見狀態）

檔案：`<data_dir>/state/<hex(profile)>.json`，權限 0600、原子替換。內容只含非機密的中繼資料：

```
{ "account": {version, hash},
  "vaults": { "<vault_id>": {version, hash} },
  "items":  { "<vault_id>/<item_id>": {version, hash} } }
```

規則：

- 每次成功驗證一筆記錄後，把「最高版本與其 `record_hash`」寫入（取最大值合併，多個 `osv` 行程同時寫入不會互相倒退）。
- 讀到的版本**低於**已見版本：報告回滾。
- 讀到的版本**等於**已見版本、但雜湊不同：報告分叉（伺服器對不同客戶端呈現不同內容）。
- 新裝置沒有 seen-state：第一次讀取採 trust-on-first-use，並在報告中明講這個限制。
- 逃生出口：`osv state reset [--vault V]`，用於使用者合法地從備份還原伺服器之後。

### 6.4 其他指令

- `osv verify [vault]`：走訪 Vault 內所有 Item 的所有歷史版本，驗證簽章與雜湊鏈，並更新 seen-state。用於稽核與還原後的檢查。
- 既有指令的行為不變；`item edit` 的三方合併與重試照舊，只是重試時要重新簽章（版本與 `prev_hash` 都變了）。

## 7. 搭便車的格式變更（同一次 schema v2）

資料格式本來就要升版，下面兩項改動很小，趁沒有真實使用者時一併做。

- **F10：Master Password 先做 NFKC 正規化**再進 Argon2，並把這個規則寫進 schema v2 的定義。長度檢查維持以字元計。
- **F8：Emergency Kit 拆成兩份。** Secret Key 一份，Recovery Code 另一份（獨立檔案、獨立列印頁），並移除「寫下 Master Password」的欄位。這是 CLI 的輸出變更，不影響資料格式，但屬於同一個安全面向。

## 8. 殘餘風險與非目標

這個設計之後仍然存在的限制，需要在文件中明講：

1. **新裝置上的整體回滾。** 沒有 seen-state 的裝置，無法分辨「伺服器整個還原到較舊但內部一致的快照」。要防這個需要外部錨點（例如定期把最新雜湊貼到另一個地方），不在範圍內。
2. **隱藏 Item。** 只有鏈與簽章而沒有 per-vault manifest 時，伺服器可以把某個從沒被這台裝置見過的 Item 從清單中拿掉，客戶端看不出來。已見過的 Item 若消失，seen-state 會偵測到。完整解法是 per-vault 簽章 manifest（見待決定事項 Q1）。
3. **可用性攻擊。** 伺服器可以拒絕服務、刪除整個儲存、或扣住寫入。簽章只能讓這些攻擊「被發現」，不能防止。
4. **簽章金鑰外洩。** 取得 bundle 的人可以任意簽章。需要金鑰輪替機制（簽章金鑰輪替已預留：第 4.1 節允許舊金鑰簽署帶新公鑰的記錄；Account Key Pair 輪替與 Vault Key 重新包裝仍待設計）。
5. **共享階段的簽章者信任。** 第一版只信任自己。多人共享時，成員的簽章公鑰必須經由帶外驗證（指紋比對）或由 owner 簽署的邀請來信任，不能信任伺服器提供的公鑰。目前的欄位（`signer`、`members_digest`）已為此預留。
6. **同 uid 的惡意軟體**能從 agent 取得 bundle（F15），簽章保護不到這個情境。

## 9. 測試計畫

1. **跨語言測試向量**（放 `/testvectors/signing.json`）：Rust 產生第 4 節各種訊息的簽章，Go 外掛驗證通過；反向也一樣。這同時回應了審查中「向量由自己產生、缺少獨立實作交叉驗證」的 Medium 項目。
2. **外掛**：沒有簽章、簽章錯誤、用別人的金鑰簽、重放舊的更新、`prev_hash` 不連續、版本跳號，一律被拒；並行寫入仍然恰好一個成功。
3. **CLI**：啟用 `f1_forged_vault_is_rejected`（目前標為 `#[ignore]`）；伺服器偽造的 Item 版本、偽造的刪除標記被拒；回滾與分叉被偵測；`osv state reset` 之後恢復正常。
4. **端對端**：用真實 OpenBao 驗證「只有 token 的攻擊者無法建立、修改、刪除 Account、Vault、Item」（用 `curl` 帶著有效 token 但不帶簽章，每一種都要失敗）。
5. 所有既有的端對端測試維持通過。

## 10. 實作順序

1. `crypto` crate：Ed25519 簽章與驗證、第 4 節的訊息編碼、bundle，以及跨語言測試向量。
2. 外掛：schema v2、簽章驗證、`prev_hash` 檢查，以及 Go 端的向量測試。
3. CLI：bundle 與 agent、所有寫入簽章、所有讀取驗證、seen-state、`osv state`、`osv verify`。
4. F10、F8 與端對端測試；移除 F1 測試的 `ignore`；更新 `report.md` 的狀態、ADR 與詞彙表。

## 11. 已決定事項

- Q1：第一版不做 per-vault manifest；「新 Item 可被隱藏」列為殘餘風險（第 8 節）。
- Q2：簽章金鑰獨立產生，bundle 為 64 bytes。
- Q3：F8（Kit 拆成兩份）與 F10（NFKC）一併在 schema v2 做。
- Q4：不做舊資料遷移，開發環境重建。
- 已新增 ADR-0004 與詞彙表條目（Signing Key、Signed Record、Seen-state）。

## 12. 實作紀錄（與設計的差異）

已完成，與草案不同之處：

- 外掛的 `accounts/me` 回應多一個 `entity_id`：簽章訊息含 signer，而客戶端沒有別的辦法知道自己的 entity id。伺服器若竄改它，只會讓簽章驗證失敗。
- `Session` 每次開啟都會取回並驗證 Account（簽章與版本單調），因此每個指令多一次請求，但 Account 的回滾也能被發現。
- Vault 的回應附上完整的 `members` 清單，客戶端用它重算 `members_digest` 驗證簽章，並使用其中屬於自己的那一份包裝金鑰。
- 被藏起來的 Item 偵測：見過、卻不在清單裡的 Item，客戶端往後探測版本，必須找到一個簽章有效的刪除標記，否則報告被隱藏。
- 新增指令：`osv verify [vault]`（走訪所有版本驗證簽章與雜湊鏈）、`osv state reset [--vault ID]`。
- F8 一併完成：Emergency Kit 只含 Secret Key，Recovery Code 在 `--recovery-path` 指定的獨立檔案。F10 一併完成（NFKC）。
- agent 內保存的金鑰名稱改為 `account.keys`，值是 64 bytes 的 bundle。

仍未做：Account Key Pair 與簽章金鑰的輪替、`osv passwd`、per-vault manifest、外掛端保留舊版本與 Vault 延遲刪除。
