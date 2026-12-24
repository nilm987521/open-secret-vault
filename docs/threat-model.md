# 威脅模型與已知限制

這份文件說明 Open Secret Vault 防得住什麼、防不住什麼。對應的設計決定見 `docs/adr/`。

## 防得住的

| 攻擊者 | 能做的事 | 為什麼沒用 |
| --- | --- | --- |
| 拿到 OpenBao 儲存內容（備份、磁碟、管理員） | 讀所有資料 | 全部是密文；解密需要 **Master Password** 加 **Secret Key**（ADR-0001） |
| 惡意或被入侵的伺服器 | 偽造、回滾、隱藏、竄改資料 | 每筆寫入都簽章，CLI 讀取時驗證；同一裝置會記得看過的最新版本（ADR-0004） |
| 偷到 OpenBao token | 登入 OpenBao | 不能解鎖（登入與解鎖分開，ADR-0002），也不能偽造寫入（沒有 Signing Key） |
| 偷到 Recovery Code 以外的單一憑證 | 解鎖 | 解鎖需要密碼加 Secret Key |

## 防不住的

### 同一使用者底下執行的惡意程式（F15）

agent 把解開的帳號金鑰放在記憶體，CLI 每次執行時向它取回。agent 只接受相同 uid 的連線，並設了 `PR_SET_DUMPABLE=0`、關閉 core dump、用 `mlock` 避免換出到 swap。

這些防不了跟你同一個 uid 的惡意程式：它能讀你的 `~/.config`、keyring（登入後已解鎖）、用 `ptrace` 以外的方式讀 `/proc/<pid>/mem`（取決於系統的 `ptrace_scope`），或直接對 agent 的 socket 說話並取回金鑰。**一台已被入侵的使用者帳號，沒有任何以使用者權限執行的密碼管理員能自保**；這份威脅模型不嘗試防禦它。

縮小影響的做法：
- agent 閒置逾時就清掉金鑰（預設 30 分鐘；休眠時間也計入），不用時 `osv lock`。
- 需要更強隔離時，把 CLI 放在另一個 uid 或容器內執行。

不做 `ssh-agent` 式的「agent 代為簽章與解密、永不交出私鑰」，因為 `Session` 需要在本機驗證歷史版本、解開舊 Vault Key 並輪替，這會讓 agent 變成完整的金鑰後端；而同 uid 的攻擊者在那個設計下仍然能叫 agent 解密任何東西。收益不抵複雜度。

### 沒有 keyring 時，Secret Key 存在檔案裡（F18）

有作業系統 keyring（libsecret 等）時，**Secret Key** 存在 keyring，與密碼是兩個獨立的因子。沒有時 CLI 會警告，並把它存成 `0600` 的檔案（目錄 `0700`、原子替換）。此時：

- 偷到整個家目錄的人同時拿到 Secret Key 與加密過的資料，只剩 **Master Password** 擋著，Secret Key 的額外強度（讓離線暴力破解不可行）**不再成立**。
- `osv status` 會顯示 Secret Key 存放在 `File`。

建議：伺服器或無頭環境改用 `--ask-secret-key`，每次解鎖時從 Emergency Kit 輸入，不存在本機。

### 新裝置無法發現整個伺服器被回滾

**Seen-state** 只存在本機。第一次使用的裝置沒有「看過的最新版本」，伺服器可以給它一份舊的、但簽章正確的資料。有測試固定這個行為。

### 輪替前的備份加上外洩的舊金鑰

`osv rotate` 之後，舊的歷史版本仍在舊的 Vault Key 底下。拿到輪替前的伺服器備份、又拿到舊 Vault Key 的人，仍能讀到輪替前的內容。

## 共享（ADR-0005）

### 防得住的

- 惡意伺服器掉包成員公鑰：公鑰必須經 **Fingerprint** 核對並釘在本機才會被信任；邀請是雙向核對，被邀請者接受前會核對 owner。
- 偷到 token 的人改成員名單：名單由 owner 的 **Signing Key** 簽章，外掛與 CLI 都驗證。

### 防不住的

- **被移除者與惡意伺服器串通**：移除成員不強制輪替 **Vault Key**。被移除者仍持有舊 **Vault Key** 與舊簽章金鑰，可偽造看起來合法的新版本，並謊報舊的 `vault_version`。只有輪替 **Vault Key**（`osv vault rotate-key`）能擋住。移除時 `rotation_pending` 旗標會簽進 **Vault** 紀錄，`vault list`、`vault show` 與每次寫入都顯示提醒，但不阻擋。
- **被移除者保留已見過的內容**，以及他手上的舊 **Vault Key** 能讀的所有歷史版本。
- **reader 的唯讀只是政策**：他持有 **Vault Key**，外掛會拒絕他的寫入、客戶端會拒絕他簽的版本，但密碼學上無法阻止。
- **新成員看得到全部歷史**，包括邀請之前的版本。要限制就另建 **Vault** 並複製需要的 **Item**。
- **未核對指紋就接受**：這是使用者的操作，工具只能強制顯示並要求確認。新裝置沒有釘選，必須重新核對。
- 成員這一階段不能自行退出，只能由 owner 移除。
- 非 owner 成員 `osv rotate` 後，共享 **Vault** 要等 owner 核對新指紋並執行 `osv member rekey`；期間舊的 x25519 私鑰留在 bundle 內，`osv status` 列出還在等待的 **Vault**。

## 資源限制（F11）

外掛無法分辨登入的人是不是惡意。OIDC role 若沒有用 `bound_claims` 限制網域或帳號，任何能通過 IdP 的人都能寫資料。外掛因此設有上限：

| 項目 | 上限 |
| --- | --- |
| 每個帳號建立的 Vault 數 | 100 |
| 每個帳號加入的（別人的）Vault 數 | 100 |
| 每個 Vault 的成員數 | 20 |
| 每個 Vault 的 Item 數（含已刪除） | 10,000 |
| 每個 Item 的版本數 | 1,000 |
| 每個 Vault 所有版本的總位元組 | 512 MiB |
| 單一 envelope | 256 KiB |

**部署時請在 OIDC role 設定 `bound_claims`**（例如限制 `email` 或 `hd`），上限只是最後一道防線。

## 網路

- 不跟隨 HTTP 轉址（會把 token 帶給別的主機）。
- 預設信任作業系統的憑證庫，企業私有 CA 因此可用。要固定在特定 CA，設環境變數 `OSV_CA_FILE` 指向 PEM 檔；此時只信任該檔裡的憑證。檔案無法讀取或不含憑證會直接報錯，不會退回系統憑證庫。
- 加密參數：伺服器提供的 KDF 參數受上限約束（256 MiB、10 次、16 路），低於下限也會拒絕；超出預設值時 `unlock` 會先顯示即將使用的參數。
