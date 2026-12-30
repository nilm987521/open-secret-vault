# Open Secret Vault

一個 OpenBao secrets engine 外掛，加上 Rust CLI，提供對齊 1Password 的端到端加密密碼管理。加解密只發生在 CLI 端，OpenBao 只保存密文。

## Language

### 系統組成

**OpenBao**:
承載外掛的伺服器。凡是指伺服器，一律用這個詞。
_Avoid_: Vault server, Bao server

**Mount**:
**OpenBao** 中掛載此 secrets engine 外掛的路徑。
_Avoid_: Backend, engine instance

**CLI**:
指令名稱為 `osv` 的 Rust 命令列工具，負責所有加解密並與 **OpenBao** 溝通。
_Avoid_: Client, agent

### 資料

**Account**:
一位使用者在 **Mount** 內的加密身分，擁有 **Secret Key**、一組 **Account Key Pair** 與一或多個 **Vault** 的存取權。
_Avoid_: User, profile

**Vault**:
由 **Vault Key** 保護的 **Item** 容器，是存取權限與共享的單位。這個詞專指 1Password 式的加密容器，不指 **OpenBao** 伺服器。
_Avoid_: Collection, folder, bucket

**Item**:
**Vault** 中一筆加密的紀錄，例如登入帳密或 API 憑證。標題、欄位與 tag 全部在密文內。
_Avoid_: Entry, secret, record

**Version**:
**Item** 的一次寫入結果。每次修改都新增一個 **Version**，不覆蓋舊的，供歷史與還原使用。
_Avoid_: Revision, snapshot

**Envelope**:
**Item** 或 **Vault** 的密文與其伺服器可見的最小 metadata（ID、所屬 **Vault**、版本號、時間戳、大小）。外掛只認得 **Envelope**，不認得其內容。
_Avoid_: Blob, ciphertext

**Secret Reference**:
以 `op://vault/item/field` 形式指向某個 **Item** 欄位的字串，由 **CLI** 在本地解析。
_Avoid_: Pointer, URI

### 金鑰

**Master Password**:
使用者記住的密碼，與 **Secret Key** 一起進入 KDF 以產生 **Account Unlock Key**。
_Avoid_: Passphrase

**Secret Key**:
註冊時產生、存在裝置上的高熵隨機值，用來防止 **OpenBao** 被攻破後對 **Master Password** 的離線暴力破解。
_Avoid_: Recovery key, device key

**Item Key**:
加密單一 **Item** 內容的對稱金鑰，由 **Vault Key** 包裝後與 **Item** 一起存放。
_Avoid_: Data key

**Recovery Code**:
註冊時產生、由使用者自行保管的復原憑證，用來在忘記 **Master Password** 或遺失 **Secret Key** 時取回 **Account Key Pair**。復原後 **Secret Key** 會更換。
_Avoid_: Backup code, reset code

**Emergency Kit**:
註冊時產生、可列印的檔案，內含 **Secret Key**，由使用者自行保管。**Recovery Code** 另存於一份獨立的檔案，兩者不應放在一起。
_Avoid_: Backup file

**Account Unlock Key**:
由 **Master Password** 與 **Secret Key** 經 Argon2id 導出的金鑰，用來解開 **Account Key Pair** 的私鑰。

**Account Key Pair**:
**Account** 的非對稱金鑰對。公鑰存於 **OpenBao**，私鑰以 **Account Unlock Key** 加密後存放。

**Vault Key**:
加密某個 **Vault** 內容的對稱金鑰。每位 **Member** 各有一份以其 **Account Key Pair** 公鑰包裝的副本，即使目前只有一位。輪替時舊的 **Vault Key** 以新的加密後留在 `key_history`，新 **Member** 因此讀得到全部歷史。

**Signing Key**:
**Account** 專用的簽章金鑰對，與 **Account Key Pair** 分開。私鑰跟 **Account Key Pair** 的私鑰一起加密存放，公鑰存於 **OpenBao**。所有寫入都要用它簽章。

**Rotation**:
換掉 **Account** 的 **Account Key Pair** 與 **Signing Key**、每個 **Vault** 的 **Vault Key**，以及 **Secret Key** 與 **Recovery Code**，並把存活 **Item** 的最新版本重新加密。舊的歷史 **Version** 仍可讀。懷疑憑證外洩時使用；它不同於更換 **Master Password**。
_Avoid_: Re-key（復原也會換 **Secret Key**，但不換金鑰）

**Signed Record**:
帶有 **Signing Key** 簽章的儲存紀錄（**Account**、**Vault**、**Version**、刪除標記）。**OpenBao** 外掛拒絕沒有有效簽章的寫入，**CLI** 讀取時再驗一次，不信任伺服器。

**Seen-state**:
**CLI** 在本機記錄的「每筆紀錄見過的最高版本與雜湊」，用來發現伺服器回滾或對不同裝置呈現不同內容，也保存已核對過的 **Fingerprint** 釘選。新裝置沒有 **Seen-state**，第一次讀取只能信任伺服器，也沒有任何釘選。

### 存取

**Login**:
透過 **OpenBao** 的 OIDC auth method（Google SSO）取得 token。只證明你是誰，不提供任何解密能力。
_Avoid_: Sign in, authenticate

**Unlock**:
**CLI** 在本地取得 **Account Unlock Key**（用 **Master Password** 與 **Secret Key** 導出，或以 **Quick Unlock** 取回）並解開 **Account Key Pair**。與 **Login** 是兩件獨立的事。
_Avoid_: Decrypt session, login

**Quick Unlock**:
以裝置硬體把關的本人驗證（Windows Hello、TPM 加 **Unlock PIN**、Touch ID）取回 **Sealed Unlock Key** 來 **Unlock**，代替輸入 **Master Password**。每台裝置各自啟用；過了期限或 **Account Unlock Key** 改變之後，必須再輸入一次 **Master Password**。
_Avoid_: Biometric unlock（PIN 也算）, auto unlock, remember me

**Sealed Unlock Key**:
封存在某一台裝置硬體保護下的 **Account Unlock Key**，只有通過那台裝置的驗證才取得出來。它只存在那台裝置上，**OpenBao** 不知道它的存在。
_Avoid_: Cached password, remembered password（封存的不是 **Master Password**）

**Unlock PIN**:
使用者為某台裝置的 **Quick Unlock** 設定的短密碼，由那台裝置的 TPM 檢查並限制猜錯次數，只用於 osv。Windows Hello 自己的 PIN 屬於 Windows，不是 **Unlock PIN**。
_Avoid_: PIN（單獨使用時會與 **Pin** 混淆）, passcode

### 共享

**Member**:
**Vault** 成員名單中的一位 **Account**。名單由 owner 簽章，每位 **Member** 有 **Role**、以其公鑰包裝的 **Vault Key**，以及其兩把公鑰。被移除者留在 `former_members`，只用來驗證他在被移除前寫的 **Version**；成員換掉簽章公鑰（**Rekey**）時，舊的簽章公鑰也記在這裡。
_Avoid_: User, collaborator

**Role**:
**Member** 在 **Vault** 內的權限：`owner`（管理名單、改角色、刪除 **Vault**、讀寫）、`writer`（讀寫 **Item**）、`reader`（只讀）。每個 **Vault** 只有一位 owner。**reader** 的唯讀是外掛與客戶端的政策保證，不是密碼學保證。
_Avoid_: Permission, access level

**Fingerprint**:
**Account** 兩把公鑰的短摘要（`SHA-256("osv/fingerprint/v1" ‖ public_key ‖ signing_public_key)` 的前 160 bit，8 組 4 個 base32 字元），供人在伺服器以外的管道核對。核對後釘選在本機。
_Avoid_: Hash, key ID

**Pin**:
使用者核對過 **Fingerprint** 之後，本機記下的「這個 entity 的公鑰是這兩把」，存在 **Seen-state** 的檔案裡。之後同一個 entity 的公鑰變了就警告並要求重新核對。它是使用者的信任決定，`osv state reset` 不會清掉；新裝置沒有任何 Pin。
_Avoid_: Trust, whitelist；也不要寫成 PIN（那是 **Unlock PIN**）

**Share Code**:
`osv account share-code` 輸出的字串，內含版本字首、entity ID、兩把公鑰與校驗碼，由本人交給 owner 以便邀請。接收方一律重新計算 **Fingerprint**，不信任字串裡附的。
_Avoid_: Invite code, public key

**Invitation**:
owner 把某人加入名單後，對方在 `osv invitations` 看到的待接受 **Vault**。對方核對 owner 的 **Fingerprint** 並接受之前，不解密也不顯示內容。
_Avoid_: Request, join request

**Rekey**:
owner 重新認可一位輪替過帳號金鑰的 **Member**（`osv member rekey`）：核對他新的 **Fingerprint**，把名單裡他的公鑰換成新的、用新公鑰重新包裝 **Vault Key**、舊簽章公鑰記進 `former_members`。認可之前他讀得到、寫不了。
