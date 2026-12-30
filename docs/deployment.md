# 部署流程手冊

給管理者：怎麼把 Open Secret Vault 架在自己的 OpenBao 上，並讓使用者開始用。威脅與限制見 [threat-model.md](threat-model.md)。

## 先讀這一段：哪些步驟實測過

| 項目 | 狀態 |
| --- | --- |
| 外掛在 OpenBao 2 的 dev 模式註冊、掛載、使用（`dev/up.sh`） | 實測過，CI 每次都跑 |
| 用 OIDC 登入（以 Dex 代替 Google；`dev/e2e-oidc.sh`） | 實測過 |
| 單人、共享、攻擊情境的完整流程（`dev/e2e.sh`、`dev/e2e-sharing.sh`） | 實測過 |
| 單機 Docker（raft 儲存、自建 CA 的 TLS、手動 unseal）加 Google 登入 | 手動走過一次，沒有自動化測試 |
| **正式環境的 OpenBao（HA、自動 unseal、正式憑證）** | **沒測過**，照 OpenBao 官方文件 |
| 外掛升級、備份還原 | **沒演練過**，下面只寫原則 |
| Release 的 `Publish` job（checksum、attestation、建立 Release） | 沒跑過 |
| macOS、Windows | **不支援**（`osv` 只能在 Linux 上執行） |

沒測過的部分，上線前請在測試環境走一遍。

## 架構

```
使用者的機器                          你的伺服器
  osv（CLI + 本地 agent）  --HTTPS-->  OpenBao
   · 所有加解密在這裡                   ├─ OIDC auth method（Google 等）
   · Secret Key 存在 keyring            └─ osv-plugin（secrets engine，掛在 osv/）
                                            只存密文與簽章
```

- **登入與解鎖分開。** OIDC 只換到一個 OpenBao token；要解開資料還需要 Master Password 加 Secret Key。偷到 token 讀不到任何東西，但可以寫入垃圾或用掉儲存額度，所以才需要下面的 `bound_claims` 與用量上限。
- 外掛不持有任何金鑰，也無法解密。管理者拿到儲存內容也只看到密文。

## 事前準備

- 一台可以對外提供 HTTPS 的 OpenBao（2.x）。**一定要用 TLS**：`osv` 對非本機位址只接受 `https://`。
- 一個 OIDC 身分提供者（例如 Google）。
- 管理者的機器：能執行 `bao`，並有 root 或同等權限。
- 使用者的機器：Linux（x86_64 或 aarch64）、能存取 OpenBao 位址、有可用的 keyring（Secret Service，如 gnome-keyring）。

## 1. 取得外掛

從 GitHub Release 下載 `osv-plugin-linux-amd64`（或 `-arm64`）與 `SHA256SUMS`，核對雜湊：

```sh
sha256sum -c --ignore-missing SHA256SUMS
```

要驗證來源（而不只是檔案沒損毀）：`gh attestation verify osv-plugin-linux-amd64 --repo nilm987521/open-secret-vault`。（attestation 流程尚未在實際 Release 上驗證過。）

或自己從原始碼建置：

```sh
cd plugin && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o osv-plugin ./cmd/osv-plugin
```

## 2. 設定 OpenBao

在 OpenBao 的設定檔指定外掛目錄，並確認 listener 是 TLS：

```hcl
plugin_directory = "/etc/openbao/plugins"

listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/etc/openbao/tls/server.crt"
  tls_key_file  = "/etc/openbao/tls/server.key"
}
```

### 沒有公開憑證時：自建 CA

`osv` 用 rustls 驗證憑證，**不接受 CA 憑證直接當伺服器憑證**（`openssl req -x509` 一行產生的自簽憑證預設是 `CA:TRUE`，會得到 `CaUsedAsEndEntity`）。要自己簽，就建一個小 CA，再用它簽伺服器憑證：

```sh
# CA（ca.key 不要放進 OpenBao 讀得到的目錄）
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
  -keyout ca.key -out ca.crt -subj "/CN=osv local CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"

# 伺服器憑證：subjectAltName 要包含使用者實際連線的名稱或 IP
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout server.key -out server.csr -subj "/CN=bao.example.com"
cat > server.ext <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:bao.example.com
EXT
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 825 -sha256 -extfile server.ext -out server.crt
```

OpenBao 用 `server.crt` 與 `server.key`；使用者的 `OSV_CA_FILE` 指向 `ca.crt`（不是 `server.crt`，否則會得到 `UnknownIssuer`）。用公開憑證（例如 Let's Encrypt）就不需要這一段，也不需要 `OSV_CA_FILE`。

儲存後端、HA、自動 unseal 請照 [OpenBao 官方文件](https://openbao.org/docs/)。**這份資料必須備份**（見「備份與還原」）：使用者的帳號密文與所有 Vault 都在這裡，遺失了沒有任何辦法重建。

## 3. 註冊並掛載外掛

```sh
install -m 755 osv-plugin-linux-amd64 /etc/openbao/plugins/osv-plugin
SHA=$(sha256sum /etc/openbao/plugins/osv-plugin | cut -d' ' -f1)   # 或取自 Release 的 SHA256SUMS
bao plugin register -sha256="$SHA" secret osv-plugin
bao secrets enable -path=osv osv-plugin
```

掛載路徑預設是 `osv`，要改的話使用者端設 `--mount` 或 `OSV_MOUNT`。

## 4. 設定 OIDC 登入（以 Google 為例）

1. 在 Google Cloud Console 建立 OAuth 用戶端（類型：網頁應用程式）。已授權的重新導向 URI 加上 `http://localhost:8250/oidc/callback`（`osv login` 在本機接住回呼；與 `bao login` 的預設相同）。記下 client ID 與 secret。
2. 在 OpenBao 啟用並設定：

```sh
bao auth enable oidc
bao write auth/oidc/config \
  oidc_discovery_url="https://accounts.google.com" \
  oidc_client_id="<client id>" \
  oidc_client_secret="<client secret>" \
  default_role=osv

bao write auth/oidc/role/osv - <<'EOF'
{
  "bound_audiences": ["<client id>"],
  "allowed_redirect_uris": ["http://localhost:8250/oidc/callback"],
  "user_claim": "email",
  "oidc_scopes": ["email"],
  "bound_claims": {"hd": "example.com"},
  "token_policies": ["osv"],
  "token_ttl": "1h"
}
EOF
```

role 要用 JSON（`bao write <路徑> -` 從標準輸入讀）寫：`bound_claims` 是物件，寫成 `bound_claims='{"hd":…}'` 這種 `key=value` 會被當成字串，OpenBao 回 500（`expected type 'map[string]interface {}', got unconvertible type 'string'`）。

`hd` 只有 Google Workspace 帳號才有。個人 Gmail 改用 email 清單：`"bound_claims": {"email": ["alice@gmail.com", "bob@gmail.com"]}`；OAuth 同意畫面維持 Testing 並只加這些人為測試使用者，又多一層限制。

**`bound_claims` 一定要設**（限制 `hd` 網域，或用 `email` 列出帳號）。外掛無法分辨登入的人是不是惡意；沒有限制的話，任何能通過 Google 的人都能在你的儲存空間寫資料。外掛雖有上限（見下表），但只是最後一道防線。

`user_claim=email` 決定誰是同一個人：同一個 email 登入就是同一個 OpenBao entity，也就是同一個 osv 帳號。換了 `user_claim` 或 IdP，使用者就會變成另一個空帳號，原來的資料讀不到。

## 5. 寫 policy

```sh
bao policy write osv - <<'EOF'
path "osv/*" { capabilities = ["create", "read", "update", "delete", "list"] }
EOF
```

路徑下的資料以呼叫者的 entity 區分，外掛自己限制誰能讀寫哪個 Vault；policy 只需要放行這個掛載路徑。掛載路徑不是 `osv` 的話要跟著改。

外掛內建的用量上限：

| 項目 | 上限 |
| --- | --- |
| 每個帳號建立的 Vault 數 | 100 |
| 每個帳號加入的（別人的）Vault 數 | 100 |
| 每個 Vault 的成員數 | 20 |
| 每個 Vault 的 Item 數（含已刪除） | 10,000 |
| 每個 Item 的版本數 | 1,000 |
| 每個 Vault 所有版本的總位元組 | 512 MiB |
| 單一 envelope | 256 KiB |

## 6. 部署前驗證

在測試用的 OpenBao 上（不要用正式資料），用兩個測試帳號走一遍：

```sh
osv --address https://bao.example.com login
osv register          # 寫出 Emergency Kit 與 Recovery Code
osv unlock
osv vault create test
osv item create test --title probe --field concealed:password
osv read 'op://test/probe/password'
osv verify
```

通過就代表外掛、OIDC、policy、TLS 都對。再確認：

- 沒有 `bound_claims` 允許的帳號（例如別的網域）`osv login` 後不能 `register`。
- `osv lock` 之後 `osv read` 要求重新 `unlock`。

## 7. 讓使用者開始用

給使用者的指示：

1. 安裝：`curl -fsSL https://raw.githubusercontent.com/nilm987521/open-secret-vault/main/install.sh | sh -s <版本>`（只支援 Linux）。
2. 設定位址（設定檔在使用者的 config 目錄下，或用環境變數）：

   ```toml
   # ~/.config/osv/config.toml（Linux；也可用 OSV_CONFIG_DIR 改目錄）。osv status 會顯示實際使用的位址與 mount
   address = "https://bao.example.com"
   # mount = "osv"
   # oidc_role = "osv"
   ```

   私有 CA（企業的，或上面「自建 CA」的 `ca.crt`）：設 `OSV_CA_FILE` 指向 CA 的 PEM 檔。路徑要寫完整，例如 `export OSV_CA_FILE="$HOME/certs/ca.crt"`：`~` 只有 shell 在沒有引號時才展開，寫進引號或交給讀 `.env` 的工具都會原樣傳給 `osv`，讀不到檔案。
3. `osv login` → `osv register` → `osv unlock`。
4. **Emergency Kit（Secret Key）與 Recovery Code 要印出來或移到離線處、分開存放，然後刪掉檔案。** 拿到 Recovery Code 的人不需要密碼就能解鎖；兩者都遺失就無法復原，管理者也幫不上忙（零知識）。
5. 要共享 Vault 的人請先讀 README 的「共享 Vault」：指紋一定要在電話或當面核對。
6. Quick Unlock（以 TPM 或 Windows Hello 代替每次輸入 Master Password）完全在使用者的裝置上，伺服器不需要任何設定，也看不到誰啟用了它。

## 營運

### 備份與還原

- 備份 OpenBao 的儲存後端（照 OpenBao 的做法）。內容都是密文，但仍要當成敏感資料保管：見 [threat-model.md](threat-model.md)「輪替前的備份加上外洩的舊金鑰」。
- 還原備份等於讓伺服器「回到過去」。使用者的 `osv` 會偵測到並拒絕（回滾偵測，這是設計）。確認是合法還原之後，每位使用者在自己的機器上執行 `osv state reset`。**這會重新信任伺服器一次**；指紋釘選不受影響。
- 還原後，在備份之後才新增或修改的內容會消失；通知使用者重新檢查。

### 升級外掛

沒有演練過；原則如下：

1. 在測試環境用新版本跑 `dev/e2e.sh` 一類的流程。
2. 備份儲存後端。
3. 放入新版執行檔，用新的 sha256 註冊（OpenBao 的外掛版本與升級流程見其文件），重新載入外掛。
4. 目前資料格式是 schema v3；v2 到 v3 **沒有做遷移**（當時尚無真實使用者）。升級前先確認新版的 Release 說明有沒有格式變更，沒有遷移工具的不相容變更不要直接套用到有資料的環境。

### 事件處理

| 狀況 | 做法 |
| --- | --- |
| 使用者的 OpenBao token 被偷 | 在 OpenBao 撤銷 token。資料仍是密文，但偷到的人可以寫入或刪除（刪除只是新增一個標記，歷史仍在）。使用者執行 `osv verify` 檢查 |
| 使用者的 Secret Key 或 Recovery Code 外洩 | 該使用者執行 `osv rotate`；有共享 Vault 的話，其他 owner 要用 `osv member rekey` 重新認可 |
| 使用者的機器被入侵 | 視同金鑰外洩：`osv rotate`，並撤銷 token |
| 成員離開團隊 | owner 執行 `osv member remove`，再 `osv vault rotate-key`（否則每次都會被提醒） |
| 伺服器被入侵或疑似被竄改 | 使用者的 `osv` 會因簽章、雜湊鏈、Seen-state 或釘選不符而報錯，不要用 `state reset` 蓋掉，先查原因。密文不會因此洩漏 |
| 管理者設錯 `bound_claims`（太寬） | 收緊後檢查儲存用量；已寫入的垃圾資料沒有工具自動清除 |

### 監控

外掛沒有自己的指標。可用 OpenBao 的 audit log 與 telemetry 關注 `osv/` 路徑的 403、413（超過上限）與寫入量異常（這幾種狀態碼是外掛會回的，實際的 audit 欄位沒有逐項核對）。audit log 會記到 entity 與請求路徑，也就是誰在使用哪個 Vault。

## 部署檢查清單

- [ ] OpenBao 用 TLS，使用者端用 `https://`
- [ ] 外掛 sha256 核對過，註冊與掛載成功
- [ ] OIDC role 有 `bound_claims`，且確認別的帳號無法使用
- [ ] policy 只放行 `osv/*`
- [ ] 儲存後端已備份，還原流程（含 `osv state reset`）寫給使用者
- [ ] 使用者知道 Emergency Kit 與 Recovery Code 要離線、分開保管
- [ ] 用測試帳號走過第 6 節
