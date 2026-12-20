# Open Secret Vault

在 [OpenBao](https://openbao.org) 上做出對齊 1Password 功能的端到端加密密碼管理：一個 Go 寫的 OpenBao secrets engine 外掛，加一個 Rust 寫的命令列工具 `osv`。

**零知識**：所有加解密都在 `osv` 內完成，OpenBao 只保存密文與簽章。拿到整個儲存內容、甚至控制伺服器的人，沒有 **Master Password** 加 **Secret Key** 也讀不到資料，並且偽造、回滾或隱藏資料都會被 `osv` 發現。

> 狀態：v1 為單一使用者。**Vault Key** 已經包裝給帳號公鑰，日後可加入共享。尚未經過獨立的第三方安全審查，內部審查報告在 `.scratch/security-review-1/report.md`。

## 運作方式

- **登入與解鎖分開。** 用 OIDC（例如 Google）登入 OpenBao，只換到一個 OpenBao token；解開資料要另外輸入 Master Password，並且本機要有 Secret Key。偷到 token 讀不到任何東西。
- **金鑰階層。** Master Password（NFKC 正規化）加 Secret Key → Argon2id 與 HKDF → 解開帳號金鑰（X25519 與 Ed25519）。**Vault Key** 以 HPKE 包裝給帳號公鑰，每個 **Item** 版本有自己的 Item Key，加密一律用 XChaCha20-Poly1305。
- **所有寫入都簽章。** 外掛驗證簽章才接受；`osv` 讀取時再驗一次，Item 的版本以雜湊鏈相連，本機的 Seen-state 負責發現回滾與分叉。
- **歷史保留。** 刪除只是新增一個刪除標記，舊版本仍可讀。
- **復原與輪替。** 忘記密碼可以用 Recovery Code 復原；懷疑金鑰外洩時 `osv rotate` 換掉所有金鑰並重新加密。

詞彙見 [GLOSSARY.md](GLOSSARY.md)，設計決定見 [docs/adr](docs/adr)，防得住與防不住的事見 [docs/threat-model.md](docs/threat-model.md)。

## 目錄

| 路徑 | 內容 |
| --- | --- |
| `plugin/` | Go 外掛（官方 SDK）。路徑 `github.com/nilm987521/open-secret-vault/plugin` |
| `cli/crypto/` | Rust 加密函式庫：金鑰、HPKE、AEAD、簽章 |
| `cli/osv/` | 命令列工具 `osv` 與本地 agent |
| `testvectors/` | Go 與 Rust 共用的測試向量 |
| `dev/` | 本機開發環境（docker compose）與端到端測試 |
| `docs/` | 設計決定（ADR）與威脅模型 |

## 本機試用

需要 Go、Rust 工具鏈與 Docker。

```sh
# 建置外掛、啟動 dev 模式的 OpenBao（埠 18200、root token 為 root，資料只在記憶體）。
# 同時啟用 userpass 登入方式。
dev/up.sh

# 外掛需要呼叫者有 entity，所以不能直接用 root token；建一個 userpass 使用者與 policy，並取得它的 token
H="X-Vault-Token: root"; A=http://127.0.0.1:18200/v1
curl -sf -H "$H" -X PUT $A/auth/userpass/users/alice -d '{"password":"pw","token_policies":"osv"}'
curl -sf -H "$H" -X PUT $A/sys/policies/acl/osv -d '{"policy":"path \"osv/*\" {capabilities=[\"create\",\"read\",\"update\",\"delete\",\"list\"]}"}'
export OSV_ADDR=http://127.0.0.1:18200
export OSV_TOKEN=$(curl -sf -X POST $A/auth/userpass/login/alice -d '{"password":"pw"}' | python3 -c "import json,sys;print(json.load(sys.stdin)['auth']['client_token'])")

cd cli && cargo build --release
osv=target/release/osv

$osv register        # 建立帳號，寫出 Emergency Kit（Secret Key）與 Recovery Code 兩個檔案
$osv unlock          # 輸入 Master Password
$osv vault create personal
$osv item create personal --title "DB Prod" --field username=dbuser --field concealed:password
$osv read 'op://personal/DB%20Prod/password'
DB_PASS='op://personal/DB%20Prod/password' $osv run -- ./my-program   # 只替換 op:// 開頭的環境變數
$osv lock

cd .. && dev/down.sh
```

正式環境用 OIDC 登入（`osv login`），不需要 `OSV_TOKEN`。`dev/e2e-oidc.sh` 示範用 Dex 代替 Google 的完整流程。

**Emergency Kit 與 Recovery Code 要印出來或移到離線處，然後刪掉檔案，而且分開存放**：拿到 Recovery Code 的人不需要密碼就能解鎖。

### 常用指令

| 指令 | 用途 |
| --- | --- |
| `register`、`unlock`、`lock`、`status` | 建立帳號、解鎖、鎖定、查看狀態 |
| `login`、`logout` | OIDC 登入 OpenBao（只管 token，不解鎖） |
| `vault list/create`、`item list/get/create/edit/delete` | 管理 Vault 與 Item；`item get --version N` 讀歷史版本 |
| `read`、`run` | 以 Secret Reference（`op://vault/item/field`）讀取或注入環境變數 |
| `import csv` | 匯入 1Password、Chrome、Bitwarden 等的 CSV（`--dry-run` 先預覽） |
| `passwd` | 換 Master Password |
| `recover` | 忘記密碼或遺失 Secret Key 時用 Recovery Code 復原 |
| `rotate` | 輪替所有金鑰（可用 `--resume` 接續中斷的輪替） |
| `verify` | 驗證每個版本的簽章與雜湊鏈 |

完整說明用 `osv --help` 與 `osv <指令> --help`。

### 設定

旗標與環境變數優先於設定檔。

| 設定 | 旗標或環境變數 | 預設 |
| --- | --- | --- |
| OpenBao 位址 | `--address`、`OSV_ADDR` | `http://127.0.0.1:8200` |
| Mount 路徑 | `--mount`、`OSV_MOUNT` | `osv` |
| 直接給 OpenBao token | `OSV_TOKEN` | 無（用 `osv login`） |
| 信任的 CA（PEM 檔） | `OSV_CA_FILE` | 作業系統的憑證庫 |

設定檔支援 `address`、`mount`、`agent_idle_secs`（agent 閒置多久自動鎖定，預設 1800）、`oidc_mount`、`oidc_role`、`oidc_redirect_uri`。

## 部署

1. 建置 `plugin/cmd/osv-plugin`，依 OpenBao 的方式註冊並掛載為 secrets engine。
2. 啟用 OIDC auth method（例如 Google），並設定 policy 讓使用者只能存取自己的 Mount 路徑。
3. **OIDC role 一定要設定 `bound_claims`**（例如限制 `email` 或 `hd`）。外掛有儲存用量上限，但只是最後一道防線。
4. 使用者用 `osv login` 登入，再 `osv register`。

## 測試

```sh
(cd plugin && go vet ./... && go test -race ./...)
(cd cli && cargo clippy --all-targets && cargo test)
dev/e2e.sh        # 在真實的 OpenBao 上跑完整流程，包含攻擊情境
dev/e2e-oidc.sh   # 以 Dex 代替 Google 測試 OIDC 登入
```

端到端腳本會啟動並清除自己的容器，並使用暫時的 keyring 項目，不會動到你真正的帳號。

## 授權

[GNU Affero General Public License v3.0](LICENSE)（`AGPL-3.0-only`）。

簡單說：你可以自由使用、修改與散布；但只要散布修改後的版本，**或把它架成讓別人透過網路使用的服務**，就必須用同樣的條款公開對應的完整原始碼。以本專案為基礎的衍生專案因此也必須開源。

第三方依賴的授權（MIT、Apache-2.0、BSD、ISC、MPL-2.0 等）都與 AGPL-3.0 相容，各自保留原本的授權。
