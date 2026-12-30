# Open Secret Vault

在 [OpenBao](https://openbao.org) 上做出對齊 1Password 功能的端到端加密密碼管理：一個 Go 寫的 OpenBao secrets engine 外掛，加一個 Rust 寫的命令列工具 `osv`。

**零知識**：所有加解密都在 `osv` 內完成，OpenBao 只保存密文與簽章。拿到整個儲存內容、甚至控制伺服器的人，沒有 **Master Password** 加 **Secret Key** 也讀不到資料，並且偽造、回滾或隱藏資料都會被 `osv` 發現。

> 狀態：支援單一使用者與多人共享 **Vault**（owner、writer、reader）。尚未經過獨立的第三方安全審查，內部審查報告在 `.scratch/security-review-1/report.md`。

## 運作方式

- **登入與解鎖分開。** 用 OIDC（例如 Google）登入 OpenBao，只換到一個 OpenBao token；解開資料要另外輸入 Master Password，並且本機要有 Secret Key。偷到 token 讀不到任何東西。
- **金鑰階層。** Master Password（NFKC 正規化）加 Secret Key → Argon2id 與 HKDF → 解開帳號金鑰（X25519 與 Ed25519）。**Vault Key** 以 HPKE 包裝給帳號公鑰，每個 **Item** 版本有自己的 Item Key，加密一律用 XChaCha20-Poly1305。
- **所有寫入都簽章。** 外掛驗證簽章才接受；`osv` 讀取時再驗一次，Item 的版本以雜湊鏈相連，本機的 Seen-state 負責發現回滾與分叉。
- **歷史保留。** 刪除只是新增一個刪除標記，舊版本仍可讀。
- **共享靠指紋，不靠伺服器。** 成員的公鑰要在電話或當面核對 **Fingerprint** 後才信任並釘在本機，名單由 owner 簽章；伺服器掉包公鑰、塞假 **Vault**、藏起移除紀錄都會被發現。詳見 [ADR-0005](docs/adr/0005-sharing-trust-model.md)。
- **復原與輪替。** 忘記密碼可以用 Recovery Code 復原；懷疑金鑰外洩時 `osv rotate` 換掉所有金鑰並重新加密。

部署步驟見 [docs/deployment.md](docs/deployment.md)。詞彙見 [GLOSSARY.md](GLOSSARY.md)，設計決定見 [docs/adr](docs/adr)，防得住與防不住的事見 [docs/threat-model.md](docs/threat-model.md)。

## 目錄

| 路徑 | 內容 |
| --- | --- |
| `plugin/` | Go 外掛（官方 SDK）。路徑 `github.com/nilm987521/open-secret-vault/plugin` |
| `cli/crypto/` | Rust 加密函式庫：金鑰、HPKE、AEAD、簽章 |
| `cli/osv/` | 命令列工具 `osv` 與本地 agent |
| `testvectors/` | Go 與 Rust 共用的測試向量 |
| `dev/` | 本機開發環境（docker compose）與端到端測試 |
| `docs/` | 設計決定（ADR）與威脅模型 |

## 安裝

目前只支援 **Linux**（x86_64 與 aarch64）。macOS 與 Windows 還不能用：本地 agent 用到 Linux 專屬的行程憑證與時鐘。

```sh
curl -fsSL https://raw.githubusercontent.com/nilm987521/open-secret-vault/main/install.sh | sh        # 最新版
curl -fsSL https://raw.githubusercontent.com/nilm987521/open-secret-vault/main/install.sh | sh -s v0.1.0   # 指定版本
```

預設裝到 `~/.local/bin/osv`（用 `OSV_INSTALL_DIR` 改）。腳本會核對 Release 裡的 `SHA256SUMS`，但它與執行檔來自同一處，只能擋下損毀，擋不下發布者被入侵；要驗證來源，用 `gh attestation verify <檔案> --repo nilm987521/open-secret-vault`，或自己[從原始碼建置](#本機試用)。想先看腳本再執行，就先下載再讀。

OpenBao 這端要的外掛執行檔也在 Release 裡（`osv-plugin-linux-amd64`、`osv-plugin-linux-arm64`）。放進 OpenBao 的 `plugin_directory` 並改名為 `osv-plugin`（雜湊是檔案本身的，改名不影響）後註冊；`SHA256SUMS` 裡對應那一行就是註冊需要的雜湊：

```sh
bao plugin register -sha256=<SHA256SUMS 裡對應那一行的雜湊> secret osv-plugin
bao secrets enable -path=osv osv-plugin
```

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

### 共享 Vault

每一步的 **Fingerprint** 都要用伺服器以外的管道（電話、當面）告訴對方，並由收的人**自己輸入**；單純按「是」不算核對。

```sh
# bob：印出自己的 Share Code 與 Fingerprint；Share Code 交給 owner，Fingerprint 另外唸給 owner
osv account share-code

# alice（owner）：邀請 bob 為 writer（或 reader）。輸入 bob 唸給你的 Fingerprint
osv member add team <bob 的 Share Code> --role writer

# bob：看到邀請，輸入 alice 唸給你的 Fingerprint 才會接受；之後 team 就在 vault list 裡
osv invitations
osv invitations accept <vault-id>

# alice：看成員、移除成員。移除不強制輪替，所以之後要輪替 Vault Key，否則每次都會提醒
osv member list team
osv member remove team <成員>
osv vault rotate-key team
```

成員自己 `osv rotate` 之後 **Fingerprint** 會變：他在 `osv status` 看得到等待中的 **Vault**，並把新的 Share Code 與 **Fingerprint** 交給 owner，owner 執行 `osv member rekey team <新 Share Code>`，成員再 `osv rotate --resume`。等待期間他讀得到、寫不了。owner 自己輪替則是成員要重新核對 owner 的新 **Fingerprint** 並 `invitations accept`。

限制：每個 **Vault** 最多 20 位成員，每人最多建立 100 個、加入 100 個；成員不能自行退出，只能由 owner 移除；新成員看得到全部歷史。移除成員之後、輪替 **Vault Key** 之前，被移除者與惡意伺服器串通仍可能偽造新版本，見[威脅模型](docs/threat-model.md)。

### 常用指令

| 指令 | 用途 |
| --- | --- |
| `register`、`unlock`、`lock`、`status` | 建立帳號、解鎖、鎖定、查看狀態 |
| `quick-unlock enable/disable` | 在這台裝置啟用或停用 Quick Unlock（見下方，尚在開發中） |
| `login`、`logout` | OIDC 登入 OpenBao（只管 token，不解鎖） |
| `vault list/create`、`item list/get/create/edit/delete` | 管理 Vault 與 Item；`item get --version N` 讀歷史版本 |
| `read`、`run` | 以 Secret Reference（`op://vault/item/field`）讀取或注入環境變數 |
| `import csv` | 匯入 1Password、Chrome、Bitwarden 等的 CSV（`--dry-run` 先預覽） |
| `passwd` | 換 Master Password |
| `recover` | 忘記密碼或遺失 Secret Key 時用 Recovery Code 復原 |
| `rotate` | 輪替所有金鑰（可用 `--resume` 接續中斷的輪替；共享的 Vault 要等 owner `member rekey`） |
| `account share-code` | 印出自己的 Share Code 與 Fingerprint |
| `member add/list/remove/rekey` | 邀請、列出、移除、重新認可成員 |
| `invitations [accept]` | 列出與接受別人的邀請 |
| `vault rotate-key` | 輪替單一 Vault 的 Vault Key（移除成員之後） |
| `verify` | 驗證每個版本的簽章與雜湊鏈 |
| `completion <shell>` | 輸出 shell 的 tab 補全腳本（見下方） |

完整說明用 `osv --help` 與 `osv <指令> --help`。

### Quick Unlock（開發中）

在硬體會驗證本人的裝置上，`osv quick-unlock enable` 輸入一次 Master Password，把 Account Unlock Key 封存在這台裝置（Sealed Unlock Key）；之後 `osv unlock` 改由硬體驗證取回它，不必再輸入 Master Password 與 Secret Key。`osv quick-unlock disable` 刪除封存的資料。設計見 [ADR-0006](docs/adr/0006-quick-unlock-sealed-on-device.md)。

- 預設關閉，每台裝置各自啟用；只存在這台裝置，伺服器不知道、也不需要任何設定。
- `osv lock` 與 agent 的閒置鎖定照舊清除記憶體中的金鑰，但不刪除 Sealed Unlock Key。
- `--password-stdin` 與 `--ask-secret-key` 不走 Quick Unlock，腳本不會跳出驗證。任何一步不成功都印出原因並改問 Master Password。
- 目前只有測試用的後端；原生 Linux 的 TPM 加 Unlock PIN、WSL 的 Windows Hello 尚未完成，在這些裝置上 `enable` 會說明「尚未支援」。

### Tab 補全

`osv completion <shell>` 輸出補全腳本，支援 bash、zsh、fish、elvish、powershell。補全子指令、選項、檔案路徑，以及 **Vault 名稱、Item 標題與 Secret Reference**（`op://personal/DB%20Prod/password` 一段一段補）。

```sh
osv completion bash > ~/.local/share/bash-completion/completions/osv     # bash（需要 bash-completion）
osv completion zsh  > ~/.zfunc/_osv                                      # zsh：~/.zshrc 先加 fpath+=~/.zfunc，再 autoload -U compinit && compinit
osv completion fish > ~/.config/fish/completions/osv.fish               # fish
```

- 腳本按 Tab 時會呼叫產生它的那個 `osv`（記的是絕對路徑）。搬動或升級 `osv` 之後重新產生一次。
- Vault 與 Item 只在**已解鎖**時補全，資料和 `osv item list` 一樣驗證過簽章；鎖定、沒登入或伺服器 5 秒內沒回應就不補，不會啟動 agent、不會要求輸入，也不會寫入 Seen-state。補全只看標題與欄位名稱，不會讀出欄位的值，但標題會出現在終端機的候選清單裡。每次補全都算一次使用，agent 的閒置自動鎖定會重新計時。
- 同名的 Vault 或 Item 以 ID 補全（說明裡附名稱），因為 `osv` 遇到同名本來就要求用 ID。名稱裡有控制字元的也只以 ID 提供。
- bash：名稱裡的空白以反斜線跳脫（`DB\ Prod`）；以引號開頭（`"DB P`）也可以。
- 實際在 bash 與 fish 測過；zsh、elvish、powershell 只確認過能產生腳本。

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
(cd cli && cargo build --features osv/test-sealer)  # e2e 的 Quick Unlock 段落要用測試用的封存後端
dev/e2e.sh        # 在真實的 OpenBao 上跑完整流程，包含攻擊情境
dev/e2e-sharing.sh # 四位使用者加一個惡意伺服器（改寫回應的代理）：共享與攻擊情境
dev/e2e-oidc.sh   # 以 Dex 代替 Google 測試 OIDC 登入（兩個身分）
```

端到端腳本會啟動並清除自己的容器，並使用暫時的 keyring 項目，不會動到你真正的帳號。

## 授權

[GNU Affero General Public License v3.0](LICENSE)（`AGPL-3.0-only`）。

簡單說：你可以自由使用、修改與散布；但只要散布修改後的版本，**或把它架成讓別人透過網路使用的服務**，就必須用同樣的條款公開對應的完整原始碼。以本專案為基礎的衍生專案因此也必須開源。

第三方依賴的授權（MIT、Apache-2.0、BSD、ISC、MPL-2.0 等）都與 AGPL-3.0 相容，各自保留原本的授權。
