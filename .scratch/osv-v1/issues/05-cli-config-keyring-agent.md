# CLI：設定、keyring、本地 agent

Status: resolved
Blocked by: 01

`osv` 的設定檔、Mount 路徑覆蓋、Secret Key 存入 OS keyring（無 keyring 時退回 0600 檔案並警告）、本地 agent（Unix socket、閒置 30 分鐘清除）。

驗收：unlock 後金鑰只在 agent 記憶體中，不落地。

## Answer

已完成：`cli/osv`（函式庫加 `osv` 執行檔）。`cargo test` 全過（單元 9、agent 整合 9），`cargo clippy --all-targets` 無警告。

設定（`config.rs`）
- 優先順序：旗標或環境變數（`OSV_ADDR`、`OSV_MOUNT`）> `config.toml` > 預設（`http://127.0.0.1:8200`、`osv/`、閒置 30 分鐘）。未知的設定檔欄位會被拒絕。
- 位址只接受 `https://`；`http://` 僅限 127.0.0.1、localhost、[::1]。

Secret Key 儲存（`keystore.rs`）
- 先試作業系統 keyring，失敗退回資料目錄下的 `secret-key.<hex>` 檔（目錄 0700、檔案 0600，原子替換）。回傳 `Location` 讓呼叫端能提示使用者。
- 讀檔時若權限寬於 0600 會拒絕。以「伺服器位址|Mount」區分 profile。
- 此版本只做出儲存層；實際寫入 Secret Key 由 issue 06 的註冊流程呼叫。

本地 agent（`agent/`）
- Unix socket 在 `$XDG_RUNTIME_DIR/osv/agent.sock`（否則 `/tmp/osv-<uid>/`），目錄 0700 且必須屬於自己，socket 0600，並以 SO_PEERCRED 驗證對端 uid。
- 協定為每行一個 JSON：`status`、`set`、`get`、`remove`、`stop`。金鑰只存在記憶體（`Zeroizing`），上限 256 筆、每筆 64 KiB。
- `get` 與 `set` 會延長閒置計時，`status` 不會（避免輪詢讓 agent 永遠不鎖）。閒置逾時、`stop` 都會清除金鑰並移除 socket。
- 啟動時設定 `PR_SET_DUMPABLE=0` 與 core 上限 0；實測 `/proc/<pid>/exe` 已不可讀、core limit 為 0。
- 已有 agent 在跑時拒絕第二個；殘留的舊 socket 檔會被清掉。
- `Client::ensure_running` 可在背景以新行程群組啟動 agent。

指令：`osv status`、`osv lock`、`osv agent run`。`unlock` 要等 06 的註冊流程提供 Account 資料後才能實作。

尚未做
- 沒有 `mlock`：agent 記憶體理論上可能被換出到 swap。
- keyring 的實際後端（Secret Service）在這台機器上沒有實測成功寫入，只驗證了「不可用時退回檔案」的路徑。
- agent 只支援 Linux（用到 SO_PEERCRED 與 prctl）；macOS 需要另外處理。
