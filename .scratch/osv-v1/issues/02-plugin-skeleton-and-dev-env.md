# 外掛骨架與 docker compose 測試環境

Status: resolved
Blocked by: 無

Go 外掛骨架（官方 SDK），掛載於 `osv/`；`dev/` 的 docker compose 起 OpenBao，註冊外掛並啟用 userpass。

驗收：一個指令啟動環境，能 mount 外掛並通過健康檢查。

## Answer

已完成。
- `plugin/`：Go module（官方 SDK v2.7.1），`cmd/osv-plugin` 入口，`internal/backend` 提供 `status` 唯讀路徑回報版本；`go vet` 與單元測試通過。
- `dev/`：`docker-compose.yml`（專案名 `osv-dev`，只綁 127.0.0.1:18200，dev 模式，以 `-dev-plugin-dir` 自動註冊外掛）、`up.sh`（建置、啟動、掛載 `osv/`、啟用 userpass，可重複執行）、`down.sh`。
- 驗證：`up.sh` 後 `GET /v1/osv/status` 回傳版本；重複執行 `up.sh` 不出錯；`down.sh` 後容器全數移除。

注意：Go module 路徑 `github.com/osv/open-secret-vault/plugin` 是暫用的佔位，之後需換成實際的 repo 位址。
