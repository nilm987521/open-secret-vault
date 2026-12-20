#!/usr/bin/env bash
# 建置外掛、啟動 OpenBao、掛載 osv/ 並啟用 userpass。
set -euo pipefail
cd "$(dirname "$0")"
PORT="${OSV_DEV_PORT:-18200}"

mkdir -p plugins
(cd ../plugin && CGO_ENABLED=0 go build -o ../dev/plugins/osv-plugin ./cmd/osv-plugin)

docker compose up -d --wait

bao() { docker compose exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=root openbao bao "$@"; }

bao secrets list | grep -q "^osv/" || bao secrets enable -path=osv osv-plugin >/dev/null
bao auth list | grep -q "^userpass/" || bao auth enable userpass >/dev/null
echo "OpenBao: http://127.0.0.1:${PORT}  token: root  mount: osv/"
