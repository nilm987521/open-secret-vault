#!/usr/bin/env bash
# 在已啟動的 dev 環境上加入 Dex，並把 OpenBao 的 OIDC auth method 指向它。
# 需先執行 ./up.sh。測試帳號：admin@example.com / password。
set -euo pipefail
cd "$(dirname "$0")"
PORT="${OSV_DEX_PORT:-5556}"

docker compose --profile oidc up -d dex >/dev/null
for _ in $(seq 1 50); do
  curl -sf "http://127.0.0.1:$PORT/dex/.well-known/openid-configuration" >/dev/null && break
  sleep 0.2
done
curl -sf "http://127.0.0.1:$PORT/dex/.well-known/openid-configuration" >/dev/null || { echo "dex did not start" >&2; exit 1; }

bao() { docker compose exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=root openbao bao "$@"; }
bao policy write osv - >/dev/null <<'POLICY'
path "osv/*" { capabilities = ["create", "read", "update", "delete", "list"] }
POLICY
bao auth list | grep -q '^oidc/' || bao auth enable oidc >/dev/null
bao write auth/oidc/config \
  oidc_discovery_url="http://dex:5556/dex" \
  oidc_client_id=osv oidc_client_secret=osv-dev-secret \
  default_role=osv >/dev/null
bao write auth/oidc/role/osv \
  bound_audiences=osv \
  allowed_redirect_uris="http://localhost:8250/oidc/callback,http://localhost:18250/oidc/callback" \
  user_claim=email oidc_scopes=email \
  token_policies=osv token_ttl=1h >/dev/null
echo "OIDC ready: role osv, test user admin@example.com / password"
