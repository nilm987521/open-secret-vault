#!/usr/bin/env bash
# `osv login` 的端對端測試：以 Dex 代替 Google，涵蓋「貼回網址」與「本機自動接住」兩種完成方式。
# 需要 docker、curl、python3，並已建置 osv。會暫時寫入 keyring，結束時清除。
# 注意：不要寫成 `cmd | grep -q`，grep 提早結束會讓 cmd 收到 SIGPIPE，在 pipefail 下被誤判為失敗。
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd .. && pwd)
B="$ROOT/cli/target/debug/osv"
W=$(mktemp -d)
# 測試用獨立的 keyring service 名稱：清除時只會動到測試自己的項目，不會碰使用者真正的 Secret Key。
export OSV_KEYRING_SERVICE="osv-e2e-$$-$RANDOM"
fail() { echo "FAIL: $*" >&2; exit 1; }
cleanup() {
  exec 3>&- 2>/dev/null || true
  OSV_DATA_DIR=$W/data XDG_RUNTIME_DIR=$W/run "$B" lock >/dev/null 2>&1 || true
  command -v secret-tool >/dev/null && secret-tool clear service "$OSV_KEYRING_SERVICE" 2>/dev/null || true
  jobs -p | xargs -r kill 2>/dev/null || true
  ./down.sh >/dev/null 2>&1 || true
  docker compose --profile oidc down -v >/dev/null 2>&1 || true
  rm -rf "$W"
}
trap cleanup EXIT

mkdir -p "$W/run" "$W/data" "$W/cfg"; chmod 700 "$W/run"
export XDG_RUNTIME_DIR="$W/run" OSV_DATA_DIR="$W/data" OSV_CONFIG_DIR="$W/cfg" OSV_ADDR="http://127.0.0.1:${OSV_DEV_PORT:-18200}"
unset OSV_TOKEN BAO_TOKEN

./down.sh >/dev/null 2>&1 || true
./up.sh >/dev/null
./oidc-up.sh >/dev/null
CB_PREFIX="http://localhost:8250/"

wait_for_url() { # 等 osv login 印出授權網址
  for _ in $(seq 1 50); do
    U=$(grep -o 'http://dex:5556[^ ]*' "$1" 2>/dev/null | head -1 || true)
    [ -n "$U" ] && return 0
    sleep 0.2
  done
  fail "osv login printed no URL: $(cat "$1")"
}

echo "not logged in"
[[ "$($B status)" == *'openbao token: none'* ]] || fail "status should show no token"
$B unlock </dev/null >/dev/null 2>&1 && fail "unlock without a token succeeded"

echo "login: wrong state is refused"
mkfifo "$W/in"; exec 3<>"$W/in"
$B login <&3 >"$W/out1" 2>"$W/err1" &
PID=$!
wait_for_url "$W/err1"
CB=$(python3 oidc_browser.py "$U" "$CB_PREFIX")
echo "${CB/state=/state=tampered}" >&3
wait $PID && fail "login accepted a tampered state"
grep -q 'state does not match' "$W/err1" || fail "no state error: $(cat "$W/err1")"
[[ "$($B status)" == *'openbao token: none'* ]] || fail "failed login left a token"
exec 3>&-

echo "login: paste the callback URL (remote / SSH case)"
exec 3<>"$W/in"
$B login <&3 >"$W/out2" 2>"$W/err2" &
PID=$!
wait_for_url "$W/err2"
CB=$(python3 oidc_browser.py "$U" "$CB_PREFIX")
echo "$CB" >&3
wait $PID || fail "paste login failed: $(cat "$W/err2")"
exec 3>&-
[[ "$($B status)" == *'openbao token: in the agent, expires in'* ]] || fail "token not in agent: $($B status)"

echo "token only lives in memory"
grep -rq 'hvs\.' "$W/data" "$W/cfg" 2>/dev/null && fail "token written to disk"
[ -z "$(find "$W/data" "$W/cfg" -type f 2>/dev/null)" ] || fail "unexpected files: $(find "$W/data" "$W/cfg" -type f)"

echo "use the agent token: register, unlock, vault"
PW="oidc test master password"
echo "$PW" | $B register --password-stdin --kit-path "$W/kit.txt" --recovery-path "$W/rc.txt" >/dev/null || fail "register with agent token"
echo "$PW" | $B unlock --password-stdin >/dev/null || fail "unlock with agent token"
$B vault create Personal >/dev/null || fail "vault create"
[[ "$($B vault list)" == *Personal* ]] || fail "vault list"

echo "logout keeps keys but drops the token"
[[ "$($B logout)" == *'logged out'* ]] || fail "logout"
$B vault list >/dev/null 2>&1 && fail "vault list worked without a token"
[[ "$($B vault list 2>&1)" == *'osv login'* ]] || fail "no hint to log in"

echo "login: local listener completes by itself"
$B login </dev/null >"$W/out3" 2>"$W/err3" &
PID=$!
wait_for_url "$W/err3"
CB=$(python3 oidc_browser.py "$U" "$CB_PREFIX")
for _ in $(seq 1 25); do curl -s -o /dev/null "$CB" && break; sleep 0.2; done
wait $PID || fail "listener login failed: $(cat "$W/err3")"
[[ "$($B vault list)" == *Personal* ]] || fail "vault list after relogin"

echo "lock drops the token too"
$B lock >/dev/null
[[ "$($B status)" == *'openbao token: none'* ]] || fail "token survived lock"

echo "a second person logs in as a different identity"
mkdir -p "$W/run2" "$W/data2" "$W/cfg2"; chmod 700 "$W/run2"
u2() { XDG_RUNTIME_DIR="$W/run2" OSV_DATA_DIR="$W/data2" OSV_CONFIG_DIR="$W/cfg2" OSV_KEYRING_SERVICE="$OSV_KEYRING_SERVICE-bob" "$B" "$@"; }
trap 'secret-tool clear service "$OSV_KEYRING_SERVICE-bob" 2>/dev/null || true; XDG_RUNTIME_DIR="$W/run2" OSV_DATA_DIR="$W/data2" "$B" lock >/dev/null 2>&1 || true; cleanup' EXIT
u2 login </dev/null >"$W/out4" 2>"$W/err4" &
PID=$!
wait_for_url "$W/err4"
CB=$(python3 oidc_browser.py "$U" "$CB_PREFIX" bob@example.com)
for _ in $(seq 1 25); do curl -s -o /dev/null "$CB" && break; sleep 0.2; done
wait $PID || fail "second login failed: $(cat "$W/err4")"
echo "$PW" | u2 register --password-stdin --kit-path "$W/kit2.txt" --recovery-path "$W/rc2.txt" >/dev/null || fail "second register"
echo "$PW" | u2 unlock --password-stdin >/dev/null || fail "second unlock"
$B login </dev/null >"$W/out5" 2>"$W/err5" &
PID=$!
wait_for_url "$W/err5"
CB=$(python3 oidc_browser.py "$U" "$CB_PREFIX")
for _ in $(seq 1 25); do curl -s -o /dev/null "$CB" && break; sleep 0.2; done
wait $PID || fail "login again failed: $(cat "$W/err5")"
echo "$PW" | $B unlock --password-stdin >/dev/null || fail "unlock again"
SC1=$($B account share-code); SC2=$(u2 account share-code)
[ "$SC1" != "$SC2" ] || fail "two identities have the same share code"
[[ "$(u2 vault list)" != *Personal* ]] || fail "the second identity sees the first one's vault"
u2 vault create Mine >/dev/null || fail "second vault create"
[[ "$($B vault list)" != *Mine* ]] || fail "the first identity sees the second one's vault"
u2 lock >/dev/null

echo "environment token still wins (scripts and CI)"
TOKEN=$(curl -sf -H "X-Vault-Token: root" -X POST "http://127.0.0.1:${OSV_DEV_PORT:-18200}/v1/auth/token/create" -d '{"policies":["osv"],"ttl":"5m"}' | python3 -c "import json,sys;print(json.load(sys.stdin)['auth']['client_token'])")
[[ "$(OSV_TOKEN=$TOKEN $B status)" == *'from the environment'* ]] || fail "env token not used"
echo "OK"
