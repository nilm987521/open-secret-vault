#!/usr/bin/env bash
# 共享的端對端測試（ADR-0005）：真實的 OpenBao 與外掛、四位使用者，以及一個惡意伺服器。
# 所有 osv 都經過 evil_proxy.py 連線；平常它原封不動地轉發，腳本在攻擊的時候才打開規則。
# 需要 docker、curl、python3，並已建置 osv。會暫時寫入 keyring（獨立的 service 名稱，結束時只清除自己的）。
# 注意：不要寫成 `cmd | grep -q`，grep 提早結束會讓 cmd 收到 SIGPIPE，在 pipefail 下被誤判為失敗。
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd .. && pwd)
B="$ROOT/cli/target/debug/osv"
FORGE="$ROOT/cli/target/debug/examples/forge_item"
PORT="${OSV_DEV_PORT:-18200}"
EVIL="${OSV_EVIL_PORT:-18201}"
A="http://127.0.0.1:$PORT/v1"
DIRECT="http://127.0.0.1:$PORT"
W=$(mktemp -d)
USERS=(alice bob carol mallory)
declare -A TOK KS
fail() { echo "FAIL: $*" >&2; exit 1; }
has() { [[ "$2" == *"$1"* ]]; }   # 先存進變數再比對，避免 grep -q 提早結束造成 SIGPIPE
cleanup() {
  for n in "${USERS[@]}"; do
    XDG_RUNTIME_DIR="$W/run-$n" OSV_DATA_DIR="$W/data-$n" "$B" lock >/dev/null 2>&1 || true
    command -v secret-tool >/dev/null && [ -n "${KS[$n]:-}" ] && secret-tool clear service "${KS[$n]}" 2>/dev/null || true
  done
  [ -n "${PROXY:-}" ] && kill "$PROXY" 2>/dev/null || true
  ./down.sh >/dev/null 2>&1 || true
  rm -rf "$W"
}
trap cleanup EXIT

(cd "$ROOT/cli" && cargo build -q --example forge_item) || fail "cannot build the forging tool"
./down.sh >/dev/null 2>&1 || true
./up.sh >/dev/null
H="X-Vault-Token: root"
curl -sf -H "$H" -X PUT "$A/sys/policies/acl/osv" -d '{"policy":"path \"osv/*\" {capabilities=[\"create\",\"read\",\"update\",\"delete\",\"list\"]}"}' >/dev/null

echo '{}' > "$W/rules.json"
python3 evil_proxy.py "$EVIL" "127.0.0.1:$PORT" "$W/rules.json" &
PROXY=$!
for _ in $(seq 1 50); do curl -sf "http://127.0.0.1:$EVIL/v1/sys/health" >/dev/null 2>&1 && break; sleep 0.1; done
curl -sf "http://127.0.0.1:$EVIL/v1/sys/health" >/dev/null || fail "the proxy did not start"
rules() { printf '%s' "$1" > "$W/rules.json"; }

u() { local n=$1; shift
  XDG_RUNTIME_DIR="$W/run-$n" OSV_DATA_DIR="$W/data-$n" OSV_CONFIG_DIR="$W/cfg-$n" OSV_KEYRING_SERVICE="${KS[$n]}" \
  OSV_TOKEN="${TOK[$n]}" OSV_ADDR="http://127.0.0.1:$EVIL" "$B" "$@"; }
fp_of() { sed -n '/^Fingerprint:/{n;s/^ *//;p}'; }
code_of() { sed -n '/^Share Code:/{n;s/^ *//;p}'; }
PW="e2e sharing password"

echo "four users"
for n in "${USERS[@]}"; do
  KS[$n]="osv-e2e-$n-$$-$RANDOM"
  mkdir -p "$W/run-$n" "$W/data-$n" "$W/cfg-$n"; chmod 700 "$W/run-$n"
  curl -sf -H "$H" -X PUT "$A/auth/userpass/users/$n" -d '{"password":"pw","token_policies":"osv"}' >/dev/null
  TOK[$n]=$(curl -sf -X POST "$A/auth/userpass/login/$n" -d '{"password":"pw"}' | python3 -c "import json,sys;print(json.load(sys.stdin)['auth']['client_token'])")
  echo "$PW" | u "$n" register --password-stdin --kit-path "$W/$n-kit.txt" --recovery-path "$W/$n-rc.txt" >/dev/null || fail "register $n"
  echo "$PW" | u "$n" unlock --password-stdin >/dev/null || fail "unlock $n"
done
declare -A FP CODE
for n in "${USERS[@]}"; do
  OUT=$(u "$n" account share-code); FP[$n]=$(echo "$OUT" | fp_of); CODE[$n]=$(echo "$OUT" | code_of)
  [[ "${CODE[$n]}" == OSVS1-* && -n "${FP[$n]}" ]] || fail "share code of $n: $OUT"
done

echo "alice shares a vault with bob (writer) and carol (reader)"
u alice vault create Team >/dev/null
TEAM=$(u alice vault list | awk '$2=="Team"{print $1}')
DOC=$(printf 'the-secret\n' | u alice item create team --title Doc --field concealed:password 2>/dev/null)
for who in bob:writer carol:reader; do
  n=${who%%:*}; role=${who##*:}
  u alice member add team "${CODE[$n]}" --role "$role" --fingerprint "${FP[$n]}" >/dev/null || fail "invite $n"
  u "$n" invitations accept "$TEAM" --fingerprint "${FP[alice]}" >/dev/null || fail "$n accept"
  [ "$(u "$n" read 'op://Team/Doc/password')" = the-secret ] || fail "$n cannot read"
done

BOB_ENT=$(u alice member list team | awk '$2=="writer"{print $1}')
[ -n "$BOB_ENT" ] || fail "bob is not in the member list"

echo "attack: a reader writes"
u carol item create team --title Nope >/dev/null 2>&1 && fail "the client let a reader write"
ZERO32=$(python3 -c "import base64;print(base64.b64encode(bytes(32)).decode())"); ZERO64=$(python3 -c "import base64;print(base64.b64encode(bytes(64)).decode())")
CODE_HTTP=$(curl -s -o /dev/null -w '%{http_code}' -H "X-Vault-Token: ${TOK[carol]}" -X PUT "$A/osv/vaults/$TEAM/items/$(printf 'e%.0s' {1..32})" \
  -d "{\"envelope\":\"AAAA\",\"vault_version\":1,\"prev_hash\":\"$ZERO32\",\"signature\":\"$ZERO64\"}")
[ "$CODE_HTTP" = 403 ] || fail "the plugin accepted a write from a reader (HTTP $CODE_HTTP)"

echo "attack: a vault made up by someone else, presented as alice's"
u mallory vault create "Alice Team" >/dev/null
u mallory member add "Alice Team" "${CODE[bob]}" --role writer --fingerprint "${FP[bob]}" >/dev/null || fail "mallory invites bob"
MV=$(u mallory vault list | awk '$2=="Alice"{print $1}')
OUT=$(u bob invitations)
has "$MV" "$OUT" || fail "the invitation from mallory is not listed: $OUT"
has "${FP[mallory]}" "$OUT" || fail "mallory's fingerprint is not shown: $OUT"
! has "${FP[alice]}" "$OUT" || fail "an invitation shows alice's fingerprint but is not alice's"
u bob invitations accept "$MV" --fingerprint "${FP[alice]}" >/dev/null 2>&1 && fail "bob accepted mallory's vault as alice's"
! has "Alice Team" "$(u bob vault list 2>/dev/null)" || fail "mallory's vault is readable without being accepted"

echo "attack: the server swaps a member's public key"
rules "{\"vault\":[\"swap_member_key:$BOB_ENT\"]}"
for n in alice bob carol; do
  OUT=$(u "$n" vault list 2>&1) && fail "$n did not notice the swapped key"
  has "invalid signature" "$OUT" || fail "$n: wrong error for a swapped key: $OUT"
done
rules '{}'
[[ "$(u alice vault list)" == *Team* ]] || fail "alice cannot list after the attack stopped"

echo "remove bob; the server tries to hide that"
# 被移除之前：bob 帶走 Vault Key 與簽章金鑰（被移除之後他仍然握有它們）
BOB_SK=$(grep -o 'OSV1-[A-Z0-9-]*' "$W/bob-kit.txt")
"$FORGE" grab "$DIRECT" osv "${TOK[bob]}" "$PW" "$BOB_SK" "$TEAM" "$W/grab.json" || fail "grab"
V=$(curl -sf -H "X-Vault-Token: ${TOK[alice]}" "$A/osv/vaults/$TEAM" | python3 -c "import json,sys;print(json.load(sys.stdin)['data']['version'])")
u alice member remove team "$BOB_ENT" >/dev/null || fail "remove bob"
has "rotation pending" "$(u carol vault list)" || fail "carol is not reminded after the removal"
for attack in clear_rotation_pending drop_former_members; do
  rules "{\"vault\":[\"$attack\"]}"
  OUT=$(u carol vault list 2>&1) && fail "carol did not notice: $attack"
  has "invalid signature" "$OUT" || fail "$attack: wrong error: $OUT"
done
rules '{}'
has "rotation pending" "$(u carol vault list)" || fail "the reminder is gone"
u bob read 'op://Team/Doc/password' >/dev/null 2>&1 && fail "bob still reads after being removed"

forge() { "$FORGE" forge "$DIRECT" osv "${TOK[alice]}" "$W/grab.json" "$TEAM" "$DOC" "$1"; }
inject() { python3 -c 'import json,sys;print(json.dumps({"inject":{sys.argv[1]:json.loads(sys.argv[2])}}))' "$DOC" "$1" > "$W/rules.json"; }

echo "attack: bob forges a version, honest about the vault version"
inject "$(forge $((V + 1)))"
OUT=$(u alice read 'op://Team/Doc/password' 2>&1) && fail "a version signed after the removal was accepted"
has "after their removal" "$OUT" || fail "wrong error: $OUT"
rules '{}'

echo "attack: bob forges a version, lying about the vault version (key not rotated yet)"
inject "$(forge "$V")"
OUT=$(u alice read 'op://Team/Doc/password' 2>&1) || fail "the known residual risk behaves differently: $OUT"
[ "$OUT" = evil ] || fail "unexpected: $OUT"
# 唯一的防線是提醒：旗標還在
has "rotation pending" "$(u alice vault list)" || fail "no reminder while the forgery is possible"
rules '{}'
u alice state reset >/dev/null   # 這一台見過偽造的版本了；清掉之後才會再信任伺服器
[ "$(u alice read 'op://Team/Doc/password')" = the-secret ] || fail "the genuine version is unreadable after the reset"

echo "rotate the vault key; the same forgery is now refused"
OUT=$(u alice vault rotate-key team) || fail "rotate-key: $OUT"
! has "rotation pending" "$(u alice vault list)" || fail "the reminder survived the rotation"
inject "$(forge "$V")"
for n in alice carol; do
  OUT=$(u "$n" read 'op://Team/Doc/password' 2>&1) && fail "$n accepted the forgery after the rotation"
  has "forged by a former member" "$OUT" || fail "$n: wrong error: $OUT"
done
rules '{}'
for n in alice carol; do
  [ "$(u "$n" read 'op://Team/Doc/password')" = the-secret ] || fail "$n: the genuine version is unreadable (a refused forgery must not poison the local state)"
done
u bob read 'op://Team/Doc/password' >/dev/null 2>&1 && fail "bob reads after the rotation"
has "all signatures and hash chains valid" "$(u alice verify team)" || fail "verify fails after the whole story"

echo "OK"
