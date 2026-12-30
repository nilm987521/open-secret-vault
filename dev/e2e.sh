#!/usr/bin/env bash
# 端對端測試：啟動 dev 環境、以真實的 osv 與外掛走完註冊、Vault、Item 與並行修改。
# 需要 docker、curl、python3，並已執行 `cargo build --manifest-path ../cli/Cargo.toml --features osv/test-sealer`
# （Quick Unlock 那一段要用只存在於測試建置的假封存後端）。
# 會暫時寫入作業系統的 keyring，但使用獨立的 service 名稱（osv-e2e-*），結束時只清除它自己，不碰真正的項目。
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd .. && pwd)
B="$ROOT/cli/target/debug/osv"
PORT="${OSV_DEV_PORT:-18200}"
A="http://127.0.0.1:$PORT/v1"
W=$(mktemp -d)
# 測試用獨立的 keyring service 名稱：清除時只會動到測試自己的項目，不會碰使用者真正的 Secret Key。
export OSV_KEYRING_SERVICE="osv-e2e-$$-$RANDOM"
fail() { echo "FAIL: $*" >&2; exit 1; }
cleanup() {
  OSV_DATA_DIR=$W/data XDG_RUNTIME_DIR=$W/run "$B" lock >/dev/null 2>&1 || true
  OSV_DATA_DIR=$W/data-bob XDG_RUNTIME_DIR=$W/run-bob "$B" lock >/dev/null 2>&1 || true
  command -v secret-tool >/dev/null && secret-tool clear service "$OSV_KEYRING_SERVICE" 2>/dev/null || true
  command -v secret-tool >/dev/null && [ -n "${BOB_KEYRING:-}" ] && secret-tool clear service "$BOB_KEYRING" 2>/dev/null || true
  ./down.sh >/dev/null 2>&1 || true
  rm -rf "$W"
}
trap cleanup EXIT

mkdir -p "$W/run" "$W/data" "$W/cfg"; chmod 700 "$W/run"
export XDG_RUNTIME_DIR="$W/run" OSV_DATA_DIR="$W/data" OSV_CONFIG_DIR="$W/cfg" OSV_ADDR="http://127.0.0.1:$PORT"

./down.sh >/dev/null 2>&1 || true   # 一定從乾淨的環境開始
./up.sh >/dev/null
H="X-Vault-Token: root"
curl -sf -H "$H" -X PUT "$A/auth/userpass/users/alice" -d '{"password":"pw","token_policies":"osv"}' >/dev/null
curl -sf -H "$H" -X PUT "$A/sys/policies/acl/osv" -d '{"policy":"path \"osv/*\" {capabilities=[\"create\",\"read\",\"update\",\"delete\",\"list\"]}"}' >/dev/null
OSV_TOKEN=$(curl -sf -X POST "$A/auth/userpass/login/alice" -d '{"password":"pw"}' | python3 -c "import json,sys;print(json.load(sys.stdin)['auth']['client_token'])")
export OSV_TOKEN
PW="e2e test master password"

echo "register / unlock"
echo "$PW" | $B register --password-stdin --kit-path "$W/kit.txt" --recovery-path "$W/rc.txt" >/dev/null
# F8：Recovery Code 與 Secret Key 在不同的檔案，兩者都是私人檔案
grep -q 'OSV1-' "$W/kit.txt" && ! grep -q 'OSVR1' "$W/kit.txt" || fail "the kit must hold only the Secret Key"
grep -q 'OSVR1-' "$W/rc.txt" && ! grep -q 'OSV1-' "$W/rc.txt" || fail "the recovery sheet must hold only the Recovery Code"
[ "$(stat -c %a "$W/kit.txt")" = 600 ] && [ "$(stat -c %a "$W/rc.txt")" = 600 ] || fail "sheets are not private"
echo "$PW" | $B register --password-stdin --kit-path "$W/same.txt" --recovery-path "$W/same.txt" >/dev/null 2>&1 && fail "kit and recovery code may not share a file"
echo "$PW" | $B unlock --password-stdin >/dev/null
$B vault create Personal >/dev/null
$B vault create Personal 2>/dev/null && fail "duplicate vault name accepted"

echo "item basics"
ID=$(printf 'pw0\n' | $B item create personal --title Race --field username=u --field site=s --field concealed:password 2>/dev/null)
$B item get personal "$ID" | grep -q '\*\*\*\*' || fail "concealed field not masked"
[ "$($B item get personal "$ID" --field username)" = u ] || fail "field read"

# F9：otp 欄位（含長期有效的 2FA 種子）與密碼一樣預設遮蔽
OTPID=$($B item create personal --title Otp --field "otp:2fa=otpauth://totp/x?secret=SEEDSEEDSEED" 2>/dev/null)
OUT=$($B item get personal "$OTPID")
[[ "$OUT" != *SEEDSEED* ]] || fail "otp seed shown without --reveal"
[[ "$OUT" == *"2fa: ********"* ]] || fail "otp field not masked: $OUT"
[[ "$($B item get personal "$OTPID" --reveal)" == *SEEDSEEDSEED* ]] || fail "--reveal does not show the otp"
[ "$($B item get personal "$OTPID" --field 2fa)" = "otpauth://totp/x?secret=SEEDSEEDSEED" ] || fail "--field does not return the otp"
$B item delete personal "$OTPID" --yes >/dev/null

echo "quick unlock (test backend)"
# 以假的封存後端（只在 --features test-sealer 的建置中存在）走完 enable → Quick Unlock → disable。
QU() { OSV_TEST_SEALER=1 "$@"; }
qu_files() { find "$W/data" -maxdepth 1 -name 'quick-unlock.*' | wc -l; }
TH="X-Vault-Token: $OSV_TOKEN"
account_data() { curl -sf -H "$TH" "$A/osv/accounts/me" | python3 -c "import json,sys;print(json.dumps(json.load(sys.stdin)['data'],sort_keys=True))"; }
ACCT_BEFORE=$(account_data)
VAULTS_BEFORE=$($B vault list)
# 沒有能驗證本人的硬體（這裡：沒選假後端）就拒絕並說明原因，不寫任何檔案
OUT=$(echo "$PW" | $B quick-unlock enable --password-stdin 2>&1) && fail "enable without a backend succeeded"
[[ "$OUT" == *"not available"* ]] || fail "no reason given when Quick Unlock is unavailable: $OUT"
OUT=$(QU $B quick-unlock enable --password-stdin <<<"wrong master password" 2>&1) && fail "enable accepted a wrong Master Password"
[[ "$OUT" == *"wrong Master Password"* ]] || fail "wrong reason for a bad Master Password: $OUT"
[ "$(qu_files)" = 0 ] || fail "a failed enable left a Sealed Unlock Key behind"
OUT=$(QU $B quick-unlock enable --password-stdin <<<"$PW" 2>&1) || fail "enable failed (is osv built with --features osv/test-sealer?): $OUT"
[ "$(qu_files)" = 1 ] || fail "enable did not write a Sealed Unlock Key"
QF=$(find "$W/data" -maxdepth 1 -name 'quick-unlock.*')
[ "$(stat -c %a "$QF")" = 600 ] || fail "Sealed Unlock Key is not private"
grep -q "$PW" "$QF" && fail "the Master Password is in the Sealed Unlock Key file"
# 解鎖不讀標準輸入：要是它問了 Master Password，就會讀到空字串而失敗
$B lock >/dev/null
OUT=$(QU $B unlock </dev/null 2>&1) || fail "Quick Unlock failed: $OUT"
[[ "$OUT" == *"unlocked with Quick Unlock"* ]] || fail "unlock did not say it used Quick Unlock: $OUT"
[ "$($B item get personal "$ID" --field username)" = u ] || fail "cannot read an Item after Quick Unlock"
# 伺服器上沒有任何與 Quick Unlock 相關的新資料
[ "$(account_data)" = "$ACCT_BEFORE" ] || fail "enabling Quick Unlock changed the account on the server"
[ "$($B vault list)" = "$VAULTS_BEFORE" ] || fail "enabling Quick Unlock changed the vaults on the server"
# 權限過寬的 Sealed Unlock Key 不讀（退回 Master Password，這裡沒有輸入所以失敗）
$B lock >/dev/null; chmod 644 "$QF"
OUT=$(QU $B unlock </dev/null 2>&1) && fail "a world-readable Sealed Unlock Key was used"
[[ "$OUT" == *"accessible by other users"* && "$OUT" == *"Master Password"* ]] || fail "a world-readable Sealed Unlock Key did not fall back with the reason: $OUT"
chmod 600 "$QF"
QU $B quick-unlock disable >/dev/null || fail "disable failed"
[ "$(qu_files)" = 0 ] || fail "disable left the Sealed Unlock Key behind"
$B lock >/dev/null
OUT=$(QU $B unlock </dev/null 2>&1) && fail "unlocked without the Master Password after disable"
[[ "$OUT" == *"Master Password:"* && "$OUT" != *"Quick Unlock"* ]] || fail "after disable, unlock did not simply ask for the Master Password: $OUT"
echo "$PW" | $B unlock --password-stdin >/dev/null
[ "$(account_data)" = "$ACCT_BEFORE" ] && [ "$($B vault list)" = "$VAULTS_BEFORE" ] || fail "Quick Unlock left something behind on the server"

echo "concurrent edit, different fields: merged"
( { sleep 2; echo A-password; } | $B item edit personal "$ID" --field concealed:password >"$W/a.txt" 2>&1 & )
sleep 0.7
$B item edit personal "$ID" --field site=B-site >/dev/null
sleep 2.5
OUT=$($B item get personal "$ID" --reveal)
echo "$OUT" | grep -q 'site: B-site' || fail "B's change lost"
echo "$OUT" | grep -q 'password: A-password' || fail "A's change lost"

echo "concurrent edit, same field: refused"
( { sleep 2; echo A-again; } | $B item edit personal "$ID" --field concealed:password >"$W/b.txt" 2>&1 & )
sleep 0.7
$B item edit personal "$ID" --field concealed:password=B-wins >/dev/null 2>&1
sleep 2.5
grep -q 'conflict' "$W/b.txt" || fail "no conflict reported: $(cat "$W/b.txt")"
$B item get personal "$ID" --reveal | grep -q 'password: B-wins' || fail "B's change was overwritten"

echo "read and run"
printf 'Sup3r-s3cret\n' | $B item create personal --title "DB Prod" --field username=dbuser --field concealed:password >/dev/null 2>&1
[ "$($B read 'op://Personal/DB%20Prod/username')" = dbuser ] || fail "read by name with encoding"
[ "$($B read 'op://personal/db prod/password' 2>/dev/null || $B read 'op://personal/DB%20prod/password')" = Sup3r-s3cret ] || fail "read case-insensitive"
[ "$($B read -n 'op://Personal/DB%20Prod/username' | wc -c)" = 6 ] || fail "--no-newline"
# 先存進變數再比對：grep -q 提早結束會讓寫入端收到 SIGPIPE，在 pipefail 下被誤判為失敗。
MSG=$($B read 'op://Personal/DB%20Prod/nope' 2>&1 || true)
[[ "$MSG" == *'available: username, password'* ]] || fail "missing field message: $MSG"
[[ "$MSG" != *Sup3r* ]] || fail "secret leaked in error"
$B read 'op://Nope/x/y' >/dev/null 2>&1 && fail "unknown vault accepted"
OUT=$(DB_PASS='op://Personal/DB%20Prod/password' DB_USER='op://Personal/DB%20Prod/username' PLAIN=x $B run -- sh -c 'echo "$DB_USER:$DB_PASS:$PLAIN"')
[ "$OUT" = "dbuser:Sup3r-s3cret:x" ] || fail "run substitution: $OUT"
[ "$($B run -- sh -c 'echo ${OSV_TOKEN:-unset}-${BAO_TOKEN:-unset}')" = "unset-unset" ] || fail "token leaked to child"
printf '# c\nFROM_FILE="op://Personal/DB%%20Prod/username"\nLIT=hello world\n' > "$W/.env"
[ "$($B run --env-file "$W/.env" -- sh -c 'echo "$FROM_FILE/$LIT"')" = "dbuser/hello world" ] || fail "env-file"
set +e; $B run -- sh -c 'exit 7'; [ $? = 7 ] || fail "exit code not passed through"; set -e
rm -f "$W/ran"; X='op://Personal/DB%20Prod/nope' $B run -- touch "$W/ran" >/dev/null 2>&1 && fail "ran with bad reference"
[ ! -e "$W/ran" ] || fail "command executed despite unresolved reference"

echo "tab completion"
# fish 的協定最單純：`COMPLETE=fish osv -- <游標之前的字> <目前的字>`，每行一個「值<Tab>說明」。
comp() { COMPLETE=fish "$B" -- "$@" | cut -f1; }
STATE_BEFORE=$(find "$OSV_DATA_DIR" -type f -exec sha256sum {} + | sort)
OUT=$(comp osv item get Personal '')
[[ "$OUT" == *'DB Prod'* && "$OUT" == *Race* ]] || fail "item titles not completed: $OUT"
[ "$(comp osv item get P)" = Personal ] || fail "vault name not completed"
[[ "$(comp osv read 'op://Personal/DB%20Prod/')" == *'op://Personal/DB%20Prod/password'* ]] || fail "reference fields not completed"
[[ "$(comp osv read 'op://Personal/DB%20Prod/')" != *Sup3r* ]] || fail "completion leaked a field value"
# bash 在冒號斷字，`op://…` 拆成三個字；補全要接回去，並只回傳冒號之後的部分
OUT=$(_CLAP_COMPLETE_INDEX=4 _OSV_COMPLETE_RAW_WORD=//Personal/DB%20Prod/pa COMPLETE=bash "$B" -- osv read op : //Personal/DB%20Prod/pa)
[ "$OUT" = //Personal/DB%20Prod/password ] || fail "bash reference completion: $OUT"
OUT=$(_CLAP_COMPLETE_INDEX=4 _OSV_COMPLETE_RAW_WORD='DB\ P' COMPLETE=bash "$B" -- osv item get Personal 'DB\ P')
[ "$OUT" = 'DB\ Prod' ] || fail "bash must escape spaces: $OUT"
[ "$STATE_BEFORE" = "$(find "$OSV_DATA_DIR" -type f -exec sha256sum {} + | sort)" ] || fail "completion wrote the Seen-state"

$B lock >/dev/null
[[ "$(comp osv item get Personal '')" != *'DB Prod'* ]] || fail "completion read titles while locked"
[[ "$($B status)" == *'agent: not running'* ]] || fail "completion started the agent"
X='op://Personal/DB%20Prod/username' $B run -- touch "$W/ran" >/dev/null 2>&1 && fail "ran while locked"
[ ! -e "$W/ran" ] || fail "command executed while locked"
$B run -- touch "$W/ran" || fail "run without references must work while locked"
echo "$PW" | $B unlock --password-stdin >/dev/null

echo "recovery"
OLD_SK=$(grep -o 'OSV1-[A-Z0-9-]*' "$W/kit.txt"); OLD_RC=$(grep -o 'OSVR1-[A-Z0-9-]*' "$W/rc.txt")
NEW_PW="brand new master password"
BAD_RC="OSVR1-AAAAAA-AAAAAA-AAAAAA-AAAAAA-AA"
printf '%s\n%s\n' "$BAD_RC" "$NEW_PW" | $B recover --stdin --kit-path "$W/kit-bad.txt" --recovery-path "$W/rc-bad.txt" >/dev/null 2>&1 && fail "recovery accepted a wrong code"
[ ! -e "$W/kit-bad.txt" ] && [ ! -e "$W/rc-bad.txt" ] || fail "kit written for a failed recovery"
$B lock >/dev/null; echo "$PW" | $B unlock --password-stdin >/dev/null || fail "failed recovery changed the account"
$B lock >/dev/null
printf '%s\n%s\n' "$OLD_RC" "$NEW_PW" | $B recover --stdin --kit-path "$W/kit2.txt" --recovery-path "$W/rc2.txt" >/dev/null || fail "recovery failed"
[ "$(stat -c %a "$W/kit2.txt")" = 600 ] || fail "new kit not private"
NEW_SK=$(grep -o 'OSV1-[A-Z0-9-]*' "$W/kit2.txt"); NEW_RC=$(grep -o 'OSVR1-[A-Z0-9-]*' "$W/rc2.txt")
[ "$NEW_SK" != "$OLD_SK" ] && [ "$NEW_RC" != "$OLD_RC" ] || fail "Secret Key or Recovery Code not rotated"
[ "$($B read 'op://Personal/DB%20Prod/username')" = dbuser ] || fail "vault unreadable after recovery (agent was unlocked by recover)"
$B lock >/dev/null
echo "$PW" | $B unlock --password-stdin >/dev/null 2>&1 && fail "old password still works"
secret-tool clear service "$OSV_KEYRING_SERVICE"
printf '%s\n%s\n' "$PW" "$OLD_SK" | $B unlock --password-stdin >/dev/null 2>&1 && fail "old password + old Secret Key still work"
printf '%s\n%s\n' "$NEW_PW" "$OLD_SK" | $B unlock --password-stdin >/dev/null 2>&1 && fail "new password + old Secret Key works"
printf '%s\n%s\n' "$NEW_PW" "$NEW_SK" | $B unlock --password-stdin >/dev/null || fail "new credentials do not unlock"
[ "$($B read 'op://Personal/DB%20Prod/password')" = Sup3r-s3cret ] || fail "vault content unreadable with new credentials"
$B lock >/dev/null
printf '%s\n%s\n' "$OLD_RC" "another new password" | $B recover --stdin --kit-path "$W/kit3.txt" --recovery-path "$W/rc3.txt" >/dev/null 2>&1 && fail "old Recovery Code still works"
PW="$NEW_PW"; echo "$PW" | $B unlock --password-stdin >/dev/null
# 另一台裝置存的是舊的 Secret Key：一般 unlock 失敗，--ask-secret-key 改輸入新的後成功並覆蓋舊值
$B lock >/dev/null
secret-tool clear service "$OSV_KEYRING_SERVICE"
printf '%s\n' "$OLD_SK" | secret-tool store --label=stale service "$OSV_KEYRING_SERVICE" 2>/dev/null || true
echo "$PW" | $B unlock --password-stdin >/dev/null 2>&1 && fail "unlock with a stale stored Secret Key succeeded"
printf '%s\n%s\n' "$PW" "$NEW_SK" | $B unlock --password-stdin --ask-secret-key >/dev/null || fail "--ask-secret-key did not unlock"
$B lock >/dev/null; echo "$PW" | $B unlock --password-stdin >/dev/null || fail "new Secret Key was not stored"

echo "history and delete"
$B item get personal "$ID" --version 1 --reveal | grep -q 'password: pw0' || fail "history"
$B item delete personal "$ID" --yes >/dev/null
# 只有 Race 被刪除，剩下 DB Prod
LIST=$($B item list personal)
[ "$(echo "$LIST" | wc -l)" = 1 ] && [[ "$LIST" == *"DB Prod"* ]] || fail "deleted item still listed: $LIST"
echo "csv import"
cat > "$W/in.csv" <<'CSV'
name,url,username,password,notes,favorite
GitHub,https://github.com,alice,csv-pw-1,"line one
line two",1
Router,,admin,csv-pw-2,,0
Wi-Fi note,,,,just a note,0
CSV
chmod 600 "$W/in.csv"
BEFORE=$($B item list personal | wc -l)
OUT=$($B import csv "$W/in.csv" --vault personal --dry-run)
[[ "$OUT" == *"3 item(s) to import"* && "$OUT" == *"skipped columns"*favorite* ]] || fail "dry run summary: $OUT"
[ "$($B item list personal | wc -l)" = "$BEFORE" ] || fail "dry run wrote data"
printf 'name,password\nok,1\nragged\n' > "$W/bad.csv"
$B import csv "$W/bad.csv" --vault personal >/dev/null 2>&1 && fail "malformed CSV accepted"
[ "$($B item list personal | wc -l)" = "$BEFORE" ] || fail "malformed CSV wrote data"
$B import csv "$W/in.csv" --vault personal --tag imported >/dev/null || fail "import failed"
[ "$($B item list personal | wc -l)" = "$((BEFORE + 3))" ] || fail "wrong number of imported items"
[ "$($B read 'op://Personal/GitHub/password')" = csv-pw-1 ] || fail "imported password"
[ "$($B read 'op://Personal/GitHub/notes')" = $'line one\nline two' ] || fail "multiline note"
$B item get personal "Wi-Fi note" | grep -q 'secure-note' || fail "note-only row should be a secure-note"
$B item get personal Router | grep -q 'tags: imported' || fail "tag missing"
OUT=$($B import csv "$W/in.csv" --vault personal)
[[ "$OUT" == *"0 item(s) to import, 3 duplicate(s) skipped"* ]] || fail "re-import not idempotent: $OUT"
[ "$($B item list personal | wc -l)" = "$((BEFORE + 3))" ] || fail "re-import created duplicates"

echo "passwd"
NEWPW="changed master password"
printf '%s\n%s\n' "wrong current password" "$NEWPW" | $B passwd --password-stdin >/dev/null 2>&1 && fail "passwd accepted a wrong current password"
printf '%s\n%s\n' "$PW" "short" | $B passwd --password-stdin >/dev/null 2>&1 && fail "passwd accepted a weak new password"
printf '%s\n%s\n' "$PW" "$NEWPW" | $B passwd --password-stdin >/dev/null || fail "passwd failed"
$B lock >/dev/null
echo "$PW" | $B unlock --password-stdin >/dev/null 2>&1 && fail "old password still works after passwd"
echo "$NEWPW" | $B unlock --password-stdin >/dev/null || fail "new password does not unlock (the stored Secret Key must still work)"
[ "$($B read 'op://Personal/DB%20Prod/password')" = Sup3r-s3cret ] || fail "data unreadable after passwd"
PW="$NEWPW"

echo "rotate"
BEFORE_SK=$(grep -o 'OSV1-[A-Z0-9-]*' "$W/kit2.txt"); BEFORE_RC=$(grep -o 'OSVR1-[A-Z0-9-]*' "$W/rc2.txt")
BEFORE_ITEMS=$($B item list personal | wc -l)
printf '%s\n' "wrong password here" | $B rotate --password-stdin --kit-path "$W/kit-r0.txt" --recovery-path "$W/rc-r0.txt" >/dev/null 2>&1 && fail "rotate accepted a wrong password"
[ ! -e "$W/kit-r0.txt" ] || fail "rotate wrote a kit for a failed attempt"
OUT=$(printf '%s\n' "$PW" | $B rotate --password-stdin --kit-path "$W/kit-r.txt" --recovery-path "$W/rc-r.txt" 2>&1) || fail "rotate failed: $OUT"
[[ "$OUT" == *"Rotation complete"* ]] || fail "unexpected rotate output: $OUT"
R_SK=$(grep -o 'OSV1-[A-Z0-9-]*' "$W/kit-r.txt"); R_RC=$(grep -o 'OSVR1-[A-Z0-9-]*' "$W/rc-r.txt")
[ "$R_SK" != "$BEFORE_SK" ] && [ "$R_RC" != "$BEFORE_RC" ] || fail "rotate did not replace the Secret Key and Recovery Code"
[ "$(stat -c %a "$W/kit-r.txt")" = 600 ] && [ "$(stat -c %a "$W/rc-r.txt")" = 600 ] || fail "rotation sheets not private"
# 資料都在，歷史版本也還在
[ "$($B read 'op://Personal/DB%20Prod/password')" = Sup3r-s3cret ] || fail "data unreadable right after rotate"
[ "$($B item list personal | wc -l)" = "$BEFORE_ITEMS" ] || fail "item count changed by rotate"
$B item get personal "$ID" --version 1 --reveal | grep -q 'password: pw0' || fail "history lost by rotate"
$B verify personal | grep -q "all signatures and hash chains valid" || fail "verify fails across the rotation"
# 舊憑證全部失效：舊 Secret Key、舊 Recovery Code
$B lock >/dev/null
printf '%s\n%s\n' "$PW" "$BEFORE_SK" | $B unlock --password-stdin --ask-secret-key >/dev/null 2>&1 && fail "old Secret Key still unlocks"
printf '%s\n%s\n' "$BEFORE_RC" "another new password" | $B recover --stdin --kit-path "$W/kit-x.txt" --recovery-path "$W/rc-x.txt" >/dev/null 2>&1 && fail "old Recovery Code still works"
echo "$PW" | $B unlock --password-stdin >/dev/null || fail "the new Secret Key was not stored locally"
[ "$($B read 'op://Personal/DB%20Prod/password')" = Sup3r-s3cret ] || fail "data unreadable after re-unlock"
# 新寫入照常運作（新的金鑰簽章、新的 Vault Key）
NEWID=$($B item create personal --title AfterRotate --field concealed:password=fresh-secret 2>/dev/null) || fail "cannot write after rotation"
[ "$($B read 'op://Personal/AfterRotate/password')" = fresh-secret ] || fail "write after rotation unreadable"
# 新的 Recovery Code 有效（它會再換一次所有憑證，所以放在這一段的最後）
printf '%s\n%s\n' "$R_RC" "$PW" | $B recover --stdin --kit-path "$W/kit-r2.txt" --recovery-path "$W/rc-r2.txt" >/dev/null || fail "new Recovery Code does not work"
[ "$($B read 'op://Personal/DB%20Prod/password')" = Sup3r-s3cret ] || fail "data unreadable after recovering a rotated account"
$B item get personal "$ID" --version 1 --reveal | grep -q 'password: pw0' || fail "history lost after recovering a rotated account"
$B verify personal >/dev/null || fail "verify fails after recovering a rotated account"
rm -f "$W"/kit-r*.txt "$W"/rc-r*.txt

# ---- ADR-0004：只有 token（沒有簽章金鑰）的人不能寫入任何東西 ----
echo "token-only attacker"
TH="X-Vault-Token: $OSV_TOKEN"
# 攻擊必須因為「簽章」被拒絕，而不是因為請求格式錯誤（那樣就什麼也沒證明）
attack() { # attack <描述> curl 參數…
  local what=$1; shift
  local out; out=$(curl -s -w '\n%{http_code}' -H "$TH" "$@")
  local code=${out##*$'\n'}
  [[ "$code" == 4* ]] || fail "$what: expected a 4xx, got $code: $out"
  [[ "$out" == *signature* ]] || fail "$what: rejected, but not for the signature: $out"
}
ACCT=$(curl -sf -H "$TH" "$A/osv/accounts/me" | python3 -c "
import json,sys
d=json.load(sys.stdin)['data']
d['encrypted_private_key']=d['recovery_wrapped_private_key']   # 想把受害者的私鑰換掉
d['expected_version']=d['version']
for k in ('version','entity_id','created_time','updated_time'): d.pop(k)
d['signature']='A'*86+'=='
print(json.dumps(d))")
attack "account overwrite with a bad signature" -X PUT "$A/osv/accounts/me" -d "$ACCT"
NOSIG=$(echo "$ACCT" | python3 -c "import json,sys;d=json.load(sys.stdin);d.pop('signature');print(json.dumps(d))")
attack "account overwrite without a signature" -X PUT "$A/osv/accounts/me" -d "$NOSIG"
VID=$($B vault list | head -1 | cut -d' ' -f1)
VV=$(curl -sf -H "$TH" "$A/osv/vaults/$VID" | python3 -c "import json,sys;print(json.load(sys.stdin)['data']['version'])")
attack "vault delete without a signature" -X DELETE "$A/osv/vaults/$VID?expected_version=$VV"
attack "vault delete with a bad signature" -X DELETE "$A/osv/vaults/$VID?expected_version=$VV&signature=$(printf 'A%.0s' {1..86})%3D%3D"
FID=$(python3 -c "print('f'*32)")
attack "item write with a bad signature" -X PUT "$A/osv/vaults/$VID/items/$FID" -d "{\"envelope\":\"AAAA\",\"vault_version\":1,\"prev_hash\":\"$(python3 -c "import base64;print(base64.b64encode(bytes(32)).decode())")\",\"signature\":\"$(python3 -c "import base64;print(base64.b64encode(bytes(64)).decode())")\"}"
[ "$($B read 'op://Personal/DB%20Prod/password')" = Sup3r-s3cret ] || fail "data changed by the token-only attacker"
echo "$PW" | ( $B lock >/dev/null; $B unlock --password-stdin >/dev/null ) || fail "account no longer unlocks after the attack attempts"

# ---- 回滾與狀態管理：本機記錄見過的版本，伺服器回報較舊的版本會被拒絕 ----
echo "seen-state"
$B verify personal | grep -q "all signatures and hash chains valid" || fail "verify failed on an honest server"
SF=$(ls "$W"/data/state/*.json)
[ "$(stat -c %a "$SF")" = 600 ] || fail "state file is not private"
cp "$SF" "$W/state.bak"
python3 - "$SF" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p))
for m in d['items'].values(): m['version']+=5          # 假裝見過更新的版本（等同伺服器之後回滾）
json.dump(d,open(p,'w'))
PY
OUT=$($B item list personal 2>&1) && fail "rollback not detected"
[[ "$OUT" == *rollback* ]] || fail "wrong error for rollback: $OUT"
$B state reset >/dev/null
$B item list personal >/dev/null || fail "reading after state reset failed"

# ---- ADR-0005：兩位使用者。邀請與接受（雙向核對指紋）----
echo "sharing: invite and accept"
BOB_KEYRING="osv-e2e-bob-$$-$RANDOM"
mkdir -p "$W/run-bob" "$W/data-bob" "$W/cfg-bob"; chmod 700 "$W/run-bob"
curl -sf -H "$H" -X PUT "$A/auth/userpass/users/bob" -d '{"password":"pw","token_policies":"osv"}' >/dev/null
BOB_TOKEN=$(curl -sf -X POST "$A/auth/userpass/login/bob" -d '{"password":"pw"}' | python3 -c "import json,sys;print(json.load(sys.stdin)['auth']['client_token'])")
bob() { XDG_RUNTIME_DIR="$W/run-bob" OSV_DATA_DIR="$W/data-bob" OSV_CONFIG_DIR="$W/cfg-bob" OSV_KEYRING_SERVICE="$BOB_KEYRING" OSV_TOKEN="$BOB_TOKEN" "$B" "$@"; }
BOBPW="bob master password"
echo "$BOBPW" | bob register --password-stdin --kit-path "$W/bob-kit.txt" --recovery-path "$W/bob-rc.txt" >/dev/null
echo "$BOBPW" | bob unlock --password-stdin >/dev/null
has() { [[ "$2" == *"$1"* ]]; }   # 先存進變數再比對，避免 grep -q 提早結束造成 SIGPIPE
fp_of() { sed -n '/^Fingerprint:/{n;s/^ *//;p}'; }
code_of() { sed -n '/^Share Code:/{n;s/^ *//;p}'; }
BOB_OUT=$(bob account share-code); BOB_CODE=$(echo "$BOB_OUT" | code_of); BOB_FP=$(echo "$BOB_OUT" | fp_of)
ALICE_FP=$($B account share-code | fp_of)
[[ "$BOB_CODE" == OSVS1-* && -n "$BOB_FP" && "$BOB_FP" != "$ALICE_FP" ]] || fail "share code output: $BOB_OUT"

$B vault create Team >/dev/null
TEAM=$($B vault list | awk '$2=="Team"{print $1}')
printf 'team-secret\n' | $B item create team --title Shared --field concealed:password >/dev/null 2>&1
# owner 這一側：指紋不符就什麼都不做
$B member add team "$BOB_CODE" --role writer --fingerprint "$ALICE_FP" >/dev/null 2>&1 && fail "member add accepted another person's fingerprint"
$B member add team "${BOB_CODE%??}" --role writer --fingerprint "$BOB_FP" >/dev/null 2>&1 && fail "a truncated Share Code was accepted"
[ "$($B member list team | wc -l)" = 1 ] || fail "failed invitations changed the member list"
has 'no pending' "$(bob invitations)" || fail "bob was invited by a failed attempt"
$B member add team "$BOB_CODE" --role writer --fingerprint "$BOB_FP" >/dev/null || fail "member add failed"
# 被邀請者：接受之前看不到任何內容
[ -z "$(bob vault list 2>/dev/null)" ] || fail "bob can see the vault before accepting"
has "$TEAM" "$(bob invitations)" || fail "invitation not listed"
has "$ALICE_FP" "$(bob invitations)" || fail "the owner's fingerprint is not shown"
OUT=$(bob read 'op://Team/Shared/password' 2>&1) && fail "bob read before accepting: $OUT"
[[ "$OUT" != *team-secret* ]] || fail "secret leaked before accepting"
bob invitations accept "$TEAM" --fingerprint "$BOB_FP" >/dev/null 2>&1 && fail "accepted with the wrong fingerprint (his own)"
[ -z "$(bob vault list 2>/dev/null)" ] || fail "a failed accept opened the vault"
bob invitations accept "$TEAM" --fingerprint "$ALICE_FP" >/dev/null || fail "accept failed"
has 'Team  [writer]' "$(bob vault list)" || fail "accepted vault not listed with its role: $(bob vault list)"
[ "$(bob read 'op://Team/Shared/password')" = team-secret ] || fail "bob cannot read the owner's item"
has "all signatures and hash chains valid" "$(bob verify team)" || fail "bob cannot verify the vault"
printf 'from-bob\n' | bob item create team --title ByBob --field concealed:password >/dev/null 2>&1 || fail "writer cannot create an item"
[ "$($B read 'op://Team/ByBob/password')" = from-bob ] || fail "alice cannot read bob's item"
has "all signatures and hash chains valid" "$($B verify team)" || fail "alice cannot verify bob's signatures"
has "writer" "$($B member list team)" || fail "member list"
bob member add team "$BOB_CODE" --role reader --fingerprint "$BOB_FP" >/dev/null 2>&1 && fail "a writer changed the member list"

echo "sharing: remove and rotate the vault key"
BOB_ENT=$($B member list team | awk '$2=="writer"{print $1}')
[ -n "$BOB_ENT" ] || fail "bob not in the member list"
$B member remove team not-a-member >/dev/null 2>&1 && fail "removed someone who is not a member"
OUT=$($B member remove team "$BOB_ENT") || fail "member remove failed"
[[ "$OUT" == *"rotate-key"* ]] || fail "no reminder after removal: $OUT"
bob read 'op://Team/Shared/password' >/dev/null 2>&1 && fail "bob still reads after being removed"
OUT=$(bob vault list 2>&1) && fail "bob's vault list did not notice the removal"
[[ "$OUT" == *"removed you"* ]] || fail "bob was not told: $OUT"
has '(vault key rotation pending)' "$($B vault list)" || fail "owner is not reminded in vault list"
OUT=$(printf 'after-removal\n' | $B item create team --title AfterRemoval --field concealed:password 2>&1 >/dev/null)
[[ "$OUT" == *"has not been rotated"* ]] || fail "no reminder on write: $OUT"
# bob 被移除之前寫的版本仍然有效
[ "$($B read 'op://Team/ByBob/password')" = from-bob ] || fail "history written before the removal became unreadable"
has "all signatures and hash chains valid" "$($B verify team)" || fail "history of a former member does not verify"
OUT=$($B vault rotate-key team) || fail "rotate-key failed: $OUT"
[[ "$OUT" == *"re-encrypted"* ]] || fail "rotate-key output: $OUT"
! has 'rotation pending' "$($B vault list)" || fail "the reminder survived the rotation"
[ "$($B read 'op://Team/Shared/password')" = team-secret ] || fail "data unreadable after rotate-key"
[ "$($B read 'op://Team/AfterRemoval/password')" = after-removal ] || fail "item written before rotate-key unreadable"
[ "$($B read 'op://Team/ByBob/password')" = from-bob ] || fail "bob's old item unreadable after rotate-key"
has "all signatures and hash chains valid" "$($B verify team)" || fail "verify fails after rotate-key"
OUT=$(printf 'x\n' | $B item create team --title AfterRotate --field concealed:password 2>&1)
! has "has not been rotated" "$OUT" || fail "reminder after rotation"
$B vault rotate-key team >/dev/null || fail "a second rotate-key failed"
[ "$($B read 'op://Team/Shared/password')" = team-secret ] || fail "data unreadable after the second rotate-key"

echo "sharing: a member rotates, the owner approves"
# bob 被移除之後再邀請回來（釘選還在，所以不需要再接受一次）
$B member add team "$BOB_CODE" --role writer --fingerprint "$BOB_FP" >/dev/null || fail "re-inviting bob failed"
[ "$(bob read 'op://Team/Shared/password')" = team-secret ] || fail "bob cannot read after being added back"
printf 'bob-before\n' | bob item create team --title BobBefore --field concealed:password >/dev/null 2>&1 || fail "bob cannot write after being added back"
OUT=$(printf '%s\n' "$BOBPW" | bob rotate --password-stdin --kit-path "$W/bob-kit2.txt" --recovery-path "$W/bob-rc2.txt" 2>&1) || fail "bob's rotate failed: $OUT"
has "approve your new keys first" "$OUT" || fail "bob was not told to wait for the owner: $OUT"
has "$TEAM" "$OUT" || fail "the waiting vault is not listed: $OUT"
# 在 owner 認可之前：還讀得到（舊私鑰還在），但不能寫，status 列出等待中的 Vault
[ "$(bob read 'op://Team/BobBefore/password')" = bob-before ] || fail "bob cannot read while waiting for approval"
OUT=$(printf 'x\n' | bob item create team --title TooEarly --field concealed:password 2>&1) && fail "bob wrote while unapproved"
has "member rekey" "$OUT" || fail "no instruction when a write is refused: $OUT"
has "$TEAM" "$(bob status)" || fail "status does not list the vault awaiting approval"
BOB_NEW_OUT=$(bob account share-code); BOB_NEW_CODE=$(echo "$BOB_NEW_OUT" | code_of); BOB_NEW_FP=$(echo "$BOB_NEW_OUT" | fp_of)
[ "$BOB_NEW_FP" != "$BOB_FP" ] || fail "rotation did not change bob's fingerprint"
# owner：舊指紋、別人的指紋都不行；輸入新指紋才認可
$B member rekey team "$BOB_NEW_CODE" --fingerprint "$BOB_FP" >/dev/null 2>&1 && fail "rekey accepted the OLD fingerprint"
$B member rekey team "$BOB_NEW_CODE" --fingerprint "$ALICE_FP" >/dev/null 2>&1 && fail "rekey accepted another person's fingerprint"
$B member rekey team "$BOB_NEW_CODE" --fingerprint "$BOB_NEW_FP" >/dev/null || fail "rekey failed"
$B member rekey team "$BOB_NEW_CODE" --fingerprint "$BOB_NEW_FP" >/dev/null 2>&1 && fail "rekey of keys that were already approved"
has "$BOB_NEW_FP" "$($B member list team)" || fail "the member list does not show the new fingerprint"
# bob：續做輪替，丟掉舊私鑰，然後用新金鑰讀寫
BOB_NEW_RC=$(grep -o 'OSVR1-[A-Z0-9-]*' "$W/bob-rc2.txt")
OUT=$(printf '%s\n%s\n' "$BOBPW" "$BOB_NEW_RC" | bob rotate --resume --password-stdin --kit-path "$W/bob-kit3.txt" --recovery-path "$W/bob-rc3.txt" 2>&1) || fail "bob's rotate --resume failed: $OUT"
has "Rotation complete" "$OUT" || fail "bob's rotation did not complete: $OUT"
[ "$(bob read 'op://Team/Shared/password')" = team-secret ] || fail "bob cannot read with the new keys"
[ "$(bob read 'op://Team/BobBefore/password')" = bob-before ] || fail "bob's earlier item is unreadable"
printf 'bob-after\n' | bob item create team --title BobAfter --field concealed:password >/dev/null 2>&1 || fail "bob cannot write with the new keys"
[ "$($B read 'op://Team/BobAfter/password')" = bob-after ] || fail "alice cannot read what bob wrote with his new keys"
[ "$($B read 'op://Team/BobBefore/password')" = bob-before ] || fail "alice cannot read bob's item from before his rotation"
has "all signatures and hash chains valid" "$($B verify team)" || fail "owner cannot verify across bob's key change"
has "all signatures and hash chains valid" "$(bob verify team)" || fail "bob cannot verify across his own key change"
! has "$TEAM" "$(bob status)" || fail "status still lists the vault after approval"

echo "sharing: the owner rotates"
has "$ALICE_FP" "$($B account share-code)" || fail "alice's fingerprint changed before her rotation"
OUT=$(printf '%s\n' "$PW" | $B rotate --password-stdin --kit-path "$W/kit-s2.txt" --recovery-path "$W/rc-s2.txt" 2>&1) || fail "alice's rotate failed with a shared vault: $OUT"
has "Rotation complete" "$OUT" || fail "alice's rotation did not complete: $OUT"
has "shared vaults" "$OUT" || fail "no note for the members: $OUT"
NEW_ALICE_FP=$($B account share-code | fp_of)
[ "$NEW_ALICE_FP" != "$ALICE_FP" ] || fail "alice's fingerprint did not change"
[ "$($B read 'op://Team/Shared/password')" = team-secret ] || fail "alice cannot read her shared vault after rotating"
has "all signatures and hash chains valid" "$($B verify team)" || fail "alice's own history does not verify after rotating"
# bob：owner 的金鑰變了，不再靜默信任，要重新核對
[ -z "$(bob vault list 2>/dev/null)" ] || fail "bob still trusts the owner's old keys"
OUT=$(bob invitations)
has "WARNING" "$OUT" || fail "no warning that the owner's keys changed: $OUT"
bob invitations accept "$TEAM" --fingerprint "$ALICE_FP" >/dev/null 2>&1 && fail "bob re-accepted with the owner's OLD fingerprint"
bob invitations accept "$TEAM" --fingerprint "$NEW_ALICE_FP" >/dev/null || fail "bob could not re-accept with the new fingerprint"
[ "$(bob read 'op://Team/Shared/password')" = team-secret ] || fail "bob cannot read after the owner rotated"
[ "$(bob read 'op://Team/BobAfter/password')" = bob-after ] || fail "bob's own item unreadable after the owner rotated"
has "all signatures and hash chains valid" "$(bob verify team)" || fail "bob cannot verify the owner's old history"
printf 'bob-again\n' | bob item create team --title BobAgain --field concealed:password >/dev/null 2>&1 || fail "bob cannot write after the owner rotated"
[ "$($B read 'op://Team/BobAgain/password')" = bob-again ] || fail "alice cannot read bob's new item"

echo "OK"
