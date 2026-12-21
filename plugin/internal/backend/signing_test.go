package backend

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// 與 Rust 共用的向量（cli/crypto 產生）：兩邊對訊息編碼與簽章的理解必須一致。
func TestSigningVectorsMatchRust(t *testing.T) {
	raw, err := os.ReadFile("../../../testvectors/signing.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []map[string]interface{}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no vectors")
	}
	h := func(c map[string]interface{}, k string) []byte {
		b, err := hex.DecodeString(c[k].(string))
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		return b
	}
	n := func(c map[string]interface{}, k string) int { return int(c[k].(float64)) }
	for _, c := range cases {
		name := c["name"].(string)
		var msg []byte
		switch c["kind"].(string) {
		case "account":
			msg = accountMessage(&account{
				Version: n(c, "version"), SchemaVersion: n(c, "schema_version"),
				PublicKey: h(c, "public_key_hex"), SigningPublicKey: h(c, "signing_public_key_hex"),
				EncryptedPrivKey: h(c, "encrypted_private_key_hex"), RecoveryPrivKey: h(c, "recovery_wrapped_private_key_hex"),
				KDFSalt: h(c, "kdf_salt_hex"), KDFMemoryKiB: n(c, "kdf_memory_kib"), KDFIterations: n(c, "kdf_iterations"), KDFParallelism: n(c, "kdf_parallelism"),
			})
		case "vault":
			members := map[string]vaultMember{}
			for _, m := range c["members"].([]interface{}) {
				mm := m.(map[string]interface{})
				w, _ := hex.DecodeString(mm["wrapped_vault_key_hex"].(string))
				members[mm["entity"].(string)] = vaultMember{
					Role: mm["role"].(string), WrappedVaultKey: w,
					PublicKey: h(mm, "public_key_hex"), SigningPublicKey: h(mm, "signing_public_key_hex"),
				}
			}
			var former []formerMember
			for _, f := range c["former_members"].([]interface{}) {
				ff := f.(map[string]interface{})
				former = append(former, formerMember{Entity: ff["entity"].(string), Role: ff["role"].(string), SigningPublicKey: h(ff, "signing_public_key_hex"), RemovedAt: n(ff, "removed_at")})
			}
			if got := hex.EncodeToString(formerMembersDigest(former)); got != c["former_members_digest_hex"] {
				t.Fatalf("%s: former members digest %s", name, got)
			}
			if got := hex.EncodeToString(membersDigest(members)); got != c["members_digest_hex"] {
				t.Fatalf("%s: members digest %s", name, got)
			}
			msg = vaultMessage(c["vault_id"].(string), &vault{
				Version: n(c, "version"), Metadata: h(c, "encrypted_metadata_hex"), Members: members, FormerMembers: former,
				KeyHistory: h(c, "key_history_hex"), RotationPending: c["rotation_pending"].(bool),
			}, c["signer"].(string))
		case "account_rotation":
			msg = accountRotationMessage(h(c, "old_signing_public_key_hex"), h(c, "account_message_hex"))
			if !verifySig(h(c, "old_signing_public_key_hex"), msg, h(c, "old_key_signature_hex")) {
				t.Fatalf("%s: the old key's consent signature from Rust does not verify", name)
			}
		case "vault_delete":
			msg = vaultDeleteMessage(c["vault_id"].(string), n(c, "expected_version"), c["signer"].(string))
		case "item":
			msg = itemMessage(c["vault_id"].(string), c["item_id"].(string), n(c, "version"), n(c, "vault_version"), h(c, "prev_hash_hex"), h(c, "envelope_hex"), c["deleted"].(bool), c["signer"].(string))
			if want, ok := c["record_hash_hex"].(string); ok && hex.EncodeToString(sha(msg)) != want {
				t.Fatalf("%s: record hash differs", name)
			}
		default:
			t.Fatalf("unknown kind %v", c["kind"])
		}
		if hex.EncodeToString(msg) != c["message_hex"] {
			t.Fatalf("%s: message encoding differs from Rust", name)
		}
		if !verifySig(h(c, "signing_public_key_hex"), msg, h(c, "signature_hex")) {
			t.Fatalf("%s: signature from Rust does not verify", name)
		}
	}
}

// 只有 token（沒有簽章金鑰）的攻擊者不能寫入任何東西。
func TestWritesWithoutValidSignatureAreRejected(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	okReq(t, b, s, logical.UpdateOperation, "alice", "vaults/"+vid+"/items/"+iid, map[string]interface{}{"envelope": b64(50, 3)})

	mallory := testSigningKey("mallory")
	badSig := base64.StdEncoding.EncodeToString(make([]byte, 64))
	zero := base64.StdEncoding.EncodeToString(make([]byte, hashLen))

	// 1) 覆寫 Account：沒有簽章、亂簽、用自己的新金鑰簽（接管）都不行
	acct := func() map[string]interface{} {
		m := validAccount()
		m["signing_public_key"] = base64.StdEncoding.EncodeToString(mallory.Public().(ed25519.PublicKey))
		m["expected_version"] = 1
		return m
	}
	hijack := acct()
	hijack["signature"] = sigB64(mallory, accountMessage(&account{
		Version: 2, SchemaVersion: accountSchemaVersion, PublicKey: dec(t, hijack["public_key"]), SigningPublicKey: dec(t, hijack["signing_public_key"]),
		EncryptedPrivKey: dec(t, hijack["encrypted_private_key"]), RecoveryPrivKey: dec(t, hijack["recovery_wrapped_private_key"]),
		KDFSalt: dec(t, hijack["kdf_salt"]), KDFMemoryKiB: 65536, KDFIterations: 3, KDFParallelism: 4,
	}))
	for name, m := range map[string]map[string]interface{}{
		"no signature":      acct(),
		"garbage signature": func() map[string]interface{} { m := acct(); m["signature"] = badSig; return m }(),
		"signed by new key": hijack,
	} {
		if _, err := rawReq(b, s, logical.UpdateOperation, "alice", "accounts/me", m); err == nil {
			t.Fatalf("account overwrite accepted: %s", name)
		}
	}
	r := okReq(t, b, s, logical.ReadOperation, "alice", "accounts/me", nil)
	if r.Data["version"] != 1 {
		t.Fatal("account was modified")
	}

	// 2) Vault 更新與刪除
	if _, err := rawReq(b, s, logical.UpdateOperation, "alice", "vaults/"+vid, map[string]interface{}{"encrypted_metadata": b64(40, 9), "expected_version": 1, "signature": badSig}); err == nil {
		t.Fatal("vault update with a bad signature accepted")
	}
	_, err := rawReq(b, s, logical.DeleteOperation, "alice", "vaults/"+vid, map[string]interface{}{"expected_version": 1, "signature": badSig})
	wantCode(t, err, http.StatusForbidden)
	// 刪除沒帶簽章
	if _, err := rawReq(b, s, logical.DeleteOperation, "alice", "vaults/"+vid, map[string]interface{}{"expected_version": 1, "signature": ""}); err == nil {
		t.Fatal("vault delete without a signature accepted")
	}
	okReq(t, b, s, logical.ReadOperation, "alice", "vaults/"+vid, nil)

	// 3) Item 新版本與刪除標記
	path := "vaults/" + vid + "/items/" + iid
	_, err = rawReq(b, s, logical.UpdateOperation, "alice", path, map[string]interface{}{"envelope": b64(50, 4), "expected_version": 1, "vault_version": 1, "prev_hash": zero, "signature": badSig})
	if err == nil {
		t.Fatal("item write with a bad signature accepted")
	}
	_, err = rawReq(b, s, logical.DeleteOperation, "alice", path, map[string]interface{}{"expected_version": 1, "vault_version": 1, "prev_hash": zero, "signature": badSig})
	if err == nil {
		t.Fatal("tombstone with a bad signature accepted")
	}
	r = okReq(t, b, s, logical.ReadOperation, "alice", path, nil)
	if r.Data["version"] != 1 || r.Data["deleted"] != false {
		t.Fatalf("item was modified: %v", r.Data)
	}
}

// 簽章綁定內容：換掉任何一個欄位、版本或對象都要失敗。
func TestSignatureIsBoundToTheContent(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	path := "vaults/" + vid + "/items/" + iid
	okReq(t, b, s, logical.UpdateOperation, "alice", path, map[string]interface{}{"envelope": b64(50, 3)})
	key := testSigningKey("alice")

	var head itemHead
	getJSON(t.Context(), s, itemHeadKey(vid, iid), &head)
	prev := base64.StdEncoding.EncodeToString(head.RecordHash)

	// 對版本 2、envelope A 的簽章，拿去送 envelope B
	sigA := sigB64(key, itemMessage(vid, iid, 2, 1, head.RecordHash, dec(t, b64(50, 4)), false, "alice"))
	if _, err := rawReq(b, s, logical.UpdateOperation, "alice", path, map[string]interface{}{"envelope": b64(50, 5), "expected_version": 1, "vault_version": 1, "prev_hash": prev, "signature": sigA}); err == nil {
		t.Fatal("signature reused for a different envelope")
	}
	// 對另一個 Item 的簽章
	other := "000000000000000000000000000000b2"
	sigOther := sigB64(key, itemMessage(vid, other, 2, 1, head.RecordHash, dec(t, b64(50, 4)), false, "alice"))
	if _, err := rawReq(b, s, logical.UpdateOperation, "alice", path, map[string]interface{}{"envelope": b64(50, 4), "expected_version": 1, "vault_version": 1, "prev_hash": prev, "signature": sigOther}); err == nil {
		t.Fatal("signature reused for a different item")
	}
	// 正確的簽章可以通過（對照組）
	if resp, err := rawReq(b, s, logical.UpdateOperation, "alice", path, map[string]interface{}{"envelope": b64(50, 4), "expected_version": 1, "vault_version": 1, "prev_hash": prev, "signature": sigA}); err != nil || resp.IsError() {
		t.Fatalf("valid signature rejected: %v %v", resp, err)
	}
}

// 雜湊鏈：prev_hash 必須等於目前 head；重放舊的合法請求會被拒絕。
func TestItemHashChain(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	path := "vaults/" + vid + "/items/" + iid
	okReq(t, b, s, logical.UpdateOperation, "alice", path, map[string]interface{}{"envelope": b64(50, 3)})

	var h1 itemHead
	getJSON(t.Context(), s, itemHeadKey(vid, iid), &h1)
	key := testSigningKey("alice")

	// 簽章正確，但 prev_hash 指向錯誤的前一版
	wrong := make([]byte, hashLen)
	wrong[0] = 1
	sig := sigB64(key, itemMessage(vid, iid, 2, 1, wrong, dec(t, b64(50, 4)), false, "alice"))
	_, err := rawReq(b, s, logical.UpdateOperation, "alice", path, map[string]interface{}{
		"envelope": b64(50, 4), "expected_version": 1, "vault_version": 1, "prev_hash": base64.StdEncoding.EncodeToString(wrong), "signature": sig})
	wantCode(t, err, http.StatusConflict)

	// 正常寫入 v2，之後重放同一個（對 v1 合法的）請求
	good := map[string]interface{}{"envelope": b64(50, 4), "expected_version": 1}
	okReq(t, b, s, logical.UpdateOperation, "alice", path, good)
	replay := map[string]interface{}{
		"envelope": b64(50, 4), "expected_version": 1, "vault_version": 1, "prev_hash": base64.StdEncoding.EncodeToString(h1.RecordHash),
		"signature": sigB64(key, itemMessage(vid, iid, 2, 1, h1.RecordHash, dec(t, b64(50, 4)), false, "alice")),
	}
	_, err = rawReq(b, s, logical.UpdateOperation, "alice", path, replay)
	wantCode(t, err, http.StatusConflict)

	// 讀出的每個版本都帶 prev_hash，v2 指向 v1
	r := okReq(t, b, s, logical.ReadOperation, "alice", path, map[string]interface{}{"version": 2})
	if r.Data["prev_hash"] != base64.StdEncoding.EncodeToString(h1.RecordHash) {
		t.Fatal("version 2 does not link to version 1")
	}
}

func TestAccountResponseCarriesTheCallersEntityID(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	okReq(t, b, s, logical.UpdateOperation, "alice", "accounts/me", validAccount())
	r := okReq(t, b, s, logical.ReadOperation, "alice", "accounts/me", nil)
	if r.Data["entity_id"] != "alice" {
		t.Fatalf("entity_id=%v", r.Data["entity_id"])
	}
}

// ---- 金鑰輪替 ----

func b64s(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// rotatedAccount 構造「換成 newKey」的帳號更新，並讓測試挑選每個簽章由誰簽。
func rotatedAccount(t *testing.T, ver int, oldKey, newKey ed25519.PrivateKey, signNew, signOld ed25519.PrivateKey) map[string]interface{} {
	t.Helper()
	m := validAccount()
	m["signing_public_key"] = b64s(newKey.Public().(ed25519.PublicKey))
	m["expected_version"] = ver
	acct := &account{
		Version: ver + 1, SchemaVersion: accountSchemaVersion, PublicKey: dec(t, m["public_key"]), SigningPublicKey: dec(t, m["signing_public_key"]),
		EncryptedPrivKey: dec(t, m["encrypted_private_key"]), RecoveryPrivKey: dec(t, m["recovery_wrapped_private_key"]),
		KDFSalt: dec(t, m["kdf_salt"]), KDFMemoryKiB: 65536, KDFIterations: 3, KDFParallelism: 4,
	}
	msg := accountMessage(acct)
	if signNew != nil {
		m["signature"] = sigB64(signNew, msg)
	} else {
		m["signature"] = b64s(make([]byte, 64))
	}
	if signOld != nil {
		m["rotation_signature"] = sigB64(signOld, accountRotationMessage(oldKey.Public().(ed25519.PublicKey), msg))
	}
	return m
}

func TestSigningKeyRotationNeedsBothKeys(t *testing.T) {
	oldK, newK, other := testSigningKey("alice"), testSigningKey("alice-new"), testSigningKey("mallory")
	fresh := func() (logical.Backend, logical.Storage) {
		b, s := testBackend(t), &logical.InmemStorage{}
		okReq(t, b, s, logical.UpdateOperation, "alice", "accounts/me", validAccount())
		return b, s
	}
	reject := map[string]map[string]interface{}{
		"no rotation signature":              rotatedAccount(t, 1, oldK, newK, newK, nil),
		"rotation signed by the new key":     rotatedAccount(t, 1, oldK, newK, newK, newK),
		"rotation signed by someone else":    rotatedAccount(t, 1, oldK, newK, newK, other),
		"new key never proved it is held":    rotatedAccount(t, 1, oldK, newK, nil, oldK),
		"new key signature from the old key": rotatedAccount(t, 1, oldK, newK, oldK, oldK),
	}
	for name, m := range reject {
		b, s := fresh()
		if _, err := rawReq(b, s, logical.UpdateOperation, "alice", "accounts/me", m); err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if r := okReq(t, b, s, logical.ReadOperation, "alice", "accounts/me", nil); r.Data["version"] != 1 {
			t.Fatalf("%s: account changed", name)
		}
	}

	// 一般的簽章（沒有同意輪替的標籤）不能當成同意：舊金鑰簽的帳號訊息不算
	b, s := fresh()
	m := rotatedAccount(t, 1, oldK, newK, newK, nil)
	acct := &account{Version: 2, SchemaVersion: accountSchemaVersion, PublicKey: dec(t, m["public_key"]), SigningPublicKey: dec(t, m["signing_public_key"]),
		EncryptedPrivKey: dec(t, m["encrypted_private_key"]), RecoveryPrivKey: dec(t, m["recovery_wrapped_private_key"]),
		KDFSalt: dec(t, m["kdf_salt"]), KDFMemoryKiB: 65536, KDFIterations: 3, KDFParallelism: 4}
	m["rotation_signature"] = sigB64(oldK, accountMessage(acct))
	if _, err := rawReq(b, s, logical.UpdateOperation, "alice", "accounts/me", m); err == nil {
		t.Fatal("a plain account signature was accepted as consent to rotate")
	}

	// 兩個簽章都對：接受；之後舊金鑰寫不進任何東西，新金鑰可以
	b, s = fresh()
	newVault(t, b, s, "alice")
	good := rotatedAccount(t, 1, oldK, newK, newK, oldK)
	if resp, err := rawReq(b, s, logical.UpdateOperation, "alice", "accounts/me", good); err != nil || resp.IsError() {
		t.Fatalf("valid rotation rejected: %v %v", resp, err)
	}
	r := okReq(t, b, s, logical.ReadOperation, "alice", "accounts/me", nil)
	if r.Data["signing_public_key"] != good["signing_public_key"] || r.Data["version"] != 2 {
		t.Fatalf("rotation not applied: %v", r.Data)
	}
	upd := func(k ed25519.PrivateKey) error {
		meta := dec(t, b64(40, 9))
		var v vault
		getJSON(t.Context(), s, vaultKey(vid), &v)
		_, err := rawReq(b, s, logical.UpdateOperation, "alice", "vaults/"+vid, map[string]interface{}{
			"encrypted_metadata": b64(40, 9), "expected_version": v.Version,
			"signature": sigB64(k, vaultMessage(vid, &vault{Version: v.Version + 1, Metadata: meta, Members: v.Members, FormerMembers: v.FormerMembers, KeyHistory: v.KeyHistory, RotationPending: v.RotationPending}, "alice")),
		})
		return err
	}
	if upd(oldK) == nil {
		t.Fatal("the old signing key can still write after rotation")
	}
	if err := upd(newK); err != nil {
		t.Fatalf("the new signing key cannot write: %v", err)
	}
}

func TestVaultKeyRotationIsSignedAndStored(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	key := testSigningKey("alice")
	var v vault
	getJSON(t.Context(), s, vaultKey(vid), &v)

	meta, wk, hist := dec(t, b64(40, 8)), dec(t, b64(80, 9)), dec(t, b64(49, 7))
	send := func(sigHist []byte) (*logical.Response, error) {
		var a account
		getJSON(t.Context(), s, accountStoragePrefix+"alice", &a)
		members := map[string]vaultMember{"alice": {Role: "owner", WrappedVaultKey: wk, PublicKey: a.PublicKey, SigningPublicKey: a.SigningPublicKey}}
		return rawReq(b, s, logical.UpdateOperation, "alice", "vaults/"+vid, map[string]interface{}{
			"encrypted_metadata": b64s(meta), "wrapped_vault_key": b64s(wk), "key_history": b64s(hist), "expected_version": 1,
			"signature": sigB64(key, vaultMessage(vid, &vault{Version: 2, Metadata: meta, Members: members, KeyHistory: sigHist}, "alice")),
		})
	}
	// 簽章涵蓋的 key_history 與送出的不同（有人換掉歷史）：拒絕
	if _, err := send(dec(t, b64(49, 1))); err == nil {
		t.Fatal("a swapped key history was accepted")
	}
	// 沒有換包裝金鑰、只換歷史也要簽對
	if resp, err := send(hist); err != nil || resp.IsError() {
		t.Fatalf("valid vault key rotation rejected: %v %v", resp, err)
	}
	r := okReq(t, b, s, logical.ReadOperation, "alice", "vaults/"+vid, nil)
	if r.Data["key_history"] != b64s(hist) || r.Data["wrapped_vault_key"] != b64s(wk) || r.Data["version"] != 2 {
		t.Fatalf("not stored: %v", r.Data)
	}
}
