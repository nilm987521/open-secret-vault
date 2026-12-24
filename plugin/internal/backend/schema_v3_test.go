package backend

import (
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// schema v3：名單裡的每位成員帶著兩把公鑰（由外掛從已註冊的 Account 填入），並且在簽章內。
func TestVaultMembersCarryTheirPublicKeys(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	var a account
	getJSON(t.Context(), s, accountStoragePrefix+"alice", &a)

	r := okReq(t, b, s, logical.ReadOperation, "alice", "vaults/"+vid, nil)
	ms := r.Data["members"].([]interface{})
	m := ms[0].(map[string]interface{})
	if m["public_key"] != base64.StdEncoding.EncodeToString(a.PublicKey) || m["signing_public_key"] != base64.StdEncoding.EncodeToString(a.SigningPublicKey) {
		t.Fatalf("member keys missing or wrong: %v", m)
	}
	if r.Data["rotation_pending"] != false || len(r.Data["former_members"].([]interface{})) != 0 {
		t.Fatalf("a new vault has no former members and no pending rotation: %v", r.Data)
	}
}

// 簽章涵蓋 rotation_pending 與 former_members：只換這兩個欄位簽章就不同。
func TestVaultMessageCoversRotationPendingAndFormerMembers(t *testing.T) {
	base := &vault{Version: 3, Metadata: []byte("m"), Members: map[string]vaultMember{"a": {Role: "owner"}}}
	m0 := vaultMessage(vid, base, "a")
	pending := *base
	pending.RotationPending = true
	if string(m0) == string(vaultMessage(vid, &pending, "a")) {
		t.Fatal("rotation_pending is not signed")
	}
	former := *base
	former.FormerMembers = []formerMember{{Entity: "b", Role: "writer", SigningPublicKey: []byte{1}, RemovedAt: 2}}
	if string(m0) == string(vaultMessage(vid, &former, "a")) {
		t.Fatal("former_members is not signed")
	}
}

// 每個 Item 版本都要帶 vault_version，並且記錄下來、回傳，且在簽章內。
func TestItemVersionRecordsTheVaultVersionItWasSignedUnder(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	path := "vaults/" + vid + "/items/" + iid
	zero := base64.StdEncoding.EncodeToString(make([]byte, hashLen))
	key := testSigningKey("alice")

	// 沒帶 vault_version：拒絕
	_, err := rawReq(b, s, logical.UpdateOperation, "alice", path, map[string]interface{}{
		"envelope": b64(50, 3), "prev_hash": zero,
		"signature": sigB64(key, itemMessage(vid, iid, 1, 1, make([]byte, hashLen), dec(t, b64(50, 3)), false, "alice"))})
	wantCode(t, err, http.StatusBadRequest)

	okReq(t, b, s, logical.UpdateOperation, "alice", path, map[string]interface{}{"envelope": b64(50, 3)})
	r := okReq(t, b, s, logical.ReadOperation, "alice", path, nil)
	if r.Data["vault_version"] != 1 {
		t.Fatalf("vault_version not recorded: %v", r.Data)
	}

	// 簽的是 vault_version 2，送出時說是 1：簽章不符
	var head itemHead
	getJSON(t.Context(), s, itemHeadKey(vid, iid), &head)
	_, err = rawReq(b, s, logical.UpdateOperation, "alice", path, map[string]interface{}{
		"envelope": b64(50, 4), "expected_version": 1, "vault_version": 1, "prev_hash": base64.StdEncoding.EncodeToString(head.RecordHash),
		"signature": sigB64(key, itemMessage(vid, iid, 2, 2, head.RecordHash, dec(t, b64(50, 4)), false, "alice"))})
	wantCode(t, err, http.StatusForbidden)
}
