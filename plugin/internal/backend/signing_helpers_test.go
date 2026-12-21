package backend

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"reflect"
	"regexp"
	"sync"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// 測試用的簽章金鑰：每個 entity 一把，由名稱決定，方便重現。
func testSigningKey(ent string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("osv-test-signing-key/" + ent))
	return ed25519.NewKeyFromSeed(seed[:])
}

func sigB64(k ed25519.PrivateKey, msg []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(k, msg))
}

func dec(t *testing.T, v interface{}) []byte {
	t.Helper()
	s, _ := v.(string)
	b, _ := base64.StdEncoding.DecodeString(s) // 輸入刻意無效的測試會在簽章檢查之前就被拒絕
	return b
}

func intOf(v interface{}) int {
	n, _ := v.(int)
	return n
}

// autoSigned 記錄「這份 data 上一次 autosign 產生的簽章」，以 map 本身為鍵。
var autoSigned sync.Map

// rawReq 不經 autosign，用來構造沒有簽章或簽章錯誤的請求。
func rawReq(b logical.Backend, s logical.Storage, op logical.Operation, ent, path string, data map[string]interface{}) (*logical.Response, error) {
	return b.HandleRequest(context.Background(), &logical.Request{Operation: op, Path: path, Storage: s, EntityID: ent, Data: data})
}

var (
	vaultPathRe = regexp.MustCompile(`^vaults/([0-9a-f]{32})$`)
	itemPathRe  = regexp.MustCompile(`^vaults/([0-9a-f]{32})/items/([0-9a-f]{32})$`)
)

// autosign 為寫入請求補上簽章，讓既有測試維持原本的寫法。已帶 signature 的請求不會被改動，
// 攻擊情境的測試因此可以自行構造錯誤的簽章。
// 必要時先替 entity 註冊 Account（簽章金鑰是寫入 Vault 與 Item 的前提）。
func autosign(t *testing.T, b logical.Backend, s logical.Storage, op logical.Operation, ent, path string, data map[string]interface{}) {
	t.Helper()
	if data == nil || ent == "" {
		return
	}
	// 自己帶了簽章的請求（攻擊情境）不改動；上一次 autosign 產生的簽章則重新計算，
	// 因為同一份 data 可能在狀態改變後被重送。
	id := reflect.ValueOf(data).Pointer()
	if sig, ok := data["signature"].(string); ok {
		if last, mine := autoSigned.Load(id); !mine || last != sig {
			return
		}
		delete(data, "signature")
		delete(data, "prev_hash")
		delete(data, "vault_version")
	}
	defer func() {
		if sig, ok := data["signature"].(string); ok {
			autoSigned.Store(id, sig)
		}
	}()
	ctx := context.Background()
	key := testSigningKey(ent)
	pub := key.Public().(ed25519.PublicKey)

	if path == "accounts/me" {
		if op != logical.UpdateOperation {
			return
		}
		if data["signing_public_key"] == nil {
			data["signing_public_key"] = base64.StdEncoding.EncodeToString(pub)
		}
		a := &account{
			SchemaVersion: intOf(data["schema_version"]), Version: 1,
			PublicKey: dec(t, data["public_key"]), SigningPublicKey: dec(t, data["signing_public_key"]),
			EncryptedPrivKey: dec(t, data["encrypted_private_key"]), RecoveryPrivKey: dec(t, data["recovery_wrapped_private_key"]),
			KDFSalt: dec(t, data["kdf_salt"]), KDFMemoryKiB: intOf(data["kdf_memory_kib"]),
			KDFIterations: intOf(data["kdf_iterations"]), KDFParallelism: intOf(data["kdf_parallelism"]),
		}
		if exp, ok := data["expected_version"]; ok {
			a.Version = intOf(exp) + 1
		}
		data["signature"] = sigB64(key, accountMessage(a))
		return
	}

	// 其他路徑都需要已註冊的 Account
	if e, _ := s.Get(ctx, accountStoragePrefix+ent); e == nil {
		acct := validAccount()
		acct["signing_public_key"] = base64.StdEncoding.EncodeToString(pub)
		acct["public_key"] = b64(32, 7)
		autosign(t, b, s, logical.UpdateOperation, ent, "accounts/me", acct)
		if _, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.UpdateOperation, Path: "accounts/me", Storage: s, EntityID: ent, Data: acct}); err != nil {
			t.Fatalf("auto-register %s: %v", ent, err)
		}
	}

	if m := vaultPathRe.FindStringSubmatch(path); m != nil {
		id := m[1]
		var v vault
		exists, _ := getJSON(ctx, s, vaultKey(id), &v)
		switch op {
		case logical.DeleteOperation:
			if data["expected_version"] != nil {
				data["signature"] = sigB64(key, vaultDeleteMessage(id, intOf(data["expected_version"]), ent))
			}
		case logical.UpdateOperation:
			if data["encrypted_metadata"] == nil {
				return
			}
			meta := dec(t, data["encrypted_metadata"])
			if !exists {
				var a account
				getJSON(ctx, s, accountStoragePrefix+ent, &a)
				members := map[string]vaultMember{ent: {Role: "owner", WrappedVaultKey: dec(t, data["wrapped_vault_key"]), PublicKey: a.PublicKey, SigningPublicKey: a.SigningPublicKey}}
				data["signature"] = sigB64(key, vaultMessage(id, &vault{Version: 1, Metadata: meta, Members: members}, ent))
			} else {
				next := v
				next.Version, next.Metadata = intOf(data["expected_version"])+1, meta
				data["signature"] = sigB64(key, vaultMessage(id, &next, ent))
			}
		}
		return
	}

	if m := itemPathRe.FindStringSubmatch(path); m != nil {
		vID, iID := m[1], m[2]
		var head itemHead
		exists, _ := getJSON(ctx, s, itemHeadKey(vID, iID), &head)
		prev := make([]byte, hashLen)
		version := 1
		if exists {
			prev, version = head.RecordHash, head.Version+1
		}
		if data["prev_hash"] == nil {
			data["prev_hash"] = base64.StdEncoding.EncodeToString(prev)
		}
		var vv vault
		getJSON(ctx, s, vaultKey(vID), &vv)
		if data["vault_version"] == nil {
			data["vault_version"] = vv.Version
		}
		switch op {
		case logical.UpdateOperation:
			if data["envelope"] == nil {
				return
			}
			data["signature"] = sigB64(key, itemMessage(vID, iID, version, intOf(data["vault_version"]), dec(t, data["prev_hash"]), dec(t, data["envelope"]), false, ent))
		case logical.DeleteOperation:
			data["signature"] = sigB64(key, itemMessage(vID, iID, version, intOf(data["vault_version"]), dec(t, data["prev_hash"]), nil, true, ent))
		}
	}
}
