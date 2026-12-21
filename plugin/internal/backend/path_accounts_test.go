package backend

import (
	"context"
	"encoding/base64"
	"strings"
	"sync"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func b64(n int, fill byte) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = fill
	}
	return base64.StdEncoding.EncodeToString(b)
}

func validAccount() map[string]interface{} {
	return map[string]interface{}{
		"schema_version":               accountSchemaVersion,
		"public_key":                   b64(32, 1),
		"encrypted_private_key":        b64(72, 2),
		"recovery_wrapped_private_key": b64(72, 3),
		"kdf_salt":                     b64(16, 4),
		"kdf_memory_kib":               65536,
		"kdf_iterations":               3,
		"kdf_parallelism":              4,
	}
}

func do(t *testing.T, b logical.Backend, s logical.Storage, op logical.Operation, entity string, data map[string]interface{}) (*logical.Response, error) {
	t.Helper()
	autosign(t, b, s, op, entity, "accounts/me", data)
	return b.HandleRequest(context.Background(), &logical.Request{
		Operation: op, Path: "accounts/me", Storage: s, EntityID: entity, Data: data,
	})
}

func TestAccountLifecycle(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}

	// 尚未註冊
	if resp, err := do(t, b, s, logical.ReadOperation, "alice", nil); err != nil || resp != nil {
		t.Fatalf("expected nil response, got %v %v", resp, err)
	}

	resp, err := do(t, b, s, logical.UpdateOperation, "alice", validAccount())
	if err != nil || resp.IsError() {
		t.Fatalf("create: %v %v", resp, err)
	}
	if resp.Data["version"] != 1 {
		t.Fatalf("version=%v", resp.Data["version"])
	}

	resp, _ = do(t, b, s, logical.ReadOperation, "alice", nil)
	if resp.Data["public_key"] != b64(32, 1) || resp.Data["kdf_iterations"] != 3 {
		t.Fatalf("read mismatch: %v", resp.Data)
	}

	// 更新：沒帶 expected_version、版本不符都被拒絕
	up := validAccount()
	up["encrypted_private_key"] = b64(72, 9)
	if _, err := do(t, b, s, logical.UpdateOperation, "alice", up); err == nil {
		t.Fatal("update without expected_version must fail")
	}
	up["expected_version"] = 5
	if _, err := do(t, b, s, logical.UpdateOperation, "alice", up); err == nil {
		t.Fatal("stale expected_version must fail")
	}
	up["expected_version"] = 1
	resp, err = do(t, b, s, logical.UpdateOperation, "alice", up)
	if err != nil || resp.Data["version"] != 2 {
		t.Fatalf("update: %v %v", resp, err)
	}
	resp, _ = do(t, b, s, logical.ReadOperation, "alice", nil)
	if resp.Data["encrypted_private_key"] != b64(72, 9) {
		t.Fatal("update not persisted")
	}
}

func TestAccountIsolationBetweenIdentities(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	if _, err := do(t, b, s, logical.UpdateOperation, "alice", validAccount()); err != nil {
		t.Fatal(err)
	}
	if resp, err := do(t, b, s, logical.ReadOperation, "bob", nil); err != nil || resp != nil {
		t.Fatalf("bob must not see alice's account: %v %v", resp, err)
	}
	// bob 無法用 update 改到 alice 的資料
	up := validAccount()
	up["expected_version"] = 1
	if _, err := do(t, b, s, logical.UpdateOperation, "bob", up); err == nil {
		t.Fatal("bob update must fail")
	}
}

func TestAccountRequiresEntity(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	for _, op := range []logical.Operation{logical.ReadOperation, logical.UpdateOperation} {
		if _, err := do(t, b, s, op, "", validAccount()); err != logical.ErrPermissionDenied {
			t.Fatalf("%s without entity: %v", op, err)
		}
	}
}

func TestAccountDoubleRegisterRejected(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	if _, err := do(t, b, s, logical.UpdateOperation, "alice", validAccount()); err != nil {
		t.Fatal(err)
	}
	other := validAccount()
	other["public_key"] = b64(32, 7)
	if _, err := do(t, b, s, logical.UpdateOperation, "alice", other); err == nil {
		t.Fatal("re-register without expected_version must fail")
	}
	resp, _ := do(t, b, s, logical.ReadOperation, "alice", nil)
	if resp.Data["public_key"] != b64(32, 1) {
		t.Fatal("original account must be untouched")
	}
	// 尚未註冊就帶 expected_version 也要拒絕
	o := validAccount()
	o["expected_version"] = 1
	if _, err := do(t, b, s, logical.UpdateOperation, "carol", o); err == nil {
		t.Fatal("expected_version on first registration must fail")
	}
}

func TestAccountValidation(t *testing.T) {
	cases := map[string]func(m map[string]interface{}){
		"missing public_key": func(m map[string]interface{}) { delete(m, "public_key") },
		"short public_key":   func(m map[string]interface{}) { m["public_key"] = b64(31, 1) },
		"not base64":         func(m map[string]interface{}) { m["kdf_salt"] = "%%%" },
		"bad salt length":    func(m map[string]interface{}) { m["kdf_salt"] = b64(8, 1) },
		"oversized blob":     func(m map[string]interface{}) { m["encrypted_private_key"] = b64(maxBlobLen+1, 1) },
		"zero iterations":    func(m map[string]interface{}) { m["kdf_iterations"] = 0 },
		"huge memory":        func(m map[string]interface{}) { m["kdf_memory_kib"] = maxKDFMemoryKiB + 1 },
		"memory below 8*p":   func(m map[string]interface{}) { m["kdf_memory_kib"] = 8; m["kdf_parallelism"] = 4 },
		"old schema_version": func(m map[string]interface{}) { m["schema_version"] = 1 },
		"v2 schema_version":  func(m map[string]interface{}) { m["schema_version"] = 2 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			b, s := testBackend(t), &logical.InmemStorage{}
			m := validAccount()
			mutate(m)
			if _, err := do(t, b, s, logical.UpdateOperation, "alice", m); err == nil {
				t.Fatal("expected error")
			}
			if resp, _ := do(t, b, s, logical.ReadOperation, "alice", nil); resp != nil {
				t.Fatal("invalid input must not be stored")
			}
		})
	}
}

func TestAccountStoresNoPlaintextFields(t *testing.T) {
	// 儲存的 JSON 只應包含 Envelope 欄位；確認沒有任何名為 password 或 secret 的欄位。
	b, s := testBackend(t), &logical.InmemStorage{}
	do(t, b, s, logical.UpdateOperation, "alice", validAccount())
	e, _ := s.Get(context.Background(), accountStoragePrefix+"alice")
	for _, bad := range []string{"password", "secret_key", "master"} {
		if strings.Contains(strings.ToLower(string(e.Value)), bad) {
			t.Fatalf("stored account contains %q", bad)
		}
	}
}

// F7：同一個身分的並行寫入必須序列化；否則多個請求會同時通過 expected_version 檢查。
func TestAccountConcurrentWritersExactlyOneWins(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}

	// 首次註冊：20 個並行請求，只有一個能成功
	run := func(mk func(i int) map[string]interface{}) (ok int) {
		var wg sync.WaitGroup
		var mu sync.Mutex
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				resp, err := do(t, b, s, logical.UpdateOperation, "alice", mk(i))
				if err == nil && (resp == nil || !resp.IsError()) {
					mu.Lock()
					ok++
					mu.Unlock()
				}
			}(i)
		}
		wg.Wait()
		return ok
	}
	if ok := run(func(i int) map[string]interface{} {
		m := validAccount()
		m["public_key"] = b64(32, byte(i))
		return m
	}); ok != 1 {
		t.Fatalf("first registration: %d writers succeeded, want 1", ok)
	}

	// 更新：全部帶 expected_version=1，只有一個能成功，版本只前進一步
	if ok := run(func(i int) map[string]interface{} {
		m := validAccount()
		m["encrypted_private_key"] = b64(72, byte(i))
		m["expected_version"] = 1
		return m
	}); ok != 1 {
		t.Fatalf("update: %d writers succeeded, want 1", ok)
	}
	resp, _ := do(t, b, s, logical.ReadOperation, "alice", nil)
	if resp.Data["version"] != 2 {
		t.Fatalf("version=%v, want 2", resp.Data["version"])
	}
}
