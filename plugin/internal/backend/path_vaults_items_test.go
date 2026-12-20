package backend

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	vid = "00000000000000000000000000000001"
	iid = "000000000000000000000000000000a1"
)

func req(t *testing.T, b logical.Backend, s logical.Storage, op logical.Operation, ent, path string, data map[string]interface{}) (*logical.Response, error) {
	t.Helper()
	autosign(t, b, s, op, ent, path, data)
	return b.HandleRequest(context.Background(), &logical.Request{Operation: op, Path: path, Storage: s, EntityID: ent, Data: data})
}

func code(err error) int {
	var ce logical.HTTPCodedError
	if errors.As(err, &ce) {
		return ce.Code()
	}
	switch {
	case errors.Is(err, logical.ErrPermissionDenied):
		return http.StatusForbidden
	case errors.Is(err, logical.ErrInvalidRequest):
		return http.StatusBadRequest
	}
	return 0
}

func okReq(t *testing.T, b logical.Backend, s logical.Storage, op logical.Operation, ent, path string, data map[string]interface{}) *logical.Response {
	t.Helper()
	resp, err := req(t, b, s, op, ent, path, data)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("%s %s: unexpected %v %v", op, path, resp, err)
	}
	return resp
}

func wantCode(t *testing.T, err error, want int) {
	t.Helper()
	if code(err) != want {
		t.Fatalf("want code %d, got %v (code %d)", want, err, code(err))
	}
}

func newVault(t *testing.T, b logical.Backend, s logical.Storage, ent string) {
	t.Helper()
	okReq(t, b, s, logical.UpdateOperation, ent, "vaults/"+vid, map[string]interface{}{
		"encrypted_metadata": b64(40, 1), "wrapped_vault_key": b64(80, 2),
	})
}

func TestVaultLifecycle(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")

	r := okReq(t, b, s, logical.ReadOperation, "alice", "vaults/"+vid, nil)
	if r.Data["version"] != 1 || r.Data["wrapped_vault_key"] != b64(80, 2) || r.Data["role"] != "owner" {
		t.Fatalf("read: %v", r.Data)
	}
	l := okReq(t, b, s, logical.ListOperation, "alice", "vaults/", nil)
	if keys := keysOf(l); len(keys) != 1 || keys[0] != vid {
		t.Fatalf("list: %v", l.Data)
	}

	// 重複建立、缺 expected_version
	_, err := req(t, b, s, logical.UpdateOperation, "alice", "vaults/"+vid, map[string]interface{}{"encrypted_metadata": b64(40, 9), "wrapped_vault_key": b64(80, 2)})
	wantCode(t, err, http.StatusConflict)

	// 更新 metadata
	r = okReq(t, b, s, logical.UpdateOperation, "alice", "vaults/"+vid, map[string]interface{}{"encrypted_metadata": b64(40, 9), "expected_version": 1})
	if r.Data["version"] != 2 {
		t.Fatalf("version %v", r.Data["version"])
	}
	_, err = req(t, b, s, logical.UpdateOperation, "alice", "vaults/"+vid, map[string]interface{}{"encrypted_metadata": b64(40, 9), "expected_version": 1})
	wantCode(t, err, http.StatusConflict)
}

func TestVaultAccessControl(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")

	_, err := req(t, b, s, logical.ReadOperation, "bob", "vaults/"+vid, nil)
	wantCode(t, err, http.StatusForbidden)
	_, err = req(t, b, s, logical.UpdateOperation, "bob", "vaults/"+vid, map[string]interface{}{"encrypted_metadata": b64(40, 9), "expected_version": 1})
	wantCode(t, err, http.StatusForbidden)
	_, err = req(t, b, s, logical.DeleteOperation, "bob", "vaults/"+vid, map[string]interface{}{"expected_version": 1})
	wantCode(t, err, http.StatusForbidden)
	_, err = req(t, b, s, logical.ReadOperation, "", "vaults/"+vid, nil)
	wantCode(t, err, http.StatusForbidden)

	l := okReq(t, b, s, logical.ListOperation, "bob", "vaults/", nil)
	if len(keysOf(l)) != 0 {
		t.Fatal("bob must see no vaults")
	}
	_, err = req(t, b, s, logical.ReadOperation, "alice", "vaults/00000000000000000000000000000002", nil)
	wantCode(t, err, http.StatusNotFound)
}

func TestVaultDeleteRemovesEverything(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	okReq(t, b, s, logical.UpdateOperation, "alice", "vaults/"+vid+"/items/"+iid, map[string]interface{}{"envelope": b64(100, 5)})

	_, err := req(t, b, s, logical.DeleteOperation, "alice", "vaults/"+vid, nil)
	if err == nil {
		t.Fatal("delete without expected_version must fail")
	}
	okReq(t, b, s, logical.DeleteOperation, "alice", "vaults/"+vid, map[string]interface{}{"expected_version": 1})

	keys, _ := s.List(context.Background(), "")
	for _, k := range keys {
		sub, _ := s.List(context.Background(), k)
		t.Logf("remaining: %s %v", k, sub)
	}
	for _, p := range []string{"vaults/", "memberships/alice/"} {
		ks, _ := s.List(context.Background(), p)
		if len(ks) != 0 {
			t.Fatalf("leftover under %s: %v", p, ks)
		}
	}
	_, err = req(t, b, s, logical.ReadOperation, "alice", "vaults/"+vid, nil)
	wantCode(t, err, http.StatusNotFound)
}

func TestItemVersionsAndConflict(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	p := "vaults/" + vid + "/items/" + iid

	okReq(t, b, s, logical.UpdateOperation, "alice", p, map[string]interface{}{"envelope": b64(100, 1)})
	// 已存在卻沒帶 expected_version
	_, err := req(t, b, s, logical.UpdateOperation, "alice", p, map[string]interface{}{"envelope": b64(100, 2)})
	wantCode(t, err, http.StatusConflict)
	// 兩個裝置都基於 v1 修改：先到者成功，後到者衝突
	okReq(t, b, s, logical.UpdateOperation, "alice", p, map[string]interface{}{"envelope": b64(100, 2), "expected_version": 1})
	_, err = req(t, b, s, logical.UpdateOperation, "alice", p, map[string]interface{}{"envelope": b64(100, 3), "expected_version": 1})
	wantCode(t, err, http.StatusConflict)

	r := okReq(t, b, s, logical.ReadOperation, "alice", p, nil)
	if r.Data["version"] != 2 || r.Data["envelope"] != b64(100, 2) {
		t.Fatalf("latest: %v", r.Data)
	}
	r = okReq(t, b, s, logical.ReadOperation, "alice", p, map[string]interface{}{"version": 1})
	if r.Data["envelope"] != b64(100, 1) {
		t.Fatal("history must be preserved")
	}
	_, err = req(t, b, s, logical.ReadOperation, "alice", p, map[string]interface{}{"version": 3})
	wantCode(t, err, http.StatusNotFound)

	l := okReq(t, b, s, logical.ListOperation, "alice", p+"/versions", nil)
	if got := strings.Join(keysOf(l), ","); got != "1,2" {
		t.Fatalf("versions: %s", got)
	}
}

func TestItemDeleteIsTombstoneAndRestorable(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	p := "vaults/" + vid + "/items/" + iid
	okReq(t, b, s, logical.UpdateOperation, "alice", p, map[string]interface{}{"envelope": b64(100, 1)})

	_, err := req(t, b, s, logical.DeleteOperation, "alice", p, nil)
	if err == nil {
		t.Fatal("delete without expected_version must fail")
	}
	okReq(t, b, s, logical.DeleteOperation, "alice", p, map[string]interface{}{"expected_version": 1})

	_, err = req(t, b, s, logical.ReadOperation, "alice", p, nil)
	wantCode(t, err, http.StatusNotFound)
	l := okReq(t, b, s, logical.ListOperation, "alice", "vaults/"+vid+"/items/", nil)
	if len(keysOf(l)) != 0 {
		t.Fatal("deleted item must not be listed")
	}
	// 歷史仍可讀
	r := okReq(t, b, s, logical.ReadOperation, "alice", p, map[string]interface{}{"version": 1})
	if r.Data["envelope"] != b64(100, 1) {
		t.Fatal("history lost")
	}
	// 還原：以 expected_version=2 寫入新版本
	okReq(t, b, s, logical.UpdateOperation, "alice", p, map[string]interface{}{"envelope": b64(100, 7), "expected_version": 2})
	r = okReq(t, b, s, logical.ReadOperation, "alice", p, nil)
	if r.Data["version"] != 3 {
		t.Fatalf("restore: %v", r.Data)
	}
}

func TestItemAccessAndValidation(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	p := "vaults/" + vid + "/items/" + iid
	okReq(t, b, s, logical.UpdateOperation, "alice", p, map[string]interface{}{"envelope": b64(100, 1)})

	for _, op := range []logical.Operation{logical.ReadOperation, logical.UpdateOperation, logical.DeleteOperation} {
		_, err := req(t, b, s, op, "bob", p, map[string]interface{}{"envelope": b64(10, 1), "expected_version": 1})
		wantCode(t, err, http.StatusForbidden)
	}
	_, err := req(t, b, s, logical.ListOperation, "bob", "vaults/"+vid+"/items/", nil)
	wantCode(t, err, http.StatusForbidden)

	// 不存在的 Vault、帶 expected_version 的新增、空 envelope、過大 envelope
	_, err = req(t, b, s, logical.UpdateOperation, "alice", "vaults/00000000000000000000000000000002/items/"+iid, map[string]interface{}{"envelope": b64(10, 1)})
	wantCode(t, err, http.StatusNotFound)
	_, err = req(t, b, s, logical.UpdateOperation, "alice", "vaults/"+vid+"/items/000000000000000000000000000000b2", map[string]interface{}{"envelope": b64(10, 1), "expected_version": 1})
	wantCode(t, err, http.StatusNotFound)
	_, err = req(t, b, s, logical.UpdateOperation, "alice", "vaults/"+vid+"/items/000000000000000000000000000000b3", map[string]interface{}{})
	wantCode(t, err, http.StatusBadRequest)
	_, err = req(t, b, s, logical.UpdateOperation, "alice", "vaults/"+vid+"/items/000000000000000000000000000000b3", map[string]interface{}{"envelope": b64(maxEnvelopeLen+1, 1)})
	wantCode(t, err, http.StatusBadRequest)
	// 失敗的寫入不能留下任何東西
	if ks, _ := s.List(context.Background(), "vaults/"+vid+"/items/000000000000000000000000000000b3/"); len(ks) != 0 {
		t.Fatalf("failed write left data: %v", ks)
	}
}

func TestInvalidIDsDoNotRoute(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	for _, p := range []string{"vaults/../x", "vaults/ABC", "vaults/" + vid + "/items/short", "vaults/" + vid + "x"} {
		_, err := req(t, b, s, logical.ReadOperation, "alice", p, nil)
		if err == nil || !errors.Is(err, logical.ErrUnsupportedPath) {
			t.Fatalf("%s should be unsupported, got %v", p, err)
		}
	}
}

func TestConcurrentWritersExactlyOneWins(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	p := "vaults/" + vid + "/items/" + iid
	okReq(t, b, s, logical.UpdateOperation, "alice", p, map[string]interface{}{"envelope": b64(100, 1)})

	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, conflicts := 0, 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := req(t, b, s, logical.UpdateOperation, "alice", p, map[string]interface{}{"envelope": b64(100, byte(i)), "expected_version": 1})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case code(err) == http.StatusConflict:
				conflicts++
			}
		}(i)
	}
	wg.Wait()
	if ok != 1 || conflicts != 19 {
		t.Fatalf("ok=%d conflicts=%d", ok, conflicts)
	}
}

// keysOf 取出 LIST 回應的 keys；空清單時回應可能沒有 keys 欄位。
func keysOf(r *logical.Response) []string {
	if r == nil || r.Data["keys"] == nil {
		return nil
	}
	return r.Data["keys"].([]string)
}
