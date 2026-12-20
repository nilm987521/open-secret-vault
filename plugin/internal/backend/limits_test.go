package backend

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func tooLarge(t *testing.T, err error) {
	t.Helper()
	wantCode(t, err, http.StatusRequestEntityTooLarge)
}

func TestVaultCountPerAccountIsLimited(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	mk := func(ent string, n int) error {
		_, err := req(t, b, s, logical.UpdateOperation, ent, fmt.Sprintf("vaults/%032x", n), map[string]interface{}{
			"encrypted_metadata": b64(40, 1), "wrapped_vault_key": b64(80, 2),
		})
		return err
	}
	for i := 1; i <= maxVaultsPerEntity; i++ {
		if err := mk("alice", i); err != nil {
			t.Fatalf("vault %d: %v", i, err)
		}
	}
	tooLarge(t, mk("alice", maxVaultsPerEntity+1))
	if err := mk("bob", 5000); err != nil {
		t.Fatalf("the limit is per account: %v", err)
	}
}

func TestItemAndVersionLimits(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	put := func(n int) error {
		_, err := req(t, b, s, logical.UpdateOperation, "alice", fmt.Sprintf("vaults/%s/items/%032x", vid, n), map[string]interface{}{"envelope": b64(8, 1)})
		return err
	}
	for i := 1; i <= maxItemsPerVault; i++ {
		if err := put(i); err != nil {
			t.Fatalf("item %d: %v", i, err)
		}
	}
	tooLarge(t, put(maxItemsPerVault+1))
	// 已存在的 Item 仍可更新（不計入新增）
	p := fmt.Sprintf("vaults/%s/items/%032x", vid, 1)
	okReq(t, b, s, logical.UpdateOperation, "alice", p, map[string]interface{}{"envelope": b64(8, 2), "expected_version": 1})

	// 單一 Item 的版本數
	b2, s2 := testBackend(t), &logical.InmemStorage{}
	newVault(t, b2, s2, "alice")
	p = "vaults/" + vid + "/items/" + iid
	okReq(t, b2, s2, logical.UpdateOperation, "alice", p, map[string]interface{}{"envelope": b64(8, 1)})
	for v := 1; v < maxVersionsPerItem; v++ {
		okReq(t, b2, s2, logical.UpdateOperation, "alice", p, map[string]interface{}{"envelope": b64(8, 1), "expected_version": v})
	}
	_, err := req(t, b2, s2, logical.UpdateOperation, "alice", p, map[string]interface{}{"envelope": b64(8, 1), "expected_version": maxVersionsPerItem})
	tooLarge(t, err)
	// 刪除（tombstone）也是一個版本，同樣受限；上限只擋新增，不影響讀取
	okReq(t, b2, s2, logical.ReadOperation, "alice", p, nil)
}

func TestVaultByteLimitAndDeleteResetsIt(t *testing.T) {
	old := maxBytesPerVault
	maxBytesPerVault = 1000
	defer func() { maxBytesPerVault = old }()
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	item := func(n int) string { return fmt.Sprintf("vaults/%s/items/%032x", vid, n) }
	okReq(t, b, s, logical.UpdateOperation, "alice", item(1), map[string]interface{}{"envelope": b64(600, 1)})
	_, err := req(t, b, s, logical.UpdateOperation, "alice", item(2), map[string]interface{}{"envelope": b64(600, 2)})
	tooLarge(t, err)
	okReq(t, b, s, logical.UpdateOperation, "alice", item(2), map[string]interface{}{"envelope": b64(400, 2)})

	// 刪除 Vault 之後用量跟著清掉
	v := okReq(t, b, s, logical.ReadOperation, "alice", "vaults/"+vid, nil)
	okReq(t, b, s, logical.DeleteOperation, "alice", "vaults/"+vid, map[string]interface{}{"expected_version": intOf(v.Data["version"])})
	newVault(t, b, s, "alice")
	okReq(t, b, s, logical.UpdateOperation, "alice", item(1), map[string]interface{}{"envelope": b64(900, 1)})
}
