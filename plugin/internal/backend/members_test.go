package backend

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// ---- 測試輔助 ----

// register 為 entity 註冊 Account（已註冊則略過），回傳儲存的 Account。
func register(t *testing.T, b logical.Backend, s logical.Storage, ent string) *account {
	t.Helper()
	var a account
	if ok, _ := getJSON(t.Context(), s, accountStoragePrefix+ent, &a); !ok {
		okReq(t, b, s, logical.UpdateOperation, ent, "accounts/me", validAccount())
		getJSON(t.Context(), s, accountStoragePrefix+ent, &a)
	}
	return &a
}

type spec struct {
	ent, role string
	wk        byte // 包裝金鑰的填充值，預設 9
}

func loadVault(t *testing.T, s logical.Storage, id string) *vault {
	t.Helper()
	var v vault
	if ok, err := getJSON(t.Context(), s, vaultKey(id), &v); err != nil || !ok {
		t.Fatalf("vault %s: %v %v", id, ok, err)
	}
	return &v
}

func memberOf(t *testing.T, b logical.Backend, s logical.Storage, sp spec) vaultMember {
	a := register(t, b, s, sp.ent)
	fill := sp.wk
	if fill == 0 {
		fill = 9
	}
	return vaultMember{Role: sp.role, WrappedVaultKey: dec(t, b64(60, fill)), PublicKey: a.PublicKey, SigningPublicKey: a.SigningPublicKey}
}

func membersJSON(ms map[string]vaultMember) []interface{} {
	out := []interface{}{}
	for ent, m := range ms {
		out = append(out, map[string]interface{}{
			"entity": ent, "role": m.Role, "wrapped_vault_key": b64s(m.WrappedVaultKey),
			"public_key": b64s(m.PublicKey), "signing_public_key": b64s(m.SigningPublicKey),
		})
	}
	return out
}

func formerJSON(fs []formerMember) []interface{} {
	out := []interface{}{}
	for _, f := range fs {
		out = append(out, map[string]interface{}{
			"entity": f.Entity, "role": f.Role, "signing_public_key": b64s(f.SigningPublicKey), "removed_at": f.RemovedAt,
		})
	}
	return out
}

// update 以 signer 的身分送出「新名單」，簽章涵蓋 next。
func update(t *testing.T, b logical.Backend, s logical.Storage, id, signer string, ms map[string]vaultMember, former []formerMember) (*logical.Response, error) {
	t.Helper()
	cur := loadVault(t, s, id)
	next := *cur
	next.Version++
	next.Members, next.FormerMembers = ms, former
	body := map[string]interface{}{
		"encrypted_metadata": b64s(cur.Metadata), "expected_version": cur.Version,
		"members": membersJSON(ms), "former_members": formerJSON(former),
	}
	if len(ms) < len(cur.Members) { // 移除成員時，誠實的客戶端會同時標記尚未輪替
		next.RotationPending = true
		body["rotation_pending"] = true
	}
	body["signature"] = sigB64(testSigningKey(signer), vaultMessage(id, &next, signer))
	return req(t, b, s, logical.UpdateOperation, signer, "vaults/"+id, body)
}

// roster 用 owner 現有的名單加上 extra。
func roster(t *testing.T, b logical.Backend, s logical.Storage, id string, extra ...spec) map[string]vaultMember {
	t.Helper()
	ms := map[string]vaultMember{}
	for k, v := range loadVault(t, s, id).Members {
		ms[k] = v
	}
	for _, sp := range extra {
		ms[sp.ent] = memberOf(t, b, s, sp)
	}
	return ms
}

func listVaults(t *testing.T, b logical.Backend, s logical.Storage, ent string) []string {
	t.Helper()
	r := okReq(t, b, s, logical.ListOperation, ent, "vaults", nil)
	keys, _ := r.Data["keys"].([]string)
	return keys
}

func withTeam(t *testing.T) (logical.Backend, logical.Storage) {
	t.Helper()
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	okReq2 := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := update(t, b, s, vid, "alice", roster(t, b, s, vid, spec{"bob", roleWriter, 0}, spec{"carol", roleReader, 0}), nil)
	okReq2(err)
	return b, s
}

// ---- 名單變更 ----

func TestOwnerAddsMembersAndTheIndexFollows(t *testing.T) {
	b, s := withTeam(t)
	v := loadVault(t, s, vid)
	if v.Version != 2 || len(v.Members) != 3 || v.Members["bob"].Role != roleWriter || v.Members["carol"].Role != roleReader {
		t.Fatalf("unexpected vault: %+v", v)
	}
	for _, ent := range []string{"bob", "carol"} {
		if got := listVaults(t, b, s, ent); len(got) != 1 || got[0] != vid {
			t.Fatalf("%s should see the vault in the list, got %v", ent, got)
		}
		r := okReq(t, b, s, logical.ReadOperation, ent, "vaults/"+vid, nil)
		if r.Data["wrapped_vault_key"] != b64(60, 9) || r.Data["role"] != v.Members[ent].Role {
			t.Fatalf("%s reads the wrong entry: %v", ent, r.Data)
		}
	}
	// 其他人仍然讀不到
	register(t, b, s, "mallory")
	_, err := req(t, b, s, logical.ReadOperation, "mallory", "vaults/"+vid, nil)
	wantCode(t, err, http.StatusForbidden)
}

func TestOnlyTheOwnerChangesTheMemberList(t *testing.T) {
	b, s := withTeam(t)
	for _, who := range []string{"bob", "carol"} { // writer 與 reader
		ms := roster(t, b, s, vid)
		bm := ms[who]
		bm.Role = roleOwner
		ms[who] = bm
		_, err := update(t, b, s, vid, who, ms, nil)
		wantCode(t, err, http.StatusForbidden)
	}
	if loadVault(t, s, vid).Version != 2 {
		t.Fatal("the vault changed")
	}
}

func TestMemberListRules(t *testing.T) {
	b, s := withTeam(t)
	register(t, b, s, "dave")
	bad := map[string]func(ms map[string]vaultMember){
		"a second owner": func(ms map[string]vaultMember) {
			m := ms["bob"]
			m.Role = roleOwner
			ms["bob"] = m
		},
		"the owner removed": func(ms map[string]vaultMember) { delete(ms, "alice") },
		"the owner demoted": func(ms map[string]vaultMember) {
			m := ms["alice"]
			m.Role = roleWriter
			ms["alice"] = m
		},
		"an unknown role": func(ms map[string]vaultMember) {
			m := ms["bob"]
			m.Role = "admin"
			ms["bob"] = m
		},
		"an unregistered member": func(ms map[string]vaultMember) {
			m := ms["bob"]
			ms["nobody"] = m
		},
		"someone else's keys under a member's name": func(ms map[string]vaultMember) {
			m := memberOf(t, b, s, spec{"dave", roleReader, 0})
			m.PublicKey = ms["bob"].PublicKey
			m.SigningPublicKey = ms["bob"].SigningPublicKey
			ms["dave"] = m
		},
		"a wrong public key": func(ms map[string]vaultMember) {
			m := memberOf(t, b, s, spec{"dave", roleReader, 0})
			m.PublicKey = dec(t, b64(32, 99))
			ms["dave"] = m
		},
		"a wrong signing key": func(ms map[string]vaultMember) {
			m := memberOf(t, b, s, spec{"dave", roleReader, 0})
			m.SigningPublicKey = dec(t, b64(32, 98))
			ms["dave"] = m
		},
	}
	for name, mutate := range bad {
		t.Run(name, func(t *testing.T) {
			ms := roster(t, b, s, vid)
			mutate(ms)
			// 簽章是對的、只有名單不合法：必須因為名單被拒絕
			_, err := update(t, b, s, vid, "alice", ms, nil)
			wantCode(t, err, http.StatusBadRequest)
			if v := loadVault(t, s, vid); v.Version != 2 || len(v.Members) != 3 {
				t.Fatalf("a bad list was stored: %+v", v)
			}
		})
	}
	// 重複的 entity
	cur := loadVault(t, s, vid)
	dup := membersJSON(roster(t, b, s, vid))
	dup = append(dup, dup[0])
	_, err := rawReq(b, s, logical.UpdateOperation, "alice", "vaults/"+vid, map[string]interface{}{
		"encrypted_metadata": b64s(cur.Metadata), "expected_version": cur.Version, "members": dup,
		"signature": sigB64(testSigningKey("alice"), vaultMessage(vid, cur, "alice"))})
	wantCode(t, err, http.StatusBadRequest)

	// 簽章不是對送出的名單簽的
	ms := roster(t, b, s, vid, spec{"dave", roleReader, 0})
	next := *cur
	next.Version++
	next.Members = roster(t, b, s, vid)
	_, err = rawReq(b, s, logical.UpdateOperation, "alice", "vaults/"+vid, map[string]interface{}{
		"encrypted_metadata": b64s(cur.Metadata), "expected_version": cur.Version, "members": membersJSON(ms), "former_members": formerJSON(nil),
		"signature": sigB64(testSigningKey("alice"), vaultMessage(vid, &next, "alice"))})
	wantCode(t, err, http.StatusForbidden)

	// 過期的 expected_version
	_, err = rawReq(b, s, logical.UpdateOperation, "alice", "vaults/"+vid, map[string]interface{}{
		"encrypted_metadata": b64s(cur.Metadata), "expected_version": 1, "members": membersJSON(ms),
		"signature": sigB64(testSigningKey("alice"), vaultMessage(vid, &next, "alice"))})
	wantCode(t, err, http.StatusConflict)
}

func TestMembersAreCappedPerVault(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	specs := []spec{}
	for i := 1; i < maxMembersPerVault; i++ { // alice 加上 19 位 = 20
		specs = append(specs, spec{fmt.Sprintf("u%02d", i), roleReader, 0})
	}
	if _, err := update(t, b, s, vid, "alice", roster(t, b, s, vid, specs...), nil); err != nil {
		t.Fatalf("%d members should be allowed: %v", maxMembersPerVault, err)
	}
	more := append(specs, spec{"u99", roleReader, 0})
	_, err := update(t, b, s, vid, "alice", roster(t, b, s, vid, more...), nil)
	tooLarge(t, err)
}

func TestJoinedAndOwnedVaultsAreCountedSeparately(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	register(t, b, s, "bob")
	mk := func(owner string, n int) error {
		id := fmt.Sprintf("%032x", n)
		if _, err := req(t, b, s, logical.UpdateOperation, owner, "vaults/"+id, map[string]interface{}{
			"encrypted_metadata": b64(40, 1), "wrapped_vault_key": b64(80, 2)}); err != nil {
			return err
		}
		_, err := update(t, b, s, id, owner, roster(t, b, s, id, spec{"bob", roleReader, 0}), nil)
		return err
	}
	for i := 1; i <= maxJoinedPerEntity; i++ {
		if err := mk("alice", i); err != nil {
			t.Fatalf("vault %d: %v", i, err)
		}
	}
	// 第 101 個被邀請的 Vault（由另一位 owner 建立，所以不是 alice 的建立上限）
	tooLarge(t, mk("carol", 5000))
	// bob 加入了 100 個，但自己建立 Vault 的額度不受影響
	if _, err := req(t, b, s, logical.UpdateOperation, "bob", "vaults/"+fmt.Sprintf("%032x", 6000), map[string]interface{}{
		"encrypted_metadata": b64(40, 1), "wrapped_vault_key": b64(80, 2)}); err != nil {
		t.Fatalf("joining vaults must not use up the allowance for creating them: %v", err)
	}
}

func TestRemovingAMemberMustBeRecorded(t *testing.T) {
	b, s := withTeam(t)
	bob := loadVault(t, s, vid).Members["bob"]
	without := func() map[string]vaultMember {
		ms := roster(t, b, s, vid)
		delete(ms, "bob")
		return ms
	}
	good := formerMember{Entity: "bob", Role: roleWriter, SigningPublicKey: bob.SigningPublicKey, RemovedAt: 3}
	tweak := func(f func(*formerMember)) []formerMember {
		g := good
		f(&g)
		return []formerMember{g}
	}
	cases := map[string][]formerMember{
		"not recorded":          nil,
		"wrong removed_at":      tweak(func(f *formerMember) { f.RemovedAt = 2 }),
		"wrong role":            tweak(func(f *formerMember) { f.Role = roleReader }),
		"wrong signing key":     tweak(func(f *formerMember) { f.SigningPublicKey = dec(t, b64(32, 5)) }),
		"someone who stayed":    {{Entity: "carol", Role: roleReader, SigningPublicKey: bob.SigningPublicKey, RemovedAt: 3}},
		"a stranger":            {good, {Entity: "zed", Role: roleReader, SigningPublicKey: bob.SigningPublicKey, RemovedAt: 3}},
		"recorded twice":        {good, good},
		"recorded but not gone": nil, // 下面另外處理
	}
	delete(cases, "recorded but not gone")
	for name, former := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := update(t, b, s, vid, "alice", without(), former)
			wantCode(t, err, http.StatusBadRequest)
		})
	}
	// 沒移除人卻多記一筆
	_, err := update(t, b, s, vid, "alice", roster(t, b, s, vid), []formerMember{good})
	wantCode(t, err, http.StatusBadRequest)

	// 正確的移除
	if _, err := update(t, b, s, vid, "alice", without(), []formerMember{good}); err != nil {
		t.Fatalf("a correct removal was rejected: %v", err)
	}
	v := loadVault(t, s, vid)
	if len(v.Members) != 2 || len(v.FormerMembers) != 1 || v.FormerMembers[0].Entity != "bob" || v.FormerMembers[0].RemovedAt != 3 {
		t.Fatalf("not recorded: %+v", v)
	}
	// 被移除者失去存取，索引也清掉；其他人不受影響
	_, err = req(t, b, s, logical.ReadOperation, "bob", "vaults/"+vid, nil)
	wantCode(t, err, http.StatusForbidden)
	if got := listVaults(t, b, s, "bob"); len(got) != 0 {
		t.Fatalf("bob still lists the vault: %v", got)
	}
	okReq(t, b, s, logical.ReadOperation, "carol", "vaults/"+vid, nil)
	r := okReq(t, b, s, logical.ReadOperation, "alice", "vaults/"+vid, nil)
	fm := r.Data["former_members"].([]interface{})
	if len(fm) != 1 || fm[0].(map[string]interface{})["entity"] != "bob" {
		t.Fatalf("former_members missing from the response: %v", r.Data["former_members"])
	}

	// former_members 只增不減、不能改寫；被移除的人之後可以重新加入
	_, err = update(t, b, s, vid, "alice", roster(t, b, s, vid), nil)
	wantCode(t, err, http.StatusBadRequest)
	_, err = update(t, b, s, vid, "alice", roster(t, b, s, vid), tweak(func(f *formerMember) { f.RemovedAt = 2 }))
	wantCode(t, err, http.StatusBadRequest)
	if _, err := update(t, b, s, vid, "alice", roster(t, b, s, vid, spec{"bob", roleReader, 0}), v.FormerMembers); err != nil {
		t.Fatalf("re-adding a removed member failed: %v", err)
	}
	if got := listVaults(t, b, s, "bob"); len(got) != 1 {
		t.Fatalf("bob should see the vault again: %v", got)
	}
}

func TestFormerMembersCannotChangeWithoutTheMemberList(t *testing.T) {
	b, s := withTeam(t)
	cur := loadVault(t, s, vid)
	next := *cur
	next.Version++
	_, err := rawReq(b, s, logical.UpdateOperation, "alice", "vaults/"+vid, map[string]interface{}{
		"encrypted_metadata": b64s(cur.Metadata), "expected_version": cur.Version,
		"former_members": formerJSON([]formerMember{{Entity: "x", Role: roleReader, SigningPublicKey: dec(t, b64(32, 1)), RemovedAt: 3}}),
		"signature":      sigB64(testSigningKey("alice"), vaultMessage(vid, &next, "alice"))})
	wantCode(t, err, http.StatusBadRequest)
}

func TestConcurrentMemberChangesExactlyOneWins(t *testing.T) {
	b, s := testBackend(t), &logical.InmemStorage{}
	newVault(t, b, s, "alice")
	cur := loadVault(t, s, vid)
	reqs := []map[string]interface{}{}
	for _, who := range []string{"bob", "carol", "dave", "erin"} {
		ms := roster(t, b, s, vid, spec{who, roleReader, 0})
		next := *cur
		next.Version++
		next.Members = ms
		reqs = append(reqs, map[string]interface{}{
			"encrypted_metadata": b64s(cur.Metadata), "expected_version": cur.Version, "members": membersJSON(ms),
			"signature": sigB64(testSigningKey("alice"), vaultMessage(vid, &next, "alice"))})
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins, conflicts := 0, 0
	for _, r := range reqs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := rawReq(b, s, logical.UpdateOperation, "alice", "vaults/"+vid, r)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case code(err) == http.StatusConflict:
				conflicts++
			}
		}()
	}
	wg.Wait()
	if wins != 1 || conflicts != len(reqs)-1 {
		t.Fatalf("wins=%d conflicts=%d", wins, conflicts)
	}
	if v := loadVault(t, s, vid); v.Version != 2 || len(v.Members) != 2 {
		t.Fatalf("the vault should have exactly one new member: %+v", v)
	}
}

// ---- 角色與 Item 寫入 ----

func TestRolesDecideWhoCanWriteItems(t *testing.T) {
	b, s := withTeam(t)
	path := "vaults/" + vid + "/items/" + iid

	// writer 可以新增與更新；owner 也可以
	okReq(t, b, s, logical.UpdateOperation, "bob", path, map[string]interface{}{"envelope": b64(50, 3)})
	okReq(t, b, s, logical.UpdateOperation, "alice", path, map[string]interface{}{"envelope": b64(50, 4), "expected_version": 1})

	// reader 不能新增、更新、刪除，但可以讀
	_, err := req(t, b, s, logical.UpdateOperation, "carol", "vaults/"+vid+"/items/"+"000000000000000000000000000000b1", map[string]interface{}{"envelope": b64(50, 3)})
	wantCode(t, err, http.StatusForbidden)
	_, err = req(t, b, s, logical.UpdateOperation, "carol", path, map[string]interface{}{"envelope": b64(50, 5), "expected_version": 2})
	wantCode(t, err, http.StatusForbidden)
	_, err = req(t, b, s, logical.DeleteOperation, "carol", path, map[string]interface{}{"expected_version": 2})
	wantCode(t, err, http.StatusForbidden)
	r := okReq(t, b, s, logical.ReadOperation, "carol", path, nil)
	if r.Data["version"] != 2 || r.Data["signer"] != "alice" {
		t.Fatalf("reader could not read the latest version: %v", r.Data)
	}
	// 寫入者的簽章金鑰是他自己的：bob 寫的版本由 bob 簽章
	r = okReq(t, b, s, logical.ReadOperation, "bob", path, map[string]interface{}{"version": 1})
	if r.Data["signer"] != "bob" {
		t.Fatalf("version 1 should be signed by bob: %v", r.Data)
	}
	// 被降為 reader 之後就不能寫了
	ms := roster(t, b, s, vid)
	m := ms["bob"]
	m.Role = roleReader
	ms["bob"] = m
	if _, err := update(t, b, s, vid, "alice", ms, nil); err != nil {
		t.Fatal(err)
	}
	_, err = req(t, b, s, logical.UpdateOperation, "bob", path, map[string]interface{}{"envelope": b64(50, 6), "expected_version": 2})
	wantCode(t, err, http.StatusForbidden)
}

func TestItemVaultVersionCannotBeAheadOfTheVault(t *testing.T) {
	b, s := withTeam(t) // Vault 版本 2
	path := "vaults/" + vid + "/items/" + iid
	key := testSigningKey("bob")
	zero := make([]byte, hashLen)
	send := func(vv int) error {
		_, err := rawReq(b, s, logical.UpdateOperation, "bob", path, map[string]interface{}{
			"envelope": b64(50, 3), "vault_version": vv, "prev_hash": base64.StdEncoding.EncodeToString(zero),
			"signature": sigB64(key, itemMessage(vid, iid, 1, vv, zero, dec(t, b64(50, 3)), false, "bob"))})
		return err
	}
	wantCode(t, send(3), http.StatusBadRequest) // 簽章是對的，但 Vault 還沒到那個版本
	wantCode(t, send(0), http.StatusBadRequest)
	if err := send(1); err != nil { // 舊版本是合法的：寫入當下看到的名單版本
		t.Fatalf("an older vault_version was rejected: %v", err)
	}
}

func TestRemovingAMemberRequiresTheRotationPendingFlag(t *testing.T) {
	b, s := withTeam(t)
	bob := loadVault(t, s, vid).Members["bob"]
	ms := roster(t, b, s, vid)
	delete(ms, "bob")
	former := []formerMember{{Entity: "bob", Role: roleWriter, SigningPublicKey: bob.SigningPublicKey, RemovedAt: 3}}
	cur := loadVault(t, s, vid)
	next := *cur
	next.Version++
	next.Members, next.FormerMembers = ms, former // 旗標維持 false
	_, err := req(t, b, s, logical.UpdateOperation, "alice", "vaults/"+vid, map[string]interface{}{
		"encrypted_metadata": b64s(cur.Metadata), "expected_version": cur.Version,
		"members": membersJSON(ms), "former_members": formerJSON(former),
		"signature": sigB64(testSigningKey("alice"), vaultMessage(vid, &next, "alice")),
	})
	wantCode(t, err, http.StatusBadRequest)
	if len(loadVault(t, s, vid).Members) != 3 {
		t.Fatal("a removal without the flag was applied")
	}
	// 旗標由 owner 簽章：存下來之後讀得到，後續更新（例如輪替完成後清除）可以改回 false
	if _, err := update(t, b, s, vid, "alice", ms, former); err != nil {
		t.Fatal(err)
	}
	if !loadVault(t, s, vid).RotationPending {
		t.Fatal("the flag was not stored")
	}
}

// rotateAccount 把 entity 已註冊的 Account 換成新的兩把公鑰（模擬該使用者執行了 osv rotate）。
func rotateAccount(t *testing.T, s logical.Storage, ent string, signingToo bool) *account {
	t.Helper()
	var a account
	if ok, err := getJSON(t.Context(), s, accountStoragePrefix+ent, &a); err != nil || !ok {
		t.Fatalf("account %s: %v %v", ent, ok, err)
	}
	a.PublicKey = dec(t, b64(32, 0x77))
	if signingToo {
		pub, _, _ := ed25519.GenerateKey(nil)
		a.SigningPublicKey = pub
	}
	if err := putJSON(t.Context(), s, accountStoragePrefix+ent, &a); err != nil {
		t.Fatal(err)
	}
	return &a
}

func TestRekeyingAMemberRecordsTheRetiredSigningKey(t *testing.T) {
	b, s := withTeam(t)
	old := loadVault(t, s, vid).Members["bob"]
	rotated := rotateAccount(t, s, "bob", true)
	rekeyed := func() map[string]vaultMember {
		ms := roster(t, b, s, vid)
		m := ms["bob"]
		m.PublicKey, m.SigningPublicKey = rotated.PublicKey, rotated.SigningPublicKey
		ms["bob"] = m
		return ms
	}
	good := formerMember{Entity: "bob", Role: roleWriter, SigningPublicKey: old.SigningPublicKey, RemovedAt: 3}
	tweak := func(f func(*formerMember)) []formerMember {
		g := good
		f(&g)
		return []formerMember{g}
	}
	cases := map[string][]formerMember{
		"the retired key is not recorded": nil,
		"wrong signing key":               tweak(func(f *formerMember) { f.SigningPublicKey = rotated.SigningPublicKey }),
		"wrong role":                      tweak(func(f *formerMember) { f.Role = roleReader }),
		"wrong removed_at":                tweak(func(f *formerMember) { f.RemovedAt = 2 }),
		"recorded twice":                  {good, good},
		"someone who kept their key":      {good, {Entity: "carol", Role: roleReader, SigningPublicKey: loadVault(t, s, vid).Members["carol"].SigningPublicKey, RemovedAt: 3}},
	}
	for name, former := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := update(t, b, s, vid, "alice", rekeyed(), former)
			wantCode(t, err, http.StatusBadRequest)
		})
	}
	// 簽章公鑰沒換，卻多記一筆
	_, err := update(t, b, s, vid, "alice", roster(t, b, s, vid), []formerMember{good})
	wantCode(t, err, http.StatusBadRequest)
	// 名單裡的公鑰必須是他已註冊的（owner 不能替他指定別的）
	wrongKeys := rekeyed()
	m := wrongKeys["bob"]
	m.SigningPublicKey = dec(t, b64(32, 0x55))
	wrongKeys["bob"] = m
	_, err = update(t, b, s, vid, "alice", wrongKeys, []formerMember{good})
	wantCode(t, err, http.StatusBadRequest)
	if len(loadVault(t, s, vid).FormerMembers) != 0 {
		t.Fatal("a rejected update changed the record")
	}

	if _, err := update(t, b, s, vid, "alice", rekeyed(), []formerMember{good}); err != nil {
		t.Fatalf("a correct re-key was rejected: %v", err)
	}
	v := loadVault(t, s, vid)
	if len(v.Members) != 3 || len(v.FormerMembers) != 1 || !bytes.Equal(v.Members["bob"].SigningPublicKey, rotated.SigningPublicKey) {
		t.Fatalf("unexpected record after re-key: %+v", v)
	}
	if got := listVaults(t, b, s, "bob"); len(got) != 1 {
		t.Fatalf("a re-keyed member must keep access: %v", got)
	}
	// 之後可以再換一次：每次都記下當時名單裡的那一把
	again := rotateAccount(t, s, "bob", true)
	ms := roster(t, b, s, vid)
	m = ms["bob"]
	m.PublicKey, m.SigningPublicKey = again.PublicKey, again.SigningPublicKey
	ms["bob"] = m
	second := formerMember{Entity: "bob", Role: roleWriter, SigningPublicKey: rotated.SigningPublicKey, RemovedAt: 4}
	if _, err := update(t, b, s, vid, "alice", ms, []formerMember{good, second}); err != nil {
		t.Fatalf("a second re-key was rejected: %v", err)
	}
	// 只換 x25519 公鑰、簽章公鑰沒變：不需要記錄
	rotateAccount(t, s, "carol", false)
	ms = roster(t, b, s, vid)
	cm := ms["carol"]
	cm.PublicKey = dec(t, b64(32, 0x77))
	ms["carol"] = cm
	if _, err := update(t, b, s, vid, "alice", ms, []formerMember{good, second}); err != nil {
		t.Fatalf("an encryption-key-only change must not need a record: %v", err)
	}
}
