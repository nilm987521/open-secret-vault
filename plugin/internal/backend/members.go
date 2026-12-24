package backend

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/http"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	roleOwner  = "owner"
	roleWriter = "writer"
	roleReader = "reader"

	// 名單整份被簽章，也整份被每位成員讀取。
	maxMembersPerVault = 20
	// 每個帳號建立的 Vault 與加入別人的 Vault 各自計算。
	maxJoinedPerEntity = 100
)

// 索引值：memberships/<entity>/<vault> 的內容標記這個帳號是建立者還是被邀請的成員。
const (
	indexOwned  = "owner"
	indexJoined = "member"
)

func validRole(r string) bool { return r == roleOwner || r == roleWriter || r == roleReader }

// canWrite：owner 與 writer 可以寫 Item；reader 不行。
// 這是外掛的政策檢查；reader 持有 Vault Key，密碼學上無法阻止，客戶端另外驗證（ADR-0005）。
func canWrite(role string) bool { return role == roleOwner || role == roleWriter }

func badMembers(format string, a ...interface{}) error {
	return logical.CodedError(http.StatusBadRequest, fmt.Sprintf(format, a...))
}

// countMemberships 回傳呼叫者建立的 Vault 數與加入的 Vault 數。
func countMemberships(ctx context.Context, s logical.Storage, ent string) (owned, joined int, err error) {
	keys, err := s.List(ctx, "memberships/"+ent+"/")
	if err != nil {
		return 0, 0, err
	}
	for _, k := range keys {
		e, err := s.Get(ctx, "memberships/"+ent+"/"+k)
		if err != nil {
			return 0, 0, err
		}
		if e != nil && string(e.Value) == indexJoined {
			joined++
		} else {
			owned++
		}
	}
	return owned, joined, nil
}

func putMembership(ctx context.Context, s logical.Storage, ent, vid, kind string) error {
	return s.Put(ctx, &logical.StorageEntry{Key: membershipKey(ent, vid), Value: []byte(kind)})
}

func strField(m map[string]interface{}, k string) (string, error) {
	v, ok := m[k].(string)
	if !ok || v == "" {
		return "", badMembers("%s is required", k)
	}
	return v, nil
}

func b64Field(m map[string]interface{}, k string, exact, max int) ([]byte, error) {
	s, err := strField(m, k)
	if err != nil {
		return nil, err
	}
	v, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, badMembers("%s must be base64", k)
	}
	if (exact > 0 && len(v) != exact) || len(v) == 0 || (max > 0 && len(v) > max) {
		return nil, badMembers("%s has invalid size", k)
	}
	return v, nil
}

func sliceOfMaps(d *framework.FieldData, name string) ([]map[string]interface{}, bool, error) {
	raw, ok, err := d.GetOkErr(name)
	if err != nil {
		return nil, false, badMembers("%s must be a list", name)
	}
	if !ok {
		return nil, false, nil
	}
	list, _ := raw.([]interface{})
	out := make([]map[string]interface{}, 0, len(list))
	for _, e := range list {
		m, ok := e.(map[string]interface{})
		if !ok {
			return nil, false, badMembers("%s must be a list of objects", name)
		}
		out = append(out, m)
	}
	return out, true, nil
}

// parseMembers 解出請求中的完整成員名單。同一個 entity 出現兩次視為錯誤。
func parseMembers(list []map[string]interface{}) (map[string]vaultMember, error) {
	out := make(map[string]vaultMember, len(list))
	for _, m := range list {
		ent, err := strField(m, "entity")
		if err != nil {
			return nil, err
		}
		if _, dup := out[ent]; dup {
			return nil, badMembers("member %q listed twice", ent)
		}
		role, err := strField(m, "role")
		if err != nil {
			return nil, err
		}
		if !validRole(role) {
			return nil, badMembers("unknown role %q", role)
		}
		wk, err := b64Field(m, "wrapped_vault_key", 0, maxBlobLen)
		if err != nil {
			return nil, err
		}
		pk, err := b64Field(m, "public_key", publicKeyLen, 0)
		if err != nil {
			return nil, err
		}
		spk, err := b64Field(m, "signing_public_key", ed25519.PublicKeySize, 0)
		if err != nil {
			return nil, err
		}
		out[ent] = vaultMember{Role: role, WrappedVaultKey: wk, PublicKey: pk, SigningPublicKey: spk}
	}
	return out, nil
}

func parseFormer(list []map[string]interface{}) ([]formerMember, error) {
	out := make([]formerMember, 0, len(list))
	for _, m := range list {
		ent, err := strField(m, "entity")
		if err != nil {
			return nil, err
		}
		role, err := strField(m, "role")
		if err != nil {
			return nil, err
		}
		if !validRole(role) {
			return nil, badMembers("unknown role %q", role)
		}
		spk, err := b64Field(m, "signing_public_key", ed25519.PublicKeySize, 0)
		if err != nil {
			return nil, err
		}
		at, ok := m["removed_at"].(float64)
		if n, isInt := m["removed_at"].(int); isInt {
			at, ok = float64(n), true
		}
		if !ok || at < 1 || at != float64(int(at)) {
			return nil, badMembers("removed_at must be a positive integer")
		}
		out = append(out, formerMember{Entity: ent, Role: role, SigningPublicKey: spk, RemovedAt: int(at)})
	}
	return out, nil
}

func sameMember(a, b vaultMember) bool {
	return a.Role == b.Role && bytes.Equal(a.WrappedVaultKey, b.WrappedVaultKey) &&
		bytes.Equal(a.PublicKey, b.PublicKey) && bytes.Equal(a.SigningPublicKey, b.SigningPublicKey)
}

func sameFormer(a, b formerMember) bool {
	return a.Entity == b.Entity && a.Role == b.Role && a.RemovedAt == b.RemovedAt && bytes.Equal(a.SigningPublicKey, b.SigningPublicKey)
}

// memberChange 是驗證通過的名單變更。
type memberChange struct {
	added, removed []string
	// retired：仍在名單、但簽章公鑰換了的成員（輪替後由 owner 重新認可）。舊金鑰簽的歷史版本靠 former_members 的紀錄繼續有效。
	retired []string
}

// checkMemberChange 驗證 owner 提交的新名單。簽章只證明 owner 同意這份名單；
// 這裡擋掉格式與政策上不可能合法的名單（外掛不是信任根，但不該存下明顯錯誤的資料）。
func (b *osvBackend) checkMemberChange(ctx context.Context, s logical.Storage, old *vault, caller string, members map[string]vaultMember, former []formerMember) (*memberChange, error) {
	if len(members) > maxMembersPerVault {
		return nil, tooMany("members per vault", maxMembersPerVault)
	}
	// 每個 Vault 單一 owner，而且就是提交的人；這一階段不轉移 owner。
	for ent, m := range members {
		if m.Role == roleOwner && ent != caller {
			return nil, badMembers("a vault has a single owner; ownership cannot be transferred")
		}
	}
	if me, ok := members[caller]; !ok || me.Role != roleOwner {
		return nil, badMembers("the owner cannot be removed or demoted")
	}

	ch := &memberChange{}
	newVersion := old.Version + 1
	for ent, m := range members {
		prev, existed := old.Members[ent]
		if existed && sameMember(prev, m) {
			continue
		}
		// 新增或變動的項目：公鑰必須等於該 entity 已註冊的 Account（防呆；信任來自指紋，不是這裡）。
		a, err := b.loadAccount(ctx, s, ent)
		if err != nil {
			return nil, err
		}
		if a == nil {
			return nil, badMembers("member %q has no registered account", ent)
		}
		if !bytes.Equal(a.PublicKey, m.PublicKey) || !bytes.Equal(a.SigningPublicKey, m.SigningPublicKey) {
			return nil, badMembers("member %q: the listed public keys do not match the registered account", ent)
		}
		if !existed {
			ch.added = append(ch.added, ent)
		}
	}
	for ent, prev := range old.Members {
		cur, still := members[ent]
		if !still {
			ch.removed = append(ch.removed, ent)
		} else if !bytes.Equal(prev.SigningPublicKey, cur.SigningPublicKey) {
			ch.retired = append(ch.retired, ent)
		}
	}

	// former_members 只增不減：既有的部分不能動，新增的恰好是這次被移除的人，
	// 以及簽章公鑰被換掉的人（記下被換掉的那一把）。
	if len(former) < len(old.FormerMembers) {
		return nil, badMembers("former_members cannot shrink")
	}
	for i, f := range old.FormerMembers {
		if !sameFormer(f, former[i]) {
			return nil, badMembers("former_members cannot be changed")
		}
	}
	appended := former[len(old.FormerMembers):]
	if len(appended) != len(ch.removed)+len(ch.retired) {
		return nil, badMembers("every removed member and every replaced signing key must be recorded in former_members, and only those")
	}
	removed, retired := map[string]bool{}, map[string]bool{}
	for _, e := range ch.removed {
		removed[e] = true
	}
	for _, e := range ch.retired {
		retired[e] = true
	}
	seen := map[string]bool{}
	for _, f := range appended {
		prev, wasMember := old.Members[f.Entity]
		switch {
		case !wasMember || seen[f.Entity] || (!removed[f.Entity] && !retired[f.Entity]):
			return nil, badMembers("former_members lists %q, who was neither removed nor re-keyed in this update", f.Entity)
		case f.Role != prev.Role || !bytes.Equal(f.SigningPublicKey, prev.SigningPublicKey):
			return nil, badMembers("former member %q does not match the member that was removed or re-keyed", f.Entity)
		case f.RemovedAt != newVersion:
			return nil, badMembers("removed_at must be the new vault version (%d)", newVersion)
		}
		seen[f.Entity] = true
	}

	// 被加入的人加入的 Vault 數不能超過上限。
	for _, ent := range ch.added {
		_, joined, err := countMemberships(ctx, s, ent)
		if err != nil {
			return nil, err
		}
		if joined >= maxJoinedPerEntity {
			return nil, tooMany("joined vaults per account", maxJoinedPerEntity)
		}
	}
	return ch, nil
}
