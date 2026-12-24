package backend

import (
	"context"
	"encoding/base64"
	"sort"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const maxVaultMetaLen = 64 * 1024

// vault 是 Vault 的 Envelope。metadata（名稱等）以 Vault Key 加密，伺服器看不到。
// Members 為 entity ID → 該成員公鑰包裝的 Vault Key；第一版只有建立者一位 owner，
// 但結構已為共享預留。
type vault struct {
	Version  int                    `json:"version"`
	Metadata []byte                 `json:"encrypted_metadata"`
	Members  map[string]vaultMember `json:"members"`
	// FormerMembers 只增不減：被移除者寫在移除之前的版本仍要驗證得過。
	FormerMembers   []formerMember `json:"former_members,omitempty"`
	KeyHistory      []byte         `json:"key_history,omitempty"` // 舊 Vault Key，以目前的 Vault Key 加密
	RotationPending bool           `json:"rotation_pending,omitempty"`
	Signer          string         `json:"signer"`
	Signature       []byte         `json:"signature"`
	CreatedTime     time.Time      `json:"created_time"`
	UpdatedTime     time.Time      `json:"updated_time"`
}

type vaultMember struct {
	Role            string `json:"role"` // 目前只有 "owner"
	WrappedVaultKey []byte `json:"wrapped_vault_key"`
	// 成員的兩把公鑰寫進 owner 簽章的名單，其他成員因此不必信任伺服器提供的公鑰。
	PublicKey        []byte `json:"public_key"`
	SigningPublicKey []byte `json:"signing_public_key"`
}

type formerMember struct {
	Entity           string `json:"entity"`
	Role             string `json:"role"`
	SigningPublicKey []byte `json:"signing_public_key"`
	RemovedAt        int    `json:"removed_at"` // 移除當下產生的 Vault 版本
}

func vaultKey(id string) string            { return "vaults/" + id + "/meta" }
func vaultPrefix(id string) string         { return "vaults/" + id + "/" }
func membershipKey(ent, vid string) string { return "memberships/" + ent + "/" + vid }

func (b *osvBackend) pathVaultList() *framework.Path {
	return &framework.Path{
		Pattern:      "vaults/?$",
		HelpSynopsis: "列出自己是成員的 Vault ID。",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{Callback: func(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
				ent, err := callerID(req)
				if err != nil {
					return nil, err
				}
				keys, err := req.Storage.List(ctx, "memberships/"+ent+"/")
				if err != nil {
					return nil, err
				}
				return logical.ListResponse(keys), nil
			}},
		},
	}
}

func (b *osvBackend) pathVault() *framework.Path {
	return &framework.Path{
		Pattern: "vaults/(?P<vault_id>" + idPattern + ")$",
		Fields: map[string]*framework.FieldSchema{
			"vault_id":           {Type: framework.TypeString, Description: "客戶端產生的 128-bit 十六進位 ID。"},
			"encrypted_metadata": {Type: framework.TypeString, Description: "以 Vault Key 加密的 Vault 名稱等資料（base64）。"},
			"wrapped_vault_key":  {Type: framework.TypeString, Description: "以建立者公鑰包裝的 Vault Key（base64）；僅建立時使用。"},
			"expected_version":   {Type: framework.TypeInt, Description: "更新或刪除時必填，必須等於目前的 version。"},
			"key_history":        {Type: framework.TypeString, Description: "以目前 Vault Key 加密的舊 Vault Key 清單（base64）；輪替時使用。"},
			"members":            {Type: framework.TypeSlice, Description: "完整的新成員名單（owner 簽章）：每項有 entity、role、wrapped_vault_key、public_key、signing_public_key；更新時使用。"},
			"former_members":     {Type: framework.TypeSlice, Description: "完整的 former_members（只增不減）；變更成員名單時使用，預設不變。"},
			"rotation_pending":   {Type: framework.TypeBool, Description: "有成員被移除後尚未輪替 Vault Key。"},
			"signature":          signatureField,
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.vaultWrite, Summary: "建立 Vault，或更新其加密 metadata。"},
			logical.ReadOperation:   &framework.PathOperation{Callback: b.vaultRead},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.vaultDelete},
		},
		HelpSynopsis: "Vault 的 Envelope。",
	}
}

func (b *osvBackend) loadVault(ctx context.Context, s logical.Storage, id string) (*vault, error) {
	var v vault
	ok, err := getJSON(ctx, s, vaultKey(id), &v)
	if err != nil || !ok {
		return nil, err
	}
	return &v, nil
}

// memberOf 載入 Vault 並確認呼叫者是成員。Vault 不存在回傳 404，非成員回傳 403。
func (b *osvBackend) memberOf(ctx context.Context, req *logical.Request, vid string) (*vault, string, error) {
	ent, err := callerID(req)
	if err != nil {
		return nil, "", err
	}
	v, err := b.loadVault(ctx, req.Storage, vid)
	if err != nil {
		return nil, "", err
	}
	if v == nil {
		return nil, "", notFound("vault")
	}
	if _, ok := v.Members[ent]; !ok {
		return nil, "", logical.ErrPermissionDenied
	}
	return v, ent, nil
}

func (b *osvBackend) vaultWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	ent, err := callerID(req)
	if err != nil {
		return nil, err
	}
	vid := d.Get("vault_id").(string)
	defer b.locks.lock(vid)()

	acct, err := b.registeredAccount(ctx, req.Storage, ent)
	if err != nil {
		return nil, err
	}
	pub := acct.SigningPublicKey
	meta, err := decodeB64(d, "encrypted_metadata", maxVaultMetaLen)
	if err != nil {
		return badRequest(err.Error())
	}
	v, err := b.loadVault(ctx, req.Storage, vid)
	if err != nil {
		return nil, err
	}
	exp, hasExp := d.GetOk("expected_version")
	now := time.Now().UTC()

	if v == nil { // 建立
		if hasExp {
			return nil, notFound("vault")
		}
		wk, err := decodeB64(d, "wrapped_vault_key", maxBlobLen)
		if err != nil {
			return badRequest(err.Error())
		}
		owned, _, err := countMemberships(ctx, req.Storage, ent)
		if err != nil {
			return nil, err
		}
		if owned >= maxVaultsPerEntity {
			return nil, tooMany("vaults per account", int64(maxVaultsPerEntity))
		}
		v = &vault{
			Version:  1,
			Metadata: meta,
			Members: map[string]vaultMember{ent: {
				Role: roleOwner, WrappedVaultKey: wk, PublicKey: acct.PublicKey, SigningPublicKey: acct.SigningPublicKey,
			}},
			Signer:      ent,
			CreatedTime: now,
			UpdatedTime: now,
		}
		if v.Signature, err = requireSignature(d, pub, vaultMessage(vid, v, ent)); err != nil {
			return nil, err
		}
		if err := putJSON(ctx, req.Storage, vaultKey(vid), v); err != nil {
			return nil, err
		}
		if err := putMembership(ctx, req.Storage, ent, vid, indexOwned); err != nil {
			return nil, err
		}
		return vaultResponse(v, ent), nil
	}

	// 更新
	m, ok := v.Members[ent]
	if !ok {
		return nil, logical.ErrPermissionDenied
	}
	if m.Role != roleOwner {
		return nil, logical.ErrPermissionDenied
	}
	if !hasExp {
		return nil, conflict("vault already exists; expected_version is required to update")
	}
	if exp.(int) != v.Version {
		return nil, conflict("version conflict: current version is %d", v.Version)
	}
	v.Metadata = meta
	// 成員名單變更：owner 簽章的完整新名單，連同被移除者的紀錄。
	var change *memberChange
	if list, has, err := sliceOfMaps(d, "members"); err != nil {
		return nil, err
	} else if has {
		if _, both := d.GetOk("wrapped_vault_key"); both {
			return badRequest("wrapped_vault_key cannot be combined with members; put the new wrapped key in the member list")
		}
		members, err := parseMembers(list)
		if err != nil {
			return nil, err
		}
		former := v.FormerMembers
		if fl, hasFormer, err := sliceOfMaps(d, "former_members"); err != nil {
			return nil, err
		} else if hasFormer {
			if former, err = parseFormer(fl); err != nil {
				return nil, err
			}
		}
		if change, err = b.checkMemberChange(ctx, req.Storage, v, ent, members, former); err != nil {
			return nil, err
		}
		v.Members, v.FormerMembers = members, former
	} else if _, hasFormer := d.GetOk("former_members"); hasFormer {
		return badRequest("former_members can only change together with members")
	}
	if rp, ok := d.GetOk("rotation_pending"); ok {
		v.RotationPending = rp.(bool)
	}
	// 移除成員一定要留下「尚未輪替」的標記：旗標在 owner 的簽章內，之後伺服器拿掉它會被客戶端發現。
	if change != nil && len(change.removed) > 0 && !v.RotationPending {
		return badRequest("removing a member requires rotation_pending to be true")
	}
	// 輪替：換掉自己的包裝金鑰，並附上舊 Vault Key 的歷史。兩者都在簽章內。
	if _, rotating := d.GetOk("wrapped_vault_key"); rotating {
		wk, err := decodeB64(d, "wrapped_vault_key", maxBlobLen)
		if err != nil {
			return badRequest(err.Error())
		}
		m.WrappedVaultKey = wk
		// 輪替時帳號公鑰也換了：名單裡自己的那一筆跟著更新成已註冊的公鑰。
		m.PublicKey, m.SigningPublicKey = acct.PublicKey, acct.SigningPublicKey
		v.Members[ent] = m
	}
	if _, has := d.GetOk("key_history"); has {
		kh, err := decodeB64(d, "key_history", maxVaultMetaLen)
		if err != nil {
			return badRequest(err.Error())
		}
		v.KeyHistory = kh
	}
	v.Version++
	v.Signer = ent
	if v.Signature, err = requireSignature(d, pub, vaultMessage(vid, v, ent)); err != nil {
		return nil, err
	}
	v.UpdatedTime = now
	if change != nil {
		// 先加索引再存名單：中途失敗時多出的索引只會讓 LIST 看到一個讀不了的 Vault（403），重試即可補齊。
		for _, added := range change.added {
			if err := putMembership(ctx, req.Storage, added, vid, indexJoined); err != nil {
				return nil, err
			}
		}
	}
	if err := putJSON(ctx, req.Storage, vaultKey(vid), v); err != nil {
		return nil, err
	}
	if change != nil {
		// 存好之後成員已經失去存取（memberOf 看的是名單）；索引只是清單，清理失敗不影響安全。
		for _, removed := range change.removed {
			if err := req.Storage.Delete(ctx, membershipKey(removed, vid)); err != nil {
				return nil, err
			}
		}
	}
	return vaultResponse(v, ent), nil
}

func (b *osvBackend) vaultRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	v, ent, err := b.memberOf(ctx, req, d.Get("vault_id").(string))
	if err != nil {
		return nil, err
	}
	return vaultResponse(v, ent), nil
}

func (b *osvBackend) vaultDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	vid := d.Get("vault_id").(string)
	defer b.locks.lock(vid)()
	v, ent, err := b.memberOf(ctx, req, vid)
	if err != nil {
		return nil, err
	}
	if v.Members[ent].Role != roleOwner {
		return nil, logical.ErrPermissionDenied
	}
	exp, hasExp := d.GetOk("expected_version")
	if !hasExp {
		return badRequest("expected_version is required")
	}
	if exp.(int) != v.Version {
		return nil, conflict("version conflict: current version is %d", v.Version)
	}
	pub, err := b.signingKeyOf(ctx, req.Storage, ent)
	if err != nil {
		return nil, err
	}
	if _, err := requireSignature(d, pub, vaultDeleteMessage(vid, exp.(int), ent)); err != nil {
		return nil, err
	}
	// 先移除成員索引，再清除所有資料；中途失敗時 Vault 對成員已不可見，重試可完成清理。
	for member := range v.Members {
		if err := req.Storage.Delete(ctx, membershipKey(member, vid)); err != nil {
			return nil, err
		}
	}
	if err := logical.ClearView(ctx, logical.NewStorageView(req.Storage, vaultPrefix(vid))); err != nil {
		return nil, err
	}
	return nil, nil
}

func vaultResponse(v *vault, ent string) *logical.Response {
	members := []interface{}{}
	ids := make([]string, 0, len(v.Members))
	for id := range v.Members {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		members = append(members, map[string]interface{}{
			"entity": id, "role": v.Members[id].Role,
			"wrapped_vault_key":  base64.StdEncoding.EncodeToString(v.Members[id].WrappedVaultKey),
			"public_key":         base64.StdEncoding.EncodeToString(v.Members[id].PublicKey),
			"signing_public_key": base64.StdEncoding.EncodeToString(v.Members[id].SigningPublicKey),
		})
	}
	former := []interface{}{}
	for _, f := range v.FormerMembers {
		former = append(former, map[string]interface{}{
			"entity": f.Entity, "role": f.Role, "removed_at": f.RemovedAt,
			"signing_public_key": base64.StdEncoding.EncodeToString(f.SigningPublicKey),
		})
	}
	return &logical.Response{Data: map[string]interface{}{
		"members":            members,
		"former_members":     former,
		"rotation_pending":   v.RotationPending,
		"signer":             v.Signer,
		"key_history":        base64.StdEncoding.EncodeToString(v.KeyHistory),
		"signature":          base64.StdEncoding.EncodeToString(v.Signature),
		"version":            v.Version,
		"encrypted_metadata": base64.StdEncoding.EncodeToString(v.Metadata),
		"wrapped_vault_key":  base64.StdEncoding.EncodeToString(v.Members[ent].WrappedVaultKey),
		"role":               v.Members[ent].Role,
		"created_time":       v.CreatedTime.Format(time.RFC3339),
		"updated_time":       v.UpdatedTime.Format(time.RFC3339),
	}}
}
