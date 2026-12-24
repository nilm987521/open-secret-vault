package backend

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"strconv"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const maxEnvelopeLen = 256 * 1024

// itemVersion 是 Item 的一次寫入。Envelope 包含 Item Key（以 Vault Key 包裝）與密文，
// 對外掛而言是不透明位元組。刪除以 tombstone 版本表示，歷史保留。
type itemVersion struct {
	Version      int       `json:"version"`
	VaultVersion int       `json:"vault_version"` // 簽章者寫入當時看到的 Vault 紀錄版本
	Envelope     []byte    `json:"envelope,omitempty"`
	Deleted      bool      `json:"deleted"`
	CreatedTime  time.Time `json:"created_time"`
	CreatedBy    string    `json:"created_by"`
	PrevHash     []byte    `json:"prev_hash"`
	Signature    []byte    `json:"signature"`
}

type itemHead struct {
	Version     int       `json:"version"`
	Deleted     bool      `json:"deleted"`
	Size        int       `json:"size"`
	UpdatedTime time.Time `json:"updated_time"`
	RecordHash  []byte    `json:"record_hash"` // 最新版本簽章訊息的雜湊，下一版的 prev_hash 必須等於它
}

func itemHeadKey(vid, iid string) string { return "vaults/" + vid + "/items/" + iid + "/head" }
func itemVersionKey(vid, iid string, n int) string {
	return fmt.Sprintf("vaults/%s/items/%s/v/%010d", vid, iid, n)
}

var vaultIDField = &framework.FieldSchema{Type: framework.TypeString, Description: "Vault ID。"}
var itemIDField = &framework.FieldSchema{Type: framework.TypeString, Description: "Item ID。"}

func (b *osvBackend) pathItemList() *framework.Path {
	return &framework.Path{
		Pattern:      "vaults/(?P<vault_id>" + idPattern + ")/items/?$",
		Fields:       map[string]*framework.FieldSchema{"vault_id": vaultIDField},
		HelpSynopsis: "列出 Vault 中的 Item ID（含已刪除者）。",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{Callback: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
				vid := d.Get("vault_id").(string)
				if _, _, err := b.memberOf(ctx, req, vid); err != nil {
					return nil, err
				}
				keys, err := req.Storage.List(ctx, "vaults/"+vid+"/items/")
				if err != nil {
					return nil, err
				}
				// 以 head 過濾出未刪除的 Item，並附上伺服器可見的 metadata。
				live := []string{}
				info := map[string]interface{}{}
				for _, k := range keys {
					iid := k[:len(k)-1] // 去掉結尾 "/"
					var h itemHead
					ok, err := getJSON(ctx, req.Storage, itemHeadKey(vid, iid), &h)
					if err != nil {
						return nil, err
					}
					if !ok || h.Deleted {
						continue
					}
					live = append(live, iid)
					info[iid] = map[string]interface{}{"version": h.Version, "size": h.Size, "updated_time": h.UpdatedTime.Format(time.RFC3339)}
				}
				return logical.ListResponseWithInfo(live, info), nil
			}},
		},
	}
}

func (b *osvBackend) pathItem() *framework.Path {
	return &framework.Path{
		Pattern: "vaults/(?P<vault_id>" + idPattern + ")/items/(?P<item_id>" + idPattern + ")$",
		Fields: map[string]*framework.FieldSchema{
			"vault_id":         vaultIDField,
			"item_id":          itemIDField,
			"envelope":         {Type: framework.TypeString, Description: "Item 的密文 Envelope（base64）。"},
			"expected_version": {Type: framework.TypeInt, Description: "更新或刪除時必填；新增時不可帶。"},
			"vault_version":    {Type: framework.TypeInt, Description: "寫入時簽章者看到的 Vault 紀錄版本；寫入必填，在簽章內。"},
			"prev_hash":        {Type: framework.TypeString, Description: "前一版簽章訊息的 SHA-256（base64，32 bytes）；第一版為全零。"},
			"signature":        signatureField,
			"version":          {Type: framework.TypeInt, Description: "讀取時指定版本；預設為最新。"},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.itemWrite, Summary: "新增 Item，或為它新增一個版本。"},
			logical.ReadOperation:   &framework.PathOperation{Callback: b.itemRead},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.itemDelete},
		},
		HelpSynopsis: "Item 的最新版本。",
	}
}

func (b *osvBackend) pathItemVersions() *framework.Path {
	return &framework.Path{
		Pattern: "vaults/(?P<vault_id>" + idPattern + ")/items/(?P<item_id>" + idPattern + ")/versions/?$",
		Fields: map[string]*framework.FieldSchema{
			"vault_id": vaultIDField,
			"item_id":  itemIDField,
		},
		HelpSynopsis: "列出 Item 的所有版本號。",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{Callback: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
				vid, iid := d.Get("vault_id").(string), d.Get("item_id").(string)
				if _, _, err := b.memberOf(ctx, req, vid); err != nil {
					return nil, err
				}
				keys, err := req.Storage.List(ctx, "vaults/"+vid+"/items/"+iid+"/v/")
				if err != nil {
					return nil, err
				}
				out := make([]string, 0, len(keys))
				for _, k := range keys {
					n, err := strconv.Atoi(k)
					if err != nil {
						continue
					}
					out = append(out, strconv.Itoa(n))
				}
				return logical.ListResponse(out), nil
			}},
		},
	}
}

// appendVersion 在持有 vault 鎖的情況下檢查 expected_version 並新增一個版本。
func (b *osvBackend) appendVersion(ctx context.Context, req *logical.Request, vid, iid string, d *framework.FieldData, deleted bool) (*itemVersion, error) {
	v, ent, err := b.memberOf(ctx, req, vid)
	if err != nil {
		return nil, err
	}
	// 政策檢查：reader 不能寫（含刪除標記）。reader 持有 Vault Key，客戶端也會拒絕他簽的版本。
	if !canWrite(v.Members[ent].Role) {
		return nil, logical.ErrPermissionDenied
	}
	var head itemHead
	exists, err := getJSON(ctx, req.Storage, itemHeadKey(vid, iid), &head)
	if err != nil {
		return nil, err
	}
	exp, hasExp := d.GetOk("expected_version")
	switch {
	case !exists && hasExp:
		return nil, notFound("item")
	case !exists && deleted:
		return nil, notFound("item")
	case exists && !hasExp:
		return nil, conflict("item already exists; expected_version is required")
	case exists && exp.(int) != head.Version:
		return nil, conflict("version conflict: current version is %d", head.Version)
	}

	if exists && head.Version >= maxVersionsPerItem {
		return nil, tooMany("versions per item", int64(maxVersionsPerItem))
	}
	var usage vaultUsage
	if _, err := getJSON(ctx, req.Storage, usageKey(vid), &usage); err != nil {
		return nil, err
	}
	if !exists && usage.Items >= maxItemsPerVault {
		return nil, tooMany("items per vault", int64(maxItemsPerVault))
	}

	var env []byte
	if !deleted {
		if env, err = decodeB64(d, "envelope", maxEnvelopeLen); err != nil {
			return nil, logical.CodedError(400, err.Error())
		}
		if usage.Bytes+int64(len(env)) > maxBytesPerVault {
			return nil, tooMany("bytes of item data per vault", maxBytesPerVault)
		}
	}
	prev, err := decodeB64(d, "prev_hash", hashLen)
	if err != nil || len(prev) != hashLen {
		return nil, logical.CodedError(400, "prev_hash must be 32 bytes")
	}
	want := head.RecordHash
	if !exists {
		want = make([]byte, hashLen)
	}
	if !bytes.Equal(prev, want) {
		return nil, conflict("prev_hash does not match the current head")
	}
	vv, ok := d.GetOk("vault_version")
	if !ok || vv.(int) < 1 {
		return nil, logical.CodedError(400, "vault_version is required")
	}
	if vv.(int) > v.Version {
		return nil, logical.CodedError(400, "vault_version is ahead of the vault")
	}
	pub, err := b.signingKeyOf(ctx, req.Storage, ent)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	iv := &itemVersion{Version: head.Version + 1, VaultVersion: vv.(int), Envelope: env, Deleted: deleted, CreatedTime: now, CreatedBy: ent, PrevHash: prev}
	msg := itemMessage(vid, iid, iv.Version, iv.VaultVersion, prev, env, deleted, ent)
	if iv.Signature, err = requireSignature(d, pub, msg); err != nil {
		return nil, err
	}
	// 先寫版本再更新 head：中途失敗時 head 仍指向舊版本，重試不會留下不一致。
	if err := putJSON(ctx, req.Storage, itemVersionKey(vid, iid, iv.Version), iv); err != nil {
		return nil, err
	}
	if !exists {
		usage.Items++
	}
	usage.Bytes += int64(len(env))
	if err := putJSON(ctx, req.Storage, usageKey(vid), &usage); err != nil {
		return nil, err
	}
	if err := putJSON(ctx, req.Storage, itemHeadKey(vid, iid), &itemHead{Version: iv.Version, Deleted: deleted, Size: len(env), UpdatedTime: now, RecordHash: sha(msg)}); err != nil {
		return nil, err
	}
	return iv, nil
}

func (b *osvBackend) itemWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	vid, iid := d.Get("vault_id").(string), d.Get("item_id").(string)
	defer b.locks.lock(vid)()
	iv, err := b.appendVersion(ctx, req, vid, iid, d, false)
	if err != nil {
		return nil, err
	}
	return itemResponse(iv), nil
}

func (b *osvBackend) itemDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	vid, iid := d.Get("vault_id").(string), d.Get("item_id").(string)
	defer b.locks.lock(vid)()
	if _, ok := d.GetOk("expected_version"); !ok {
		return badRequest("expected_version is required")
	}
	if _, err := b.appendVersion(ctx, req, vid, iid, d, true); err != nil {
		return nil, err
	}
	return nil, nil
}

func (b *osvBackend) itemRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	vid, iid := d.Get("vault_id").(string), d.Get("item_id").(string)
	if _, _, err := b.memberOf(ctx, req, vid); err != nil {
		return nil, err
	}
	var head itemHead
	ok, err := getJSON(ctx, req.Storage, itemHeadKey(vid, iid), &head)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, notFound("item")
	}
	n, specific := head.Version, false
	if v, has := d.GetOk("version"); has {
		n, specific = v.(int), true
		if n < 1 || n > head.Version {
			return nil, notFound("version")
		}
	}
	if !specific && head.Deleted {
		return nil, notFound("item")
	}
	var iv itemVersion
	ok, err = getJSON(ctx, req.Storage, itemVersionKey(vid, iid, n), &iv)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, notFound("version")
	}
	return itemResponse(&iv), nil
}

func itemResponse(iv *itemVersion) *logical.Response {
	return &logical.Response{Data: map[string]interface{}{
		"version":       iv.Version,
		"vault_version": iv.VaultVersion,
		"envelope":      base64.StdEncoding.EncodeToString(iv.Envelope),
		"deleted":       iv.Deleted,
		"created_time":  iv.CreatedTime.Format(time.RFC3339),
		"created_by":    iv.CreatedBy,
		"signer":        iv.CreatedBy,
		"prev_hash":     base64.StdEncoding.EncodeToString(iv.PrevHash),
		"signature":     base64.StdEncoding.EncodeToString(iv.Signature),
	}}
}
