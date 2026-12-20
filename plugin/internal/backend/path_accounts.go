package backend

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	accountStoragePrefix = "accounts/"
	publicKeyLen         = 32
	maxBlobLen           = 8 * 1024
	maxKDFMemoryKiB      = 256 * 1024 // 256 MiB，避免惡意參數讓客戶端耗盡記憶體；與 CLI 的上限一致
	maxKDFIterations     = 10
	maxKDFParallelism    = 16
	kdfSaltLen           = 16
)

// account 是儲存的 Account Envelope。所有 *Blob 與 PublicKey 對外掛而言都是不透明位元組。
type account struct {
	SchemaVersion    int       `json:"schema_version"`
	Version          int       `json:"version"`
	PublicKey        []byte    `json:"public_key"`
	SigningPublicKey []byte    `json:"signing_public_key"`
	Signature        []byte    `json:"signature"`
	RotationSig      []byte    `json:"rotation_signature,omitempty"`
	EncryptedPrivKey []byte    `json:"encrypted_private_key"`
	RecoveryPrivKey  []byte    `json:"recovery_wrapped_private_key"`
	KDFSalt          []byte    `json:"kdf_salt"`
	KDFMemoryKiB     int       `json:"kdf_memory_kib"`
	KDFIterations    int       `json:"kdf_iterations"`
	KDFParallelism   int       `json:"kdf_parallelism"`
	CreatedTime      time.Time `json:"created_time"`
	UpdatedTime      time.Time `json:"updated_time"`
}

func (b *osvBackend) pathAccounts() *framework.Path {
	return &framework.Path{
		Pattern: "accounts/me",
		Fields: map[string]*framework.FieldSchema{
			"schema_version":               {Type: framework.TypeInt, Description: "Envelope 格式版本，目前為 2。", Default: accountSchemaVersion},
			"public_key":                   {Type: framework.TypeString, Description: "Account Key Pair 的公鑰（base64，32 bytes）。"},
			"signing_public_key":           {Type: framework.TypeString, Description: "Signing Key 的 Ed25519 公鑰（base64，32 bytes）。"},
			"signature":                    signatureField,
			"rotation_signature":           {Type: framework.TypeString, Description: "輪替簽章金鑰時，舊金鑰對輪替訊息的簽章（base64）。"},
			"encrypted_private_key":        {Type: framework.TypeString, Description: "以 Account Unlock Key 加密的私鑰（base64）。"},
			"recovery_wrapped_private_key": {Type: framework.TypeString, Description: "以 Recovery Key 加密的私鑰（base64）。"},
			"kdf_salt":                     {Type: framework.TypeString, Description: "Argon2id 的 salt（base64，16 bytes）。"},
			"kdf_memory_kib":               {Type: framework.TypeInt, Description: "Argon2id 記憶體（KiB）。"},
			"kdf_iterations":               {Type: framework.TypeInt, Description: "Argon2id 迭代次數。"},
			"kdf_parallelism":              {Type: framework.TypeInt, Description: "Argon2id 平行度。"},
			"expected_version":             {Type: framework.TypeInt, Description: "更新時必填，必須等於目前的 version。"},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			// 不使用 ExistenceCheck：核心執行它時不帶 entity，無法識別呼叫者。
			// 因此 PUT 與 POST 一律走 Update，由 accountWrite 判斷是註冊還是更新。
			logical.UpdateOperation: &framework.PathOperation{Callback: b.accountWrite, Summary: "註冊 Account，或更新（換密碼、復原）。"},
			logical.ReadOperation:   &framework.PathOperation{Callback: b.accountRead, Summary: "讀取自己的 Account。"},
		},
		HelpSynopsis:    "每個 OpenBao 身分對應一個 Account。",
		HelpDescription: "Account 只保存公鑰與加密後的私鑰，伺服器無法解開。",
	}
}

// callerID 以 OpenBao entity 識別 Account；沒有 entity 的 token（如 root）不能使用。
func callerID(req *logical.Request) (string, error) {
	if req.EntityID == "" {
		return "", logical.ErrPermissionDenied
	}
	return req.EntityID, nil
}

func (b *osvBackend) loadAccount(ctx context.Context, s logical.Storage, id string) (*account, error) {
	e, err := s.Get(ctx, accountStoragePrefix+id)
	if err != nil || e == nil {
		return nil, err
	}
	var a account
	if err := e.DecodeJSON(&a); err != nil {
		return nil, err
	}
	return &a, nil
}

func (b *osvBackend) saveAccount(ctx context.Context, s logical.Storage, id string, a *account) error {
	e, err := logical.StorageEntryJSON(accountStoragePrefix+id, a)
	if err != nil {
		return err
	}
	return s.Put(ctx, e)
}

func decodeBlob(d *framework.FieldData, name string, exactLen int) ([]byte, error) {
	raw, ok := d.GetOk(name)
	if !ok || raw.(string) == "" {
		return nil, fmt.Errorf("%s is required", name)
	}
	v, err := base64.StdEncoding.DecodeString(raw.(string))
	if err != nil {
		return nil, fmt.Errorf("%s must be base64", name)
	}
	if exactLen > 0 && len(v) != exactLen {
		return nil, fmt.Errorf("%s must be %d bytes", name, exactLen)
	}
	if len(v) == 0 || len(v) > maxBlobLen {
		return nil, fmt.Errorf("%s has invalid size", name)
	}
	return v, nil
}

// fillAccount 驗證輸入並寫入 a 的可變欄位。
func fillAccount(d *framework.FieldData, a *account) error {
	var err error
	if a.PublicKey, err = decodeBlob(d, "public_key", publicKeyLen); err != nil {
		return err
	}
	if a.SigningPublicKey, err = decodeBlob(d, "signing_public_key", ed25519.PublicKeySize); err != nil {
		return err
	}
	if a.EncryptedPrivKey, err = decodeBlob(d, "encrypted_private_key", 0); err != nil {
		return err
	}
	if a.RecoveryPrivKey, err = decodeBlob(d, "recovery_wrapped_private_key", 0); err != nil {
		return err
	}
	if a.KDFSalt, err = decodeBlob(d, "kdf_salt", kdfSaltLen); err != nil {
		return err
	}
	a.SchemaVersion = d.Get("schema_version").(int)
	if a.SchemaVersion != accountSchemaVersion {
		return fmt.Errorf("unsupported schema_version")
	}
	a.KDFMemoryKiB = d.Get("kdf_memory_kib").(int)
	a.KDFIterations = d.Get("kdf_iterations").(int)
	a.KDFParallelism = d.Get("kdf_parallelism").(int)
	switch {
	case a.KDFParallelism < 1 || a.KDFParallelism > maxKDFParallelism,
		a.KDFIterations < 1 || a.KDFIterations > maxKDFIterations,
		a.KDFMemoryKiB < 8*a.KDFParallelism || a.KDFMemoryKiB > maxKDFMemoryKiB:
		return fmt.Errorf("kdf parameters out of range")
	}
	return nil
}

// accountWrite 在帳號不存在時註冊（不可帶 expected_version），已存在時更新（必須帶且相符）。
func (b *osvBackend) accountWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	id, err := callerID(req)
	if err != nil {
		return nil, err
	}
	// 讀改寫必須序列化，否則兩個帶相同 expected_version（或都是首次註冊）的請求會同時通過檢查，
	// 後寫者覆蓋先寫者，先寫者拿到的 Emergency Kit 就成了廢紙。
	defer b.locks.lock("account:" + id)()
	a, err := b.loadAccount(ctx, req.Storage, id)
	if err != nil {
		return nil, err
	}
	exp, hasExp := d.GetOk("expected_version")
	now := time.Now().UTC()
	if a == nil {
		if hasExp {
			return logical.ErrorResponse("account not found"), logical.ErrInvalidRequest
		}
		a = &account{Version: 0, CreatedTime: now}
	} else {
		if !hasExp {
			return logical.ErrorResponse("account already exists; expected_version is required to update"), logical.ErrInvalidRequest
		}
		if exp.(int) != a.Version {
			return logical.ErrorResponse("version conflict: current version is %d", a.Version), logical.ErrInvalidRequest
		}
	}
	// 註冊由記錄內的新簽章金鑰自己簽（證明持有私鑰）；更新必須由「已儲存」的簽章金鑰簽，
	// 只有 token 的人無法覆寫 Account。換簽章金鑰（輪替）時兩邊都要簽：新金鑰簽帳號訊息
	// （證明持有，避免換成沒有人持有的金鑰而鎖死），舊金鑰簽「同意輪替」。
	oldKey := a.SigningPublicKey
	if err := fillAccount(d, a); err != nil {
		return logical.ErrorResponse(err.Error()), logical.ErrInvalidRequest
	}
	a.Version++
	msg := accountMessage(a)
	sig, err := requireSignature(d, a.SigningPublicKey, msg)
	if err != nil {
		return nil, err
	}
	a.RotationSig = nil
	if oldKey != nil && !bytes.Equal(oldKey, a.SigningPublicKey) {
		rot, err := decodeB64(d, "rotation_signature", signatureLen)
		if err != nil {
			return logical.ErrorResponse("signing key rotation needs rotation_signature from the current key"), logical.ErrInvalidRequest
		}
		if !verifySig(oldKey, accountRotationMessage(oldKey, msg), rot) {
			return nil, errBadSignature()
		}
		a.RotationSig = rot
	}
	a.Signature = sig
	a.UpdatedTime = now
	if err := b.saveAccount(ctx, req.Storage, id, a); err != nil {
		return nil, err
	}
	return accountResponse(a, id), nil
}

func (b *osvBackend) accountRead(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	id, err := callerID(req)
	if err != nil {
		return nil, err
	}
	a, err := b.loadAccount(ctx, req.Storage, id)
	if err != nil {
		return nil, err
	}
	if a == nil {
		return nil, nil
	}
	return accountResponse(a, id), nil
}

// accountResponse 附上呼叫者的 entity id：客戶端簽章訊息裡含 signer，而它沒有別的辦法知道自己的 entity id。
// 這個值若被伺服器竄改，只會讓簽章驗證失敗（拒絕服務），不會讓任何東西被冒簽。
func accountResponse(a *account, entityID string) *logical.Response {
	enc := base64.StdEncoding.EncodeToString
	return &logical.Response{Data: map[string]interface{}{
		"entity_id":                    entityID,
		"schema_version":               a.SchemaVersion,
		"version":                      a.Version,
		"public_key":                   enc(a.PublicKey),
		"signing_public_key":           enc(a.SigningPublicKey),
		"signature":                    enc(a.Signature),
		"encrypted_private_key":        enc(a.EncryptedPrivKey),
		"recovery_wrapped_private_key": enc(a.RecoveryPrivKey),
		"kdf_salt":                     enc(a.KDFSalt),
		"kdf_memory_kib":               a.KDFMemoryKiB,
		"kdf_iterations":               a.KDFIterations,
		"kdf_parallelism":              a.KDFParallelism,
		"created_time":                 a.CreatedTime.Format(time.RFC3339),
		"updated_time":                 a.UpdatedTime.Format(time.RFC3339),
	}}
}
