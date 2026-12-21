package backend

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"sort"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// 簽章訊息的確定性編碼，必須與 cli/crypto/src/sign.rs 逐位元組一致
// （由 testvectors/signing.json 兩邊共同驗證）。
//
//	"OSV-SIG" 0x00 || len(label):u8 || label || ( len(field):u32-BE || field )*

const (
	accountSchemaVersion = 3
	hashLen              = 32
	signatureLen         = ed25519.SignatureSize
)

type message struct{ b []byte }

func newMessage(label string) *message {
	m := &message{b: append([]byte("OSV-SIG\x00"), byte(len(label)))}
	m.b = append(m.b, label...)
	return m
}

func (m *message) bytes(f []byte) *message {
	m.b = binary.BigEndian.AppendUint32(m.b, uint32(len(f)))
	m.b = append(m.b, f...)
	return m
}
func (m *message) str(s string) *message { return m.bytes([]byte(s)) }
func (m *message) u64(n uint64) *message {
	return m.bytes(binary.BigEndian.AppendUint64(nil, n))
}

func sha(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

func accountMessage(a *account) []byte {
	return newMessage("account/v3").
		u64(uint64(a.Version)).
		u64(uint64(a.SchemaVersion)).
		bytes(a.PublicKey).
		bytes(a.SigningPublicKey).
		bytes(sha(a.EncryptedPrivKey)).
		bytes(sha(a.RecoveryPrivKey)).
		bytes(a.KDFSalt).
		u64(uint64(a.KDFMemoryKiB)).
		u64(uint64(a.KDFIterations)).
		u64(uint64(a.KDFParallelism)).b
}

// membersDigest 依 entity id 排序後，對 (entity, role, SHA-256(wrapped_vault_key), public_key, signing_public_key) 做雜湊。
func membersDigest(members map[string]vaultMember) []byte {
	ids := make([]string, 0, len(members))
	for id := range members {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	m := newMessage("members/v3")
	for _, id := range ids {
		x := members[id]
		m.str(id).str(x.Role).bytes(sha(x.WrappedVaultKey)).bytes(x.PublicKey).bytes(x.SigningPublicKey)
	}
	return sha(m.b)
}

// formerMembersDigest 依清單順序雜湊：清單只增不減，順序本身是紀錄的一部分。
func formerMembersDigest(former []formerMember) []byte {
	m := newMessage("former-members/v3")
	for _, x := range former {
		m.str(x.Entity).str(x.Role).bytes(x.SigningPublicKey).u64(uint64(x.RemovedAt))
	}
	return sha(m.b)
}

func b2u(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// vaultMessage 涵蓋 Vault 紀錄所有會影響信任的欄位。
func vaultMessage(vid string, v *vault, signer string) []byte {
	return newMessage("vault/v3").str(vid).u64(uint64(v.Version)).bytes(sha(v.Metadata)).
		bytes(membersDigest(v.Members)).bytes(formerMembersDigest(v.FormerMembers)).
		bytes(sha(v.KeyHistory)).u64(b2u(v.RotationPending)).str(signer).b
}

// accountRotationMessage 是輪替簽章金鑰時，「舊」金鑰必須簽的內容（表示同意換成新金鑰）。
func accountRotationMessage(oldSigningKey, accountMsg []byte) []byte {
	return newMessage("account-rotation/v3").bytes(oldSigningKey).bytes(accountMsg).b
}

func vaultDeleteMessage(vid string, expectedVersion int, signer string) []byte {
	return newMessage("vault-delete/v3").str(vid).u64(uint64(expectedVersion)).str(signer).b
}

func itemMessage(vid, iid string, version, vaultVersion int, prevHash, envelope []byte, deleted bool, signer string) []byte {
	envHash := make([]byte, hashLen)
	if !deleted {
		envHash = sha(envelope)
	}
	return newMessage("item/v3").str(vid).str(iid).u64(uint64(version)).u64(uint64(vaultVersion)).bytes(prevHash).bytes(envHash).u64(b2u(deleted)).str(signer).b
}

// verifySig 以 Ed25519 驗證。公鑰長度不對時視為失敗。
func verifySig(pub, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != signatureLen {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

func errBadSignature() error {
	return logical.CodedError(403, "invalid signature")
}

// registeredAccount 取得呼叫者已註冊的 Account。沒有 Account 時無法寫入任何東西。
func (b *osvBackend) registeredAccount(ctx context.Context, s logical.Storage, ent string) (*account, error) {
	a, err := b.loadAccount(ctx, s, ent)
	if err != nil {
		return nil, err
	}
	if a == nil || len(a.SigningPublicKey) != ed25519.PublicKeySize {
		return nil, logical.CodedError(403, "register an account before writing")
	}
	return a, nil
}

// signingKeyOf 取得呼叫者已註冊的簽章公鑰。
func (b *osvBackend) signingKeyOf(ctx context.Context, s logical.Storage, ent string) ([]byte, error) {
	a, err := b.registeredAccount(ctx, s, ent)
	if err != nil {
		return nil, err
	}
	return a.SigningPublicKey, nil
}

var signatureField = &framework.FieldSchema{Type: framework.TypeString, Description: "對寫入內容的 Ed25519 簽章（base64，64 bytes）。"}

// requireSignature 解出 signature 欄位並以 pub 驗證 msg。
func requireSignature(d *framework.FieldData, pub, msg []byte) ([]byte, error) {
	sig, err := decodeB64(d, "signature", signatureLen)
	if err != nil {
		return nil, logical.CodedError(400, err.Error())
	}
	if !verifySig(pub, msg, sig) {
		return nil, errBadSignature()
	}
	return sig, nil
}
