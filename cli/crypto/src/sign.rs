//! Ed25519 簽章與「簽章訊息」的確定性編碼。外掛（Go）與 CLI（Rust）必須逐位元組一致，
//! 由 `testvectors/signing.json` 兩邊共同驗證。設計見 .scratch/security-review-1/design-f1-f3.md。
//!
//! 訊息格式：`"OSV-SIG" 0x00 || len(label):u8 || label || ( len(field):u32-BE || field )*`
//! 整數欄位為 8 bytes big-endian；雜湊為 32 bytes 原始值。

use crate::Error;
use ed25519_dalek::{Signer, SigningKey as Dalek, VerifyingKey as DalekPub};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const SIGNATURE_LEN: usize = 64;
pub const HASH_LEN: usize = 32;

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// 32 bytes 種子，離開作用域時清除。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SigningKey([u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyingKey([u8; 32]);

impl SigningKey {
    pub fn generate() -> Result<Self, Error> {
        let mut s = [0u8; 32];
        getrandom::fill(&mut s).map_err(|_| Error::Random)?;
        Ok(Self(s))
    }
    pub fn from_seed(b: &[u8]) -> Result<Self, Error> {
        Ok(Self(b.try_into().map_err(|_| Error::Invalid("signing key"))?))
    }
    pub fn seed(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(Dalek::from_bytes(&self.0).verifying_key().to_bytes())
    }
    pub fn sign(&self, msg: &[u8]) -> [u8; SIGNATURE_LEN] {
        Dalek::from_bytes(&self.0).sign(msg).to_bytes()
    }
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigningKey(<redacted>)")
    }
}

impl VerifyingKey {
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let arr: [u8; 32] = b.try_into().map_err(|_| Error::Invalid("signing public key"))?;
        DalekPub::from_bytes(&arr).map_err(|_| Error::Invalid("signing public key"))?;
        Ok(Self(arr))
    }
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
    /// 嚴格驗證（拒絕可塑性簽章與小階點）。
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let key = DalekPub::from_bytes(&self.0).map_err(|_| Error::Invalid("signing public key"))?;
        let sig: [u8; SIGNATURE_LEN] = sig.try_into().map_err(|_| Error::Invalid("signature"))?;
        key.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&sig)).map_err(|_| Error::Invalid("signature"))
    }
}

/// 累積欄位並產生訊息。
pub struct Message(Vec<u8>);

impl Message {
    pub fn new(label: &str) -> Self {
        assert!(label.len() < 256);
        let mut v = b"OSV-SIG\0".to_vec();
        v.push(label.len() as u8);
        v.extend_from_slice(label.as_bytes());
        Self(v)
    }
    pub fn bytes(mut self, f: &[u8]) -> Self {
        self.0.extend_from_slice(&(f.len() as u32).to_be_bytes());
        self.0.extend_from_slice(f);
        self
    }
    pub fn str(self, f: &str) -> Self {
        self.bytes(f.as_bytes())
    }
    pub fn u64(self, n: u64) -> Self {
        self.bytes(&n.to_be_bytes())
    }
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

pub struct Member<'a> {
    pub entity: &'a str,
    pub role: &'a str,
    pub wrapped_vault_key: &'a [u8],
    pub public_key: &'a [u8],
    pub signing_public_key: &'a [u8],
}

/// 依 entity id 排序後，對 (entity, role, SHA-256(wrapped_vault_key), public_key, signing_public_key) 做雜湊。
pub fn members_digest(members: &[Member]) -> [u8; 32] {
    let mut sorted: Vec<&Member> = members.iter().collect();
    sorted.sort_by(|a, b| a.entity.cmp(b.entity));
    let mut m = Message::new("members/v3");
    for x in sorted {
        m = m.str(x.entity).str(x.role).bytes(&sha256(x.wrapped_vault_key)).bytes(x.public_key).bytes(x.signing_public_key);
    }
    sha256(&m.finish())
}

/// 被移除的成員。`removed_at` 是移除當下產生的 Vault 版本號：他在更早的版本寫入的內容仍然有效。
pub struct FormerMember<'a> {
    pub entity: &'a str,
    pub role: &'a str,
    pub signing_public_key: &'a [u8],
    pub removed_at: u64,
}

/// 依清單順序（只增不減，順序本身是紀錄的一部分）雜湊。
pub fn former_members_digest(former: &[FormerMember]) -> [u8; 32] {
    let mut m = Message::new("former-members/v3");
    for x in former {
        m = m.str(x.entity).str(x.role).bytes(x.signing_public_key).u64(x.removed_at);
    }
    sha256(&m.finish())
}

pub struct AccountRecord<'a> {
    pub version: u64,
    pub schema_version: u64,
    pub public_key: &'a [u8],
    pub signing_public_key: &'a [u8],
    pub encrypted_private_key: &'a [u8],
    pub recovery_wrapped_private_key: &'a [u8],
    pub kdf_salt: &'a [u8],
    pub kdf_memory_kib: u64,
    pub kdf_iterations: u64,
    pub kdf_parallelism: u64,
}

pub fn account_message(a: &AccountRecord) -> Vec<u8> {
    Message::new("account/v3")
        .u64(a.version)
        .u64(a.schema_version)
        .bytes(a.public_key)
        .bytes(a.signing_public_key)
        .bytes(&sha256(a.encrypted_private_key))
        .bytes(&sha256(a.recovery_wrapped_private_key))
        .bytes(a.kdf_salt)
        .u64(a.kdf_memory_kib)
        .u64(a.kdf_iterations)
        .u64(a.kdf_parallelism)
        .finish()
}

/// Vault 紀錄中被簽章涵蓋的欄位。`key_history` 是以目前 Vault Key 加密的舊 Vault Key 清單
/// （沒有輪替過則為空）。`rotation_pending`：有成員被移除後尚未輪替 Vault Key。
pub struct VaultRecord<'a> {
    pub vault_id: &'a str,
    pub version: u64,
    pub encrypted_metadata: &'a [u8],
    pub members_digest: &'a [u8; 32],
    pub former_members_digest: &'a [u8; 32],
    pub key_history: &'a [u8],
    pub rotation_pending: bool,
    pub signer: &'a str,
}

pub fn vault_message(v: &VaultRecord) -> Vec<u8> {
    Message::new("vault/v3")
        .str(v.vault_id)
        .u64(v.version)
        .bytes(&sha256(v.encrypted_metadata))
        .bytes(v.members_digest)
        .bytes(v.former_members_digest)
        .bytes(&sha256(v.key_history))
        .u64(v.rotation_pending as u64)
        .str(v.signer)
        .finish()
}

/// 輪替簽章金鑰時，**舊**金鑰對新的帳號訊息所做的簽章內容。與一般帳號簽章的標籤不同，
/// 所以舊金鑰的一般簽章不會被當成同意輪替。
pub fn account_rotation_message(old_signing_public_key: &[u8], account_message: &[u8]) -> Vec<u8> {
    Message::new("account-rotation/v3").bytes(old_signing_public_key).bytes(account_message).finish()
}

pub fn vault_delete_message(vault_id: &str, expected_version: u64, signer: &str) -> Vec<u8> {
    Message::new("vault-delete/v3").str(vault_id).u64(expected_version).str(signer).finish()
}

/// Item 的一個版本。第一版的 `prev_hash` 為全零。刪除標記的 `envelope` 為空。
/// `vault_version` 是寫入當時簽章者看到的 Vault 紀錄版本（成員名單的版本）。
pub struct ItemRecord<'a> {
    pub vault_id: &'a str,
    pub item_id: &'a str,
    pub version: u64,
    pub vault_version: u64,
    pub prev_hash: &'a [u8; 32],
    pub envelope: &'a [u8],
    pub deleted: bool,
    pub signer: &'a str,
}

pub fn item_message(r: &ItemRecord) -> Vec<u8> {
    let env_hash = if r.deleted { [0u8; 32] } else { sha256(r.envelope) };
    Message::new("item/v3")
        .str(r.vault_id)
        .str(r.item_id)
        .u64(r.version)
        .u64(r.vault_version)
        .bytes(r.prev_hash)
        .bytes(&env_hash)
        .u64(r.deleted as u64)
        .str(r.signer)
        .finish()
}

/// 該版本的雜湊，供下一版的 `prev_hash` 使用。
pub fn record_hash(item_msg: &[u8]) -> [u8; 32] {
    sha256(item_msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_reject_tampering() {
        let k = SigningKey::generate().unwrap();
        let vk = k.verifying_key();
        let sig = k.sign(b"msg");
        assert!(vk.verify(b"msg", &sig).is_ok());
        assert!(vk.verify(b"msg2", &sig).is_err());
        let mut bad = sig;
        bad[0] ^= 1;
        assert!(vk.verify(b"msg", &bad).is_err());
        assert!(SigningKey::generate().unwrap().verifying_key().verify(b"msg", &sig).is_err());
        assert!(vk.verify(b"msg", &sig[..63]).is_err());
    }

    #[test]
    fn labels_and_fields_are_unambiguous() {
        // 欄位邊界不同必須得到不同訊息（長度前綴）
        let a = Message::new("x").bytes(b"ab").bytes(b"c").finish();
        let b = Message::new("x").bytes(b"a").bytes(b"bc").finish();
        assert_ne!(a, b);
        // 不同 label 不可互換
        assert_ne!(Message::new("item/v3").u64(1).finish(), Message::new("vault/v3").u64(1).finish());
    }

    #[test]
    fn rotation_message_commits_to_the_old_key_and_the_account() {
        let a = account_rotation_message(&[1; 32], b"acct");
        assert_ne!(a, account_rotation_message(&[2; 32], b"acct"));
        assert_ne!(a, account_rotation_message(&[1; 32], b"other"));
        assert_ne!(a, b"acct".to_vec(), "a plain account signature must not double as consent to rotate");
    }

    fn vrec<'a>(md: &'a [u8; 32], fd: &'a [u8; 32], history: &'a [u8], pending: bool) -> VaultRecord<'a> {
        VaultRecord { vault_id: "v", version: 1, encrypted_metadata: b"m", members_digest: md, former_members_digest: fd, key_history: history, rotation_pending: pending, signer: "e" }
    }

    #[test]
    fn key_history_and_rotation_pending_are_signed() {
        let (d, f) = (members_digest(&[]), former_members_digest(&[]));
        let base = vault_message(&vrec(&d, &f, b"", false));
        assert_ne!(base, vault_message(&vrec(&d, &f, b"old keys", false)));
        assert_ne!(base, vault_message(&vrec(&d, &f, b"", true)));
    }

    #[test]
    fn former_members_are_signed_in_order() {
        let fm = |e, r, k, at| FormerMember { entity: e, role: r, signing_public_key: k, removed_at: at };
        let d = former_members_digest(&[fm("a", "writer", b"k1", 2), fm("b", "reader", b"k2", 3)]);
        assert_ne!(d, former_members_digest(&[fm("b", "reader", b"k2", 3), fm("a", "writer", b"k1", 2)]), "the order is part of the record");
        assert_ne!(d, former_members_digest(&[fm("a", "writer", b"k1", 2)]));
        assert_ne!(d, former_members_digest(&[fm("a", "writer", b"k1", 4), fm("b", "reader", b"k2", 3)]), "removed_at");
        assert_ne!(d, former_members_digest(&[fm("a", "reader", b"k1", 2), fm("b", "reader", b"k2", 3)]), "role");
        assert_ne!(d, former_members_digest(&[fm("a", "writer", b"kX", 2), fm("b", "reader", b"k2", 3)]), "signing key");
        assert_ne!(d, former_members_digest(&[]));
    }

    #[test]
    fn members_digest_is_order_independent_and_covers_every_field() {
        let m = |e, r, w, p, s| Member { entity: e, role: r, wrapped_vault_key: w, public_key: p, signing_public_key: s };
        let d1 = members_digest(&[m("a", "owner", b"k1", b"p1", b"s1"), m("b", "owner", b"k2", b"p2", b"s2")]);
        assert_eq!(d1, members_digest(&[m("b", "owner", b"k2", b"p2", b"s2"), m("a", "owner", b"k1", b"p1", b"s1")]));
        assert_ne!(d1, members_digest(&[m("a", "owner", b"k1", b"p1", b"s1"), m("b", "owner", b"kX", b"p2", b"s2")]), "wrapped key");
        assert_ne!(d1, members_digest(&[m("a", "owner", b"k1", b"p1", b"s1"), m("b", "reader", b"k2", b"p2", b"s2")]), "role");
        assert_ne!(d1, members_digest(&[m("a", "owner", b"k1", b"p1", b"s1"), m("b", "owner", b"k2", b"pX", b"s2")]), "public key");
        assert_ne!(d1, members_digest(&[m("a", "owner", b"k1", b"p1", b"s1"), m("b", "owner", b"k2", b"p2", b"sX")]), "signing public key");
        assert_ne!(d1, members_digest(&[m("a", "owner", b"k1", b"p1", b"s1")]));
    }

    fn irec<'a>(prev: &'a [u8; 32], env: &'a [u8], deleted: bool, vault_version: u64) -> ItemRecord<'a> {
        ItemRecord { vault_id: "v", item_id: "i", version: 2, vault_version, prev_hash: prev, envelope: env, deleted, signer: "e" }
    }

    #[test]
    fn deleted_marker_cannot_carry_an_envelope_and_flag_is_signed() {
        let z = [0u8; 32];
        let live = item_message(&irec(&z, b"env", false, 1));
        let tomb = item_message(&irec(&z, b"env", true, 1));
        assert_ne!(live, tomb);
        assert_eq!(tomb, item_message(&irec(&z, b"other", true, 1)));
    }

    #[test]
    fn the_vault_version_an_item_was_written_under_is_signed() {
        let z = [0u8; 32];
        assert_ne!(item_message(&irec(&z, b"env", false, 1)), item_message(&irec(&z, b"env", false, 2)));
    }
}
