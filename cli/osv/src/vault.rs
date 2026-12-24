//! Vault 的密碼學：Vault Key 以成員公鑰包裝，名稱等 metadata 以 Vault Key 加密。

use anyhow::{Result, bail};
use crate::keys::AccountKeys;
use crate::seen::PinStatus;
use crypto::{SymmetricKey, aead, identity::ShareCode, sign::{self, VerifyingKey}, wrap};
use serde::{Deserialize, Serialize};

pub const MAX_NAME_CHARS: usize = 100;
pub const ROLE_OWNER: &str = "owner";
pub const ROLE_WRITER: &str = "writer";
pub const ROLE_READER: &str = "reader";
/// 與外掛一致（members.go 的 maxMembersPerVault）。
pub const MAX_MEMBERS: usize = 20;

/// 客戶端產生的 128-bit 隨機 ID（32 位小寫十六進位），Vault 與 Item 共用。
pub fn new_id() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("random: {e}"))?;
    Ok(data_encoding::HEXLOWER.encode(&b))
}

pub fn is_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultMeta {
    pub schema_version: u32,
    pub name: String,
}

fn aad_key(vault_id: &str) -> Vec<u8> {
    [b"osv/vault-key/v1".as_slice(), vault_id.as_bytes()].concat()
}
fn aad_history(vault_id: &str) -> Vec<u8> {
    [b"osv/vault-key-history/v1".as_slice(), vault_id.as_bytes()].concat()
}
fn aad_meta(vault_id: &str) -> Vec<u8> {
    [b"osv/vault-meta/v1".as_slice(), vault_id.as_bytes()].concat()
}

pub fn check_name(name: &str) -> Result<()> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > MAX_NAME_CHARS || n.chars().any(char::is_control) {
        bail!("invalid name (1-{MAX_NAME_CHARS} characters, no control characters)");
    }
    Ok(())
}

/// Vault 的一名成員及以其公鑰包裝的 Vault Key。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub entity: String,
    pub role: String,
    pub wrapped_vault_key: Vec<u8>,
    /// 成員的兩把公鑰，寫進 owner 簽章的名單。
    pub public_key: Vec<u8>,
    pub signing_public_key: Vec<u8>,
}

/// 被移除的成員。他在 `removed_at` 之前的 Vault 版本下寫的內容仍然有效。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormerMember {
    pub entity: String,
    pub role: String,
    pub signing_public_key: Vec<u8>,
    pub removed_at: u64,
}

/// 伺服器上的 Vault 紀錄，連同擁有者的簽章（ADR-0004）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedVault {
    pub version: u64,
    pub encrypted_metadata: Vec<u8>,
    pub members: Vec<Member>,
    /// 只增不減，順序是紀錄的一部分。
    pub former_members: Vec<FormerMember>,
    /// 舊 Vault Key，以目前的 Vault Key 加密（輪替過才有）。
    pub key_history: Vec<u8>,
    /// 有成員被移除後尚未輪替 Vault Key。
    pub rotation_pending: bool,
    pub signer: String,
    pub signature: Vec<u8>,
}

impl SignedVault {
    pub fn member(&self, entity: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.entity == entity)
    }

    /// 名單裡唯一的 owner，而且必須就是簽署這份紀錄的人（只有 owner 能改 Vault 紀錄）。
    /// 還沒有驗證簽章，也還沒有信任這個 owner 的公鑰。
    pub fn owner(&self, vault_id: &str) -> Result<&Member> {
        let mut owners = self.members.iter().filter(|m| m.role == ROLE_OWNER);
        let (Some(o), None) = (owners.next(), owners.next()) else {
            bail!("vault {vault_id}: the member list must have exactly one owner");
        };
        if o.entity != self.signer {
            bail!("vault {vault_id}: not signed by its owner");
        }
        Ok(o)
    }

    /// 簽章訊息；也是 Seen-state 記錄的雜湊的來源。
    pub fn message(&self, vault_id: &str) -> Vec<u8> {
        let ms: Vec<sign::Member> = self
            .members
            .iter()
            .map(|m| sign::Member {
                entity: &m.entity,
                role: &m.role,
                wrapped_vault_key: &m.wrapped_vault_key,
                public_key: &m.public_key,
                signing_public_key: &m.signing_public_key,
            })
            .collect();
        let fs: Vec<sign::FormerMember> = self
            .former_members
            .iter()
            .map(|f| sign::FormerMember { entity: &f.entity, role: &f.role, signing_public_key: &f.signing_public_key, removed_at: f.removed_at })
            .collect();
        sign::vault_message(&sign::VaultRecord {
            vault_id,
            version: self.version,
            encrypted_metadata: &self.encrypted_metadata,
            members_digest: &sign::members_digest(&ms),
            former_members_digest: &sign::former_members_digest(&fs),
            key_history: &self.key_history,
            rotation_pending: self.rotation_pending,
            signer: &self.signer,
        })
    }
}

/// 擁有者自己的名單項目：公鑰就是自己目前的兩把公鑰。
fn owner_member(keys: &AccountKeys, entity: &str, wrapped_vault_key: Vec<u8>) -> Member {
    Member {
        entity: entity.into(),
        role: "owner".into(),
        wrapped_vault_key,
        public_key: keys.public_key().to_bytes().to_vec(),
        signing_public_key: keys.verifying_key().to_bytes().to_vec(),
    }
}

/// 建立新的 Vault（版本 1），擁有者為 `entity`，並由擁有者簽章。
pub fn create(keys: &AccountKeys, entity: &str, vault_id: &str, name: &str) -> Result<SignedVault> {
    check_name(name)?;
    let vk = SymmetricKey::generate()?;
    let meta = VaultMeta { schema_version: 1, name: name.trim().to_string() };
    let enc = aead::encrypt(&vk, &aad_meta(vault_id), &serde_json::to_vec(&meta)?)?;
    let wrapped = wrap::wrap_key(&keys.public_key(), &aad_key(vault_id), &vk)?;
    let mut v = SignedVault {
        version: 1,
        encrypted_metadata: enc,
        members: vec![owner_member(keys, entity, wrapped)],
        former_members: vec![],
        key_history: vec![],
        rotation_pending: false,
        signer: entity.into(),
        signature: vec![],
    };
    v.signature = keys.signing.sign(&v.message(vault_id)).to_vec();
    Ok(v)
}

/// 解開後的 Vault。
pub struct OpenedVault {
    /// 目前的 Vault Key（新寫入的內容用它加密）。
    pub key: SymmetricKey,
    /// 舊的 Vault Key，新到舊；讀輪替前的歷史版本用。
    pub older: Vec<SymmetricKey>,
    pub meta: VaultMeta,
    /// 簽章訊息的雜湊（Seen-state 用）。
    pub hash: [u8; 32],
    /// 簽署這份紀錄的金鑰世代：0 是目前的，越大越舊。
    pub generation: usize,
    /// 這個 Vault 還在舊的金鑰底下（輪替尚未搬移到它）。
    pub needs_rotation: bool,
    pub version: u64,
}

/// 驗證簽章後才解開 Vault。HPKE 的 Base 模式不認證發送者，伺服器可以替任何公鑰包裝出
/// 「合法」的 Vault Key，所以信任必須來自簽章：
/// - 自己是 owner：簽章必須出自自己的簽章金鑰（目前或歷史）。
/// - 別人是 owner：簽章必須出自名單裡 owner 的簽章公鑰，而那把公鑰必須是使用者在伺服器以外核對並釘選過的
///   （`owner_pin` 必須是 `Matches`）。名單是 owner 簽的，所以名單裡其他成員的公鑰也因此可信。
///
/// 簽章世代不是 0 的紀錄是輪替前簽的：呼叫端決定這時是否接受（輪替進行中才接受）。
pub fn open(keys: &AccountKeys, entity: &str, vault_id: &str, rec: &SignedVault, owner_pin: &PinStatus) -> Result<OpenedVault> {
    let bad = |what: &str| anyhow::anyhow!("vault {vault_id}: {what}");
    let msg = rec.message(vault_id);
    let owner = rec.owner(vault_id)?;
    let generation = if owner.entity == entity {
        std::iter::once(keys.verifying_key())
            .chain(keys.history.iter().map(|h| h.verifying.clone()))
            .position(|vk| vk.verify(&msg, &rec.signature).is_ok())
            .ok_or_else(|| bad("invalid signature; this vault was not created by you (the server may have forged it)"))?
    } else {
        if *owner_pin != PinStatus::Matches {
            return Err(bad("the owner's keys have not been verified by you; see `osv invitations`"));
        }
        VerifyingKey::from_bytes(&owner.signing_public_key)
            .and_then(|vk| vk.verify(&msg, &rec.signature))
            .map_err(|_| bad("invalid signature; this vault was not signed by its owner (the server may have forged it)"))?;
        0
    };
    if rec.signer != owner.entity {
        return Err(bad("signed under a different identity"));
    }
    let me = rec.members.iter().find(|m| m.entity == entity).ok_or_else(|| bad("you are not a member"))?;
    let (idx, vk) = keys
        .encryption_candidates()
        .enumerate()
        .find_map(|(i, k)| wrap::unwrap_key(k, &aad_key(vault_id), &me.wrapped_vault_key).ok().map(|vk| (i, vk)))
        .ok_or_else(|| bad("cannot decrypt key"))?;
    let plain = aead::decrypt(&vk, &aad_meta(vault_id), &rec.encrypted_metadata).map_err(|_| bad("cannot decrypt metadata"))?;
    let meta: VaultMeta = serde_json::from_slice(&plain).map_err(|_| bad("cannot decrypt metadata"))?;
    let mut older = vec![];
    if !rec.key_history.is_empty() {
        let raw = aead::decrypt(&vk, &aad_history(vault_id), &rec.key_history).map_err(|_| bad("cannot decrypt key history"))?;
        if raw.len() % 32 != 0 {
            return Err(bad("corrupt key history"));
        }
        older = raw.chunks(32).map(|c| SymmetricKey::from_bytes(c.try_into().unwrap())).collect();
    }
    Ok(OpenedVault { key: vk, older, meta, hash: sign::sha256(&msg), generation, needs_rotation: generation != 0 || idx != 0, version: rec.version })
}

/// 帳號金鑰輪替時搬移一個自己擁有的 Vault：換新的 Vault Key，metadata 重新加密，
/// 自己的名單項目換成新的兩把公鑰，其他成員用名單裡他們的公鑰重新包裝，
/// 舊 Vault Key 以新的加密後留在歷史裡。自己舊的簽章公鑰記進 `former_members`，
/// 成員才驗證得了舊金鑰簽的歷史版本。名單與被移除者的紀錄原樣保留。
/// 回傳的紀錄版本為 `rec.version + 1`，由新的簽章金鑰簽署。
pub fn rotate(new_keys: &AccountKeys, entity: &str, vault_id: &str, rec: &SignedVault, opened: &OpenedVault) -> Result<SignedVault> {
    let owner = rec.owner(vault_id)?;
    if owner.entity != entity {
        bail!("only the owner of a vault can move it to new keys");
    }
    let old_signing = owner.signing_public_key.clone();
    let vk = SymmetricKey::generate()?;
    let mut v = rec.clone();
    v.version += 1;
    v.encrypted_metadata = aead::encrypt(&vk, &aad_meta(vault_id), &serde_json::to_vec(&opened.meta)?)?;
    for m in &mut v.members {
        if m.entity == entity {
            m.public_key = new_keys.public_key().to_bytes().to_vec();
            m.signing_public_key = new_keys.verifying_key().to_bytes().to_vec();
        }
        let to = wrap::PublicKey::from_bytes(&m.public_key)?;
        m.wrapped_vault_key = wrap::wrap_key(&to, &aad_key(vault_id), &vk)?;
    }
    if old_signing != new_keys.verifying_key().to_bytes() {
        v.former_members.push(FormerMember { entity: entity.into(), role: ROLE_OWNER.into(), signing_public_key: old_signing, removed_at: v.version });
    }
    let mut raw = zeroize::Zeroizing::new(Vec::with_capacity(32 * (1 + opened.older.len())));
    raw.extend_from_slice(opened.key.as_bytes());
    for k in &opened.older {
        raw.extend_from_slice(k.as_bytes());
    }
    v.key_history = aead::encrypt(&vk, &aad_history(vault_id), &raw)?;
    v.signer = entity.into();
    v.signature = new_keys.signing.sign(&v.message(vault_id)).to_vec();
    Ok(v)
}

/// owner 重新認可一位輪替過帳號金鑰的成員：名單裡換成他的新公鑰，Vault Key 以新公鑰重新包裝，
/// 他舊的簽章公鑰記進 `former_members`（`removed_at` 是新的 Vault 版本），他之前寫的版本才驗證得了。
/// 呼叫端必須已經讓使用者核對過 `new` 的 Fingerprint。
pub fn rekey_member(keys: &AccountKeys, entity: &str, vault_id: &str, rec: &SignedVault, vault_key: &SymmetricKey, new: &ShareCode) -> Result<SignedVault> {
    if rec.owner(vault_id)?.entity != entity {
        bail!("only the owner of a vault can change its members");
    }
    let cur = rec.member(&new.entity).ok_or_else(|| anyhow::anyhow!("{} is not a member of this vault", new.entity))?.clone();
    if new.entity == entity {
        bail!("you cannot re-key yourself here");
    }
    if cur.public_key == new.public_key && cur.signing_public_key == new.signing_public_key {
        bail!("{} is already using these keys in this vault; nothing to approve", new.entity);
    }
    let to = wrap::PublicKey::from_bytes(&new.public_key)?;
    let mut v = rec.clone();
    v.version += 1;
    let m = v.members.iter_mut().find(|m| m.entity == new.entity).expect("member exists");
    m.public_key = new.public_key.to_vec();
    m.signing_public_key = new.signing_public_key.to_vec();
    m.wrapped_vault_key = wrap::wrap_key(&to, &aad_key(vault_id), vault_key)?;
    if cur.signing_public_key != new.signing_public_key {
        v.former_members.push(FormerMember { entity: cur.entity, role: cur.role, signing_public_key: cur.signing_public_key, removed_at: v.version });
    }
    v.signer = entity.into();
    v.signature = keys.signing.sign(&v.message(vault_id)).to_vec();
    Ok(v)
}

/// owner 邀請一位成員：把 Vault Key 以對方的公鑰包裝，簽新名單（版本 + 1）。
/// 呼叫端必須已經讓使用者核對過 `invitee` 的 Fingerprint。其他欄位（metadata、歷史、被移除者）原樣保留。
pub fn add_member(keys: &AccountKeys, entity: &str, vault_id: &str, rec: &SignedVault, vault_key: &SymmetricKey, invitee: &ShareCode, role: &str) -> Result<SignedVault> {
    if rec.owner(vault_id)?.entity != entity {
        bail!("only the owner of a vault can change its members");
    }
    if role != ROLE_WRITER && role != ROLE_READER {
        bail!("role must be {ROLE_WRITER} or {ROLE_READER}");
    }
    if invitee.entity == entity {
        bail!("you cannot invite yourself");
    }
    if rec.member(&invitee.entity).is_some() {
        bail!("{} is already a member of this vault", invitee.entity);
    }
    if rec.members.len() >= MAX_MEMBERS {
        bail!("a vault can have at most {MAX_MEMBERS} members");
    }
    let to = wrap::PublicKey::from_bytes(&invitee.public_key)?;
    let mut v = rec.clone();
    v.version += 1;
    v.members.push(Member {
        entity: invitee.entity.clone(),
        role: role.into(),
        wrapped_vault_key: wrap::wrap_key(&to, &aad_key(vault_id), vault_key)?,
        public_key: invitee.public_key.to_vec(),
        signing_public_key: invitee.signing_public_key.to_vec(),
    });
    v.signer = entity.into();
    v.signature = keys.signing.sign(&v.message(vault_id)).to_vec();
    Ok(v)
}

/// owner 移除成員：從名單拿掉，記進 `former_members`（`removed_at` 是新的 Vault 版本），
/// 並把 `rotation_pending` 設為 true。被移除者手上的 Vault Key 還有效，所以只是「提醒」輪替。
pub fn remove_member(keys: &AccountKeys, entity: &str, vault_id: &str, rec: &SignedVault, target: &str) -> Result<SignedVault> {
    let owner = rec.owner(vault_id)?;
    if owner.entity != entity {
        bail!("only the owner of a vault can change its members");
    }
    if target == owner.entity {
        bail!("the owner cannot be removed from their own vault");
    }
    let gone = rec.member(target).ok_or_else(|| anyhow::anyhow!("{target} is not a member of this vault"))?.clone();
    let mut v = rec.clone();
    v.version += 1;
    v.members.retain(|m| m.entity != target);
    v.former_members.push(FormerMember { entity: gone.entity, role: gone.role, signing_public_key: gone.signing_public_key, removed_at: v.version });
    v.rotation_pending = true;
    v.signer = entity.into();
    v.signature = keys.signing.sign(&v.message(vault_id)).to_vec();
    Ok(v)
}

/// 單一 Vault 的 Vault Key 輪替，第一步：換新的 Vault Key，metadata 重新加密，把新的包裝給每位目前的成員，
/// 舊 Vault Key 以新的加密後接在 `key_history`。`rotation_pending` 維持為 true，直到 Item 都搬完（`finish_key_rotation`）。
pub fn rotate_key(keys: &AccountKeys, entity: &str, vault_id: &str, rec: &SignedVault, opened: &OpenedVault) -> Result<SignedVault> {
    if rec.owner(vault_id)?.entity != entity {
        bail!("only the owner of a vault can rotate its key");
    }
    let vk = SymmetricKey::generate()?;
    let mut v = rec.clone();
    v.version += 1;
    v.encrypted_metadata = aead::encrypt(&vk, &aad_meta(vault_id), &serde_json::to_vec(&opened.meta)?)?;
    for m in &mut v.members {
        let to = wrap::PublicKey::from_bytes(&m.public_key)?;
        m.wrapped_vault_key = wrap::wrap_key(&to, &aad_key(vault_id), &vk)?;
    }
    let mut raw = zeroize::Zeroizing::new(Vec::with_capacity(32 * (1 + opened.older.len())));
    raw.extend_from_slice(opened.key.as_bytes());
    for k in &opened.older {
        raw.extend_from_slice(k.as_bytes());
    }
    v.key_history = aead::encrypt(&vk, &aad_history(vault_id), &raw)?;
    v.rotation_pending = true;
    v.signer = entity.into();
    v.signature = keys.signing.sign(&v.message(vault_id)).to_vec();
    Ok(v)
}

/// 第三步：Item 都搬完之後清除 `rotation_pending`（版本 + 1，其他原樣）。
pub fn finish_key_rotation(keys: &AccountKeys, entity: &str, vault_id: &str, rec: &SignedVault) -> Result<SignedVault> {
    if rec.owner(vault_id)?.entity != entity {
        bail!("only the owner of a vault can rotate its key");
    }
    let mut v = rec.clone();
    v.version += 1;
    v.rotation_pending = false;
    v.signer = entity.into();
    v.signature = keys.signing.sign(&v.message(vault_id)).to_vec();
    Ok(v)
}

/// 為什麼一個簽章者的簽章不被接受。
#[derive(Debug, PartialEq, Eq)]
pub enum SignerRefusal {
    NotAMember,
    ReadOnly,
    RemovedBefore { removed_at: u64 },
}

impl std::fmt::Display for SignerRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAMember => f.write_str("signed by someone who is not a member of this vault"),
            Self::ReadOnly => f.write_str("signed by a reader, who may not write"),
            Self::RemovedBefore { removed_at } => write!(f, "signed by a former member after their removal (vault version {removed_at})"),
        }
    }
}

/// 一個 Item 版本的簽章者可以用哪些公鑰驗證：目前名單裡 writer 以上的成員，加上被移除的成員
/// 在被移除之前（`vault_version` 小於 `removed_at`）簽的。回傳可驗證的公鑰候選。
pub fn signer_keys(rec: &SignedVault, signer: &str, vault_version: u64) -> Result<Vec<VerifyingKey>, SignerRefusal> {
    let mut out = vec![];
    let mut refusal = SignerRefusal::NotAMember;
    if let Some(m) = rec.member(signer) {
        if m.role == ROLE_READER {
            refusal = SignerRefusal::ReadOnly;
        } else if let Ok(k) = VerifyingKey::from_bytes(&m.signing_public_key) {
            out.push(k);
        }
    }
    for f in rec.former_members.iter().filter(|f| f.entity == signer) {
        if vault_version < f.removed_at {
            if let Ok(k) = VerifyingKey::from_bytes(&f.signing_public_key) {
                out.push(k);
            }
        } else if out.is_empty() {
            refusal = SignerRefusal::RemovedBefore { removed_at: f.removed_at };
        }
    }
    if out.is_empty() { Err(refusal) } else { Ok(out) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 自己是 owner 的 Vault 不看釘選。
    fn open(k: &AccountKeys, e: &str, id: &str, r: &SignedVault) -> Result<OpenedVault> {
        super::open(k, e, id, r, &PinStatus::Unpinned)
    }

    fn keys() -> AccountKeys {
        AccountKeys::generate().unwrap()
    }

    #[test]
    fn roundtrip_and_binding() {
        let k = keys();
        let id = new_id().unwrap();
        let v = create(&k, "me", &id, "  Personal ").unwrap();
        let o = open(&k, "me", &id, &v).unwrap();
        assert_eq!(o.meta.name, "Personal");
        assert!(!o.needs_rotation && o.generation == 0 && o.older.is_empty());

        // 換到別的 Vault ID 下就驗不過（簽章與 AAD 都綁 ID）
        assert!(open(&k, "me", &new_id().unwrap(), &v).is_err());
        // 別的 Account 打不開
        assert!(open(&keys(), "me", &id, &v).is_err());
        // 別的身分簽的也不接受
        assert!(open(&k, "someone-else", &id, &v).is_err());
    }

    /// F1：伺服器只知道公鑰，不能造出客戶端會接受的 Vault。
    #[test]
    fn a_vault_forged_by_the_server_is_rejected() {
        let victim = keys();
        let id = new_id().unwrap();
        // 伺服器用自己的簽章金鑰（它沒有受害者的）和受害者的公鑰造一個
        let server = keys();
        let mut forged = create(&server, "me", &id, "Personal").unwrap();
        forged.members[0].wrapped_vault_key = wrap::wrap_key(&victim.public_key(), &aad_key(&id), &SymmetricKey::generate().unwrap()).unwrap();
        forged.signature = server.signing.sign(&forged.message(&id)).to_vec();
        assert!(open(&victim, "me", &id, &forged).is_err());
        // 沒有簽章、隨便的簽章
        forged.signature = vec![];
        assert!(open(&victim, "me", &id, &forged).is_err());
        forged.signature = vec![7; 64];
        assert!(open(&victim, "me", &id, &forged).is_err());
    }

    #[test]
    fn tampering_with_a_signed_vault_is_detected() {
        let k = keys();
        let id = new_id().unwrap();
        let v = create(&k, "me", &id, "Personal").unwrap();

        let mut t = v.clone();
        t.version = 2;
        assert!(open(&k, "me", &id, &t).is_err(), "version is signed");
        let mut t = v.clone();
        t.encrypted_metadata[0] ^= 1;
        assert!(open(&k, "me", &id, &t).is_err(), "metadata is signed");
        let mut t = v.clone();
        t.members[0].role = "reader".into();
        assert!(open(&k, "me", &id, &t).is_err(), "roles are signed");
        let mut t = v.clone();
        t.members.push(Member { entity: "mallory".into(), role: "owner".into(), wrapped_vault_key: vec![1; 60], public_key: vec![2; 32], signing_public_key: vec![3; 32] });
        assert!(open(&k, "me", &id, &t).is_err(), "added members are signed");
        let mut t = v.clone();
        t.members[0].public_key[0] ^= 1;
        assert!(open(&k, "me", &id, &t).is_err(), "member public keys are signed");
        let mut t = v.clone();
        t.members[0].signing_public_key[0] ^= 1;
        assert!(open(&k, "me", &id, &t).is_err(), "member signing keys are signed");
        let mut t = v.clone();
        t.rotation_pending = true;
        assert!(open(&k, "me", &id, &t).is_err(), "rotation_pending is signed");
        let mut t = v.clone();
        t.former_members.push(FormerMember { entity: "mallory".into(), role: "writer".into(), signing_public_key: vec![9; 32], removed_at: 2 });
        assert!(open(&k, "me", &id, &t).is_err(), "former members are signed");
        // metadata 與 key 不能跨 Vault 拼湊
        let other = create(&k, "me", &id, "Other").unwrap();
        let mut t = v.clone();
        t.members = other.members.clone();
        assert!(open(&k, "me", &id, &t).is_err());
    }

    #[test]
    fn names_and_ids() {
        assert!(check_name("").is_err());
        assert!(check_name("   ").is_err());
        assert!(check_name("a\nb").is_err());
        assert!(check_name(&"x".repeat(101)).is_err());
        assert!(check_name("工作").is_ok());
        let id = new_id().unwrap();
        assert!(is_id(&id) && id.len() == 32);
        assert!(!is_id("ABC") && !is_id(&id.to_uppercase()));
        assert_ne!(new_id().unwrap(), new_id().unwrap());
    }

    #[test]
    fn server_never_sees_the_name() {
        let id = new_id().unwrap();
        let v = create(&keys(), "me", &id, "Super Secret Vault Name").unwrap();
        for blob in [&v.encrypted_metadata, &v.members[0].wrapped_vault_key] {
            assert!(!blob.windows(5).any(|w| w == b"Super"));
        }
    }

    // ---- 輪替 ----

    #[test]
    fn rotating_a_vault_keeps_old_keys_readable_and_cuts_off_the_old_ones() {
        let old_keys = keys();
        let id = new_id().unwrap();
        let v1 = create(&old_keys, "me", &id, "Personal").unwrap();
        let o1 = open(&old_keys, "me", &id, &v1).unwrap();

        let new_keys = old_keys.rotate().unwrap();
        // 輪替進行中：還握有舊私鑰，所以尚未搬移的 Vault 仍然讀得到，並被標為需要輪替
        let pending = open(&new_keys, "me", &id, &v1).unwrap();
        assert!(pending.needs_rotation && pending.generation == 1);
        assert_eq!(pending.key.as_bytes(), o1.key.as_bytes());

        let v2 = rotate(&new_keys, "me", &id, &v1, &pending).unwrap();
        assert_eq!(v2.version, 2);
        let o2 = open(&new_keys, "me", &id, &v2).unwrap();
        assert!(!o2.needs_rotation && o2.generation == 0);
        assert_ne!(o2.key.as_bytes(), o1.key.as_bytes(), "a fresh vault key");
        assert_eq!(o2.older.len(), 1);
        assert_eq!(o2.older[0].as_bytes(), o1.key.as_bytes(), "the previous key stays in the history");
        assert_eq!(o2.meta.name, "Personal");

        // 舊金鑰（外洩的那一組）打不開新的 Vault：簽章與包裝都不是它的
        assert!(open(&old_keys, "me", &id, &v2).is_err());
        // 歷史再輪替一次：兩把舊的都在
        let newer = new_keys.rotate().unwrap();
        let v3 = rotate(&newer, "me", &id, &v2, &open(&newer, "me", &id, &v2).unwrap()).unwrap();
        let o3 = open(&newer, "me", &id, &v3).unwrap();
        assert_eq!(o3.older.len(), 2);
        assert_eq!(o3.older[1].as_bytes(), o1.key.as_bytes());
        assert_eq!(o3.older[0].as_bytes(), o2.key.as_bytes());
    }

    #[test]
    fn after_rotation_completes_the_legacy_private_key_is_gone() {
        let old_keys = keys();
        let id = new_id().unwrap();
        let v1 = create(&old_keys, "me", &id, "Personal").unwrap();
        let new_keys = old_keys.rotate().unwrap().without_legacy().unwrap();
        // 沒搬移的 Vault 在完成後解不開（舊私鑰已丟棄）；搬移是完成的前提
        assert!(open(&new_keys, "me", &id, &v1).is_err());
    }

    #[test]
    fn a_swapped_key_history_is_detected() {
        let k = keys();
        let id = new_id().unwrap();
        let v0 = create(&k, "me", &id, "P").unwrap();
        let o = open(&k, "me", &id, &v0).unwrap();
        let nk = k.rotate().unwrap();
        let mut v = rotate(&nk, "me", &id, &v0, &o).unwrap();
        v.key_history[0] ^= 1;
        assert!(open(&nk, "me", &id, &v).is_err(), "history is covered by the signature");
    }

    fn roster(k: &AccountKeys, id: &str) -> (SignedVault, AccountKeys, AccountKeys) {
        let (writer, reader) = (keys(), keys());
        let mut v = create(k, "owner", id, "T").unwrap();
        let mk = |e: &str, role: &str, a: &AccountKeys| Member {
            entity: e.into(), role: role.into(), wrapped_vault_key: vec![1; 60],
            public_key: a.public_key().to_bytes().to_vec(), signing_public_key: a.verifying_key().to_bytes().to_vec(),
        };
        v.members.push(mk("writer", ROLE_WRITER, &writer));
        v.members.push(mk("reader", ROLE_READER, &reader));
        (v, writer, reader)
    }

    #[test]
    fn who_may_have_signed_an_item() {
        let k = keys();
        let id = new_id().unwrap();
        let (mut v, writer, reader) = roster(&k, &id);
        let key_of = |a: &AccountKeys| a.verifying_key();
        // owner 與 writer 可以，reader 與陌生人不行
        assert_eq!(signer_keys(&v, "owner", 1).unwrap(), vec![key_of(&k)]);
        assert_eq!(signer_keys(&v, "writer", 1).unwrap(), vec![key_of(&writer)]);
        assert_eq!(signer_keys(&v, "reader", 1).unwrap_err(), SignerRefusal::ReadOnly);
        assert_eq!(signer_keys(&v, "stranger", 1).unwrap_err(), SignerRefusal::NotAMember);
        let _ = reader;
        // writer 被移除（在 Vault 版本 5）：5 之前簽的有效，5 以後無效
        let gone = v.members.remove(1);
        v.former_members.push(FormerMember { entity: "writer".into(), role: gone.role, signing_public_key: gone.signing_public_key, removed_at: 5 });
        assert_eq!(signer_keys(&v, "writer", 4).unwrap(), vec![key_of(&writer)]);
        assert_eq!(signer_keys(&v, "writer", 5).unwrap_err(), SignerRefusal::RemovedBefore { removed_at: 5 });
        assert_eq!(signer_keys(&v, "writer", 99).unwrap_err(), SignerRefusal::RemovedBefore { removed_at: 5 });
    }

    #[test]
    fn a_member_who_was_removed_and_added_back_can_use_both_eras() {
        let k = keys();
        let id = new_id().unwrap();
        let (mut v, writer, _) = roster(&k, &id);
        let newer = keys();
        let gone = v.members.remove(1);
        v.former_members.push(FormerMember { entity: "writer".into(), role: gone.role.clone(), signing_public_key: gone.signing_public_key.clone(), removed_at: 5 });
        v.members.push(Member { signing_public_key: newer.verifying_key().to_bytes().to_vec(), ..gone });
        // 舊時代：只認舊金鑰；現在：現在的金鑰（新的），但不接受「被移除之後仍用舊金鑰」的新版本
        let at4 = signer_keys(&v, "writer", 4).unwrap();
        assert!(at4.contains(&writer.verifying_key()) && at4.contains(&newer.verifying_key()));
        let at9 = signer_keys(&v, "writer", 9).unwrap();
        assert_eq!(at9, vec![newer.verifying_key()]);
    }

    #[test]
    fn only_the_owner_adds_members_and_only_valid_ones() {
        let k = keys();
        let id = new_id().unwrap();
        let v = create(&k, "owner", &id, "T").unwrap();
        let opened = open(&k, "owner", &id, &v).unwrap();
        let invitee = keys();
        let sc = ShareCode::new("bob", &invitee.public_key(), &invitee.verifying_key()).unwrap();
        let v2 = add_member(&k, "owner", &id, &v, &opened.key, &sc, ROLE_READER).unwrap();
        assert_eq!(v2.version, 2);
        assert_eq!(v2.member("bob").unwrap().role, ROLE_READER);
        // 新成員的 Vault Key 只有他自己解得開，而且是同一把
        let theirs = wrap::unwrap_key(&invitee.encryption, &aad_key(&id), &v2.member("bob").unwrap().wrapped_vault_key).unwrap();
        assert_eq!(theirs.as_bytes(), opened.key.as_bytes());
        assert!(wrap::unwrap_key(&k.encryption, &aad_key(&id), &v2.member("bob").unwrap().wrapped_vault_key).is_err());
        // 簽章、名單與版本都被涵蓋
        assert!(open(&k, "owner", &id, &v2).is_ok());
        let mut t = v2.clone();
        t.members[1].role = ROLE_WRITER.into();
        assert!(open(&k, "owner", &id, &t).is_err(), "roles are signed");
        // 非 owner、重複、自己、無效角色、超過上限
        assert!(add_member(&invitee, "bob", &id, &v2, &opened.key, &sc, ROLE_READER).is_err());
        assert!(add_member(&k, "owner", &id, &v2, &opened.key, &sc, ROLE_READER).is_err());
        let me = ShareCode::new("owner", &k.public_key(), &k.verifying_key()).unwrap();
        assert!(add_member(&k, "owner", &id, &v, &opened.key, &me, ROLE_READER).is_err());
        assert!(add_member(&k, "owner", &id, &v, &opened.key, &sc, ROLE_OWNER).is_err());
        let mut full = v.clone();
        for i in 0..MAX_MEMBERS - 1 {
            full.members.push(Member { entity: format!("m{i}"), role: ROLE_READER.into(), wrapped_vault_key: vec![1], public_key: vec![0; 32], signing_public_key: vec![0; 32] });
        }
        assert!(add_member(&k, "owner", &id, &full, &opened.key, &sc, ROLE_READER).is_err());
    }

    #[test]
    fn a_non_owner_trusts_the_vault_only_through_a_verified_owner_key() {
        let (owner, bob) = (keys(), keys());
        let id = new_id().unwrap();
        let v = create(&owner, "owner", &id, "Shared").unwrap();
        let o = open(&owner, "owner", &id, &v).unwrap();
        let sc = ShareCode::new("bob", &bob.public_key(), &bob.verifying_key()).unwrap();
        let v = add_member(&owner, "owner", &id, &v, &o.key, &sc, ROLE_WRITER).unwrap();
        // 釘選沒有核對過就不解密
        for status in [PinStatus::Unpinned, PinStatus::Changed(crate::seen::Pin { public_key: [0; 32], signing_public_key: [0; 32] })] {
            assert!(super::open(&bob, "bob", &id, &v, &status).is_err());
        }
        let opened = super::open(&bob, "bob", &id, &v, &PinStatus::Matches).unwrap();
        assert_eq!((opened.meta.name.as_str(), opened.generation), ("Shared", 0));
        assert_eq!(opened.key.as_bytes(), o.key.as_bytes());
        // owner 以外的人簽的名單（例如 writer 自己改成 owner）不行
        let mut forged = v.clone();
        forged.members[1].role = ROLE_OWNER.into();
        forged.signer = "bob".into();
        forged.signature = bob.signing.sign(&forged.message(&id)).to_vec();
        assert!(super::open(&bob, "bob", &id, &forged, &PinStatus::Matches).is_err(), "two owners");
        let mut forged = v.clone();
        forged.signer = "bob".into();
        forged.signature = bob.signing.sign(&forged.message(&id)).to_vec();
        assert!(super::open(&bob, "bob", &id, &forged, &PinStatus::Matches).is_err(), "not signed by the owner");
    }

    #[test]
    fn an_owner_rotation_keeps_the_members_and_records_the_retired_signing_key() {
        let (old, bob) = (keys(), keys());
        let id = new_id().unwrap();
        let v = create(&old, "owner", &id, "Shared").unwrap();
        let o = open(&old, "owner", &id, &v).unwrap();
        let sc = ShareCode::new("bob", &bob.public_key(), &bob.verifying_key()).unwrap();
        let v = add_member(&old, "owner", &id, &v, &o.key, &sc, ROLE_WRITER).unwrap();
        let new = old.rotate().unwrap();
        let pending = open(&new, "owner", &id, &v).unwrap();
        let v2 = rotate(&new, "owner", &id, &v, &pending).unwrap();
        assert_eq!(v2.version, v.version + 1);
        assert_eq!(v2.members.len(), 2, "members are kept");
        // owner 的金鑰換了：Bob 手上的釘選是舊的，核對新指紋之前不能解開
        let stale = PinStatus::Changed(crate::seen::Pin { public_key: old.public_key().to_bytes(), signing_public_key: old.verifying_key().to_bytes() });
        assert!(super::open(&bob, "bob", &id, &v2, &stale).is_err());
        // owner 自己名單裡的公鑰換成新的，舊的簽章公鑰留在 former_members
        let me = v2.member("owner").unwrap();
        assert_eq!(me.signing_public_key, new.verifying_key().to_bytes().to_vec());
        assert_eq!(v2.former_members.len(), 1);
        assert_eq!((v2.former_members[0].entity.as_str(), v2.former_members[0].removed_at), ("owner", v2.version));
        assert_eq!(v2.former_members[0].signing_public_key, old.verifying_key().to_bytes().to_vec());
        // 舊簽章金鑰簽的版本，之後仍然驗證得了
        assert!(signer_keys(&v2, "owner", v.version).unwrap().contains(&old.verifying_key()));
        assert!(signer_keys(&v2, "owner", v2.version).unwrap().iter().all(|k| *k != old.verifying_key()));
        // Bob 核對並釘選了新的 owner 金鑰之後，讀得到同一把新的 Vault Key，舊的也在歷史裡
        let owner_new = open(&new, "owner", &id, &v2).unwrap();
        let ob = super::open(&bob, "bob", &id, &v2, &PinStatus::Matches).unwrap();
        assert_eq!(ob.key.as_bytes(), owner_new.key.as_bytes());
        assert_ne!(ob.key.as_bytes(), o.key.as_bytes());
        assert_eq!(ob.older.len(), 1);
    }

    #[test]
    fn rekeying_a_member_swaps_keys_rewraps_and_retires_the_old_signing_key() {
        let (owner, old_bob) = (keys(), keys());
        let id = new_id().unwrap();
        let v = create(&owner, "owner", &id, "Shared").unwrap();
        let o = open(&owner, "owner", &id, &v).unwrap();
        let sc = ShareCode::new("bob", &old_bob.public_key(), &old_bob.verifying_key()).unwrap();
        let v = add_member(&owner, "owner", &id, &v, &o.key, &sc, ROLE_WRITER).unwrap();
        let new_bob = old_bob.rotate().unwrap();
        let new_sc = ShareCode::new("bob", &new_bob.public_key(), &new_bob.verifying_key()).unwrap();
        let v2 = rekey_member(&owner, "owner", &id, &v, &o.key, &new_sc).unwrap();
        assert_eq!(v2.version, v.version + 1);
        let bob = v2.member("bob").unwrap();
        assert_eq!((bob.role.as_str(), bob.public_key.clone()), (ROLE_WRITER, new_sc.public_key.to_vec()));
        assert_eq!(v2.former_members.len(), 1);
        assert_eq!(v2.former_members[0].signing_public_key, old_bob.verifying_key().to_bytes().to_vec());
        // 新金鑰解得開同一把 Vault Key；舊的 x25519 私鑰解不開新的包裝
        let k = wrap::unwrap_key(&new_bob.encryption, &aad_key(&id), &bob.wrapped_vault_key).unwrap();
        assert_eq!(k.as_bytes(), o.key.as_bytes());
        assert!(wrap::unwrap_key(&old_bob.encryption, &aad_key(&id), &bob.wrapped_vault_key).is_err());
        // 舊金鑰簽的歷史版本仍然有效，新的版本要用新金鑰
        assert!(signer_keys(&v2, "bob", v.version).unwrap().contains(&old_bob.verifying_key()));
        assert_eq!(signer_keys(&v2, "bob", v2.version).unwrap(), vec![new_bob.verifying_key()]);
        // 簽章涵蓋整份名單
        let mut t = v2.clone();
        t.former_members.clear();
        assert!(open(&owner, "owner", &id, &t).is_err());
        // 不能重複認可、不能認可非成員、非 owner 不能做
        assert!(rekey_member(&owner, "owner", &id, &v2, &o.key, &new_sc).is_err());
        let stranger = ShareCode::new("zed", &new_bob.public_key(), &new_bob.verifying_key()).unwrap();
        assert!(rekey_member(&owner, "owner", &id, &v2, &o.key, &stranger).is_err());
        assert!(rekey_member(&new_bob, "bob", &id, &v, &o.key, &new_sc).is_err());
    }
}
