//! Vault 的密碼學：Vault Key 以成員公鑰包裝，名稱等 metadata 以 Vault Key 加密。

use anyhow::{Result, bail};
use crate::keys::AccountKeys;
use crypto::{SymmetricKey, aead, sign, wrap};
use serde::{Deserialize, Serialize};

pub const MAX_NAME_CHARS: usize = 100;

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
/// 「合法」的 Vault Key，所以信任必須來自簽章：只有擁有自己簽章金鑰（目前或歷史）的人能產生。
/// 簽章世代不是 0 的紀錄是輪替前簽的：呼叫端決定這時是否接受（輪替進行中才接受）。
pub fn open(keys: &AccountKeys, entity: &str, vault_id: &str, rec: &SignedVault) -> Result<OpenedVault> {
    let bad = |what: &str| anyhow::anyhow!("vault {vault_id}: {what}");
    let msg = rec.message(vault_id);
    let forged = || bad("invalid signature; this vault was not created by you (the server may have forged it)");
    let (generation, ()) = std::iter::once(keys.verifying_key())
        .chain(keys.history.iter().map(|h| h.verifying.clone()))
        .enumerate()
        .find_map(|(i, vk)| vk.verify(&msg, &rec.signature).ok().map(|()| (i, ())))
        .ok_or_else(forged)?;
    if rec.signer != entity {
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

/// 輪替：換新的 Vault Key，metadata 重新加密，包裝給新公鑰，舊 Vault Key 以新的加密後留在歷史裡。
/// 回傳的紀錄版本為 `opened.version + 1`，由新的簽章金鑰簽署。
pub fn rotate(new_keys: &AccountKeys, entity: &str, vault_id: &str, opened: &OpenedVault) -> Result<SignedVault> {
    let vk = SymmetricKey::generate()?;
    let enc = aead::encrypt(&vk, &aad_meta(vault_id), &serde_json::to_vec(&opened.meta)?)?;
    let wrapped = wrap::wrap_key(&new_keys.public_key(), &aad_key(vault_id), &vk)?;
    let mut raw = zeroize::Zeroizing::new(Vec::with_capacity(32 * (1 + opened.older.len())));
    raw.extend_from_slice(opened.key.as_bytes());
    for k in &opened.older {
        raw.extend_from_slice(k.as_bytes());
    }
    let mut v = SignedVault {
        version: opened.version + 1,
        encrypted_metadata: enc,
        members: vec![owner_member(new_keys, entity, wrapped)],
        former_members: vec![],
        key_history: aead::encrypt(&vk, &aad_history(vault_id), &raw)?,
        rotation_pending: false,
        signer: entity.into(),
        signature: vec![],
    };
    v.signature = new_keys.signing.sign(&v.message(vault_id)).to_vec();
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let v2 = rotate(&new_keys, "me", &id, &pending).unwrap();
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
        let v3 = rotate(&newer, "me", &id, &open(&newer, "me", &id, &v2).unwrap()).unwrap();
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
        let o = open(&k, "me", &id, &create(&k, "me", &id, "P").unwrap()).unwrap();
        let nk = k.rotate().unwrap();
        let mut v = rotate(&nk, "me", &id, &o).unwrap();
        v.key_history[0] ^= 1;
        assert!(open(&nk, "me", &id, &v).is_err(), "history is covered by the signature");
    }
}
