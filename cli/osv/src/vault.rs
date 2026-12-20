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
}

/// 伺服器上的 Vault 紀錄，連同擁有者的簽章（ADR-0004）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedVault {
    pub version: u64,
    pub encrypted_metadata: Vec<u8>,
    pub members: Vec<Member>,
    pub signer: String,
    pub signature: Vec<u8>,
}

impl SignedVault {
    /// 簽章訊息；也是 Seen-state 記錄的雜湊的來源。
    pub fn message(&self, vault_id: &str) -> Vec<u8> {
        let ms: Vec<sign::Member> =
            self.members.iter().map(|m| sign::Member { entity: &m.entity, role: &m.role, wrapped_vault_key: &m.wrapped_vault_key }).collect();
        sign::vault_message(vault_id, self.version, &self.encrypted_metadata, &sign::members_digest(&ms), &self.signer)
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
        members: vec![Member { entity: entity.into(), role: "owner".into(), wrapped_vault_key: wrapped }],
        signer: entity.into(),
        signature: vec![],
    };
    v.signature = keys.signing.sign(&v.message(vault_id)).to_vec();
    Ok(v)
}

/// 驗證簽章後才解開 Vault。HPKE 的 Base 模式不認證發送者，伺服器可以替任何公鑰包裝出
/// 「合法」的 Vault Key，所以信任必須來自簽章：只有擁有自己簽章金鑰的人能產生。
/// 回傳 (Vault Key, metadata, 簽章訊息的雜湊)。
pub fn open(keys: &AccountKeys, entity: &str, vault_id: &str, rec: &SignedVault) -> Result<(SymmetricKey, VaultMeta, [u8; 32])> {
    let bad = |what: &str| anyhow::anyhow!("vault {vault_id}: {what}");
    let msg = rec.message(vault_id);
    keys.verifying_key().verify(&msg, &rec.signature).map_err(|_| bad("invalid signature; this vault was not created by you (the server may have forged it)"))?;
    if rec.signer != entity {
        return Err(bad("signed under a different identity"));
    }
    let me = rec.members.iter().find(|m| m.entity == entity).ok_or_else(|| bad("you are not a member"))?;
    let vk = wrap::unwrap_key(&keys.encryption, &aad_key(vault_id), &me.wrapped_vault_key).map_err(|_| bad("cannot decrypt key"))?;
    let plain = aead::decrypt(&vk, &aad_meta(vault_id), &rec.encrypted_metadata).map_err(|_| bad("cannot decrypt metadata"))?;
    let meta: VaultMeta = serde_json::from_slice(&plain).map_err(|_| bad("cannot decrypt metadata"))?;
    Ok((vk, meta, sign::sha256(&msg)))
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
        let (_, m, _) = open(&k, "me", &id, &v).unwrap();
        assert_eq!(m.name, "Personal");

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
        t.members.push(Member { entity: "mallory".into(), role: "owner".into(), wrapped_vault_key: vec![1; 60] });
        assert!(open(&k, "me", &id, &t).is_err(), "added members are signed");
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
}
