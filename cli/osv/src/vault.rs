//! Vault 的密碼學：Vault Key 以成員公鑰包裝，名稱等 metadata 以 Vault Key 加密。

use anyhow::{Result, bail};
use crypto::{SymmetricKey, aead, wrap::{self, PrivateKey, PublicKey}};
use data_encoding::BASE64;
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

/// 回傳 (加密 metadata, 包裝後的 Vault Key)，皆為 base64。
pub fn create(owner: &PublicKey, vault_id: &str, name: &str) -> Result<(String, String)> {
    check_name(name)?;
    let vk = SymmetricKey::generate()?;
    let meta = VaultMeta { schema_version: 1, name: name.trim().to_string() };
    let enc = aead::encrypt(&vk, &aad_meta(vault_id), &serde_json::to_vec(&meta)?)?;
    let wrapped = wrap::wrap_key(owner, &aad_key(vault_id), &vk)?;
    Ok((BASE64.encode(&enc), BASE64.encode(&wrapped)))
}

pub fn open(private: &PrivateKey, vault_id: &str, encrypted_metadata: &str, wrapped_key: &str) -> Result<(SymmetricKey, VaultMeta)> {
    let bad = |what: &str| anyhow::anyhow!("vault {vault_id}: cannot decrypt {what}");
    let wrapped = BASE64.decode(wrapped_key.as_bytes()).map_err(|_| bad("key"))?;
    let vk = wrap::unwrap_key(private, &aad_key(vault_id), &wrapped).map_err(|_| bad("key"))?;
    let enc = BASE64.decode(encrypted_metadata.as_bytes()).map_err(|_| bad("metadata"))?;
    let plain = aead::decrypt(&vk, &aad_meta(vault_id), &enc).map_err(|_| bad("metadata"))?;
    let meta: VaultMeta = serde_json::from_slice(&plain).map_err(|_| bad("metadata"))?;
    Ok((vk, meta))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_binding() {
        let (sk, pk) = wrap::generate_keypair();
        let id = new_id().unwrap();
        let (meta, key) = create(&pk, &id, "  Personal ").unwrap();
        let (_, m) = open(&sk, &id, &meta, &key).unwrap();
        assert_eq!(m.name, "Personal");

        // 換到別的 Vault ID 下就解不開（AAD 綁定 ID）
        let other = new_id().unwrap();
        assert!(open(&sk, &other, &meta, &key).is_err());
        // 別的 Account 解不開
        let (sk2, _) = wrap::generate_keypair();
        assert!(open(&sk2, &id, &meta, &key).is_err());
        // metadata 與 key 不能跨 Vault 拼湊
        let (meta2, key2) = create(&pk, &id, "Other").unwrap();
        assert!(open(&sk, &id, &meta, &key2).is_err());
        assert!(open(&sk, &id, &meta2, &key).is_err());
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
        let (_, pk) = wrap::generate_keypair();
        let id = new_id().unwrap();
        let (meta, key) = create(&pk, &id, "Super Secret Vault Name").unwrap();
        assert!(!meta.contains("Super") && !key.contains("Super"));
        let raw = BASE64.decode(meta.as_bytes()).unwrap();
        assert!(!raw.windows(5).any(|w| w == b"Super"));
    }
}
