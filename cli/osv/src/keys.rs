//! Account 的兩把私鑰：加密用的 X25519（解開 Vault Key）與簽章用的 Ed25519（簽署所有寫入）。
//! 兩者獨立產生，一起加密存放（見 ADR-0004），agent 也以這個 64 bytes 的 bundle 保存。

use anyhow::{Result, bail};
use crypto::{
    sign::{SigningKey, VerifyingKey},
    wrap::{self, PrivateKey, PublicKey},
};
use zeroize::Zeroizing;

pub const BUNDLE_LEN: usize = 64;

pub struct AccountKeys {
    pub encryption: PrivateKey,
    pub signing: SigningKey,
}

impl AccountKeys {
    pub fn generate() -> Result<Self> {
        let (encryption, _) = wrap::generate_keypair();
        Ok(Self { encryption, signing: SigningKey::generate()? })
    }

    pub fn public_key(&self) -> PublicKey {
        self.encryption.public_key()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    /// `x25519 私鑰(32) || ed25519 種子(32)`。
    pub fn to_bundle(&self) -> Zeroizing<[u8; BUNDLE_LEN]> {
        let mut b = Zeroizing::new([0u8; BUNDLE_LEN]);
        b[..32].copy_from_slice(&self.encryption.to_bytes());
        b[32..].copy_from_slice(self.signing.seed());
        b
    }

    pub fn from_bundle(b: &[u8]) -> Result<Self> {
        if b.len() != BUNDLE_LEN {
            bail!("invalid key bundle");
        }
        Ok(Self { encryption: PrivateKey::from_bytes(&b[..32])?, signing: SigningKey::from_seed(&b[32..])? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_roundtrip_and_independence() {
        let k = AccountKeys::generate().unwrap();
        let again = AccountKeys::from_bundle(&*k.to_bundle()).unwrap();
        assert_eq!(again.public_key().to_bytes(), k.public_key().to_bytes());
        assert_eq!(again.verifying_key().to_bytes(), k.verifying_key().to_bytes());
        // 兩把金鑰互相獨立：簽章金鑰不是從加密金鑰推導的
        let other = AccountKeys::generate().unwrap();
        assert_ne!(k.signing.seed(), other.signing.seed());
        assert_ne!(k.signing.seed(), &k.encryption.to_bytes());
        assert!(AccountKeys::from_bundle(&[0u8; 32]).is_err(), "a bare 32-byte key is the old format");
        assert!(AccountKeys::from_bundle(&[0u8; 65]).is_err());
    }
}
