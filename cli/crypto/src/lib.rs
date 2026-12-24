//! Open Secret Vault 的密碼學核心。無網路與檔案 I/O，只有隨機數來自作業系統。

pub mod aead;
pub mod codes;
pub mod identity;
pub mod kdf;
pub mod sign;
pub mod wrap;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// 錯誤刻意不區分失敗原因，避免成為 oracle。
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("decryption failed")]
    Decrypt,
    #[error("invalid input: {0}")]
    Invalid(&'static str),
    #[error("random number generation failed")]
    Random,
}

/// 32 bytes 的對稱金鑰，離開作用域時清除。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey([u8; 32]);

impl SymmetricKey {
    pub fn generate() -> Result<Self, Error> {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k).map_err(|_| Error::Random)?;
        Ok(Self(k))
    }
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SymmetricKey(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{aead, codes, kdf::{self, KdfParams}, wrap};

    fn fast() -> KdfParams {
        KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 }
    }

    #[test]
    fn aead_roundtrip_and_tamper() {
        let k = SymmetricKey::generate().unwrap();
        let ct = aead::encrypt(&k, b"ctx", b"hello").unwrap();
        assert_eq!(aead::decrypt(&k, b"ctx", &ct).unwrap(), b"hello");
        assert_eq!(aead::decrypt(&k, b"other", &ct), Err(Error::Decrypt));
        let mut bad = ct.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(aead::decrypt(&k, b"ctx", &bad), Err(Error::Decrypt));
        assert_eq!(aead::decrypt(&k, b"ctx", &ct[..10]), Err(Error::Decrypt));
        assert_ne!(ct, aead::encrypt(&k, b"ctx", b"hello").unwrap(), "nonce must be random");
    }

    #[test]
    fn kdf_depends_on_every_input() {
        let salt = [1u8; 16];
        let base = kdf::derive_account_unlock_key(b"pw", b"sk", &salt, fast()).unwrap();
        let same = kdf::derive_account_unlock_key(b"pw", b"sk", &salt, fast()).unwrap();
        assert_eq!(base.as_bytes(), same.as_bytes());
        for other in [
            kdf::derive_account_unlock_key(b"pw2", b"sk", &salt, fast()).unwrap(),
            kdf::derive_account_unlock_key(b"pw", b"sk2", &salt, fast()).unwrap(),
            kdf::derive_account_unlock_key(b"pw", b"sk", &[2u8; 16], fast()).unwrap(),
            kdf::derive_account_unlock_key(b"pw", b"sk", &salt, KdfParams { iterations: 2, ..fast() }).unwrap(),
        ] {
            assert_ne!(base.as_bytes(), other.as_bytes());
        }
    }

    #[test]
    fn kdf_rejects_bad_params() {
        let bad = KdfParams { memory_kib: 0, iterations: 0, parallelism: 0 };
        assert!(kdf::derive_account_unlock_key(b"pw", b"sk", &[0; 16], bad).is_err());
    }

    #[test]
    fn wrap_roundtrip_and_wrong_recipient() {
        let (sk, pk) = wrap::generate_keypair();
        let (sk2, _) = wrap::generate_keypair();
        let vk = SymmetricKey::generate().unwrap();
        let w = wrap::wrap_key(&pk, b"vault-1", &vk).unwrap();
        assert_eq!(wrap::unwrap_key(&sk, b"vault-1", &w).unwrap().as_bytes(), vk.as_bytes());
        assert!(wrap::unwrap_key(&sk2, b"vault-1", &w).is_err());
        assert!(wrap::unwrap_key(&sk, b"vault-2", &w).is_err());
        assert!(wrap::unwrap_key(&sk, b"vault-1", &w[..20]).is_err());
    }

    #[test]
    fn keypair_serialization_roundtrip() {
        let (sk, pk) = wrap::generate_keypair();
        let sk2 = wrap::PrivateKey::from_bytes(&sk.to_bytes()[..]).unwrap();
        let pk2 = wrap::PublicKey::from_bytes(&pk.to_bytes()).unwrap();
        assert_eq!(sk2.public_key().to_bytes(), pk2.to_bytes());
        assert!(wrap::PublicKey::from_bytes(&[0u8; 5]).is_err());
    }

    #[test]
    fn codes_roundtrip_and_tolerance() {
        let (s, raw) = codes::generate_secret_key().unwrap();
        assert!(s.starts_with("OSV1-"));
        assert_eq!(codes::parse_secret_key(&s).unwrap(), raw);
        assert_eq!(codes::parse_secret_key(&s.to_lowercase()).unwrap(), raw);
        assert_eq!(codes::parse_secret_key(&format!("  {s}\n")).unwrap(), raw);
        assert!(codes::parse_secret_key("OSV1-AAAA").is_err());
        let (r, raw_r) = codes::generate_recovery_code().unwrap();
        assert_eq!(codes::parse_recovery_code(&r).unwrap(), raw_r);
        assert!(codes::parse_secret_key(&r).is_err(), "prefixes must not be interchangeable");
        assert_ne!(codes::recovery_key(&raw).as_bytes(), codes::recovery_key(&raw_r).as_bytes());
    }

    #[test]
    fn recovery_flow_end_to_end() {
        // 註冊：以 Account Unlock Key 與 Recovery Key 分別包裝同一把私鑰。
        let (sk, pk) = wrap::generate_keypair();
        let (_, rraw) = codes::generate_recovery_code().unwrap();
        let blob = aead::encrypt(&codes::recovery_key(&rraw), b"acct", &sk.to_bytes()[..]).unwrap();
        let back = aead::decrypt(&codes::recovery_key(&rraw), b"acct", &blob).unwrap();
        assert_eq!(wrap::PrivateKey::from_bytes(&back).unwrap().public_key().to_bytes(), pk.to_bytes());
    }

    #[test]
    fn debug_does_not_leak_key() {
        let k = SymmetricKey::from_bytes([7; 32]);
        assert_eq!(format!("{k:?}"), "SymmetricKey(<redacted>)");
    }
}
