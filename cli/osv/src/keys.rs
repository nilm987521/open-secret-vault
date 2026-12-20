//! Account 的兩把私鑰：加密用的 X25519（解開 Vault Key）與簽章用的 Ed25519（簽署所有寫入）。
//! 兩者獨立產生，一起加密存放（見 ADR-0004），agent 也以這個 64 bytes 的 bundle 保存。

use anyhow::{Result, bail};
use crypto::{
    sign::{SigningKey, VerifyingKey},
    wrap::{self, PrivateKey, PublicKey},
};
use zeroize::Zeroizing;

pub const BUNDLE_LEN: usize = 64;
/// 歷史最多保留幾代，避免 bundle 無限增長（也是 agent 單筆資料的上限考量）。
pub const MAX_HISTORY: usize = 16;

/// 輪替前的一代金鑰。`legacy_encryption` 只在輪替進行中保留（讓還沒搬移的 Vault 仍可解開，並可續做）。
pub struct PastKey {
    pub verifying: VerifyingKey,
    pub legacy_encryption: Option<PrivateKey>,
}

pub struct AccountKeys {
    pub encryption: PrivateKey,
    pub signing: SigningKey,
    /// 新到舊。
    pub history: Vec<PastKey>,
}

impl AccountKeys {
    pub fn generate() -> Result<Self> {
        let (encryption, _) = wrap::generate_keypair();
        Ok(Self { encryption, signing: SigningKey::generate()?, history: vec![] })
    }

    pub fn public_key(&self) -> PublicKey {
        self.encryption.public_key()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    /// 輪替進行中：還握有舊的加密私鑰。
    pub fn rotation_pending(&self) -> bool {
        self.history.iter().any(|h| h.legacy_encryption.is_some())
    }

    /// 簽章世代：0 是目前的金鑰，1 起是歷史（越大越舊）。找不到回傳 `None`。
    pub fn signing_generation(&self, signer: &VerifyingKey) -> Option<usize> {
        if *signer == self.verifying_key() {
            return Some(0);
        }
        self.history.iter().position(|h| h.verifying == *signer).map(|i| i + 1)
    }

    /// 解開以任一代加密金鑰包裝的 Vault Key：先試目前的，再試輪替進行中保留的舊金鑰。
    pub fn encryption_candidates(&self) -> impl Iterator<Item = &PrivateKey> {
        std::iter::once(&self.encryption).chain(self.history.iter().filter_map(|h| h.legacy_encryption.as_ref()))
    }

    /// 產生下一代金鑰；目前這一代變成歷史（含舊的加密私鑰，直到搬移完成）。
    pub fn rotate(&self) -> Result<Self> {
        if self.history.len() >= MAX_HISTORY {
            bail!("this account has been rotated {MAX_HISTORY} times; further rotation is refused");
        }
        let copy = |k: &PrivateKey| PrivateKey::from_bytes(&k.to_bytes()[..]);
        let mut history = vec![PastKey { verifying: self.verifying_key(), legacy_encryption: Some(copy(&self.encryption)?) }];
        for h in &self.history {
            history.push(PastKey { verifying: h.verifying.clone(), legacy_encryption: h.legacy_encryption.as_ref().map(copy).transpose()? });
        }
        let (encryption, _) = wrap::generate_keypair();
        Ok(Self { encryption, signing: SigningKey::generate()?, history })
    }

    /// 搬移完成：捨棄舊的加密私鑰，只留歷史簽章公鑰。
    pub fn without_legacy(&self) -> Result<Self> {
        let history = self.history.iter().map(|h| PastKey { verifying: h.verifying.clone(), legacy_encryption: None }).collect();
        Ok(Self { encryption: PrivateKey::from_bytes(&self.encryption.to_bytes()[..])?, signing: SigningKey::from_seed(self.signing.seed())?, history })
    }

    /// `x25519 私鑰(32) || ed25519 種子(32) || n:u8 || n × (舊簽章公鑰(32) || has_legacy:u8 || [舊 x25519 私鑰(32)])`。
    /// 沒有歷史時就是 64 bytes（與輪替功能出現之前相同）。
    pub fn to_bundle(&self) -> Zeroizing<Vec<u8>> {
        let mut b = Zeroizing::new(Vec::with_capacity(BUNDLE_LEN + 1 + self.history.len() * 65));
        b.extend_from_slice(&self.encryption.to_bytes()[..]);
        b.extend_from_slice(self.signing.seed());
        if !self.history.is_empty() {
            b.push(self.history.len() as u8);
            for h in &self.history {
                b.extend_from_slice(&h.verifying.to_bytes());
                match &h.legacy_encryption {
                    Some(k) => {
                        b.push(1);
                        b.extend_from_slice(&k.to_bytes()[..]);
                    }
                    None => b.push(0),
                }
            }
        }
        b
    }

    pub fn from_bundle(b: &[u8]) -> Result<Self> {
        let bad = || anyhow::anyhow!("invalid key bundle");
        if b.len() < BUNDLE_LEN {
            return Err(bad());
        }
        let mut keys = Self { encryption: PrivateKey::from_bytes(&b[..32])?, signing: SigningKey::from_seed(&b[32..64])?, history: vec![] };
        if b.len() == BUNDLE_LEN {
            return Ok(keys);
        }
        let n = b[BUNDLE_LEN] as usize;
        if n == 0 || n > MAX_HISTORY {
            return Err(bad());
        }
        let mut at = BUNDLE_LEN + 1;
        for _ in 0..n {
            let verifying = VerifyingKey::from_bytes(b.get(at..at + 32).ok_or_else(bad)?)?;
            let has = *b.get(at + 32).ok_or_else(bad)?;
            at += 33;
            let legacy_encryption = match has {
                0 => None,
                1 => {
                    let k = PrivateKey::from_bytes(b.get(at..at + 32).ok_or_else(bad)?)?;
                    at += 32;
                    Some(k)
                }
                _ => return Err(bad()),
            };
            keys.history.push(PastKey { verifying, legacy_encryption });
        }
        if at != b.len() {
            return Err(bad());
        }
        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_roundtrip_and_independence() {
        let k = AccountKeys::generate().unwrap();
        let again = AccountKeys::from_bundle(&k.to_bundle()).unwrap();
        assert_eq!(again.public_key().to_bytes(), k.public_key().to_bytes());
        assert_eq!(again.verifying_key().to_bytes(), k.verifying_key().to_bytes());
        assert_eq!(k.to_bundle().len(), BUNDLE_LEN, "no history: same layout as before rotation existed");
        // 兩把金鑰互相獨立：簽章金鑰不是從加密金鑰推導的
        let other = AccountKeys::generate().unwrap();
        assert_ne!(k.signing.seed(), other.signing.seed());
        assert_ne!(k.signing.seed(), &*k.encryption.to_bytes());
        assert!(AccountKeys::from_bundle(&[0u8; 32]).is_err(), "a bare 32-byte key is the old format");
        assert!(AccountKeys::from_bundle(&[0u8; 65]).is_err());
    }

    #[test]
    fn rotation_keeps_history_and_the_bundle_roundtrips() {
        let g0 = AccountKeys::generate().unwrap();
        let g1 = g0.rotate().unwrap();
        let g2 = g1.rotate().unwrap();
        assert_ne!(g2.public_key().to_bytes(), g1.public_key().to_bytes());
        assert!(g2.rotation_pending());
        assert_eq!(g2.signing_generation(&g2.verifying_key()), Some(0));
        assert_eq!(g2.signing_generation(&g1.verifying_key()), Some(1));
        assert_eq!(g2.signing_generation(&g0.verifying_key()), Some(2));
        assert_eq!(g2.signing_generation(&AccountKeys::generate().unwrap().verifying_key()), None);
        // 輪替進行中：三代加密私鑰都能嘗試
        assert_eq!(g2.encryption_candidates().count(), 3);

        let back = AccountKeys::from_bundle(&g2.to_bundle()).unwrap();
        assert_eq!(back.history.len(), 2);
        assert_eq!(back.encryption_candidates().count(), 3);
        assert_eq!(back.signing_generation(&g0.verifying_key()), Some(2));

        // 完成後只剩簽章公鑰
        let done = back.without_legacy().unwrap();
        assert!(!done.rotation_pending());
        assert_eq!(done.encryption_candidates().count(), 1);
        assert_eq!(done.signing_generation(&g0.verifying_key()), Some(2));
        let again = AccountKeys::from_bundle(&done.to_bundle()).unwrap();
        assert!(!again.rotation_pending() && again.history.len() == 2);
    }

    #[test]
    fn corrupt_bundles_are_rejected() {
        let g = AccountKeys::generate().unwrap().rotate().unwrap();
        let good = g.to_bundle();
        for cut in [65, 70, good.len() - 1] {
            assert!(AccountKeys::from_bundle(&good[..cut]).is_err(), "truncated at {cut}");
        }
        let mut extra = good.to_vec();
        extra.push(0);
        assert!(AccountKeys::from_bundle(&extra).is_err(), "trailing bytes");
        let mut flag = good.to_vec();
        flag[BUNDLE_LEN + 1 + 32] = 7;
        assert!(AccountKeys::from_bundle(&flag).is_err(), "bad legacy flag");
    }

    #[test]
    fn rotation_is_bounded() {
        let mut k = AccountKeys::generate().unwrap();
        for _ in 0..MAX_HISTORY {
            k = k.rotate().unwrap();
        }
        assert!(k.rotate().is_err());
    }
}
