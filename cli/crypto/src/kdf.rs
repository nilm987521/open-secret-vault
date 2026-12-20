//! Master Password 加 Secret Key 導出 Account Unlock Key。
//!
//! 流程：Argon2id(password, salt) 得到 `stretched`，再用 HKDF-SHA256，
//! 以 Secret Key 作為 salt 混入，使離線暴力破解必須同時猜出 Secret Key。

use crate::{Error, SymmetricKey};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

const INFO: &[u8] = b"osv/account-unlock-key/v1";
pub const SALT_LEN: usize = 16;

/// 存在 Account Envelope 中，隨 schema_version 演進。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    /// RFC 9106 建議值。
    fn default() -> Self {
        Self { memory_kib: 64 * 1024, iterations: 3, parallelism: 4 }
    }
}

pub fn random_salt() -> Result<[u8; SALT_LEN], Error> {
    let mut s = [0u8; SALT_LEN];
    getrandom::fill(&mut s).map_err(|_| Error::Random)?;
    Ok(s)
}

pub fn derive_account_unlock_key(
    master_password: &[u8],
    secret_key: &[u8],
    salt: &[u8; SALT_LEN],
    p: KdfParams,
) -> Result<SymmetricKey, Error> {
    let params = Params::new(p.memory_kib, p.iterations, p.parallelism, Some(32))
        .map_err(|_| Error::Invalid("kdf params"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut stretched = [0u8; 32];
    argon
        .hash_password_into(master_password, salt, &mut stretched)
        .map_err(|_| Error::Invalid("argon2"))?;

    let hk = Hkdf::<Sha256>::new(Some(secret_key), &stretched);
    let mut out = [0u8; 32];
    hk.expand(INFO, &mut out).map_err(|_| Error::Invalid("hkdf"))?;
    stretched.zeroize();
    Ok(SymmetricKey::from_bytes(out))
}
