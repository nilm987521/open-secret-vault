//! XChaCha20-Poly1305。輸出格式：`nonce(24) || ciphertext || tag(16)`。
//! AAD 由呼叫端綁定上下文（例如 Item ID 與 Version），防止密文被搬到別處。

use crate::{Error, SymmetricKey};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

pub fn encrypt(key: &SymmetricKey, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
    encrypt_with_nonce(key, &nonce, aad, plaintext)
}

/// 僅供測試向量使用；正式流程請用 [`encrypt`]，nonce 重複使用會破壞安全性。
#[doc(hidden)]
pub fn encrypt_with_nonce(
    key: &SymmetricKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ct = cipher
        .encrypt(&XNonce::from(*nonce), Payload { msg: plaintext, aad })
        .map_err(|_| Error::Invalid("encrypt"))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt(key: &SymmetricKey, aad: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    if data.len() < NONCE_LEN + TAG_LEN {
        return Err(Error::Decrypt);
    }
    let (nonce, ct) = data.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| Error::Decrypt)?;
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad })
        .map_err(|_| Error::Decrypt)
}
