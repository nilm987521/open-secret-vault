//! 以 HPKE（RFC 9180，DHKEM(X25519)、HKDF-SHA256、ChaCha20-Poly1305）包裝金鑰。
//! 用於把 Vault Key 包給成員公鑰。輸出格式：`encapped_key(32) || ciphertext`。

use crate::{Error, SymmetricKey};
use hpke::{
    Deserializable, Kem as _, OpModeR, OpModeS, Serializable,
    aead::ChaCha20Poly1305,
    kdf::HkdfSha256,
    kem::X25519HkdfSha256,
};

type Kem = X25519HkdfSha256;
const ENC_LEN: usize = 32;
const INFO: &[u8] = b"osv/key-wrap/v1";

pub struct PrivateKey(<Kem as hpke::Kem>::PrivateKey);
#[derive(Clone)]
pub struct PublicKey(<Kem as hpke::Kem>::PublicKey);

pub fn generate_keypair() -> (PrivateKey, PublicKey) {
    let (sk, pk) = Kem::gen_keypair();
    (PrivateKey(sk), PublicKey(pk))
}

impl PrivateKey {
    /// 私鑰的位元組；呼叫端拿到的副本離開作用域時會被清除。
    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.0.to_bytes().into())
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        <Kem as hpke::Kem>::PrivateKey::from_bytes(b)
            .map(Self)
            .map_err(|_| Error::Invalid("private key"))
    }
    pub fn public_key(&self) -> PublicKey {
        PublicKey(Kem::sk_to_pk(&self.0))
    }
}

impl PublicKey {
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes().into()
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        <Kem as hpke::Kem>::PublicKey::from_bytes(b)
            .map(Self)
            .map_err(|_| Error::Invalid("public key"))
    }
}

pub fn wrap_key(to: &PublicKey, aad: &[u8], key: &SymmetricKey) -> Result<Vec<u8>, Error> {
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeS::Base,
        &to.0,
        INFO,
        key.as_bytes(),
        aad,
    )
    .map_err(|_| Error::Invalid("wrap"))?;
    let mut out = enc.to_bytes().to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn unwrap_key(sk: &PrivateKey, aad: &[u8], wrapped: &[u8]) -> Result<SymmetricKey, Error> {
    if wrapped.len() <= ENC_LEN {
        return Err(Error::Decrypt);
    }
    let (enc, ct) = wrapped.split_at(ENC_LEN);
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).map_err(|_| Error::Decrypt)?;
    let pt = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeR::Base,
        &sk.0,
        &enc,
        INFO,
        ct,
        aad,
    )
    .map_err(|_| Error::Decrypt)?;
    let arr: [u8; 32] = pt.try_into().map_err(|_| Error::Decrypt)?;
    Ok(SymmetricKey::from_bytes(arr))
}
