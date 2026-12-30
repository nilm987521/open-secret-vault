//! Account 的建立與解鎖：把 Master Password 與 Secret Key 轉成 Account 的兩把私鑰（加密與簽章）。
//! 這裡全是純函式，不碰網路與檔案。伺服器永遠只看到下面的 `AccountEnvelope`。
//! Envelope 帶有簽章（ADR-0004）：只有 token 的人無法偽造或覆寫它。

use crate::keys::AccountKeys;
use anyhow::{Result, bail};
use crypto::{
    SymmetricKey, aead, codes,
    kdf::{self, KdfParams},
    sign::{self, VerifyingKey},
};
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

pub const SCHEMA_VERSION: u32 = 3;
pub const MIN_PASSWORD_CHARS: usize = 10;

/// 客戶端可接受的 KDF 參數範圍。伺服器若被攻破，可能回傳過弱的參數誘使客戶端降級，
/// 或過強的參數讓客戶端耗盡記憶體，所以兩端都要檢查。
pub const MIN_MEMORY_KIB: u32 = 19 * 1024;
pub const MAX_MEMORY_KIB: u32 = 256 * 1024;
pub const MIN_ITERATIONS: u32 = 2;
pub const MAX_ITERATIONS: u32 = 10;
pub const MAX_PARALLELISM: u32 = 16;

/// 與外掛 `accounts/me` 的欄位一一對應（base64 字串）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountEnvelope {
    pub schema_version: u32,
    pub public_key: String,
    pub signing_public_key: String,
    pub encrypted_private_key: String,
    pub recovery_wrapped_private_key: String,
    pub kdf_salt: String,
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub kdf_parallelism: u32,
    #[serde(default)]
    pub signature: String,
    /// 輪替簽章金鑰時，舊金鑰對「同意輪替」訊息的簽章；一般更新沒有。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_signature: Option<String>,
}

/// Account Unlock Key：解開 Account Key Pair 與 Signing Key 私鑰的對稱金鑰。由 Master Password 與
/// Secret Key 推導，或由 Quick Unlock 從 Sealed Unlock Key 取回（ADR-0006）。離開作用域時清除，Debug 不顯示內容。
/// 刻意不實作 Clone：每多一份副本就多一份活著的金鑰。
#[derive(Debug)]
pub struct AccountUnlockKey(SymmetricKey);

impl AccountUnlockKey {
    /// 傳入的陣列是按值複製的：呼叫端應把來源放在 `Zeroizing` 裡，自己的副本才會被清除。
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(SymmetricKey::from_bytes(b))
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

/// 這把 Account Unlock Key 解不開私鑰。不透露原因：可能是密碼或 Secret Key 錯，
/// 也可能是 Sealed Unlock Key 已經過時（換過密碼、Rotation 或復原）。
#[derive(Debug, thiserror::Error)]
#[error("this Account Unlock Key does not open the account")]
pub struct WrongUnlockKey;

/// 註冊的結果。`secret_key` 與 `recovery_code` 只存在於本機，要交給使用者保管。
pub struct Registration {
    pub envelope: AccountEnvelope,
    pub keys: AccountKeys,
    pub secret_key: Zeroizing<String>,
    pub recovery_code: Zeroizing<String>,
}

// AAD 綁定兩把公鑰：把另一個 Account 的加密私鑰換進來時，解密會失敗。
fn aad_unlock(public_key: &[u8], signing_public_key: &[u8]) -> Vec<u8> {
    [b"osv/account/private-key/v2".as_slice(), public_key, signing_public_key].concat()
}
fn aad_recovery(public_key: &[u8], signing_public_key: &[u8]) -> Vec<u8> {
    [b"osv/account/recovery/v2".as_slice(), public_key, signing_public_key].concat()
}

pub fn check_password(pw: &str) -> Result<()> {
    if pw.chars().count() < MIN_PASSWORD_CHARS {
        bail!("Master Password must be at least {MIN_PASSWORD_CHARS} characters");
    }
    Ok(())
}

/// 進 KDF 之前先做 NFKC 正規化：同一個密碼在不同平臺、輸入法（NFC 與 NFD、全形與半形）下
/// 位元組不同，會讓使用者換裝置後解不開。這個規則從 schema v2 起就是格式的一部分，不能再改。
fn password_bytes(pw: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(pw.nfkc().collect::<String>().into_bytes())
}

pub fn validate_kdf_params(p: &KdfParams) -> Result<()> {
    if p.memory_kib < MIN_MEMORY_KIB || p.iterations < MIN_ITERATIONS {
        bail!("server returned KDF parameters weaker than allowed; refusing to unlock");
    }
    if p.memory_kib > MAX_MEMORY_KIB || p.iterations > MAX_ITERATIONS || p.parallelism == 0 || p.parallelism > MAX_PARALLELISM {
        bail!("server returned KDF parameters outside the accepted range");
    }
    Ok(())
}

fn decode(s: &str, what: &str) -> Result<Vec<u8>> {
    BASE64.decode(s.as_bytes()).map_err(|_| anyhow::anyhow!("account data is corrupt: {what}"))
}

fn params_of(e: &AccountEnvelope) -> KdfParams {
    KdfParams { memory_kib: e.kdf_memory_kib, iterations: e.kdf_iterations, parallelism: e.kdf_parallelism }
}

fn parse_secret_key(secret_key: &str) -> Result<Zeroizing<[u8; codes::RAW_LEN]>> {
    Ok(Zeroizing::new(codes::parse_secret_key(secret_key).map_err(|_| anyhow::anyhow!("malformed Secret Key"))?))
}

/// Argon2id 加 HKDF：由已解析的各部分推導 Account Unlock Key。
fn derive_from_parts(master_password: &str, sk_raw: &[u8; codes::RAW_LEN], salt: &[u8; kdf::SALT_LEN], params: KdfParams) -> Result<AccountUnlockKey> {
    Ok(AccountUnlockKey(kdf::derive_account_unlock_key(&password_bytes(master_password), sk_raw, salt, params)?))
}

/// 以 Account Unlock Key 加密兩把私鑰，結果放進 `encrypted_private_key`。
fn encrypt_private_key(unlock_key: &AccountUnlockKey, keys: &AccountKeys) -> Result<String> {
    let (pk, spk) = (keys.public_key().to_bytes(), keys.verifying_key().to_bytes());
    Ok(BASE64.encode(&aead::encrypt(&unlock_key.0, &aad_unlock(&pk, &spk), &keys.to_bundle())?))
}

/// 以 Recovery Code 加密兩把私鑰，結果放進 `recovery_wrapped_private_key`。
fn encrypt_recovery_wrapped(rc_raw: &[u8; codes::RAW_LEN], keys: &AccountKeys) -> Result<String> {
    let (pk, spk) = (keys.public_key().to_bytes(), keys.verifying_key().to_bytes());
    Ok(BASE64.encode(&aead::encrypt(&codes::recovery_key(rc_raw), &aad_recovery(&pk, &spk), &keys.to_bundle())?))
}

/// 由 Master Password 與 Secret Key 推導這份 Envelope 的 Account Unlock Key。會先檢查 KDF 參數範圍。
pub fn derive_unlock_key(e: &AccountEnvelope, master_password: &str, secret_key: &str) -> Result<AccountUnlockKey> {
    let params = params_of(e);
    validate_kdf_params(&params)?;
    derive_unlock_key_unchecked(e, master_password, secret_key, params)
}

/// 同 [`derive_unlock_key`]，但不檢查 KDF 參數範圍（呼叫端已檢查，或測試用的低成本參數）。
fn derive_unlock_key_unchecked(e: &AccountEnvelope, master_password: &str, secret_key: &str, params: KdfParams) -> Result<AccountUnlockKey> {
    let sk_raw = parse_secret_key(secret_key)?;
    let salt: [u8; kdf::SALT_LEN] = decode(&e.kdf_salt, "salt")?.try_into().map_err(|_| anyhow::anyhow!("account data is corrupt: salt"))?;
    derive_from_parts(master_password, &sk_raw, &salt, params)
}

/// 簽章訊息；`version` 是這份 Envelope 在伺服器上的版本（註冊為 1，每次更新加 1）。
pub fn message(e: &AccountEnvelope, version: u64) -> Result<Vec<u8>> {
    let (pk, spk) = (decode(&e.public_key, "public key")?, decode(&e.signing_public_key, "signing key")?);
    let (epk, rpk, salt) = (decode(&e.encrypted_private_key, "private key")?, decode(&e.recovery_wrapped_private_key, "recovery data")?, decode(&e.kdf_salt, "salt")?);
    Ok(sign::account_message(&sign::AccountRecord {
        version,
        schema_version: e.schema_version as u64,
        public_key: &pk,
        signing_public_key: &spk,
        encrypted_private_key: &epk,
        recovery_wrapped_private_key: &rpk,
        kdf_salt: &salt,
        kdf_memory_kib: e.kdf_memory_kib as u64,
        kdf_iterations: e.kdf_iterations as u64,
        kdf_parallelism: e.kdf_parallelism as u64,
    }))
}

fn sign_envelope(e: &mut AccountEnvelope, version: u64, keys: &AccountKeys) -> Result<()> {
    e.signature = BASE64.encode(&keys.signing.sign(&message(e, version)?));
    Ok(())
}

/// 驗證 Envelope 的簽章與它宣稱的簽章公鑰，並確認這把公鑰就是自己的（由解開的金鑰算出）。
pub fn verify(e: &AccountEnvelope, version: u64, trusted: &VerifyingKey) -> Result<()> {
    let forged = || anyhow::anyhow!("account data has an invalid signature; the server may have tampered with it");
    if decode(&e.signing_public_key, "signing key")? != trusted.to_bytes() {
        bail!(
            "the account keys on the server are not the ones this device holds. If you rotated your keys on another device, \
             run `osv lock` and `osv unlock` here; otherwise the server may have replaced your account"
        );
    }
    trusted.verify(&message(e, version)?, &decode(&e.signature, "signature")?).map_err(|_| forged())
}

/// 全新的 Account：兩把新金鑰，版本 1。
pub fn register(master_password: &str, params: KdfParams) -> Result<Registration> {
    seal_account(AccountKeys::generate()?, master_password, params, 1)
}

/// 用 Recovery Code 取回金鑰後，設定新的 Master Password，並換新 Secret Key 與 Recovery Code。
/// 金鑰不變，所以已經以公鑰包裝的 Vault Key 不需要重新包裝。`new_version` 是更新後的版本號。
pub fn rekey(keys: AccountKeys, new_master_password: &str, params: KdfParams, new_version: u64) -> Result<Registration> {
    seal_account(keys, new_master_password, params, new_version)
}

fn seal_account(keys: AccountKeys, master_password: &str, params: KdfParams, version: u64) -> Result<Registration> {
    check_password(master_password)?;
    let (secret_key, sk_raw) = codes::generate_secret_key()?;
    let (recovery_code, rc_raw) = codes::generate_recovery_code()?;
    let sk_raw = Zeroizing::new(sk_raw);
    let rc_raw = Zeroizing::new(rc_raw);

    let salt = kdf::random_salt()?;
    let unlock_key = derive_from_parts(master_password, &sk_raw, &salt, params)?;

    let mut envelope = AccountEnvelope {
        schema_version: SCHEMA_VERSION,
        public_key: BASE64.encode(&keys.public_key().to_bytes()),
        signing_public_key: BASE64.encode(&keys.verifying_key().to_bytes()),
        encrypted_private_key: encrypt_private_key(&unlock_key, &keys)?,
        recovery_wrapped_private_key: encrypt_recovery_wrapped(&rc_raw, &keys)?,
        kdf_salt: BASE64.encode(&salt),
        kdf_memory_kib: params.memory_kib,
        kdf_iterations: params.iterations,
        kdf_parallelism: params.parallelism,
        signature: String::new(),
        rotation_signature: None,
    };
    sign_envelope(&mut envelope, version, &keys)?;
    Ok(Registration { envelope, keys, secret_key: Zeroizing::new(secret_key), recovery_code: Zeroizing::new(recovery_code) })
}

/// 更換 Master Password：用新密碼（與同一個 Secret Key）重新加密同一組金鑰，換新的 salt。
/// Secret Key、Recovery Code 與金鑰本身都不變，所以其他裝置只需要輸入新密碼，Vault Key 也不必重新包裝。
/// 呼叫端必須已用舊密碼成功解鎖，才拿得到 `keys`。`new_version` 是更新後的版本號。
pub fn change_password(e: &AccountEnvelope, keys: &AccountKeys, secret_key: &str, new_master_password: &str, params: KdfParams, new_version: u64) -> Result<AccountEnvelope> {
    check_password(new_master_password)?;
    let sk_raw = parse_secret_key(secret_key)?;
    let salt = kdf::random_salt()?;
    let unlock_key = derive_from_parts(new_master_password, &sk_raw, &salt, params)?;
    let mut n = e.clone();
    n.encrypted_private_key = encrypt_private_key(&unlock_key, keys)?;
    n.kdf_salt = BASE64.encode(&salt);
    n.kdf_memory_kib = params.memory_kib;
    n.kdf_iterations = params.iterations;
    n.kdf_parallelism = params.parallelism;
    sign_envelope(&mut n, new_version, keys)?;
    Ok(n)
}

/// 金鑰輪替的第一步：換一組全新的金鑰（`new_keys` 由 `AccountKeys::rotate` 產生，帶著歷史與舊的加密私鑰），
/// 同時換新的 Secret Key 與 Recovery Code。Envelope 由新金鑰簽，另由**舊**簽章金鑰簽「同意輪替」，
/// 外掛兩個都驗過才接受。`master_password` 沿用，要換請另外用 `osv passwd`。
pub fn rotate(old: &AccountKeys, new_keys: AccountKeys, master_password: &str, params: KdfParams, new_version: u64) -> Result<Registration> {
    let mut reg = seal_account(new_keys, master_password, params, new_version)?;
    let msg = message(&reg.envelope, new_version)?;
    let consent = sign::account_rotation_message(&old.verifying_key().to_bytes(), &msg);
    reg.envelope.rotation_signature = Some(BASE64.encode(&old.signing.sign(&consent)));
    Ok(reg)
}

/// 金鑰輪替的最後一步：所有 Vault 都搬移完成後，把舊的加密私鑰從兩個加密區塊中移除。
/// 需要目前的 Master Password、Secret Key 與 Recovery Code（兩個區塊都要重新加密）。
pub fn finish_rotation(e: &AccountEnvelope, version: u64, master_password: &str, secret_key: &str, recovery_code: &str) -> Result<(AccountEnvelope, AccountKeys)> {
    validate_kdf_params(&params_of(e))?;
    finish_rotation_unchecked(e, version, master_password, secret_key, recovery_code)
}

#[doc(hidden)]
pub fn finish_rotation_unchecked(e: &AccountEnvelope, version: u64, master_password: &str, secret_key: &str, recovery_code: &str) -> Result<(AccountEnvelope, AccountKeys)> {
    let params = params_of(e);
    // 憑證必須先能解開「現在」的兩個區塊：避免輸入錯誤的 Recovery Code 之後，把一個永遠解不開的復原區塊寫上伺服器。
    // salt 不變，所以解鎖時推導出的 Account Unlock Key 可以直接用來重新加密。
    let (keys, unlock_key) = unlock_with_params(e, version, master_password, secret_key, params)?;
    unlock_with_recovery(e, version, recovery_code)?;
    let new_version = version + 1;
    let clean = keys.without_legacy()?;
    let rc_raw = Zeroizing::new(codes::parse_recovery_code(recovery_code).map_err(|_| anyhow::anyhow!("malformed Recovery Code"))?);
    let mut n = e.clone();
    n.encrypted_private_key = encrypt_private_key(&unlock_key, &clean)?;
    n.recovery_wrapped_private_key = encrypt_recovery_wrapped(&rc_raw, &clean)?;
    n.rotation_signature = None;
    sign_envelope(&mut n, new_version, &clean)?;
    // 新舊兩個區塊都必須能用給定的憑證解開，否則使用者會被鎖死：寫出之前先自我驗證。
    unlock_with_params(&n, new_version, master_password, secret_key, params)?;
    unlock_with_recovery(&n, new_version, recovery_code)?;
    Ok((n, clean))
}

/// 以 Master Password 與 Secret Key 解開金鑰。密碼或 Secret Key 錯誤時，錯誤訊息不區分是哪一個。
/// `version` 是伺服器回報的版本，簽章包含它。
pub fn unlock(e: &AccountEnvelope, version: u64, master_password: &str, secret_key: &str) -> Result<AccountKeys> {
    Ok(unlock_returning_key(e, version, master_password, secret_key)?.0)
}

/// 同 [`unlock`]，另外交出推導出的 Account Unlock Key，讓 Quick Unlock 封存它，而不必再跑一次 KDF。
pub fn unlock_returning_key(e: &AccountEnvelope, version: u64, master_password: &str, secret_key: &str) -> Result<(AccountKeys, AccountUnlockKey)> {
    let params = params_of(e);
    validate_kdf_params(&params)?;
    unlock_with_params(e, version, master_password, secret_key, params)
}

fn unlock_with_params(e: &AccountEnvelope, version: u64, master_password: &str, secret_key: &str, params: KdfParams) -> Result<(AccountKeys, AccountUnlockKey)> {
    // unlock_with_key 也會檢查；這裡先檢查，不支援的格式就不必白跑昂貴的 KDF。
    if e.schema_version != SCHEMA_VERSION {
        bail!("unsupported account schema_version {}", e.schema_version);
    }
    let key = derive_unlock_key_unchecked(e, master_password, secret_key, params)?;
    let keys = unlock_with_key(e, version, &key).map_err(|err| match err.downcast_ref::<WrongUnlockKey>() {
        Some(_) => anyhow::anyhow!("wrong Master Password or Secret Key"),
        None => err,
    })?;
    Ok((keys, key))
}

/// 以 Account Unlock Key 直接解開金鑰，不經過 KDF。金鑰解不開時回傳 [`WrongUnlockKey`]（可用 `downcast_ref` 辨認）；
/// 其他錯誤（資料損毀、簽章不符）照舊回報。
pub fn unlock_with_key(e: &AccountEnvelope, version: u64, key: &AccountUnlockKey) -> Result<AccountKeys> {
    if e.schema_version != SCHEMA_VERSION {
        bail!("unsupported account schema_version {}", e.schema_version);
    }
    let (pk, spk) = (decode(&e.public_key, "public key")?, decode(&e.signing_public_key, "signing key")?);
    let blob = decode(&e.encrypted_private_key, "private key")?;
    let plain = Zeroizing::new(aead::decrypt(&key.0, &aad_unlock(&pk, &spk), &blob).map_err(|_| WrongUnlockKey)?);
    finish(e, version, &plain)
}

/// 以 Recovery Code 解開金鑰（復原流程使用）。
pub fn unlock_with_recovery(e: &AccountEnvelope, version: u64, recovery_code: &str) -> Result<AccountKeys> {
    if e.schema_version != SCHEMA_VERSION {
        bail!("unsupported account schema_version {}", e.schema_version);
    }
    let rc = Zeroizing::new(codes::parse_recovery_code(recovery_code).map_err(|_| anyhow::anyhow!("malformed Recovery Code"))?);
    let (pk, spk) = (decode(&e.public_key, "public key")?, decode(&e.signing_public_key, "signing key")?);
    let blob = decode(&e.recovery_wrapped_private_key, "recovery data")?;
    let plain = Zeroizing::new(
        aead::decrypt(&codes::recovery_key(&rc), &aad_recovery(&pk, &spk), &blob).map_err(|_| anyhow::anyhow!("wrong Recovery Code"))?,
    );
    finish(e, version, &plain)
}

/// 解出的金鑰必須與伺服器宣稱的兩把公鑰相符，且 Envelope 的簽章必須由自己的簽章金鑰簽出，
/// 否則視為資料被竄改或回滾。
fn finish(e: &AccountEnvelope, version: u64, plain: &[u8]) -> Result<AccountKeys> {
    let keys = AccountKeys::from_bundle(plain).map_err(|_| anyhow::anyhow!("account data is corrupt: private key"))?;
    if BASE64.encode(&keys.public_key().to_bytes()) != e.public_key {
        bail!("account data is inconsistent (public key mismatch)");
    }
    verify(e, version, &keys.verifying_key())?;
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "correct horse battery";
    fn fast() -> KdfParams {
        KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 }
    }
    // 測試用的低成本參數低於客戶端下限，直接走 unlock 會被拒絕，所以用 unlock_unchecked 繞過範圍檢查。
    fn unlock_unchecked(e: &AccountEnvelope, version: u64, pw: &str, sk: &str) -> Result<AccountKeys> {
        Ok(unlock_with_params(e, version, pw, sk, params_of(e))?.0)
    }

    #[test]
    fn unlock_key_opens_the_account_without_the_password() {
        let r = register(PW, fast()).unwrap();
        let key = derive_unlock_key_unchecked(&r.envelope, PW, &r.secret_key, fast()).unwrap();
        let keys = unlock_with_key(&r.envelope, 1, &key).unwrap();
        assert_eq!(BASE64.encode(&keys.public_key().to_bytes()), r.envelope.public_key);
        // 取回的金鑰（例如由 Quick Unlock 解封）只是 32 bytes，重建後同樣有效。
        let restored = AccountUnlockKey::from_bytes(*key.as_bytes());
        assert!(unlock_with_key(&r.envelope, 1, &restored).is_ok());
        // 簽章檢查仍然生效：版本不符就拒絕。
        assert!(unlock_with_key(&r.envelope, 2, &key).is_err());
    }

    #[test]
    fn unlocking_with_the_master_password_hands_over_the_unlock_key() {
        let r = register(PW, fast()).unwrap();
        let (keys, key) = unlock_with_params(&r.envelope, 1, PW, &r.secret_key, fast()).unwrap();
        assert_eq!(BASE64.encode(&keys.public_key().to_bytes()), r.envelope.public_key);
        // 交出的金鑰之後單獨就能解鎖（Quick Unlock 封存的就是它）。
        assert!(unlock_with_key(&r.envelope, 1, &key).is_ok());
        // 打錯密碼時，交出金鑰的版本也回報同一句、不辨識成 WrongUnlockKey。
        let err = unlock_with_params(&r.envelope, 1, "another long password", &r.secret_key, fast()).err().unwrap();
        assert_eq!(err.to_string(), "wrong Master Password or Secret Key");
        assert!(err.downcast_ref::<WrongUnlockKey>().is_none());
        // 公開版本照樣拒絕過弱的 KDF 參數。
        assert!(unlock_returning_key(&r.envelope, 1, PW, &r.secret_key).is_err());
    }

    #[test]
    fn wrong_unlock_key_is_recognisable_and_says_nothing_more() {
        let r = register(PW, fast()).unwrap();
        let err = unlock_with_key(&r.envelope, 1, &AccountUnlockKey::from_bytes([7; 32])).err().unwrap();
        assert!(err.downcast_ref::<WrongUnlockKey>().is_some());
        let pw_err = unlock_unchecked(&r.envelope, 1, "another long password", &r.secret_key).err().unwrap();
        assert_eq!(pw_err.to_string(), "wrong Master Password or Secret Key");
        let other_sk = register(PW, fast()).unwrap().secret_key;
        assert_eq!(unlock_unchecked(&r.envelope, 1, PW, &other_sk).err().unwrap().to_string(), pw_err.to_string());
    }

    #[test]
    fn changing_the_password_retires_the_old_unlock_key() {
        let r = register(PW, fast()).unwrap();
        let old_key = derive_unlock_key_unchecked(&r.envelope, PW, &r.secret_key, fast()).unwrap();
        let changed = change_password(&r.envelope, &r.keys, &r.secret_key, "a different long password", fast(), 2).unwrap();
        let err = unlock_with_key(&changed, 2, &old_key).err().unwrap();
        assert!(err.downcast_ref::<WrongUnlockKey>().is_some());
        let new_key = derive_unlock_key_unchecked(&changed, "a different long password", &r.secret_key, fast()).unwrap();
        assert!(unlock_with_key(&changed, 2, &new_key).is_ok());
    }

    #[test]
    fn derive_unlock_key_checks_kdf_params() {
        let r = register(PW, fast()).unwrap();
        assert!(derive_unlock_key(&r.envelope, PW, &r.secret_key).is_err(), "weak params from the server must be refused");
    }

    #[test]
    fn unlock_key_debug_is_redacted() {
        let k = AccountUnlockKey::from_bytes([0xAB; 32]);
        let d = format!("{k:?}");
        assert!(!d.contains("171") && !d.to_lowercase().contains("ab, ") && d.contains("redacted"), "{d}");
    }

    #[test]
    fn register_then_unlock_roundtrip() {
        let r = register(PW, fast()).unwrap();
        let keys = unlock_unchecked(&r.envelope, 1, PW, &r.secret_key).unwrap();
        assert_eq!(BASE64.encode(&keys.public_key().to_bytes()), r.envelope.public_key);
        assert_eq!(BASE64.encode(&keys.verifying_key().to_bytes()), r.envelope.signing_public_key);
        assert_eq!(*keys.to_bundle(), *r.keys.to_bundle());
    }

    #[test]
    fn wrong_password_or_secret_key_fails() {
        let r = register(PW, fast()).unwrap();
        assert!(unlock_unchecked(&r.envelope, 1, "another long password", &r.secret_key).is_err());
        let (other_sk, _) = codes::generate_secret_key().unwrap();
        assert!(unlock_unchecked(&r.envelope, 1, PW, &other_sk).is_err());
    }

    #[test]
    fn recovery_code_unlocks_same_keys_and_wrong_code_fails() {
        let r = register(PW, fast()).unwrap();
        let keys = unlock_with_recovery(&r.envelope, 1, &r.recovery_code).unwrap();
        assert_eq!(*keys.to_bundle(), *r.keys.to_bundle());
        let (other, _) = codes::generate_recovery_code().unwrap();
        assert!(unlock_with_recovery(&r.envelope, 1, &other).is_err());
        assert!(unlock_with_recovery(&r.envelope, 1, &r.secret_key).is_err(), "Secret Key is not a Recovery Code");
    }

    #[test]
    fn swapping_in_another_accounts_blob_is_detected() {
        let a = register(PW, fast()).unwrap();
        let b = register(PW, fast()).unwrap();
        let mut forged = a.envelope.clone();
        forged.encrypted_private_key = b.envelope.encrypted_private_key.clone();
        assert!(unlock_unchecked(&forged, 1, PW, &a.secret_key).is_err());
        let mut forged = a.envelope.clone();
        forged.recovery_wrapped_private_key = b.envelope.recovery_wrapped_private_key.clone();
        assert!(unlock_with_recovery(&forged, 1, &a.recovery_code).is_err());
    }

    #[test]
    fn envelope_never_contains_secrets() {
        let r = register(PW, fast()).unwrap();
        let json = serde_json::to_string(&r.envelope).unwrap();
        for s in [PW, r.secret_key.as_str(), r.recovery_code.as_str()] {
            assert!(!json.contains(s));
        }
        // 兩次註冊產生不同的金鑰與 salt
        let r2 = register(PW, fast()).unwrap();
        assert_ne!(r.envelope.public_key, r2.envelope.public_key);
        assert_ne!(r.envelope.signing_public_key, r2.envelope.signing_public_key);
        assert_ne!(r.envelope.kdf_salt, r2.envelope.kdf_salt);
        assert_ne!(*r.secret_key, *r2.secret_key);
    }

    #[test]
    fn recovery_rotates_credentials_but_keeps_the_keys() {
        let old = register(PW, fast()).unwrap();
        let keys = unlock_with_recovery(&old.envelope, 1, &old.recovery_code).unwrap();
        let new_pw = "a completely new password";
        let new = rekey(keys, new_pw, fast(), 2).unwrap();

        // 同一組金鑰：Vault Key 不必重新包裝，簽章金鑰也不變
        assert_eq!(new.envelope.public_key, old.envelope.public_key);
        assert_eq!(new.envelope.signing_public_key, old.envelope.signing_public_key);
        // 新的 Secret Key、Recovery Code、salt
        assert_ne!(*new.secret_key, *old.secret_key);
        assert_ne!(*new.recovery_code, *old.recovery_code);
        assert_ne!(new.envelope.kdf_salt, old.envelope.kdf_salt);
        assert_ne!(new.envelope.encrypted_private_key, old.envelope.encrypted_private_key);

        // 新憑證可以解鎖（版本 2），得到同一組金鑰
        let again = unlock_unchecked(&new.envelope, 2, new_pw, &new.secret_key).unwrap();
        assert_eq!(*again.to_bundle(), *old.keys.to_bundle());
        // 舊的密碼加舊 Secret Key、舊密碼加新 Secret Key、新密碼加舊 Secret Key 都不行
        assert!(unlock_unchecked(&new.envelope, 2, PW, &old.secret_key).is_err());
        assert!(unlock_unchecked(&new.envelope, 2, PW, &new.secret_key).is_err());
        assert!(unlock_unchecked(&new.envelope, 2, new_pw, &old.secret_key).is_err(), "old Secret Key must be dead");
        // 舊 Recovery Code 對新資料無效，新的有效
        assert!(unlock_with_recovery(&new.envelope, 2, &old.recovery_code).is_err());
        assert_eq!(*unlock_with_recovery(&new.envelope, 2, &new.recovery_code).unwrap().to_bundle(), *old.keys.to_bundle());
    }

    #[test]
    fn rekey_enforces_password_policy() {
        let r = register(PW, fast()).unwrap();
        let keys = unlock_with_recovery(&r.envelope, 1, &r.recovery_code).unwrap();
        assert!(rekey(keys, "short", fast(), 2).is_err());
    }

    #[test]
    fn password_policy() {
        assert!(register("short", fast()).is_err());
        assert!(check_password("0123456789").is_ok());
        assert!(check_password("密碼密碼密碼密碼密碼密碼").is_ok(), "length counts characters, not bytes");
    }

    #[test]
    fn client_enforces_kdf_bounds_against_malicious_server() {
        let ok = KdfParams::default();
        assert!(validate_kdf_params(&ok).is_ok());
        assert!(validate_kdf_params(&KdfParams { memory_kib: 8, ..ok }).is_err(), "downgrade");
        assert!(validate_kdf_params(&KdfParams { iterations: 1, ..ok }).is_err(), "downgrade");
        assert!(validate_kdf_params(&KdfParams { memory_kib: MAX_MEMORY_KIB + 1, ..ok }).is_err(), "DoS");
        assert!(validate_kdf_params(&KdfParams { parallelism: 0, ..ok }).is_err());
        let r = register(PW, fast()).unwrap();
        assert!(unlock(&r.envelope, 1, PW, &r.secret_key).is_err(), "weak params must be refused by unlock");
    }

    #[test]
    fn default_params_register_and_unlock() {
        let r = register(PW, KdfParams::default()).unwrap();
        let keys = unlock(&r.envelope, 1, PW, &r.secret_key).unwrap();
        assert_eq!(BASE64.encode(&keys.public_key().to_bytes()), r.envelope.public_key);
    }

    // ---- F3：伺服器（或只有 token 的人）不能偽造、竄改或回滾 Account ----

    #[test]
    fn a_tampered_envelope_is_rejected() {
        let r = register(PW, fast()).unwrap();
        let vk = r.keys.verifying_key();
        assert!(verify(&r.envelope, 1, &vk).is_ok());
        // 簽章涵蓋每一個欄位：改任何一個都會失敗
        let mut e = r.envelope.clone();
        e.kdf_iterations += 1;
        assert!(verify(&e, 1, &vk).is_err());
        let mut e = r.envelope.clone();
        e.kdf_salt = BASE64.encode(&[9u8; 16]);
        assert!(verify(&e, 1, &vk).is_err());
        let mut e = r.envelope.clone();
        e.recovery_wrapped_private_key = r.envelope.encrypted_private_key.clone();
        assert!(verify(&e, 1, &vk).is_err());
        let mut e = r.envelope.clone();
        e.signature = BASE64.encode(&[0u8; 64]);
        assert!(unlock_unchecked(&e, 1, PW, &r.secret_key).is_err());
    }

    #[test]
    fn rolled_back_or_replayed_versions_do_not_verify() {
        let r = register(PW, fast()).unwrap();
        // 版本 1 的簽章不能被當成版本 2（或相反）
        assert!(unlock_unchecked(&r.envelope, 2, PW, &r.secret_key).is_err());
        assert!(verify(&r.envelope, 1, &r.keys.verifying_key()).is_ok());
    }

    #[test]
    fn an_envelope_signed_by_someone_else_is_rejected() {
        // 持有 token 的攻擊者用自己的金鑰造出一份合法簽章的 Envelope
        let mallory = register(PW, fast()).unwrap();
        let victim = register(PW, fast()).unwrap();
        assert!(verify(&mallory.envelope, 1, &victim.keys.verifying_key()).is_err());
        // 把受害者的密文放進攻擊者簽署的外殼，也無法通過受害者的驗證
        let mut mixed = mallory.envelope.clone();
        mixed.encrypted_private_key = victim.envelope.encrypted_private_key.clone();
        assert!(verify(&mixed, 1, &victim.keys.verifying_key()).is_err());
    }

    // ---- F10：Master Password 先做 NFKC 正規化 ----

    #[test]
    fn password_is_normalized_so_input_methods_do_not_matter() {
        let nfc = "caf\u{e9}-password-1";
        let nfd = "cafe\u{301}-password-1";
        let fullwidth = "ＰＡＳＳＷＯＲＤ-12345";
        let halfwidth = "PASSWORD-12345";
        assert_ne!(nfc.as_bytes(), nfd.as_bytes());
        let r = register(nfc, fast()).unwrap();
        assert!(unlock_unchecked(&r.envelope, 1, nfd, &r.secret_key).is_ok(), "NFC and NFD must be the same password");
        let r = register(fullwidth, fast()).unwrap();
        assert!(unlock_unchecked(&r.envelope, 1, halfwidth, &r.secret_key).is_ok(), "full-width and half-width must match");
        // 真正不同的密碼仍然不同
        assert!(unlock_unchecked(&r.envelope, 1, "PASSWORD-12346", &r.secret_key).is_err());
    }

    // ---- osv passwd ----

    #[test]
    fn changing_the_password_keeps_everything_else() {
        let old = register(PW, fast()).unwrap();
        let new_pw = "my brand new master password";
        let changed = change_password(&old.envelope, &old.keys, &old.secret_key, new_pw, fast(), 2).unwrap();

        // 新密碼＋同一個 Secret Key 解得開，得到同一組金鑰；舊密碼不行
        let k = unlock_unchecked(&changed, 2, new_pw, &old.secret_key).unwrap();
        assert_eq!(*k.to_bundle(), *old.keys.to_bundle());
        assert!(unlock_unchecked(&changed, 2, PW, &old.secret_key).is_err(), "old password must stop working");
        // Recovery Code 與公鑰都沒變，仍然有效
        assert_eq!(changed.recovery_wrapped_private_key, old.envelope.recovery_wrapped_private_key);
        assert_eq!(changed.public_key, old.envelope.public_key);
        assert_eq!(changed.signing_public_key, old.envelope.signing_public_key);
        assert_eq!(*unlock_with_recovery(&changed, 2, &old.recovery_code).unwrap().to_bundle(), *old.keys.to_bundle());
        // 換了新 salt，並且簽章對應新版本（舊版本號的簽章不能重放）
        assert_ne!(changed.kdf_salt, old.envelope.kdf_salt);
        assert!(verify(&changed, 2, &old.keys.verifying_key()).is_ok());
        assert!(verify(&changed, 1, &old.keys.verifying_key()).is_err());
    }

    #[test]
    fn changing_the_password_enforces_the_policy() {
        let r = register(PW, fast()).unwrap();
        assert!(change_password(&r.envelope, &r.keys, &r.secret_key, "short", fast(), 2).is_err());
        assert!(change_password(&r.envelope, &r.keys, "not a secret key", "long enough password", fast(), 2).is_err());
    }

    // ---- 金鑰輪替 ----

    #[test]
    fn rotation_replaces_every_credential_and_keeps_history() {
        let old = register(PW, fast()).unwrap();
        let new_keys = old.keys.rotate().unwrap();
        let new_pw_same = PW;
        let r = rotate(&old.keys, new_keys, new_pw_same, fast(), 2).unwrap();

        // 全新的 Secret Key、Recovery Code、salt 與兩把金鑰
        assert_ne!(*r.secret_key, *old.secret_key);
        assert_ne!(*r.recovery_code, *old.recovery_code);
        assert_ne!(r.envelope.public_key, old.envelope.public_key);
        assert_ne!(r.envelope.signing_public_key, old.envelope.signing_public_key);
        // 新憑證解得開，並帶著歷史（舊簽章公鑰＋舊加密私鑰，直到搬移完成）
        let k = unlock_unchecked(&r.envelope, 2, PW, &r.secret_key).unwrap();
        assert!(k.rotation_pending() && k.history.len() == 1);
        assert_eq!(k.history[0].verifying.to_bytes(), old.keys.verifying_key().to_bytes());
        // 舊的 Secret Key 與舊的 Recovery Code 對新資料全部失效
        assert!(unlock_unchecked(&r.envelope, 2, PW, &old.secret_key).is_err());
        assert!(unlock_with_recovery(&r.envelope, 2, &old.recovery_code).is_err());
        // 輪替簽章存在，且由舊金鑰簽「同意輪替」（不是一般的帳號簽章）
        let rot = BASE64.decode(r.envelope.rotation_signature.as_ref().unwrap().as_bytes()).unwrap();
        let msg = message(&r.envelope, 2).unwrap();
        let consent = sign::account_rotation_message(&old.keys.verifying_key().to_bytes(), &msg);
        assert!(old.keys.verifying_key().verify(&consent, &rot).is_ok());
        assert!(old.keys.verifying_key().verify(&msg, &rot).is_err());
        // 新金鑰簽帳號訊息
        assert!(verify(&r.envelope, 2, &k.verifying_key()).is_ok());
    }

    #[test]
    fn finishing_rotation_drops_the_legacy_keys_but_everything_still_unlocks() {
        let old = register(PW, fast()).unwrap();
        let r = rotate(&old.keys, old.keys.rotate().unwrap(), PW, fast(), 2).unwrap();
        let pending = unlock_unchecked(&r.envelope, 2, PW, &r.secret_key).unwrap();
        assert!(pending.rotation_pending());

        let (done_env, done_keys) = finish_rotation_unchecked(&r.envelope, 2, PW, &r.secret_key, &r.recovery_code).unwrap();
        assert!(!done_keys.rotation_pending());
        assert!(done_env.rotation_signature.is_none());
        // 兩個區塊都解得開，且都不再含舊的加密私鑰；Secret Key 與 Recovery Code 沿用
        for k in [unlock_unchecked(&done_env, 3, PW, &r.secret_key).unwrap(), unlock_with_recovery(&done_env, 3, &r.recovery_code).unwrap()] {
            assert!(!k.rotation_pending());
            assert_eq!(k.history.len(), 1, "the historical signing key is kept to verify old versions");
            assert_eq!(k.encryption_candidates().count(), 1);
        }
        // 版本 2 的簽章不能當成版本 3
        assert!(unlock_unchecked(&done_env, 2, PW, &r.secret_key).is_err());
        // 輸入錯誤的憑證會在寫出前被擋下，不會產生一份解不開的 Account
        let (other_rc, _) = codes::generate_recovery_code().unwrap();
        let (other_sk, _) = codes::generate_secret_key().unwrap();
        assert!(finish_rotation_unchecked(&r.envelope, 2, PW, &r.secret_key, &other_rc).is_err(), "wrong recovery code");
        assert!(finish_rotation_unchecked(&r.envelope, 2, PW, &other_sk, &r.recovery_code).is_err(), "wrong secret key");
        assert!(finish_rotation_unchecked(&r.envelope, 2, "another long password", &r.secret_key, &r.recovery_code).is_err(), "wrong password");
    }

    #[test]
    fn a_device_with_old_keys_gets_a_helpful_error() {
        let old = register(PW, fast()).unwrap();
        let r = rotate(&old.keys, old.keys.rotate().unwrap(), PW, fast(), 2).unwrap();
        let e = verify(&r.envelope, 2, &old.keys.verifying_key()).unwrap_err().to_string();
        assert!(e.contains("osv unlock"), "{e}");
    }
}
