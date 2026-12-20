//! Account 的建立與解鎖：把 Master Password 與 Secret Key 轉成 Account Key Pair 的私鑰。
//! 這裡全是純函式，不碰網路與檔案。伺服器永遠只看到下面的 `AccountEnvelope`。

use anyhow::{Result, bail};
use crypto::{
    aead, codes,
    kdf::{self, KdfParams},
    wrap::{self, PrivateKey},
};
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const SCHEMA_VERSION: u32 = 1;
pub const MIN_PASSWORD_CHARS: usize = 10;

/// 客戶端可接受的 KDF 參數範圍。伺服器若被攻破，可能回傳過弱的參數誘使客戶端降級，
/// 或過強的參數讓客戶端耗盡記憶體，所以兩端都要檢查。
pub const MIN_MEMORY_KIB: u32 = 19 * 1024;
pub const MAX_MEMORY_KIB: u32 = 1024 * 1024;
pub const MIN_ITERATIONS: u32 = 2;
pub const MAX_ITERATIONS: u32 = 100;
pub const MAX_PARALLELISM: u32 = 64;

/// 與外掛 `accounts/me` 的欄位一一對應（base64 字串）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountEnvelope {
    pub schema_version: u32,
    pub public_key: String,
    pub encrypted_private_key: String,
    pub recovery_wrapped_private_key: String,
    pub kdf_salt: String,
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub kdf_parallelism: u32,
}

/// 註冊的結果。`secret_key` 與 `recovery_code` 只存在於本機，要交給使用者保管。
pub struct Registration {
    pub envelope: AccountEnvelope,
    pub secret_key: Zeroizing<String>,
    pub recovery_code: Zeroizing<String>,
}

// AAD 綁定公鑰：把另一個 Account 的加密私鑰換進來時，解密會失敗。
fn aad_unlock(public_key: &[u8]) -> Vec<u8> {
    [b"osv/account/private-key/v1".as_slice(), public_key].concat()
}
fn aad_recovery(public_key: &[u8]) -> Vec<u8> {
    [b"osv/account/recovery/v1".as_slice(), public_key].concat()
}

pub fn check_password(pw: &str) -> Result<()> {
    if pw.chars().count() < MIN_PASSWORD_CHARS {
        bail!("Master Password must be at least {MIN_PASSWORD_CHARS} characters");
    }
    Ok(())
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

pub fn register(master_password: &str, params: KdfParams) -> Result<Registration> {
    let (private, _) = wrap::generate_keypair();
    seal_account(&private, master_password, params)
}

/// 用 Recovery Code 取回私鑰後，設定新的 Master Password，並換新 Secret Key 與 Recovery Code。
/// Account Key Pair 不變，所以已經以公鑰包裝的 Vault Key 不需要重新包裝。
pub fn rekey(private: &PrivateKey, new_master_password: &str, params: KdfParams) -> Result<Registration> {
    seal_account(private, new_master_password, params)
}

fn seal_account(private: &PrivateKey, master_password: &str, params: KdfParams) -> Result<Registration> {
    check_password(master_password)?;
    let (secret_key, sk_raw) = codes::generate_secret_key()?;
    let (recovery_code, rc_raw) = codes::generate_recovery_code()?;
    let sk_raw = Zeroizing::new(sk_raw);
    let rc_raw = Zeroizing::new(rc_raw);

    let salt = kdf::random_salt()?;
    let unlock_key = kdf::derive_account_unlock_key(master_password.as_bytes(), &*sk_raw, &salt, params)?;
    let pk = private.public_key().to_bytes();
    let sk_bytes = Zeroizing::new(private.to_bytes());

    let encrypted = aead::encrypt(&unlock_key, &aad_unlock(&pk), &*sk_bytes)?;
    let recovery = aead::encrypt(&codes::recovery_key(&rc_raw), &aad_recovery(&pk), &*sk_bytes)?;

    Ok(Registration {
        envelope: AccountEnvelope {
            schema_version: SCHEMA_VERSION,
            public_key: BASE64.encode(&pk),
            encrypted_private_key: BASE64.encode(&encrypted),
            recovery_wrapped_private_key: BASE64.encode(&recovery),
            kdf_salt: BASE64.encode(&salt),
            kdf_memory_kib: params.memory_kib,
            kdf_iterations: params.iterations,
            kdf_parallelism: params.parallelism,
        },
        secret_key: Zeroizing::new(secret_key),
        recovery_code: Zeroizing::new(recovery_code),
    })
}

fn decode(s: &str, what: &str) -> Result<Vec<u8>> {
    BASE64.decode(s.as_bytes()).map_err(|_| anyhow::anyhow!("account data is corrupt: {what}"))
}

fn params_of(e: &AccountEnvelope) -> KdfParams {
    KdfParams { memory_kib: e.kdf_memory_kib, iterations: e.kdf_iterations, parallelism: e.kdf_parallelism }
}

/// 以 Master Password 與 Secret Key 解開私鑰。密碼或 Secret Key 錯誤時，錯誤訊息不區分是哪一個。
pub fn unlock(e: &AccountEnvelope, master_password: &str, secret_key: &str) -> Result<PrivateKey> {
    let wrong = || anyhow::anyhow!("wrong Master Password or Secret Key");
    if e.schema_version != SCHEMA_VERSION {
        bail!("unsupported account schema_version {}", e.schema_version);
    }
    let params = params_of(e);
    validate_kdf_params(&params)?;
    let sk_raw = Zeroizing::new(codes::parse_secret_key(secret_key).map_err(|_| anyhow::anyhow!("malformed Secret Key"))?);
    let salt: [u8; kdf::SALT_LEN] = decode(&e.kdf_salt, "salt")?.try_into().map_err(|_| anyhow::anyhow!("account data is corrupt: salt"))?;
    let pk = decode(&e.public_key, "public key")?;

    let key = kdf::derive_account_unlock_key(master_password.as_bytes(), &*sk_raw, &salt, params)?;
    let blob = decode(&e.encrypted_private_key, "private key")?;
    let plain = Zeroizing::new(aead::decrypt(&key, &aad_unlock(&pk), &blob).map_err(|_| wrong())?);
    finish(&plain, &pk)
}

/// 以 Recovery Code 解開私鑰（復原流程使用）。
pub fn unlock_with_recovery(e: &AccountEnvelope, recovery_code: &str) -> Result<PrivateKey> {
    let rc = Zeroizing::new(codes::parse_recovery_code(recovery_code).map_err(|_| anyhow::anyhow!("malformed Recovery Code"))?);
    let pk = decode(&e.public_key, "public key")?;
    let blob = decode(&e.recovery_wrapped_private_key, "recovery data")?;
    let plain = Zeroizing::new(
        aead::decrypt(&codes::recovery_key(&rc), &aad_recovery(&pk), &blob).map_err(|_| anyhow::anyhow!("wrong Recovery Code"))?,
    );
    finish(&plain, &pk)
}

/// 解出的私鑰必須與伺服器宣稱的公鑰相符，否則視為資料被竄改。
fn finish(plain: &[u8], expected_public: &[u8]) -> Result<PrivateKey> {
    let sk = PrivateKey::from_bytes(plain).map_err(|_| anyhow::anyhow!("account data is corrupt: private key"))?;
    if sk.public_key().to_bytes().as_slice() != expected_public {
        bail!("account data is inconsistent (public key mismatch)");
    }
    Ok(sk)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "correct horse battery";
    fn fast() -> KdfParams {
        KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 }
    }
    // 測試用的低成本參數低於客戶端下限，直接走 unlock 會被拒絕，所以用 unlock_unchecked 繞過範圍檢查。
    fn unlock_unchecked(e: &AccountEnvelope, pw: &str, sk: &str) -> Result<PrivateKey> {
        let p = params_of(e);
        let sk_raw = codes::parse_secret_key(sk)?;
        let salt: [u8; 16] = decode(&e.kdf_salt, "")?.try_into().unwrap();
        let pk = decode(&e.public_key, "")?;
        let key = kdf::derive_account_unlock_key(pw.as_bytes(), &sk_raw, &salt, p)?;
        let plain = aead::decrypt(&key, &aad_unlock(&pk), &decode(&e.encrypted_private_key, "")?).map_err(|_| anyhow::anyhow!("wrong"))?;
        finish(&plain, &pk)
    }

    #[test]
    fn register_then_unlock_roundtrip() {
        let r = register(PW, fast()).unwrap();
        let sk = unlock_unchecked(&r.envelope, PW, &r.secret_key).unwrap();
        assert_eq!(BASE64.encode(&sk.public_key().to_bytes()), r.envelope.public_key);
    }

    #[test]
    fn wrong_password_or_secret_key_fails() {
        let r = register(PW, fast()).unwrap();
        assert!(unlock_unchecked(&r.envelope, "another long password", &r.secret_key).is_err());
        let (other_sk, _) = codes::generate_secret_key().unwrap();
        assert!(unlock_unchecked(&r.envelope, PW, &other_sk).is_err());
    }

    #[test]
    fn recovery_code_unlocks_same_key_and_wrong_code_fails() {
        let r = register(PW, fast()).unwrap();
        let sk = unlock_with_recovery(&r.envelope, &r.recovery_code).unwrap();
        assert_eq!(BASE64.encode(&sk.public_key().to_bytes()), r.envelope.public_key);
        let (other, _) = codes::generate_recovery_code().unwrap();
        assert!(unlock_with_recovery(&r.envelope, &other).is_err());
        assert!(unlock_with_recovery(&r.envelope, &r.secret_key).is_err(), "Secret Key is not a Recovery Code");
    }

    #[test]
    fn swapping_in_another_accounts_blob_is_detected() {
        let a = register(PW, fast()).unwrap();
        let b = register(PW, fast()).unwrap();
        let mut forged = a.envelope.clone();
        forged.encrypted_private_key = b.envelope.encrypted_private_key.clone();
        assert!(unlock_unchecked(&forged, PW, &a.secret_key).is_err());
        let mut forged = a.envelope.clone();
        forged.recovery_wrapped_private_key = b.envelope.recovery_wrapped_private_key.clone();
        assert!(unlock_with_recovery(&forged, &a.recovery_code).is_err());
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
        assert_ne!(r.envelope.kdf_salt, r2.envelope.kdf_salt);
        assert_ne!(*r.secret_key, *r2.secret_key);
    }

    #[test]
    fn recovery_rotates_everything_but_keeps_the_key_pair() {
        let old = register(PW, fast()).unwrap();
        let private = unlock_with_recovery(&old.envelope, &old.recovery_code).unwrap();
        let new_pw = "a completely new password";
        let new = rekey(&private, new_pw, fast()).unwrap();

        // 同一把 Account Key Pair：Vault Key 不必重新包裝
        assert_eq!(new.envelope.public_key, old.envelope.public_key);
        // 新的 Secret Key、Recovery Code、salt
        assert_ne!(*new.secret_key, *old.secret_key);
        assert_ne!(*new.recovery_code, *old.recovery_code);
        assert_ne!(new.envelope.kdf_salt, old.envelope.kdf_salt);
        assert_ne!(new.envelope.encrypted_private_key, old.envelope.encrypted_private_key);

        // 新憑證可以解鎖，得到同一把私鑰
        let again = unlock_unchecked(&new.envelope, new_pw, &new.secret_key).unwrap();
        assert_eq!(again.to_bytes(), private.to_bytes());
        // 舊的密碼加舊 Secret Key、舊密碼加新 Secret Key、新密碼加舊 Secret Key 都不行
        assert!(unlock_unchecked(&new.envelope, PW, &old.secret_key).is_err());
        assert!(unlock_unchecked(&new.envelope, PW, &new.secret_key).is_err());
        assert!(unlock_unchecked(&new.envelope, new_pw, &old.secret_key).is_err(), "old Secret Key must be dead");
        // 舊 Recovery Code 對新資料無效，新的有效
        assert!(unlock_with_recovery(&new.envelope, &old.recovery_code).is_err());
        assert_eq!(unlock_with_recovery(&new.envelope, &new.recovery_code).unwrap().to_bytes(), private.to_bytes());
    }

    #[test]
    fn rekey_enforces_password_policy() {
        let r = register(PW, fast()).unwrap();
        let private = unlock_with_recovery(&r.envelope, &r.recovery_code).unwrap();
        assert!(rekey(&private, "short", fast()).is_err());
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
        assert!(unlock(&r.envelope, PW, &r.secret_key).is_err(), "weak params must be refused by unlock");
    }

    #[test]
    fn default_params_register_and_unlock() {
        let r = register(PW, KdfParams::default()).unwrap();
        let sk = unlock(&r.envelope, PW, &r.secret_key).unwrap();
        assert_eq!(BASE64.encode(&sk.public_key().to_bytes()), r.envelope.public_key);
    }
}
