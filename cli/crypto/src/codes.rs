//! Secret Key 與 Recovery Code 的產生、格式化與解析。
//! 各含 16 bytes 隨機值，以 Base32（無填充）顯示並加上前綴與分組，方便抄寫。

use crate::{Error, SymmetricKey};
use data_encoding::BASE32_NOPAD;
use hkdf::Hkdf;
use sha2::Sha256;

pub const SECRET_KEY_PREFIX: &str = "OSV1";
pub const RECOVERY_CODE_PREFIX: &str = "OSVR1";
pub const RAW_LEN: usize = 16;

fn generate(prefix: &str) -> Result<(String, [u8; RAW_LEN]), Error> {
    let mut raw = [0u8; RAW_LEN];
    getrandom::fill(&mut raw).map_err(|_| Error::Random)?;
    Ok((format(prefix, &raw), raw))
}

fn format(prefix: &str, raw: &[u8; RAW_LEN]) -> String {
    let b32 = BASE32_NOPAD.encode(raw);
    let groups: Vec<&str> = b32.as_bytes().chunks(6).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("{prefix}-{}", groups.join("-"))
}

fn parse(prefix: &str, s: &str) -> Result<[u8; RAW_LEN], Error> {
    let s = s.trim().to_ascii_uppercase();
    let body = s
        .strip_prefix(prefix)
        .and_then(|r| r.strip_prefix('-'))
        .ok_or(Error::Invalid("prefix"))?;
    let b32: String = body.chars().filter(|c| *c != '-' && !c.is_whitespace()).collect();
    let bytes = BASE32_NOPAD.decode(b32.as_bytes()).map_err(|_| Error::Invalid("encoding"))?;
    bytes.try_into().map_err(|_| Error::Invalid("length"))
}

/// 回傳（顯示用字串, 原始 bytes）。
pub fn generate_secret_key() -> Result<(String, [u8; RAW_LEN]), Error> {
    generate(SECRET_KEY_PREFIX)
}
pub fn parse_secret_key(s: &str) -> Result<[u8; RAW_LEN], Error> {
    parse(SECRET_KEY_PREFIX, s)
}
pub fn generate_recovery_code() -> Result<(String, [u8; RAW_LEN]), Error> {
    generate(RECOVERY_CODE_PREFIX)
}
pub fn parse_recovery_code(s: &str) -> Result<[u8; RAW_LEN], Error> {
    parse(RECOVERY_CODE_PREFIX, s)
}

/// 由 Recovery Code 的原始 bytes 導出 Recovery Key，用來包裝 Account Key Pair 的私鑰。
pub fn recovery_key(raw: &[u8; RAW_LEN]) -> SymmetricKey {
    let hk = Hkdf::<Sha256>::new(Some(b"osv/recovery-key/v1"), raw);
    let mut out = [0u8; 32];
    hk.expand(b"", &mut out).expect("32 bytes is a valid length");
    SymmetricKey::from_bytes(out)
}
