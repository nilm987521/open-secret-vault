//! 共享用的身分材料：Fingerprint 與 Share Code（見 ADR-0005）。
//!
//! 兩者都只由「公鑰」決定，不含任何機密。Fingerprint 讓兩個人在伺服器以外的管道核對對方的公鑰；
//! Share Code 把 entity ID 與兩把公鑰包成一個可複製貼上的字串，由本人交給 owner。
//! 接收方一律由公鑰重新計算 Fingerprint，不信任任何別人附上的指紋字串。

use crate::{Error, sign::{VerifyingKey, sha256}, wrap::PublicKey};
use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};

pub const FINGERPRINT_LEN: usize = 20; // 160 bit
pub const SHARE_CODE_PREFIX: &str = "OSVS1";
const CHECKSUM_LEN: usize = 4;
const FINGERPRINT_LABEL: &[u8] = b"osv/fingerprint/v1";
const CHECKSUM_LABEL: &[u8] = b"osv/share-code/v1";
/// entity ID 以 1 byte 長度編碼。
pub const MAX_ENTITY_LEN: usize = 255;

/// `SHA-256("osv/fingerprint/v1" ‖ public_key ‖ signing_public_key)` 的前 160 bit。
pub fn fingerprint(public_key: &[u8; 32], signing_public_key: &[u8; 32]) -> [u8; FINGERPRINT_LEN] {
    let mut h = Sha256::new();
    h.update(FINGERPRINT_LABEL);
    h.update(public_key);
    h.update(signing_public_key);
    let full: [u8; 32] = h.finalize().into();
    full[..FINGERPRINT_LEN].try_into().expect("20 <= 32")
}

/// 8 組、每組 4 個 base32 字元（160 bit 剛好 32 字元，沒有填充），以 `-` 分隔。
pub fn format_fingerprint(fp: &[u8; FINGERPRINT_LEN]) -> String {
    let b32 = BASE32_NOPAD.encode(fp);
    b32.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).expect("base32 is ascii")).collect::<Vec<_>>().join("-")
}

/// 解析人類輸入的 Fingerprint：不分大小寫，忽略空白與 `-`。
pub fn parse_fingerprint(s: &str) -> Result<[u8; FINGERPRINT_LEN], Error> {
    let b32 = squash(s);
    let bytes = BASE32_NOPAD.decode(b32.as_bytes()).map_err(|_| Error::Invalid("fingerprint encoding"))?;
    bytes.try_into().map_err(|_| Error::Invalid("fingerprint length"))
}

fn squash(s: &str) -> String {
    s.chars().filter(|c| *c != '-' && !c.is_whitespace()).collect::<String>().to_ascii_uppercase()
}

/// 一個人願意交給 owner 的身分：entity ID 與兩把公鑰。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareCode {
    pub entity: String,
    pub public_key: [u8; 32],
    pub signing_public_key: [u8; 32],
}

impl ShareCode {
    pub fn new(entity: &str, public_key: &PublicKey, signing_public_key: &VerifyingKey) -> Result<Self, Error> {
        if entity.is_empty() || entity.len() > MAX_ENTITY_LEN {
            return Err(Error::Invalid("entity id"));
        }
        Ok(Self { entity: entity.into(), public_key: public_key.to_bytes(), signing_public_key: signing_public_key.to_bytes() })
    }

    /// 由公鑰重新計算，從不讀取字串中任何「指紋」。
    pub fn fingerprint(&self) -> [u8; FINGERPRINT_LEN] {
        fingerprint(&self.public_key, &self.signing_public_key)
    }

    fn payload(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(1 + self.entity.len() + 64);
        p.push(self.entity.len() as u8);
        p.extend_from_slice(self.entity.as_bytes());
        p.extend_from_slice(&self.public_key);
        p.extend_from_slice(&self.signing_public_key);
        p
    }

    /// `OSVS1-` 加上 base32，每 8 個字元一組。
    pub fn encode(&self) -> String {
        let mut raw = self.payload();
        let sum = checksum(&raw);
        raw.extend_from_slice(&sum);
        let b32 = BASE32_NOPAD.encode(&raw);
        let groups: Vec<&str> = b32.as_bytes().chunks(8).map(|c| std::str::from_utf8(c).expect("base32 is ascii")).collect();
        format!("{SHARE_CODE_PREFIX}-{}", groups.join("-"))
    }

    /// 擋下抄寫或複製時的錯誤（校驗碼）、版本不符、長度不符，以及不是合法點的公鑰。
    pub fn parse(s: &str) -> Result<Self, Error> {
        let s = s.trim().to_ascii_uppercase();
        let body = s.strip_prefix(SHARE_CODE_PREFIX).and_then(|r| r.strip_prefix('-')).ok_or(Error::Invalid("share code version"))?;
        let raw = BASE32_NOPAD.decode(squash(body).as_bytes()).map_err(|_| Error::Invalid("share code encoding"))?;
        if raw.len() < CHECKSUM_LEN + 1 {
            return Err(Error::Invalid("share code length"));
        }
        let (payload, sum) = raw.split_at(raw.len() - CHECKSUM_LEN);
        if checksum(payload) != sum {
            return Err(Error::Invalid("share code checksum"));
        }
        let n = payload[0] as usize;
        if n == 0 || payload.len() != 1 + n + 64 {
            return Err(Error::Invalid("share code length"));
        }
        let entity = std::str::from_utf8(&payload[1..1 + n]).map_err(|_| Error::Invalid("entity id"))?.to_string();
        let pk: [u8; 32] = payload[1 + n..1 + n + 32].try_into().expect("length checked");
        let spk: [u8; 32] = payload[1 + n + 32..].try_into().expect("length checked");
        PublicKey::from_bytes(&pk)?;
        VerifyingKey::from_bytes(&spk)?;
        Ok(Self { entity, public_key: pk, signing_public_key: spk })
    }
}

fn checksum(payload: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut m = CHECKSUM_LABEL.to_vec();
    m.extend_from_slice(payload);
    sha256(&m)[..CHECKSUM_LEN].try_into().expect("4 <= 32")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sign::SigningKey, wrap};

    fn sample() -> ShareCode {
        let (_, pk) = wrap::generate_keypair();
        let sk = SigningKey::generate().unwrap();
        ShareCode::new("0d2b4c4e-6a0e-4a52-9f0a-8e5f8f6b1c11", &pk, &sk.verifying_key()).unwrap()
    }

    #[test]
    fn fingerprint_format_roundtrip() {
        let sc = sample();
        let s = format_fingerprint(&sc.fingerprint());
        assert_eq!(s.len(), 8 * 4 + 7);
        assert_eq!(s.split('-').count(), 8);
        assert!(s.split('-').all(|g| g.len() == 4));
        assert_eq!(parse_fingerprint(&s).unwrap(), sc.fingerprint());
        assert_eq!(parse_fingerprint(&s.to_lowercase().replace('-', " ")).unwrap(), sc.fingerprint());
        assert!(parse_fingerprint("ABCD-EFGH").is_err());
        assert!(parse_fingerprint(&format!("{s}-AAAA")).is_err());
    }

    #[test]
    fn fingerprint_depends_on_both_keys() {
        let a = sample();
        let b = sample();
        let mixed = fingerprint(&a.public_key, &b.signing_public_key);
        assert_ne!(mixed, a.fingerprint());
        assert_ne!(mixed, b.fingerprint());
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn share_code_roundtrip_and_tolerance() {
        let sc = sample();
        let s = sc.encode();
        assert!(s.starts_with("OSVS1-"));
        assert_eq!(ShareCode::parse(&s).unwrap(), sc);
        assert_eq!(ShareCode::parse(&s.to_lowercase()).unwrap(), sc);
        assert_eq!(ShareCode::parse(&format!("  {}\n", s.replace('-', " "))).unwrap_err(), Error::Invalid("share code version"), "the prefix separator is required");
        assert_eq!(ShareCode::parse(&format!("  {s}\n")).unwrap(), sc);
        assert_eq!(ShareCode::parse(&s).unwrap().fingerprint(), sc.fingerprint());
    }

    #[test]
    fn every_single_character_typo_is_caught() {
        let s = sample().encode();
        let body_start = "OSVS1-".len();
        for i in body_start..s.len() {
            if s.as_bytes()[i] == b'-' {
                continue;
            }
            for repl in ['A', '2', 'Z', '7'] {
                if s.as_bytes()[i] as char == repl {
                    continue;
                }
                let mut t = s.clone().into_bytes();
                t[i] = repl as u8;
                let t = String::from_utf8(t).unwrap();
                assert!(ShareCode::parse(&t).is_err(), "typo at {i} ({repl}) was accepted: {t}");
            }
        }
    }

    #[test]
    fn truncated_or_extended_codes_are_rejected() {
        let s = sample().encode();
        assert!(ShareCode::parse(&s[..s.len() - 8]).is_err());
        assert!(ShareCode::parse(&s[..s.len() - 1]).is_err());
        assert!(ShareCode::parse(&format!("{s}AAAA")).is_err());
        assert!(ShareCode::parse("").is_err());
        assert!(ShareCode::parse("OSVS1-").is_err());
        assert!(ShareCode::parse(&s.replacen("OSVS1", "OSVS2", 1)).is_err(), "unknown version");
        let secret = crate::codes::generate_secret_key().unwrap().0;
        assert!(ShareCode::parse(&secret).is_err(), "other code kinds are not share codes");
    }

    #[test]
    fn malformed_contents_are_rejected_even_with_a_valid_checksum() {
        // 自己重算校驗碼，確認結構檢查本身有作用。
        let wrap_code = |payload: Vec<u8>| {
            let mut raw = payload.clone();
            raw.extend_from_slice(&checksum(&payload));
            format!("{SHARE_CODE_PREFIX}-{}", BASE32_NOPAD.encode(&raw))
        };
        let sc = sample();
        let good = sc.payload();
        assert_eq!(ShareCode::parse(&wrap_code(good.clone())).unwrap(), sc);
        let mut short = good.clone();
        short.pop();
        assert!(ShareCode::parse(&wrap_code(short)).is_err());
        let mut long = good.clone();
        long.push(0);
        assert!(ShareCode::parse(&wrap_code(long)).is_err());
        let mut empty_entity = vec![0u8];
        empty_entity.extend_from_slice(&good[1 + sc.entity.len()..]);
        assert!(ShareCode::parse(&wrap_code(empty_entity)).is_err());
        let mut bad_utf8 = good.clone();
        bad_utf8[1] = 0xFF;
        assert!(ShareCode::parse(&wrap_code(bad_utf8)).is_err());
        // 簽章公鑰不是合法的曲線點（y = 2 不在曲線上）。
        let mut bad_point = good.clone();
        let n = bad_point.len();
        bad_point[n - 32..].fill(0);
        bad_point[n - 32] = 2;
        assert!(ShareCode::parse(&wrap_code(bad_point)).is_err());
        assert!(ShareCode::new("", &wrap::generate_keypair().1, &SigningKey::generate().unwrap().verifying_key()).is_err());
        let long_entity = "x".repeat(MAX_ENTITY_LEN + 1);
        assert!(ShareCode::new(&long_entity, &wrap::generate_keypair().1, &SigningKey::generate().unwrap().verifying_key()).is_err());
    }
}
