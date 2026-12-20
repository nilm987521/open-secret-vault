//! Secret Reference（`op://vault/item/field`）與環境檔的解析。純文字處理，不碰網路。

use anyhow::{Result, bail};

pub const SCHEME: &str = "op://";

/// `op://<vault>/<item>/<field>` 或 `op://<vault>/<item>/<section>/<field>`。
/// 各段可用 `%2F`、`%20` 這類百分比編碼表示名稱中的特殊字元。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Reference {
    pub vault: String,
    pub item: String,
    pub section: Option<String>,
    pub field: String,
}

pub fn is_reference(s: &str) -> bool {
    s.starts_with(SCHEME)
}

fn percent_decode(s: &str) -> Result<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3).filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit()));
            let Some(h) = hex else { bail!("invalid percent-encoding in {s:?}") };
            out.push(u8::from_str_radix(h, 16)?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| anyhow::anyhow!("reference is not valid UTF-8 after decoding"))
}

impl std::str::FromStr for Reference {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let Some(rest) = s.strip_prefix(SCHEME) else { bail!("a secret reference must start with {SCHEME}") };
        let parts: Vec<&str> = rest.split('/').collect();
        if !(3..=4).contains(&parts.len()) {
            bail!("expected {SCHEME}<vault>/<item>/<field> or {SCHEME}<vault>/<item>/<section>/<field>");
        }
        if parts.iter().any(|p| p.is_empty()) {
            bail!("a secret reference has an empty part");
        }
        let d: Vec<String> = parts.iter().map(|p| percent_decode(p)).collect::<Result<_>>()?;
        Ok(match d.len() {
            3 => Reference { vault: d[0].clone(), item: d[1].clone(), section: None, field: d[2].clone() },
            _ => Reference { vault: d[0].clone(), item: d[1].clone(), section: Some(d[2].clone()), field: d[3].clone() },
        })
    }
}

/// 解析環境檔：`NAME=value`、可有 `export` 前綴，`#` 開頭為註解，值可用單或雙引號包住。
pub fn parse_env_file(text: &str) -> Result<Vec<(String, String)>> {
    let mut out = vec![];
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim_start).unwrap_or(line);
        let Some((name, value)) = line.split_once('=') else { bail!("line {}: expected NAME=value", n + 1) };
        let name = name.trim();
        let valid = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            bail!("line {}: invalid variable name {name:?}", n + 1);
        }
        let v = value.trim();
        let v = match v.as_bytes() {
            [q @ (b'"' | b'\''), .., e] if q == e && v.len() >= 2 => &v[1..v.len() - 1],
            _ => v,
        };
        out.push((name.to_string(), v.to_string()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> Result<Reference> {
        s.parse()
    }

    #[test]
    fn valid_references() {
        let a = r("op://Personal/GitHub/password").unwrap();
        assert_eq!((a.vault.as_str(), a.item.as_str(), a.section, a.field.as_str()), ("Personal", "GitHub", None, "password"));
        let b = r("op://v/i/Login/user").unwrap();
        assert_eq!((b.section.as_deref(), b.field.as_str()), (Some("Login"), "user"));
    }

    #[test]
    fn percent_decoding() {
        let a = r("op://My%20Vault/a%2Fb/pass%25word").unwrap();
        assert_eq!((a.vault.as_str(), a.item.as_str(), a.field.as_str()), ("My Vault", "a/b", "pass%word"));
        assert_eq!(r("op://%E5%B7%A5%E4%BD%9C/x/y").unwrap().vault, "工作");
        assert!(r("op://v/i/%zz").is_err());
        assert!(r("op://v/i/%2").is_err());
        assert!(r("op://v/i/%FF").is_err(), "invalid UTF-8");
    }

    #[test]
    fn invalid_references() {
        for s in ["", "op://", "op://v", "op://v/i", "op://v//f", "op://v/i/", "op://a/b/c/d/e", "http://v/i/f", "OP://v/i/f", " op://v/i/f"] {
            assert!(r(s).is_err(), "{s:?} must be rejected");
        }
        assert!(is_reference("op://x") && !is_reference("x op://y"));
    }

    #[test]
    fn env_file() {
        let t = "# comment\n\nA=1\nexport B = two words \nC=\"op://v/i/f\"\nD='x=y'\nE=\n  F=op://a/b/c  \n";
        let v = parse_env_file(t).unwrap();
        let g = |k: &str| v.iter().find(|(n, _)| n == k).unwrap().1.clone();
        assert_eq!((g("A").as_str(), g("B").as_str(), g("C").as_str(), g("D").as_str(), g("E").as_str(), g("F").as_str()), ("1", "two words", "op://v/i/f", "x=y", "", "op://a/b/c"));
        assert!(parse_env_file("novalue").is_err());
        assert!(parse_env_file("1BAD=x").is_err());
        assert!(parse_env_file("BA-D=x").is_err());
        assert!(parse_env_file("=x").is_err());
    }
}
