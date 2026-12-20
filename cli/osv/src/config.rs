//! 設定：旗標與環境變數（由 clap 處理）優先於設定檔，再其次為預設值。

use anyhow::{Result, bail};
use serde::Deserialize;
use std::{path::{Path, PathBuf}, time::Duration};

pub const DEFAULT_ADDRESS: &str = "http://127.0.0.1:8200";
pub const DEFAULT_MOUNT: &str = "osv";
pub const DEFAULT_IDLE_SECS: u64 = 30 * 60;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    address: Option<String>,
    mount: Option<String>,
    agent_idle_secs: Option<u64>,
    oidc_mount: Option<String>,
    oidc_role: Option<String>,
    oidc_redirect_uri: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub address: String,
    pub mount: String,
    pub agent_idle: Duration,
    /// OpenBao 上 OIDC auth method 的掛載路徑，預設 `oidc`。
    pub oidc_mount: String,
    /// OIDC role；省略時使用 OpenBao 端設定的 default_role。
    pub oidc_role: Option<String>,
    /// 必須與 OIDC role 的 allowed_redirect_uris 一致；預設與 `bao login` 相同。
    pub oidc_redirect_uri: String,
}

pub const DEFAULT_OIDC_REDIRECT: &str = "http://localhost:8250/oidc/callback";

impl Config {
    /// `address`、`mount` 為旗標或環境變數的值（若有）。設定檔不存在視為空。
    pub fn load(file: &Path, address: Option<String>, mount: Option<String>) -> Result<Self> {
        let f: FileConfig = match std::fs::read_to_string(file) {
            Ok(s) => toml::from_str(&s).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => FileConfig::default(),
            Err(e) => return Err(e.into()),
        };
        let address = address.or(f.address).unwrap_or_else(|| DEFAULT_ADDRESS.into());
        let mount = mount.or(f.mount).unwrap_or_else(|| DEFAULT_MOUNT.into());
        let idle = f.agent_idle_secs.unwrap_or(DEFAULT_IDLE_SECS);
        if idle == 0 {
            bail!("agent_idle_secs must be greater than 0");
        }
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let cfg = Config {
            address: address.trim_end_matches('/').to_string(),
            mount: mount.trim_matches('/').to_string(),
            agent_idle: Duration::from_secs(idle),
            oidc_mount: env("OSV_OIDC_MOUNT").or(f.oidc_mount).unwrap_or_else(|| "oidc".into()).trim_matches('/').to_string(),
            oidc_role: env("OSV_OIDC_ROLE").or(f.oidc_role),
            oidc_redirect_uri: env("OSV_OIDC_REDIRECT_URI").or(f.oidc_redirect_uri).unwrap_or_else(|| DEFAULT_OIDC_REDIRECT.into()),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        if self.mount.is_empty() || self.mount.contains("//") || self.mount.contains("..") {
            bail!("invalid mount path: {:?}", self.mount);
        }
        if self.oidc_mount.is_empty() || self.oidc_mount.contains("..") || self.oidc_mount.contains("//") {
            bail!("invalid oidc_mount: {:?}", self.oidc_mount);
        }
        let rest = if let Some(r) = self.address.strip_prefix("https://") {
            r
        } else if let Some(r) = self.address.strip_prefix("http://") {
            // 明文 HTTP 只允許本機，避免 token 與密文經過網路時被竄改或側錄。
            let host = r.split('/').next().unwrap_or("");
            let host = host.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map_or(host, |(h, _)| h);
            if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
                bail!("plain http is only allowed for loopback addresses; use https://");
            }
            r
        } else {
            bail!("address must start with https:// (or http:// for loopback)");
        };
        if rest.is_empty() || rest.starts_with('/') {
            bail!("address has no host");
        }
        Ok(())
    }

    /// 識別 Secret Key 與 Account 的鍵：不同伺服器或 Mount 互不相干。
    pub fn profile(&self) -> String {
        format!("{}|{}", self.address, self.mount)
    }
}

pub fn config_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("OSV_CONFIG_DIR") {
        return d.into();
    }
    directories::ProjectDirs::from("", "", "osv")
        .map(|d| d.config_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(".osv"))
}

pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("OSV_DATA_DIR") {
        return d.into();
    }
    directories::ProjectDirs::from("", "", "osv")
        .map(|d| d.data_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(".osv"))
}

pub fn config_file() -> PathBuf {
    config_dir().join("config.toml")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(toml: Option<&str>, a: Option<&str>, m: Option<&str>) -> Result<Config> {
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("config.toml");
        if let Some(t) = toml {
            std::fs::write(&p, t)?;
        }
        Config::load(&p, a.map(Into::into), m.map(Into::into))
    }

    #[test]
    fn defaults() {
        let c = load(None, None, None).unwrap();
        assert_eq!((c.address.as_str(), c.mount.as_str()), (DEFAULT_ADDRESS, "osv"));
        assert_eq!(c.agent_idle, Duration::from_secs(1800));
    }

    #[test]
    fn precedence_flag_over_file_over_default() {
        let t = "address = \"https://file.example\"\nmount = \"filemount\"\n";
        let c = load(Some(t), None, None).unwrap();
        assert_eq!((c.address.as_str(), c.mount.as_str()), ("https://file.example", "filemount"));
        let c = load(Some(t), Some("https://flag.example/"), Some("/m/")).unwrap();
        assert_eq!((c.address.as_str(), c.mount.as_str()), ("https://flag.example", "m"));
    }

    #[test]
    fn rejects_insecure_and_malformed() {
        assert!(load(None, Some("http://bao.example:8200"), None).is_err());
        assert!(load(None, Some("http://localhost:8200"), None).is_ok());
        assert!(load(None, Some("http://[::1]:8200"), None).is_ok());
        assert!(load(None, Some("http://127.0.0.1.evil.com"), None).is_err());
        assert!(load(None, Some("ftp://x"), None).is_err());
        assert!(load(None, Some("https://"), None).is_err());
        assert!(load(None, None, Some("a/../b")).is_err());
        assert!(load(None, None, Some("/")).is_err());
        assert!(load(Some("agent_idle_secs = 0"), None, None).is_err());
        assert!(load(Some("bogus = 1"), None, None).is_err(), "unknown keys must be rejected");
        assert!(load(Some("not toml ["), None, None).is_err());
    }

    #[test]
    fn profile_differs_per_server_and_mount() {
        let a = load(None, Some("https://a.example"), Some("osv")).unwrap();
        let b = load(None, Some("https://a.example"), Some("other")).unwrap();
        assert_ne!(a.profile(), b.profile());
    }
}
