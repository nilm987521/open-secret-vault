//! 所有對 OpenBao 的 HTTP 連線共用的設定：不跟隨轉址、逾時，以及信任哪些根憑證。

use anyhow::{Context, Result};
use std::time::Duration;
use ureq::tls::{Certificate, RootCerts, TlsConfig};

/// 指向 PEM 檔，內含要信任的 CA（取代系統信任庫）。適用於私有 CA 或想把信任固定在某一張根憑證時。
pub const CA_FILE_ENV: &str = "OSV_CA_FILE";

/// 預設信任作業系統的信任庫（含企業私有 CA）；設了 `OSV_CA_FILE` 則只信任該檔案裡的憑證。
fn roots(ca_file: Option<&std::path::Path>) -> Result<RootCerts> {
    let Some(path) = ca_file else { return Ok(RootCerts::PlatformVerifier) };
    let pem = std::fs::read(path).with_context(|| format!("cannot read the CA file {}", path.display()))?;
    let certs: Vec<Certificate<'static>> = ureq::tls::parse_pem(&pem)
        .filter_map(|i| match i {
            Ok(ureq::tls::PemItem::Certificate(c)) => Some(Ok(c)),
            Ok(_) => None,
            Err(e) => Some(Err(e)),
        })
        .collect::<std::result::Result<_, _>>()
        .with_context(|| format!("{} is not a valid PEM file", path.display()))?;
    if certs.is_empty() {
        anyhow::bail!("{} contains no certificate", path.display());
    }
    Ok(RootCerts::new_with_certs(&certs))
}

pub fn agent() -> Result<ureq::Agent> {
    agent_with(std::env::var_os(CA_FILE_ENV).map(std::path::PathBuf::from).as_deref())
}

pub fn agent_with(ca_file: Option<&std::path::Path>) -> Result<ureq::Agent> {
    Ok(ureq::Agent::config_builder()
        .http_status_as_error(false)
        // OpenBao 的 API 不需要轉址（HA 的 standby 由伺服器內部轉發）。跟隨轉址會把 X-Vault-Token
        // 帶給任意主機，並讓 https 被導到 http，所以一律不跟隨，3xx 視為錯誤。
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(30)))
        .tls_config(TlsConfig::builder().root_certs(roots(ca_file)?).build())
        .build()
        .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_trust_store_is_the_default() {
        assert!(matches!(roots(None).unwrap(), RootCerts::PlatformVerifier));
        assert!(agent_with(None).is_ok());
    }

    #[test]
    fn a_bad_ca_file_is_an_error_not_a_silent_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let e = |name: &str, body: &str| {
            let p = dir.path().join(name);
            std::fs::write(&p, body).unwrap();
            agent_with(Some(&p)).err().map(|e| format!("{e:#}")).unwrap_or_default()
        };
        assert!(e("empty.pem", "").contains("no certificate"));
        assert!(e("junk.pem", "-----BEGIN CERTIFICATE-----\n!!!notbase64\n-----END CERTIFICATE-----\n").contains("PEM"));
        assert!(agent_with(Some(&dir.path().join("missing.pem"))).err().unwrap().to_string().contains("cannot read"));
    }
}
