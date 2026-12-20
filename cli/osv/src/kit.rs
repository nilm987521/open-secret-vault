//! Emergency Kit：可列印的文字檔，內含 Secret Key 與 Recovery Code。

use anyhow::{Context, Result};
use std::{io::Write, os::unix::fs::OpenOptionsExt, path::Path};

/// 由 Unix 秒數換算 UTC 日期（Howard Hinnant 的 civil_from_days）。
pub fn utc_date(secs: u64) -> String {
    let z = (secs / 86400) as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{:02}-{:02}", if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn render(address: &str, mount: &str, date: &str, secret_key: &str, recovery_code: &str) -> String {
    format!(
        "OPEN SECRET VAULT — EMERGENCY KIT
==================================

Created:        {date}
OpenBao server: {address}
Mount:          {mount}

SECRET KEY
    {secret_key}

RECOVERY CODE
    {recovery_code}

MASTER PASSWORD (write it here by hand, if you wish)
    ______________________________________________

KEEP THIS SHEET OFFLINE AND PRIVATE.
 * You need the Secret Key together with your Master Password on every new device.
 * Nobody can recover your data without your Master Password, Secret Key or
   Recovery Code. Not the server administrator, and not us.
 * Print it or store it somewhere safe, then delete this file.
"
    )
}

/// 以 0600 建立檔案，且不覆蓋既有檔案。
pub fn write(path: &Path, content: &str) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot create {} (it must not already exist)", path.display()))?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn dates() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(951782400), "2000-02-29");
        assert_eq!(utc_date(1798070400), "2026-12-24");
    }

    #[test]
    fn kit_is_private_and_never_overwrites() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("kit.txt");
        write(&p, &render("https://x", "osv", "2026-12-20", "OSV1-AAA", "OSVR1-BBB")).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        let s = std::fs::read_to_string(&p).unwrap();
        assert!(s.contains("OSV1-AAA") && s.contains("OSVR1-BBB") && s.contains("https://x"));
        assert!(write(&p, "x").is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), s);
    }
}
