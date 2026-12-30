//! 本機的私人儲存。Secret Key 優先放作業系統的 keyring，不可用時退回權限 0600 的檔案；
//! Secret Key 與 Master Password 必須分開存放，所以兩者都不會寫進設定檔。
//! [`FileStore`] 也用來存 Sealed Unlock Key（Quick Unlock）。

use anyhow::{Context, Result};
use std::{io::Write, os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt}, path::PathBuf};
use zeroize::Zeroizing;

const DEFAULT_SERVICE: &str = "open-secret-vault";

/// keyring 中的 service 名稱。測試以 `OSV_KEYRING_SERVICE` 改用獨立名稱，絕不碰使用者真正的項目。
fn service() -> String {
    std::env::var("OSV_KEYRING_SERVICE").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| DEFAULT_SERVICE.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Location {
    Keyring,
    /// keyring 不可用，已退回檔案；呼叫端應提示使用者風險。
    File,
}

pub trait SecretStore {
    fn set(&self, profile: &str, value: &str) -> Result<()>;
    fn get(&self, profile: &str) -> Result<Option<Zeroizing<String>>>;
    fn delete(&self, profile: &str) -> Result<()>;
}

pub struct KeyringStore;

impl KeyringStore {
    fn entry(profile: &str) -> Result<keyring::Entry> {
        Ok(keyring::Entry::new(&service(), profile)?)
    }
}

impl SecretStore for KeyringStore {
    fn set(&self, profile: &str, value: &str) -> Result<()> {
        Ok(Self::entry(profile)?.set_password(value)?)
    }
    fn get(&self, profile: &str) -> Result<Option<Zeroizing<String>>> {
        match Self::entry(profile)?.get_password() {
            Ok(v) => Ok(Some(Zeroizing::new(v))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    fn delete(&self, profile: &str) -> Result<()> {
        match Self::entry(profile)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// 資料目錄下每個 profile 一個私人檔案：目錄 0700、檔案 0600、原子寫入，權限過寬就拒讀。
/// Secret Key 的備援與 Sealed Unlock Key 都用它，只差在檔名前綴。
pub struct FileStore {
    dir: PathBuf,
    prefix: &'static str,
}

impl FileStore {
    pub fn new(dir: PathBuf) -> Self {
        Self::with_prefix(dir, "secret-key")
    }
    pub fn with_prefix(dir: PathBuf, prefix: &'static str) -> Self {
        Self { dir, prefix }
    }
    fn path(&self, profile: &str) -> PathBuf {
        // profile 含 URL 字元，以十六進位轉成安全的檔名。
        self.dir.join(format!("{}.{}", self.prefix, data_encoding::HEXLOWER.encode(profile.as_bytes())))
    }
}

impl FileStore {
    /// 這個 profile 有沒有檔案。不讀內容，所以權限過寬時也能回答（例如為了刪除它）。
    pub fn exists(&self, profile: &str) -> Result<bool> {
        Ok(self.path(profile).try_exists()?)
    }
}

impl SecretStore for FileStore {
    fn set(&self, profile: &str, value: &str) -> Result<()> {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.dir)?;
        let path = self.path(profile);
        // 暫存檔名包含完整的檔名（含 profile），兩個 profile 同時寫入時不會共用同一個暫存檔。
        let tmp = PathBuf::from(format!("{}.tmp", path.display()));
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(value.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path).with_context(|| format!("replace {}", path.display()))?;
        Ok(())
    }
    fn get(&self, profile: &str) -> Result<Option<Zeroizing<String>>> {
        let path = self.path(profile);
        match std::fs::metadata(&path) {
            Ok(m) => {
                if m.permissions().mode() & 0o077 != 0 {
                    anyhow::bail!("{} is accessible by other users (mode {:o}); run: chmod 600", path.display(), m.permissions().mode() & 0o777);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        Ok(Some(Zeroizing::new(std::fs::read_to_string(path)?)))
    }
    fn delete(&self, profile: &str) -> Result<()> {
        match std::fs::remove_file(self.path(profile)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// 先 keyring，失敗退回檔案。
pub struct Store<P: SecretStore, F: SecretStore> {
    primary: P,
    fallback: F,
}

impl<P: SecretStore, F: SecretStore> Store<P, F> {
    pub fn new(primary: P, fallback: F) -> Self {
        Self { primary, fallback }
    }

    pub fn set(&self, profile: &str, value: &str) -> Result<Location> {
        match self.primary.set(profile, value) {
            Ok(()) => {
                // 避免舊的檔案副本殘留。
                let _ = self.fallback.delete(profile);
                Ok(Location::Keyring)
            }
            Err(_) => {
                self.fallback.set(profile, value)?;
                Ok(Location::File)
            }
        }
    }

    pub fn get(&self, profile: &str) -> Result<Option<(Zeroizing<String>, Location)>> {
        if let Ok(Some(v)) = self.primary.get(profile) {
            return Ok(Some((v, Location::Keyring)));
        }
        Ok(self.fallback.get(profile)?.map(|v| (v, Location::File)))
    }

    pub fn delete(&self, profile: &str) -> Result<()> {
        let a = self.primary.delete(profile);
        let b = self.fallback.delete(profile);
        // keyring 不可用時不應阻止刪除檔案副本。
        b.and(a.or(Ok(())))
    }
}

/// 實際使用的儲存：keyring 加上資料目錄下的檔案退路。
pub fn default_store() -> Store<KeyringStore, FileStore> {
    Store::new(KeyringStore, FileStore::new(crate::config::data_dir()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    struct Broken;
    impl SecretStore for Broken {
        fn set(&self, _: &str, _: &str) -> Result<()> { anyhow::bail!("no keyring") }
        fn get(&self, _: &str) -> Result<Option<Zeroizing<String>>> { anyhow::bail!("no keyring") }
        fn delete(&self, _: &str) -> Result<()> { anyhow::bail!("no keyring") }
    }

    #[derive(Default)]
    struct Mem(RefCell<HashMap<String, String>>);
    impl SecretStore for Mem {
        fn set(&self, p: &str, v: &str) -> Result<()> { self.0.borrow_mut().insert(p.into(), v.into()); Ok(()) }
        fn get(&self, p: &str) -> Result<Option<Zeroizing<String>>> { Ok(self.0.borrow().get(p).cloned().map(Zeroizing::new)) }
        fn delete(&self, p: &str) -> Result<()> { self.0.borrow_mut().remove(p); Ok(()) }
    }

    #[test]
    fn falls_back_to_0600_file_when_keyring_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let s = Store::new(Broken, FileStore::new(data.clone()));
        assert_eq!(s.set("p", "OSV1-SECRET").unwrap(), Location::File);
        let (v, loc) = s.get("p").unwrap().unwrap();
        assert_eq!((v.as_str(), loc), ("OSV1-SECRET", Location::File));

        assert_eq!(std::fs::metadata(&data).unwrap().permissions().mode() & 0o777, 0o700);
        let f = std::fs::read_dir(&data).unwrap().next().unwrap().unwrap().path();
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);

        s.delete("p").unwrap();
        assert!(s.get("p").unwrap().is_none());
    }

    #[test]
    fn prefers_keyring_and_removes_stale_file() {
        let dir = tempfile::tempdir().unwrap();
        let files = FileStore::new(dir.path().to_path_buf());
        files.set("p", "old").unwrap();
        let s = Store::new(Mem::default(), files);
        assert_eq!(s.set("p", "new").unwrap(), Location::Keyring);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "stale file copy must be removed");
        assert_eq!(s.get("p").unwrap().unwrap().1, Location::Keyring);
    }

    #[test]
    fn profiles_are_isolated() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(Broken, FileStore::new(dir.path().to_path_buf()));
        s.set("https://a|osv", "A").unwrap();
        s.set("https://b|osv", "B").unwrap();
        assert_eq!(s.get("https://a|osv").unwrap().unwrap().0.as_str(), "A");
        assert!(s.get("https://c|osv").unwrap().is_none());
    }

    #[test]
    fn refuses_world_readable_file() {
        let dir = tempfile::tempdir().unwrap();
        let fs_ = FileStore::new(dir.path().to_path_buf());
        fs_.set("p", "v").unwrap();
        let f = std::fs::read_dir(dir.path()).unwrap().next().unwrap().unwrap().path();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(fs_.get("p").is_err());
    }

    #[test]
    fn delete_works_even_if_keyring_broken() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(Broken, FileStore::new(dir.path().to_path_buf()));
        s.set("p", "v").unwrap();
        s.delete("p").unwrap();
        assert!(s.get("p").unwrap().is_none());
    }
}
