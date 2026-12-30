//! Quick Unlock（ADR-0006）：在硬體會驗證本人的裝置上，把 Account Unlock Key 封存成 Sealed Unlock Key，
//! 之後的 Unlock 改由硬體驗證（TPM 加 Unlock PIN、Windows Hello）取回它，不必再輸入 Master Password。
//!
//! 封存的是 Account Unlock Key 與它的中繼資料，整包交給後端封存：中繼資料被竄改就解不開。
//! OpenBao 完全不知道這台裝置有沒有啟用 Quick Unlock。

use crate::{account::AccountUnlockKey, keystore::{FileStore, SecretStore}};
use anyhow::{Result, bail};
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use std::{path::Path, time::Duration};
use zeroize::Zeroizing;

/// 硬體驗證或封存失敗的三種情況；呼叫端依此決定要不要保留 Sealed Unlock Key。
#[derive(Debug, thiserror::Error)]
pub enum SealError {
    /// 使用者取消，或暫時無法驗證（例如透過遠端桌面）：保留 Sealed Unlock Key。
    #[error("verification was cancelled or is not possible right now ({0})")]
    Cancelled(String),
    /// 猜錯太多次被硬體鎖住：保留 Sealed Unlock Key。
    #[error("locked out after too many failed attempts{}", .wait.map(|w| format!("; try again in about {} minute(s)", w.as_secs().div_ceil(60))).unwrap_or_default())]
    LockedOut { wait: Option<Duration> },
    /// 再也解不開（硬體被重設、資料損毀、換了裝置）：Sealed Unlock Key 應刪除。
    #[error("the Sealed Unlock Key cannot be opened ({0})")]
    Unreadable(String),
}

/// 與平台無關的封存介面。每個實作綁定一種會驗證本人的硬體；封存與解封都可能提示本人驗證。
pub trait Sealer {
    /// 寫進檔案的後端名稱；解封時名稱不符就不嘗試。
    fn kind(&self) -> &'static str;
    /// 給使用者看的說明，例如「TPM and Unlock PIN」。
    fn description(&self) -> &'static str;
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError>;
    fn unseal(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError>;
}

/// Sealed Unlock Key 裡受保護的內容。
pub struct Contents {
    /// 封存時的 profile（伺服器位址與 Mount）：把別的 profile 的檔案搬過來會被發現。
    pub profile: String,
    /// 上次輸入 Master Password 的時間（Unix 秒），期限由它起算。
    pub master_password_at: u64,
    pub unlock_key: AccountUnlockKey,
}

const MAGIC: &[u8] = b"osv/quick-unlock/v1\0";
/// 檔案（JSON）格式的版本；封存內容另有自己的版本（`MAGIC`）。
const FILE_FORMAT: u32 = 1;

impl Contents {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let profile = self.profile.as_bytes();
        let len = u16::try_from(profile.len()).map_err(|_| anyhow::anyhow!("profile is too long"))?;
        let mut out = Zeroizing::new(Vec::with_capacity(MAGIC.len() + 8 + 2 + profile.len() + 32));
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.master_password_at.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(profile);
        out.extend_from_slice(self.unlock_key.as_bytes());
        Ok(out)
    }

    fn decode(b: &[u8]) -> Result<Self, SealError> {
        let bad = || SealError::Unreadable("unknown format".into());
        let rest = b.strip_prefix(MAGIC).ok_or_else(bad)?;
        let (at, rest) = rest.split_first_chunk::<8>().ok_or_else(bad)?;
        let (len, rest) = rest.split_first_chunk::<2>().ok_or_else(bad)?;
        let len = u16::from_be_bytes(*len) as usize;
        if rest.len() != len + 32 {
            return Err(bad());
        }
        let (profile, key) = rest.split_at(len);
        let profile = String::from_utf8(profile.to_vec()).map_err(|_| bad())?;
        let key = Zeroizing::new(<[u8; 32]>::try_from(key).map_err(|_| bad())?);
        Ok(Self { profile, master_password_at: u64::from_be_bytes(*at), unlock_key: AccountUnlockKey::from_bytes(*key) })
    }
}

/// 檔案內容。不含祕密：`sealed` 只有對應的硬體解得開。
#[derive(Serialize, Deserialize)]
pub struct SealedFile {
    format: u32,
    backend: String,
    sealed: String,
}

/// 這個 profile 的 Sealed Unlock Key 存放處（資料目錄下的私人檔案）。
pub fn store(data_dir: &Path) -> FileStore {
    FileStore::with_prefix(data_dir.to_path_buf(), "quick-unlock")
}

/// 封存並寫檔（原子寫入，取代舊的）。封存時硬體可能要求本人驗證。
pub fn save(store: &FileStore, sealer: &dyn Sealer, contents: &Contents) -> Result<()> {
    let sealed = sealer.seal(&contents.encode()?)?;
    let file = SealedFile { format: FILE_FORMAT, backend: sealer.kind().into(), sealed: BASE64.encode(&sealed) };
    store.set(&contents.profile, &serde_json::to_string(&file)?)
}

/// 讀檔；沒有啟用時是 `None`。權限過寬或檔案損毀時回報錯誤。
pub fn read(store: &FileStore, profile: &str) -> Result<Option<SealedFile>> {
    let Some(text) = store.get(profile)? else { return Ok(None) };
    let file: SealedFile = serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("the Sealed Unlock Key file is corrupt: {e}"))?;
    if file.format != FILE_FORMAT {
        bail!("the Sealed Unlock Key file has an unsupported format {}", file.format);
    }
    Ok(Some(file))
}

/// 以硬體解封，並確認內容屬於這個 profile。
pub fn open(file: &SealedFile, sealer: &dyn Sealer, profile: &str) -> Result<Contents, SealError> {
    if file.backend != sealer.kind() {
        return Err(SealError::Unreadable(format!("it was sealed with {}, but this device uses {}", file.backend, sealer.kind())));
    }
    let sealed = BASE64.decode(file.sealed.as_bytes()).map_err(|_| SealError::Unreadable("corrupt data".into()))?;
    let contents = Contents::decode(&sealer.unseal(&sealed)?)?;
    if contents.profile != profile {
        return Err(SealError::Unreadable("it belongs to a different server or mount".into()));
    }
    Ok(contents)
}

/// 刪除；回傳原本有沒有。權限過寬的檔案也照樣刪除。
pub fn remove(store: &FileStore, profile: &str) -> Result<bool> {
    let existed = store.exists(profile)?;
    store.delete(profile)?;
    Ok(existed)
}

/// 選這台裝置的後端；不可用時回傳原因。`env` 讀環境變數（測試可注入）。
pub fn select(data_dir: &Path, env: impl Fn(&str) -> Option<String>) -> Result<Box<dyn Sealer>, String> {
    #[cfg(feature = "test-sealer")]
    if env("OSV_TEST_SEALER").is_some_and(|v| !v.is_empty()) {
        return Ok(Box::new(test_sealer::TestSealer::new(data_dir, env("OSV_TEST_SEALER_RESULT"))));
    }
    let _ = data_dir;
    if is_wsl(&env) {
        return Err("Windows Hello support is not built yet".into());
    }
    if Path::new("/dev/tpmrm0").exists() {
        return Err("TPM support is not built yet".into());
    }
    Err("this device has no hardware that can verify you (a TPM, or Windows Hello under WSL)".into())
}

/// WSL 的核心版本字串含 "microsoft"；環境變數在 sudo 或 systemd 服務下可能不見，所以只當作輔助。
fn is_wsl(env: &impl Fn(&str) -> Option<String>) -> bool {
    env("WSL_DISTRO_NAME").is_some()
        || std::fs::read_to_string("/proc/sys/kernel/osrelease").is_ok_and(|r| r.to_ascii_lowercase().contains("microsoft"))
}

/// 實際使用的選擇：讀真正的環境變數。
pub fn backend(data_dir: &Path) -> Result<Box<dyn Sealer>, String> {
    select(data_dir, |k| std::env::var(k).ok())
}

/// 測試用的假後端，只存在於 `--features test-sealer` 的建置。「硬體」是資料目錄下的一把隨機金鑰；
/// `OSV_TEST_SEALER_RESULT` 模擬本人驗證的結果：`cancel`、`locked`、`unreadable`，其他值或未設定為通過。
#[cfg(feature = "test-sealer")]
pub mod test_sealer {
    use super::{SealError, Sealer};
    use crypto::{SymmetricKey, aead};
    use std::{io::Write, os::unix::fs::{DirBuilderExt, OpenOptionsExt}, path::{Path, PathBuf}};
    use zeroize::Zeroizing;

    const AAD: &[u8] = b"osv/test-sealer/v1";

    pub struct TestSealer {
        key_path: PathBuf,
        result: Option<String>,
    }

    impl TestSealer {
        pub fn new(data_dir: &Path, result: Option<String>) -> Self {
            Self { key_path: data_dir.join("test-sealer.key"), result }
        }

        fn verify(&self) -> Result<(), SealError> {
            match self.result.as_deref() {
                Some("cancel") => Err(SealError::Cancelled("test backend: cancelled".into())),
                Some("locked") => Err(SealError::LockedOut { wait: Some(std::time::Duration::from_secs(600)) }),
                Some("unreadable") => Err(SealError::Unreadable("test backend: reset".into())),
                _ => Ok(()),
            }
        }

        fn key(&self, create: bool) -> Result<SymmetricKey, SealError> {
            let io = |e: std::io::Error| SealError::Unreadable(format!("test backend key: {e}"));
            match std::fs::read(&self.key_path).map(Zeroizing::new) {
                Ok(b) => {
                    let raw = Zeroizing::new(<[u8; 32]>::try_from(b.as_slice()).map_err(|_| SealError::Unreadable("test backend key is corrupt".into()))?);
                    Ok(SymmetricKey::from_bytes(*raw))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
                    let k = SymmetricKey::generate().map_err(|e| SealError::Unreadable(e.to_string()))?;
                    if let Some(d) = self.key_path.parent() {
                        // 與 FileStore 一樣：資料目錄由誰先建立都是 0700。
                        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(d).map_err(io)?;
                    }
                    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&self.key_path).map_err(io)?;
                    f.write_all(k.as_bytes()).map_err(io)?;
                    Ok(k)
                }
                Err(e) => Err(io(e)),
            }
        }
    }

    impl Sealer for TestSealer {
        fn kind(&self) -> &'static str {
            "test"
        }
        fn description(&self) -> &'static str {
            "the test backend"
        }
        fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
            self.verify()?;
            aead::encrypt(&self.key(true)?, AAD, plaintext).map_err(|e| SealError::Unreadable(e.to_string()))
        }
        fn unseal(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> {
            self.verify()?;
            aead::decrypt(&self.key(false)?, AAD, sealed).map(Zeroizing::new).map_err(|_| SealError::Unreadable("test backend: wrong device".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 只做位元翻轉的假後端：不需要 feature，用來測檔案與內容的處理。
    struct Flip;
    impl Sealer for Flip {
        fn kind(&self) -> &'static str { "flip" }
        fn description(&self) -> &'static str { "flip" }
        fn seal(&self, p: &[u8]) -> Result<Vec<u8>, SealError> { Ok(p.iter().map(|b| !b).collect()) }
        fn unseal(&self, s: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> { Ok(Zeroizing::new(s.iter().map(|b| !b).collect())) }
    }

    fn contents(profile: &str) -> Contents {
        Contents { profile: profile.into(), master_password_at: 1_700_000_000, unlock_key: AccountUnlockKey::from_bytes([9; 32]) }
    }

    #[test]
    fn sealed_unlock_key_round_trips_through_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        save(&s, &Flip, &contents("https://a|osv")).unwrap();
        let file = read(&s, "https://a|osv").unwrap().unwrap();
        let c = open(&file, &Flip, "https://a|osv").unwrap();
        assert_eq!((c.profile.as_str(), c.master_password_at, c.unlock_key.as_bytes()), ("https://a|osv", 1_700_000_000, &[9; 32]));
        assert!(read(&s, "https://b|osv").unwrap().is_none(), "profiles are separate files");
    }

    #[test]
    fn the_file_holds_no_secret_in_the_clear() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        save(&s, &Flip, &contents("p")).unwrap();
        let f = std::fs::read_dir(dir.path()).unwrap().next().unwrap().unwrap().path();
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(!text.contains(&BASE64.encode(&[9u8; 32])), "{text}");
        assert!(f.file_name().unwrap().to_str().unwrap().starts_with("quick-unlock."));
    }

    #[test]
    fn a_file_from_another_profile_or_backend_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        save(&s, &Flip, &contents("https://a|osv")).unwrap();
        let file = read(&s, "https://a|osv").unwrap().unwrap();
        assert!(matches!(open(&file, &Flip, "https://b|osv"), Err(SealError::Unreadable(_))));
        struct Other;
        impl Sealer for Other {
            fn kind(&self) -> &'static str { "other" }
            fn description(&self) -> &'static str { "other" }
            fn seal(&self, _: &[u8]) -> Result<Vec<u8>, SealError> { unreachable!() }
            fn unseal(&self, _: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> { panic!("must not try another backend's data") }
        }
        assert!(matches!(open(&file, &Other, "https://a|osv"), Err(SealError::Unreadable(_))));
    }

    #[test]
    fn tampered_contents_cannot_be_opened() {
        let mut b = contents("p").encode().unwrap().to_vec();
        b.push(0);
        assert!(Contents::decode(&b).is_err());
        assert!(Contents::decode(b"osv/quick-unlock/v2\0").is_err());
        assert!(Contents::decode(&[]).is_err());
    }

    #[test]
    fn remove_reports_whether_quick_unlock_was_enabled() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        assert!(!remove(&s, "p").unwrap());
        save(&s, &Flip, &contents("p")).unwrap();
        assert!(remove(&s, "p").unwrap());
        assert!(read(&s, "p").unwrap().is_none());
        // 權限過寬的檔案讀不到，但照樣能刪除。
        save(&s, &Flip, &contents("p")).unwrap();
        let f = std::fs::read_dir(dir.path()).unwrap().next().unwrap().unwrap().path();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read(&s, "p").is_err());
        assert!(remove(&s, "p").unwrap());
        assert!(!f.exists());
    }

    #[cfg(not(feature = "test-sealer"))]
    #[test]
    fn the_test_backend_does_not_exist_in_normal_builds() {
        let dir = tempfile::tempdir().unwrap();
        let picked = select(dir.path(), |k| (k == "OSV_TEST_SEALER").then(|| "1".to_string()));
        assert!(picked.is_err(), "no real backend exists yet, and the test backend must not be compiled in");
    }

    #[test]
    fn lockout_message_says_how_long_to_wait() {
        let e = SealError::LockedOut { wait: Some(Duration::from_secs(90)) };
        assert!(e.to_string().ends_with("try again in about 2 minute(s)"), "{e}");
        assert!(!SealError::LockedOut { wait: None }.to_string().contains("try again"));
    }
}
