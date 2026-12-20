//! Seen-state：本機記錄「每筆紀錄見過的最高版本與雜湊」，用來發現伺服器回滾（回報較舊的版本）、
//! 分叉（同一版本卻有不同內容）與隱藏（見過的紀錄憑空消失）。見 ADR-0004。
//!
//! 只存非機密的中繼資料（id、版本號、雜湊）。新裝置沒有 Seen-state，第一次讀取只能信任伺服器。

use anyhow::{Context, Result, bail};
use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io::Write, os::unix::fs::{OpenOptionsExt, PermissionsExt}, path::{Path, PathBuf}};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Mark {
    pub version: u64,
    pub hash: String,
    /// 只有 Item 用：最新已知版本是刪除標記。
    #[serde(default)]
    pub deleted: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Data {
    #[serde(default)]
    account: Option<Mark>,
    #[serde(default)]
    vaults: BTreeMap<String, Mark>,
    /// 鍵為 `<vault_id>/<item_id>`。
    #[serde(default)]
    items: BTreeMap<String, Mark>,
}

pub struct SeenState {
    path: Option<PathBuf>,
    data: Data,
    dirty: bool,
    /// reset 與 forget 之後，寫入時以記憶體內容為準，而不是與磁碟合併（否則會被磁碟上的舊值救回來）。
    overwrite: bool,
}

const HINT: &str = "If you restored the server from a backup on purpose, run `osv state reset`.";

/// 比較收到的紀錄與見過的紀錄。回傳是否需要更新。
fn check(seen: Option<&Mark>, what: &str, version: u64, hash: &[u8; 32], latest: bool) -> Result<bool> {
    let h = HEXLOWER.encode(hash);
    let Some(m) = seen else { return Ok(true) };
    if version == m.version {
        if m.hash != h {
            bail!("fork detected: the server returned different content for {what} version {version} than you saw before. {HINT}");
        }
        return Ok(false);
    }
    if version < m.version {
        if latest {
            bail!("rollback detected: the server returned {what} version {version}, but you have already seen version {}. {HINT}", m.version);
        }
        return Ok(false); // 讀歷史版本，不是「最新」
    }
    Ok(true)
}

impl SeenState {
    /// 不落地的狀態（測試與 `OSV_TOKEN` 以外的一次性使用）。
    pub fn in_memory() -> Self {
        Self { path: None, data: Data::default(), dirty: false, overwrite: false }
    }

    pub fn load(path: PathBuf) -> Result<Self> {
        let data = Self::read(&path)?;
        Ok(Self { path: Some(path), data, dirty: false, overwrite: false })
    }

    fn read(path: &Path) -> Result<Data> {
        match fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).with_context(|| format!("{} is corrupt; run `osv state reset` to start over", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Data::default()),
            Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    // ---- 觀察 ----

    pub fn observe_account(&mut self, version: u64, hash: &[u8; 32]) -> Result<()> {
        if check(self.data.account.as_ref(), "your account", version, hash, true)? {
            self.data.account = Some(Mark { version, hash: HEXLOWER.encode(hash), deleted: false });
            self.dirty = true;
        }
        Ok(())
    }

    pub fn observe_vault(&mut self, id: &str, version: u64, hash: &[u8; 32]) -> Result<()> {
        if check(self.data.vaults.get(id), &format!("vault {id}"), version, hash, true)? {
            self.data.vaults.insert(id.into(), Mark { version, hash: HEXLOWER.encode(hash), deleted: false });
            self.dirty = true;
        }
        Ok(())
    }

    /// `latest`：這次讀的是「最新版本」（而非指定的歷史版本）。
    pub fn observe_item(&mut self, vault: &str, item: &str, version: u64, hash: &[u8; 32], deleted: bool, latest: bool) -> Result<()> {
        let key = format!("{vault}/{item}");
        if check(self.data.items.get(&key), &format!("item {item}"), version, hash, latest)? {
            self.data.items.insert(key, Mark { version, hash: HEXLOWER.encode(hash), deleted });
            self.dirty = true;
        }
        Ok(())
    }

    // ---- 查詢（用來發現被隱藏的紀錄）----

    pub fn known_vaults(&self) -> Vec<String> {
        self.data.vaults.keys().cloned().collect()
    }

    /// 見過、且最新已知版本不是刪除標記的 Item：(item id, 版本)。
    pub fn known_live_items(&self, vault: &str) -> Vec<(String, u64)> {
        let prefix = format!("{vault}/");
        self.data.items.iter().filter(|(k, m)| k.starts_with(&prefix) && !m.deleted).map(|(k, m)| (k[prefix.len()..].to_string(), m.version)).collect()
    }

    // ---- 維護 ----

    pub fn forget_vault(&mut self, id: &str) {
        self.data.vaults.remove(id);
        let prefix = format!("{id}/");
        self.data.items.retain(|k, _| !k.starts_with(&prefix));
        self.dirty = true;
        self.overwrite = true;
    }

    /// 清除全部（`vault` 為 `None`）或某個 Vault 的紀錄。用於使用者合法還原伺服器之後。
    pub fn reset(&mut self, vault: Option<&str>) {
        match vault {
            Some(v) => self.forget_vault(v),
            None => self.data = Data::default(),
        }
        self.dirty = true;
        self.overwrite = true;
    }

    /// 寫回磁碟。與磁碟上的內容以「較高版本為準」合併，所以同時執行的多個 `osv` 不會互相倒退。
    pub fn save(&mut self) -> Result<()> {
        let Some(path) = self.path.clone() else { return Ok(()) };
        if !self.dirty {
            return Ok(());
        }
        let dir = path.parent().context("bad state path")?;
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let lock = fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(path.with_extension("lock"))?;
        use std::os::fd::AsRawFd;
        // SAFETY: 對自己開啟的檔案描述符加建議性鎖；結束時隨 `lock` 關閉而釋放。
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) };

        let merged = if self.overwrite { self.data.clone() } else { merge(Self::read(&path)?, &self.data) };
        let tmp = path.with_extension(format!("tmp{}", std::process::id()));
        let mut f = fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&tmp)?;
        f.write_all(serde_json::to_string_pretty(&merged)?.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, &path)?;
        self.data = merged;
        self.dirty = false;
        self.overwrite = false;
        Ok(())
    }
}

fn max_mark(a: Option<Mark>, b: Option<&Mark>) -> Option<Mark> {
    match (a, b) {
        (Some(a), Some(b)) => Some(if b.version > a.version { b.clone() } else { a }),
        (Some(a), None) => Some(a),
        (None, b) => b.cloned(),
    }
}

fn merge(disk: Data, mine: &Data) -> Data {
    let mut out = disk;
    out.account = max_mark(out.account.take(), mine.account.as_ref());
    for (k, m) in &mine.vaults {
        let cur = out.vaults.remove(k);
        out.vaults.extend(max_mark(cur, Some(m)).map(|x| (k.clone(), x)));
    }
    for (k, m) in &mine.items {
        let cur = out.items.remove(k);
        out.items.extend(max_mark(cur, Some(m)).map(|x| (k.clone(), x)));
    }
    out
}

/// 每個 profile（address|mount）各一個檔案。
pub fn path_for(data_dir: &Path, profile: &str) -> PathBuf {
    let h = crypto::sign::sha256(profile.as_bytes());
    data_dir.join("state").join(format!("{}.json", HEXLOWER.encode(&h[..12])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn rollback_fork_and_progress() {
        let mut s = SeenState::in_memory();
        s.observe_item("v", "i", 3, &h(3), false, true).unwrap();
        // 前進
        s.observe_item("v", "i", 4, &h(4), false, true).unwrap();
        // 回滾：最新版本比見過的舊
        let e = s.observe_item("v", "i", 3, &h(3), false, true).unwrap_err().to_string();
        assert!(e.contains("rollback"), "{e}");
        // 分叉：同版本不同內容
        let e = s.observe_item("v", "i", 4, &h(9), false, true).unwrap_err().to_string();
        assert!(e.contains("fork"), "{e}");
        // 讀歷史版本不算回滾，也不會把高水位降下來
        s.observe_item("v", "i", 2, &h(2), false, false).unwrap();
        assert_eq!(s.known_live_items("v"), vec![("i".to_string(), 4)]);
        // 相同的重複讀取沒問題
        s.observe_item("v", "i", 4, &h(4), false, true).unwrap();
    }

    #[test]
    fn account_and_vault_are_tracked_too() {
        let mut s = SeenState::in_memory();
        s.observe_account(2, &h(2)).unwrap();
        assert!(s.observe_account(1, &h(1)).is_err());
        s.observe_vault("v", 5, &h(5)).unwrap();
        assert!(s.observe_vault("v", 4, &h(4)).is_err());
        assert!(s.observe_vault("v", 5, &h(6)).is_err());
        assert_eq!(s.known_vaults(), vec!["v".to_string()]);
    }

    #[test]
    fn deleted_items_are_not_expected_to_be_listed() {
        let mut s = SeenState::in_memory();
        s.observe_item("v", "a", 1, &h(1), false, true).unwrap();
        s.observe_item("v", "b", 1, &h(1), false, true).unwrap();
        s.observe_item("v", "b", 2, &h(2), true, true).unwrap();
        s.observe_item("w", "c", 1, &h(1), false, true).unwrap();
        assert_eq!(s.known_live_items("v"), vec![("a".to_string(), 1)]);
    }

    #[test]
    fn persistence_merges_and_never_goes_backwards() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_for(dir.path(), "http://x|osv");
        let mut a = SeenState::load(path.clone()).unwrap();
        let mut b = SeenState::load(path.clone()).unwrap(); // 同時執行的另一個 osv
        a.observe_item("v", "i", 5, &h(5), false, true).unwrap();
        b.observe_item("v", "i", 3, &h(3), false, true).unwrap();
        b.observe_item("v", "j", 1, &h(1), false, true).unwrap();
        a.save().unwrap();
        b.save().unwrap(); // 較舊的 b 不能把 i 的版本蓋回 3
        let c = SeenState::load(path.clone()).unwrap();
        assert_eq!(c.known_live_items("v"), vec![("i".to_string(), 5), ("j".to_string(), 1)]);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn reset_clears_and_profiles_are_separate() {
        let dir = tempfile::tempdir().unwrap();
        let (p1, p2) = (path_for(dir.path(), "a|osv"), path_for(dir.path(), "b|osv"));
        assert_ne!(p1, p2);
        let mut s = SeenState::load(p1.clone()).unwrap();
        s.observe_item("v", "i", 5, &h(5), false, true).unwrap();
        s.observe_item("w", "k", 2, &h(2), false, true).unwrap();
        s.save().unwrap();
        let mut s = SeenState::load(p1.clone()).unwrap();
        s.reset(Some("v"));
        s.save().unwrap();
        let s = SeenState::load(p1.clone()).unwrap();
        assert!(s.known_live_items("v").is_empty());
        assert_eq!(s.known_live_items("w").len(), 1);
        let mut s = SeenState::load(p1).unwrap();
        s.reset(None);
        s.save().unwrap();
        assert!(SeenState::load(path_for(dir.path(), "a|osv")).unwrap().known_vaults().is_empty());
    }

    #[test]
    fn corrupt_file_is_reported_not_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_for(dir.path(), "a|osv");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"not json").unwrap();
        assert!(SeenState::load(path).is_err());
    }
}
