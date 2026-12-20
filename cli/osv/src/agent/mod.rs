//! 本地 agent：類似 `ssh-agent`，解鎖後的金鑰只存在它的記憶體裡。
//! 以 Unix socket（目錄 0700、socket 0600）溝通，並驗證對端 uid。閒置逾時後自動清除並結束。

pub mod client;
pub mod clock;
pub mod proto;
pub mod server;

use anyhow::{Result, bail};
use std::{
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::PathBuf,
};

/// socket 路徑：優先 `$XDG_RUNTIME_DIR/osv/agent.sock`，否則 `/tmp/osv-<uid>/agent.sock`。
pub fn default_socket_path() -> PathBuf {
    if let Some(r) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(r).join("osv").join("agent.sock");
    }
    let uid = unsafe { libc::geteuid() };
    PathBuf::from(format!("/tmp/osv-{uid}")).join("agent.sock")
}

/// 建立 socket 所在目錄（0700），並確認它屬於自己；放在 /tmp 時這點尤其重要。
pub(crate) fn prepare_dir(socket: &std::path::Path) -> Result<()> {
    let dir = socket.parent().ok_or_else(|| anyhow::anyhow!("socket path has no parent"))?;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let m = std::fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } {
        bail!("{} is not a directory owned by you", dir.display());
    }
    if m.permissions().mode() & 0o077 != 0 {
        bail!("{} must not be accessible by others (mode {:o})", dir.display(), m.permissions().mode() & 0o777);
    }
    Ok(())
}
