//! OpenBao token 的來源：環境變數優先，其次是本地 agent 的記憶體。token 不寫入磁碟。

use crate::{agent::client::Client, api, config::Config, oidc};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    io::IsTerminal,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const AGENT_NAME: &str = "openbao.token";

#[derive(Serialize, Deserialize)]
struct Stored {
    token: Zeroizing<String>,
    /// Unix 秒；`None` 表示 OpenBao 沒有回報到期時間。
    expires_at: Option<u64>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub enum Source {
    Env,
    Agent { expires_in: Option<u64> },
}

/// 目前可用的 token 與來源，沒有就回傳 `None`。已過期的會從 agent 移除。
pub fn current(socket: &Path) -> Result<Option<(Zeroizing<String>, Source)>> {
    if let Ok(t) = api::token_from_env() {
        return Ok(Some((Zeroizing::new(t), Source::Env)));
    }
    let client = Client::new(socket.to_path_buf());
    if !client.is_running() {
        return Ok(None);
    }
    let Some(raw) = client.get(AGENT_NAME)? else { return Ok(None) };
    let s: Stored = serde_json::from_slice(&raw).context("corrupt token in the agent; run `osv logout` and log in again")?;
    let expires_in = match s.expires_at {
        Some(t) if t <= now() => {
            let _ = client.request(&crate::agent::proto::Request::Remove { name: AGENT_NAME.into() });
            return Ok(None);
        }
        Some(t) => Some(t - now()),
        None => None,
    };
    Ok(Some((s.token, Source::Agent { expires_in })))
}

/// 取得 token。沒有時：`allow_login` 且在互動終端機就直接引導登入，否則回報錯誤。
pub fn obtain(cfg: &Config, socket: &Path, allow_login: bool) -> Result<Zeroizing<String>> {
    if let Some((t, _)) = current(socket)? {
        return Ok(t);
    }
    if allow_login && std::io::stdin().is_terminal() {
        eprintln!("You are not logged in to OpenBao.");
        return login(cfg, socket);
    }
    bail!("not logged in to OpenBao: run `osv login` (or set OSV_TOKEN)")
}

/// 走完 OIDC 登入並把 token 交給 agent（必要時先啟動它）。
pub fn login(cfg: &Config, socket: &Path) -> Result<Zeroizing<String>> {
    let granted = oidc::login(&cfg.address, &cfg.oidc_mount, cfg.oidc_role.as_deref(), &cfg.oidc_redirect_uri, &mut std::io::stderr())?;
    let client = Client::new(socket.to_path_buf());
    client.ensure_running(&std::env::current_exe()?, cfg.agent_idle)?;
    let token = granted.token;
    let stored = Stored { token: token.clone(), expires_at: granted.ttl.map(|t| now() + t.as_secs()) };
    client.set(AGENT_NAME, &Zeroizing::new(serde_json::to_vec(&stored)?))?;
    Ok(token)
}

pub fn logout(socket: &Path) -> Result<bool> {
    let client = Client::new(socket.to_path_buf());
    if !client.is_running() {
        return Ok(false);
    }
    let had = client.get(AGENT_NAME)?.is_some();
    client.request(&crate::agent::proto::Request::Remove { name: AGENT_NAME.into() })?;
    Ok(had)
}
