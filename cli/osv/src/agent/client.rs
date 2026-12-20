use super::proto::*;
use anyhow::{Context, Result, bail};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::unix::{net::UnixStream, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub struct Client {
    socket: PathBuf,
}

impl Client {
    pub fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    /// agent 是否在執行（能連上 socket）。
    pub fn is_running(&self) -> bool {
        UnixStream::connect(&self.socket).is_ok()
    }

    pub fn request(&self, req: &Request) -> Result<Response> {
        let conn = UnixStream::connect(&self.socket).with_context(|| format!("agent not running ({})", self.socket.display()))?;
        conn.set_read_timeout(Some(Duration::from_secs(5)))?;
        conn.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut out = Zeroizing::new(serde_json::to_vec(req)?);
        out.push(b'\n');
        (&conn).write_all(&out)?;
        let mut line = Zeroizing::new(Vec::new());
        BufReader::new((&conn).take(MAX_LINE as u64 + 1)).read_until(b'\n', &mut line)?;
        serde_json::from_slice(&line).context("malformed agent response")
    }

    pub fn set(&self, name: &str, value: &[u8]) -> Result<()> {
        match self.request(&Request::Set { name: name.into(), value: encode_value(value) })? {
            Response::Ok => Ok(()),
            Response::Error { message } => bail!("agent: {message}"),
            other => bail!("unexpected agent response: {other:?}"),
        }
    }

    pub fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match self.request(&Request::Get { name: name.into() })? {
            Response::Value { value } => Ok(Some(decode_value(&value).context("bad value")?)),
            Response::NotFound => Ok(None),
            Response::Error { message } => bail!("agent: {message}"),
            other => bail!("unexpected agent response: {other:?}"),
        }
    }

    /// 回傳 (金鑰數, 剩餘閒置秒數)。
    pub fn status(&self) -> Result<(usize, u64)> {
        match self.request(&Request::Status)? {
            Response::Status { entries, idle_secs_left } => Ok((entries, idle_secs_left)),
            other => bail!("unexpected agent response: {other:?}"),
        }
    }

    /// 停止 agent。agent 可能正好同時結束（例如閒置逾時），此時連線被重設也視為成功。
    pub fn stop(&self) -> Result<()> {
        match self.request(&Request::Stop) {
            Ok(Response::Ok) => Ok(()),
            Ok(other) => bail!("unexpected agent response: {other:?}"),
            Err(e) => {
                std::thread::sleep(Duration::from_millis(150));
                if self.is_running() { Err(e) } else { Ok(()) }
            }
        }
    }

    /// 確保 agent 在執行；沒有就以背景行程啟動。
    pub fn ensure_running(&self, exe: &Path, idle: Duration) -> Result<()> {
        if self.is_running() {
            return Ok(());
        }
        Command::new(exe)
            .args(["agent", "run", "--socket"])
            .arg(&self.socket)
            .args(["--idle-secs", &idle.as_secs().to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0) // 脫離終端機的行程群組，不會被 Ctrl-C 一起殺掉
            .spawn()
            .context("failed to start agent")?;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if self.is_running() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        bail!("agent did not start in time")
    }
}
