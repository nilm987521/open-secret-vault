use super::clock::Stamp;
use super::proto::*;
use anyhow::{Result, bail};
use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{fs::PermissionsExt, net::{UnixListener, UnixStream}, io::AsRawFd},
    path::PathBuf,
    sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}},
    time::Duration,
};
use zeroize::Zeroizing;

pub struct AgentConfig {
    pub socket: PathBuf,
    pub idle: Duration,
}

struct State {
    secrets: HashMap<String, Zeroizing<Vec<u8>>>,
    last_activity: Stamp,
    /// Stop 已經移除了 socket；結束時不可再移除，否則可能刪到新 agent 的 socket。
    stopped: bool,
}

/// 讓 agent 的行程不能被其他行程 ptrace 或產生 core dump（金鑰在記憶體中）。
pub fn harden_process() {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &zero);
    }
}

/// 盡力把機密所在的記憶體頁固定在 RAM（不被換到 swap）。失敗（額度不足、非 Linux）不影響功能。
fn pin(v: &[u8]) {
    #[cfg(target_os = "linux")]
    unsafe {
        let page = libc::sysconf(libc::_SC_PAGESIZE).max(4096) as usize;
        let start = (v.as_ptr() as usize) & !(page - 1);
        let end = (v.as_ptr() as usize + v.len() + page - 1) & !(page - 1);
        libc::mlock(start as *const libc::c_void, end - start);
        libc::madvise(start as *mut libc::c_void, end - start, libc::MADV_DONTDUMP);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = v;
}

/// 等到有新連線或逾時，讓請求不必等輪詢間隔。
fn wait_readable(l: &UnixListener, timeout: Duration) {
    let mut p = libc::pollfd { fd: l.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut p, 1, timeout.as_millis() as libc::c_int) };
}

/// 連線另一端的有效 uid。Linux 用 `SO_PEERCRED`（glibc 沒有 `getpeereid`），macOS 用 `getpeereid`。
#[cfg(target_os = "linux")]
fn peer_uid(s: &UnixStream) -> Option<u32> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len)
    };
    (r == 0).then_some(cred.uid)
}

#[cfg(target_os = "macos")]
fn peer_uid(s: &UnixStream) -> Option<u32> {
    let (mut uid, mut gid): (libc::uid_t, libc::gid_t) = (0, 0);
    // SAFETY: fd 有效，uid 與 gid 是有效的輸出指標。
    let r = unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) };
    (r == 0).then_some(uid)
}

/// 綁定 socket。若已有 agent 在執行則失敗；殘留的舊 socket 檔會被清掉。
fn bind(path: &std::path::Path) -> Result<UnixListener> {
    super::prepare_dir(path)?;
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            bail!("an agent is already running at {}", path.display());
        }
        std::fs::remove_file(path)?;
    }
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

/// 阻塞執行直到收到 Stop 或閒置逾時。結束前清除所有金鑰並移除 socket。
pub fn run(cfg: AgentConfig) -> Result<()> {
    let listener = bind(&cfg.socket)?;
    listener.set_nonblocking(true)?;
    let state = Arc::new(Mutex::new(State { secrets: HashMap::new(), last_activity: Stamp::now(), stopped: false }));
    let stop = Arc::new(AtomicBool::new(false));
    let my_uid = unsafe { libc::geteuid() };

    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((conn, _)) => {
                if peer_uid(&conn) != Some(my_uid) {
                    continue; // 非本人，直接關閉
                }
                let (state, stop, idle, socket) = (state.clone(), stop.clone(), cfg.idle, cfg.socket.clone());
                std::thread::spawn(move || {
                    let _ = handle(conn, &state, &stop, idle, &socket);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let s = state.lock().unwrap();
                if s.last_activity.elapsed() >= cfg.idle {
                    break;
                }
                drop(s);
                wait_readable(&listener, Duration::from_millis(50));
            }
            Err(e) => return Err(e.into()),
        }
    }
    let mut s = state.lock().unwrap();
    s.secrets.clear(); // Zeroizing 在 drop 時清除
    if !s.stopped {
        let _ = std::fs::remove_file(&cfg.socket);
    }
    Ok(())
}

fn handle(conn: UnixStream, state: &Mutex<State>, stop: &AtomicBool, idle: Duration, socket: &std::path::Path) -> Result<()> {
    conn.set_nonblocking(false)?;
    conn.set_read_timeout(Some(Duration::from_secs(5)))?;
    conn.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut line = Zeroizing::new(Vec::new());
    BufReader::new((&conn).take(MAX_LINE as u64 + 1)).read_until(b'\n', &mut line)?;
    let resp = if line.len() > MAX_LINE {
        Response::Error { message: "request too large".into() }
    } else {
        match serde_json::from_slice::<Request>(&line) {
            Ok(r) => dispatch(r, state, stop, idle, socket),
            Err(_) => Response::Error { message: "malformed request".into() },
        }
    };
    let mut out = Zeroizing::new(serde_json::to_vec(&resp)?);
    out.push(b'\n');
    (&conn).write_all(&out)?;
    Ok(())
}

fn dispatch(req: Request, state: &Mutex<State>, stop: &AtomicBool, idle: Duration, socket: &std::path::Path) -> Response {
    let mut s = state.lock().unwrap();
    let err = |m: &str| Response::Error { message: m.into() };
    match req {
        Request::Status => {
            let left = idle.saturating_sub(s.last_activity.elapsed()).as_secs();
            Response::Status { entries: s.secrets.len(), idle_secs_left: left }
        }
        Request::Set { name, value } => {
            if !valid_name(&name) {
                return err("invalid name");
            }
            let Some(v) = decode_value(&value).filter(|v| v.len() <= MAX_VALUE) else {
                return err("invalid value");
            };
            if !s.secrets.contains_key(&name) && s.secrets.len() >= MAX_ENTRIES {
                return err("too many entries");
            }
            pin(&v);
            s.secrets.insert(name, v);
            s.last_activity = Stamp::now();
            Response::Ok
        }
        Request::Get { name } => {
            s.last_activity = Stamp::now();
            match s.secrets.get(&name) {
                Some(v) => Response::Value { value: encode_value(v) },
                None => Response::NotFound,
            }
        }
        Request::Remove { name } => {
            s.last_activity = Stamp::now();
            s.secrets.remove(&name);
            Response::Ok
        }
        Request::Stop => {
            s.secrets.clear();
            // 先移除 socket 再回覆：之後的 `is_running` 立刻為假，緊接著的 unlock 會啟動全新的 agent，
            // 不會連到正在關閉的這個。
            let _ = std::fs::remove_file(socket);
            s.stopped = true;
            stop.store(true, Ordering::SeqCst);
            Response::Ok
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vm_lck_kib() -> u64 {
        std::fs::read_to_string("/proc/self/status").unwrap().lines().find_map(|l| l.strip_prefix("VmLck:")).and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok()).unwrap_or(0)
    }

    #[test]
    fn secrets_are_pinned_in_ram_when_the_system_allows_it() {
        let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lim) };
        if lim.rlim_cur < 1 << 20 {
            eprintln!("skipped: RLIMIT_MEMLOCK is too small to test mlock");
            return;
        }
        let before = vm_lck_kib();
        let buf = vec![7u8; 8192];
        pin(&buf);
        assert!(vm_lck_kib() > before, "pin must lock the pages that hold the secret");
    }
}

