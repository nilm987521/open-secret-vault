use osv::agent::{client::Client, proto::*, server::{self, AgentConfig}};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    thread::JoinHandle,
    time::{Duration, Instant},
};

struct Agent {
    dir: tempfile::TempDir,
    socket: PathBuf,
    handle: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Agent {
    fn start(idle: Duration) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("run").join("agent.sock");
        let s = socket.clone();
        let handle = std::thread::spawn(move || server::run(AgentConfig { socket: s, idle }));
        let a = Agent { dir, socket, handle: Some(handle) };
        a.wait_up();
        a
    }
    fn wait_up(&self) {
        let c = self.client();
        for _ in 0..100 {
            if c.is_running() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("agent did not start");
    }
    fn client(&self) -> Client {
        Client::new(self.socket.clone())
    }
    fn join(mut self) -> anyhow::Result<()> {
        self.handle.take().unwrap().join().unwrap()
    }
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn set_get_remove_and_not_found() {
    let a = Agent::start(Duration::from_secs(60));
    let c = a.client();
    assert!(c.get("account.key").unwrap().is_none());
    c.set("account.key", &[1, 2, 3, 0, 255]).unwrap();
    assert_eq!(c.get("account.key").unwrap().unwrap().as_slice(), &[1, 2, 3, 0, 255]);
    assert_eq!(c.status().unwrap().0, 1);
    assert_eq!(c.request(&Request::Remove { name: "account.key".into() }).unwrap(), Response::Ok);
    assert!(c.get("account.key").unwrap().is_none());
    c.stop().unwrap();
    a.join().unwrap();
}

#[test]
fn socket_and_directory_are_private() {
    let a = Agent::start(Duration::from_secs(60));
    assert_eq!(mode(&a.socket), 0o600);
    assert_eq!(mode(a.socket.parent().unwrap()), 0o700);
    a.client().stop().unwrap();
    a.join().unwrap();
}

#[test]
fn keys_are_never_written_to_disk() {
    let a = Agent::start(Duration::from_secs(60));
    let c = a.client();
    c.set("account.key", b"SUPER-SECRET-KEY-MATERIAL").unwrap();
    // socket 目錄與其上層（暫存目錄）下除了 socket 不應有任何檔案。
    let mut files = vec![];
    fn walk(p: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(p).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() { walk(&p, out) } else { out.push(p) }
        }
    }
    walk(a.dir.path(), &mut files);
    assert_eq!(files, vec![a.socket.clone()]);
    c.stop().unwrap();
    a.join().unwrap();
}

#[test]
fn stop_clears_keys_and_removes_socket() {
    let a = Agent::start(Duration::from_secs(60));
    let socket = a.socket.clone();
    a.client().set("k", b"v").unwrap();
    a.client().stop().unwrap();
    a.join().unwrap();
    assert!(!socket.exists());
}

#[test]
fn idle_timeout_locks_automatically() {
    let a = Agent::start(Duration::from_millis(600));
    a.client().set("k", b"v").unwrap();
    let t = Instant::now();
    let socket = a.socket.clone();
    a.join().unwrap(); // 沒有任何請求，agent 應自行結束
    assert!(t.elapsed() < Duration::from_secs(5));
    assert!(!socket.exists());
}

#[test]
fn use_extends_idle_but_status_does_not() {
    let a = Agent::start(Duration::from_millis(1200));
    let c = a.client();
    c.set("k", b"v").unwrap();
    for _ in 0..4 {
        std::thread::sleep(Duration::from_millis(500));
        assert!(c.get("k").unwrap().is_some(), "Get must keep the agent alive");
    }
    // 只輪詢 status 不能讓 agent 一直活著。
    let t = Instant::now();
    while c.is_running() && t.elapsed() < Duration::from_secs(5) {
        let _ = c.status();
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!c.is_running(), "status polling must not extend the idle timer");
    a.join().unwrap();
}

#[test]
fn rejects_bad_input() {
    let a = Agent::start(Duration::from_secs(60));
    let c = a.client();
    assert!(c.set("Bad Name", b"v").is_err());
    assert!(c.set("", b"v").is_err());
    assert!(c.set("k", &vec![0u8; MAX_VALUE + 1]).is_err());
    for i in 0..MAX_ENTRIES {
        c.set(&format!("k{i}"), b"v").unwrap();
    }
    assert!(c.set("one-too-many", b"v").is_err());
    c.set("k0", b"overwrite is fine").unwrap();

    // 格式錯誤的請求不會讓 agent 當掉
    use std::io::{Read, Write};
    let mut s = std::os::unix::net::UnixStream::connect(&a.socket).unwrap();
    s.write_all(b"{not json\n").unwrap();
    let mut buf = String::new();
    s.read_to_string(&mut buf).unwrap();
    assert!(buf.contains("malformed"));
    assert!(c.is_running());
    c.stop().unwrap();
    a.join().unwrap();
}

#[test]
fn second_agent_refused_and_stale_socket_recovered() {
    let a = Agent::start(Duration::from_secs(60));
    let second = server::run(AgentConfig { socket: a.socket.clone(), idle: Duration::from_secs(1) });
    assert!(second.is_err());
    assert!(a.client().is_running(), "first agent must be unaffected");
    a.client().stop().unwrap();
    let socket = a.socket.clone();
    a.join().unwrap();

    // 模擬異常結束留下的舊 socket 檔（join 時暫存目錄已被清掉，重建為 0700）
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(socket.parent().unwrap()).unwrap();
    }
    let l = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    drop(l);
    assert!(socket.exists());
    let s = socket.clone();
    let h = std::thread::spawn(move || server::run(AgentConfig { socket: s, idle: Duration::from_secs(60) }));
    let c = Client::new(socket);
    for _ in 0..100 {
        if c.is_running() { break; }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(c.is_running());
    c.stop().unwrap();
    h.join().unwrap().unwrap();
}

#[test]
fn refuses_group_accessible_directory() {
    let dir = tempfile::tempdir().unwrap();
    let run = dir.path().join("run");
    std::fs::create_dir(&run).unwrap();
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o770)).unwrap();
    let r = server::run(AgentConfig { socket: run.join("agent.sock"), idle: Duration::from_secs(1) });
    assert!(r.is_err());
}

#[test]
fn stop_is_idempotent_when_agent_already_gone() {
    let a = Agent::start(Duration::from_secs(60));
    let c = a.client();
    c.stop().unwrap();
    // 第二次 stop 可能撞上正在關閉的 agent，也可能已經完全結束；兩種情況都不應報錯。
    c.stop().unwrap();
    a.join().unwrap();
}

#[test]
fn stop_takes_effect_immediately_and_agent_can_restart_at_once() {
    let a = Agent::start(Duration::from_secs(60));
    let socket = a.socket.clone();
    a.client().set("k", b"v").unwrap();
    a.client().stop().unwrap();
    assert!(!a.client().is_running(), "socket must be gone as soon as Stop returns");

    // 舊 agent 可能還在收尾；立刻再啟動新的，之後舊的結束不能刪掉新的 socket。
    let s = socket.clone();
    let h = std::thread::spawn(move || server::run(AgentConfig { socket: s, idle: Duration::from_secs(60) }));
    let c = Client::new(socket.clone());
    for _ in 0..100 {
        if c.is_running() { break; }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(c.is_running());
    std::thread::sleep(Duration::from_millis(300)); // 讓舊 agent 有時間結束
    assert!(c.is_running(), "old agent shutdown must not remove the new socket");
    assert!(c.get("k").unwrap().is_none(), "keys must not carry over");
    c.stop().unwrap();
    h.join().unwrap().unwrap();
    let _ = a.handle; // 舊 agent 的 thread 隨測試結束
}
