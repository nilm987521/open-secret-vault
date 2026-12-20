//! 透過 OpenBao 的 OIDC auth method 登入（例如 Google）。
//!
//! 流程與 `bao login -method=oidc` 相同：向 OpenBao 取得授權網址，使用者在任何瀏覽器完成登入，
//! 瀏覽器最後被導向 redirect_uri 並帶著 `state` 與 `code`；把它們交回 OpenBao 換成 token。
//! 在本機操作時，我們會監聽 redirect_uri 自動接住；在遠端（SSH）操作時，使用者把瀏覽器最後
//! 停留的網址貼回來即可。

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::{
    io::{BufRead, Read, Write},
    net::TcpListener,
    os::fd::AsRawFd,
    sync::mpsc,
    time::{Duration, Instant},
};
use url::Url;
use zeroize::Zeroizing;

pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, PartialEq, Eq)]
pub struct AuthUrl {
    pub url: String,
    pub state: String,
    pub nonce: String,
}

/// OpenBao 回傳的授權網址帶有 state 與 nonce；之後換 token 時要原樣帶回。
pub fn parse_auth_url(url: &str) -> Result<AuthUrl> {
    let u = Url::parse(url).context("OpenBao returned an invalid authorization URL")?;
    // 印出的是 Url 正規化後的字串（控制字元會被百分比編碼），而且只允許 http(s)
    if !matches!(u.scheme(), "http" | "https") {
        bail!("the authorization URL is not an http(s) URL");
    }
    let get = |k: &str| u.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned());
    match (get("state"), get("nonce")) {
        (Some(state), Some(nonce)) if !state.is_empty() && !nonce.is_empty() => Ok(AuthUrl { url: u.to_string(), state, nonce }),
        _ => bail!("the authorization URL has no state or nonce"),
    }
}

/// 從貼回的網址（或只有查詢字串）取出 `code`；`state` 必須等於我們送出的，否則拒絕（防 CSRF）。
pub fn parse_callback(input: &str, expected_state: &str) -> Result<String> {
    let input = input.trim();
    let u = if input.contains("://") {
        Url::parse(input).context("that does not look like a URL")?
    } else {
        Url::parse(&format!("http://localhost/?{}", input.trim_start_matches(['?', '/']))).context("that does not look like a URL")?
    };
    let get = |k: &str| u.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned());
    if let Some(err) = get("error") {
        bail!("the identity provider reported an error: {}", crate::term::safe(&err));
    }
    let (Some(state), Some(code)) = (get("state"), get("code")) else {
        bail!("the URL has no state or code; paste the full address the browser ended on");
    };
    if state != expected_state {
        bail!("the state does not match this login attempt; start again with `osv login`");
    }
    Ok(code)
}

pub struct Granted {
    pub token: Zeroizing<String>,
    pub ttl: Option<Duration>,
}

pub struct Oidc {
    address: String,
    mount: String,
    agent: ureq::Agent,
}

impl Oidc {
    pub fn new(address: &str, oidc_mount: &str) -> Self {
        let agent = crate::net::agent().unwrap_or_else(|e| { eprintln!("error: {e:#}"); std::process::exit(1) });
        Self { address: address.to_string(), mount: oidc_mount.to_string(), agent }
    }

    fn err(v: &Value, status: u16) -> String {
        v["errors"].as_array().map(|a| a.iter().filter_map(|e| e.as_str()).collect::<Vec<_>>().join("; ")).filter(|s| !s.is_empty()).map(|s| crate::term::safe(&s).into_owned()).unwrap_or_else(|| format!("HTTP {status}"))
    }

    pub fn auth_url(&self, role: Option<&str>, redirect_uri: &str) -> Result<AuthUrl> {
        let mut body = json!({"redirect_uri": redirect_uri});
        if let Some(r) = role {
            body["role"] = r.into();
        }
        let mut resp = self.agent.put(&format!("{}/v1/auth/{}/oidc/auth_url", self.address, self.mount)).send_json(&body).context("cannot reach OpenBao")?;
        let status = resp.status().as_u16();
        let v: Value = resp.body_mut().read_json().unwrap_or(Value::Null);
        if status != 200 {
            bail!("OpenBao refused to start the login: {}", Self::err(&v, status));
        }
        parse_auth_url(v["data"]["auth_url"].as_str().context("no auth_url in the response")?)
    }

    pub fn exchange(&self, a: &AuthUrl, code: &str) -> Result<Granted> {
        let mut resp = self
            .agent
            .get(&format!("{}/v1/auth/{}/oidc/callback", self.address, self.mount))
            .query("state", &a.state)
            .query("code", code)
            .query("nonce", &a.nonce)
            .call()
            .context("cannot reach OpenBao")?;
        let status = resp.status().as_u16();
        let mut v: Value = resp.body_mut().read_json().unwrap_or(Value::Null);
        if status != 200 {
            bail!("login failed: {}", Self::err(&v, status));
        }
        // 把 token 從 JSON 樹裡「搬出來」，這樣它只剩一份、而且在 Zeroizing 裡
        let Value::String(token) = v["auth"]["client_token"].take() else { bail!("no token in the response") };
        let token = Zeroizing::new(token);
        let ttl = v["auth"]["lease_duration"].as_u64().filter(|t| *t > 0).map(Duration::from_secs);
        Ok(Granted { token, ttl })
    }
}

/// redirect_uri 指向本機時，回傳要監聽的位址（IPv4 與 IPv6 loopback）與路徑。
/// 瀏覽器可能把 `localhost` 解析成 `::1`，只綁 IPv4 會讓另一個使用者有機會綁住 `[::1]` 同一個埠而截走 code。
fn listen_addrs(redirect_uri: &str) -> Option<(Vec<String>, String)> {
    let u = Url::parse(redirect_uri).ok()?;
    let host = u.host_str()?;
    if !matches!(host, "localhost" | "127.0.0.1") {
        return None; // 遠端的 redirect_uri 無法由本機接住，只能貼回
    }
    let port = u.port_or_known_default()?;
    Some((vec![format!("127.0.0.1:{port}"), format!("[::1]:{port}")], u.path().to_string()))
}

/// 這個請求是不是我們等的 callback：路徑相符，且帶有我們這次登入的 `state`，以及 `code` 或 `error`。
/// 其他任何請求（網頁上的 `fetch('http://localhost:8250/...')`、別的行程的探測）一律當作雜訊忽略，
/// 否則任何人都能送一個請求讓登入中止。
fn is_our_callback(target: &str, path: &str, state: &str) -> bool {
    let Ok(u) = Url::parse(&format!("http://localhost{target}")) else { return false };
    if u.path() != path {
        return false;
    }
    let get = |k: &str| u.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned());
    get("state").as_deref() == Some(state) && (get("code").is_some() || get("error").is_some())
}

/// 處理一個連線。每個連線一條執行緒，慢速或卡住的連線不會擋住真正的 callback。
fn serve_conn(mut s: std::net::TcpStream, path: &str, state: &str, tx: &mpsc::Sender<String>) {
    let _ = s.set_nonblocking(false);
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let mut line = String::new();
    if std::io::BufReader::new((&s).take(8192)).read_line(&mut line).is_err() {
        return;
    }
    // "GET /oidc/callback?state=..&code=.. HTTP/1.1"
    let target = line.split_whitespace().nth(1).unwrap_or("");
    let ok = is_our_callback(target, path, state);
    let (status, body) = if ok { ("200 OK", "<h1>Login complete</h1><p>You can close this tab and return to the terminal.</p>") } else { ("404 Not Found", "not found") };
    let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    if ok {
        let _ = tx.send(format!("http://localhost{target}"));
    }
}

/// 在本機監聽 redirect_uri，直到收到我們這次登入的 callback、`deadline` 或對方關閉通道為止。
fn listen(addrs: &[String], path: &str, state: &str, tx: mpsc::Sender<String>, deadline: Instant) {
    let listeners: Vec<TcpListener> = addrs.iter().filter_map(|a| TcpListener::bind(a).ok()).collect();
    for l in &listeners {
        let _ = l.set_nonblocking(true);
    }
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    while Instant::now() < deadline && !done.load(std::sync::atomic::Ordering::Relaxed) {
        let mut idle = true;
        for l in &listeners {
            match l.accept() {
                Ok((s, _)) => {
                    idle = false;
                    let (tx, path, state, done) = (tx.clone(), path.to_string(), state.to_string(), done.clone());
                    std::thread::spawn(move || {
                        let (probe_tx, probe_rx) = mpsc::channel();
                        serve_conn(s, &path, &state, &probe_tx);
                        if let Ok(url) = probe_rx.try_recv() {
                            let _ = tx.send(url);
                            done.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => return,
            }
        }
        if idle {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// 標準輸入是否有資料可讀（不會阻塞，也不會吃掉之後要給密碼提示的輸入）。
fn stdin_ready(timeout_ms: i32) -> bool {
    let mut p = libc::pollfd { fd: std::io::stdin().as_raw_fd(), events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut p, 1, timeout_ms) > 0 }
}

/// 完整的登入流程：印出網址、等待本機 callback 或貼回的網址。
pub fn login(address: &str, oidc_mount: &str, role: Option<&str>, redirect_uri: &str, out: &mut dyn Write) -> Result<Granted> {
    let client = Oidc::new(address, oidc_mount);
    let auth = client.auth_url(role, redirect_uri)?;

    writeln!(out, "Open this URL in any browser and sign in:\n\n  {}\n", crate::term::safe(&auth.url))?;
    let (tx, rx) = mpsc::channel();
    let deadline = Instant::now() + LOGIN_TIMEOUT;
    match listen_addrs(redirect_uri) {
        Some((addrs, path)) => {
            let state = auth.state.clone();
            std::thread::spawn(move || listen(&addrs, &path, &state, tx, deadline));
            writeln!(out, "On this machine the login completes by itself. On another machine (e.g. over SSH) the browser will end on a page that fails to load;\ncopy that page's full address, paste it here and press Enter:")?;
        }
        None => writeln!(out, "When the browser ends on a page that fails to load, copy that page's full address, paste it here and press Enter:")?,
    }
    out.flush()?;

    let callback = loop {
        if let Ok(url) = rx.try_recv() {
            break url;
        }
        if Instant::now() >= deadline {
            bail!("login timed out");
        }
        if stdin_ready(200) {
            let mut line = String::new();
            if std::io::stdin().lock().read_line(&mut line)? == 0 {
                // 標準輸入已關閉：只剩本機 callback 這條路，再等一下。
                std::thread::sleep(Duration::from_millis(200));
                if let Ok(url) = rx.try_recv() { break url }
                continue;
            }
            if line.trim().is_empty() {
                continue;
            }
            break line;
        }
    };
    let code = parse_callback(&callback, &auth.state)?;
    client.exchange(&auth, &code)
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUTH: &str = "https://accounts.example/o/oauth2/v2/auth?client_id=abc&nonce=n0nc3&redirect_uri=http%3A%2F%2Flocalhost%3A8250%2Foidc%2Fcallback&response_type=code&scope=openid%20email&state=st4te";

    #[test]
    fn auth_url_parsing() {
        let a = parse_auth_url(AUTH).unwrap();
        assert_eq!((a.state.as_str(), a.nonce.as_str()), ("st4te", "n0nc3"));
        assert!(parse_auth_url("https://x/?state=a").is_err());
        assert!(parse_auth_url("https://x/?nonce=a").is_err());
        assert!(parse_auth_url("not a url").is_err());
        assert!(parse_auth_url("https://x/?state=&nonce=").is_err());
    }

    #[test]
    fn callback_forms() {
        let full = "http://localhost:8250/oidc/callback?state=st4te&code=c%2Fode";
        assert_eq!(parse_callback(full, "st4te").unwrap(), "c/ode");
        assert_eq!(parse_callback(&format!("  {full}\n"), "st4te").unwrap(), "c/ode");
        assert_eq!(parse_callback("state=st4te&code=abc", "st4te").unwrap(), "abc");
        assert_eq!(parse_callback("?state=st4te&code=abc", "st4te").unwrap(), "abc");
    }

    #[test]
    fn callback_rejections() {
        let e = |s: &str| parse_callback(s, "st4te").unwrap_err().to_string();
        assert!(e("http://localhost:8250/oidc/callback?state=OTHER&code=abc").contains("state does not match"));
        assert!(e("http://localhost:8250/oidc/callback?code=abc").contains("no state or code"));
        assert!(e("http://localhost:8250/oidc/callback?state=st4te").contains("no state or code"));
        assert!(e("http://localhost:8250/oidc/callback?error=access_denied&state=st4te").contains("access_denied"));
        assert!(e("").contains("no state or code"));
        assert!(!e("http://localhost/?state=OTHER&code=SECRETCODE").contains("SECRETCODE"));
    }

    #[test]
    fn listen_addr_only_for_loopback() {
        assert_eq!(listen_addrs("http://localhost:8250/oidc/callback"), Some((vec!["127.0.0.1:8250".into(), "[::1]:8250".into()], "/oidc/callback".into())));
        assert_eq!(listen_addrs("http://127.0.0.1:9/cb").unwrap().0[0], "127.0.0.1:9");
        assert_eq!(listen_addrs("https://login.example.com/cb"), None);
        assert_eq!(listen_addrs("garbage"), None);
    }

    #[test]
    fn only_our_own_callback_is_accepted() {
        let ok = |t: &str| is_our_callback(t, "/oidc/callback", "st4te");
        assert!(ok("/oidc/callback?state=st4te&code=abc"));
        assert!(ok("/oidc/callback?state=st4te&error=access_denied"));
        // 任何本機行程或網頁都能送的雜訊：不能讓登入中止
        assert!(!ok("/oidc/callback?x"));
        assert!(!ok("/oidc/callback"));
        assert!(!ok("/oidc/callback?state=other&code=abc"), "someone else's state");
        assert!(!ok("/oidc/callback?state=st4te"), "no code and no error");
        assert!(!ok("/other?state=st4te&code=abc"));
        assert!(!ok("garbage \x00"));
    }

    #[test]
    fn listener_ignores_noise_and_serves_the_real_callback() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let (tx, rx) = mpsc::channel();
        let addrs = vec![format!("127.0.0.1:{port}")];
        std::thread::spawn(move || listen(&addrs, "/oidc/callback", "st4te", tx, Instant::now() + Duration::from_secs(5)));
        std::thread::sleep(Duration::from_millis(200));
        let get = |target: &str| {
            let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(c, "GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
            let mut out = String::new();
            let _ = c.read_to_string(&mut out);
            out
        };
        // 一個卡住不送資料的連線不會擋住後面的
        let _stuck = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        assert!(get("/oidc/callback?x").contains("404"));
        assert!(get("/oidc/callback?state=wrong&code=c").contains("404"));
        assert!(rx.try_recv().is_err(), "noise must not end the login");
        assert!(get("/oidc/callback?state=st4te&code=real").contains("200"));
        let got = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(parse_callback(&got, "st4te").unwrap(), "real");
    }

    #[test]
    fn server_supplied_strings_cannot_carry_terminal_escapes() {
        // 授權網址：控制字元會被百分比編碼，非 http(s) 的 scheme 被拒絕
        let a = parse_auth_url("https://x/auth?state=a&nonce=b&note=\x1b[2J").unwrap();
        assert!(!a.url.contains('\x1b'), "{}", a.url);
        assert!(parse_auth_url("javascript:alert(1)?state=a&nonce=b").is_err());
        assert!(parse_auth_url("file:///etc/passwd?state=a&nonce=b").is_err());
        // IdP 回報的錯誤訊息
        let e = parse_callback("?error=%1b%5b2Jboom&state=s", "s").unwrap_err().to_string();
        assert!(!e.contains('\x1b') && e.contains("boom"), "{e}");
    }
}
