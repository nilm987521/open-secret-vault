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
    let get = |k: &str| u.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned());
    match (get("state"), get("nonce")) {
        (Some(state), Some(nonce)) if !state.is_empty() && !nonce.is_empty() => Ok(AuthUrl { url: url.to_string(), state, nonce }),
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
        bail!("the identity provider reported an error: {err}");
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
    pub token: String,
    pub ttl: Option<Duration>,
}

pub struct Oidc {
    address: String,
    mount: String,
    agent: ureq::Agent,
}

impl Oidc {
    pub fn new(address: &str, oidc_mount: &str) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).max_redirects(0).timeout_global(Some(Duration::from_secs(30))).build().into();
        Self { address: address.to_string(), mount: oidc_mount.to_string(), agent }
    }

    fn err(v: &Value, status: u16) -> String {
        v["errors"].as_array().map(|a| a.iter().filter_map(|e| e.as_str()).collect::<Vec<_>>().join("; ")).filter(|s| !s.is_empty()).unwrap_or_else(|| format!("HTTP {status}"))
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
        let v: Value = resp.body_mut().read_json().unwrap_or(Value::Null);
        if status != 200 {
            bail!("login failed: {}", Self::err(&v, status));
        }
        let token = v["auth"]["client_token"].as_str().context("no token in the response")?.to_string();
        let ttl = v["auth"]["lease_duration"].as_u64().filter(|t| *t > 0).map(Duration::from_secs);
        Ok(Granted { token, ttl })
    }
}

fn listen_addr(redirect_uri: &str) -> Option<(String, String)> {
    let u = Url::parse(redirect_uri).ok()?;
    let host = u.host_str()?;
    if !matches!(host, "localhost" | "127.0.0.1") {
        return None; // 遠端的 redirect_uri 無法由本機接住，只能貼回
    }
    Some((format!("127.0.0.1:{}", u.port_or_known_default()?), u.path().to_string()))
}

/// 在本機監聽 redirect_uri，收到帶有 `code` 的請求就回傳整個網址。直到 `deadline` 或對方關閉通道為止。
fn listen(addr: &str, path: &str, tx: mpsc::Sender<String>, deadline: Instant) {
    let Ok(l) = TcpListener::bind(addr) else { return };
    let _ = l.set_nonblocking(true);
    while Instant::now() < deadline {
        match l.accept() {
            Ok((mut s, _)) => {
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut line = String::new();
                if std::io::BufReader::new((&s).take(8192)).read_line(&mut line).is_err() {
                    continue;
                }
                // "GET /oidc/callback?state=..&code=.. HTTP/1.1"
                let target = line.split_whitespace().nth(1).unwrap_or("");
                let ok = target.split('?').next() == Some(path) && target.contains('?');
                let (status, body) = if ok { ("200 OK", "<h1>Login complete</h1><p>You can close this tab and return to the terminal.</p>") } else { ("404 Not Found", "not found") };
                let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                if ok && tx.send(format!("http://localhost{target}")).is_err() {
                    return;
                }
                if ok {
                    return;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => return,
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

    writeln!(out, "Open this URL in any browser and sign in:\n\n  {}\n", auth.url)?;
    let (tx, rx) = mpsc::channel();
    let deadline = Instant::now() + LOGIN_TIMEOUT;
    match listen_addr(redirect_uri) {
        Some((addr, path)) => {
            std::thread::spawn(move || listen(&addr, &path, tx, deadline));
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
        assert_eq!(listen_addr("http://localhost:8250/oidc/callback"), Some(("127.0.0.1:8250".into(), "/oidc/callback".into())));
        assert_eq!(listen_addr("http://127.0.0.1:9/cb").unwrap().0, "127.0.0.1:9");
        assert_eq!(listen_addr("https://login.example.com/cb"), None);
        assert_eq!(listen_addr("garbage"), None);
    }

    #[test]
    fn local_listener_catches_the_callback_and_ignores_noise() {
        let port = { let l = TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().port() };
        let (tx, rx) = mpsc::channel();
        let addr = format!("127.0.0.1:{port}");
        let a = addr.clone();
        std::thread::spawn(move || listen(&a, "/oidc/callback", tx, Instant::now() + Duration::from_secs(10)));
        let get = |path: &str| -> String {
            for _ in 0..50 {
                if let Ok(mut s) = std::net::TcpStream::connect(&addr) {
                    write!(s, "GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
                    let mut r = String::new();
                    s.read_to_string(&mut r).unwrap();
                    return r;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            panic!("listener did not start");
        };
        assert!(get("/favicon.ico").starts_with("HTTP/1.1 404"));
        assert!(get("/oidc/callback").starts_with("HTTP/1.1 404"), "no query, not a callback");
        assert!(rx.try_recv().is_err());
        assert!(get("/oidc/callback?state=s&code=c").starts_with("HTTP/1.1 200"));
        let url = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(parse_callback(&url, "s").unwrap(), "c");
    }
}
