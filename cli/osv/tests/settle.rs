//! F6：註冊或復原的上傳結果不確定時，不能把保管用的檔案刪掉。

use osv::{account::{self, AccountEnvelope}, api::{Api, Settled}};
use crypto::kdf::KdfParams;
use std::{io::{Read, Write}, net::TcpListener, sync::{Arc, Mutex}};

#[derive(Clone, Copy)]
enum Mode {
    /// PUT 成功寫入，但回應 500（或連線在回應前中斷）
    AppliedThenFail,
    /// PUT 失敗，什麼也沒寫入
    FailWithoutApplying,
    /// PUT 失敗後伺服器整個掛掉，之後的請求也都失敗
    Dead,
    Reject409,
    Reject400,
}

fn server(mode: Mode, preexisting: Option<serde_json::Value>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let stored = Arc::new(Mutex::new(preexisting));
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { return };
            let mut buf = vec![0u8; 65536];
            let mut n = 0;
            let (head_end, len) = loop {
                n += c.read(&mut buf[n..]).unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                if let Some(p) = text.find("\r\n\r\n") {
                    let len = text.to_lowercase().lines().find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap())).unwrap_or(0);
                    if n >= p + 4 + len { break (p + 4, len) }
                }
                if n == 0 { break (0, 0) }
            };
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            let reply = |c: &mut std::net::TcpStream, status: u16, body: &str| {
                let _ = write!(c, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            };
            if text.starts_with("PUT") {
                let body: serde_json::Value = serde_json::from_slice(&buf[head_end..head_end + len]).unwrap();
                match mode {
                    Mode::AppliedThenFail => {
                        let mut d = body.clone();
                        d["version"] = (body.get("expected_version").and_then(|v| v.as_u64()).unwrap_or(0) + 1).into();
                        d["entity_id"] = "e".into();
                        *stored.lock().unwrap() = Some(d);
                        reply(&mut c, 500, r#"{"errors":["boom"]}"#);
                    }
                    Mode::FailWithoutApplying => reply(&mut c, 500, r#"{"errors":["boom"]}"#),
                    Mode::Dead => { drop(c); return } // 這個連線與之後的連線都不再回應
                    Mode::Reject409 => reply(&mut c, 409, r#"{"errors":["version conflict"]}"#),
                    Mode::Reject400 => reply(&mut c, 400, r#"{"errors":["bad signature"]}"#),
                }
            } else {
                match &*stored.lock().unwrap() {
                    Some(d) => reply(&mut c, 200, &serde_json::json!({"data": d}).to_string()),
                    None => reply(&mut c, 404, "{}"),
                }
            }
        }
    });
    addr
}

fn env() -> AccountEnvelope {
    account::register("correct horse battery", KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 }).unwrap().envelope
}

fn as_stored(e: &AccountEnvelope, version: u64) -> serde_json::Value {
    let mut d = serde_json::to_value(e).unwrap();
    d["version"] = version.into();
    d["entity_id"] = "e".into();
    d
}

fn api(addr: &str) -> Api {
    Api::new(addr, "osv", "t".into())
}

#[test]
fn server_applied_the_write_but_the_reply_was_an_error() {
    let e = env();
    assert!(matches!(api(&server(Mode::AppliedThenFail, None)).put_account_settled(&e, None), Settled::Accepted));
    // 復原也一樣：版本 3 → 4
    assert!(matches!(api(&server(Mode::AppliedThenFail, Some(as_stored(&env(), 3)))).put_account_settled(&e, Some(3)), Settled::Accepted));
}

#[test]
fn server_did_not_apply_the_write() {
    let e = env();
    assert!(matches!(api(&server(Mode::FailWithoutApplying, None)).put_account_settled(&e, None), Settled::NotApplied(_)));
    // 伺服器上是別人的資料（不是我們的）也算沒寫入
    assert!(matches!(api(&server(Mode::FailWithoutApplying, Some(as_stored(&env(), 4)))).put_account_settled(&e, Some(3)), Settled::NotApplied(_)));
}

#[test]
fn an_unreachable_server_leaves_the_outcome_unknown() {
    let e = env();
    let r = api(&server(Mode::Dead, None)).put_account_settled(&e, None);
    assert!(matches!(r, Settled::Unknown(_)), "{r:?}");
    // 完全連不上
    let dead = { let l = TcpListener::bind("127.0.0.1:0").unwrap(); format!("http://127.0.0.1:{}", l.local_addr().unwrap().port()) };
    assert!(matches!(api(&dead).put_account_settled(&e, None), Settled::Unknown(_)));
}

#[test]
fn explicit_rejections_are_definitely_not_applied() {
    let e = env();
    assert!(matches!(api(&server(Mode::Reject409, None)).put_account_settled(&e, Some(1)), Settled::NotApplied(_)));
    assert!(matches!(api(&server(Mode::Reject400, None)).put_account_settled(&e, Some(1)), Settled::NotApplied(_)));
}
