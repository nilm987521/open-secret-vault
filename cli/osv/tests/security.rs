//! 安全審查（.scratch/security-review-1/report.md）發現的問題對應的回歸測試。
//! 標為 `#[ignore]` 的是尚未修復的問題：修好之後移除 `ignore`，它們就會變成一般測試。

use osv::{api::Api, keys::AccountKeys, vault};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::mpsc,
    time::{Duration, Instant},
};

/// 啟動一個永遠回 302 的伺服器 A（轉去 B），以及記錄收到內容的伺服器 B。
/// 回傳 (A 的位址, 接收 B 所收到請求內容的通道)。
fn redirecting_pair() -> (String, mpsc::Receiver<String>) {
    let b = TcpListener::bind("127.0.0.1:0").unwrap();
    let b_port = b.local_addr().unwrap().port();
    let a = TcpListener::bind("127.0.0.1:0").unwrap();
    let a_addr = format!("http://127.0.0.1:{}", a.local_addr().unwrap().port());

    std::thread::spawn(move || {
        for s in a.incoming() {
            let Ok(mut s) = s else { return };
            let mut buf = [0u8; 8192];
            let _ = s.read(&mut buf);
            // 轉去另一個主機名稱（localhost 與 127.0.0.1 對 HTTP 客戶端而言是不同的主機）
            let _ = write!(s, "HTTP/1.1 302 Found\r\nLocation: http://localhost:{b_port}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    let (tx, rx) = mpsc::channel();
    b.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match b.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
                    let _ = tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    });
    (a_addr, rx)
}

fn assert_nothing_reached_second_host(rx: mpsc::Receiver<String>) {
    // B 的接收執行緒最多等 3 秒；若有請求到達，內容（含標頭）會從通道傳回。
    if let Ok(seen) = rx.recv_timeout(Duration::from_millis(1500)) {
        panic!("the request was forwarded to another host:\n{seen}");
    }
}

/// F4：伺服器（或路徑上的任何東西）回 3xx 時，客戶端不可跟隨，更不能把 token 帶去別的主機。
#[test]
fn f4_get_does_not_follow_redirects_or_leak_the_token() {
    let (a, rx) = redirecting_pair();
    let api = Api::new(&a, "osv", "s.SECRETTOKEN".into());
    assert!(api.get_account().is_err(), "a redirect must be an error");
    assert_nothing_reached_second_host(rx);
}

#[test]
fn f4_put_does_not_follow_redirects_or_leak_the_token() {
    let (a, rx) = redirecting_pair();
    let api = Api::new(&a, "osv", "s.SECRETTOKEN".into());
    let keys = AccountKeys::generate().unwrap();
    let id = vault::new_id().unwrap();
    let v = vault::create(&keys, "me", &id, "x").unwrap();
    assert!(api.create_vault(&id, &v).is_err());
    assert_nothing_reached_second_host(rx);
}

#[test]
fn f4_oidc_login_does_not_follow_redirects() {
    let (a, rx) = redirecting_pair();
    let oidc = osv::oidc::Oidc::new(&a, "oidc");
    assert!(oidc.auth_url(Some("role"), "http://localhost:8250/oidc/callback").is_err());
    assert_nothing_reached_second_host(rx);
}

/// F1：只知道公鑰的人（伺服器）不能憑空造出客戶端會接受的 Vault。
#[test]
fn f1_forged_vault_is_rejected() {
    let victim = AccountKeys::generate().unwrap();
    let id = vault::new_id().unwrap();
    // 伺服器知道受害者的公鑰，但沒有受害者的簽章金鑰：用自己的金鑰造一個，並把 Vault Key 包給受害者的公鑰
    let server = AccountKeys::generate().unwrap();
    let mut forged = vault::create(&server, "me", &id, "Personal").unwrap();
    forged.members[0].wrapped_vault_key = crypto::wrap::wrap_key(&victim.public_key(), b"anything", &crypto::SymmetricKey::generate().unwrap()).unwrap();
    forged.signature = server.signing.sign(&forged.message(&id)).to_vec();
    assert!(vault::open(&victim, "me", &id, &forged, &osv::seen::PinStatus::Unpinned).is_err(), "a vault the owner never created was accepted");
}
