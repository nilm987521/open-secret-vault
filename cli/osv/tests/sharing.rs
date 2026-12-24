//! 兩位使用者與不可信伺服器的共享情境（ADR-0005）。假的 OpenBao 外掛只做「誠實外掛會做的事」：
//! 只有成員讀得到 Vault、只有 owner 改名單、reader 不能寫。它不驗證任何簽章，所以測試可以直接竄改它的儲存內容，
//! 驗證客戶端自己能發現。外掛端的檢查另有 Go 測試。

use crypto::{identity, kdf::KdfParams};
use data_encoding::BASE64;
use osv::{
    account,
    api::Api,
    item::{Field, FieldType, Item},
    keys::AccountKeys,
    seen::{PinStatus, SeenState},
    session::{Invitation, Session, VaultInfo},
    vault,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
    path::PathBuf,
    sync::{Arc, Mutex},
};

#[derive(Default)]
struct Store {
    accounts: BTreeMap<String, Value>,
    vaults: BTreeMap<String, Value>,
    items: BTreeMap<(String, String), Vec<Value>>,
    /// 接受這麼多次 Item 寫入之後，之後的 Item 寫入都回 500（模擬搬移到一半中斷）
    fail_item_puts_after: Option<usize>,
}
type Shared = Arc<Mutex<Store>>;

fn query(target: &str, key: &str) -> Option<String> {
    target.split_once('?')?.1.split('&').find_map(|p| p.strip_prefix(&format!("{key}=")).map(String::from))
}

fn role_of(v: &Value, ent: &str) -> Option<String> {
    v["members"].as_array()?.iter().find(|m| m["entity"] == ent).map(|m| m["role"].as_str().unwrap().to_string())
}

fn handle(st: &mut Store, ent: &str, method: &str, target: &str, body: &Value) -> (u16, Value) {
    let path = target.split('?').next().unwrap().trim_start_matches("/v1/osv/").trim_end_matches('/');
    let parts: Vec<&str> = path.split('/').collect();
    let is_list = query(target, "list").is_some();
    match (method, parts.as_slice()) {
        ("GET", ["accounts", "me"]) => (200, st.accounts[ent].clone()),
        ("GET", ["vaults"]) if is_list => {
            let keys: Vec<&String> = st.vaults.iter().filter(|(_, v)| role_of(v, ent).is_some()).map(|(k, _)| k).collect();
            (200, json!({"keys": keys}))
        }
        ("GET", ["vaults", id]) => match st.vaults.get(*id) {
            None => (404, Value::Null),
            Some(v) if role_of(v, ent).is_none() => (403, Value::Null),
            Some(v) => (200, v.clone()),
        },
        ("PUT", ["vaults", id]) => {
            if let Some(v) = st.vaults.get_mut(*id) {
                if role_of(v, ent).as_deref() != Some("owner") {
                    return (403, Value::Null);
                }
                let version = v["version"].as_u64().unwrap();
                if body["expected_version"].as_u64() != Some(version) {
                    return (409, json!({"errors": ["version conflict"]}));
                }
                v["version"] = (version + 1).into();
                v["signature"] = body["signature"].clone();
                v["encrypted_metadata"] = body["encrypted_metadata"].clone();
                for k in ["members", "former_members", "rotation_pending", "key_history"] {
                    if !body[k].is_null() {
                        v[k] = body[k].clone();
                    }
                }
                return (200, json!({"version": version + 1}));
            }
            let a = st.accounts[ent].clone();
            st.vaults.insert(
                id.to_string(),
                json!({"version": 1, "encrypted_metadata": body["encrypted_metadata"], "signer": ent, "signature": body["signature"],
                       "former_members": [], "rotation_pending": false, "key_history": "",
                       "members": [{"entity": ent, "role": "owner", "wrapped_vault_key": body["wrapped_vault_key"],
                                    "public_key": a["public_key"], "signing_public_key": a["signing_public_key"]}]}),
            );
            (200, json!({"version": 1}))
        }
        ("GET", ["vaults", vid, "items"]) if is_list => {
            if st.vaults.get(*vid).and_then(|v| role_of(v, ent)).is_none() {
                return (403, Value::Null);
            }
            let keys: Vec<&String> = st.items.iter().filter(|((v, _), recs)| v == vid && recs.last().is_some_and(|r| r["deleted"] == false)).map(|((_, i), _)| i).collect();
            (200, json!({"keys": keys}))
        }
        ("GET", ["vaults", vid, "items", iid]) => {
            if st.vaults.get(*vid).and_then(|v| role_of(v, ent)).is_none() {
                return (403, Value::Null);
            }
            let Some(recs) = st.items.get(&(vid.to_string(), iid.to_string())) else { return (404, Value::Null) };
            let rec = match query(target, "version") {
                Some(n) => recs.get(n.parse::<usize>().unwrap() - 1),
                None => recs.last(),
            };
            match rec {
                Some(r) if query(target, "version").is_some() || r["deleted"] == false => (200, r.clone()),
                _ => (404, Value::Null),
            }
        }
        ("PUT", ["vaults", vid, "items", iid]) => {
            if let Some(left) = st.fail_item_puts_after.as_mut() {
                if *left == 0 { return (500, Value::Null) }
                *left -= 1;
            }
            // 誠實外掛：reader 不能寫，vault_version 不能超過目前版本
            match st.vaults.get(*vid).and_then(|v| role_of(v, ent)).as_deref() {
                Some("owner" | "writer") => {}
                _ => return (403, Value::Null),
            }
            let recs = st.items.entry((vid.to_string(), iid.to_string())).or_default();
            let n = recs.len() + 1;
            recs.push(json!({"version": n, "vault_version": body["vault_version"], "envelope": body["envelope"], "deleted": false, "prev_hash": body["prev_hash"], "signature": body["signature"], "signer": ent}));
            (200, json!({"version": n}))
        }
        _ => (404, Value::Null),
    }
}

fn serve(store: Shared) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut c) = conn else { return };
            let mut buf = vec![];
            let mut tmp = [0u8; 4096];
            let head_end = loop {
                let n = c.read(&mut tmp).unwrap_or(0);
                if n == 0 { break None }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break Some(p + 4) }
            };
            let Some(head_end) = head_end else { continue };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let header = |name: &str| head.lines().find_map(|l| l.to_lowercase().strip_prefix(&format!("{name}:")).map(|v| v.trim().to_string()));
            let len = header("content-length").map(|v| v.parse::<usize>().unwrap()).unwrap_or(0);
            while buf.len() < head_end + len {
                let n = c.read(&mut tmp).unwrap_or(0);
                if n == 0 { break }
                buf.extend_from_slice(&tmp[..n]);
            }
            let ent = header("x-vault-token").unwrap().trim_start_matches("token-").to_string();
            let body: Value = serde_json::from_slice(&buf[head_end..]).unwrap_or(Value::Null);
            let mut first = head.lines().next().unwrap().split(' ');
            let (method, target) = (first.next().unwrap().to_string(), first.next().unwrap().to_string());
            let (status, data) = handle(&mut store.lock().unwrap(), &ent, &method, &target, &body);
            let payload = if data.is_null() { String::new() } else { json!({"data": data}).to_string() };
            let _ = write!(c, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}", payload.len());
        }
    });
    addr
}

struct Server {
    store: Shared,
    addr: String,
}

struct User {
    entity: String,
    keys: AccountKeys,
    addr: String,
    state: PathBuf,
    _dir: tempfile::TempDir,
}

fn fast() -> KdfParams {
    KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 }
}

impl Server {
    fn new() -> Self {
        let store: Shared = Arc::default();
        let addr = serve(store.clone());
        Self { store, addr }
    }

    fn user(&self, entity: &str) -> User {
        let reg = account::register("correct horse battery", fast()).unwrap();
        let mut acct = serde_json::to_value(&reg.envelope).unwrap();
        acct["version"] = 1.into();
        acct["entity_id"] = entity.into();
        self.store.lock().unwrap().accounts.insert(entity.into(), acct);
        let dir = tempfile::tempdir().unwrap();
        User { entity: entity.into(), keys: reg.keys, addr: self.addr.clone(), state: dir.path().join("seen.json"), _dir: dir }
    }
}

impl User {
    /// 新的工作階段；Seen-state（含釘選）是這個使用者「裝置」上的檔案，跨工作階段保留。
    fn session(&self) -> Session {
        let keys = AccountKeys::from_bundle(&self.keys.to_bundle()).unwrap();
        Session::with(Api::new(&self.addr, "osv", format!("token-{}", self.entity)), keys, SeenState::load(self.state.clone()).unwrap()).unwrap()
    }
    /// 一台沒有任何 Seen-state 的新裝置。
    fn fresh_session(&self) -> Session {
        let keys = AccountKeys::from_bundle(&self.keys.to_bundle()).unwrap();
        Session::with(Api::new(&self.addr, "osv", format!("token-{}", self.entity)), keys, SeenState::in_memory()).unwrap()
    }
    fn fingerprint(&self) -> String {
        identity::format_fingerprint(&self.session().share_code().unwrap().fingerprint())
    }
    fn share_code(&self) -> String {
        self.session().share_code().unwrap().encode()
    }
    fn seen(&self) -> SeenState {
        SeenState::load(self.state.clone()).unwrap()
    }
}

fn signed_vault_json(v: &vault::SignedVault) -> Value {
    json!({
        "version": v.version, "encrypted_metadata": BASE64.encode(&v.encrypted_metadata), "signer": v.signer, "signature": BASE64.encode(&v.signature),
        "former_members": [], "rotation_pending": v.rotation_pending, "key_history": BASE64.encode(&v.key_history),
        "members": v.members.iter().map(|m| json!({
            "entity": m.entity, "role": m.role, "wrapped_vault_key": BASE64.encode(&m.wrapped_vault_key),
            "public_key": BASE64.encode(&m.public_key), "signing_public_key": BASE64.encode(&m.signing_public_key)})).collect::<Vec<_>>(),
    })
}

fn item(title: &str, password: &str) -> Item {
    let mut it = Item::new(title, "login").unwrap();
    it.set_field(Field { label: "password".into(), kind: FieldType::Concealed, value: password.into(), section: None });
    it
}

fn err(r: anyhow::Result<impl Sized>) -> String {
    format!("{:#}", r.err().expect("expected an error"))
}

/// alice 有一個 Vault，裡面一個 Item（已改過一次，所以有兩個版本的歷史）。
fn alice_with_vault(srv: &Server) -> (User, String, String) {
    let alice = srv.user("alice");
    let s = alice.session();
    let vid = s.create_vault("Team").unwrap();
    let v = s.resolve_vault(&vid).unwrap();
    let iid = s.create_item(&v, &item("db", "v1")).unwrap();
    let info = s.resolve_item(&v, &iid).unwrap();
    s.update_item(&v, &iid, &info, item("db", "v2")).unwrap();
    (alice, vid, iid)
}

fn invite(alice: &User, vid: &str, bob: &User, role: &str) {
    let s = alice.session();
    let v = s.resolve_vault(vid).unwrap();
    s.add_member(&v, &bob.share_code(), &bob.fingerprint(), role).unwrap();
}

fn accept(bob: &User, alice: &User, vid: &str) -> VaultInfo {
    bob.session().accept_invitation(vid, &alice.fingerprint()).unwrap()
}

fn only_invitation(user: &User) -> Invitation {
    let mut inv = user.session().invitations().unwrap();
    assert_eq!(inv.len(), 1, "expected exactly one invitation");
    inv.remove(0)
}

fn password_of(i: &osv::session::ItemInfo) -> String {
    i.item.fields.iter().find(|f| f.label == "password").unwrap().value.clone()
}

#[test]
fn invite_accept_and_both_sides_read_and_write() {
    let srv = Server::new();
    let (alice, vid, iid) = alice_with_vault(&srv);
    let bob = srv.user("bob");
    invite(&alice, &vid, &bob, "writer");

    // 接受之前：Vault 不在清單裡，只看得到邀請（owner 與指紋，沒有名稱與內容）
    assert!(bob.session().vaults().unwrap().is_empty());
    let inv = only_invitation(&bob);
    assert_eq!((inv.vault_id.as_str(), inv.owner.as_str(), inv.role.as_str()), (vid.as_str(), "alice", "writer"));
    assert_eq!(identity::format_fingerprint(&inv.fingerprint()), alice.fingerprint());
    let e = err(bob.session().resolve_vault(&vid));
    assert!(e.contains("invitation"), "{e}");

    // 接受之後：讀得到全部歷史，包括邀請之前的版本
    let v = accept(&bob, &alice, &vid);
    assert_eq!((v.meta.name.as_str(), v.role.as_str(), v.owner()), ("Team", "writer", "alice"));
    assert!(bob.session().invitations().unwrap().is_empty());
    let s = bob.session();
    let v = s.resolve_vault(&vid).unwrap();
    let info = s.resolve_item(&v, "db").unwrap();
    assert_eq!(password_of(&info), "v2");
    let old = s.item_version(&v, &iid, 1).unwrap().unwrap();
    assert_eq!(password_of(&old), "v1");
    assert_eq!(s.verify_vault(&v).unwrap(), (1, 2));

    // writer 寫入，owner 讀得到並驗證得過（簽章者是 bob，公鑰來自 owner 簽的名單）
    let id2 = s.create_item(&v, &item("api", "from-bob")).unwrap();
    s.update_item(&v, &iid, &info, item("db", "v3-bob")).unwrap();
    let sa = alice.session();
    let va = sa.resolve_vault(&vid).unwrap();
    assert_eq!(password_of(&sa.resolve_item(&va, &id2).unwrap()), "from-bob");
    assert_eq!(password_of(&sa.resolve_item(&va, &iid).unwrap()), "v3-bob");
    assert_eq!(sa.verify_vault(&va).unwrap(), (2, 4));

    // 雙方都把對方釘住了
    let (a, b) = (alice.session().share_code().unwrap(), bob.session().share_code().unwrap());
    assert_eq!(alice.seen().pin_status("bob", &b.public_key, &b.signing_public_key), PinStatus::Matches);
    assert_eq!(bob.seen().pin_status("alice", &a.public_key, &a.signing_public_key), PinStatus::Matches);
    let names: Vec<String> = sa.members(&va).into_iter().map(|m| format!("{}:{}", m.entity, m.role)).collect();
    assert_eq!(names, ["alice:owner", "bob:writer"]);
}

#[test]
fn a_mistyped_or_wrong_fingerprint_changes_nothing() {
    let srv = Server::new();
    let (alice, vid, _) = alice_with_vault(&srv);
    let bob = srv.user("bob");
    let mallory = srv.user("mallory");

    // owner 這一側：Share Code 與核對的指紋不是同一個人的
    let s = alice.session();
    let v = s.resolve_vault(&vid).unwrap();
    let e = err(s.add_member(&v, &bob.share_code(), &mallory.fingerprint(), "writer"));
    assert!(e.contains("does not match"), "{e}");
    let e = err(s.add_member(&v, &bob.share_code(), "not a fingerprint", "writer"));
    assert!(e.contains("not a fingerprint"), "{e}");
    let e = err(s.add_member(&v, "OSVS1-AAAA-AAAA", &bob.fingerprint(), "writer"));
    assert!(e.contains("Share Code"), "{e}");
    assert_eq!(srv.store.lock().unwrap().vaults[&vid]["version"], 1, "nothing may have been written");
    assert!(alice.seen().pinned("bob").is_none());

    // 被邀請者這一側
    invite(&alice, &vid, &bob, "writer");
    let e = err(bob.session().accept_invitation(&vid, &mallory.fingerprint()));
    assert!(e.contains("does not match"), "{e}");
    assert!(bob.seen().pinned("alice").is_none(), "a failed check must not pin anyone");
    assert!(bob.session().vaults().unwrap().is_empty());
    assert_eq!(only_invitation(&bob).vault_id, vid, "still pending");
}

#[test]
fn a_vault_made_up_by_the_server_cannot_be_accepted_as_alices() {
    let srv = Server::new();
    let bob = srv.user("bob");
    let alice = srv.user("alice");
    // 伺服器自己造一個 owner（mallory，它有私鑰），把 bob 放進名單，包裝了一把它知道的 Vault Key
    let mallory = srv.user("mallory");
    let ms = mallory.session();
    let vid = ms.create_vault("Totally Alice's Vault").unwrap();
    let mv = ms.resolve_vault(&vid).unwrap();
    ms.add_member(&mv, &bob.share_code(), &bob.fingerprint(), "writer").unwrap();

    // bob 以為這是 alice 邀請的：他向 alice 要指紋，輸入的是 alice 的
    let inv = only_invitation(&bob);
    assert_eq!(inv.owner, "mallory");
    assert_ne!(identity::format_fingerprint(&inv.fingerprint()), alice.fingerprint());
    let e = err(bob.session().accept_invitation(&vid, &alice.fingerprint()));
    assert!(e.contains("does not match"), "{e}");
    assert!(bob.session().vaults().unwrap().is_empty(), "nothing from the forged vault is readable");
    assert!(bob.seen().pinned("mallory").is_none());
}

#[test]
fn a_roster_the_owner_did_not_sign_is_rejected() {
    let srv = Server::new();
    let (alice, vid, _) = alice_with_vault(&srv);
    let bob = srv.user("bob");
    invite(&alice, &vid, &bob, "reader");
    accept(&bob, &alice, &vid);
    let mallory = srv.user("mallory");
    let m = mallory.session().share_code().unwrap();

    // 伺服器把 mallory 加進名單（沒有 owner 的簽章），或把 bob 升成 writer：簽章對不上
    for tamper in [
        |v: &mut Value, m: &identity::ShareCode| {
            v["members"].as_array_mut().unwrap().push(json!({
                "entity": "mallory", "role": "owner", "wrapped_vault_key": "AAAA",
                "public_key": BASE64.encode(&m.public_key), "signing_public_key": BASE64.encode(&m.signing_public_key)}));
        },
        |v: &mut Value, _: &identity::ShareCode| {
            for x in v["members"].as_array_mut().unwrap() {
                if x["entity"] == "bob" {
                    x["role"] = "writer".into();
                }
            }
        },
    ] {
        let good = srv.store.lock().unwrap().vaults[&vid].clone();
        tamper(srv.store.lock().unwrap().vaults.get_mut(&vid).unwrap(), &m);
        let e = err(bob.session().vaults());
        assert!(e.contains("invalid signature") || e.contains("exactly one owner"), "{e}");
        srv.store.lock().unwrap().vaults.insert(vid.clone(), good);
    }
    assert_eq!(bob.session().vaults().unwrap().len(), 1, "restored, readable again");
}

#[test]
fn an_owner_whose_keys_changed_goes_back_to_being_an_invitation_with_a_warning() {
    let srv = Server::new();
    let (alice, vid, _) = alice_with_vault(&srv);
    let bob = srv.user("bob");
    invite(&alice, &vid, &bob, "writer");
    accept(&bob, &alice, &vid);
    let before = bob.seen().pinned("alice").cloned().unwrap();

    // 伺服器把整個 Vault 換成 mallory 以 alice 的 entity 名字、用 mallory 自己的金鑰正規簽出來的
    let mallory = srv.user("mallory");
    let mk = AccountKeys::from_bundle(&mallory.keys.to_bundle()).unwrap();
    let fake = vault::create(&mk, "alice", &vid, "fake").unwrap();
    let opened = vault::open(&mk, "alice", &vid, &fake, &PinStatus::Unpinned).unwrap();
    let fake = vault::add_member(&mk, "alice", &vid, &fake, &opened.key, &bob.session().share_code().unwrap(), "writer").unwrap();
    srv.store.lock().unwrap().vaults.insert(vid.clone(), signed_vault_json(&fake));

    // bob 看到的不是「合法的 Vault」，而是一個「alice 的金鑰變了」的警告，內容不解密
    let s = bob.session();
    let (vaults, pending) = s.scan().unwrap_or_else(|e| panic!("{e:#}"));
    assert!(vaults.is_empty());
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].previously_pinned.as_ref(), Some(&before));
    assert_eq!(bob.seen().pinned("alice"), Some(&before), "the old pin must not be replaced silently");
    // 用「原本的 alice」的指紋無法再接受它
    let e = err(bob.session().accept_invitation(&vid, &alice.fingerprint()));
    assert!(e.contains("does not match"), "{e}");
}

#[test]
fn only_the_owner_changes_members_and_a_reader_cannot_write() {
    let srv = Server::new();
    let (alice, vid, iid) = alice_with_vault(&srv);
    let (bob, carol) = (srv.user("bob"), srv.user("carol"));
    invite(&alice, &vid, &bob, "reader");
    let v = accept(&bob, &alice, &vid);
    let s = bob.session();

    // reader 不能寫（客戶端先擋，不必等外掛）
    let e = err(s.create_item(&v, &item("x", "y")));
    assert!(e.contains("read-only"), "{e}");
    let info = s.resolve_item(&v, &iid).unwrap();
    assert!(err(s.update_item(&v, &iid, &info, item("db", "z"))).contains("read-only"));
    assert!(err(s.delete_item(&v, &info)).contains("read-only"));
    // 非 owner 不能改名單
    let e = err(s.add_member(&v, &carol.share_code(), &carol.fingerprint(), "reader"));
    assert!(e.contains("only the owner"), "{e}");
    // 也不能重複邀請、邀請自己
    let sa = alice.session();
    let va = sa.resolve_vault(&vid).unwrap();
    assert!(err(sa.add_member(&va, &bob.share_code(), &bob.fingerprint(), "writer")).contains("already a member"));
    assert!(err(sa.add_member(&va, &alice.share_code(), &alice.fingerprint(), "writer")).contains("yourself"));
    assert!(err(sa.add_member(&va, &carol.share_code(), &carol.fingerprint(), "owner")).contains("role"));
}

#[test]
fn versions_signed_by_readers_and_strangers_are_rejected() {
    let srv = Server::new();
    let (alice, vid, iid) = alice_with_vault(&srv);
    let (bob, carol) = (srv.user("bob"), srv.user("carol"));
    invite(&alice, &vid, &bob, "reader");
    accept(&bob, &alice, &vid);

    // 伺服器替 reader 或陌生人把一個「合法簽章」的新版本塞進 Item：用他們各自的金鑰簽
    let sa = alice.session();
    let va = sa.resolve_vault(&vid).unwrap();
    let latest = sa.resolve_item(&va, &iid).unwrap();
    for (who, why) in [(&bob, "reader"), (&carol, "not a member")] {
        let env = osv::item::seal(&va.key, &vid, &iid, 3, &item("db", "evil")).unwrap();
        let msg = crypto::sign::item_message(&crypto::sign::ItemRecord {
            vault_id: &vid, item_id: &iid, version: 3, vault_version: va.version, prev_hash: &latest.hash, envelope: &env, deleted: false, signer: &who.entity,
        });
        let sig = who.keys.signing.sign(&msg);
        srv.store.lock().unwrap().items.get_mut(&(vid.clone(), iid.clone())).unwrap().push(json!({
            "version": 3, "vault_version": va.version, "envelope": BASE64.encode(&env), "deleted": false,
            "prev_hash": BASE64.encode(&latest.hash), "signature": BASE64.encode(&sig), "signer": who.entity}));
        let e = err(alice.session().resolve_item(&va, &iid));
        assert!(e.contains(if why == "reader" { "reader" } else { "not a member" }), "{why}: {e}");
        let e = err(alice.session().verify_vault(&va));
        assert!(e.contains(if why == "reader" { "reader" } else { "not a member" }), "{why}: {e}");
        srv.store.lock().unwrap().items.get_mut(&(vid.clone(), iid.clone())).unwrap().pop();
    }
    // 偽造別人的名字：用 carol 的金鑰簽，但寫 signer = bob（bob 在名單上，但是 reader）或 alice
    let env = osv::item::seal(&va.key, &vid, &iid, 3, &item("db", "evil")).unwrap();
    let msg = crypto::sign::item_message(&crypto::sign::ItemRecord {
        vault_id: &vid, item_id: &iid, version: 3, vault_version: va.version, prev_hash: &latest.hash, envelope: &env, deleted: false, signer: "alice",
    });
    srv.store.lock().unwrap().items.get_mut(&(vid.clone(), iid.clone())).unwrap().push(json!({
        "version": 3, "vault_version": va.version, "envelope": BASE64.encode(&env), "deleted": false,
        "prev_hash": BASE64.encode(&latest.hash), "signature": BASE64.encode(&carol.keys.signing.sign(&msg)), "signer": "alice"}));
    assert!(err(bob.session().resolve_item(&bob.session().resolve_vault(&vid).unwrap(), &iid)).contains("signature"));
}

#[test]
fn an_item_claiming_a_newer_vault_than_exists_is_rejected() {
    let srv = Server::new();
    let (alice, vid, iid) = alice_with_vault(&srv);
    let sa = alice.session();
    let va = sa.resolve_vault(&vid).unwrap();
    let latest = sa.resolve_item(&va, &iid).unwrap();
    let env = osv::item::seal(&va.key, &vid, &iid, 3, &item("db", "x")).unwrap();
    let msg = crypto::sign::item_message(&crypto::sign::ItemRecord {
        vault_id: &vid, item_id: &iid, version: 3, vault_version: va.version + 5, prev_hash: &latest.hash, envelope: &env, deleted: false, signer: "alice",
    });
    srv.store.lock().unwrap().items.get_mut(&(vid.clone(), iid.clone())).unwrap().push(json!({
        "version": 3, "vault_version": va.version + 5, "envelope": BASE64.encode(&env), "deleted": false,
        "prev_hash": BASE64.encode(&latest.hash), "signature": BASE64.encode(&alice.keys.signing.sign(&msg)), "signer": "alice"}));
    assert!(err(alice.session().resolve_item(&va, &iid)).contains("newer vault version"));
}

#[test]
fn an_invitation_the_owner_did_not_sign_is_not_shown() {
    let srv = Server::new();
    let (alice, vid, _) = alice_with_vault(&srv);
    let bob = srv.user("bob");
    invite(&alice, &vid, &bob, "reader");
    assert_eq!(only_invitation(&bob).role, "reader");
    // 伺服器把 bob 的角色改成 writer：沒有 owner 的簽章，不能出現在邀請清單裡
    for x in srv.store.lock().unwrap().vaults.get_mut(&vid).unwrap()["members"].as_array_mut().unwrap() {
        if x["entity"] == "bob" {
            x["role"] = "writer".into();
        }
    }
    let e = err(bob.session().invitations());
    assert!(e.contains("did not sign"), "{e}");
    let e = err(bob.session().accept_invitation(&vid, &alice.fingerprint()));
    assert!(e.contains("did not sign"), "{e}");
    assert!(bob.seen().pinned("alice").is_none());
}

fn remove(alice: &User, vid: &str, who: &str) -> u64 {
    let s = alice.session();
    let v = s.resolve_vault(vid).unwrap();
    s.remove_member(&v, who).unwrap()
}

/// 伺服器替 `who` 塞進一個新版本：`key` 加密、`vault_version` 是簽章裡聲稱的 Vault 版本。
struct Forgery<'a> {
    who: &'a User,
    key: &'a crypto::SymmetricKey,
    version: u64,
    vault_version: u64,
    prev: &'a [u8; 32],
    password: &'a str,
}

fn add_signed_item(srv: &Server, v: &VaultInfo, iid: &str, f: Forgery) {
    let Forgery { who, key, version, vault_version, prev, password } = f;
    let env = osv::item::seal(key, &v.id, iid, version, &item("db", password)).unwrap();
    let msg = crypto::sign::item_message(&crypto::sign::ItemRecord {
        vault_id: &v.id, item_id: iid, version, vault_version, prev_hash: prev, envelope: &env, deleted: false, signer: &who.entity,
    });
    srv.store.lock().unwrap().items.get_mut(&(v.id.clone(), iid.to_string())).unwrap().push(json!({
        "version": version, "vault_version": vault_version, "envelope": BASE64.encode(&env), "deleted": false,
        "prev_hash": BASE64.encode(prev), "signature": BASE64.encode(&who.keys.signing.sign(&msg)), "signer": who.entity}));
}

#[test]
fn removing_a_member_cuts_off_access_flags_the_vault_and_keeps_their_history_valid() {
    let srv = Server::new();
    let (alice, vid, iid) = alice_with_vault(&srv);
    let bob = srv.user("bob");
    invite(&alice, &vid, &bob, "writer");
    accept(&bob, &alice, &vid);
    let sb = bob.session();
    let vb = sb.resolve_vault(&vid).unwrap();
    let bobs = sb.create_item(&vb, &item("by-bob", "bob-pw")).unwrap(); // 被移除之前寫的

    let version = remove(&alice, &vid, "bob");
    // 名單、前成員紀錄與旗標都在 owner 的簽章裡
    let sa = alice.session();
    let va = sa.resolve_vault(&vid).unwrap();
    assert_eq!(va.version, version);
    assert!(va.record.rotation_pending);
    assert_eq!(va.record.members.len(), 1);
    assert_eq!(va.record.former_members.len(), 1);
    assert_eq!((va.record.former_members[0].entity.as_str(), va.record.former_members[0].removed_at), ("bob", version));
    // bob 立刻讀不到，而且被告知可能是被移除了
    let e = err(bob.session().vaults());
    assert!(e.contains("removed you"), "{e}");
    // 他被移除之前寫的版本仍然可以驗證
    assert_eq!(password_of(&sa.resolve_item(&va, &bobs).unwrap()), "bob-pw");
    assert_eq!(sa.verify_vault(&va).unwrap(), (2, 3));
    // 不能移除 owner、不在名單的人，非 owner 不能移除
    assert!(err(sa.remove_member(&va, "alice")).contains("owner"));
    assert!(err(sa.remove_member(&va, "zed")).contains("not a member"));
    let _ = iid;
}

#[test]
fn the_pending_flag_is_signed_so_the_server_cannot_hide_it() {
    let srv = Server::new();
    let (alice, vid, _) = alice_with_vault(&srv);
    let bob = srv.user("bob");
    let carol = srv.user("carol");
    invite(&alice, &vid, &bob, "writer");
    invite(&alice, &vid, &carol, "reader");
    accept(&bob, &alice, &vid);
    accept(&carol, &alice, &vid);
    remove(&alice, &vid, "bob");
    assert!(carol.session().resolve_vault(&vid).unwrap().record.rotation_pending);
    // 伺服器把旗標拿掉，或把前成員紀錄拿掉：簽章對不上
    for tamper in [
        (|v: &mut Value| v["rotation_pending"] = false.into()) as fn(&mut Value),
        |v: &mut Value| v["former_members"] = json!([]),
    ] {
        let good = srv.store.lock().unwrap().vaults[&vid].clone();
        tamper(srv.store.lock().unwrap().vaults.get_mut(&vid).unwrap());
        assert!(err(carol.session().vaults()).contains("invalid signature"));
        srv.store.lock().unwrap().vaults.insert(vid.clone(), good);
    }
    assert_eq!(carol.session().vaults().unwrap().len(), 1);
}

#[test]
fn rotating_the_vault_key_cuts_off_the_old_key_and_clears_the_flag() {
    let srv = Server::new();
    let (alice, vid, iid) = alice_with_vault(&srv);
    let (bob, carol) = (srv.user("bob"), srv.user("carol"));
    invite(&alice, &vid, &bob, "writer");
    invite(&alice, &vid, &carol, "reader");
    accept(&bob, &alice, &vid);
    accept(&carol, &alice, &vid);
    let old_key_of_bob = bob.session().resolve_vault(&vid).unwrap().key;
    remove(&alice, &vid, "bob");

    let sa = alice.session();
    let va = sa.resolve_vault(&vid).unwrap();
    let moved = sa.rotate_vault_key(&va).unwrap();
    assert_eq!(moved, 1);
    let va2 = alice.session().resolve_vault(&vid).unwrap();
    assert!(!va2.record.rotation_pending, "the flag is cleared once everything is moved");
    assert_ne!(va2.key.as_bytes(), old_key_of_bob.as_bytes());
    assert_eq!(va2.older.len(), 1, "the old key stays in the history so old versions remain readable");
    assert_eq!(va2.version, va.version + 2, "key rotation, then the flag cleared");
    // 被移除的人手上的舊 Vault Key 解不開新版本；留下的成員（reader）用新的包裝照常讀，歷史也讀得到
    let latest = alice.session().resolve_item(&va2, &iid).unwrap();
    let rec = srv.store.lock().unwrap().items[&(vid.clone(), iid.clone())].last().unwrap().clone();
    let env = BASE64.decode(rec["envelope"].as_str().unwrap().as_bytes()).unwrap();
    assert!(osv::item::open(&old_key_of_bob, &vid, &iid, latest.version, &env).is_err());
    let sc = carol.session();
    let vc = sc.resolve_vault(&vid).unwrap();
    assert_eq!(password_of(&sc.resolve_item(&vc, &iid).unwrap()), "v2");
    assert_eq!(password_of(&sc.item_version(&vc, &iid, 1).unwrap().unwrap()), "v1");
    assert_eq!(sc.verify_vault(&vc).unwrap(), (1, 3));
    // 新寫入用新的 Vault Key
    let n = alice.session().create_item(&va2, &item("after", "x")).unwrap();
    let rec = srv.store.lock().unwrap().items[&(vid.clone(), n.clone())][0].clone();
    let env = BASE64.decode(rec["envelope"].as_str().unwrap().as_bytes()).unwrap();
    assert!(osv::item::open(&old_key_of_bob, &vid, &n, 1, &env).is_err());
    // 只有 owner 能輪替
    assert!(err(sc.rotate_vault_key(&vc)).contains("only the owner"));
}

#[test]
fn an_interrupted_vault_key_rotation_resumes_without_rotating_again() {
    let srv = Server::new();
    let (alice, vid, _) = alice_with_vault(&srv);
    let s = alice.session();
    let v = s.resolve_vault(&vid).unwrap();
    for i in 0..3 {
        s.create_item(&v, &item(&format!("extra{i}"), "pw")).unwrap();
    }
    srv.store.lock().unwrap().fail_item_puts_after = Some(2);
    let e = err(alice.session().rotate_vault_key(&alice.session().resolve_vault(&vid).unwrap()));
    assert!(e.contains("OpenBao error") || e.contains("500"), "{e}");
    let mid = alice.session().resolve_vault(&vid).unwrap();
    assert!(mid.record.rotation_pending, "the flag stays until everything is moved");
    assert_eq!(mid.older.len(), 1);

    srv.store.lock().unwrap().fail_item_puts_after = None;
    let moved = alice.session().rotate_vault_key(&mid).unwrap();
    assert_eq!(moved, 2, "only the items that were not moved yet");
    let done = alice.session().resolve_vault(&vid).unwrap();
    assert!(!done.record.rotation_pending);
    assert_eq!(done.older.len(), 1, "resuming must not rotate the key a second time");
    assert_eq!(alice.session().verify_vault(&done).unwrap().0, 4);
    for i in alice.session().items(&done).unwrap() {
        assert!(osv::item::open(&done.key, &vid, &i.id, i.version, &BASE64.decode(srv.store.lock().unwrap().items[&(vid.clone(), i.id.clone())].last().unwrap()["envelope"].as_str().unwrap().as_bytes()).unwrap()).is_ok());
    }
}

#[test]
fn after_the_key_is_rotated_a_forged_version_under_the_old_key_is_rejected() {
    let srv = Server::new();
    let (alice, vid, iid) = alice_with_vault(&srv);
    let bob = srv.user("bob");
    invite(&alice, &vid, &bob, "writer");
    accept(&bob, &alice, &vid);
    let vb = bob.session().resolve_vault(&vid).unwrap();
    let bobs_old_key = crypto::SymmetricKey::from_bytes(*vb.key.as_bytes());
    let removed_at = remove(&alice, &vid, "bob");

    // 殘餘風險：被移除的 bob 與惡意伺服器串通，用舊 Vault Key 加密、舊簽章金鑰簽、謊報舊的 vault_version
    let forge = |label: &str| {
        let sa = alice.fresh_session();
        let va = sa.resolve_vault(&vid).unwrap();
        let latest = sa.resolve_item(&va, &iid).unwrap();
        add_signed_item(&srv, &va, &iid, Forgery { who: &bob, key: &bobs_old_key, version: latest.version + 1, vault_version: removed_at - 1, prev: &latest.hash, password: label });
        let r = alice.fresh_session().resolve_item(&alice.fresh_session().resolve_vault(&vid).unwrap(), &iid);
        srv.store.lock().unwrap().items.get_mut(&(vid.clone(), iid.clone())).unwrap().pop();
        r
    };
    // 沒輪替：看起來合法，只有「尚未輪替」的提醒能提醒（這是已記錄的殘餘風險）
    assert_eq!(password_of(&forge("evil").unwrap()), "evil");
    // 輪替之後：同樣的偽造被擋下
    let va = alice.session().resolve_vault(&vid).unwrap();
    alice.session().rotate_vault_key(&va).unwrap();
    let e = err(forge("evil2"));
    assert!(e.contains("forged by a former member"), "{e}");
    // 誠實的情況不受影響
    assert_eq!(password_of(&alice.session().resolve_item(&alice.session().resolve_vault(&vid).unwrap(), &iid).unwrap()), "v2");
    // 被移除之後、誠實申報 vault_version 的偽造，本來就被擋
    let sa = alice.fresh_session();
    let va = sa.resolve_vault(&vid).unwrap();
    let latest = sa.resolve_item(&va, &iid).unwrap();
    add_signed_item(&srv, &va, &iid, Forgery { who: &bob, key: &va.key, version: latest.version + 1, vault_version: va.version, prev: &latest.hash, password: "late" });
    assert!(err(alice.fresh_session().resolve_item(&alice.fresh_session().resolve_vault(&vid).unwrap(), &iid)).contains("after their removal"));
}

impl User {
    /// 這個使用者執行了 `osv rotate` 的帳號金鑰部分：新的兩把金鑰（舊的 x25519 私鑰還留在 `legacy`），伺服器上註冊的公鑰也換了。
    fn rotate_account(&mut self, srv: &Server) {
        let mut st = srv.store.lock().unwrap();
        let version = st.accounts[&self.entity]["version"].as_u64().unwrap() + 1;
        let new = self.keys.rotate().unwrap();
        let reg = account::rotate(&self.keys, new, "correct horse battery", fast(), version).unwrap();
        let mut acct = serde_json::to_value(&reg.envelope).unwrap();
        acct["version"] = version.into();
        acct["entity_id"] = self.entity.clone().into();
        st.accounts.insert(self.entity.clone(), acct);
        self.keys = reg.keys;
    }
    /// 全部 Vault 都被 owner 重新認可之後：丟掉舊的 x25519 私鑰。
    fn finish_rotation(&mut self) {
        self.keys = self.keys.without_legacy().unwrap();
    }
}

fn rekey(owner: &User, vid: &str, member: &User) {
    let s = owner.session();
    let v = s.resolve_vault(vid).unwrap();
    s.rekey_member(&v, &member.share_code(), &member.fingerprint()).unwrap();
}

#[test]
fn a_member_who_rotated_reads_but_cannot_write_until_the_owner_approves() {
    let srv = Server::new();
    let (alice, vid, iid) = alice_with_vault(&srv);
    let mut bob = srv.user("bob");
    invite(&alice, &vid, &bob, "writer");
    accept(&bob, &alice, &vid);
    let sb = bob.session();
    let vb = sb.resolve_vault(&vid).unwrap();
    let bobs = sb.create_item(&vb, &item("by-bob", "old-key-pw")).unwrap();
    drop(sb);

    bob.rotate_account(&srv);
    // 舊的 x25519 私鑰還在（legacy），所以讀得到；但名單裡還是舊的公鑰，owner 還沒認可
    let sb = bob.session();
    let waiting = sb.awaiting_approval().unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].id, vid);
    let vb = sb.resolve_vault(&vid).unwrap();
    assert_eq!(password_of(&sb.resolve_item(&vb, &iid).unwrap()), "v2");
    assert_eq!(password_of(&sb.resolve_item(&vb, &bobs).unwrap()), "old-key-pw", "my own earlier version verifies with my retired key");
    // 寫入被擋下：用新金鑰簽的東西，其他人驗證不過
    let e = err(sb.create_item(&vb, &item("x", "y")));
    assert!(e.contains("approved") && e.contains("member rekey"), "{e}");
    assert!(err(sb.update_item(&vb, &iid, &sb.resolve_item(&vb, &iid).unwrap(), item("db", "z"))).contains("approved"));
    // 帳號輪替的搬移步驟不碰別人的 Vault
    assert_eq!(sb.rotate_all().unwrap(), (0, 0));
    // owner 這一側什麼都沒變，仍讀得到 bob 的版本
    let sa = alice.session();
    let va = sa.resolve_vault(&vid).unwrap();
    assert_eq!(password_of(&sa.resolve_item(&va, &bobs).unwrap()), "old-key-pw");
}

#[test]
fn the_owner_approves_new_keys_only_after_the_new_fingerprint_is_confirmed() {
    let srv = Server::new();
    let (alice, vid, _) = alice_with_vault(&srv);
    let mut bob = srv.user("bob");
    let mallory = srv.user("mallory");
    invite(&alice, &vid, &bob, "writer");
    accept(&bob, &alice, &vid);
    let old_fp = alice.session().pinned_fingerprint("bob").unwrap();
    bob.rotate_account(&srv);

    let s = alice.session();
    let v = s.resolve_vault(&vid).unwrap();
    // 指紋輸入的是別人的、或是舊的：都不行，什麼都不改
    for wrong in [mallory.fingerprint(), identity::format_fingerprint(&old_fp)] {
        let e = err(s.rekey_member(&v, &bob.share_code(), &wrong));
        assert!(e.contains("does not match"), "{e}");
    }
    assert_eq!(srv.store.lock().unwrap().vaults[&vid]["version"], v.version);
    // 還沒換金鑰的人沒有東西可認可
    let carol = srv.user("carol");
    invite(&alice, &vid, &carol, "reader");
    let v = s.resolve_vault(&vid).unwrap();
    assert!(err(s.rekey_member(&v, &carol.share_code(), &carol.fingerprint())).contains("nothing to approve"));
    assert!(err(s.rekey_member(&v, &mallory.share_code(), &mallory.fingerprint())).contains("not a member"));
    // 非 owner 不能認可
    accept(&carol, &alice, &vid);
    assert!(err(carol.session().rekey_member(&carol.session().resolve_vault(&vid).unwrap(), &bob.share_code(), &bob.fingerprint())).contains("only the owner"));

    // 輸入對的新指紋：認可，釘選換成新的
    s.rekey_member(&v, &bob.share_code(), &bob.fingerprint()).unwrap();
    let new_fp = alice.session().pinned_fingerprint("bob").unwrap();
    assert_ne!(new_fp, old_fp);
    assert_eq!(identity::format_fingerprint(&new_fp), bob.fingerprint());
}

#[test]
fn after_approval_the_member_reads_and_writes_with_the_new_keys_and_history_still_verifies() {
    let srv = Server::new();
    let (alice, vid, iid) = alice_with_vault(&srv);
    let mut bob = srv.user("bob");
    invite(&alice, &vid, &bob, "writer");
    accept(&bob, &alice, &vid);
    let sb = bob.session();
    let before = sb.create_item(&sb.resolve_vault(&vid).unwrap(), &item("before", "pw-0")).unwrap();
    drop(sb);

    bob.rotate_account(&srv);
    rekey(&alice, &vid, &bob);
    assert!(bob.session().awaiting_approval().unwrap().is_empty());
    // `osv rotate --resume`：自己寫的、最新版本還是舊金鑰簽的 Item，用新金鑰重簽
    assert_eq!(bob.session().rotate_all().unwrap(), (0, 1));
    assert_eq!(bob.session().rotate_all().unwrap(), (0, 0), "nothing left to re-sign");
    bob.finish_rotation(); // 舊的 x25519 私鑰丟掉：新的包裝仍然讀得到
    let sb = bob.session();
    let vb = sb.resolve_vault(&vid).unwrap();
    assert_eq!(password_of(&sb.resolve_item(&vb, &iid).unwrap()), "v2");
    let after = sb.create_item(&vb, &item("after", "pw-1")).unwrap();
    sb.update_item(&vb, &before, &sb.resolve_item(&vb, &before).unwrap(), item("before", "pw-2")).unwrap();
    // owner 驗證得了：舊金鑰簽的第 1 版、新金鑰簽的第 2 版，都在同一條鏈上
    let sa = alice.session();
    let va = sa.resolve_vault(&vid).unwrap();
    assert_eq!(password_of(&sa.resolve_item(&va, &after).unwrap()), "pw-1");
    assert_eq!(password_of(&sa.resolve_item(&va, &before).unwrap()), "pw-2");
    assert_eq!(password_of(&sa.item_version(&va, &before, 1).unwrap().unwrap()), "pw-0");
    assert_eq!(sa.verify_vault(&va).unwrap(), (3, 6));
    assert_eq!(sb.verify_vault(&vb).unwrap().0, 3);
    // 再輪替一次、再認可一次：三代金鑰簽的版本都驗證得了
    drop((sb, sa));
    bob.rotate_account(&srv);
    rekey(&alice, &vid, &bob);
    assert_eq!(bob.session().rotate_all().unwrap(), (0, 2), "both of his items are re-signed with the newest key");
    let sb = bob.session();
    let vb = sb.resolve_vault(&vid).unwrap();
    sb.update_item(&vb, &after, &sb.resolve_item(&vb, &after).unwrap(), item("after", "pw-3")).unwrap();
    let sa = alice.session();
    let va = sa.resolve_vault(&vid).unwrap();
    assert_eq!(va.record.former_members.len(), 2, "one retired signing key per approval");
    assert_eq!(sa.verify_vault(&va).unwrap(), (3, 9));
    assert_eq!(password_of(&sa.resolve_item(&va, &after).unwrap()), "pw-3");
}

#[test]
fn a_stolen_old_signing_key_cannot_write_as_the_member_after_approval() {
    let srv = Server::new();
    let (alice, vid, iid) = alice_with_vault(&srv);
    let mut bob = srv.user("bob");
    invite(&alice, &vid, &bob, "writer");
    accept(&bob, &alice, &vid);
    let old_signing = AccountKeys::from_bundle(&bob.keys.to_bundle()).unwrap();
    bob.rotate_account(&srv);
    rekey(&alice, &vid, &bob);

    // 外洩的舊簽章金鑰：誠實申報目前的 vault_version 時，簽章不再被接受
    let sa = alice.fresh_session();
    let va = sa.resolve_vault(&vid).unwrap();
    let latest = sa.resolve_item(&va, &iid).unwrap();
    let env = osv::item::seal(&va.key, &vid, &iid, latest.version + 1, &item("db", "evil")).unwrap();
    let msg = crypto::sign::item_message(&crypto::sign::ItemRecord {
        vault_id: &vid, item_id: &iid, version: latest.version + 1, vault_version: va.version, prev_hash: &latest.hash, envelope: &env, deleted: false, signer: "bob",
    });
    srv.store.lock().unwrap().items.get_mut(&(vid.clone(), iid.clone())).unwrap().push(json!({
        "version": latest.version + 1, "vault_version": va.version, "envelope": BASE64.encode(&env), "deleted": false,
        "prev_hash": BASE64.encode(&latest.hash), "signature": BASE64.encode(&old_signing.signing.sign(&msg)), "signer": "bob"}));
    assert!(err(alice.fresh_session().resolve_item(&alice.fresh_session().resolve_vault(&vid).unwrap(), &iid)).contains("invalid signature"));
}

#[test]
fn an_owner_who_rotated_is_reverified_by_the_members_and_old_history_still_verifies() {
    let srv = Server::new();
    let (mut alice, vid, iid) = alice_with_vault(&srv);
    let bob = srv.user("bob");
    invite(&alice, &vid, &bob, "writer");
    accept(&bob, &alice, &vid);
    let old_fp = alice.fingerprint();
    let old_key = bob.session().resolve_vault(&vid).unwrap().key;

    alice.rotate_account(&srv);
    let sa = alice.session();
    let (vaults, items) = sa.rotate_all().unwrap();
    assert_eq!((vaults, items), (1, 1));
    assert!(sa.awaiting_approval().unwrap().is_empty());
    let va = sa.resolve_vault(&vid).unwrap();
    assert_eq!(va.record.members.len(), 2, "members are kept");
    assert_eq!(va.record.former_members.len(), 1, "the retired signing key is recorded");
    assert_ne!(va.key.as_bytes(), old_key.as_bytes());
    assert_eq!(sa.verify_vault(&va).unwrap(), (1, 3), "versions signed by the old key still verify");

    // bob 看到的是「owner 的金鑰變了」的警告，不是靜默接受
    let inv = only_invitation(&bob);
    assert_eq!(inv.owner, "alice");
    assert_eq!(identity::format_fingerprint(&identity::fingerprint(&inv.previously_pinned.as_ref().unwrap().public_key, &inv.previously_pinned.as_ref().unwrap().signing_public_key)), old_fp);
    assert!(bob.session().vaults().unwrap().is_empty());
    let e = err(bob.session().accept_invitation(&vid, &old_fp));
    assert!(e.contains("does not match"), "the old fingerprint must not re-approve the new keys: {e}");
    // 核對新指紋之後重新接受：讀得到新的 Vault Key 與全部歷史
    let v = bob.session().accept_invitation(&vid, &alice.fingerprint()).unwrap();
    assert_eq!(v.older.len(), 1);
    let sb = bob.session();
    let vb = sb.resolve_vault(&vid).unwrap();
    assert_eq!(password_of(&sb.resolve_item(&vb, &iid).unwrap()), "v2");
    assert_eq!(password_of(&sb.item_version(&vb, &iid, 1).unwrap().unwrap()), "v1");
    assert_eq!(sb.verify_vault(&vb).unwrap(), (1, 3));
    sb.create_item(&vb, &item("bob-after", "x")).unwrap();
}
