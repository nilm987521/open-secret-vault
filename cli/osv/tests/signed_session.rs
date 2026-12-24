//! 不可信伺服器的情境測試（ADR-0004）：用一個假的 OpenBao 外掛（不驗證任何東西，並且可以被測試動手腳），
//! 驗證客戶端自己能發現偽造、回滾與隱藏。外掛端的簽章驗證另有 Go 測試。

use crypto::kdf::KdfParams;
use data_encoding::BASE64;
use osv::{
    account,
    api::Api,
    item::{Field, FieldType, Item},
    keys::AccountKeys,
    seen::SeenState,
    session::{ItemInfo, Session, VaultInfo},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
};

const ENTITY: &str = "ent-1";

#[derive(Default)]
struct Store {
    account: Value,
    vaults: BTreeMap<String, Value>,
    hidden_vaults: HashSet<String>,
    /// (vault, item) -> 所有版本（版本 n 在索引 n-1）
    items: BTreeMap<(String, String), Vec<Value>>,
    hidden_items: HashSet<(String, String)>,
    /// 若設定，GET 最新版本時回傳這個版本號的舊紀錄（伺服器回滾）
    serve_version: BTreeMap<(String, String), usize>,
    /// 接受這麼多次 Item 寫入之後，之後的 Item 寫入都回 500（模擬輪替搬移到一半中斷）
    fail_item_puts_after: Option<usize>,
}

type Shared = Arc<Mutex<Store>>;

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
            let len = head.lines().find_map(|l| l.to_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap())).unwrap_or(0);
            while buf.len() < head_end + len {
                let n = c.read(&mut tmp).unwrap_or(0);
                if n == 0 { break }
                buf.extend_from_slice(&tmp[..n]);
            }
            let body: Value = serde_json::from_slice(&buf[head_end..]).unwrap_or(Value::Null);
            let mut first = head.lines().next().unwrap().split(' ');
            let (method, target) = (first.next().unwrap().to_string(), first.next().unwrap().to_string());
            let (status, data) = handle(&mut store.lock().unwrap(), &method, &target, &body);
            let payload = if data.is_null() { String::new() } else { json!({"data": data}).to_string() };
            let _ = write!(c, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}", payload.len());
        }
    });
    addr
}

fn query(target: &str, key: &str) -> Option<String> {
    target.split_once('?')?.1.split('&').find_map(|p| p.strip_prefix(&format!("{key}=")).map(String::from))
}

fn handle(st: &mut Store, method: &str, target: &str, body: &Value) -> (u16, Value) {
    let path = target.split('?').next().unwrap().trim_start_matches("/v1/osv/").trim_end_matches('/');
    let parts: Vec<&str> = path.split('/').collect();
    let is_list = query(target, "list").is_some();
    match (method, parts.as_slice()) {
        ("GET", ["accounts", "me"]) => (200, st.account.clone()),
        ("GET", ["vaults"]) if is_list => {
            let keys: Vec<&String> = st.vaults.keys().filter(|k| !st.hidden_vaults.contains(*k)).collect();
            (200, json!({"keys": keys}))
        }
        ("GET", ["vaults", id]) => match st.vaults.get(*id) {
            Some(v) if !st.hidden_vaults.contains(*id) => (200, v.clone()),
            _ => (404, Value::Null),
        },
        ("PUT", ["vaults", id]) if st.vaults.contains_key(*id) => {
            // 輪替：更新既有的 Vault（成員的包裝金鑰、metadata、key_history 與簽章）
            let (pk, spk) = (st.account["public_key"].clone(), st.account["signing_public_key"].clone());
            let v = st.vaults.get_mut(*id).unwrap();
            let version = body["expected_version"].as_u64().unwrap() + 1;
            v["version"] = version.into();
            v["encrypted_metadata"] = body["encrypted_metadata"].clone();
            v["key_history"] = body["key_history"].clone();
            v["signature"] = body["signature"].clone();
            if body["members"].is_array() {
                // 整份新名單（owner 簽的）；外掛只核對名單公鑰等於已註冊的公鑰
                for k in ["members", "former_members", "rotation_pending"] {
                    v[k] = body[k].clone();
                }
                let _ = (pk, spk);
            } else {
                v["members"][0]["wrapped_vault_key"] = body["wrapped_vault_key"].clone();
                // 與外掛一致：名單裡自己的公鑰跟著目前註冊的 Account
                v["members"][0]["public_key"] = pk;
                v["members"][0]["signing_public_key"] = spk;
            }
            (200, json!({"version": version}))
        }
        ("PUT", ["vaults", id]) => {
            let (wk, meta, sig) = (body["wrapped_vault_key"].clone(), body["encrypted_metadata"].clone(), body["signature"].clone());
            let (pk, spk) = (st.account["public_key"].clone(), st.account["signing_public_key"].clone());
            st.vaults.insert(
                id.to_string(),
                json!({"version": 1, "encrypted_metadata": meta, "signer": ENTITY, "signature": sig, "former_members": [], "rotation_pending": false,
                       "members": [{"entity": ENTITY, "role": "owner", "wrapped_vault_key": wk, "public_key": pk, "signing_public_key": spk}]}),
            );
            (200, json!({"version": 1}))
        }
        ("GET", ["vaults", vid, "items"]) if is_list => {
            let keys: Vec<&String> = st.items.iter()
                .filter(|((v, i), recs)| v == vid && !st.hidden_items.contains(&(v.clone(), i.clone())) && recs.last().is_some_and(|r| r["deleted"] == false))
                .map(|((_, i), _)| i).collect();
            (200, json!({"keys": keys}))
        }
        ("GET", ["vaults", vid, "items", iid]) => {
            let key = (vid.to_string(), iid.to_string());
            let Some(recs) = st.items.get(&key) else { return (404, Value::Null) };
            if let Some(n) = query(target, "version") {
                return recs.get(n.parse::<usize>().unwrap() - 1).map(|r| (200, r.clone())).unwrap_or((404, Value::Null));
            }
            if st.hidden_items.contains(&key) { return (404, Value::Null) }
            let rec = match st.serve_version.get(&key) { Some(n) => &recs[*n - 1], None => recs.last().unwrap() };
            if rec["deleted"] == true { (404, Value::Null) } else { (200, rec.clone()) }
        }
        ("PUT", ["vaults", vid, "items", iid]) => {
            if let Some(left) = st.fail_item_puts_after.as_mut() {
                if *left == 0 { return (500, Value::Null) }
                *left -= 1;
            }
            let recs = st.items.entry((vid.to_string(), iid.to_string())).or_default();
            let n = recs.len() + 1;
            recs.push(json!({"version": n, "vault_version": body["vault_version"], "envelope": body["envelope"], "deleted": false, "prev_hash": body["prev_hash"], "signature": body["signature"], "signer": ENTITY}));
            (200, json!({"version": n}))
        }
        ("DELETE", ["vaults", vid, "items", iid]) => {
            let recs = st.items.get_mut(&(vid.to_string(), iid.to_string())).unwrap();
            let n = recs.len() + 1;
            let q = |k: &str| query(target, k).map(|v| v.replace("%2B", "+").replace("%2F", "/").replace("%3D", "=")).unwrap_or_default();
            recs.push(json!({"version": n, "vault_version": q("vault_version").parse::<u64>().unwrap(), "envelope": "", "deleted": true, "prev_hash": q("prev_hash"), "signature": q("signature"), "signer": ENTITY}));
            (200, Value::Null)
        }
        _ => (404, Value::Null),
    }
}

struct Rig {
    store: Shared,
    addr: String,
    keys: AccountKeys,
}

fn rig() -> Rig {
    let reg = account::register("correct horse battery", KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 }).unwrap();
    let mut acct = serde_json::to_value(&reg.envelope).unwrap();
    acct["version"] = 1.into();
    acct["entity_id"] = ENTITY.into();
    let store: Shared = Arc::new(Mutex::new(Store { account: acct, ..Default::default() }));
    let addr = serve(store.clone());
    Rig { store, addr, keys: reg.keys }
}

impl Rig {
    fn keys(&self) -> AccountKeys {
        AccountKeys::from_bundle(&self.keys.to_bundle()).unwrap()
    }
    /// 新的工作階段；`state` 是這個「裝置」的 Seen-state。
    fn session(&self, state: SeenState) -> Session {
        Session::with(Api::new(&self.addr, "osv", "token".into()), self.keys(), state).unwrap()
    }
}

fn item(title: &str, password: &str) -> Item {
    let mut it = Item::new(title, "login").unwrap();
    it.set_field(Field { label: "password".into(), kind: FieldType::Concealed, value: password.into(), section: None });
    it
}

fn password(i: &ItemInfo) -> String {
    i.item.fields.iter().find(|f| f.label == "password").unwrap().value.clone()
}

fn setup() -> (Rig, Session, VaultInfo) {
    let r = rig();
    let s = r.session(SeenState::in_memory());
    let id = s.create_vault("Personal").unwrap();
    let v = s.resolve_vault(&id).unwrap();
    (r, s, v)
}

fn err(r: anyhow::Result<impl Sized>) -> String {
    format!("{:#}", r.err().expect("expected an error"))
}

#[test]
fn honest_server_roundtrip_and_verify() {
    let (_r, s, v) = setup();
    let id = s.create_item(&v, &item("db", "one")).unwrap();
    let a = s.resolve_item(&v, &id).unwrap();
    assert_eq!(password(&a), "one");
    s.update_item(&v, &id, &a, item("db", "two")).unwrap();
    let b = s.resolve_item(&v, &id).unwrap();
    assert_eq!((b.version, password(&b).as_str()), (2, "two"));
    let id2 = s.create_item(&v, &item("other", "x")).unwrap();
    let o = s.resolve_item(&v, &id2).unwrap();
    s.delete_item(&v, &o).unwrap();
    assert_eq!(s.items(&v).unwrap().len(), 1, "own deletion is not mistaken for hiding");
    assert_eq!(s.verify_vault(&v).unwrap(), (1, 2));
}

/// F2：伺服器把最新版本換成舊的（舊密碼），見過較新版本的裝置必須發現。
#[test]
fn my_share_code_carries_my_entity_and_current_public_keys() {
    let (r, s, _) = setup();
    let sc = s.share_code().unwrap();
    assert_eq!(sc.entity, s.entity_id());
    assert_eq!(sc.public_key, r.keys().public_key().to_bytes());
    assert_eq!(sc.signing_public_key, r.keys().verifying_key().to_bytes());
    // 往返之後，接收方算出的指紋與我自己看到的一樣
    let received = crypto::identity::ShareCode::parse(&sc.encode()).unwrap();
    assert_eq!(received.fingerprint(), sc.fingerprint());
}

#[test]
fn rollback_is_detected_by_a_device_that_saw_the_newer_version() {
    let (r, s, v) = setup();
    let id = s.create_item(&v, &item("db", "old-password")).unwrap();
    let a = s.resolve_item(&v, &id).unwrap();
    s.update_item(&v, &id, &a, item("db", "rotated-password")).unwrap();
    assert_eq!(password(&s.resolve_item(&v, &id).unwrap()), "rotated-password");

    r.store.lock().unwrap().serve_version.insert((v.id.clone(), id.clone()), 1);
    let e = err(s.resolve_item(&v, &id));
    assert!(e.contains("rollback"), "{e}");
    assert!(err(s.items(&v)).contains("rollback"));
}

/// 殘餘風險（寫在 ADR 裡）：沒有 Seen-state 的新裝置無法發現回滾。這個測試把行為固定下來，
/// 避免日後誤以為已經解決。
#[test]
fn a_brand_new_device_cannot_detect_a_rollback_known_limitation() {
    let (r, s, v) = setup();
    let id = s.create_item(&v, &item("db", "old-password")).unwrap();
    let a = s.resolve_item(&v, &id).unwrap();
    s.update_item(&v, &id, &a, item("db", "rotated-password")).unwrap();
    r.store.lock().unwrap().serve_version.insert((v.id.clone(), id.clone()), 1);

    let fresh = r.session(SeenState::in_memory());
    let v2 = fresh.resolve_vault(&v.id).unwrap();
    assert_eq!(password(&fresh.resolve_item(&v2, &id).unwrap()), "old-password");
}

/// F2：伺服器把見過的 Item 從清單中拿掉。
#[test]
fn a_hidden_item_is_detected() {
    let (r, s, v) = setup();
    let id = s.create_item(&v, &item("db", "x")).unwrap();
    s.create_item(&v, &item("keep", "y")).unwrap();
    r.store.lock().unwrap().hidden_items.insert((v.id.clone(), id.clone()));
    let e = err(s.items(&v));
    assert!(e.contains("hidden") && e.contains(&id), "{e}");
}

/// 另一台裝置合法刪除（帶簽章的刪除標記）時，這台裝置不應該誤報。
#[test]
fn a_legitimate_deletion_from_another_device_is_not_reported() {
    let (r, s, v) = setup();
    let id = s.create_item(&v, &item("db", "x")).unwrap();
    s.create_item(&v, &item("keep", "y")).unwrap();
    s.items(&v).unwrap(); // 這台裝置見過 db

    let other = r.session(SeenState::in_memory());
    let ov = other.resolve_vault(&v.id).unwrap();
    let info = other.resolve_item(&ov, &id).unwrap();
    other.delete_item(&ov, &info).unwrap();

    let titles: Vec<String> = s.items(&v).unwrap().into_iter().map(|i| i.item.title).collect();
    assert_eq!(titles, vec!["keep".to_string()]);
}

/// F2：伺服器自己造一個刪除標記（它沒有簽章金鑰）。
#[test]
fn a_forged_tombstone_is_rejected() {
    let (r, s, v) = setup();
    let id = s.create_item(&v, &item("db", "x")).unwrap();
    s.items(&v).unwrap();
    {
        let mut st = r.store.lock().unwrap();
        let key = (v.id.clone(), id.clone());
        let recs = st.items.get_mut(&key).unwrap();
        recs.push(json!({"version": 2, "vault_version": 1, "envelope": "", "deleted": true, "prev_hash": BASE64.encode(&[0u8; 32]), "signature": BASE64.encode(&[7u8; 64]), "signer": ENTITY}));
    }
    let e = err(s.items(&v));
    assert!(e.contains("invalid signature"), "{e}");
}

/// 簽章涵蓋 deleted 旗標、內容與位置：改任何一個都會失敗。
#[test]
fn altering_a_signed_record_is_detected() {
    let (r, s, v) = setup();
    let a = s.create_item(&v, &item("a", "secret-a")).unwrap();
    let b = s.create_item(&v, &item("b", "secret-b")).unwrap();

    // 把 a 的紀錄當成 b 回傳
    let rec_a = r.store.lock().unwrap().items[&(v.id.clone(), a.clone())][0].clone();
    r.store.lock().unwrap().items.get_mut(&(v.id.clone(), b.clone())).unwrap()[0] = rec_a.clone();
    assert!(err(s.resolve_item(&v, &b)).contains("invalid signature"));

    // 還原後把 deleted 旗標翻成 true（想把 a 藏起來）
    let mut flipped = rec_a.clone();
    flipped["deleted"] = true.into();
    r.store.lock().unwrap().items.get_mut(&(v.id.clone(), a.clone())).unwrap()[0] = flipped;
    assert!(err(s.items(&v)).contains("invalid signature"));
}

/// F1：伺服器在清單中加入一個它自己造的 Vault，或讓見過的 Vault 消失。
#[test]
fn forged_and_vanishing_vaults_are_detected() {
    let (r, s, v) = setup();
    // 偽造：用別人的金鑰造一個 Vault，放進伺服器
    let mallory = AccountKeys::generate().unwrap();
    let fid = osv::vault::new_id().unwrap();
    let forged = osv::vault::create(&mallory, ENTITY, &fid, "Personal").unwrap();
    let m = &forged.members[0];
    let (wk, pk, spk) = (BASE64.encode(&m.wrapped_vault_key), BASE64.encode(&m.public_key), BASE64.encode(&m.signing_public_key));
    r.store.lock().unwrap().vaults.insert(
        fid.clone(),
        json!({"version": 1, "encrypted_metadata": BASE64.encode(&forged.encrypted_metadata), "signer": ENTITY, "signature": BASE64.encode(&forged.signature),
               "former_members": [], "rotation_pending": false,
               "members": [{"entity": ENTITY, "role": "owner", "wrapped_vault_key": wk, "public_key": pk, "signing_public_key": spk}]}),
    );
    let e = err(s.vaults());
    assert!(e.contains("invalid signature") && e.contains(&fid), "{e}");
    r.store.lock().unwrap().vaults.remove(&fid);

    // 消失
    r.store.lock().unwrap().hidden_vaults.insert(v.id.clone());
    assert!(err(s.vaults()).contains("missing from the server"));
}

/// 伺服器回報的 Account 若被換掉（例如有 token 的人覆寫），客戶端必須拒絕。
#[test]
fn a_replaced_account_is_rejected_at_session_start() {
    let r = rig();
    let mallory = account::register("another long password", KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 }).unwrap();
    let mut forged = serde_json::to_value(&mallory.envelope).unwrap();
    forged["version"] = 2.into();
    forged["entity_id"] = ENTITY.into();
    r.store.lock().unwrap().account = forged;
    let e = err(Session::with(Api::new(&r.addr, "osv", "t".into()), r.keys(), SeenState::in_memory()));
    assert!(e.contains("not the ones this device holds"), "{e}");
}

/// Account 回滾：見過版本 2 的裝置，被餵版本 1 的舊（但簽章有效的）資料。
#[test]
fn an_older_account_is_rejected_after_a_newer_one_was_seen() {
    let r = rig();
    let mut state = SeenState::in_memory();
    state.observe_account(2, &[9u8; 32]).unwrap();
    let e = err(Session::with(Api::new(&r.addr, "osv", "t".into()), r.keys(), state));
    assert!(e.contains("rollback"), "{e}");
}

// ---- 金鑰輪替 ----

fn set_account(r: &Rig, e: &osv::account::AccountEnvelope, version: u64) {
    let mut d = serde_json::to_value(e).unwrap();
    d["version"] = version.into();
    d["entity_id"] = ENTITY.into();
    r.store.lock().unwrap().account = d;
}

fn session_with(r: &Rig, keys: &AccountKeys) -> anyhow::Result<Session> {
    Session::with(Api::new(&r.addr, "osv", "t".into()), AccountKeys::from_bundle(&keys.to_bundle()).unwrap(), SeenState::in_memory())
}

const PW: &str = "correct horse battery";
fn fast() -> KdfParams {
    KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 }
}

/// 建立一個有歷史的 Vault：item `db` 兩個版本、item `gone` 已刪除。
fn populated() -> (Rig, String, String, String) {
    let (r, s, v) = setup();
    let db = s.create_item(&v, &item("db", "first")).unwrap();
    let a = s.resolve_item(&v, &db).unwrap();
    s.update_item(&v, &db, &a, item("db", "second")).unwrap();
    let gone = s.create_item(&v, &item("gone", "x")).unwrap();
    let g = s.resolve_item(&v, &gone).unwrap();
    s.delete_item(&v, &g).unwrap();
    (r, v.id, db, gone)
}

#[test]
fn rotation_moves_everything_and_old_versions_stay_readable() {
    let (r, vid, db, _) = populated();
    let old = r.keys();
    let reg = account::rotate(&old, old.rotate().unwrap(), PW, fast(), 2).unwrap();
    set_account(&r, &reg.envelope, 2);

    // 輪替進行中：用帶著舊私鑰的新金鑰，原本的資料仍然讀得到
    let s1 = session_with(&r, &reg.keys).unwrap();
    let v = s1.resolve_vault(&vid).unwrap();
    assert!(v.needs_rotation);
    assert_eq!(password(&s1.resolve_item(&v, &db).unwrap()), "second");

    let (vaults, items) = s1.rotate_all().unwrap();
    assert_eq!((vaults, items), (1, 1), "the deleted item is not re-encrypted");
    assert_eq!(s1.rotate_all().unwrap(), (0, 0), "nothing left to move");

    // 收尾：丟掉舊的加密私鑰
    let (done, clean) = account::finish_rotation_unchecked(&reg.envelope, 2, PW, &reg.secret_key, &reg.recovery_code).unwrap();
    set_account(&r, &done, 3);
    let s2 = session_with(&r, &clean).unwrap();
    let v = s2.resolve_vault(&vid).unwrap();
    assert!(!v.needs_rotation && v.older.len() == 1);
    assert_eq!(password(&s2.resolve_item(&v, &db).unwrap()), "second", "latest is under the new key");
    // 輪替前的歷史版本仍然讀得到（舊 Vault Key 在歷史裡，舊簽章公鑰仍被信任）
    assert_eq!(password(&s2.item_version(&v, &db, 1).unwrap().unwrap()), "first");
    assert_eq!(password(&s2.item_version(&v, &db, 2).unwrap().unwrap()), "second");
    assert_eq!(password(&s2.item_version(&v, &db, 3).unwrap().unwrap()), "second", "the re-encrypted version");
    assert_eq!(s2.verify_vault(&v).unwrap().0, 1, "the signature chain verifies across the rotation");
    // 新寫入用新金鑰
    let again = s2.resolve_item(&v, &db).unwrap();
    s2.update_item(&v, &db, &again, item("db", "third")).unwrap();
    assert_eq!(password(&s2.resolve_item(&v, &db).unwrap()), "third");
}

/// 搬移到一半中斷之後，可以續做；中斷期間資料不會遺失。
#[test]
fn an_interrupted_rotation_can_be_resumed() {
    let (r, vid, db, _) = populated();
    let other = {
        let s = r.session(SeenState::in_memory());
        let v = s.resolve_vault(&vid).unwrap();
        s.create_item(&v, &item("second item", "pw2")).unwrap()
    };
    let old = r.keys();
    let reg = account::rotate(&old, old.rotate().unwrap(), PW, fast(), 2).unwrap();
    set_account(&r, &reg.envelope, 2);
    let s1 = session_with(&r, &reg.keys).unwrap();

    r.store.lock().unwrap().fail_item_puts_after = Some(1); // 兩個存活 Item，只有第一個寫得進去
    assert!(s1.rotate_all().is_err());
    // 中斷期間：兩個 Item 都讀得到（一個在新 Vault Key 下，一個還在舊的）
    let s1b = session_with(&r, &reg.keys).unwrap();
    let v = s1b.resolve_vault(&vid).unwrap();
    assert!(!v.needs_rotation, "the vault itself was already moved");
    let titles: Vec<String> = s1b.items(&v).unwrap().into_iter().map(|i| i.item.title).collect();
    assert_eq!(titles.len(), 2);

    r.store.lock().unwrap().fail_item_puts_after = None;
    assert_eq!(s1b.rotate_all().unwrap(), (0, 1), "only the item that was left behind is moved");
    let _ = (db, other);
}

/// 輪替完成後，洩漏的舊簽章金鑰加上惡意伺服器，也不能偽造「最新版本」。
#[test]
fn after_rotation_a_latest_version_signed_by_the_retired_key_is_rejected() {
    let (r, vid, db, _) = populated();
    let old = r.keys();
    let reg = account::rotate(&old, old.rotate().unwrap(), PW, fast(), 2).unwrap();
    set_account(&r, &reg.envelope, 2);
    session_with(&r, &reg.keys).unwrap().rotate_all().unwrap();
    let (done, clean) = account::finish_rotation_unchecked(&reg.envelope, 2, PW, &reg.secret_key, &reg.recovery_code).unwrap();
    set_account(&r, &done, 3);

    // 伺服器用洩漏的舊簽章金鑰，在 db 的鏈上接一個「最新版本」
    let s = session_with(&r, &clean).unwrap();
    let v = s.resolve_vault(&vid).unwrap();
    let head = s.resolve_item(&v, &db).unwrap();
    let env = osv::item::seal(&v.key, &vid, &db, head.version + 1, &item("db", "attacker-value")).unwrap();
    let msg_for = |deleted: bool, envelope: &[u8]| {
        crypto::sign::item_message(&crypto::sign::ItemRecord {
            vault_id: &vid, item_id: &db, version: head.version + 1, vault_version: v.version, prev_hash: &head.hash, envelope, deleted, signer: ENTITY,
        })
    };
    let msg = msg_for(false, &env);
    {
        let mut st = r.store.lock().unwrap();
        let recs = st.items.get_mut(&(vid.clone(), db.clone())).unwrap();
        recs.push(json!({"version": head.version + 1, "vault_version": v.version, "envelope": BASE64.encode(&env), "deleted": false,
                         "prev_hash": BASE64.encode(&head.hash), "signature": BASE64.encode(&old.signing.sign(&msg)), "signer": ENTITY}));
    }
    let e = err(s.resolve_item(&v, &db));
    assert!(e.contains("retired key"), "{e}");
    // 同一把金鑰簽的刪除標記（想藏起這個 Item）也一樣
    let tomb = msg_for(true, &[]);
    {
        let mut st = r.store.lock().unwrap();
        let recs = st.items.get_mut(&(vid.clone(), db.clone())).unwrap();
        *recs.last_mut().unwrap() = json!({"version": head.version + 1, "vault_version": v.version, "envelope": "", "deleted": true,
                         "prev_hash": BASE64.encode(&head.hash), "signature": BASE64.encode(&old.signing.sign(&tomb)), "signer": ENTITY});
    }
    let e = err(s.items(&v));
    assert!(e.contains("retired key"), "{e}");
}

/// 還握著舊金鑰的裝置：Account 驗證失敗，並被告知該重新解鎖。
#[test]
fn a_device_holding_pre_rotation_keys_is_told_to_unlock_again() {
    let (r, _, _, _) = populated();
    let old = r.keys();
    let reg = account::rotate(&old, old.rotate().unwrap(), PW, fast(), 2).unwrap();
    set_account(&r, &reg.envelope, 2);
    let e = err(session_with(&r, &old));
    assert!(e.contains("osv unlock"), "{e}");
}
