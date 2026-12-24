//! 攻擊模擬：被移除的成員與惡意伺服器串通，偽造一個「看起來合法」的新 Item 版本。
//! 只供 `dev/e2e-sharing.sh` 使用，驗證客戶端的防線；不是產品的一部分。
//!
//! 兩步：
//!   forge_item grab  <addr> <mount> <token> <password> <secret_key> <vault-id> <out.json>
//!       以「還是成員的」那個人的身分，帶走他的 Vault Key 與簽章金鑰（被移除之後他仍然握有它們）。
//!   forge_item forge <addr> <mount> <token> <grab.json> <vault-id> <item-id> <vault_version>
//!       以任何一位現任成員的 token 讀到最新版本，印出下一版的偽造紀錄（JSON）：
//!       用被移除者的舊 Vault Key 加密、用他的簽章金鑰簽、謊報舊的 `vault_version`。
use crypto::sign::{self, SigningKey};
use data_encoding::{BASE64, HEXLOWER};
use osv::{account, api::Api, item::{self, Field, FieldType, Item}, keys::AccountKeys, seen::SeenState, session::Session};
use serde_json::json;

fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("grab") if a.len() == 9 => {
            let (addr, mount, token, password, secret_key, vault, out) = (&a[2], &a[3], &a[4], &a[5], &a[6], &a[7], &a[8]);
            let api = Api::new(addr, mount, token.clone());
            let stored = api.get_account()?.ok_or_else(|| anyhow::anyhow!("no account"))?;
            let keys = account::unlock(&stored.envelope, stored.version, password, secret_key)?;
            let seed = *keys.signing.seed();
            // 被攻擊前他是正常接受過邀請的成員：先釘選 owner，這樣 Vault 才會被當成已信任的。
            let rec = api.get_vault(vault)?.ok_or_else(|| anyhow::anyhow!("no such vault"))?;
            let owner = rec.owner(vault)?;
            let mut seen = SeenState::in_memory();
            seen.pin(&owner.entity, owner.public_key.as_slice().try_into()?, owner.signing_public_key.as_slice().try_into()?);
            let s = Session::with(Api::new(addr, mount, token.clone()), AccountKeys::from_bundle(&keys.to_bundle())?, seen)?;
            let v = s.resolve_vault(vault)?;
            std::fs::write(out, json!({
                "entity": s.entity_id(), "vault_key_hex": HEXLOWER.encode(v.key.as_bytes()), "signing_seed_hex": HEXLOWER.encode(&seed),
            }).to_string())?;
            Ok(())
        }
        Some("forge") if a.len() == 9 => {
            let (addr, mount, token, grab, vault, item_id, vv) = (&a[2], &a[3], &a[4], &a[5], &a[6], &a[7], a[8].parse::<u64>()?);
            let g: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(grab)?)?;
            let key = crypto::SymmetricKey::from_bytes(HEXLOWER.decode(g["vault_key_hex"].as_str().unwrap().as_bytes())?.try_into().map_err(|_| anyhow::anyhow!("key"))?);
            let signing = SigningKey::from_seed(&HEXLOWER.decode(g["signing_seed_hex"].as_str().unwrap().as_bytes())?)?;
            let entity = g["entity"].as_str().unwrap();
            let api = Api::new(addr, mount, token.clone());
            let latest = api.get_item(vault, item_id, None)?.ok_or_else(|| anyhow::anyhow!("no such item"))?;
            let prev: [u8; 32] = latest.prev_hash.as_slice().try_into()?;
            let latest_msg = sign::item_message(&sign::ItemRecord {
                vault_id: vault, item_id, version: latest.version, vault_version: latest.vault_version, prev_hash: &prev,
                envelope: &latest.envelope, deleted: latest.deleted, signer: &latest.signer,
            });
            let hash = sign::record_hash(&latest_msg);
            let version = latest.version + 1;
            let mut forged = Item::new("Doc", "login")?;
            forged.set_field(Field { label: "password".into(), kind: FieldType::Concealed, value: "evil".into(), section: None });
            let envelope = item::seal(&key, vault, item_id, version, &forged)?;
            let msg = sign::item_message(&sign::ItemRecord {
                vault_id: vault, item_id, version, vault_version: vv, prev_hash: &hash, envelope: &envelope, deleted: false, signer: entity,
            });
            println!("{}", json!({
                "version": version, "vault_version": vv, "envelope": BASE64.encode(&envelope), "deleted": false,
                "prev_hash": BASE64.encode(&hash), "signature": BASE64.encode(&signing.sign(&msg)), "signer": entity,
            }));
            Ok(())
        }
        _ => anyhow::bail!("usage: see the header of this file"),
    }
}
