//! 已解鎖的工作階段：把 API、agent 中的私鑰，以及 Vault 與 Item 的加解密串起來。

use crate::{
    account,
    agent::client::Client,
    api::{Api, ItemRecord, is_conflict},
    item::{self, Item, Merge},
    keys::AccountKeys,
    seen::SeenState,
    vault::{self, VaultMeta},
};
use anyhow::{Context, Result, bail};
use crypto::{SymmetricKey, sign};
use std::{cell::RefCell, path::Path};

pub const AGENT_KEY: &str = "account.keys";
const MAX_RETRIES: usize = 3;
const NO_PREV: [u8; 32] = [0u8; 32];

pub struct Session {
    api: Api,
    keys: AccountKeys,
    /// 伺服器認得的自己的身分，簽章訊息要用。
    entity: String,
    seen: RefCell<SeenState>,
}

pub struct VaultInfo {
    pub id: String,
    pub meta: VaultMeta,
    pub key: SymmetricKey,
}

pub struct ItemInfo {
    pub id: String,
    pub version: u64,
    pub item: Item,
    /// 這個版本簽章訊息的雜湊，下一版的 `prev_hash`。
    pub hash: [u8; 32],
}

impl Session {
    pub fn open(address: &str, mount: &str, socket: &Path, state: SeenState) -> Result<Self> {
        let client = Client::new(socket.to_path_buf());
        let key = if client.is_running() { client.get(AGENT_KEY)? } else { None };
        let key = key.context("locked: run `osv unlock` first")?;
        let keys = AccountKeys::from_bundle(&key).context("agent holds invalid keys; run `osv lock` then `osv unlock`")?;
        let token = crate::token::current(socket)?.map(|(t, _)| t).context("not logged in to OpenBao: run `osv login` (or set OSV_TOKEN)")?;
        Self::with(Api::new(address, mount, token.to_string()), keys, state)
    }

    /// 取得並驗證自己的 Account（簽章、版本不得倒退），同時得知自己的 entity id。
    #[doc(hidden)]
    pub fn with(api: Api, keys: AccountKeys, mut state: SeenState) -> Result<Self> {
        let stored = api.get_account()?.context("no Account on the server; run `osv register`")?;
        account::verify(&stored.envelope, stored.version, &keys.verifying_key())?;
        let hash = sign::sha256(&account::message(&stored.envelope, stored.version)?);
        state.observe_account(stored.version, &hash)?;
        Ok(Self { api, keys, entity: stored.entity_id, seen: RefCell::new(state) })
    }

    pub fn entity_id(&self) -> &str {
        &self.entity
    }

    pub fn api(&self) -> &Api {
        &self.api
    }

    /// 把 Seen-state 寫回磁碟。讀取過程中發現的異常會讓指令在這之前就失敗，所以不會把可疑的狀態寫進去。
    pub fn save_state(&self) -> Result<()> {
        self.seen.borrow_mut().save()
    }

    // ---- Vault ----

    fn open_vault(&self, id: &str) -> Result<Option<VaultInfo>> {
        let Some(r) = self.api.get_vault(id)? else { return Ok(None) };
        let (key, meta, hash) = vault::open(&self.keys, &self.entity, id, &r)?;
        self.seen.borrow_mut().observe_vault(id, r.version, &hash)?;
        Ok(Some(VaultInfo { id: id.into(), meta, key }))
    }

    pub fn vaults(&self) -> Result<Vec<VaultInfo>> {
        let listed = self.api.list_vaults()?;
        let mut out = vec![];
        for id in &listed {
            if let Some(v) = self.open_vault(id)? {
                out.push(v);
            }
        }
        // 見過的 Vault 不會憑空消失（目前沒有刪除 Vault 的指令）：消失代表被藏起來，或被管理者刪除。
        let missing: Vec<String> = self.seen.borrow().known_vaults().into_iter().filter(|k| !listed.contains(k)).collect();
        if !missing.is_empty() {
            bail!("vault(s) you have used before are missing from the server: {}. They may have been hidden or deleted. If that was intended, run `osv state reset`.", missing.join(", "));
        }
        out.sort_by_key(|v| v.meta.name.to_lowercase());
        Ok(out)
    }

    /// 依 ID 或名稱找 Vault。名稱先精確比對，再不分大小寫；有多個符合時要求改用 ID。
    pub fn resolve_vault(&self, reference: &str) -> Result<VaultInfo> {
        if vault::is_id(reference) && let Some(v) = self.open_vault(reference)? {
            return Ok(v);
        }
        let all = self.vaults()?;
        pick(all, reference, |v| &v.meta.name, |v| &v.id, "vault")
    }

    pub fn create_vault(&self, name: &str) -> Result<String> {
        vault::check_name(name)?;
        if self.vaults()?.iter().any(|v| v.meta.name == name.trim()) {
            bail!("a vault named {:?} already exists", name.trim());
        }
        let id = vault::new_id()?;
        let signed = vault::create(&self.keys, &self.entity, &id, name)?;
        self.api.create_vault(&id, &signed)?;
        self.seen.borrow_mut().observe_vault(&id, 1, &sign::sha256(&signed.message(&id)))?;
        Ok(id)
    }

    // ---- Item ----

    /// 驗證伺服器回傳的版本（簽章、簽署者、版本號、刪除旗標都在簽章內），記入 Seen-state 後才解密。
    /// 回傳 (簽章訊息的雜湊, Item)；刪除標記沒有內容。
    fn verify_item(&self, v: &VaultInfo, id: &str, rec: &ItemRecord, latest: bool) -> Result<([u8; 32], Option<Item>)> {
        let bad = |what: &str| anyhow::anyhow!("item {id} version {}: {what}", rec.version);
        let prev: [u8; 32] = rec.prev_hash.as_slice().try_into().map_err(|_| bad("malformed prev_hash"))?;
        let msg = sign::item_message(&v.id, id, rec.version, &prev, &rec.envelope, rec.deleted, &rec.signer);
        self.keys.verifying_key().verify(&msg, &rec.signature).map_err(|_| bad("invalid signature; the server may have forged or altered it"))?;
        if rec.signer != self.entity {
            return Err(bad("signed under a different identity"));
        }
        let hash = sign::record_hash(&msg);
        self.seen.borrow_mut().observe_item(&v.id, id, rec.version, &hash, rec.deleted, latest)?;
        if rec.deleted {
            return Ok((hash, None));
        }
        let item = item::open(&v.key, &v.id, id, rec.version, &rec.envelope)?;
        Ok((hash, Some(item)))
    }

    fn decode_latest(&self, v: &VaultInfo, id: &str, rec: &ItemRecord) -> Result<ItemInfo> {
        let (hash, item) = self.verify_item(v, id, rec, true)?;
        let item = item.with_context(|| format!("item {id} is deleted"))?;
        Ok(ItemInfo { id: id.into(), version: rec.version, item, hash })
    }

    pub fn items(&self, v: &VaultInfo) -> Result<Vec<ItemInfo>> {
        let listed = self.api.list_items(&v.id)?;
        let mut out = vec![];
        for s in &listed {
            if let Some(rec) = self.api.get_item(&v.id, &s.id, None)? {
                out.push(self.decode_latest(v, &s.id, &rec)?);
            }
        }
        // 見過、卻不在清單裡的 Item：要嘛被別的裝置合法刪除（那會有一個簽章過的刪除標記），要嘛被伺服器藏起來。
        let known = self.seen.borrow().known_live_items(&v.id);
        for (id, seen_version) in known {
            if listed.iter().any(|s| s.id == id) {
                continue;
            }
            self.confirm_deleted(v, &id, seen_version)?;
        }
        out.sort_by_key(|i| i.item.title.to_lowercase());
        Ok(out)
    }

    /// 從見過的版本往後找，確認這個 Item 確實被簽章過的刪除標記結束。找不到就報告被隱藏。
    fn confirm_deleted(&self, v: &VaultInfo, id: &str, seen_version: u64) -> Result<()> {
        let mut n = seen_version + 1;
        loop {
            let Some(rec) = self.api.get_item(&v.id, id, Some(n))? else { break };
            let (_, item) = self.verify_item(v, id, &rec, false)?;
            if item.is_none() {
                return Ok(()); // 簽章有效的刪除標記，已記入 Seen-state
            }
            n += 1;
        }
        bail!("item {id}, which you have seen before, is missing from the server and no signed deletion was found. It may have been hidden. If that was intended, run `osv state reset --vault {}`.", v.id)
    }

    pub fn resolve_item(&self, v: &VaultInfo, reference: &str) -> Result<ItemInfo> {
        if vault::is_id(reference) && let Some(rec) = self.api.get_item(&v.id, reference, None)? {
            return self.decode_latest(v, reference, &rec);
        }
        pick(self.items(v)?, reference, |i| &i.item.title, |i| &i.id, "item")
    }

    /// 讀取指定版本（含歷史）。
    pub fn item_version(&self, v: &VaultInfo, id: &str, version: u64) -> Result<Option<ItemInfo>> {
        let Some(rec) = self.api.get_item(&v.id, id, Some(version))? else { return Ok(None) };
        let (hash, item) = self.verify_item(v, id, &rec, false)?;
        Ok(item.map(|item| ItemInfo { id: id.into(), version: rec.version, item, hash }))
    }

    /// 走訪 Vault 內每個 Item 的每個版本，驗證簽章與雜湊鏈。回傳 (Item 數, 版本數)。
    pub fn verify_vault(&self, v: &VaultInfo) -> Result<(usize, usize)> {
        let ids = self.api.list_items(&v.id)?;
        let mut versions = 0;
        for s in &ids {
            let mut prev = NO_PREV;
            for n in 1.. {
                let Some(rec) = self.api.get_item(&v.id, &s.id, Some(n))? else {
                    if n == 1 { bail!("item {} has no versions", s.id) }
                    break;
                };
                let hash = self.verify_item(v, &s.id, &rec, false)?.0;
                if rec.prev_hash != prev {
                    bail!("item {} version {n}: the hash chain is broken", s.id);
                }
                prev = hash;
                versions += 1;
            }
        }
        // 最新版本也要符合高水位（會偵測回滾）
        self.items(v)?;
        Ok((ids.len(), versions))
    }

    pub fn create_item(&self, v: &VaultInfo, item: &Item) -> Result<String> {
        let id = vault::new_id()?;
        let env = item::seal(&v.key, &v.id, &id, 1, item)?;
        let msg = sign::item_message(&v.id, &id, 1, &NO_PREV, &env, false, &self.entity);
        self.api.put_item(&v.id, &id, &env, None, &NO_PREV, &self.keys.signing.sign(&msg))?;
        self.seen.borrow_mut().observe_item(&v.id, &id, 1, &sign::record_hash(&msg), false, true)?;
        Ok(id)
    }

    /// 以 `base`（讀到的版本）為基準寫入 `edited`。若有人先寫入，取回最新版並做三方合併：
    /// 修改的欄位不重疊就自動合併後重試，否則回報衝突的欄位，不覆蓋對方的修改。
    pub fn update_item(&self, v: &VaultInfo, id: &str, base: &ItemInfo, edited: Item) -> Result<u64> {
        let (mut base_item, mut expected, mut prev, mut edited) = (base.item.clone(), base.version, base.hash, edited);
        for _ in 0..MAX_RETRIES {
            let env = item::seal(&v.key, &v.id, id, expected + 1, &edited)?;
            let msg = sign::item_message(&v.id, id, expected + 1, &prev, &env, false, &self.entity);
            match self.api.put_item(&v.id, id, &env, Some(expected), &prev, &self.keys.signing.sign(&msg)) {
                Ok(n) => {
                    self.seen.borrow_mut().observe_item(&v.id, id, n, &sign::record_hash(&msg), false, true)?;
                    return Ok(n);
                }
                Err(e) if is_conflict(&e) => {
                    let latest = self.api.get_item(&v.id, id, None)?.context("the item was deleted by someone else")?;
                    let theirs = self.decode_latest(v, id, &latest)?;
                    match item::merge(&base_item, &edited, &theirs.item) {
                        Merge::Merged(m) => {
                            (base_item, expected, prev, edited) = (theirs.item, theirs.version, theirs.hash, m);
                        }
                        Merge::Conflict(c) => bail!(
                            "conflict: the item was changed elsewhere (now version {}), and both sides changed: {}. Nothing was written; re-read it and apply your change again.",
                            latest.version,
                            c.join(", ")
                        ),
                    }
                }
                Err(e) => return Err(e),
            }
        }
        bail!("could not save: the item keeps changing elsewhere")
    }

    pub fn delete_item(&self, v: &VaultInfo, info: &ItemInfo) -> Result<()> {
        let version = info.version + 1;
        let msg = sign::item_message(&v.id, &info.id, version, &info.hash, &[], true, &self.entity);
        self.api.delete_item(&v.id, &info.id, info.version, &info.hash, &self.keys.signing.sign(&msg))?;
        self.seen.borrow_mut().observe_item(&v.id, &info.id, version, &sign::record_hash(&msg), true, true)?;
        Ok(())
    }
}

/// 以名稱（精確、其次不分大小寫）或 ID 從清單中選出唯一一項。
fn pick<T>(all: Vec<T>, reference: &str, name: impl Fn(&T) -> &str, id: impl Fn(&T) -> &str, what: &str) -> Result<T> {
    let mut idx: Vec<usize> = (0..all.len()).filter(|&i| id(&all[i]) == reference).collect();
    if idx.is_empty() { idx = (0..all.len()).filter(|&i| name(&all[i]) == reference).collect(); }
    if idx.is_empty() { idx = (0..all.len()).filter(|&i| name(&all[i]).eq_ignore_ascii_case(reference)).collect(); }
    match idx.len() {
        0 => bail!("no {what} named or with id {reference:?}"),
        1 => Ok(all.into_iter().nth(idx[0]).unwrap()),
        _ => bail!(
            "{} {what}s match {reference:?}; use an id instead:\n{}",
            idx.len(),
            idx.iter().map(|&i| format!("  {}  {}", id(&all[i]), name(&all[i]))).collect::<Vec<_>>().join("\n")
        ),
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Err(e) = self.seen.get_mut().save() {
            eprintln!("warning: could not save the local seen-state: {e:#}");
        }
    }
}
