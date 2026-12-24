//! 已解鎖的工作階段：把 API、agent 中的私鑰，以及 Vault 與 Item 的加解密串起來。

use crate::{
    account,
    agent::client::Client,
    api::{Api, ItemRecord, ItemWrite, is_conflict},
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
    /// 目前的 Vault Key：新寫入的內容用它加密。
    pub key: SymmetricKey,
    /// 輪替前的 Vault Key（新到舊），讀歷史版本用。
    pub older: Vec<SymmetricKey>,
    /// 輪替尚未搬移到這個 Vault。
    pub needs_rotation: bool,
    pub version: u64,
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

    /// 自己的 Share Code：entity ID 與目前的兩把公鑰。交給 owner 讓對方邀請自己。
    pub fn share_code(&self) -> Result<crypto::identity::ShareCode> {
        Ok(crypto::identity::ShareCode::new(&self.entity, &self.keys.public_key(), &self.keys.verifying_key())?)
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
        let o = vault::open(&self.keys, &self.entity, id, &r)?;
        // 輪替前簽的紀錄只在輪替進行中被接受；完成後，洩漏的舊簽章金鑰不能再被用來偽造 Vault。
        if o.generation != 0 && !self.keys.rotation_pending() {
            bail!("vault {id}: signed with a retired key");
        }
        self.seen.borrow_mut().observe_vault(id, o.version, &o.hash)?;
        Ok(Some(VaultInfo { id: id.into(), meta: o.meta, key: o.key, older: o.older, needs_rotation: o.needs_rotation, version: o.version }))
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
    /// `latest`：這是「最新版本」。`strict`：簽章必須出自目前的金鑰（輪替完成後，最新版本與刪除標記都要求如此）。
    /// 回傳 (簽章訊息的雜湊, Item, 簽章金鑰世代)；刪除標記沒有內容。
    fn verify_item(&self, v: &VaultInfo, id: &str, rec: &ItemRecord, latest: bool, strict: bool) -> Result<([u8; 32], Option<Item>, usize)> {
        let bad = |what: &str| anyhow::anyhow!("item {id} version {}: {what}", rec.version);
        let prev: [u8; 32] = rec.prev_hash.as_slice().try_into().map_err(|_| bad("malformed prev_hash"))?;
        let msg = sign::item_message(&sign::ItemRecord {
            vault_id: &v.id,
            item_id: id,
            version: rec.version,
            vault_version: rec.vault_version,
            prev_hash: &prev,
            envelope: &rec.envelope,
            deleted: rec.deleted,
            signer: &rec.signer,
        });
        let generation = std::iter::once(self.keys.verifying_key())
            .chain(self.keys.history.iter().map(|h| h.verifying.clone()))
            .position(|k| k.verify(&msg, &rec.signature).is_ok())
            .ok_or_else(|| bad("invalid signature; the server may have forged or altered it"))?;
        if strict && generation != 0 {
            return Err(bad("signed with a retired key; after a key rotation the latest version must be signed by the current key"));
        }
        if rec.signer != self.entity {
            return Err(bad("signed under a different identity"));
        }
        let hash = sign::record_hash(&msg);
        self.seen.borrow_mut().observe_item(&v.id, id, rec.version, &hash, rec.deleted, latest)?;
        if rec.deleted {
            return Ok((hash, None, generation));
        }
        let item = self.open_envelope(v, id, rec.version, &rec.envelope)?.0;
        Ok((hash, Some(item), generation))
    }

    /// 依序用目前與歷史的 Vault Key 解密。回傳 (Item, 是否用了舊 Vault Key)。
    fn open_envelope(&self, v: &VaultInfo, id: &str, version: u64, env: &[u8]) -> Result<(Item, bool)> {
        let mut last = None;
        for (i, k) in std::iter::once(&v.key).chain(v.older.iter()).enumerate() {
            match item::open(k, &v.id, id, version, env) {
                Ok(it) => return Ok((it, i != 0)),
                Err(e) => last = Some(e),
            }
        }
        Err(last.expect("at least the current key was tried"))
    }

    /// 輪替完成後，最新版本與刪除標記必須由目前的金鑰簽署。
    fn strict(&self) -> bool {
        !self.keys.rotation_pending()
    }

    fn decode_latest(&self, v: &VaultInfo, id: &str, rec: &ItemRecord) -> Result<ItemInfo> {
        let (hash, item, _) = self.verify_item(v, id, rec, true, self.strict())?;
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
            let (_, item, _) = self.verify_item(v, id, &rec, false, self.strict())?;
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
        let (hash, item, _) = self.verify_item(v, id, &rec, false, false)?;
        Ok(item.map(|item| ItemInfo { id: id.into(), version: rec.version, item, hash }))
    }

    /// 走訪 Vault 內每個 Item 的每個版本，驗證簽章與雜湊鏈。回傳 (Item 數, 版本數)。
    pub fn verify_vault(&self, v: &VaultInfo) -> Result<(usize, usize)> {
        let ids = self.api.list_items(&v.id)?;
        let mut versions = 0;
        for s in &ids {
            let mut prev = NO_PREV;
            let mut oldest_seen = usize::MAX;
            for n in 1.. {
                let Some(rec) = self.api.get_item(&v.id, &s.id, Some(n))? else {
                    if n == 1 { bail!("item {} has no versions", s.id) }
                    break;
                };
                let (hash, _, generation) = self.verify_item(v, &s.id, &rec, false, false)?;
                if rec.prev_hash != prev {
                    bail!("item {} version {n}: the hash chain is broken", s.id);
                }
                // 簽章世代只能往新的方向走：輪替之後不能再出現舊金鑰簽的版本
                if oldest_seen != usize::MAX && generation > oldest_seen {
                    bail!("item {} version {n}: signed with an older key than the version before it", s.id);
                }
                oldest_seen = generation;
                prev = hash;
                versions += 1;
            }
        }
        // 最新版本也要符合高水位（會偵測回滾）
        self.items(v)?;
        Ok((ids.len(), versions))
    }

    /// 我們自己寫入的版本的簽章訊息，`vault_version` 為目前看到的 Vault 紀錄版本。
    fn item_msg(&self, v: &VaultInfo, item_id: &str, version: u64, prev: &[u8; 32], envelope: &[u8], deleted: bool) -> Vec<u8> {
        sign::item_message(&sign::ItemRecord {
            vault_id: &v.id,
            item_id,
            version,
            vault_version: v.version,
            prev_hash: prev,
            envelope,
            deleted,
            signer: &self.entity,
        })
    }

    pub fn create_item(&self, v: &VaultInfo, item: &Item) -> Result<String> {
        let id = vault::new_id()?;
        let env = item::seal(&v.key, &v.id, &id, 1, item)?;
        let msg = self.item_msg(v, &id, 1, &NO_PREV, &env, false);
        self.api.put_item(&v.id, &id, &ItemWrite { envelope: &env, expected_version: None, vault_version: v.version, prev_hash: &NO_PREV, signature: &self.keys.signing.sign(&msg) })?;
        self.seen.borrow_mut().observe_item(&v.id, &id, 1, &sign::record_hash(&msg), false, true)?;
        Ok(id)
    }

    /// 以 `base`（讀到的版本）為基準寫入 `edited`。若有人先寫入，取回最新版並做三方合併：
    /// 修改的欄位不重疊就自動合併後重試，否則回報衝突的欄位，不覆蓋對方的修改。
    pub fn update_item(&self, v: &VaultInfo, id: &str, base: &ItemInfo, edited: Item) -> Result<u64> {
        let (mut base_item, mut expected, mut prev, mut edited) = (base.item.clone(), base.version, base.hash, edited);
        for _ in 0..MAX_RETRIES {
            let env = item::seal(&v.key, &v.id, id, expected + 1, &edited)?;
            let msg = self.item_msg(v, id, expected + 1, &prev, &env, false);
            match self.api.put_item(&v.id, id, &ItemWrite { envelope: &env, expected_version: Some(expected), vault_version: v.version, prev_hash: &prev, signature: &self.keys.signing.sign(&msg) }) {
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

    /// 金鑰輪替的搬移步驟：把每個 Vault 換成新的 Vault Key，並把存活 Item 的最新版本用它重新加密成新版本。
    /// 可以重複執行（中斷後續做）：已經在目前金鑰底下的 Vault 與 Item 會被略過。
    /// 回傳 (搬移的 Vault 數, 重新加密的 Item 數)。
    pub fn rotate_all(&self) -> Result<(usize, usize)> {
        if !self.keys.rotation_pending() {
            return Ok((0, 0));
        }
        let (mut vaults, mut items) = (0, 0);
        for id in self.api.list_vaults()? {
            let rec = self.api.get_vault(&id)?.with_context(|| format!("vault {id} disappeared during rotation"))?;
            let opened = vault::open(&self.keys, &self.entity, &id, &rec)?;
            if opened.needs_rotation {
                let next = vault::rotate(&self.keys, &self.entity, &id, &opened)?;
                self.api.update_vault(&id, &next)?;
                self.seen.borrow_mut().observe_vault(&id, next.version, &sign::sha256(&next.message(&id)))?;
                vaults += 1;
            }
            let v = self.open_vault(&id)?.with_context(|| format!("vault {id} disappeared during rotation"))?;
            for s in self.api.list_items(&v.id)? {
                let Some(rec) = self.api.get_item(&v.id, &s.id, None)? else { continue };
                let (hash, item, _) = self.verify_item(&v, &s.id, &rec, true, false)?;
                let Some(item) = item else { continue };
                // 已經在目前的 Vault Key 底下就不必動
                if item::open(&v.key, &v.id, &s.id, rec.version, &rec.envelope).is_ok() {
                    continue;
                }
                let env = item::seal(&v.key, &v.id, &s.id, rec.version + 1, &item)?;
                let msg = self.item_msg(&v, &s.id, rec.version + 1, &hash, &env, false);
                let n = self.api.put_item(&v.id, &s.id, &ItemWrite { envelope: &env, expected_version: Some(rec.version), vault_version: v.version, prev_hash: &hash, signature: &self.keys.signing.sign(&msg) })?;
                self.seen.borrow_mut().observe_item(&v.id, &s.id, n, &sign::record_hash(&msg), false, true)?;
                items += 1;
            }
        }
        Ok((vaults, items))
    }

    pub fn delete_item(&self, v: &VaultInfo, info: &ItemInfo) -> Result<()> {
        let version = info.version + 1;
        let msg = self.item_msg(v, &info.id, version, &info.hash, &[], true);
        self.api.delete_item(&v.id, &info.id, info.version, v.version, &info.hash, &self.keys.signing.sign(&msg))?;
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
