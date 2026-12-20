//! 已解鎖的工作階段：把 API、agent 中的私鑰，以及 Vault 與 Item 的加解密串起來。

use crate::{
    agent::client::Client,
    api::{Api, is_conflict},
    item::{self, Item, Merge},
    vault::{self, VaultMeta},
};
use anyhow::{Context, Result, bail};
use crypto::{SymmetricKey, wrap::PrivateKey};
use data_encoding::BASE64;
use std::path::Path;

pub const AGENT_KEY: &str = "account.private-key";
const MAX_RETRIES: usize = 3;

pub struct Session {
    api: Api,
    private: PrivateKey,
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
}

impl Session {
    pub fn open(address: &str, mount: &str, socket: &Path) -> Result<Self> {
        let client = Client::new(socket.to_path_buf());
        let key = if client.is_running() { client.get(AGENT_KEY)? } else { None };
        let key = key.context("locked: run `osv unlock` first")?;
        let private = PrivateKey::from_bytes(&key).context("agent holds an invalid key; run `osv lock` then `osv unlock`")?;
        let token = crate::token::current(socket)?.map(|(t, _)| t).context("not logged in to OpenBao: run `osv login` (or set OSV_TOKEN)")?;
        Ok(Self { api: Api::new(address, mount, token.to_string()), private })
    }

    #[doc(hidden)]
    pub fn with(api: Api, private: PrivateKey) -> Self {
        Self { api, private }
    }

    pub fn api(&self) -> &Api {
        &self.api
    }

    // ---- Vault ----

    fn open_vault(&self, id: &str) -> Result<Option<VaultInfo>> {
        let Some(r) = self.api.get_vault(id)? else { return Ok(None) };
        let (key, meta) = vault::open(&self.private, id, &r.encrypted_metadata, &r.wrapped_vault_key)?;
        Ok(Some(VaultInfo { id: id.into(), meta, key }))
    }

    pub fn vaults(&self) -> Result<Vec<VaultInfo>> {
        let mut out = vec![];
        for id in self.api.list_vaults()? {
            if let Some(v) = self.open_vault(&id)? {
                out.push(v);
            }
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
        let (meta, key) = vault::create(&self.private.public_key(), &id, name)?;
        self.api.create_vault(&id, &meta, &key)?;
        Ok(id)
    }

    // ---- Item ----

    fn decode_item(&self, v: &VaultInfo, id: &str, version: u64, envelope: &str) -> Result<Item> {
        let raw = BASE64.decode(envelope.as_bytes()).context("corrupt envelope")?;
        item::open(&v.key, &v.id, id, version, &raw)
    }

    pub fn items(&self, v: &VaultInfo) -> Result<Vec<ItemInfo>> {
        let mut out = vec![];
        for s in self.api.list_items(&v.id)? {
            if let Some(rec) = self.api.get_item(&v.id, &s.id, None)? {
                let item = self.decode_item(v, &s.id, rec.version, &rec.envelope)?;
                out.push(ItemInfo { id: s.id, version: rec.version, item });
            }
        }
        out.sort_by_key(|i| i.item.title.to_lowercase());
        Ok(out)
    }

    pub fn resolve_item(&self, v: &VaultInfo, reference: &str) -> Result<ItemInfo> {
        if vault::is_id(reference) && let Some(rec) = self.api.get_item(&v.id, reference, None)? {
            let item = self.decode_item(v, reference, rec.version, &rec.envelope)?;
            return Ok(ItemInfo { id: reference.into(), version: rec.version, item });
        }
        pick(self.items(v)?, reference, |i| &i.item.title, |i| &i.id, "item")
    }

    /// 讀取指定版本（含歷史）。
    pub fn item_version(&self, v: &VaultInfo, id: &str, version: u64) -> Result<Option<ItemInfo>> {
        let Some(rec) = self.api.get_item(&v.id, id, Some(version))? else { return Ok(None) };
        if rec.deleted {
            return Ok(None);
        }
        let item = self.decode_item(v, id, rec.version, &rec.envelope)?;
        Ok(Some(ItemInfo { id: id.into(), version: rec.version, item }))
    }

    pub fn create_item(&self, v: &VaultInfo, item: &Item) -> Result<String> {
        let id = vault::new_id()?;
        let env = item::seal(&v.key, &v.id, &id, 1, item)?;
        self.api.put_item(&v.id, &id, &BASE64.encode(&env), None)?;
        Ok(id)
    }

    /// 以 `base`（讀到的版本）為基準寫入 `edited`。若有人先寫入，取回最新版並做三方合併：
    /// 修改的欄位不重疊就自動合併後重試，否則回報衝突的欄位，不覆蓋對方的修改。
    pub fn update_item(&self, v: &VaultInfo, id: &str, base: &ItemInfo, edited: Item) -> Result<u64> {
        let (mut base_item, mut expected, mut edited) = (base.item.clone(), base.version, edited);
        for _ in 0..MAX_RETRIES {
            let env = item::seal(&v.key, &v.id, id, expected + 1, &edited)?;
            match self.api.put_item(&v.id, id, &BASE64.encode(&env), Some(expected)) {
                Ok(n) => return Ok(n),
                Err(e) if is_conflict(&e) => {
                    let latest = self.api.get_item(&v.id, id, None)?.context("the item was deleted by someone else")?;
                    let theirs = self.decode_item(v, id, latest.version, &latest.envelope)?;
                    match item::merge(&base_item, &edited, &theirs) {
                        Merge::Merged(m) => {
                            (base_item, expected, edited) = (theirs, latest.version, m);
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
        self.api.delete_item(&v.id, &info.id, info.version)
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
