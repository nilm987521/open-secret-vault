//! 把 Secret Reference 解析成實際的值。同一次執行中重複使用已解密的 Vault 與 Item 清單。

use crate::{
    reference::Reference,
    session::{ItemInfo, Session, VaultInfo},
};
use anyhow::{Result, bail};
use std::collections::HashMap;
use zeroize::Zeroizing;

pub struct Resolver<'a> {
    session: &'a Session,
    vaults: Option<Vec<VaultInfo>>,
    items: HashMap<String, Vec<ItemInfo>>,
}

impl<'a> Resolver<'a> {
    pub fn new(session: &'a Session) -> Self {
        Self { session, vaults: None, items: HashMap::new() }
    }

    pub fn resolve(&mut self, r: &Reference) -> Result<Zeroizing<String>> {
        if self.vaults.is_none() {
            self.vaults = Some(self.session.vaults()?);
        }
        let vaults = self.vaults.as_ref().unwrap();
        let vi = pick_unique(vaults.iter().enumerate().map(|(i, v)| (i, v.id.as_str(), v.meta.name.as_str())), &r.vault, "vault")?;
        let vault = &vaults[vi];

        if !self.items.contains_key(&vault.id) {
            self.items.insert(vault.id.clone(), self.session.items(vault)?);
        }
        let items = &self.items[&vault.id];
        let ii = pick_unique(items.iter().enumerate().map(|(i, it)| (i, it.id.as_str(), it.item.title.as_str())), &r.item, "item")?;
        let f = items[ii].item.lookup(r.section.as_deref(), &r.field)?;
        Ok(Zeroizing::new(f.value.clone()))
    }
}

/// 以 ID、其次名稱（精確，再不分大小寫）選出唯一一項。
fn pick_unique<'x>(all: impl Iterator<Item = (usize, &'x str, &'x str)>, reference: &str, what: &str) -> Result<usize> {
    let all: Vec<_> = all.collect();
    for matcher in [
        (|(_, id, _): &(usize, &str, &str), r: &str| *id == r) as fn(&(usize, &str, &str), &str) -> bool,
        |(_, _, n), r| *n == r,
        |(_, _, n), r| n.eq_ignore_ascii_case(r),
    ] {
        let hits: Vec<_> = all.iter().filter(|x| matcher(x, reference)).collect();
        match hits.len() {
            0 => continue,
            1 => return Ok(hits[0].0),
            _ => bail!(
                "{} {what}s match {reference:?}; use an id instead:\n{}",
                hits.len(),
                hits.iter().map(|(_, id, n)| format!("  {id}  {n}")).collect::<Vec<_>>().join("\n")
            ),
        }
    }
    bail!("no {what} named or with id {reference:?}")
}
