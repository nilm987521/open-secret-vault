//! 已解鎖的工作階段：把 API、agent 中的私鑰，以及 Vault 與 Item 的加解密串起來。

use crate::{
    account,
    agent::client::Client,
    api::{Api, ItemRecord, ItemWrite, is_conflict},
    item::{self, Item, Merge},
    keys::AccountKeys,
    seen::{PinStatus, SeenState},
    vault::{self, SignedVault, VaultMeta},
};
use anyhow::{Context, Result, bail};
use crypto::{SymmetricKey, identity::{self, ShareCode}, sign};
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
    /// 我在這個 Vault 的角色。
    pub role: String,
    /// 驗證過的 Vault 紀錄：成員名單、被移除者與旗標。
    pub record: SignedVault,
}

impl VaultInfo {
    pub fn owner(&self) -> &str {
        &self.record.signer
    }
    pub fn is_owner(&self) -> bool {
        self.role == vault::ROLE_OWNER
    }
    pub fn can_write(&self) -> bool {
        self.role != vault::ROLE_READER
    }
}

/// 一個還沒被接受的邀請：別人擁有、把我加進名單的 Vault。接受之前不解密、不顯示內容。
#[derive(Debug, Clone)]
pub struct Invitation {
    pub vault_id: String,
    pub owner: String,
    pub owner_public_key: [u8; 32],
    pub owner_signing_public_key: [u8; 32],
    pub role: String,
    pub version: u64,
    /// 這個 owner 之前核對過，但公鑰變了：之前釘選的那一組。
    pub previously_pinned: Option<crate::seen::Pin>,
}

impl Invitation {
    pub fn fingerprint(&self) -> [u8; identity::FINGERPRINT_LEN] {
        identity::fingerprint(&self.owner_public_key, &self.owner_signing_public_key)
    }
}

/// 成員名單的一列。
#[derive(Debug, Clone)]
pub struct MemberView {
    pub entity: String,
    pub role: String,
    pub fingerprint: [u8; identity::FINGERPRINT_LEN],
    pub is_me: bool,
}

enum Fetched {
    Missing,
    Pending(Box<Invitation>),
    Open(Box<VaultInfo>),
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

    fn array32(v: &[u8], what: &str) -> Result<[u8; 32]> {
        v.try_into().map_err(|_| anyhow::anyhow!("malformed {what} from server"))
    }

    /// 取回一個 Vault。別人擁有、而且 owner 的公鑰還沒被我核對釘選的，只回傳邀請，不解密。
    fn fetch_vault(&self, id: &str) -> Result<Fetched> {
        let Some(r) = self.api.get_vault(id)? else { return Ok(Fetched::Missing) };
        let owner = r.owner(id)?;
        let mut pin = PinStatus::Matches;
        let mut previously = None;
        if owner.entity != self.entity {
            let (pk, spk) = (Self::array32(&owner.public_key, "owner key")?, Self::array32(&owner.signing_public_key, "owner key")?);
            pin = self.seen.borrow().pin_status(&owner.entity, &pk, &spk);
            if pin != PinStatus::Matches {
                // 邀請也要先確認是這把 owner 金鑰簽的，否則只是伺服器亂塞的資料。
                crypto::sign::VerifyingKey::from_bytes(&spk)
                    .and_then(|vk| vk.verify(&r.message(id), &r.signature))
                    .map_err(|_| anyhow::anyhow!("vault {id}: invalid signature; the server returned a vault that its claimed owner did not sign"))?;
                if let PinStatus::Changed(p) = &pin {
                    previously = Some(p.clone());
                }
                let me = r.member(&self.entity).ok_or_else(|| anyhow::anyhow!("vault {id}: you are not a member"))?;
                return Ok(Fetched::Pending(Box::new(Invitation {
                    vault_id: id.into(),
                    owner: owner.entity.clone(),
                    owner_public_key: pk,
                    owner_signing_public_key: spk,
                    role: me.role.clone(),
                    version: r.version,
                    previously_pinned: previously,
                })));
            }
        }
        let o = vault::open(&self.keys, &self.entity, id, &r, &pin)?;
        // 輪替前簽的紀錄只在輪替進行中被接受；完成後，洩漏的舊簽章金鑰不能再被用來偽造 Vault。
        if o.generation != 0 && !self.keys.rotation_pending() {
            bail!("vault {id}: signed with a retired key");
        }
        self.seen.borrow_mut().observe_vault(id, o.version, &o.hash)?;
        let role = r.member(&self.entity).map(|m| m.role.clone()).unwrap_or_default();
        Ok(Fetched::Open(Box::new(VaultInfo { id: id.into(), meta: o.meta, key: o.key, older: o.older, needs_rotation: o.needs_rotation, version: o.version, role, record: r })))
    }

    fn open_vault(&self, id: &str) -> Result<Option<VaultInfo>> {
        match self.fetch_vault(id)? {
            Fetched::Missing => Ok(None),
            Fetched::Open(v) => Ok(Some(*v)),
            Fetched::Pending(_) => bail!("vault {id} is an invitation you have not accepted yet; run `osv invitations`"),
        }
    }

    /// 我能用的 Vault，以及還沒接受的邀請。
    pub fn scan(&self) -> Result<(Vec<VaultInfo>, Vec<Invitation>)> {
        let listed = self.api.list_vaults()?;
        let (mut out, mut pending) = (vec![], vec![]);
        for id in &listed {
            match self.fetch_vault(id)? {
                Fetched::Missing => {}
                Fetched::Open(v) => out.push(*v),
                Fetched::Pending(i) => pending.push(*i),
            }
        }
        // 見過的 Vault 不會憑空消失（目前沒有刪除 Vault 的指令）：消失代表被藏起來，或被管理者刪除。
        let missing: Vec<String> = self.seen.borrow().known_vaults().into_iter().filter(|k| !listed.contains(k)).collect();
        if !missing.is_empty() {
            bail!("vault(s) you have used before are missing from the server: {}. They may have been hidden or deleted, or the owner may have removed you from them. If that was intended, run `osv state reset`.", missing.join(", "));
        }
        out.sort_by_key(|v| v.meta.name.to_lowercase());
        pending.sort_by(|a, b| a.vault_id.cmp(&b.vault_id));
        Ok((out, pending))
    }

    pub fn vaults(&self) -> Result<Vec<VaultInfo>> {
        Ok(self.scan()?.0)
    }

    pub fn invitations(&self) -> Result<Vec<Invitation>> {
        Ok(self.scan()?.1)
    }

    /// 依 ID 或名稱找 Vault。名稱先精確比對，再不分大小寫；有多個符合時要求改用 ID。
    pub fn resolve_vault(&self, reference: &str) -> Result<VaultInfo> {
        if vault::is_id(reference) && let Some(v) = self.open_vault(reference)? {
            return Ok(v);
        }
        let all = self.vaults()?;
        pick(all, reference, |v| &v.meta.name, |v| &v.id, "vault")
    }

    /// 接受邀請。`typed_fingerprint` 是使用者從 owner 那裡（伺服器以外的管道）拿到、自己輸入的 Fingerprint：
    /// 必須與這份邀請裡 owner 公鑰算出的一致，才釘選 owner 並開始信任這個 Vault。
    pub fn accept_invitation(&self, vault_id: &str, typed_fingerprint: &str) -> Result<VaultInfo> {
        let inv = match self.fetch_vault(vault_id)? {
            Fetched::Pending(i) => *i,
            Fetched::Open(_) => bail!("you have already accepted vault {vault_id}"),
            Fetched::Missing => bail!("no invitation for vault {vault_id}"),
        };
        let typed = identity::parse_fingerprint(typed_fingerprint).context("that is not a fingerprint (expected 8 groups of 4 characters)")?;
        if typed != inv.fingerprint() {
            bail!("the fingerprint you entered does not match the owner of this vault. Do not accept: either it was mistyped, or the server is presenting a vault from someone other than the person you expect");
        }
        // 先在記憶體裡確認這個 Vault 真的解得開，才寫進本機的釘選。
        let rec = self.api.get_vault(vault_id)?.context("the vault disappeared")?;
        let me = rec.member(&self.entity).context("you are not a member")?;
        if me.public_key != self.keys.public_key().to_bytes() || me.signing_public_key != self.keys.verifying_key().to_bytes() {
            bail!("the owner invited a different key for you than the one you have now. Ask them to invite you again with your current Share Code (`osv account share-code`)");
        }
        vault::open(&self.keys, &self.entity, vault_id, &rec, &PinStatus::Matches)?;
        self.seen.borrow_mut().pin(&inv.owner, inv.owner_public_key, inv.owner_signing_public_key);
        let v = self.open_vault(vault_id)?.context("the vault disappeared")?;
        self.save_state()?;
        Ok(v)
    }

    /// 邀請成員（只有 owner）。`typed_fingerprint` 是使用者從對方那裡（伺服器以外的管道）拿到、自己輸入的 Fingerprint，
    /// 必須與 Share Code 裡的公鑰算出的一致。成功後釘選對方。
    pub fn add_member(&self, v: &VaultInfo, share_code: &str, typed_fingerprint: &str, role: &str) -> Result<u64> {
        if !v.is_owner() {
            bail!("only the owner of this vault can change its members");
        }
        let sc = ShareCode::parse(share_code).context("that is not a valid Share Code (was it copied completely?)")?;
        let typed = identity::parse_fingerprint(typed_fingerprint).context("that is not a fingerprint (expected 8 groups of 4 characters)")?;
        if typed != sc.fingerprint() {
            bail!("the fingerprint you entered does not match this Share Code. Nothing was changed. Either it was mistyped, or the Share Code did not come from the person you expect");
        }
        let rec = self.api.get_vault(&v.id)?.context("the vault disappeared")?;
        if rec.version != v.version {
            bail!("the vault changed on the server (version {}); run the command again", rec.version);
        }
        let next = vault::add_member(&self.keys, &self.entity, &v.id, &rec, &v.key, &sc, role)?;
        self.api.update_members(&v.id, &next)?;
        self.seen.borrow_mut().observe_vault(&v.id, next.version, &sign::sha256(&next.message(&v.id)))?;
        self.seen.borrow_mut().pin(&sc.entity, sc.public_key, sc.signing_public_key);
        self.save_state()?;
        Ok(next.version)
    }

    pub fn members(&self, v: &VaultInfo) -> Vec<MemberView> {
        let mut out: Vec<MemberView> = v.record.members.iter().filter_map(|m| {
            let (pk, spk) = (Self::array32(&m.public_key, "member key").ok()?, Self::array32(&m.signing_public_key, "member key").ok()?);
            Some(MemberView { entity: m.entity.clone(), role: m.role.clone(), fingerprint: identity::fingerprint(&pk, &spk), is_me: m.entity == self.entity })
        }).collect();
        out.sort_by_key(|m| (m.role != vault::ROLE_OWNER, m.entity.clone()));
        out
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
    /// 回傳 (簽章訊息的雜湊, Item, 簽章金鑰世代)；刪除標記沒有內容。別人簽的沒有「世代」（`None`）。
    fn verify_item(&self, v: &VaultInfo, id: &str, rec: &ItemRecord, latest: bool, strict: bool) -> Result<([u8; 32], Option<Item>, Option<usize>)> {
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
        if rec.vault_version > v.version {
            return Err(bad("claims to have been written under a newer vault version than the vault has"));
        }
        // 自己簽的：目前或歷史的金鑰。別人簽的：名單裡的公鑰（見 vault::signer_keys）。
        let generation = if rec.signer == self.entity {
            let g = std::iter::once(self.keys.verifying_key())
                .chain(self.keys.history.iter().map(|h| h.verifying.clone()))
                .position(|k| k.verify(&msg, &rec.signature).is_ok())
                .ok_or_else(|| bad("invalid signature; the server may have forged or altered it"))?;
            if strict && g != 0 {
                return Err(bad("signed with a retired key; after a key rotation the latest version must be signed by the current key"));
            }
            Some(g)
        } else {
            let keys = vault::signer_keys(&v.record, &rec.signer, rec.vault_version).map_err(|r| bad(&r.to_string()))?;
            if !keys.iter().any(|k| k.verify(&msg, &rec.signature).is_ok()) {
                return Err(bad("invalid signature; the server may have forged or altered it"));
            }
            None
        };
        let hash = sign::record_hash(&msg);
        if rec.deleted {
            self.seen.borrow_mut().observe_item(&v.id, id, rec.version, &hash, true, latest)?;
            return Ok((hash, None, generation));
        }
        let (item, used_old_key) = self.open_envelope(v, id, rec.version, &rec.envelope)?;
        // Vault Key 輪替完成之後，最新版本不會再用舊的 Vault Key：舊 Vault Key 只有被移除的成員仍然握有，
        // 用它加密、再謊報舊的 vault_version 的版本，正是輪替要擋住的偽造。
        if latest && used_old_key && !v.record.rotation_pending && !self.keys.rotation_pending() && !v.needs_rotation {
            return Err(bad("the latest version is encrypted with a retired vault key although the vault key was rotated; it may have been forged by a former member"));
        }
        // 全部檢查都過了才記入 Seen-state：被拒絕的偽造版本不會讓之後的真版本被誤認為回滾。
        self.seen.borrow_mut().observe_item(&v.id, id, rec.version, &hash, false, latest)?;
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
                // 世代只對自己簽的版本有意義：自己輪替前後的版本之間，別人也可能寫過。
                if let Some(generation) = generation {
                    if oldest_seen != usize::MAX && generation > oldest_seen {
                        bail!("item {} version {n}: signed with an older key than the version before it", s.id);
                    }
                    oldest_seen = generation;
                }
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

    fn require_writer(&self, v: &VaultInfo) -> Result<()> {
        if !v.can_write() {
            bail!("you have read-only access to this vault");
        }
        if self.needs_approval(v) {
            bail!("you rotated your keys and the owner ({}) has not approved the new ones for this vault yet, so what you write would not be accepted by the others. Send them your new Share Code (`osv account share-code`) and ask them to run `osv member rekey`", v.owner());
        }
        Ok(())
    }

    pub fn create_item(&self, v: &VaultInfo, item: &Item) -> Result<String> {
        self.require_writer(v)?;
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
        self.require_writer(v)?;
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
            // 別人擁有的 Vault 不由我搬移：owner 核對我的新指紋、執行 `osv member rekey` 之後才換成新金鑰。
            // 在那之前我用保留的舊私鑰繼續讀（見 `awaiting_approval`）。
            if rec.owner(&id)?.entity != self.entity {
                // owner 已經認可我的新金鑰、而我可以寫：把我自己寫的、最新版本還是舊簽章金鑰簽的 Item 重簽一次。
                // 輪替完成後，自己簽的最新版本必須出自目前的金鑰；owner 無法替我簽。
                if let Fetched::Open(v) = self.fetch_vault(&id)?
                    && v.can_write()
                    && !self.needs_approval(&v)
                {
                    items += self.resign_own_items(&v)?;
                }
                continue;
            }
            let opened = vault::open(&self.keys, &self.entity, &id, &rec, &PinStatus::Matches)?;
            if opened.needs_rotation {
                let next = vault::rotate(&self.keys, &self.entity, &id, &rec, &opened)?;
                self.api.update_members(&id, &next).context("moving a shared vault to your new keys failed. If one of its members rotated their own keys recently, approve them first with `osv member rekey`, then run `osv rotate --resume`")?;
                self.seen.borrow_mut().observe_vault(&id, next.version, &sign::sha256(&next.message(&id)))?;
                vaults += 1;
            }
            let v = self.open_vault(&id)?.with_context(|| format!("vault {id} disappeared during rotation"))?;
            items += self.reencrypt_items(&v)?;
        }
        Ok((vaults, items))
    }

    /// 把每個存活 Item 的最新版本重新加密到目前的 Vault Key（還在舊 Vault Key 底下的才動）。回傳搬移的 Item 數。
    fn reencrypt_items(&self, v: &VaultInfo) -> Result<usize> {
        let mut moved = 0;
        for s in self.api.list_items(&v.id)? {
            let Some(rec) = self.api.get_item(&v.id, &s.id, None)? else { continue };
            let (hash, item, _) = self.verify_item(v, &s.id, &rec, true, false)?;
            let Some(item) = item else { continue };
            if item::open(&v.key, &v.id, &s.id, rec.version, &rec.envelope).is_ok() {
                continue;
            }
            let env = item::seal(&v.key, &v.id, &s.id, rec.version + 1, &item)?;
            let msg = self.item_msg(v, &s.id, rec.version + 1, &hash, &env, false);
            let n = self.api.put_item(&v.id, &s.id, &ItemWrite { envelope: &env, expected_version: Some(rec.version), vault_version: v.version, prev_hash: &hash, signature: &self.keys.signing.sign(&msg) })?;
            self.seen.borrow_mut().observe_item(&v.id, &s.id, n, &sign::record_hash(&msg), false, true)?;
            moved += 1;
        }
        Ok(moved)
    }

    /// 我自己簽的最新版本若還是舊簽章金鑰簽的，就以相同內容存成新的一版（用目前的金鑰簽）。回傳重簽的 Item 數。
    fn resign_own_items(&self, v: &VaultInfo) -> Result<usize> {
        let mut n_resigned = 0;
        for s in self.api.list_items(&v.id)? {
            let Some(rec) = self.api.get_item(&v.id, &s.id, None)? else { continue };
            if rec.signer != self.entity {
                continue;
            }
            let (hash, item, generation) = self.verify_item(v, &s.id, &rec, true, false)?;
            let (Some(item), Some(g)) = (item, generation) else { continue };
            if g == 0 {
                continue;
            }
            let env = item::seal(&v.key, &v.id, &s.id, rec.version + 1, &item)?;
            let msg = self.item_msg(v, &s.id, rec.version + 1, &hash, &env, false);
            let n = self.api.put_item(&v.id, &s.id, &ItemWrite { envelope: &env, expected_version: Some(rec.version), vault_version: v.version, prev_hash: &hash, signature: &self.keys.signing.sign(&msg) })?;
            self.seen.borrow_mut().observe_item(&v.id, &s.id, n, &sign::record_hash(&msg), false, true)?;
            n_resigned += 1;
        }
        Ok(n_resigned)
    }

    /// 有沒有存活 Item 的最新版本還在舊的 Vault Key 底下（輪替做到一半）。
    fn has_unmoved_items(&self, v: &VaultInfo) -> Result<bool> {
        for s in self.api.list_items(&v.id)? {
            if let Some(rec) = self.api.get_item(&v.id, &s.id, None)?
                && !rec.deleted
                && item::open(&v.key, &v.id, &s.id, rec.version, &rec.envelope).is_err()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// 我輪替過帳號金鑰，但 owner 還沒重新認可的 Vault（別人擁有、名單裡我的公鑰不是我現在的）。
    /// 在 owner 執行 `osv member rekey` 之前，我只能用保留的舊私鑰讀，不能寫。
    pub fn awaiting_approval(&self) -> Result<Vec<VaultInfo>> {
        Ok(self.vaults()?.into_iter().filter(|v| self.needs_approval(v)).collect())
    }

    fn needs_approval(&self, v: &VaultInfo) -> bool {
        !v.is_owner() && v.record.member(&self.entity).is_some_and(|m| m.public_key != self.keys.public_key().to_bytes() || m.signing_public_key != self.keys.verifying_key().to_bytes())
    }

    /// 重新認可一位輪替過帳號金鑰的成員（只有 owner）。`typed_fingerprint` 是使用者從對方那裡
    /// （伺服器以外的管道）拿到、自己輸入的「新」Fingerprint。成功後把本機的釘選換成新的公鑰。
    pub fn rekey_member(&self, v: &VaultInfo, share_code: &str, typed_fingerprint: &str) -> Result<u64> {
        if !v.is_owner() {
            bail!("only the owner of this vault can change its members");
        }
        let sc = ShareCode::parse(share_code).context("that is not a valid Share Code (was it copied completely?)")?;
        let typed = identity::parse_fingerprint(typed_fingerprint).context("that is not a fingerprint (expected 8 groups of 4 characters)")?;
        if typed != sc.fingerprint() {
            bail!("the fingerprint you entered does not match this Share Code. Nothing was changed");
        }
        let rec = self.api.get_vault(&v.id)?.context("the vault disappeared")?;
        if rec.version != v.version {
            bail!("the vault changed on the server (version {}); run the command again", rec.version);
        }
        let next = vault::rekey_member(&self.keys, &self.entity, &v.id, &rec, &v.key, &sc)?;
        self.api.update_members(&v.id, &next)?;
        self.seen.borrow_mut().observe_vault(&v.id, next.version, &sign::sha256(&next.message(&v.id)))?;
        self.seen.borrow_mut().pin(&sc.entity, sc.public_key, sc.signing_public_key);
        self.save_state()?;
        Ok(next.version)
    }

    /// 本機釘選的某個 entity 的 Fingerprint（核對過的那一組）。
    pub fn pinned_fingerprint(&self, entity: &str) -> Option<[u8; identity::FINGERPRINT_LEN]> {
        self.seen.borrow().pinned(entity).map(|p| identity::fingerprint(&p.public_key, &p.signing_public_key))
    }

    /// 移除成員（只有 owner）。對方立刻讀不到這個 Vault，但他手上的 Vault Key 仍然有效，
    /// 所以名單帶著簽章過的 `rotation_pending`，提醒 owner 之後輪替 Vault Key。
    pub fn remove_member(&self, v: &VaultInfo, entity: &str) -> Result<u64> {
        if !v.is_owner() {
            bail!("only the owner of this vault can change its members");
        }
        let rec = self.api.get_vault(&v.id)?.context("the vault disappeared")?;
        if rec.version != v.version {
            bail!("the vault changed on the server (version {}); run the command again", rec.version);
        }
        let next = vault::remove_member(&self.keys, &self.entity, &v.id, &rec, entity)?;
        self.api.update_members(&v.id, &next)?;
        self.seen.borrow_mut().observe_vault(&v.id, next.version, &sign::sha256(&next.message(&v.id)))?;
        self.save_state()?;
        Ok(next.version)
    }

    /// 輪替單一 Vault 的 Vault Key（只有 owner）：換新的 Vault Key 並重新包裝給每位目前的成員，
    /// 把每個存活 Item 的最新版本用它重新加密，最後清除 `rotation_pending`。可以中斷後重跑：
    /// 若發現已經換過 Vault Key、但還有 Item 沒搬完，就接續搬移，不會再換一次。回傳搬移的 Item 數。
    pub fn rotate_vault_key(&self, v: &VaultInfo) -> Result<usize> {
        if !v.is_owner() {
            bail!("only the owner of this vault can rotate its key");
        }
        let resuming = self.has_unmoved_items(v)?;
        let v = if resuming {
            self.open_vault(&v.id)?.context("the vault disappeared")?
        } else {
            let rec = self.api.get_vault(&v.id)?.context("the vault disappeared")?;
            if rec.version != v.version {
                bail!("the vault changed on the server (version {}); run the command again", rec.version);
            }
            let opened = vault::open(&self.keys, &self.entity, &v.id, &rec, &PinStatus::Matches)?;
            let next = vault::rotate_key(&self.keys, &self.entity, &v.id, &rec, &opened)?;
            self.api.update_members(&v.id, &next)?;
            self.seen.borrow_mut().observe_vault(&v.id, next.version, &sign::sha256(&next.message(&v.id)))?;
            self.open_vault(&v.id)?.context("the vault disappeared")?
        };
        let moved = self.reencrypt_items(&v)?;
        let rec = self.api.get_vault(&v.id)?.context("the vault disappeared")?;
        if rec.rotation_pending {
            let done = vault::finish_key_rotation(&self.keys, &self.entity, &v.id, &rec)?;
            self.api.update_members(&v.id, &done)?;
            self.seen.borrow_mut().observe_vault(&v.id, done.version, &sign::sha256(&done.message(&v.id)))?;
        }
        self.save_state()?;
        Ok(moved)
    }

    pub fn delete_item(&self, v: &VaultInfo, info: &ItemInfo) -> Result<()> {
        self.require_writer(v)?;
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
