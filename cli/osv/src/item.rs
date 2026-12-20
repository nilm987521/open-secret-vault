//! Item 的內容模型、加解密與三方合併。

use anyhow::{Result, bail};
use crypto::{SymmetricKey, aead};
use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: u32 = 1;
pub const KINDS: [&str; 3] = ["login", "api-credential", "secure-note"];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FieldType {
    Text,
    Concealed,
    Url,
    /// otpauth:// 設定值；第一版只儲存，不產生驗證碼。
    Otp,
}

impl std::str::FromStr for FieldType {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        Ok(match s {
            "text" => Self::Text,
            "concealed" => Self::Concealed,
            "url" => Self::Url,
            "otp" => Self::Otp,
            _ => bail!("unknown field type {s:?} (text, concealed, url, otp)"),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Field {
    pub label: String,
    #[serde(rename = "type")]
    pub kind: FieldType,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
}

impl Field {
    fn key(&self) -> (Option<&str>, &str) {
        (self.section.as_deref(), &self.label)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Item {
    pub schema_version: u32,
    pub title: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub fields: Vec<Field>,
}

impl Item {
    pub fn new(title: &str, kind: &str) -> Result<Self> {
        let it = Item { schema_version: SCHEMA_VERSION, title: title.trim().into(), kind: kind.into(), tags: vec![], fields: vec![] };
        it.validate()?;
        Ok(it)
    }

    pub fn validate(&self) -> Result<()> {
        if self.title.is_empty() || self.title.chars().count() > 200 || self.title.chars().any(char::is_control) {
            bail!("invalid title (1-200 characters, no control characters)");
        }
        if !KINDS.contains(&self.kind.as_str()) {
            bail!("unknown item type {:?} ({})", self.kind, KINDS.join(", "));
        }
        let mut seen = std::collections::HashSet::new();
        for f in &self.fields {
            if f.label.is_empty() || f.label.chars().count() > 100 || f.label.contains(['/', '\n']) {
                bail!("invalid field label {:?}", f.label);
            }
            if f.value.len() > 64 * 1024 {
                bail!("field {:?} is too large", f.label);
            }
            if !seen.insert(f.key()) {
                bail!("duplicate field {:?}", f.label);
            }
        }
        Ok(())
    }

    /// 以（section, label）取得欄位，供 Secret Reference 使用。找不到時錯誤訊息只列出標籤，不含值。
    pub fn lookup(&self, section: Option<&str>, label: &str) -> Result<&Field> {
        if let Some(f) = self.fields.iter().find(|f| f.section.as_deref() == section && f.label == label) {
            return Ok(f);
        }
        let avail: Vec<String> = self
            .fields
            .iter()
            .map(|f| match &f.section {
                Some(s) => format!("{s}/{}", f.label),
                None => f.label.clone(),
            })
            .collect();
        let want = section.map(|s| format!("{s}/{label}")).unwrap_or_else(|| label.to_string());
        bail!("item {:?} has no field {want:?} (available: {})", self.title, if avail.is_empty() { "none".into() } else { avail.join(", ") })
    }

    pub fn field(&self, label: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.label == label)
    }

    /// 新增或取代同名欄位。
    pub fn set_field(&mut self, f: Field) {
        match self.fields.iter_mut().find(|x| x.key() == f.key()) {
            Some(x) => *x = f,
            None => self.fields.push(f),
        }
    }

    pub fn remove_field(&mut self, label: &str) -> bool {
        let n = self.fields.len();
        self.fields.retain(|f| f.label != label);
        self.fields.len() != n
    }
}

// ---------- 加解密 ----------
// Envelope 格式：0x01 || u16(BE) 包裝後 Item Key 長度 || 包裝後的 Item Key || 內容密文。
// 每個版本使用新的 Item Key；AAD 綁定 Vault、Item 與版本號，伺服器無法把舊密文冒充成新版本。

const FORMAT: u8 = 1;

fn aad(tag: &str, vault: &str, item: &str, version: u64) -> Vec<u8> {
    [tag.as_bytes(), b"\0", vault.as_bytes(), b"\0", item.as_bytes(), b"\0", &version.to_be_bytes()].concat()
}

pub fn seal(vault_key: &SymmetricKey, vault: &str, item_id: &str, version: u64, item: &Item) -> Result<Vec<u8>> {
    item.validate()?;
    let ik = SymmetricKey::generate()?;
    let wrapped = aead::encrypt(vault_key, &aad("osv/item-key/v1", vault, item_id, version), ik.as_bytes())?;
    let body = aead::encrypt(&ik, &aad("osv/item/v1", vault, item_id, version), &serde_json::to_vec(item)?)?;
    let mut out = vec![FORMAT];
    out.extend_from_slice(&(wrapped.len() as u16).to_be_bytes());
    out.extend_from_slice(&wrapped);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn open(vault_key: &SymmetricKey, vault: &str, item_id: &str, version: u64, envelope: &[u8]) -> Result<Item> {
    let bad = || anyhow::anyhow!("item {item_id} (version {version}): cannot decrypt");
    if envelope.len() < 3 || envelope[0] != FORMAT {
        bail!("item {item_id}: unsupported envelope format");
    }
    let n = u16::from_be_bytes([envelope[1], envelope[2]]) as usize;
    if envelope.len() < 3 + n {
        return Err(bad());
    }
    let (wrapped, body) = envelope[3..].split_at(n);
    let ik = aead::decrypt(vault_key, &aad("osv/item-key/v1", vault, item_id, version), wrapped).map_err(|_| bad())?;
    let ik = SymmetricKey::from_bytes(ik.try_into().map_err(|_| bad())?);
    let plain = aead::decrypt(&ik, &aad("osv/item/v1", vault, item_id, version), body).map_err(|_| bad())?;
    let it: Item = serde_json::from_slice(&plain).map_err(|_| bad())?;
    if it.schema_version != SCHEMA_VERSION {
        bail!("item {item_id}: unsupported schema_version {}", it.schema_version);
    }
    Ok(it)
}

// ---------- 三方合併 ----------

#[derive(Debug, PartialEq, Eq)]
pub enum Merge {
    Merged(Item),
    /// 雙方都改了同一處；列出衝突的項目。
    Conflict(Vec<String>),
}

fn pick<T: PartialEq + Clone>(base: &T, ours: &T, theirs: &T) -> Option<T> {
    if ours == theirs || theirs == base {
        Some(ours.clone())
    } else if ours == base {
        Some(theirs.clone())
    } else {
        None
    }
}

/// 以 `base`（我們讀到並據以修改的版本）為基準，合併 `ours`（本地修改）與 `theirs`（伺服器上的最新版）。
/// 欄位以（section, label）為鍵；同一欄位只被一方修改（或雙方改成相同）時自動合併。
pub fn merge(base: &Item, ours: &Item, theirs: &Item) -> Merge {
    let mut conflicts = vec![];
    let mut out = theirs.clone();

    match pick(&base.title, &ours.title, &theirs.title) { Some(v) => out.title = v, None => conflicts.push("title".into()) }
    match pick(&base.kind, &ours.kind, &theirs.kind) { Some(v) => out.kind = v, None => conflicts.push("type".into()) }
    match pick(&base.tags, &ours.tags, &theirs.tags) { Some(v) => out.tags = v, None => conflicts.push("tags".into()) }

    let mut keys: Vec<(Option<&str>, &str)> = vec![];
    for f in theirs.fields.iter().chain(&ours.fields).chain(&base.fields) {
        if !keys.contains(&f.key()) { keys.push(f.key()); }
    }
    let find = |it: &'_ Item, k: &(Option<&str>, &str)| it.fields.iter().find(|f| f.key() == *k).cloned();
    let mut fields = vec![];
    for k in &keys {
        let (b, o, t) = (find(base, k), find(ours, k), find(theirs, k));
        match pick(&b, &o, &t) {
            Some(Some(f)) => fields.push(f),
            Some(None) => {}
            None => conflicts.push(format!("field {:?}", k.1)),
        }
    }
    out.fields = fields;

    if conflicts.is_empty() { Merge::Merged(out) } else { Merge::Conflict(conflicts) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(label: &str, value: &str) -> Field {
        Field { label: label.into(), kind: FieldType::Text, value: value.into(), section: None }
    }
    fn base() -> Item {
        let mut i = Item::new("GitHub", "login").unwrap();
        i.set_field(f("username", "alice"));
        i.set_field(Field { label: "password".into(), kind: FieldType::Concealed, value: "pw1".into(), section: None });
        i
    }

    #[test]
    fn seal_open_roundtrip_and_binding() {
        let vk = SymmetricKey::generate().unwrap();
        let it = base();
        let env = seal(&vk, "v1", "i1", 3, &it).unwrap();
        assert_eq!(open(&vk, "v1", "i1", 3, &env).unwrap(), it);
        // 任何一項綁定改變都解不開：Vault、Item、版本、金鑰
        assert!(open(&vk, "v2", "i1", 3, &env).is_err());
        assert!(open(&vk, "v1", "i2", 3, &env).is_err());
        assert!(open(&vk, "v1", "i1", 2, &env).is_err(), "old envelope must not pass as another version");
        assert!(open(&SymmetricKey::generate().unwrap(), "v1", "i1", 3, &env).is_err());
        // 竄改與截斷
        let mut bad = env.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(open(&vk, "v1", "i1", 3, &bad).is_err());
        assert!(open(&vk, "v1", "i1", 3, &env[..10]).is_err());
        assert!(open(&vk, "v1", "i1", 3, &[]).is_err());
        let mut fmt = env.clone();
        fmt[0] = 9;
        assert!(open(&vk, "v1", "i1", 3, &fmt).is_err());
    }

    #[test]
    fn envelope_hides_everything() {
        let vk = SymmetricKey::generate().unwrap();
        let mut it = base();
        it.set_field(f("note", "TOP-SECRET-MARKER"));
        let env = seal(&vk, "v1", "i1", 1, &it).unwrap();
        for needle in ["GitHub", "alice", "pw1", "TOP-SECRET-MARKER", "password"] {
            assert!(!env.windows(needle.len()).any(|w| w == needle.as_bytes()), "{needle} leaked");
        }
        // 每個版本使用新的 Item Key，同樣內容兩次加密結果不同
        assert_ne!(env, seal(&vk, "v1", "i1", 1, &it).unwrap());
    }

    #[test]
    fn validation() {
        assert!(Item::new("", "login").is_err());
        assert!(Item::new("x", "bogus").is_err());
        assert!(Item::new("a\nb", "login").is_err());
        let mut i = Item::new("x", "login").unwrap();
        i.fields = vec![f("a", "1"), f("a", "2")];
        assert!(i.validate().is_err(), "duplicate labels");
        i.fields = vec![f("", "1")];
        assert!(i.validate().is_err());
        i.fields = vec![f("a/b", "1")];
        assert!(i.validate().is_err(), "slash would break secret references");
        assert!("otp".parse::<FieldType>().is_ok() && "x".parse::<FieldType>().is_err());
    }

    #[test]
    fn lookup_by_section_and_label() {
        let mut i = base();
        i.set_field(Field { label: "user".into(), kind: FieldType::Text, value: "sec".into(), section: Some("Login".into()) });
        assert_eq!(i.lookup(None, "username").unwrap().value, "alice");
        assert_eq!(i.lookup(Some("Login"), "user").unwrap().value, "sec");
        assert!(i.lookup(None, "user").is_err(), "a sectioned field is not reachable without its section");
        assert!(i.lookup(Some("Other"), "user").is_err());
        let e = i.lookup(None, "nope").unwrap_err().to_string();
        assert!(e.contains("username") && e.contains("Login/user"));
        assert!(!e.contains("pw1") && !e.contains("alice"), "values must not appear in errors");
    }

    #[test]
    fn set_and_remove_field() {
        let mut i = base();
        i.set_field(f("username", "bob"));
        assert_eq!(i.field("username").unwrap().value, "bob");
        assert_eq!(i.fields.len(), 2);
        assert!(i.remove_field("username") && !i.remove_field("username"));
    }

    #[test]
    fn merge_disjoint_changes() {
        let b = base();
        let mut ours = b.clone();
        ours.set_field(f("username", "alice2"));
        let mut theirs = b.clone();
        theirs.set_field(Field { label: "password".into(), kind: FieldType::Concealed, value: "pw2".into(), section: None });
        theirs.set_field(f("extra", "new"));
        match merge(&b, &ours, &theirs) {
            Merge::Merged(m) => {
                assert_eq!(m.field("username").unwrap().value, "alice2");
                assert_eq!(m.field("password").unwrap().value, "pw2");
                assert_eq!(m.field("extra").unwrap().value, "new");
            }
            c => panic!("{c:?}"),
        }
    }

    #[test]
    fn merge_conflicts_are_reported() {
        let b = base();
        let mut ours = b.clone();
        ours.set_field(f("username", "mine"));
        ours.title = "Mine".into();
        let mut theirs = b.clone();
        theirs.set_field(f("username", "theirs"));
        theirs.title = "Theirs".into();
        assert_eq!(merge(&b, &ours, &theirs), Merge::Conflict(vec!["title".into(), "field \"username\"".into()]));
    }

    #[test]
    fn merge_identical_changes_and_deletions() {
        let b = base();
        let mut ours = b.clone();
        ours.set_field(f("username", "same"));
        ours.remove_field("password");
        let mut theirs = b.clone();
        theirs.set_field(f("username", "same"));
        match merge(&b, &ours, &theirs) {
            Merge::Merged(m) => {
                assert_eq!(m.field("username").unwrap().value, "same");
                assert!(m.field("password").is_none(), "one-sided delete wins");
            }
            c => panic!("{c:?}"),
        }
        // 我們刪除、對方修改同一欄位 → 衝突
        let mut ours = b.clone();
        ours.remove_field("password");
        let mut theirs = b.clone();
        theirs.set_field(Field { label: "password".into(), kind: FieldType::Concealed, value: "pw9".into(), section: None });
        assert!(matches!(merge(&b, &ours, &theirs), Merge::Conflict(_)));
    }

    #[test]
    fn merge_when_nothing_concurrent() {
        let b = base();
        let mut ours = b.clone();
        ours.tags = vec!["work".into()];
        assert_eq!(merge(&b, &ours, &b), Merge::Merged(ours));
    }
}
