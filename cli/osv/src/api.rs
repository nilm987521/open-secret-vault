//! 與 OpenBao 外掛溝通的最小 HTTP 客戶端。只傳送密文 Envelope 與 token。

use crate::{
    account::AccountEnvelope,
    vault::{FormerMember, Member, SignedVault},
};
use anyhow::{Context, Result, bail};
use data_encoding::BASE64;
use serde_json::{Value, json};

/// 呼叫端需要區分處理的錯誤。其餘一律是一般錯誤。
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// 版本衝突：有人先寫入了。
    #[error("version conflict: {0}")]
    Conflict(String),
    /// 伺服器明確拒絕了請求（4xx）：可以確定沒有寫入。
    #[error("rejected by OpenBao: {0}")]
    Rejected(String),
    #[error("permission denied (log in first, and make sure your OpenBao policy allows this path)")]
    Forbidden,
}

pub fn is_conflict(e: &anyhow::Error) -> bool {
    matches!(e.downcast_ref::<ApiError>(), Some(ApiError::Conflict(_)))
}

pub struct Api {
    base: String,
    token: zeroize::Zeroizing<String>,
    agent: ureq::Agent,
}

#[derive(Debug)]
pub struct StoredAccount {
    pub envelope: AccountEnvelope,
    pub version: u64,
    /// 伺服器認得的呼叫者身分。簽章訊息要用到；被竄改只會讓簽章驗證失敗。
    pub entity_id: String,
}

/// 伺服器回傳的 Item 版本。除了 `created_by` 之外的欄位全都由簽章涵蓋，使用前必須驗證。
#[derive(Debug, Clone)]
pub struct ItemRecord {
    pub version: u64,
    /// 簽章者寫入當時看到的 Vault 紀錄版本，在簽章內。
    pub vault_version: u64,
    pub envelope: Vec<u8>,
    pub deleted: bool,
    pub prev_hash: Vec<u8>,
    pub signature: Vec<u8>,
    pub signer: String,
}

/// `put_item` 的內容。
pub struct ItemWrite<'a> {
    pub envelope: &'a [u8],
    /// `None` 表示新增 Item。
    pub expected_version: Option<u64>,
    pub vault_version: u64,
    pub prev_hash: &'a [u8; 32],
    pub signature: &'a [u8],
}

fn b64(d: &Value, key: &str) -> Result<Vec<u8>> {
    BASE64.decode(d[key].as_str().unwrap_or_default().as_bytes()).with_context(|| format!("malformed {key} from server"))
}

#[derive(Debug, Clone)]
pub struct ItemSummary {
    pub id: String,
    pub version: u64,
}

impl Api {
    pub fn new(address: &str, mount: &str, token: String) -> Self {
        let agent = crate::net::agent().unwrap_or_else(|e| { eprintln!("error: {e:#}"); std::process::exit(1) });
        Self { base: format!("{address}/v1/{mount}"), token: zeroize::Zeroizing::new(token), agent }
    }

    fn message(body: &Value, status: u16) -> String {
        body["errors"]
            .as_array()
            .map(|a| a.iter().filter_map(|e| e.as_str()).map(|s| s.trim().replace("\n\t* ", " ").replace('\n', " ")).collect::<Vec<_>>().join("; "))
            .filter(|s| !s.is_empty())
            .map(|s| crate::term::safe(&s).into_owned())
            .unwrap_or_else(|| format!("HTTP {status}"))
    }

    /// 回傳 (HTTP 狀態, 回應的 `data`)。404 不視為錯誤，由呼叫端決定。
    fn call(&self, method: &str, path: &str, query: &[(&str, String)], body: Option<&Value>) -> Result<(u16, Value)> {
        let url = format!("{}/{}", self.base, path);
        let tok = self.token.as_str();
        let mut resp = match method {
            "GET" => {
                let mut r = self.agent.get(&url).header("X-Vault-Token", tok);
                for (k, v) in query { r = r.query(k, v); }
                r.call()
            }
            "DELETE" => {
                let mut r = self.agent.delete(&url).header("X-Vault-Token", tok);
                for (k, v) in query { r = r.query(k, v); }
                r.call()
            }
            "PUT" => self.agent.put(&url).header("X-Vault-Token", tok).send_json(body.unwrap_or(&Value::Null)),
            _ => bail!("unsupported method"),
        }
        .context("cannot reach OpenBao")?;
        let status = resp.status().as_u16();
        let v: Value = resp.body_mut().read_json().unwrap_or(Value::Null);
        match status {
            200..=299 | 404 => Ok((status, v.get("data").cloned().unwrap_or(Value::Null))),
            403 => Err(ApiError::Forbidden.into()),
            409 => Err(ApiError::Conflict(Self::message(&v, status)).into()),
            400..=499 => Err(ApiError::Rejected(Self::message(&v, status)).into()),
            s => bail!("OpenBao error: {}", Self::message(&v, s)),
        }
    }

    // ---- Account ----

    /// 回傳 `None` 表示尚未註冊。
    pub fn get_account(&self) -> Result<Option<StoredAccount>> {
        let (s, d) = self.call("GET", "accounts/me", &[], None)?;
        if s == 404 { return Ok(None); }
        let version = d["version"].as_u64().context("missing version")?;
        let entity_id = d["entity_id"].as_str().context("missing entity_id")?.to_string();
        let envelope = serde_json::from_value(d).context("malformed account data")?;
        Ok(Some(StoredAccount { envelope, version, entity_id }))
    }

    /// 註冊（`expected_version` 為 `None`）或更新。
    pub fn put_account(&self, e: &AccountEnvelope, expected_version: Option<u64>) -> Result<()> {
        let mut body = serde_json::to_value(e)?;
        if let Some(v) = expected_version { body["expected_version"] = v.into(); }
        self.call("PUT", "accounts/me", &[], Some(&body))?;
        Ok(())
    }

    // ---- Vault ----

    fn keys(d: &Value) -> Vec<String> {
        d["keys"].as_array().map(|a| a.iter().filter_map(|k| k.as_str().map(String::from)).collect()).unwrap_or_default()
    }

    pub fn list_vaults(&self) -> Result<Vec<String>> {
        let (_, d) = self.call("GET", "vaults", &[("list", "true".into())], None)?;
        Ok(Self::keys(&d))
    }

    pub fn get_vault(&self, id: &str) -> Result<Option<SignedVault>> {
        let (s, d) = match self.call("GET", &format!("vaults/{id}"), &[], None) {
            Err(e) if matches!(e.downcast_ref::<ApiError>(), Some(ApiError::Forbidden)) => return Ok(None),
            r => r?,
        };
        if s == 404 { return Ok(None); }
        let mut members = vec![];
        for m in d["members"].as_array().context("missing members")? {
            members.push(Member {
                entity: m["entity"].as_str().context("malformed member")?.into(),
                role: m["role"].as_str().context("malformed member")?.into(),
                wrapped_vault_key: b64(m, "wrapped_vault_key")?,
                public_key: b64(m, "public_key")?,
                signing_public_key: b64(m, "signing_public_key")?,
            });
        }
        let mut former_members = vec![];
        for f in d["former_members"].as_array().context("missing former_members")? {
            former_members.push(FormerMember {
                entity: f["entity"].as_str().context("malformed former member")?.into(),
                role: f["role"].as_str().context("malformed former member")?.into(),
                signing_public_key: b64(f, "signing_public_key")?,
                removed_at: f["removed_at"].as_u64().context("malformed former member")?,
            });
        }
        Ok(Some(SignedVault {
            version: d["version"].as_u64().context("missing version")?,
            encrypted_metadata: b64(&d, "encrypted_metadata")?,
            members,
            former_members,
            key_history: b64(&d, "key_history").unwrap_or_default(),
            rotation_pending: d["rotation_pending"].as_bool().context("missing rotation_pending")?,
            signer: d["signer"].as_str().context("missing signer")?.into(),
            signature: b64(&d, "signature")?,
        }))
    }

    /// 建立 Vault。簽章由 `SignedVault` 帶著，外掛驗證後才接受。
    pub fn create_vault(&self, id: &str, v: &SignedVault) -> Result<()> {
        let me = v.members.first().context("a new vault needs its owner")?;
        let body = json!({
            "encrypted_metadata": BASE64.encode(&v.encrypted_metadata),
            "wrapped_vault_key": BASE64.encode(&me.wrapped_vault_key),
            "signature": BASE64.encode(&v.signature),
        });
        self.call("PUT", &format!("vaults/{id}"), &[], Some(&body))?;
        Ok(())
    }

    /// 輪替：以新的 Vault Key 與包裝金鑰更新既有的 Vault（版本 + 1，已簽章）。
    pub fn update_vault(&self, id: &str, v: &SignedVault) -> Result<()> {
        let me = v.members.first().context("a vault needs its owner")?;
        let body = json!({
            "encrypted_metadata": BASE64.encode(&v.encrypted_metadata),
            "wrapped_vault_key": BASE64.encode(&me.wrapped_vault_key),
            "key_history": BASE64.encode(&v.key_history),
            "expected_version": v.version - 1,
            "signature": BASE64.encode(&v.signature),
        });
        self.call("PUT", &format!("vaults/{id}"), &[], Some(&body))?;
        Ok(())
    }

    /// owner 變更成員名單：整份新名單（含被移除者的紀錄）連同簽章，版本 + 1。
    pub fn update_members(&self, id: &str, v: &SignedVault) -> Result<()> {
        let members: Vec<Value> = v.members.iter().map(|m| json!({
            "entity": m.entity, "role": m.role,
            "wrapped_vault_key": BASE64.encode(&m.wrapped_vault_key),
            "public_key": BASE64.encode(&m.public_key),
            "signing_public_key": BASE64.encode(&m.signing_public_key),
        })).collect();
        let former: Vec<Value> = v.former_members.iter().map(|f| json!({
            "entity": f.entity, "role": f.role, "removed_at": f.removed_at,
            "signing_public_key": BASE64.encode(&f.signing_public_key),
        })).collect();
        let body = json!({
            "encrypted_metadata": BASE64.encode(&v.encrypted_metadata),
            "members": members,
            "former_members": former,
            "rotation_pending": v.rotation_pending,
            "expected_version": v.version - 1,
            "signature": BASE64.encode(&v.signature),
        });
        let mut body = body;
        if !v.key_history.is_empty() {
            body["key_history"] = BASE64.encode(&v.key_history).into();
        }
        self.call("PUT", &format!("vaults/{id}"), &[], Some(&body))?;
        Ok(())
    }

    // ---- Item ----

    pub fn list_items(&self, vault: &str) -> Result<Vec<ItemSummary>> {
        let (_, d) = self.call("GET", &format!("vaults/{vault}/items"), &[("list", "true".into())], None)?;
        Ok(Self::keys(&d)
            .into_iter()
            .map(|id| {
                let version = d["key_info"][&id]["version"].as_u64().unwrap_or(0);
                ItemSummary { id, version }
            })
            .collect())
    }

    /// 最新版本；已刪除的 Item 回傳 `None`。指定 `version` 時可讀到歷史（含 tombstone）。
    pub fn get_item(&self, vault: &str, item: &str, version: Option<u64>) -> Result<Option<ItemRecord>> {
        let q: Vec<(&str, String)> = version.map(|v| vec![("version", v.to_string())]).unwrap_or_default();
        let (s, d) = self.call("GET", &format!("vaults/{vault}/items/{item}"), &q, None)?;
        if s == 404 { return Ok(None); }
        Ok(Some(ItemRecord {
            version: d["version"].as_u64().context("missing version")?,
            vault_version: d["vault_version"].as_u64().context("missing vault_version")?,
            envelope: b64(&d, "envelope")?,
            deleted: d["deleted"].as_bool().unwrap_or(false),
            prev_hash: b64(&d, "prev_hash")?,
            signature: b64(&d, "signature")?,
            signer: d["signer"].as_str().context("missing signer")?.into(),
        }))
    }

    /// 新增（`expected_version` 為 `None`）或寫入新版本。簽章與雜湊由呼叫端算好。
    /// 成功時回傳新版本號。
    pub fn put_item(&self, vault: &str, item: &str, w: &ItemWrite) -> Result<u64> {
        let mut body = json!({
            "envelope": BASE64.encode(w.envelope),
            "vault_version": w.vault_version,
            "prev_hash": BASE64.encode(w.prev_hash),
            "signature": BASE64.encode(w.signature),
        });
        if let Some(v) = w.expected_version { body["expected_version"] = v.into(); }
        let (_, d) = self.call("PUT", &format!("vaults/{vault}/items/{item}"), &[], Some(&body))?;
        d["version"].as_u64().context("missing version in response")
    }

    /// 寫入刪除標記（一個帶簽章的新版本）。
    pub fn delete_item(&self, vault: &str, item: &str, expected_version: u64, vault_version: u64, prev_hash: &[u8; 32], signature: &[u8]) -> Result<()> {
        let q = [
            ("expected_version", expected_version.to_string()),
            ("vault_version", vault_version.to_string()),
            ("prev_hash", BASE64.encode(prev_hash)),
            ("signature", BASE64.encode(signature)),
        ];
        self.call("DELETE", &format!("vaults/{vault}/items/{item}"), &q, None)?;
        Ok(())
    }
}

/// token 來源：`OSV_TOKEN`，其次 `BAO_TOKEN`。不會從磁碟讀取，也不會記錄。
pub fn token_from_env() -> Result<String> {
    for k in ["OSV_TOKEN", "BAO_TOKEN"] {
        if let Ok(v) = std::env::var(k)
            && !v.trim().is_empty()
        {
            return Ok(v.trim().to_string());
        }
    }
    bail!("no OpenBao token: set OSV_TOKEN (obtain one by logging in to OpenBao, e.g. `bao login -method=oidc`)")
}

/// 寫入 Account 之後的結果。逾時、連線中斷與 5xx 都無法告訴我們伺服器到底有沒有接受，
/// 所以不能直接當成失敗：新的 Secret Key 與 Recovery Code 若已生效，而保管用的檔案被刪掉，帳號就永遠鎖死了。
#[derive(Debug)]
pub enum Settled {
    /// 伺服器已經接受（包含「回了錯誤，但重新讀取發現已寫入」）。
    Accepted,
    /// 確定沒有寫入，保管用的檔案可以刪除。
    NotApplied(anyhow::Error),
    /// 無法確定：檔案必須保留。
    Unknown(anyhow::Error),
}

impl Api {
    /// 呼叫 `put_account` 並在出錯時查證伺服器的實際狀態。`expected_version` 為 `None` 表示註冊。
    pub fn put_account_settled(&self, e: &AccountEnvelope, expected_version: Option<u64>) -> Settled {
        let err = match self.put_account(e, expected_version) {
            Ok(()) => return Settled::Accepted,
            Err(err) => err,
        };
        if matches!(err.downcast_ref::<ApiError>(), Some(ApiError::Conflict(_) | ApiError::Forbidden | ApiError::Rejected(_))) {
            return Settled::NotApplied(err);
        }
        let new_version = expected_version.map_or(1, |v| v + 1);
        match self.get_account() {
            Ok(Some(s)) if s.version == new_version && s.envelope == *e => Settled::Accepted,
            Ok(_) => Settled::NotApplied(err),
            Err(_) => Settled::Unknown(err),
        }
    }
}
