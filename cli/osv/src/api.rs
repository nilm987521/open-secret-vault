//! 與 OpenBao 外掛溝通的最小 HTTP 客戶端。只傳送密文 Envelope 與 token。

use crate::account::AccountEnvelope;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::time::Duration;

/// 呼叫端需要區分處理的錯誤。其餘一律是一般錯誤。
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// 版本衝突：有人先寫入了。
    #[error("version conflict: {0}")]
    Conflict(String),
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
}

/// Vault 的 Envelope（base64 字串，外掛視為不透明）。
#[derive(Debug, Clone)]
pub struct VaultRecord {
    pub version: u64,
    pub encrypted_metadata: String,
    pub wrapped_vault_key: String,
}

#[derive(Debug, Clone)]
pub struct ItemRecord {
    pub version: u64,
    pub envelope: String,
    pub deleted: bool,
}

#[derive(Debug, Clone)]
pub struct ItemSummary {
    pub id: String,
    pub version: u64,
}

impl Api {
    pub fn new(address: &str, mount: &str, token: String) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            // OpenBao 的 API 不需要轉址（HA 的 standby 由伺服器內部轉發）。跟隨轉址會把 X-Vault-Token
            // 帶給任意主機，並讓 https 被導到 http，所以一律不跟隨，3xx 視為錯誤。
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        Self { base: format!("{address}/v1/{mount}"), token: zeroize::Zeroizing::new(token), agent }
    }

    fn message(body: &Value, status: u16) -> String {
        body["errors"]
            .as_array()
            .map(|a| a.iter().filter_map(|e| e.as_str()).map(|s| s.trim().replace("\n\t* ", " ").replace('\n', " ")).collect::<Vec<_>>().join("; "))
            .filter(|s| !s.is_empty())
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
            s => bail!("OpenBao error: {}", Self::message(&v, s)),
        }
    }

    // ---- Account ----

    /// 回傳 `None` 表示尚未註冊。
    pub fn get_account(&self) -> Result<Option<StoredAccount>> {
        let (s, d) = self.call("GET", "accounts/me", &[], None)?;
        if s == 404 { return Ok(None); }
        let version = d["version"].as_u64().context("missing version")?;
        let envelope = serde_json::from_value(d).context("malformed account data")?;
        Ok(Some(StoredAccount { envelope, version }))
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

    pub fn get_vault(&self, id: &str) -> Result<Option<VaultRecord>> {
        let (s, d) = match self.call("GET", &format!("vaults/{id}"), &[], None) {
            Err(e) if matches!(e.downcast_ref::<ApiError>(), Some(ApiError::Forbidden)) => return Ok(None),
            r => r?,
        };
        if s == 404 { return Ok(None); }
        Ok(Some(VaultRecord {
            version: d["version"].as_u64().context("missing version")?,
            encrypted_metadata: d["encrypted_metadata"].as_str().context("missing metadata")?.into(),
            wrapped_vault_key: d["wrapped_vault_key"].as_str().context("missing key")?.into(),
        }))
    }

    pub fn create_vault(&self, id: &str, encrypted_metadata: &str, wrapped_vault_key: &str) -> Result<()> {
        let body = json!({"encrypted_metadata": encrypted_metadata, "wrapped_vault_key": wrapped_vault_key});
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
            envelope: d["envelope"].as_str().unwrap_or_default().into(),
            deleted: d["deleted"].as_bool().unwrap_or(false),
        }))
    }

    /// 新增（`expected_version` 為 `None`）或寫入新版本。成功時回傳新版本號。
    pub fn put_item(&self, vault: &str, item: &str, envelope: &str, expected_version: Option<u64>) -> Result<u64> {
        let mut body = json!({"envelope": envelope});
        if let Some(v) = expected_version { body["expected_version"] = v.into(); }
        let (_, d) = self.call("PUT", &format!("vaults/{vault}/items/{item}"), &[], Some(&body))?;
        d["version"].as_u64().context("missing version in response")
    }

    pub fn delete_item(&self, vault: &str, item: &str, expected_version: u64) -> Result<()> {
        self.call("DELETE", &format!("vaults/{vault}/items/{item}"), &[("expected_version", expected_version.to_string())], None)?;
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
