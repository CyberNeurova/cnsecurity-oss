//! Model keys: users' and companies' own API keys for model providers
//! (`cn_core::providers`). CyberNeurova models stay the default; these are the
//! keys a person or a company brings for Claude, OpenAI, DeepSeek and the rest.
//!
//! - **Sealed at rest.** Each key is encrypted with AES-256-GCM under the
//!   server's master key, `CN_KEYS_KEY` (base64, 32 bytes). The local app makes
//!   one in its home folder (`model_keys.key`, 0600); a server without it has no
//!   own-key models at all, since its key must not sit beside the data. The
//!   sealed bytes are bound to the record's id, owner and provider, so a copy
//!   pasted into another record can't be opened.
//! - **Stored** in Postgres on a server with a database
//!   (`db/migrations/002_model_keys.sql`), else in one 0600 file.
//! - **Never shown again.** The API returns the last four characters only
//!   ([`View`]); a key reaches no log, event, run file or prompt. A run gets a
//!   `ProviderConfig`, whose `Debug` hides the key.
//! - **Checked on save** by listing the provider's models: a rejected key isn't
//!   kept, and the list is cached for the model picker.
//! - **Owned by a user or a company.** Company keys are used by every member,
//!   managed only by its owners and admins, and a company may limit which
//!   providers its members run on.
//! - **No calls into private networks from a server.** A custom address must be
//!   a public https address there; only the local app may point at
//!   `127.0.0.1` (Ollama, LM Studio).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cn_core::auth::inference::InferenceError;
use cn_core::providers::{self, Kind, ProviderConfig};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::accounts::{write_private, KeyFrom};
use crate::diag;

/// Longest key accepted (real keys are well under 1 KB).
const MAX_KEY_LEN: usize = 4096;

// ── records ──────────────────────────────────────────────────────────────────

/// Who a key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    User(Uuid),
    Company(Uuid),
}

impl Owner {
    pub fn kind(&self) -> &'static str {
        match self {
            Owner::User(_) => "user",
            Owner::Company(_) => "company",
        }
    }
    pub fn id(&self) -> Uuid {
        match self {
            Owner::User(id) | Owner::Company(id) => *id,
        }
    }
}

/// One model a key could use at its last check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CachedModel {
    /// The model key the engine runs on: `provider:model`.
    pub key: String,
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub context_tokens: usize,
    pub max_output_tokens: usize,
    #[serde(default)]
    pub vision: Option<bool>,
    /// The person named it: the address doesn't list its models.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub named: bool,
}

impl From<providers::ProviderModel> for CachedModel {
    fn from(m: providers::ProviderModel) -> Self {
        Self { key: m.key, id: m.id, name: m.name, context_tokens: m.context_tokens, max_output_tokens: m.max_output_tokens, vision: m.vision, named: false }
    }
}

/// The last check of a key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Check {
    pub ok: bool,
    pub at: u64,
    #[serde(default)]
    pub message: Option<String>,
}

/// One key as it is kept. `sealed` is the only secret part.
#[derive(Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: Uuid,
    pub owner_kind: String,
    pub owner_id: Uuid,
    pub provider: String,
    pub label: String,
    #[serde(default)]
    pub base_url: Option<String>,
    pub last4: String,
    #[serde(with = "b64")]
    pub sealed: Vec<u8>,
    #[serde(default)]
    pub models: Vec<CachedModel>,
    #[serde(default)]
    pub check: Option<Check>,
    pub created_by: Uuid,
    pub created: u64,
    pub updated: u64,
    #[serde(default)]
    pub last_used: Option<u64>,
    /// Local app: when this key was last saved to the person's CyberNeurova
    /// account (the cloud app). Not kept in the server's database.
    #[serde(default)]
    pub synced_at: Option<u64>,
}

impl std::fmt::Debug for Record {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Record")
            .field("id", &self.id)
            .field("owner", &format_args!("{}:{}", self.owner_kind, self.owner_id))
            .field("provider", &self.provider)
            .field("label", &self.label)
            .field("last4", &self.last4)
            .finish_non_exhaustive()
    }
}

impl Record {
    fn owner(&self) -> Owner {
        if self.owner_kind == "company" { Owner::Company(self.owner_id) } else { Owner::User(self.owner_id) }
    }
}

mod b64 {
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD.decode(s.trim()).map_err(serde::de::Error::custom)
    }
}

/// A key as the page sees it: never the key itself.
#[derive(Debug, Serialize)]
pub struct View {
    pub id: Uuid,
    pub provider: String,
    pub provider_name: String,
    pub label: String,
    /// `user` or `company`.
    pub owner: String,
    /// The key's last four characters, to tell keys apart.
    pub last4: String,
    pub base_url: Option<String>,
    pub check: Option<Check>,
    pub models: Vec<CachedModel>,
    pub created: u64,
    pub updated: u64,
    pub last_used: Option<u64>,
    /// Local app: when it was last saved to the person's CyberNeurova account.
    pub synced_at: Option<u64>,
    /// Whether this person may change or remove it.
    pub can_manage: bool,
}

// ── who is asking ────────────────────────────────────────────────────────────

/// The person asking, and their company.
#[derive(Debug, Clone, Copy)]
pub struct Who {
    pub user: Uuid,
    pub company: Option<Uuid>,
    /// An owner or admin of `company`.
    pub admin: bool,
}

impl Who {
    fn owners(&self) -> Vec<Owner> {
        let mut o = vec![Owner::User(self.user)];
        o.extend(self.company.map(Owner::Company));
        o
    }
    fn can_use(&self, r: &Record) -> bool {
        match r.owner() {
            Owner::User(u) => u == self.user,
            Owner::Company(c) => Some(c) == self.company,
        }
    }
    fn can_manage(&self, r: &Record) -> bool {
        match r.owner() {
            Owner::User(u) => u == self.user,
            Owner::Company(c) => Some(c) == self.company && self.admin,
        }
    }
}

/// An error with the HTTP status it should become.
#[derive(Debug, PartialEq, Eq)]
pub struct KeyError(pub u16, pub String);

fn bad(msg: impl Into<String>) -> KeyError {
    KeyError(400, msg.into())
}

// ── sealing ──────────────────────────────────────────────────────────────────

/// Seals and opens keys under the master key.
pub struct Sealer {
    key: LessSafeKey,
    rng: SystemRandom,
}

impl Sealer {
    /// The master key from `CN_KEYS_KEY`, else (local only) a key file made
    /// once in `key_dir`. `None` when there is none.
    pub fn open(local: bool, key_dir: Option<&Path>) -> Result<Option<(Self, KeyFrom)>, String> {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let (raw, from) = if let Some(v) = std::env::var_os("CN_KEYS_KEY").filter(|v| !v.is_empty()) {
            let bytes = b64.decode(v.to_string_lossy().trim()).map_err(|e| format!("CN_KEYS_KEY isn't base64: {e}"))?;
            (bytes, KeyFrom::Env)
        } else if local {
            let Some(key_dir) = key_dir else { return Ok(None) };
            let path = key_dir.join("model_keys.key");
            let bytes = match std::fs::read_to_string(&path) {
                Ok(text) => b64.decode(text.trim()).map_err(|e| format!("{} isn't a key: {e}", path.display()))?,
                Err(_) => {
                    std::fs::create_dir_all(key_dir).map_err(|e| format!("{}: {e}", key_dir.display()))?;
                    let mut k = [0u8; 32];
                    SystemRandom::new().fill(&mut k).map_err(|_| "no randomness for a key".to_string())?;
                    write_private(&path, b64.encode(k).as_bytes())?;
                    k.to_vec()
                }
            };
            (bytes, KeyFrom::File(path))
        } else {
            return Ok(None);
        };
        Ok(Some((Self::from_bytes(&raw)?, from)))
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() != 32 {
            return Err("the model-keys master key must be 32 bytes (base64)".into());
        }
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, raw).map_err(|_| "bad model-keys master key".to_string())?);
        Ok(Self { key, rng: SystemRandom::new() })
    }

    /// What a sealed key is bound to.
    fn aad(id: Uuid, owner: Owner, provider: &str) -> String {
        format!("cn-model-key/1/{id}/{}/{}/{provider}", owner.kind(), owner.id())
    }

    fn seal(&self, id: Uuid, owner: Owner, provider: &str, secret: &str) -> Result<Vec<u8>, String> {
        let mut data = secret.as_bytes().to_vec();
        let mut nonce = [0u8; NONCE_LEN];
        self.rng.fill(&mut nonce).map_err(|_| "no randomness".to_string())?;
        let aad = Self::aad(id, owner, provider);
        self.key
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad.as_bytes()), &mut data)
            .map_err(|_| "couldn't encrypt the key".to_string())?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&data);
        Ok(out)
    }

    fn unseal(&self, r: &Record) -> Result<String, String> {
        if r.sealed.len() < NONCE_LEN + 16 {
            return Err("the stored key is damaged".into());
        }
        let (nonce, sealed) = r.sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| "the stored key is damaged".to_string())?;
        let mut sealed = sealed.to_vec();
        let aad = Self::aad(r.id, r.owner(), &r.provider);
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(aad.as_bytes()), &mut sealed)
            .map_err(|_| "the stored key can't be opened with this server's master key".to_string())?;
        String::from_utf8(plain.to_vec()).map_err(|_| "the stored key is damaged".to_string())
    }
}

// ── storage ──────────────────────────────────────────────────────────────────

#[async_trait::async_trait]
pub trait Store: Send + Sync {
    /// Every key belonging to one of `owners`, oldest first.
    async fn list(&self, owners: &[Owner]) -> Result<Vec<Record>, String>;
    async fn get(&self, id: Uuid) -> Result<Option<Record>, String>;
    /// Insert or replace.
    async fn put(&self, r: &Record) -> Result<(), String>;
    async fn delete(&self, id: Uuid) -> Result<bool, String>;
    /// The providers a company allows; `None` = any.
    async fn policy(&self, company: Uuid) -> Result<Option<Vec<String>>, String>;
    async fn set_policy(&self, company: Uuid, allowed: Option<&[String]>, by: Uuid) -> Result<(), String>;
}

#[derive(Default, Serialize, Deserialize)]
struct FileData {
    #[serde(default)]
    keys: Vec<Record>,
    #[serde(default)]
    policies: BTreeMap<Uuid, Vec<String>>,
}

/// All keys in one 0600 JSON file (the keys in it are sealed).
pub struct FileStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl FileStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path, lock: Mutex::new(()) }
    }

    fn read(&self) -> Result<FileData, String> {
        match std::fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("{} is damaged: {e}", self.path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(FileData::default()),
            Err(e) => Err(format!("{}: {e}", self.path.display())),
        }
    }

    fn write(&self, data: &FileData) -> Result<(), String> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let bytes = serde_json::to_vec_pretty(data).map_err(|e| e.to_string())?;
        write_private(&self.path, &bytes)
    }

    fn with<T>(&self, f: impl FnOnce(&mut FileData) -> T) -> Result<T, String> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut data = self.read()?;
        let out = f(&mut data);
        self.write(&data)?;
        Ok(out)
    }
}

#[async_trait::async_trait]
impl Store for FileStore {
    async fn list(&self, owners: &[Owner]) -> Result<Vec<Record>, String> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        Ok(self.read()?.keys.into_iter().filter(|r| owners.contains(&r.owner())).collect())
    }
    async fn get(&self, id: Uuid) -> Result<Option<Record>, String> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        Ok(self.read()?.keys.into_iter().find(|r| r.id == id))
    }
    async fn put(&self, r: &Record) -> Result<(), String> {
        self.with(|d| match d.keys.iter_mut().find(|x| x.id == r.id) {
            Some(x) => *x = r.clone(),
            None => d.keys.push(r.clone()),
        })
    }
    async fn delete(&self, id: Uuid) -> Result<bool, String> {
        self.with(|d| {
            let before = d.keys.len();
            d.keys.retain(|r| r.id != id);
            d.keys.len() != before
        })
    }
    async fn policy(&self, company: Uuid) -> Result<Option<Vec<String>>, String> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        Ok(self.read()?.policies.get(&company).cloned())
    }
    async fn set_policy(&self, company: Uuid, allowed: Option<&[String]>, _by: Uuid) -> Result<(), String> {
        self.with(|d| match allowed {
            Some(a) => {
                d.policies.insert(company, a.to_vec());
            }
            None => {
                d.policies.remove(&company);
            }
        })
    }
}

/// Keys in Postgres (`cnsecurity.model_keys`, `cnsecurity.provider_policies`).
pub struct PgStore {
    pool: Arc<sqlx::PgPool>,
}

impl PgStore {
    pub fn new(pool: Arc<sqlx::PgPool>) -> Self {
        Self { pool }
    }
}

const PG_COLUMNS: &str = "id, owner_kind, owner_id, provider, label, base_url, last4, sealed, models::text AS models, \
     last_check::text AS last_check, created_by, \
     EXTRACT(EPOCH FROM created_at)::BIGINT AS created, EXTRACT(EPOCH FROM updated_at)::BIGINT AS updated, \
     EXTRACT(EPOCH FROM last_used_at)::BIGINT AS last_used";

fn pg_record(row: &sqlx::postgres::PgRow) -> Result<Record, String> {
    use sqlx::Row;
    let e = |e: sqlx::Error| e.to_string();
    let models: String = row.try_get("models").map_err(e)?;
    let check: Option<String> = row.try_get("last_check").map_err(e)?;
    Ok(Record {
        id: row.try_get("id").map_err(e)?,
        owner_kind: row.try_get("owner_kind").map_err(e)?,
        owner_id: row.try_get("owner_id").map_err(e)?,
        provider: row.try_get("provider").map_err(e)?,
        label: row.try_get("label").map_err(e)?,
        base_url: row.try_get("base_url").map_err(e)?,
        last4: row.try_get("last4").map_err(e)?,
        sealed: row.try_get("sealed").map_err(e)?,
        models: serde_json::from_str(&models).unwrap_or_default(),
        check: check.and_then(|c| serde_json::from_str(&c).ok()),
        created_by: row.try_get("created_by").map_err(e)?,
        created: row.try_get::<i64, _>("created").map_err(e)?.max(0) as u64,
        updated: row.try_get::<i64, _>("updated").map_err(e)?.max(0) as u64,
        last_used: row.try_get::<Option<i64>, _>("last_used").map_err(e)?.map(|t| t.max(0) as u64),
        synced_at: None,
    })
}

#[async_trait::async_trait]
impl Store for PgStore {
    async fn list(&self, owners: &[Owner]) -> Result<Vec<Record>, String> {
        let user = owners.iter().find_map(|o| matches!(o, Owner::User(_)).then(|| o.id()));
        let company = owners.iter().find_map(|o| matches!(o, Owner::Company(_)).then(|| o.id()));
        let sql = format!(
            "SELECT {PG_COLUMNS} FROM cnsecurity.model_keys \
             WHERE (owner_kind = 'user' AND owner_id = $1) OR (owner_kind = 'company' AND owner_id = $2) \
             ORDER BY created_at"
        );
        let rows = sqlx::query(&sql).bind(user).bind(company).fetch_all(&*self.pool).await.map_err(|e| e.to_string())?;
        rows.iter().map(pg_record).collect()
    }
    async fn get(&self, id: Uuid) -> Result<Option<Record>, String> {
        let sql = format!("SELECT {PG_COLUMNS} FROM cnsecurity.model_keys WHERE id = $1");
        let row = sqlx::query(&sql).bind(id).fetch_optional(&*self.pool).await.map_err(|e| e.to_string())?;
        row.as_ref().map(pg_record).transpose()
    }
    async fn put(&self, r: &Record) -> Result<(), String> {
        let models = serde_json::to_string(&r.models).map_err(|e| e.to_string())?;
        let check = r.check.as_ref().map(serde_json::to_string).transpose().map_err(|e| e.to_string())?;
        sqlx::query(
            "INSERT INTO cnsecurity.model_keys \
               (id, owner_kind, owner_id, provider, label, base_url, last4, sealed, models, last_check, created_by, \
                created_at, updated_at, last_used_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb, $11, \
                to_timestamp($12), to_timestamp($13), to_timestamp($14)) \
             ON CONFLICT (id) DO UPDATE SET \
               label = EXCLUDED.label, base_url = EXCLUDED.base_url, last4 = EXCLUDED.last4, \
               sealed = EXCLUDED.sealed, models = EXCLUDED.models, last_check = EXCLUDED.last_check, \
               updated_at = EXCLUDED.updated_at, last_used_at = EXCLUDED.last_used_at",
        )
        .bind(r.id)
        .bind(&r.owner_kind)
        .bind(r.owner_id)
        .bind(&r.provider)
        .bind(&r.label)
        .bind(&r.base_url)
        .bind(&r.last4)
        .bind(&r.sealed)
        .bind(models)
        .bind(check)
        .bind(r.created_by)
        .bind(r.created as f64)
        .bind(r.updated as f64)
        .bind(r.last_used.map(|t| t as f64))
        .execute(&*self.pool)
        .await
        .map_err(|e| e.to_string())?;
        Ok(())
    }
    async fn delete(&self, id: Uuid) -> Result<bool, String> {
        let done = sqlx::query("DELETE FROM cnsecurity.model_keys WHERE id = $1")
            .bind(id)
            .execute(&*self.pool)
            .await
            .map_err(|e| e.to_string())?;
        Ok(done.rows_affected() > 0)
    }
    async fn policy(&self, company: Uuid) -> Result<Option<Vec<String>>, String> {
        use sqlx::Row;
        let row = sqlx::query("SELECT allowed FROM cnsecurity.provider_policies WHERE company_id = $1")
            .bind(company)
            .fetch_optional(&*self.pool)
            .await
            .map_err(|e| e.to_string())?;
        row.map(|r| r.try_get::<Vec<String>, _>("allowed").map_err(|e| e.to_string())).transpose()
    }
    async fn set_policy(&self, company: Uuid, allowed: Option<&[String]>, by: Uuid) -> Result<(), String> {
        let q = match allowed {
            None => sqlx::query("DELETE FROM cnsecurity.provider_policies WHERE company_id = $1").bind(company),
            Some(a) => sqlx::query(
                "INSERT INTO cnsecurity.provider_policies (company_id, allowed, updated_by) VALUES ($1, $2, $3) \
                 ON CONFLICT (company_id) DO UPDATE SET allowed = EXCLUDED.allowed, updated_by = EXCLUDED.updated_by, updated_at = NOW()",
            )
            .bind(company)
            .bind(a.to_vec())
            .bind(by),
        };
        q.execute(&*self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }
}

// ── addresses ────────────────────────────────────────────────────────────────

/// Whether an address is on the public internet (not loopback, private,
/// link-local, shared, documentation or otherwise special).
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return public_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x64 && s[1] == 0xff9b))
        }
    }
}

/// On a server, a custom provider address must be public https: a key must not
/// make the server call its own network. The local app may use any address.
pub async fn check_address(raw: &str, local: bool) -> Result<(), String> {
    if local {
        return Ok(());
    }
    let url = url::Url::parse(raw).map_err(|e| format!("the address is not valid: {e}"))?;
    if url.scheme() != "https" {
        return Err("on this server a provider address must be https".into());
    }
    let refuse = || Err("on this server a provider address must be on the public internet".to_string());
    let port = url.port_or_known_default().unwrap_or(443);
    match url.host() {
        Some(url::Host::Ipv4(ip)) => if public_ip(IpAddr::V4(ip)) { Ok(()) } else { refuse() },
        Some(url::Host::Ipv6(ip)) => if public_ip(IpAddr::V6(ip)) { Ok(()) } else { refuse() },
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            if d == "localhost" || [".localhost", ".local", ".internal", ".lan", ".home.arpa"].iter().any(|s| d.ends_with(s)) {
                return refuse();
            }
            let addrs: Vec<_> = tokio::net::lookup_host((d.as_str(), port))
                .await
                .map_err(|e| format!("the address doesn't resolve: {e}"))?
                .collect();
            if addrs.is_empty() || addrs.iter().any(|a| !public_ip(a.ip())) {
                return refuse();
            }
            Ok(())
        }
        None => Err("the address has no host".into()),
    }
}

// ── the service ──────────────────────────────────────────────────────────────

/// A new key from the page.
#[derive(Debug, Default, Deserialize)]
pub struct NewKey {
    pub provider: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub base_url: Option<String>,
    /// Model names the person typed, for an address that doesn't list them.
    #[serde(default)]
    pub models: Vec<String>,
    /// Save it for the person's company rather than for them.
    #[serde(default)]
    pub company: bool,
}

/// A change from the page. Write-only `api_key`: a non-empty value replaces it.
#[derive(Debug, Default, Deserialize)]
pub struct KeyChange {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    /// Replaces the model names the person typed.
    #[serde(default)]
    pub models: Option<Vec<String>>,
    /// `""` goes back to the provider's own address.
    #[serde(default)]
    pub base_url: Option<String>,
}

/// The keys on this host.
pub struct Keys {
    store: Arc<dyn Store>,
    sealer: Sealer,
    local: bool,
}

/// The last four characters, for a key long enough that they give nothing away.
fn last4(key: &str) -> String {
    let n = key.chars().count();
    if n < 16 { String::new() } else { key.chars().skip(n - 4).collect() }
}

fn clean_label(label: Option<String>, fallback: &str) -> String {
    let l: String = label.unwrap_or_default().trim().chars().filter(|c| !c.is_control()).take(60).collect();
    if l.is_empty() { fallback.to_string() } else { l }
}

/// What a failed check tells the person.
fn check_failed(e: &InferenceError) -> KeyError {
    match e {
        InferenceError::KeyRejected => bad("the provider rejected this key"),
        InferenceError::RateLimited(_) => KeyError(429, "the provider is rate-limiting this key; try again shortly".into()),
        other => KeyError(502, format!("couldn't check the key with the provider: {}", other.user_facing())),
    }
}

/// At most 50 model names, trimmed.
fn clean_names(names: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in names {
        let n: String = n.trim().chars().filter(|c| !c.is_control()).take(200).collect();
        if !n.is_empty() && !out.contains(&n) && out.len() < 50 {
            out.push(n);
        }
    }
    out
}

fn named(models: &[CachedModel]) -> Vec<String> {
    models.iter().filter(|m| m.named).map(|m| m.id.clone()).collect()
}

/// Check a key: list its models. An address that lists none (or not the ones the
/// person named) is checked by asking the first named model for one short reply.
async fn check_models(cfg: &ProviderConfig, names: &[String]) -> Result<Vec<CachedModel>, InferenceError> {
    let listed = providers::list_models(cfg).await;
    let mut models: Vec<CachedModel> = match listed {
        Ok(m) => m.into_iter().map(CachedModel::from).collect(),
        // A rejected key is a rejected key; nothing to try with no names.
        Err(e) if names.is_empty() || matches!(e, InferenceError::KeyRejected) => return Err(e),
        Err(_) => Vec::new(),
    };
    let missing: Vec<&String> = names.iter().filter(|n| !models.iter().any(|m| &m.id == *n)).collect();
    if let (Some(first), Ok(spec)) = (missing.first(), cfg.spec()) {
        let c = providers::completer(cfg, first).map_err(|e| InferenceError::BadRequest { status: 0, body: e.to_string() })?;
        let ask = [cn_core::auth::inference::ChatMessage::user("Reply with the word ok.")];
        match tokio::time::timeout(std::time::Duration::from_secs(60), c.complete(&ask)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(InferenceError::BadRequest { status: 0, body: "the model didn't answer in a minute".into() }),
        }
        models.extend(missing.iter().map(|n| CachedModel { named: true, ..providers::named_model(spec, n).into() }));
    }
    Ok(models)
}

impl Keys {
    pub fn new(store: Arc<dyn Store>, sealer: Sealer, local: bool) -> Self {
        Self { store, sealer, local }
    }

    fn view(&self, who: &Who, r: &Record) -> View {
        View {
            id: r.id,
            provider: r.provider.clone(),
            provider_name: providers::spec(&r.provider).map_or_else(|| r.provider.clone(), |s| s.name.to_string()),
            label: r.label.clone(),
            owner: r.owner_kind.clone(),
            last4: r.last4.clone(),
            base_url: r.base_url.clone(),
            check: r.check.clone(),
            models: r.models.clone(),
            created: r.created,
            updated: r.updated,
            last_used: r.last_used,
            synced_at: r.synced_at,
            can_manage: who.can_manage(r),
        }
    }

    /// The keys this person may use.
    pub async fn list(&self, who: &Who) -> Result<Vec<View>, KeyError> {
        let all = self.store.list(&who.owners()).await.map_err(|e| KeyError(500, e))?;
        Ok(all.iter().filter(|r| who.can_use(r) && !not_a_model_key(r)).map(|r| self.view(who, r)).collect())
    }

    /// The providers this person's company allows (`None` = any).
    pub async fn policy(&self, who: &Who) -> Result<Option<Vec<String>>, KeyError> {
        match who.company {
            Some(c) => self.store.policy(c).await.map_err(|e| KeyError(500, e)),
            None => Ok(None),
        }
    }

    pub async fn set_policy(&self, who: &Who, allowed: Option<Vec<String>>) -> Result<(), KeyError> {
        let Some(company) = who.company.filter(|_| who.admin) else {
            return Err(KeyError(403, "only a company owner or admin sets which providers it uses".into()));
        };
        let allowed = match allowed {
            Some(list) => {
                let mut ids: Vec<String> = list.into_iter().map(|p| p.trim().to_ascii_lowercase()).collect();
                ids.sort();
                ids.dedup();
                if let Some(p) = ids.iter().find(|p| providers::spec(p).is_none()) {
                    return Err(bad(format!("unknown provider {p:?}")));
                }
                Some(ids)
            }
            None => None,
        };
        self.store.set_policy(company, allowed.as_deref(), who.user).await.map_err(|e| KeyError(500, e))?;
        audit(who, "policy", None, &format!("{:?}", allowed));
        Ok(())
    }

    async fn allowed(&self, who: &Who, provider: &str) -> Result<bool, KeyError> {
        Ok(self.policy(who).await?.is_none_or(|a| a.iter().any(|p| p == provider)))
    }

    /// The account a key opens, checked.
    async fn config(&self, provider: &str, api_key: String, base_url: Option<&str>) -> Result<ProviderConfig, KeyError> {
        // A model server on "this computer" would be the server's own network.
        if !self.local && providers::spec(provider).is_some_and(|s| s.kind == Kind::Local) {
            return Err(bad("models on your own computer work in the CN Security app there, not on this server"));
        }
        let mut cfg = ProviderConfig::new(provider, api_key);
        if let Some(b) = base_url {
            cfg = cfg.with_base_url(b);
        }
        let base = cfg.base().map_err(|e| bad(e.to_string()))?;
        if base_url.is_some() {
            check_address(&base, self.local).await.map_err(bad)?;
        }
        Ok(cfg)
    }

    /// Save a new key, after the provider has accepted it.
    pub async fn add(&self, who: &Who, input: NewKey) -> Result<View, KeyError> {
        let provider = input.provider.trim().to_ascii_lowercase();
        let spec = providers::spec(&provider).ok_or_else(|| bad(format!("unknown provider {provider:?}")))?;
        let owner = if input.company {
            match who.company.filter(|_| who.admin) {
                Some(c) => Owner::Company(c),
                None => return Err(KeyError(403, "only a company owner or admin adds a company key".into())),
            }
        } else {
            Owner::User(who.user)
        };
        if !self.allowed(who, &provider).await? {
            return Err(KeyError(403, format!("your company doesn't allow {}", spec.name)));
        }
        let api_key = input.api_key.trim().to_string();
        if api_key.len() > MAX_KEY_LEN || api_key.chars().any(char::is_control) {
            return Err(bad("that doesn't look like an API key"));
        }
        if api_key.is_empty() && !spec.kind.keyless() {
            return Err(bad("give the API key"));
        }
        let base_url = input.base_url.map(|b| b.trim().to_string()).filter(|b| !b.is_empty());
        if spec.base_url.is_empty() && base_url.is_none() {
            return Err(bad("give the API address"));
        }
        let cfg = self.config(&provider, api_key.clone(), base_url.as_deref()).await?;
        let models = check_models(&cfg, &clean_names(input.models)).await.map_err(|e| check_failed(&e))?;
        let now = crate::projects::now();
        let id = Uuid::new_v4();
        let record = Record {
            id,
            owner_kind: owner.kind().into(),
            owner_id: owner.id(),
            provider: provider.clone(),
            label: clean_label(input.label, spec.name),
            base_url,
            last4: last4(&api_key),
            sealed: self.sealer.seal(id, owner, &provider, &api_key).map_err(|e| KeyError(500, e))?,
            models,
            check: Some(Check { ok: true, at: now, message: None }),
            created_by: who.user,
            created: now,
            updated: now,
            last_used: None,
            synced_at: None,
        };
        self.store.put(&record).await.map_err(|e| KeyError(500, e))?;
        audit(who, "added", Some(&record), "");
        Ok(self.view(who, &record))
    }

    async fn managed(&self, who: &Who, id: Uuid) -> Result<Record, KeyError> {
        match self.store.get(id).await.map_err(|e| KeyError(500, e))?.filter(|r| !not_a_model_key(r)) {
            Some(r) if who.can_manage(&r) => Ok(r),
            Some(r) if who.can_use(&r) => Err(KeyError(403, "only a company owner or admin changes a company key".into())),
            _ => Err(KeyError(404, "no such key".into())),
        }
    }

    /// Change a key's label, key or address. A new key or address is checked first.
    pub async fn update(&self, who: &Who, id: Uuid, change: KeyChange) -> Result<View, KeyError> {
        let mut r = self.managed(who, id).await?;
        if let Some(label) = change.label {
            r.label = clean_label(Some(label), &r.label);
        }
        let new_key = change.api_key.map(|k| k.trim().to_string()).filter(|k| !k.is_empty());
        if new_key.as_ref().is_some_and(|k| k.len() > MAX_KEY_LEN || k.chars().any(char::is_control)) {
            return Err(bad("that doesn't look like an API key"));
        }
        let new_base = change.base_url.map(|b| b.trim().to_string());
        let names = change.models.map(clean_names);
        if new_key.is_some() || new_base.is_some() || names.is_some() {
            let key = match &new_key {
                Some(k) => k.clone(),
                None => self.sealer.unseal(&r).map_err(|e| KeyError(500, e))?,
            };
            let base = match &new_base {
                Some(b) if b.is_empty() => None,
                Some(b) => Some(b.clone()),
                None => r.base_url.clone(),
            };
            if base.is_none() && providers::spec(&r.provider).is_some_and(|s| s.base_url.is_empty()) {
                return Err(bad("give the API address"));
            }
            let cfg = self.config(&r.provider, key.clone(), base.as_deref()).await?;
            let names = names.unwrap_or_else(|| named(&r.models));
            r.models = check_models(&cfg, &names).await.map_err(|e| check_failed(&e))?;
            r.check = Some(Check { ok: true, at: crate::projects::now(), message: None });
            r.base_url = base;
            if new_key.is_some() {
                r.sealed = self.sealer.seal(r.id, r.owner(), &r.provider, &key).map_err(|e| KeyError(500, e))?;
                r.last4 = last4(&key);
            }
        }
        r.updated = crate::projects::now();
        self.store.put(&r).await.map_err(|e| KeyError(500, e))?;
        audit(who, "changed", Some(&r), "");
        Ok(self.view(who, &r))
    }

    pub async fn remove(&self, who: &Who, id: Uuid) -> Result<(), KeyError> {
        let r = self.managed(who, id).await?;
        self.store.delete(id).await.map_err(|e| KeyError(500, e))?;
        audit(who, "removed", Some(&r), "");
        Ok(())
    }

    /// Check a key again and refresh its model list.
    pub async fn test(&self, who: &Who, id: Uuid) -> Result<View, KeyError> {
        let mut r = match self.store.get(id).await.map_err(|e| KeyError(500, e))? {
            Some(r) if who.can_use(&r) && !not_a_model_key(&r) => r,
            _ => return Err(KeyError(404, "no such key".into())),
        };
        let key = self.sealer.unseal(&r).map_err(|e| KeyError(500, e))?;
        let cfg = self.config(&r.provider, key, r.base_url.as_deref()).await?;
        let now = crate::projects::now();
        match check_models(&cfg, &named(&r.models)).await {
            Ok(models) => {
                r.models = models;
                r.check = Some(Check { ok: true, at: now, message: None });
            }
            Err(e) => r.check = Some(Check { ok: false, at: now, message: Some(check_failed(&e).1) }),
        }
        self.store.put(&r).await.map_err(|e| KeyError(500, e))?;
        audit(who, if r.check.as_ref().is_some_and(|c| c.ok) { "checked" } else { "check_failed" }, Some(&r), "");
        Ok(self.view(who, &r))
    }

    /// The provider account a run on `model_key` uses: `key_id` when given,
    /// else this person's newest key for the provider, else their company's.
    /// Records the use.
    /// The secret of the CyberNeurova key a run would use (own before the
    /// company's, the most recently changed first), to check its credit.
    /// Doesn't count as a use.
    pub async fn cyberneurova_secret(&self, who: &Who) -> Option<String> {
        if !self.allowed(who, providers::CYBERNEUROVA).await.ok()? {
            return None;
        }
        let mut usable: Vec<Record> = self
            .store
            .list(&who.owners())
            .await
            .ok()?
            .into_iter()
            .filter(|r| r.provider == providers::CYBERNEUROVA && who.can_use(r))
            .collect();
        usable.sort_by_key(|r| (r.owner_kind != "user", std::cmp::Reverse(r.updated)));
        self.sealer.unseal(&usable.into_iter().next()?).ok()
    }

    pub async fn resolve(&self, who: &Who, model_key: &str, key_id: Option<Uuid>) -> Result<ProviderConfig, KeyError> {
        let (spec, _) = providers::split_model_key(model_key).ok_or_else(|| bad(format!("{model_key:?} is not a provider model")))?;
        if !self.allowed(who, spec.id).await? {
            return Err(KeyError(403, format!("your company doesn't allow {}", spec.name)));
        }
        let mut usable: Vec<Record> = self
            .store
            .list(&who.owners())
            .await
            .map_err(|e| KeyError(500, e))?
            .into_iter()
            .filter(|r| r.provider == spec.id && who.can_use(r))
            .collect();
        let mut r = match key_id {
            Some(id) => usable.into_iter().find(|r| r.id == id).ok_or_else(|| KeyError(404, "no such key".into()))?,
            None => {
                // Own keys before the company's; the most recently changed first.
                // Two keys of one provider (two addresses of your own): the one that has
                // the model first.
                let has = |r: &Record| r.models.iter().any(|m| m.key == model_key);
                usable.sort_by_key(|r| (!has(r), r.owner_kind != "user", std::cmp::Reverse(r.updated)));
                usable.into_iter().next().ok_or_else(|| bad(format!("add a key for {} in Settings to use this model", spec.name)))?
            }
        };
        let key = self.sealer.unseal(&r).map_err(|e| KeyError(500, e))?;
        let cfg = self.config(&r.provider, key, r.base_url.as_deref()).await?;
        // The window learned when the key was checked, after a restart too: without
        // it the engine would assume the provider's default.
        if let Some(m) = r.models.iter().find(|m| m.key == model_key) {
            if !cn_core::models::has_learned_spec(model_key) {
                cn_core::models::record_model_spec(
                    model_key,
                    cn_core::models::LearnedModelSpec {
                        context_tokens: Some(m.context_tokens),
                        served_context_tokens: Some(m.context_tokens),
                        max_output_tokens: Some(m.max_output_tokens),
                        vision: m.vision,
                        ..Default::default()
                    },
                );
            }
        }
        r.last_used = Some(crate::projects::now());
        if let Err(e) = self.store.put(&r).await {
            log::warn!("[model_keys] couldn't record a key's use: {e}");
        }
        Ok(cfg)
    }
}

/// What the local app sends to the cloud app to save a key there.
pub struct ForSync {
    pub provider: String,
    pub label: String,
    pub api_key: String,
    pub base_url: Option<String>,
}

impl Keys {
    /// A personal key, opened, to save to the person's own account on the
    /// cloud app. Local app only: a server never sends a key anywhere.
    pub async fn for_sync(&self, who: &Who, id: Uuid) -> Result<ForSync, KeyError> {
        if !self.local {
            return Err(KeyError(400, "only the local app saves keys to an account".into()));
        }
        let r = self.managed(who, id).await?;
        if r.owner_kind != "user" {
            return Err(bad("only your own keys are saved to your account"));
        }
        // A key for a server on this computer means nothing in the cloud.
        if r.provider == providers::CUSTOM {
            return Err(bad("a custom endpoint's key stays on this computer"));
        }
        Ok(ForSync {
            api_key: self.sealer.unseal(&r).map_err(|e| KeyError(500, e))?,
            provider: r.provider,
            label: r.label,
            base_url: r.base_url,
        })
    }

    pub async fn mark_synced(&self, who: &Who, id: Uuid) -> Result<View, KeyError> {
        let mut r = self.managed(who, id).await?;
        r.synced_at = Some(crate::projects::now());
        self.store.put(&r).await.map_err(|e| KeyError(500, e))?;
        Ok(self.view(who, &r))
    }
}

// ── bug bounty platform tokens ───────────────────────────────────────────────
//
// A person's own token for a bug bounty platform (HackerOne's Hacker API, for
// their private programs) is kept in the same vault, sealed the same way, as a
// record whose provider is `platform:<id>`. The label holds their user name on
// the platform (HackerOne's API needs it with the token). Never a company's.

const PLATFORM_PREFIX: &str = "platform:";

fn is_platform(r: &Record) -> bool {
    r.provider.starts_with(PLATFORM_PREFIX)
}

/// Other sealed things kept in the vault: notification channels (`notify:`).
const NOTIFY_PREFIX: &str = "notify:";

/// Not a model key: a platform token or a notification channel.
fn not_a_model_key(r: &Record) -> bool {
    is_platform(r) || r.provider.starts_with(NOTIFY_PREFIX)
}

/// A platform token as the page sees it.
#[derive(Debug, Serialize)]
pub struct PlatformView {
    pub id: Uuid,
    pub platform: String,
    pub username: String,
    pub last4: String,
    pub check: Option<Check>,
    pub created: u64,
}

impl Keys {
    fn platform_view(r: &Record) -> PlatformView {
        PlatformView {
            id: r.id,
            platform: r.provider.trim_start_matches(PLATFORM_PREFIX).to_string(),
            username: r.label.clone(),
            last4: r.last4.clone(),
            check: r.check.clone(),
            created: r.created,
        }
    }

    async fn own_platform_records(&self, who: &Who) -> Result<Vec<Record>, KeyError> {
        Ok(self
            .store
            .list(&[Owner::User(who.user)])
            .await
            .map_err(|e| KeyError(500, e))?
            .into_iter()
            .filter(|r| is_platform(r) && r.owner_kind == "user" && r.owner_id == who.user)
            .collect())
    }

    /// This person's platform tokens.
    pub async fn platforms(&self, who: &Who) -> Result<Vec<PlatformView>, KeyError> {
        Ok(self.own_platform_records(who).await?.iter().map(Self::platform_view).collect())
    }

    /// Save a platform token the caller has already checked with the platform.
    /// Replaces this person's earlier token for the same platform.
    pub async fn put_platform(&self, who: &Who, platform: &str, username: &str, token: &str) -> Result<PlatformView, KeyError> {
        let token = token.trim();
        if token.is_empty() || token.len() > MAX_KEY_LEN || token.chars().any(char::is_control) {
            return Err(bad("that doesn't look like an API token"));
        }
        for old in self.own_platform_records(who).await? {
            if old.provider == format!("{PLATFORM_PREFIX}{platform}") {
                self.store.delete(old.id).await.map_err(|e| KeyError(500, e))?;
            }
        }
        let now = crate::projects::now();
        let id = Uuid::new_v4();
        let owner = Owner::User(who.user);
        let provider = format!("{PLATFORM_PREFIX}{platform}");
        let record = Record {
            id,
            owner_kind: owner.kind().into(),
            owner_id: owner.id(),
            sealed: self.sealer.seal(id, owner, &provider, token).map_err(|e| KeyError(500, e))?,
            provider,
            label: clean_label(Some(username.to_string()), ""),
            base_url: None,
            last4: last4(token),
            models: Vec::new(),
            check: Some(Check { ok: true, at: now, message: None }),
            created_by: who.user,
            created: now,
            updated: now,
            last_used: None,
            synced_at: None,
        };
        self.store.put(&record).await.map_err(|e| KeyError(500, e))?;
        audit(who, "platform_added", Some(&record), "");
        Ok(Self::platform_view(&record))
    }

    /// This person's token for `platform`: `(username, token)`.
    pub async fn platform_token(&self, who: &Who, platform: &str) -> Result<Option<(String, String)>, KeyError> {
        let want = format!("{PLATFORM_PREFIX}{platform}");
        let Some(r) = self.own_platform_records(who).await?.into_iter().find(|r| r.provider == want) else {
            return Ok(None);
        };
        let token = self.sealer.unseal(&r).map_err(|e| KeyError(500, e))?;
        Ok(Some((r.label.clone(), token)))
    }

    pub async fn remove_platform(&self, who: &Who, id: Uuid) -> Result<(), KeyError> {
        let Some(r) = self.own_platform_records(who).await?.into_iter().find(|r| r.id == id) else {
            return Err(KeyError(404, "no such token".into()));
        };
        self.store.delete(id).await.map_err(|e| KeyError(500, e))?;
        audit(who, "platform_removed", Some(&r), "");
        Ok(())
    }
}

/// A notification channel as the vault keeps it: its settings and secret
/// (a webhook address, a bot token) sealed together.
#[derive(Debug, Clone)]
pub struct SealedChannel {
    pub id: Uuid,
    pub label: String,
    /// The sealed JSON (see `notify::Channel`).
    pub body: String,
    pub created: u64,
}

impl Keys {
    async fn own_notify_records(&self, who: &Who) -> Result<Vec<Record>, KeyError> {
        Ok(self
            .store
            .list(&[Owner::User(who.user)])
            .await
            .map_err(|e| KeyError(500, e))?
            .into_iter()
            .filter(|r| r.provider.starts_with(NOTIFY_PREFIX) && r.owner_kind == "user" && r.owner_id == who.user)
            .collect())
    }

    /// This person's notification channels, unsealed.
    pub async fn channels(&self, who: &Who) -> Result<Vec<SealedChannel>, KeyError> {
        let mut out = Vec::new();
        for r in self.own_notify_records(who).await? {
            let body = self.sealer.unseal(&r).map_err(|e| KeyError(500, e))?;
            out.push(SealedChannel { id: r.id, label: r.label.clone(), body, created: r.created });
        }
        Ok(out)
    }

    /// Keep a channel (`kind`: slack, discord, telegram, webhook) for this person.
    pub async fn put_channel(&self, who: &Who, kind: &str, label: &str, body: &str) -> Result<Uuid, KeyError> {
        if self.own_notify_records(who).await?.len() >= 10 {
            return Err(bad("you already have 10 notification channels"));
        }
        let now = crate::projects::now();
        let id = Uuid::new_v4();
        let owner = Owner::User(who.user);
        let provider = format!("{NOTIFY_PREFIX}{kind}");
        let record = Record {
            id,
            owner_kind: owner.kind().into(),
            owner_id: owner.id(),
            sealed: self.sealer.seal(id, owner, &provider, body).map_err(|e| KeyError(500, e))?,
            provider,
            label: clean_label(Some(label.to_string()), kind),
            base_url: None,
            last4: String::new(),
            models: Vec::new(),
            check: None,
            created_by: who.user,
            created: now,
            updated: now,
            last_used: None,
            synced_at: None,
        };
        self.store.put(&record).await.map_err(|e| KeyError(500, e))?;
        audit(who, "channel_added", Some(&record), "");
        Ok(id)
    }

    pub async fn remove_channel(&self, who: &Who, id: Uuid) -> Result<(), KeyError> {
        let Some(r) = self.own_notify_records(who).await?.into_iter().find(|r| r.id == id) else {
            return Err(KeyError(404, "no such channel".into()));
        };
        self.store.delete(id).await.map_err(|e| KeyError(500, e))?;
        audit(who, "channel_removed", Some(&r), "");
        Ok(())
    }
}

/// Keep a key event in the platform log: the provider, label and last four,
/// never the key.
fn audit(who: &Who, event: &str, r: Option<&Record>, extra: &str) {
    let msg = match r {
        Some(r) => format!("{} {} key \"{}\" …{}{}", r.owner_kind, r.provider, r.label, r.last4, if extra.is_empty() { String::new() } else { format!(" {extra}") }),
        None => extra.to_string(),
    };
    diag::record(diag::Record::new(diag::Level::Info, "keys", event).user(Some(who.user.to_string())).msg(msg));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealer() -> Sealer {
        Sealer::from_bytes(&[7u8; 32]).unwrap()
    }

    fn who() -> Who {
        Who { user: Uuid::from_u128(1), company: Some(Uuid::from_u128(9)), admin: false }
    }

    fn record(s: &Sealer, owner: Owner, provider: &str, key: &str) -> Record {
        let id = Uuid::new_v4();
        Record {
            id,
            owner_kind: owner.kind().into(),
            owner_id: owner.id(),
            provider: provider.into(),
            label: "L".into(),
            base_url: None,
            last4: last4(key),
            sealed: s.seal(id, owner, provider, key).unwrap(),
            models: vec![],
            check: None,
            created_by: Uuid::from_u128(1),
            created: 1,
            updated: 1,
            last_used: None,
            synced_at: None,
        }
    }

    #[test]
    fn a_sealed_key_opens_only_in_its_own_record() {
        let s = sealer();
        let r = record(&s, Owner::User(Uuid::from_u128(1)), "openai", "sk-test-0123456789abcd");
        assert_eq!(s.unseal(&r).unwrap(), "sk-test-0123456789abcd");
        assert!(!String::from_utf8_lossy(&r.sealed).contains("sk-test"));
        // Copied to another owner, record or provider: refused.
        let mut moved = r.clone();
        moved.owner_id = Uuid::from_u128(2);
        assert!(s.unseal(&moved).is_err());
        let mut moved = r.clone();
        moved.id = Uuid::new_v4();
        assert!(s.unseal(&moved).is_err());
        let mut moved = r.clone();
        moved.provider = "deepseek".into();
        assert!(s.unseal(&moved).is_err());
        // Another master key: refused.
        assert!(Sealer::from_bytes(&[8u8; 32]).unwrap().unseal(&r).is_err());
        assert_eq!(r.last4, "abcd");
        assert_eq!(last4("short-key"), "", "a short key shows nothing");
        assert!(!format!("{r:?}").contains("sk-test"));
    }

    #[test]
    fn who_may_use_and_manage() {
        let s = sealer();
        let mine = record(&s, Owner::User(Uuid::from_u128(1)), "openai", "k");
        let theirs = record(&s, Owner::User(Uuid::from_u128(2)), "openai", "k");
        let company = record(&s, Owner::Company(Uuid::from_u128(9)), "openai", "k");
        let other_company = record(&s, Owner::Company(Uuid::from_u128(8)), "openai", "k");
        let member = who();
        assert!(member.can_use(&mine) && member.can_manage(&mine));
        assert!(!member.can_use(&theirs));
        assert!(member.can_use(&company) && !member.can_manage(&company));
        assert!(!member.can_use(&other_company));
        let admin = Who { admin: true, ..member };
        assert!(admin.can_manage(&company) && !admin.can_manage(&other_company));
    }

    #[test]
    fn only_public_addresses_pass_on_a_server() {
        for ip in ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1"] {
            assert!(!public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(public_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn address_checks() {
        assert!(check_address("http://127.0.0.1:11434/v1", true).await.is_ok(), "the local app may use a local server");
        assert!(check_address("http://api.example.com/v1", false).await.is_err(), "https only on a server");
        assert!(check_address("https://127.0.0.1/v1", false).await.is_err());
        assert!(check_address("https://[::1]/v1", false).await.is_err());
        assert!(check_address("https://metadata.internal/v1", false).await.is_err());
        assert!(check_address("https://localhost/v1", false).await.is_err());
        assert!(check_address("https://169.254.169.254/latest", false).await.is_err());
    }

    #[tokio::test]
    async fn the_file_store_keeps_keys_sealed_and_by_owner() {
        let dir = std::env::temp_dir().join(format!("cn_model_keys_{}", Uuid::new_v4()));
        let store = FileStore::new(dir.join("model_keys.json"));
        let s = sealer();
        let me = Owner::User(Uuid::from_u128(1));
        let company = Owner::Company(Uuid::from_u128(9));
        let a = record(&s, me, "openai", "sk-secret-aaaaaaaaaaaaaaaa");
        let b = record(&s, company, "anthropic", "sk-ant-secret-bbbbbbbbbbbb");
        let c = record(&s, Owner::User(Uuid::from_u128(3)), "openai", "sk-secret-cccccccccccccccc");
        for r in [&a, &b, &c] {
            store.put(r).await.unwrap();
        }
        let mine = store.list(&[me, company]).await.unwrap();
        assert_eq!(mine.iter().map(|r| r.id).collect::<Vec<_>>(), vec![a.id, b.id]);
        let text = std::fs::read_to_string(dir.join("model_keys.json")).unwrap();
        assert!(!text.contains("sk-secret") && !text.contains("sk-ant"), "nothing in clear: {text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("model_keys.json")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let back = store.get(a.id).await.unwrap().unwrap();
        assert_eq!(s.unseal(&back).unwrap(), "sk-secret-aaaaaaaaaaaaaaaa");
        assert!(store.delete(a.id).await.unwrap());
        assert!(!store.delete(a.id).await.unwrap());
        store.set_policy(Uuid::from_u128(9), Some(&["anthropic".to_string()]), Uuid::from_u128(1)).await.unwrap();
        assert_eq!(store.policy(Uuid::from_u128(9)).await.unwrap(), Some(vec!["anthropic".to_string()]));
        store.set_policy(Uuid::from_u128(9), None, Uuid::from_u128(1)).await.unwrap();
        assert_eq!(store.policy(Uuid::from_u128(9)).await.unwrap(), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A Keys service over a temp file, with a mock provider at `url`.
    fn keys(local: bool) -> (Keys, PathBuf) {
        let dir = std::env::temp_dir().join(format!("cn_model_keys_{}", Uuid::new_v4()));
        let store = Arc::new(FileStore::new(dir.join("model_keys.json")));
        (Keys::new(store, sealer(), local), dir)
    }

    async fn provider_that_answers(status: u16, body: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let resp = format!("HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        url
    }

    #[tokio::test]
    async fn add_checks_the_key_and_never_returns_it() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let url = provider_that_answers(200, r#"{"data":[{"id":"model-a","context_length":64000}]}"#).await;
        let (k, dir) = keys(true);
        let who = who();
        let view = k
            .add(&who, NewKey { provider: "deepseek".into(), label: Some("  Work ".into()), api_key: "sk-live-1234567890wxyz".into(), base_url: Some(url.clone()), company: false, models: vec![] })
            .await
            .unwrap();
        assert_eq!((view.label.as_str(), view.last4.as_str(), view.owner.as_str()), ("Work", "wxyz", "user"));
        assert_eq!(view.models[0].key, "deepseek:model-a");
        assert!(!serde_json::to_string(&view).unwrap().contains("sk-live"));
        // A run on its model gets the key.
        let cfg = k.resolve(&who, "deepseek:model-a", None).await.unwrap();
        assert_eq!(cfg.api_key, "sk-live-1234567890wxyz");
        assert!(k.list(&who).await.unwrap()[0].last_used.is_some());
        // A model at a provider with no key: told to add one.
        let e = k.resolve(&who, "openai:gpt-x", None).await.unwrap_err();
        assert!(e.1.contains("add a key for OpenAI"), "{e:?}");
        // Only an admin adds a company key.
        let e = k.add(&who, NewKey { provider: "deepseek".into(), label: None, api_key: "k".repeat(20), base_url: Some(url), company: true, models: vec![] }).await.unwrap_err();
        assert_eq!(e.0, 403);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_rejected_key_is_not_saved() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let url = provider_that_answers(401, r#"{"error":{"message":"bad key"}}"#).await;
        let (k, dir) = keys(true);
        let e = k
            .add(&who(), NewKey { provider: "openai".into(), label: None, api_key: "sk-wrong-000000000000".into(), base_url: Some(url), company: false, models: vec![] })
            .await
            .unwrap_err();
        assert_eq!(e, bad("the provider rejected this key"));
        assert!(k.list(&who()).await.unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_server_refuses_a_private_provider_address() {
        let (k, dir) = keys(false);
        let e = k
            .add(&who(), NewKey { provider: "custom".into(), label: None, api_key: String::new(), base_url: Some("http://10.0.0.5:8000/v1".into()), company: false, models: vec![] })
            .await
            .unwrap_err();
        assert_eq!(e.0, 400);
        assert!(e.1.contains("https"), "{e:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn company_keys_and_the_provider_policy() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let url = provider_that_answers(200, r#"{"data":[{"id":"m1"}]}"#).await;
        let (k, dir) = keys(true);
        let admin = Who { admin: true, ..who() };
        let member = Who { user: Uuid::from_u128(2), ..who() };
        let shared = k
            .add(&admin, NewKey { provider: "openrouter".into(), label: None, api_key: "sk-or-shared-0000000000".into(), base_url: Some(url.clone()), company: true, models: vec![] })
            .await
            .unwrap();
        // A member sees and runs on the company key, but can't change it.
        let seen = k.list(&member).await.unwrap();
        assert_eq!(seen.len(), 1);
        assert!(!seen[0].can_manage);
        assert_eq!(k.resolve(&member, "openrouter:m1", None).await.unwrap().api_key, "sk-or-shared-0000000000");
        assert_eq!(k.remove(&member, shared.id).await.unwrap_err().0, 403);
        // The member's own key wins over the company's.
        k.add(&member, NewKey { provider: "openrouter".into(), label: None, api_key: "sk-or-mine-00000000000".into(), base_url: Some(url), company: false, models: vec![] })
            .await
            .unwrap();
        assert_eq!(k.resolve(&member, "openrouter:m1", None).await.unwrap().api_key, "sk-or-mine-00000000000");
        // A policy without OpenRouter stops runs on it.
        assert_eq!(k.set_policy(&member, Some(vec!["anthropic".into()])).await.unwrap_err().0, 403);
        k.set_policy(&admin, Some(vec!["anthropic".into()])).await.unwrap();
        assert_eq!(k.resolve(&member, "openrouter:m1", None).await.unwrap_err().0, 403);
        assert!(k.set_policy(&admin, Some(vec!["nope".into()])).await.is_err());
        k.set_policy(&admin, None).await.unwrap();
        assert!(k.resolve(&member, "openrouter:m1", None).await.is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn platform_tokens_are_sealed_personal_and_kept_apart() {
        let (k, dir) = keys(true);
        let me = who();
        let v = k.put_platform(&me, "hackerone", "alice", "h1-token-0123456789abcd").await.unwrap();
        assert_eq!((v.platform.as_str(), v.username.as_str(), v.last4.as_str()), ("hackerone", "alice", "abcd"));
        // Not a model key: absent from the model-key list and routes.
        assert!(k.list(&me).await.unwrap().is_empty());
        assert_eq!(k.remove(&me, v.id).await.unwrap_err().0, 404);
        assert_eq!(k.platform_token(&me, "hackerone").await.unwrap(), Some(("alice".into(), "h1-token-0123456789abcd".into())));
        // Another member of the company can't use it.
        let other = Who { user: Uuid::from_u128(2), ..me };
        assert_eq!(k.platform_token(&other, "hackerone").await.unwrap(), None);
        // A new token replaces the old one.
        k.put_platform(&me, "hackerone", "alice", "h1-token-second-000000").await.unwrap();
        assert_eq!(k.platforms(&me).await.unwrap().len(), 1);
        let id = k.platforms(&me).await.unwrap()[0].id;
        k.remove_platform(&me, id).await.unwrap();
        assert!(k.platforms(&me).await.unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Against a real Postgres: `CN_TEST_DATABASE_URL=postgres://… cargo test -p cn_web pg_ -- --ignored --test-threads=1`.
    /// Applies both migrations first.
    #[tokio::test]
    #[ignore]
    async fn pg_model_keys_round_trip() {
        let url = std::env::var("CN_TEST_DATABASE_URL").expect("CN_TEST_DATABASE_URL");
        let pool = Arc::new(crate::db::connect(&url).await.unwrap());
        for m in [include_str!("../../../db/migrations/001_security_schema.sql"), include_str!("../../../db/migrations/002_model_keys.sql")] {
            sqlx::raw_sql(m).execute(&*pool).await.unwrap();
        }
        let company = Uuid::new_v4();
        sqlx::query("INSERT INTO cnsecurity.companies (id, name, slug) VALUES ($1, 'T', $2)")
            .bind(company)
            .bind(company.to_string())
            .execute(&*pool)
            .await
            .unwrap();
        let store = PgStore::new(pool.clone());
        let s = sealer();
        let me = Owner::User(Uuid::new_v4());
        let mut a = record(&s, me, "openai", "sk-pg-secret-0000000000");
        a.models = vec![CachedModel { key: "openai:m".into(), id: "m".into(), name: None, context_tokens: 1, max_output_tokens: 1, vision: None, named: false }];
        a.check = Some(Check { ok: true, at: 5, message: None });
        a.created = 1_700_000_000;
        a.updated = 1_700_000_001;
        store.put(&a).await.unwrap();
        let b = record(&s, Owner::Company(company), "anthropic", "sk-ant-pg-0000000000");
        store.put(&b).await.unwrap();
        let got = store.list(&[me, Owner::Company(company)]).await.unwrap();
        assert_eq!(got.len(), 2);
        let back = store.get(a.id).await.unwrap().unwrap();
        assert_eq!(s.unseal(&back).unwrap(), "sk-pg-secret-0000000000");
        assert_eq!((back.created, back.updated, back.models.len(), back.check.clone().unwrap().at), (1_700_000_000, 1_700_000_001, 1, 5));
        a.label = "changed".into();
        a.last_used = Some(1_700_000_100);
        store.put(&a).await.unwrap();
        let back = store.get(a.id).await.unwrap().unwrap();
        assert_eq!((back.label.as_str(), back.last_used), ("changed", Some(1_700_000_100)));
        store.set_policy(company, Some(&["anthropic".to_string()]), me.id()).await.unwrap();
        assert_eq!(store.policy(company).await.unwrap(), Some(vec!["anthropic".to_string()]));
        store.set_policy(company, None, me.id()).await.unwrap();
        assert_eq!(store.policy(company).await.unwrap(), None);
        assert!(store.delete(a.id).await.unwrap() && store.delete(b.id).await.unwrap());
    }
}
