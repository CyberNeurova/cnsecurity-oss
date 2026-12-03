//! Server configuration: one file, environment overrides, secrets kept out of it.
//!
//! Precedence is **environment > config file > defaults**. The file is
//! `CN_CONFIG` when set (and must exist), else `config.toml` next to the binary,
//! then (server) in the working directory and `crates/cn_web/` for a dev run,
//! or (local single-user host) in the app's home folder and never the working
//! directory: see [`config_dirs`]. Unknown fields are errors, so a typo is
//! caught at startup instead of being ignored.
//!
//! Secrets belong only in a **private** config. The service key comes from an
//! environment variable (`[api] key_env`, default `CN_API_KEY`), a mounted file
//! (`[api] key_file`), or an inline `[api] key` in a group/world-inaccessible
//! file (mode 0600 on Unix). Put local secrets in `config.local.toml`, which is
//! gitignored and preferred over `config.toml`; the tracked file must stay
//! keyless. The key is redacted from `Debug` and never logged.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

const DEFAULT_API_BASE: &str = "https://openroute.cyberneurova.com";
const DEFAULT_WORKER_MODEL: &str = "cyberneurova/glm5.3";
const DEFAULT_PLANNER_MODEL: &str = "cyberneurova/qwen3.8-flash";
const DEFAULT_BIND: &str = "127.0.0.1:7700";
const DEFAULT_SUBCALL_PERMITS: usize = 5;
/// Runs going at once on this host, and for one person.
const DEFAULT_MAX_RUNS: usize = 12;
const DEFAULT_MAX_RUNS_PER_USER: usize = 3;
const DEFAULT_MAX_SCAN_SECS: u64 = 3600;
/// A sandbox's programs send at most this many requests a second to one host.
const DEFAULT_REQUESTS_PER_SECOND: f64 = 10.0;

/// The local app stops its sandbox after this long without a run (0 = never).
const DEFAULT_SANDBOX_IDLE_SECS: u64 = 900;

// ---------------------------------------------------------------------------
// File shape
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    #[serde(default)]
    api: FileApi,
    #[serde(default)]
    models: FileModels,
    #[serde(default)]
    server: FileServer,
    #[serde(default)]
    profiles: FileProfiles,
    #[serde(default)]
    signin: FileSignIn,
    #[serde(default)]
    billing: FileBilling,
    #[serde(default)]
    protected: FileProtected,
}

/// `[protected]`: a server operator's extra approval keys (base64 Ed25519
/// public keys). The local app accepts only the keys built into the release.
#[derive(serde::Deserialize, Default, Clone)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct FileProtected {
    pub(crate) approval_keys: String,
}

/// `[billing]`: CN Security plans from the shared payment service. The
/// webhook secret comes only from `CN_BILLING_SECRET`.
#[derive(serde::Deserialize, Default, Clone)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct FileBilling {
    /// Runs need an active plan (servers only; the local app never bills).
    pub(crate) required: bool,
    /// The payment service's plan codes → CN Security's plan ids.
    pub(crate) plans: BTreeMap<String, String>,
    /// Where "Choose a plan" sends a person.
    pub(crate) checkout_url: Option<String>,
    /// The payment service's API (`…/api/v1`), for selling target slots
    /// (`slot_billing.rs`). Its key comes only from `CN_PAYMENT_API_KEY`.
    pub(crate) gateway_url: Option<String>,
    /// Where the payment service sends this server's webhooks.
    pub(crate) webhook_url: Option<String>,
    /// Where the checkout page sends a person after paying.
    pub(crate) return_url: Option<String>,
}

/// `[signin]`: signing in with a CyberNeurova account. Off until `client_id`
/// is set. The client secret (web) comes only from `CN_SIGNIN_SECRET`.
#[derive(serde::Deserialize, Default, Clone)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct FileSignIn {
    /// The account server (default `https://chat.cyberneurova.ai`).
    pub(crate) base: Option<String>,
    pub(crate) client_id: Option<String>,
    /// The web app's callback (`https://<app>/auth/callback`). The local app
    /// makes its own (`http://127.0.0.1:<port>/callback`).
    pub(crate) redirect: Option<String>,
    pub(crate) scopes: Option<String>,
    /// The cloud app a signed-in local app saves keys to (default
    /// `https://cnsecurity.cyberneurova.ai`).
    pub(crate) cloud: Option<String>,
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
// `deny_unknown_fields` is deliberate: it rejects an inline `key = "..."`,
// which is the one thing this file must never hold.
#[serde(deny_unknown_fields)]
struct FileApi {
    base: Option<String>,
    /// Name of the environment variable holding the service key.
    key_env: Option<String>,
    /// File holding the service key (trimmed). For a Docker/K8s secret mount.
    key_file: Option<PathBuf>,
    /// Inline service key. Accepted only from a private file (0600 on Unix);
    /// use `config.local.toml`, never the tracked `config.toml`.
    key: Option<String>,
}

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct FileModels {
    worker: Option<String>,
    planner: Option<String>,
    /// Model id → served context window in tokens.
    #[serde(default)]
    windows: BTreeMap<String, usize>,
    #[serde(default)]
    names: BTreeMap<String, String>,
    /// Models a run falls back on, in order, when its own fails (a person's
    /// choice in the app replaces this). `provider:model` keys run on the
    /// person's own key; others are this server's models.
    #[serde(default)]
    fallbacks: Vec<String>,
    /// People may add their own model keys (default true). A company edition
    /// whose models are all set on the server turns it off: no key pages, the
    /// key API refuses, and runs use only this server's models.
    own_keys: Option<bool>,
}

#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileServer {
    bind: String,
    subcall_permits: usize,
    max_scan_secs: u64,
    /// Local app: stop the sandbox container after this many seconds without a
    /// run (it restarts in about a second when the next run starts). 0 = never.
    sandbox_idle_secs: u64,
    /// Runs going at once on this host (every person together).
    max_runs: usize,
    /// Runs going at once for one person, across all their sessions.
    max_runs_per_user: usize,
    /// Where the server keeps its own state: job workspaces and the engine's
    /// files. Empty = `state/` next to the config file.
    state_dir: String,
    /// Requests per second to one host from a sandbox's programs (curl,
    /// sqlmap, nuclei…), through its recording proxy. 0 = no pacing.
    requests_per_second: f64,
}

impl Default for FileServer {
    fn default() -> Self {
        Self {
            bind: DEFAULT_BIND.to_string(),
            subcall_permits: DEFAULT_SUBCALL_PERMITS,
            max_scan_secs: DEFAULT_MAX_SCAN_SECS,
            sandbox_idle_secs: DEFAULT_SANDBOX_IDLE_SECS,
            max_runs: DEFAULT_MAX_RUNS,
            max_runs_per_user: DEFAULT_MAX_RUNS_PER_USER,
            state_dir: String::new(),
            requests_per_second: DEFAULT_REQUESTS_PER_SECOND,
        }
    }
}

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct FileProfiles {
    dir: String,
}

// ---------------------------------------------------------------------------
// Resolved config
// ---------------------------------------------------------------------------

pub(crate) struct Config {
    pub(crate) api_key: String,
    pub(crate) api_base: String,
    pub(crate) model: String,
    pub(crate) plan_model: String,
    pub(crate) bind: SocketAddr,
    pub(crate) subcall_permits: usize,
    /// Runs going at once on this host, and for one person (`[server]`).
    pub(crate) max_runs: usize,
    pub(crate) max_runs_per_user: usize,
    pub(crate) max_scan_secs: u64,
    /// Local app: seconds without a run before the sandbox is stopped (0 = never).
    pub(crate) sandbox_idle_secs: u64,
    /// Requests per second to one host from the sandbox's programs (0 = no pacing).
    pub(crate) requests_per_second: f64,
    pub(crate) profiles_dir: PathBuf,
    /// The server's own state folder (absolute): `jobs/<id>` workspaces and
    /// `engine/` for the engine's files. A server keeps nothing in a user's
    /// home folder. Unused by the local single-user host.
    pub(crate) state_dir: PathBuf,
    /// Served context windows declared in `[models.windows]`, keyed by model id.
    pub(crate) model_windows: BTreeMap<String, usize>,
    /// Customer-facing model names declared in `[models.names]`.
    pub(crate) model_names: BTreeMap<String, String>,
    /// Models a run falls back on, in order (`[models] fallbacks`).
    pub(crate) model_fallbacks: Vec<String>,
    /// `[models] own_keys` / `CN_OWN_MODEL_KEYS`: may people add their own model keys.
    pub(crate) own_model_keys: bool,
    /// `[signin]`, with the secret from `CN_SIGNIN_SECRET`.
    pub(crate) signin: FileSignIn,
    pub(crate) signin_secret: Option<String>,
    pub(crate) billing: FileBilling,
    pub(crate) billing_secret: Option<String>,
    /// `CN_PAYMENT_API_KEY`: the payment service's API key (slot checkouts).
    pub(crate) payment_api_key: Option<String>,
    /// `CN_OPS_TOKEN`: lets CyberNeurova's admin read `/v1/ops/*` (32+ chars).
    pub(crate) ops_token: Option<String>,
    pub(crate) protected: FileProtected,
    /// Optional — when absent, auth and scope checks are bypassed (dev mode).
    pub(crate) database_url: Option<String>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("api_key", &"<redacted>")
            .field("api_base", &self.api_base)
            .field("model", &self.model)
            .field("plan_model", &self.plan_model)
            .field("bind", &self.bind)
            .field("subcall_permits", &self.subcall_permits)
            .field("max_runs", &self.max_runs)
            .field("max_runs_per_user", &self.max_runs_per_user)
            .field("max_scan_secs", &self.max_scan_secs)
            .field("sandbox_idle_secs", &self.sandbox_idle_secs)
            .field("requests_per_second", &self.requests_per_second)
            .field("profiles_dir", &self.profiles_dir)
            .field("state_dir", &self.state_dir)
            .field("model_windows", &self.model_windows)
            .field("database_url", &self.database_url.as_ref().map(|_| "<set>"))
            .finish()
    }
}

impl Config {
    /// `local` is the single-user host on someone's own machine (`cnsecurity
    /// serve`); it decides where config files may be found. See [`config_dirs`].
    pub(crate) fn load(local: bool) -> Result<Self> {
        Self::load_layered(discover_file(local), discover_local(local), |name| std::env::var(name).ok())
    }

    /// Testable core: an explicit file (if any) plus an environment lookup.
    #[cfg(test)]
    fn load_from(path: Option<PathBuf>, env: impl Fn(&str) -> Option<String>) -> Result<Self> {
        Self::load_layered(path, None, env)
    }

    /// Base `config.toml` with a local `config.local.toml` overlay. The local
    /// file is where secrets belong; it overrides only the keys it sets, so the
    /// base's server/models settings survive.
    fn load_layered(
        base: Option<PathBuf>,
        local: Option<PathBuf>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let mut value = match &base {
            Some(path) => read_toml_value(path)?,
            None => toml::Value::Table(Default::default()),
        };
        let mut key_source = base.clone();
        if let Some(path) = &local {
            let overlay = read_toml_value(path)?;
            if overlay
                .get("api")
                .and_then(|api| api.get("key").or_else(|| api.get("key_file")))
                .is_some()
            {
                key_source = Some(path.clone());
            }
            merge_toml(&mut value, overlay);
        }
        if base.is_none() && local.is_none() {
            log::info!("[config] no config.toml found; using environment and defaults");
        }
        let file_cfg: FileConfig = value
            .try_into()
            .context("parse merged config (config.toml + config.local.toml)")?;
        let profiles_source = base.as_deref().or(local.as_deref());
        Self::from_file_cfg(file_cfg, profiles_source, key_source.as_deref(), env)
    }

    fn from_file_cfg(
        file_cfg: FileConfig,
        profiles_source: Option<&Path>,
        key_source: Option<&Path>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let api_base = env_nonempty(&env, "CN_API_BASE")
            .or_else(|| file_cfg.api.base.clone().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| DEFAULT_API_BASE.to_string());
        let model = env_nonempty(&env, "CN_MODEL")
            .or(file_cfg.models.worker.clone())
            .unwrap_or_else(|| DEFAULT_WORKER_MODEL.to_string());
        let plan_model = env_nonempty(&env, "CN_PLAN_MODEL")
            .or(file_cfg.models.planner.clone())
            .unwrap_or_else(|| DEFAULT_PLANNER_MODEL.to_string());
        let bind_str = env_nonempty(&env, "CN_BIND")
            .or_else(|| Some(file_cfg.server.bind.clone()).filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| DEFAULT_BIND.to_string());
        let subcall_permits = match env_nonempty(&env, "CN_SUBCALL_PERMITS") {
            Some(raw) => parse_num("CN_SUBCALL_PERMITS", &raw)?,
            None => file_cfg.server.subcall_permits,
        };
        let max_runs = match env_nonempty(&env, "CN_MAX_RUNS") {
            Some(raw) => parse_num("CN_MAX_RUNS", &raw)?,
            None => file_cfg.server.max_runs,
        };
        let max_runs_per_user = match env_nonempty(&env, "CN_MAX_RUNS_PER_USER") {
            Some(raw) => parse_num("CN_MAX_RUNS_PER_USER", &raw)?,
            None => file_cfg.server.max_runs_per_user,
        };
        let max_scan_secs = match env_nonempty(&env, "CN_MAX_SCAN_SECS") {
            Some(raw) => parse_num("CN_MAX_SCAN_SECS", &raw)?,
            None => file_cfg.server.max_scan_secs,
        };
        let sandbox_idle_secs = match env_nonempty(&env, "CN_SANDBOX_IDLE_SECS") {
            Some(raw) => parse_num("CN_SANDBOX_IDLE_SECS", &raw)?,
            None => file_cfg.server.sandbox_idle_secs,
        };
        let requests_per_second: f64 = match env_nonempty(&env, "CN_REQUESTS_PER_SECOND") {
            Some(raw) => parse_num("CN_REQUESTS_PER_SECOND", &raw)?,
            None => file_cfg.server.requests_per_second,
        };
        if !(requests_per_second.is_finite() && requests_per_second >= 0.0) {
            anyhow::bail!("requests_per_second must be 0 (no pacing) or more");
        }
        let profiles_dir = resolve_profiles_dir(&file_cfg.profiles.dir, profiles_source, &env);
        let state_dir = resolve_state_dir(&file_cfg.server.state_dir, profiles_source, &env);
        let database_url = env_nonempty(&env, "DATABASE_URL");
        let api_key = resolve_api_key(&file_cfg.api, &env, key_source)?;

        let cfg = Self {
            api_key,
            api_base,
            model,
            plan_model,
            bind: bind_str
                .parse()
                .with_context(|| format!("invalid bind address {bind_str:?} (want IP:PORT)"))?,
            subcall_permits,
            max_runs,
            max_runs_per_user,
            max_scan_secs,
            sandbox_idle_secs,
            requests_per_second,
            profiles_dir,
            state_dir,
            model_windows: file_cfg.models.windows,
            model_names: file_cfg.models.names,
            model_fallbacks: file_cfg.models.fallbacks,
            own_model_keys: match env_nonempty(&env, "CN_OWN_MODEL_KEYS").as_deref() {
                Some("0" | "false" | "no" | "off") => false,
                Some(_) => true,
                None => file_cfg.models.own_keys.unwrap_or(true),
            },
            signin: FileSignIn {
                client_id: env_nonempty(&env, "CN_SIGNIN_CLIENT_ID").or(file_cfg.signin.client_id.clone()),
                ..file_cfg.signin.clone()
            },
            signin_secret: env_nonempty(&env, "CN_SIGNIN_SECRET"),
            billing: file_cfg.billing.clone(),
            protected: file_cfg.protected.clone(),
            billing_secret: env_nonempty(&env, "CN_BILLING_SECRET"),
            payment_api_key: env_nonempty(&env, "CN_PAYMENT_API_KEY"),
            ops_token: env_nonempty(&env, "CN_OPS_TOKEN"),
            database_url,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        let mut errors: Vec<String> = Vec::new();

        match url::Url::parse(&self.api_base) {
            Ok(u) if u.scheme() == "https" => {}
            Ok(u) if u.scheme() == "http" && is_loopback_host(u.host_str()) => {}
            Ok(_) => errors.push(format!(
                "api base {:?} must be https (http is allowed only for localhost)",
                self.api_base
            )),
            Err(e) => errors.push(format!("api base {:?} is not a URL: {e}", self.api_base)),
        }
        if self.subcall_permits == 0 || self.subcall_permits > 256 {
            errors.push(format!(
                "subcall_permits must be 1..=256 (got {})",
                self.subcall_permits
            ));
        }
        if self.max_runs == 0 || self.max_runs > 1000 {
            errors.push(format!("max_runs must be 1..=1000 (got {})", self.max_runs));
        }
        if self.max_runs_per_user == 0 || self.max_runs_per_user > self.max_runs {
            errors.push(format!(
                "max_runs_per_user must be 1..=max_runs ({}) (got {})",
                self.max_runs, self.max_runs_per_user
            ));
        }
        if !(60..=86_400).contains(&self.max_scan_secs) {
            errors.push(format!(
                "max_scan_secs must be 60..=86400 (got {})",
                self.max_scan_secs
            ));
        }
        for (id, tokens) in &self.model_windows {
            if *tokens == 0 || *tokens > 10_000_000 {
                errors.push(format!(
                    "models.windows[{id:?}] must be 1..=10000000 (got {tokens})"
                ));
            }
        }
        if !self.profiles_dir.as_os_str().is_empty() && !self.profiles_dir.is_dir() {
            errors.push(format!(
                "profiles dir {} does not exist (set CN_PROFILES_DIR or [profiles] dir)",
                self.profiles_dir.display()
            ));
        }
        if let Some(db) = &self.database_url {
            if !db.starts_with("postgres://") && !db.starts_with("postgresql://") {
                errors.push("DATABASE_URL must start with postgres:// or postgresql://".to_string());
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            bail!("invalid configuration:\n  - {}", errors.join("\n  - "))
        }
    }
}

/// Learn model metadata from the gateway's OpenAI-compatible `GET /v1/models`.
/// Shared with the CLI through `cn_core::models`.
pub(crate) async fn discover_models(cfg: &Config) -> usize {
    if cfg.api_key.is_empty() {
        return 0;
    }
    match cn_core::models::learn_gateway_models(&cfg.api_base, &cfg.api_key).await {
        Ok(n) => {
            log::info!("[config] learned {n} model(s) from {}/v1/models", cfg.api_base.trim_end_matches('/'));
            n
        }
        Err(e) => {
            log::warn!("[config] {e}");
            0
        }
    }
}

/// Teach the engine the served context window for models it doesn't ship with.
///
/// Model ids are provider data (`cyberneurova/glm5.3`, a self-hosted name), so
/// an id the engine doesn't know falls back to 20K — compaction fires far too
/// early and output tokens are capped as a side effect. The host knows its
/// gateway, so it seeds the real windows from `[models.windows]`. An unknown id
/// is warned about rather than silently degraded.
pub(crate) fn seed_model_windows(cfg: &Config) {
    for (id, tokens) in &cfg.model_windows {
        cn_core::models::record_model_spec(
            id,
            cn_core::models::LearnedModelSpec {
                context_tokens: Some(*tokens),
                served_context_tokens: Some(*tokens),
                ..Default::default()
            },
        );
        log::info!("[config] model window: {id} = {tokens} tokens");
    }
    for (role, id) in [("worker", &cfg.model), ("planner", &cfg.plan_model)] {
        let known = cfg.model_windows.contains_key(id)
            || cn_core::models::MODELS.iter().any(|m| m.id == id)
            || cn_core::models::max_output_tokens_for(id).is_some();
        if !known {
            log::warn!(
                "[config] no context window for {role} model '{id}' — the engine will assume {} tokens; add it under [models.windows] in config.toml",
                cn_core::models::DEFAULT_CONTEXT_TOKENS
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn env_nonempty(env: &impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    env(name).map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn parse_num<T: std::str::FromStr>(name: &str, raw: &str) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    raw.parse()
        .map_err(|e| anyhow::anyhow!("{name}={raw:?} is invalid: {e}"))
}

fn is_loopback_host(host: Option<&str>) -> bool {
    matches!(host, Some("localhost") | Some("127.0.0.1") | Some("[::1]") | Some("::1"))
}

/// Env var first, then a secret file. There is no inline-key path on purpose.
fn resolve_api_key(
    api: &FileApi,
    env: &impl Fn(&str) -> Option<String>,
    source: Option<&Path>,
) -> Result<String> {
    let env_name = api.key_env.as_deref().unwrap_or("CN_API_KEY");
    if let Some(key) = env_nonempty(env, env_name) {
        return Ok(key);
    }
    if let Some(raw_path) = &api.key_file {
        let path = if raw_path.is_relative() {
            source
                .and_then(|p| p.parent())
                .map(|dir| dir.join(raw_path))
                .unwrap_or_else(|| raw_path.clone())
        } else {
            raw_path.clone()
        };
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("read api key file {}", path.display()))?;
        let key = raw.trim().to_string();
        if key.is_empty() {
            bail!("api key file {} is empty", path.display());
        }
        warn_if_key_file_is_readable(&path);
        return Ok(key);
    }
    if let Some(key) = api.key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
        let Some(source) = source else {
            bail!("an inline [api] key needs a config file");
        };
        ensure_private_config(source)?;
        return Ok(key.to_string());
    }
    // No service key is a valid setup: each person then runs CyberNeurova models
    // on their own CyberNeurova API key, added in Settings → Models & keys.
    log::warn!(
        "[config] no service API key ({env_name}, [api] key_file or a private [api] key): \
         runs use each person's own CyberNeurova key from Settings"
    );
    Ok(String::new())
}

/// Refuse an inline secret from a file other users can read. Git checks files
/// out with the umask (usually 644), so a committed key fails here rather than
/// leaking.
fn ensure_private_config(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("stat config file {}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            bail!(
                "inline [api] key in {} is group/world readable (mode {:o}); \
                 chmod 600 it, or use [api] key_file / an environment variable",
                path.display(),
                mode & 0o777
            );
        }
    }
    #[cfg(not(unix))]
    {
        log::warn!(
            "[config] inline API key in {} — restrict the file permissions yourself",
            path.display()
        );
    }
    Ok(())
}

fn warn_if_key_file_is_readable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                log::warn!(
                    "[config] api key file {} is group/world readable (mode {:o}); prefer 0600",
                    path.display(),
                    mode & 0o777
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn read_toml_value(path: &Path) -> Result<toml::Value> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read config file {}", path.display()))?;
    toml::from_str(&raw).with_context(|| format!("parse config file {}", path.display()))
}

fn merge_toml(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base), toml::Value::Table(overlay)) => {
            for (key, value) in overlay {
                if let Some(existing) = base.get_mut(&key) {
                    merge_toml(existing, value);
                } else {
                    base.insert(key, value);
                }
            }
        }
        (base, overlay) => *base = overlay,
    }
}

/// The folders a config file may be found in, most specific first.
///
/// A **server** is started by its operator from a folder they control, so it
/// keeps the working directory (and the dev path under it).
///
/// The **local** host runs on a user's machine from whatever folder they happen
/// to be in, often a project they cloned to look at. A `config.toml` there is
/// not theirs: it could point the gateway base at another server, which would
/// then be sent their API key. So the local host never looks in the working
/// directory: only next to the binary and in the app's own home folder.
fn config_dirs(local: bool, exe_dir: Option<PathBuf>, home: Option<PathBuf>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = exe_dir.into_iter().collect();
    if local {
        dirs.extend(home);
    } else {
        dirs.push(PathBuf::from("."));
        dirs.push(PathBuf::from("crates/cn_web"));
    }
    dirs
}

fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok()?.parent().map(Path::to_path_buf)
}

/// The app's home folder (`~/.cnsecurity`, or `$CN_HOME`).
pub(crate) fn app_home() -> Option<PathBuf> {
    std::env::var_os("CN_HOME")
        .filter(|v| !v.to_string_lossy().trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|h| h.join(cn_security::identity().home_dir_name)))
}

/// Where saved logins are kept, and (local only) where their key file may be
/// made: `accounts` in the app's home folder locally; `accounts` in the state
/// folder on a server, whose key comes only from `CN_ACCOUNTS_KEY`.
pub fn accounts_dirs(local: bool, state_dir: &Path) -> (PathBuf, Option<PathBuf>) {
    if local {
        if let Some(home) = app_home() {
            return (home.join("accounts"), Some(home));
        }
    }
    (state_dir.join("accounts"), None)
}

/// Where own model keys are kept when there is no database, and (local only)
/// where their master key file may be made: the app's home folder locally;
/// the state folder on a server, whose master key comes only from `CN_KEYS_KEY`.
pub fn model_keys_paths(local: bool, state_dir: &Path) -> (PathBuf, Option<PathBuf>) {
    if local {
        if let Some(home) = app_home() {
            return (home.join("model_keys.json"), Some(home));
        }
    }
    (state_dir.join("model_keys.json"), None)
}

/// Where the bug bounty program lists are cached: the app's home folder
/// locally, the state folder on a server.
pub fn programs_dir(local: bool, state_dir: &Path) -> PathBuf {
    if local {
        if let Some(home) = app_home() {
            return home.join("programs");
        }
    }
    state_dir.join("programs")
}

/// Where the platform log is kept: `$CN_LOG_DIR`; else, on a server, `logs`
/// in its state folder (a server keeps nothing in a home folder); else, for
/// the local app, `logs` in the app's home folder.
pub fn logs_dir(local: bool, state_dir: &Path) -> PathBuf {
    if let Some(dir) = std::env::var_os("CN_LOG_DIR").filter(|v| !v.to_string_lossy().trim().is_empty()) {
        return PathBuf::from(dir);
    }
    if !local {
        return state_dir.join("logs");
    }
    app_home()
        .map(|h| h.join("logs"))
        .or_else(|| exe_dir().map(|d| d.join("logs")))
        .unwrap_or_else(|| PathBuf::from("logs"))
}

/// Where the single-user host (the `cnsecurity` CLI and `cnsecurity serve`)
/// looks for `config.toml` / `config.local.toml`: next to the binary, then the
/// app's home folder. Never the working directory.
pub fn user_config_dirs() -> Vec<PathBuf> {
    config_dirs(true, exe_dir(), app_home())
}

fn first_existing(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    dirs.iter().map(|d| d.join(name)).find(|p| p.is_file())
}

/// Config files sitting in the working directory that the local host did NOT
/// load, so it can say so instead of leaving the user to wonder.
pub fn ignored_cwd_configs() -> Vec<PathBuf> {
    let trusted = user_config_dirs();
    let here = std::env::current_dir().ok();
    // Running from a trusted folder: those files were loaded, not ignored.
    if here.as_ref().is_some_and(|h| trusted.iter().any(|d| same_dir(d, h))) {
        return Vec::new();
    }
    ["config.toml", "config.local.toml"]
        .into_iter()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .collect()
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

fn discover_file(local: bool) -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("CN_CONFIG") {
        return Some(PathBuf::from(explicit));
    }
    first_existing(&config_dirs(local, exe_dir(), app_home()), "config.toml")
}

/// The local secret overlay. Ignored when `CN_CONFIG` names one explicit file.
fn discover_local(local: bool) -> Option<PathBuf> {
    if std::env::var_os("CN_CONFIG").is_some() {
        return None;
    }
    first_existing(&config_dirs(local, exe_dir(), app_home()), "config.local.toml")
}

fn resolve_profiles_dir(
    configured: &str,
    source: Option<&Path>,
    env: &impl Fn(&str) -> Option<String>,
) -> PathBuf {
    if let Some(raw) = env_nonempty(env, "CN_PROFILES_DIR") {
        return PathBuf::from(raw);
    }
    let configured = configured.trim();
    if !configured.is_empty() {
        let path = PathBuf::from(configured);
        if path.is_relative() {
            if let Some(dir) = source.and_then(|s| s.parent()) {
                return dir.join(path);
            }
        }
        return path;
    }
    default_profiles_dir()
}

/// `CN_STATE_DIR`, then `[server] state_dir` (relative to the config file),
/// then `state/` next to the config file, else under the working directory.
/// Always absolute: it is bind-mounted into job containers.
fn resolve_state_dir(
    configured: &str,
    source: Option<&Path>,
    env: &impl Fn(&str) -> Option<String>,
) -> PathBuf {
    let base = source
        .and_then(|s| s.parent())
        .map(Path::to_path_buf)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("."));
    let chosen = env_nonempty(env, "CN_STATE_DIR")
        .map(PathBuf::from)
        .or_else(|| Some(configured.trim()).filter(|c| !c.is_empty()).map(|c| base.join(c)))
        .unwrap_or_else(|| base.join("state"));
    std::path::absolute(&chosen).unwrap_or(chosen)
}

/// The folder next to the binary, else empty: the profiles built in. Never the
/// working directory, which can be someone else's repository.
fn default_profiles_dir() -> PathBuf {
    exe_dir().map(|d| d.join("profiles")).filter(|p| p.is_dir()).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// An absolute path on this system (`/opt` has no drive on Windows).
    fn abs(p: &str) -> PathBuf {
        PathBuf::from(if cfg!(windows) { format!("C:{p}") } else { p.to_string() })
    }

    #[test]
    fn the_local_host_never_reads_config_from_the_working_directory() {
        let exe = Some(abs("/opt/app/bin"));
        let home = Some(abs("/home/me/.cnsecurity"));
        let local = config_dirs(true, exe.clone(), home.clone());
        assert_eq!(local, [abs("/opt/app/bin"), abs("/home/me/.cnsecurity")]);
        assert!(local.iter().all(|d| d.is_absolute()), "a relative folder is the working directory: {local:?}");

        // A server keeps its operator's working directory.
        let server = config_dirs(false, exe, home);
        assert!(server.contains(&PathBuf::from(".")));
        assert!(!server.contains(&abs("/home/me/.cnsecurity")));
    }

    #[test]
    fn the_state_folder_is_absolute_and_follows_the_config_file() {
        let none = |_: &str| None;
        let cfg = &abs("/opt/app/config.toml");
        assert_eq!(resolve_state_dir("", Some(cfg.as_path()), &none), abs("/opt/app/state"));
        assert_eq!(resolve_state_dir("data/jobs", Some(cfg.as_path()), &none), abs("/opt/app/data/jobs"));
        assert_eq!(resolve_state_dir(&abs("/srv/cn").to_string_lossy(), Some(cfg.as_path()), &none), abs("/srv/cn"));
        let env = |name: &str| (name == "CN_STATE_DIR").then(|| abs("/var/lib/cn").to_string_lossy().into_owned());
        assert_eq!(resolve_state_dir("data", Some(cfg.as_path()), &env), abs("/var/lib/cn"));
        // No config file: under where it was started, still absolute.
        assert!(resolve_state_dir("", None, &none).is_absolute());
    }

    #[test]
    fn the_first_folder_that_has_the_file_wins() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        std::fs::write(b.path().join("config.toml"), "").unwrap();
        let dirs = [a.path().to_path_buf(), b.path().to_path_buf()];
        assert_eq!(first_existing(&dirs, "config.toml"), Some(b.path().join("config.toml")));
        assert_eq!(first_existing(&dirs, "config.local.toml"), None);
        std::fs::write(a.path().join("config.toml"), "").unwrap();
        assert_eq!(first_existing(&dirs, "config.toml"), Some(a.path().join("config.toml")));
    }

    /// A config with a valid profiles dir, then `extra` appended.
    fn config_file(dir: &TempDir, extra: &str) -> PathBuf {
        let profiles = dir.path().join("profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            format!(
                "[server]\nbind = \"127.0.0.1:0\"\nsubcall_permits = 2\nmax_scan_secs = 120\n\
                 [profiles]\ndir = {:?}\n{extra}",
                profiles.display().to_string()
            ),
        )
        .unwrap();
        path
    }

    fn key_env(name: &str) -> Option<String> {
        (name == "CN_API_KEY").then(|| "sk-test".to_string())
    }

    #[test]
    fn a_relative_profiles_dir_resolves_against_the_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let profiles = dir.path().join("profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[profiles]\ndir = \"profiles\"\n").unwrap();
        let cfg = Config::load_from(Some(path), key_env).unwrap();
        assert_eq!(cfg.profiles_dir, profiles);
    }

    #[cfg(unix)]
    #[test]
    fn a_local_key_does_not_drop_base_settings() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let base = config_file(&dir, "");
        let local = dir.path().join("config.local.toml");
        std::fs::write(&local, "[api]\nkey = \"sk-local\"\n").unwrap();
        std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o600)).unwrap();

        let cfg = Config::load_layered(Some(base), Some(local), |_| None).unwrap();
        assert_eq!(cfg.api_key, "sk-local");
        assert_eq!(cfg.bind, "127.0.0.1:0".parse().unwrap());
        assert_eq!(cfg.subcall_permits, 2);
    }

    #[test]
    fn own_model_keys_can_be_turned_off_by_file_or_env() {
        let dir = tempfile::tempdir().unwrap();
        let on = Config::load_layered(Some(config_file(&dir, "")), None, |_| None).unwrap();
        assert!(on.own_model_keys, "on by default");
        let off = Config::load_layered(Some(config_file(&dir, "[models]\nown_keys = false\n")), None, |_| None).unwrap();
        assert!(!off.own_model_keys);
        let env_off = Config::load_layered(Some(config_file(&dir, "")), None, |k| (k == "CN_OWN_MODEL_KEYS").then(|| "0".to_string())).unwrap();
        assert!(!env_off.own_model_keys);
    }

    #[test]
    fn the_shipped_config_file_parses() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.toml");
        let raw = std::fs::read_to_string(&path).unwrap();
        let _: FileConfig = toml::from_str(&raw)
            .unwrap_or_else(|e| panic!("{} does not parse: {e}", path.display()));
    }

    #[test]
    fn env_key_is_used_and_redacted() {
        let dir = tempfile::tempdir().unwrap();
        let path = config_file(&dir, "");
        let cfg = Config::load_from(Some(path), key_env).unwrap();
        assert_eq!(cfg.api_key, "sk-test");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("sk-test"), "the key leaked into Debug: {dbg}");
    }

    #[test]
    fn key_file_is_used_when_env_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        std::fs::write(&key, "  sk-from-file\n").unwrap();
        let path = config_file(&dir, &format!("[api]\nkey_file = {:?}\n", key.display().to_string()));
        let cfg = Config::load_from(Some(path), |_| None).unwrap();
        assert_eq!(cfg.api_key, "sk-from-file");
    }

    #[test]
    fn no_service_key_is_allowed() {
        // Each person's own CyberNeurova key (Settings) is then used instead.
        let dir = tempfile::tempdir().unwrap();
        let path = config_file(&dir, "");
        let cfg = Config::load_from(Some(path), |_| None).unwrap();
        assert!(cfg.api_key.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn an_inline_key_in_a_shared_file_is_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = config_file(&dir, "[api]\nkey = \"sk-inline\"\n");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = Config::load_from(Some(path), |_| None).unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains("group/world") || err.contains("chmod 600"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn an_inline_key_in_a_private_file_is_used() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = config_file(&dir, "[api]\nkey = \"sk-private\"\n");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let cfg = Config::load_from(Some(path), |_| None).unwrap();
        assert_eq!(cfg.api_key, "sk-private");
    }

    #[test]
    fn bad_numbers_and_caps_are_reported_together() {
        let dir = tempfile::tempdir().unwrap();
        let profiles = dir.path().join("profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            format!(
                "[server]\nbind = \"127.0.0.1:0\"\nsubcall_permits = 0\nmax_scan_secs = 5\n\
                 [profiles]\ndir = {:?}\n[models.windows]\n\"m\" = 0\n",
                profiles.display().to_string()
            ),
        )
        .unwrap();
        let err = Config::load_from(Some(path), key_env).unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains("subcall_permits"), "{err}");
        assert!(err.contains("max_scan_secs"), "{err}");
        assert!(err.contains("models.windows"), "{err}");
    }

    #[test]
    fn http_is_only_allowed_on_loopback() {
        let dir = tempfile::tempdir().unwrap();
        let profiles = dir.path().join("profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            format!(
                "[api]\nbase = \"http://openroute.example.test\"\n\
                 [profiles]\ndir = {:?}\n",
                profiles.display().to_string()
            ),
        )
        .unwrap();
        let err = Config::load_from(Some(path), key_env).unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains("https"), "{err}");
    }

    #[test]
    fn env_overrides_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = config_file(&dir, "");
        let cfg = Config::load_from(Some(path), |name| match name {
            "CN_API_KEY" => Some("sk-env".into()),
            "CN_SUBCALL_PERMITS" => Some("7".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.api_key, "sk-env");
        assert_eq!(cfg.subcall_permits, 7);
    }
}
