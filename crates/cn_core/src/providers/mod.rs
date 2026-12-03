//! Model providers reached with the user's own API key.
//!
//! The CyberNeurova API stays the default path (`OauthCompleter`,
//! `ApiKeyCompleter`). This module adds the other providers a host can offer:
//! Claude, OpenAI, Gemini, Bedrock, Azure and the rest ([`PROVIDERS`]), any
//! endpoint that speaks OpenAI's or Anthropic's API, and model servers on the
//! person's own computer (Ollama, LM Studio). A host keeps the keys (encrypted, in its
//! own store) and hands one to [`completer`] per run; the engine never stores
//! a key and never puts one in a prompt, a log or an event.
//!
//! Two wire formats cover them all:
//! - **OpenAI-compatible** (`openai.rs`): every provider but Anthropic, through
//!   the existing [`ChatCompletionsClient`] with small per-provider tweaks
//!   ([`Quirks`]).
//! - **Anthropic Messages** (`anthropic.rs`): Claude's native API, with native
//!   tool calls and prompt caching.
//!
//! # Model keys
//!
//! The same model name can exist at two providers (OpenRouter re-serves most of
//! the others), and the engine caches context windows by model id. So a host
//! names a provider model by its KEY, `provider:model` (see [`model_key`]): the
//! key is what goes in `HeadlessConfig`'s model and what the window cache is
//! keyed by, and the completer sends the bare model name on the wire.

mod anthropic;
pub mod failover;
mod openai;

use std::sync::Arc;

use crate::auth::inference::{ChatCompletionsClient, InferenceError};
use crate::tools::Completer;

pub use anthropic::AnthropicCompleter;
pub use openai::CompatCompleter;

/// Which request format a provider speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wire {
    /// `POST {base}/chat/completions`, Bearer key.
    OpenAi,
    /// `POST {base}/messages`, `x-api-key` header.
    Anthropic,
}

/// Where an OpenAI-compatible provider differs from OpenAI's own API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quirks {
    /// Send the output cap as `max_completion_tokens` (OpenAI's reasoning models
    /// refuse `max_tokens`) rather than `max_tokens`.
    pub max_completion_tokens: bool,
    /// Accepts `stream_options: {include_usage: true}`. Strict providers reject
    /// unknown fields, so it is only sent where it is known to work; without it
    /// a cut-off reply is still caught by `finish_reason: "length"`.
    pub stream_usage: bool,
    /// Honours `tool_choice: "required"`. Where it doesn't, the engine's
    /// "you must call a tool now" request is sent as `auto` instead.
    pub tool_choice_required: bool,
}

const STRICT: Quirks = Quirks { max_completion_tokens: false, stream_usage: false, tool_choice_required: false };
const FULL: Quirks = Quirks { max_completion_tokens: false, stream_usage: true, tool_choice_required: true };

/// What sort of connection a provider is: a host groups its menus by this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// CyberNeurova's own API.
    CyberNeurova,
    /// A provider at a known address, with the person's key.
    Cloud,
    /// A known provider whose address is each customer's own (Azure).
    OwnAddress,
    /// Any address the person gives; a key is optional.
    Custom,
    /// A model server on the person's own computer; no key. Never on a shared
    /// server, where it would be the server's own network.
    Local,
}

impl Kind {
    /// Works without a key.
    pub fn keyless(self) -> bool {
        matches!(self, Kind::Custom | Kind::Local)
    }
}

/// One provider the engine knows how to reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderSpec {
    /// Stable id, used in model keys and by hosts to store keys: `anthropic`.
    pub id: &'static str,
    /// Display name: `Claude (Anthropic)`.
    pub name: &'static str,
    pub kind: Kind,
    pub wire: Wire,
    /// API base, without a trailing slash. Empty for [`CUSTOM`]: the host must
    /// supply one.
    pub base_url: &'static str,
    /// Where a user creates a key (shown next to the key field).
    pub keys_url: &'static str,
    pub quirks: Quirks,
    /// Context window assumed for a model whose list entry doesn't say.
    /// Deliberately conservative: a window that is too small only compacts
    /// early, while one too large overflows (which the engine then measures
    /// and recovers from).
    pub default_window: usize,
    /// Output cap assumed for a model whose list entry doesn't say. Valid for
    /// every current model at that provider, since a cap above a model's own
    /// limit is refused outright.
    pub default_max_output: usize,
}

pub const CUSTOM: &str = "custom";

/// The same, for an endpoint that speaks Anthropic's Messages API.
pub const CUSTOM_ANTHROPIC: &str = "custom-anthropic";

/// Model servers on the person's own computer.
pub const OLLAMA: &str = "ollama";
pub const LM_STUDIO: &str = "lmstudio";

/// The id of CyberNeurova's own API (an OpenRoute `sk-cnor-…` key): the
/// default models, on the person's own CyberNeurova account.
pub const CYBERNEUROVA: &str = "cyberneurova";

/// Every provider, in the order a picker should list them.
pub const PROVIDERS: &[ProviderSpec] = &[
    ProviderSpec {
        id: CYBERNEUROVA,
        name: "CyberNeurova",
        kind: Kind::CyberNeurova,
        wire: Wire::OpenAi,
        base_url: "https://openroute.cyberneurova.com/v1",
        keys_url: "https://openroute.cyberneurova.com",
        // The CyberNeurova API enforces `tool_choice: "required"`.
        quirks: Quirks { tool_choice_required: true, ..STRICT },
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "anthropic",
        name: "Claude (Anthropic)",
        kind: Kind::Cloud,
        wire: Wire::Anthropic,
        base_url: "https://api.anthropic.com/v1",
        keys_url: "https://console.anthropic.com/settings/keys",
        quirks: FULL,
        default_window: 200_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "openai",
        name: "OpenAI",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://api.openai.com/v1",
        keys_url: "https://platform.openai.com/api-keys",
        quirks: Quirks { max_completion_tokens: true, ..FULL },
        default_window: 128_000,
        default_max_output: 16_384,
    },
    ProviderSpec {
        id: "google",
        name: "Gemini (Google)",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://generativelanguage.googleapis.com/v1beta/openai",
        keys_url: "https://aistudio.google.com/apikey",
        quirks: Quirks { tool_choice_required: true, ..STRICT },
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "xai",
        name: "Grok (xAI)",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://api.x.ai/v1",
        keys_url: "https://console.x.ai",
        quirks: FULL,
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "mistral",
        name: "Mistral",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://api.mistral.ai/v1",
        keys_url: "https://console.mistral.ai/api-keys",
        quirks: Quirks { tool_choice_required: true, ..STRICT },
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "deepseek",
        name: "DeepSeek",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://api.deepseek.com/v1",
        keys_url: "https://platform.deepseek.com/api_keys",
        quirks: FULL,
        default_window: 64_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "moonshot",
        name: "Kimi (Moonshot AI)",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://api.moonshot.ai/v1",
        keys_url: "https://platform.moonshot.ai/console/api-keys",
        quirks: Quirks { stream_usage: true, ..STRICT },
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "qwen",
        name: "Qwen (Alibaba Cloud)",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        keys_url: "https://modelstudio.console.alibabacloud.com",
        quirks: Quirks { stream_usage: true, ..STRICT },
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "zhipu",
        name: "GLM (Z.ai)",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://api.z.ai/api/paas/v4",
        keys_url: "https://z.ai/manage-apikey/apikey-list",
        quirks: STRICT,
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "openrouter",
        name: "OpenRouter",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://openrouter.ai/api/v1",
        keys_url: "https://openrouter.ai/keys",
        quirks: Quirks { stream_usage: true, ..STRICT },
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "bedrock",
        name: "Amazon Bedrock (AWS)",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://bedrock-mantle.us-east-1.api.aws/v1",
        keys_url: "https://console.aws.amazon.com/bedrock/home#/api-keys",
        quirks: STRICT,
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "azure",
        name: "Azure OpenAI (Microsoft)",
        kind: Kind::OwnAddress,
        wire: Wire::OpenAi,
        base_url: "",
        keys_url: "https://portal.azure.com",
        quirks: Quirks { max_completion_tokens: true, ..FULL },
        default_window: 128_000,
        default_max_output: 16_384,
    },
    ProviderSpec {
        id: "groq",
        name: "Groq",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://api.groq.com/openai/v1",
        keys_url: "https://console.groq.com/keys",
        quirks: Quirks { tool_choice_required: true, ..STRICT },
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "together",
        name: "Together AI",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://api.together.xyz/v1",
        keys_url: "https://api.together.ai/settings/api-keys",
        quirks: STRICT,
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "fireworks",
        name: "Fireworks AI",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://api.fireworks.ai/inference/v1",
        keys_url: "https://app.fireworks.ai/settings/users/api-keys",
        quirks: STRICT,
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "cerebras",
        name: "Cerebras",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://api.cerebras.ai/v1",
        keys_url: "https://cloud.cerebras.ai",
        quirks: STRICT,
        default_window: 64_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "deepinfra",
        name: "DeepInfra",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://api.deepinfra.com/v1/openai",
        keys_url: "https://deepinfra.com/dash/api_keys",
        quirks: STRICT,
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: "cohere",
        name: "Cohere",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://api.cohere.ai/compatibility/v1",
        keys_url: "https://dashboard.cohere.com/api-keys",
        quirks: STRICT,
        default_window: 128_000,
        default_max_output: 4_096,
    },
    ProviderSpec {
        id: "minimax",
        name: "MiniMax",
        kind: Kind::Cloud,
        wire: Wire::OpenAi,
        base_url: "https://api.minimax.io/v1",
        keys_url: "https://platform.minimax.io",
        quirks: STRICT,
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: CUSTOM,
        name: "Your own API (OpenAI style)",
        kind: Kind::Custom,
        wire: Wire::OpenAi,
        base_url: "",
        keys_url: "",
        quirks: STRICT,
        default_window: 32_000,
        default_max_output: 4_096,
    },
    ProviderSpec {
        id: CUSTOM_ANTHROPIC,
        name: "Your own API (Anthropic style)",
        kind: Kind::Custom,
        wire: Wire::Anthropic,
        base_url: "",
        keys_url: "",
        quirks: STRICT,
        default_window: 128_000,
        default_max_output: 8_192,
    },
    ProviderSpec {
        id: OLLAMA,
        name: "Ollama (this computer)",
        kind: Kind::Local,
        wire: Wire::OpenAi,
        base_url: "http://127.0.0.1:11434/v1",
        keys_url: "",
        quirks: Quirks { stream_usage: true, ..STRICT },
        default_window: 16_384,
        default_max_output: 4_096,
    },
    ProviderSpec {
        id: LM_STUDIO,
        name: "LM Studio (this computer)",
        kind: Kind::Local,
        wire: Wire::OpenAi,
        base_url: "http://127.0.0.1:1234/v1",
        keys_url: "",
        quirks: Quirks { stream_usage: true, ..STRICT },
        default_window: 16_384,
        default_max_output: 4_096,
    },
];

/// The provider with this id.
pub fn spec(id: &str) -> Option<&'static ProviderSpec> {
    PROVIDERS.iter().find(|p| p.id == id)
}

/// The model key for a provider's model: `anthropic:claude-sonnet-4-5`.
pub fn model_key(provider: &str, model: &str) -> String {
    format!("{provider}:{model}")
}

/// Split a model key back into its provider and the model name sent on the
/// wire. `None` for a plain id (a CyberNeurova model), including ids that
/// merely contain a colon (`llama3:8b`), since the prefix must be a provider.
pub fn split_model_key(key: &str) -> Option<(&'static ProviderSpec, &str)> {
    let (provider, model) = key.split_once(':')?;
    let spec = spec(provider)?;
    (!model.is_empty()).then_some((spec, model))
}

/// What can be wrong with a [`ProviderConfig`] before anything is sent.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SetupError {
    #[error("unknown model provider {0:?}")]
    UnknownProvider(String),
    #[error("a custom provider needs its API address")]
    MissingBaseUrl,
    #[error("the API address is not valid: {0}")]
    BadBaseUrl(String),
    #[error("header {0:?} is not valid")]
    BadHeader(String),
    #[error("no API key was given")]
    MissingKey,
}

/// One provider account: which provider, the key, and optional overrides.
///
/// `Debug` never prints the key or header values.
#[derive(Clone)]
pub struct ProviderConfig {
    /// A [`PROVIDERS`] id.
    pub provider: String,
    pub api_key: String,
    /// Overrides the provider's API base: another region (DashScope or Kimi in
    /// China, Z.ai's mainland endpoint), a proxy, or the address of a
    /// [`CUSTOM`] endpoint. Whether a private address is allowed is the
    /// HOST's call (a cloud host must refuse one; a desktop may allow it).
    pub base_url: Option<String>,
    /// Extra headers on every request (for example OpenRouter's `X-Title`).
    pub headers: Vec<(String, String)>,
}

impl std::fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("provider", &self.provider)
            .field("api_key", &"<redacted>")
            .field("base_url", &self.base_url)
            .field("headers", &self.headers.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>())
            .finish()
    }
}

impl ProviderConfig {
    pub fn new(provider: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self { provider: provider.into(), api_key: api_key.into(), base_url: None, headers: Vec::new() }
    }

    pub fn with_base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = Some(url.into());
        self
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// The catalog entry for this provider.
    pub fn spec(&self) -> Result<&'static ProviderSpec, SetupError> {
        spec(&self.provider).ok_or_else(|| SetupError::UnknownProvider(self.provider.clone()))
    }

    /// The API base to use, checked, without a trailing slash.
    pub fn base(&self) -> Result<String, SetupError> {
        let spec = self.spec()?;
        let raw = match self.base_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(u) => u,
            None if spec.base_url.is_empty() => return Err(SetupError::MissingBaseUrl),
            None => spec.base_url,
        };
        let url: url::Url = raw.parse().map_err(|e| SetupError::BadBaseUrl(format!("{e}")))?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err(SetupError::BadBaseUrl("use an http(s):// address".into()));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(SetupError::BadBaseUrl("put the key in the key field, not the address".into()));
        }
        Ok(raw.trim_end_matches('/').to_string())
    }

    /// The configured headers as a header map.
    fn header_map(&self) -> Result<reqwest::header::HeaderMap, SetupError> {
        use reqwest::header::{HeaderName, HeaderValue};
        let mut map = reqwest::header::HeaderMap::new();
        for (k, v) in &self.headers {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| SetupError::BadHeader(k.clone()))?;
            let value = HeaderValue::from_str(v).map_err(|_| SetupError::BadHeader(k.clone()))?;
            map.insert(name, value);
        }
        Ok(map)
    }

    fn checked(&self) -> Result<(&'static ProviderSpec, String), SetupError> {
        let spec = self.spec()?;
        // A local server (Ollama, LM Studio) may need no key at all.
        if self.api_key.trim().is_empty() && !spec.kind.keyless() {
            return Err(SetupError::MissingKey);
        }
        Ok((spec, self.base()?))
    }
}

/// Seed a model's window and output cap from the provider defaults, unless
/// something real is already known about it.
fn seed_defaults(spec: &ProviderSpec, key: &str) {
    if crate::models::has_learned_spec(key) {
        return;
    }
    crate::models::record_model_spec(
        key,
        crate::models::LearnedModelSpec {
            context_tokens: Some(spec.default_window),
            served_context_tokens: Some(spec.default_window),
            max_output_tokens: Some(spec.default_max_output),
            ..Default::default()
        },
    );
}

/// A completer for `model` (the bare provider model name) on this account.
///
/// The engine must be given the matching [`model_key`] as its model, so that
/// context accounting and the completer agree on the same window.
pub fn completer(cfg: &ProviderConfig, model: &str) -> Result<Arc<dyn Completer>, SetupError> {
    let (spec, base) = cfg.checked()?;
    let key = model_key(spec.id, model);
    seed_defaults(spec, &key);
    let headers = cfg.header_map()?;
    Ok(match spec.wire {
        Wire::OpenAi => {
            let client = ChatCompletionsClient::for_provider(format!("{base}/chat/completions"), headers)
                .map_err(|e| SetupError::BadBaseUrl(e.to_string()))?;
            Arc::new(CompatCompleter::new(Arc::new(client), spec, key, model, cfg.api_key.clone()))
        }
        Wire::Anthropic => Arc::new(
            AnthropicCompleter::new(base, headers, key, model, cfg.api_key.clone())
                .map_err(|e| SetupError::BadBaseUrl(e.to_string()))?,
        ),
    })
}

/// A completer for a model KEY (`anthropic:claude-…`), checking that the key
/// belongs to this account's provider.
pub fn completer_for_key(cfg: &ProviderConfig, key: &str) -> Result<Arc<dyn Completer>, SetupError> {
    match split_model_key(key) {
        Some((spec, model)) if spec.id == cfg.provider => completer(cfg, model),
        _ => Err(SetupError::UnknownProvider(key.split_once(':').map_or(key, |(p, _)| p).to_string())),
    }
}

/// One model a provider offers to this key.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct ProviderModel {
    /// The model key to store and hand back: `openai:gpt-…`.
    pub key: String,
    /// The provider's own model name.
    pub id: String,
    /// The provider's display name, when it gives one.
    pub name: Option<String>,
    pub context_tokens: usize,
    pub max_output_tokens: usize,
    /// Whether it accepts images, when the provider says.
    pub vision: Option<bool>,
}

/// List the models this key can use. Doubles as the key check a host runs when
/// a key is added: a bad key comes back as [`InferenceError::KeyRejected`].
/// Every model's window is recorded under its key, so the engine sizes context
/// correctly from the first run.
pub async fn list_models(cfg: &ProviderConfig) -> Result<Vec<ProviderModel>, InferenceError> {
    let (spec, base) = cfg.checked().map_err(|e| InferenceError::BadRequest { status: 0, body: e.to_string() })?;
    let headers = cfg.header_map().map_err(|e| InferenceError::BadRequest { status: 0, body: e.to_string() })?;
    let http = reqwest::Client::builder()
        .user_agent(crate::api::user_agent())
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(60))
        .default_headers(headers)
        .build()?;
    if spec.id == OLLAMA {
        return ollama_models(spec, &http, &base).await;
    }
    if spec.id == LM_STUDIO {
        return lm_studio_models(spec, &http, &base).await;
    }
    let mut entries: Vec<serde_json::Value> = Vec::new();
    let mut after: Option<String> = None;
    // Anthropic pages its list; the OpenAI-shaped lists come in one response.
    for _page in 0..20 {
        let mut url = format!("{base}/models");
        let mut req = match spec.wire {
            Wire::OpenAi => {
                let r = http.get(&url);
                if cfg.api_key.trim().is_empty() { r } else { r.bearer_auth(cfg.api_key.trim()) }
            }
            Wire::Anthropic => {
                url.push_str("?limit=1000");
                if let Some(a) = &after {
                    url.push_str("&after_id=");
                    url.push_str(&urlencoding_min(a));
                }
                anthropic::with_auth(http.get(&url), cfg.api_key.trim())
            }
        };
        req = req.header(reqwest::header::ACCEPT, "application/json");
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err(list_error(status, &body));
        }
        let v: serde_json::Value = serde_json::from_str(&body)?;
        let page = v.get("data").and_then(|d| d.as_array()).cloned().unwrap_or_default();
        let more = v.get("has_more").and_then(|b| b.as_bool()).unwrap_or(false);
        after = v.get("last_id").and_then(|s| s.as_str()).map(str::to_string);
        entries.extend(page);
        if spec.wire != Wire::Anthropic || !more || after.is_none() {
            break;
        }
    }
    // OpenRouter lists its models to anyone, so the list says nothing about the key.
    if spec.id == "openrouter" {
        let resp = http.get(format!("{base}/key")).bearer_auth(cfg.api_key.trim()).send().await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(list_error(status, &resp.text().await.unwrap_or_default()));
        }
    }
    Ok(models_from_list(spec, &entries))
}

/// The smallest window the engine does real work in: its own prompt and tools
/// take about a third of it.
pub const MIN_LOCAL_WINDOW: usize = 16_384;

async fn get_json(http: &reqwest::Client, url: String, body: Option<serde_json::Value>) -> Result<serde_json::Value, InferenceError> {
    let req = match body {
        Some(b) => http.post(url).json(&b),
        None => http.get(url),
    };
    let resp = req.send().await?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    if !(200..300).contains(&status) {
        return Err(list_error(status, &text));
    }
    Ok(serde_json::from_str(&text)?)
}

/// `num_ctx` from Ollama's `parameters` text (`num_ctx    32768` on a line).
pub fn ollama_window(show: &serde_json::Value) -> Option<usize> {
    show["parameters"].as_str()?.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next() == Some("num_ctx")).then(|| w.next()?.parse().ok()).flatten()
    })
}

/// Whether an Ollama model says it can (`tools`, `vision`, `completion`).
pub fn ollama_can(show: &serde_json::Value, what: &str) -> bool {
    show["capabilities"].as_array().is_some_and(|c| c.iter().any(|x| x.as_str() == Some(what)))
}

/// Ollama's models that can do this engine's work: they call tools, and carry a
/// window big enough. Its OpenAI-style API takes no window per request, and with
/// none set it silently cuts the prompt, so a model without one is left out
/// (a host makes a copy of it with `num_ctx` set).
async fn ollama_models(spec: &ProviderSpec, http: &reqwest::Client, base: &str) -> Result<Vec<ProviderModel>, InferenceError> {
    let root = base.trim_end_matches("/v1");
    let tags = get_json(http, format!("{root}/api/tags"), None).await?;
    let mut entries = Vec::new();
    for m in tags["models"].as_array().into_iter().flatten().take(200) {
        let Some(name) = m["name"].as_str() else { continue };
        let Ok(show) = get_json(http, format!("{root}/api/show"), Some(serde_json::json!({ "model": name }))).await else { continue };
        let window = ollama_window(&show).unwrap_or(0);
        if window < MIN_LOCAL_WINDOW || !ollama_can(&show, "tools") {
            continue;
        }
        entries.push(serde_json::json!({
            "id": name, "name": name.strip_prefix("cnsecurity/"), "context_length": window,
            "max_output_tokens": (window / 4).min(8_192), "capabilities": { "vision": ollama_can(&show, "vision") },
        }));
    }
    Ok(models_from_list(spec, &entries))
}

/// LM Studio's models, by its own API: which are for chat, and the window each is
/// loaded with (one that isn't loaded yet says only what it could take).
async fn lm_studio_models(spec: &ProviderSpec, http: &reqwest::Client, base: &str) -> Result<Vec<ProviderModel>, InferenceError> {
    let root = base.trim_end_matches("/v1");
    let v = match get_json(http, format!("{root}/api/v0/models"), None).await {
        Ok(v) => v,
        Err(_) => get_json(http, format!("{base}/models"), None).await?,
    };
    let entries: Vec<_> = v["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| m["type"].as_str().is_none_or(|t| t == "llm" || t == "vlm"))
        .map(|m| serde_json::json!({
            "id": m["id"],
            "context_length": m["loaded_context_length"].as_u64().or(m["max_context_length"].as_u64().map(|n| n.min(spec.default_window as u64))),
            "capabilities": { "vision": m["type"].as_str() == Some("vlm") },
        }))
        .collect();
    Ok(models_from_list(spec, &entries))
}

/// A model the person named themselves, for an address that lists none.
pub fn named_model(spec: &ProviderSpec, id: &str) -> ProviderModel {
    let key = model_key(spec.id, id);
    seed_defaults(spec, &key);
    ProviderModel { key, id: id.to_string(), name: None, context_tokens: spec.default_window, max_output_tokens: spec.default_max_output, vision: None }
}

/// The minimal escaping a model id needs in a query string.
fn urlencoding_min(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || "-_.~".contains(c) { c.to_string() } else { format!("%{:02X}", c as u32) })
        .collect()
}

/// Whether an error message says the API key is wrong. Gemini and xAI refuse a
/// bad key with a 400, not a 401.
fn says_bad_key(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("api key") && (lower.contains("invalid") || lower.contains("not valid") || lower.contains("incorrect"))
}

/// A refusal that is really about the key, as [`InferenceError::KeyRejected`].
pub(crate) fn key_refusal(e: InferenceError) -> InferenceError {
    match e {
        InferenceError::BadRequest { status: 400 | 403, ref body } if says_bad_key(body) => InferenceError::KeyRejected,
        e => e,
    }
}

/// Turn a failed models request into a typed error.
fn list_error(status: u16, body: &str) -> InferenceError {
    match status {
        401 => InferenceError::KeyRejected,
        400 | 403 if says_bad_key(body) => InferenceError::KeyRejected,
        429 => InferenceError::RateLimited(crate::auth::inference::RateLimitInfo {
            code: "rate_limited".into(),
            message: short(body),
            ..Default::default()
        }),
        500..=599 => InferenceError::ServerError { status, body: short(body) },
        _ => InferenceError::BadRequest { status, body: short(body) },
    }
}

/// The provider's own error message when it sent the usual envelope, else the
/// start of the body. Never more than 300 characters (pitfall #1: by chars).
fn short(body: &str) -> String {
    let msg = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.pointer("/error/message")
                .or_else(|| v.get("message"))
                .or_else(|| v.get("error"))
                .and_then(|m| m.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| body.to_string());
    msg.chars().take(300).collect()
}

/// Model ids an OpenAI-shaped list carries that can't hold a conversation.
fn not_a_chat_model(id: &str) -> bool {
    let id = id.to_ascii_lowercase();
    ["embed", "whisper", "tts", "dall-e", "moderation", "transcribe", "realtime", "-audio", "image", "davinci", "babbage", "rerank", "imagen", "veo-", "aqa"]
        .iter()
        .any(|bad| id.contains(bad))
}

/// Read a models list (any provider's shape) into [`ProviderModel`]s and record
/// each one's window under its key.
fn models_from_list(spec: &ProviderSpec, entries: &[serde_json::Value]) -> Vec<ProviderModel> {
    let num = |v: &serde_json::Value, paths: &[&str]| -> Option<usize> {
        paths.iter().find_map(|p| v.pointer(p).and_then(|n| n.as_u64())).map(|n| n as usize).filter(|&n| n > 0)
    };
    let mut out = Vec::new();
    for e in entries {
        let Some(raw_id) = e.get("id").and_then(|s| s.as_str()) else { continue };
        // Gemini's OpenAI-shaped list names models `models/gemini-…`.
        let id = raw_id.strip_prefix("models/").unwrap_or(raw_id);
        if id.is_empty() || not_a_chat_model(id) {
            continue;
        }
        let context = num(e, &[
            "/context_length",
            "/context_window",
            "/max_context_length",
            "/max_model_len",
            "/max_input_tokens",
            "/input_token_limit",
            "/top_provider/context_length",
        ]);
        let max_out = num(e, &[
            "/max_output_tokens",
            "/max_completion_tokens",
            "/top_provider/max_completion_tokens",
            "/max_tokens",
            "/output_token_limit",
        ]);
        let vision = e
            .pointer("/architecture/input_modalities")
            .and_then(|m| m.as_array())
            .map(|m| m.iter().any(|x| x.as_str() == Some("image")))
            .or_else(|| e.pointer("/capabilities/vision").and_then(|b| b.as_bool()));
        let name = e
            .get("display_name")
            .or_else(|| e.get("name"))
            .and_then(|s| s.as_str())
            .filter(|s| !s.trim().is_empty() && *s != raw_id && spec.id != CYBERNEUROVA)
            .map(str::to_string);
        let key = model_key(spec.id, id);
        let context_tokens = context.unwrap_or(spec.default_window);
        // A list that gives the window but not the output cap: a quarter of the
        // window, never above the provider default (a cap over a model's own
        // limit is refused).
        let max_output_tokens = max_out.unwrap_or_else(|| (context_tokens / 4).clamp(1_024, spec.default_max_output));
        crate::models::record_model_spec(
            &key,
            crate::models::LearnedModelSpec {
                context_tokens: Some(context_tokens),
                served_context_tokens: Some(context_tokens),
                max_output_tokens: Some(max_output_tokens),
                vision,
                name: name.clone(),
                ..Default::default()
            },
        );
        out.push(ProviderModel { key, id: id.to_string(), name, context_tokens, max_output_tokens, vision });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_provider_has_a_unique_id_and_an_https_base() {
        let mut ids: Vec<&str> = PROVIDERS.iter().map(|p| p.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), PROVIDERS.len());
        for p in PROVIDERS {
            match p.kind {
                Kind::Custom | Kind::OwnAddress => assert!(p.base_url.is_empty(), "{}", p.id),
                Kind::Local => assert!(p.base_url.starts_with("http://127.0.0.1:"), "{}", p.id),
                _ => assert!(p.base_url.starts_with("https://") && !p.base_url.ends_with('/'), "{}", p.id),
            }
            assert!(!p.id.contains(':'), "a provider id can't hold the key separator");
        }
    }

    #[test]
    fn ollamas_window_and_abilities_are_read() {
        let show = serde_json::json!({"parameters": "stop \"<x>\"\nnum_ctx                        32768\ntemperature 0.6", "capabilities": ["completion", "tools"]});
        assert_eq!(ollama_window(&show), Some(32_768));
        assert!(ollama_can(&show, "tools") && !ollama_can(&show, "vision"));
        assert_eq!(ollama_window(&serde_json::json!({"parameters": "stop \"a\""})), None);
    }

    #[tokio::test]
    async fn an_openrouter_key_is_checked_although_its_list_is_public() {
        crate::test_support::ensure_crypto_provider();
        let (url, _r) = crate::test_support::one_shot_http(crate::test_support::http_response(200, "application/json", r#"{"data":[{"id":"a/b"}]}"#)).await;
        // The second request (`/key`) finds nobody: without it the list alone would pass.
        assert!(list_models(&ProviderConfig::new("openrouter", "sk-x").with_base_url(url)).await.is_err());
    }

    #[test]
    fn model_keys_round_trip_and_plain_ids_stay_plain() {
        let k = model_key("openrouter", "anthropic/claude-x:free");
        let (spec, model) = split_model_key(&k).unwrap();
        assert_eq!((spec.id, model), ("openrouter", "anthropic/claude-x:free"));
        // A CyberNeurova id, and an Ollama-style id with a colon, are not keys.
        assert!(split_model_key("glm5.3").is_none());
        assert!(split_model_key("llama3:8b").is_none());
        assert!(split_model_key("openai:").is_none());
    }

    #[test]
    fn config_checks_the_address_and_hides_the_key() {
        let cfg = ProviderConfig::new("custom", "sk-secret-value");
        assert_eq!(cfg.base(), Err(SetupError::MissingBaseUrl));
        let cfg = cfg.with_base_url("http://127.0.0.1:11434/v1/");
        assert_eq!(cfg.base().unwrap(), "http://127.0.0.1:11434/v1");
        assert!(!format!("{cfg:?}").contains("sk-secret-value"));
        let bad = ProviderConfig::new("openai", "k").with_base_url("https://user:pw@api.example/v1");
        assert!(matches!(bad.base(), Err(SetupError::BadBaseUrl(_))));
        let bad = ProviderConfig::new("openai", "k").with_base_url("file:///etc/passwd");
        assert!(matches!(bad.base(), Err(SetupError::BadBaseUrl(_))));
        assert_eq!(ProviderConfig::new("nope", "k").base(), Err(SetupError::UnknownProvider("nope".into())));
        assert!(matches!(completer(&ProviderConfig::new("openai", " "), "gpt-x"), Err(SetupError::MissingKey)));
    }

    #[test]
    fn a_completer_only_takes_its_own_providers_keys() {
        let cfg = ProviderConfig::new("deepseek", "k");
        assert!(completer_for_key(&cfg, "deepseek:deepseek-chat").is_ok());
        assert!(completer_for_key(&cfg, "openai:gpt-x").is_err());
        assert!(completer_for_key(&cfg, "glm5.3").is_err());
    }

    #[test]
    fn unknown_models_get_the_provider_defaults_not_the_tiny_fallback() {
        let _ = completer(&ProviderConfig::new("anthropic", "k"), "claude-test-defaults").unwrap();
        let key = "anthropic:claude-test-defaults";
        assert_eq!(crate::models::context_tokens_for(key), 200_000);
        assert_eq!(crate::models::max_output_tokens_for(key), Some(8_192));
    }

    #[test]
    fn lists_in_every_shape_are_read_and_learned() {
        let openrouter = serde_json::json!([
            {"id": "vendor/model-a", "name": "Model A", "context_length": 262144,
             "top_provider": {"max_completion_tokens": 32768},
             "architecture": {"input_modalities": ["text", "image"]}},
        ]);
        let got = models_from_list(spec("openrouter").unwrap(), openrouter.as_array().unwrap());
        assert_eq!(got[0].key, "openrouter:vendor/model-a");
        assert_eq!((got[0].context_tokens, got[0].max_output_tokens, got[0].vision), (262144, 32768, Some(true)));
        assert_eq!(crate::models::context_tokens_for("openrouter:vendor/model-a"), 262144);

        let openai = serde_json::json!([
            {"id": "gpt-test-chat", "object": "model"},
            {"id": "text-embedding-3-large"}, {"id": "whisper-1"}, {"id": "tts-1-hd"},
        ]);
        let got = models_from_list(spec("openai").unwrap(), openai.as_array().unwrap());
        assert_eq!(got.len(), 1, "only chat models: {got:?}");
        assert_eq!((got[0].context_tokens, got[0].max_output_tokens), (128_000, 16_384));

        let gemini = serde_json::json!([{"id": "models/gemini-test", "owned_by": "google"}]);
        let got = models_from_list(spec("google").unwrap(), gemini.as_array().unwrap());
        assert_eq!(got[0].id, "gemini-test");

        let mistral = serde_json::json!([{"id": "mistral-test", "max_context_length": 32768}]);
        let got = models_from_list(spec("mistral").unwrap(), mistral.as_array().unwrap());
        assert_eq!((got[0].context_tokens, got[0].max_output_tokens), (32768, 8192));

        let anthropic = serde_json::json!([{"id": "claude-test-1", "display_name": "Claude Test", "type": "model"}]);
        let got = models_from_list(spec("anthropic").unwrap(), anthropic.as_array().unwrap());
        assert_eq!(got[0].name.as_deref(), Some("Claude Test"));
        assert_eq!(got[0].context_tokens, 200_000);

        let ours = serde_json::json!([{"id": "cyberneurova/x", "display_name": "Base Model 9", "context_length": 256000}]);
        let got = models_from_list(spec("cyberneurova").unwrap(), ours.as_array().unwrap());
        assert_eq!(got[0].name, None, "the gateway's name is never passed on");
        assert_eq!(got[0].key, "cyberneurova:cyberneurova/x");
    }

    #[test]
    fn a_bad_key_reads_as_rejected_even_from_gemini() {
        assert!(matches!(list_error(401, "{}"), InferenceError::KeyRejected));
        let gemini = r#"[{"error":{"code":400,"message":"API key not valid. Please pass a valid API key.","status":"INVALID_ARGUMENT"}}]"#;
        assert!(matches!(list_error(400, gemini), InferenceError::KeyRejected));
        assert!(matches!(list_error(400, r#"{"error":{"message":"bad model"}}"#), InferenceError::BadRequest { .. }));
        let long = "é".repeat(1000);
        let InferenceError::ServerError { body, .. } = list_error(500, &long) else { panic!() };
        assert_eq!(body.chars().count(), 300);
    }

    #[tokio::test]
    async fn listing_sends_the_key_and_learns_the_models() {
        crate::test_support::ensure_crypto_provider();
        let body = r#"{"object":"list","data":[{"id":"deepseek-test-list","object":"model"}]}"#;
        let (url, req) = crate::test_support::one_shot_http(crate::test_support::http_response(200, "application/json", body)).await;
        let cfg = ProviderConfig::new("deepseek", "sk-list-key").with_base_url(format!("{url}/v1"));
        let models = list_models(&cfg).await.unwrap();
        assert_eq!(models[0].key, "deepseek:deepseek-test-list");
        let raw = req.await.unwrap();
        assert!(raw.starts_with("GET /v1/models "), "{raw}");
        assert!(raw.to_ascii_lowercase().contains("authorization: bearer sk-list-key"));
    }

    /// Live: every provider's real chat endpoint, with a key that can't work.
    /// Checks the address, the auth header and the bad-key mapping without
    /// spending anything. `cargo test -p cn_core --lib live_provider -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn live_provider_chat_endpoints_reject_a_fake_key() {
        crate::test_support::ensure_crypto_provider();
        let mut wrong = Vec::new();
        for p in PROVIDERS.iter().filter(|p| matches!(p.kind, Kind::CyberNeurova | Kind::Cloud)) {
            // Looks the model up before the key; its model list does refuse a bad key.
            if p.id == "fireworks" {
                continue;
            }
            let c = completer(&ProviderConfig::new(p.id, "sk-invalid-test-key-0000"), "any-model").unwrap();
            match c.complete(&[crate::auth::inference::ChatMessage::user("hi")]).await {
                Err(InferenceError::KeyRejected) => {}
                other => wrong.push(format!("{}: {other:?}", p.id)),
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[tokio::test]
    async fn listing_with_a_bad_key_is_rejected() {
        crate::test_support::ensure_crypto_provider();
        let (url, _req) = crate::test_support::one_shot_http(crate::test_support::http_response(
            401,
            "application/json",
            r#"{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}"#,
        ))
        .await;
        let cfg = ProviderConfig::new("anthropic", "sk-ant-bad").with_base_url(url);
        assert!(matches!(list_models(&cfg).await, Err(InferenceError::KeyRejected)));
    }
}
