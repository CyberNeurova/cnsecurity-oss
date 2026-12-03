//! Chats REST client + wire/data types for the OAuth-protected sync endpoints.
//!
//! The REST client layer for the Tauri host: UI-framework-free async HTTP +
//! wire/data types + `ApiError` + the endpoint helpers. Any UI-coupled state (a
//! stateful store, toasts, notification retries, render glue) belongs in the
//! `src-tauri` host, not here.
//!
//! Endpoints (Bearer `cnat_*` access token, scope `read:chats`/`write:chats`):
//!
//! | Method | Path                                       | Used for                              |
//! |--------|--------------------------------------------|---------------------------------------|
//! | GET    | `/api/oauth/v1/chats?limit=50`             | Sidebar Recents list                  |
//! | GET    | `/api/oauth/v1/chats/{id}`                 | Click-to-open from Recents            |
//! | POST   | `/api/oauth/v1/chats`                      | Create cloud chat (atomic + attach)   |
//! | POST   | `/api/oauth/v1/chats/{id}/messages`        | Sync turn pairs to cloud              |
//! | PATCH  | `/api/oauth/v1/chats/{id}`                 | Rename / move-surface                 |
//! | DELETE | `/api/oauth/v1/chats/{id}`                 | Delete                                |
//! | GET    | `/api/oauth/v1/models`                     | Model lineup (tier-filtered)          |
//! | POST   | `/api/mobile/v1/images/generate`           | Image generation                      |

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::config;
use crate::chat::types::{ChatRole, ChatTurn, PersistedChatData, TurnToolCall};

// ---------------------------------------------------------------------------
// Public data types (consumed by the UI store)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ChatSummary {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(rename = "createdAt")]
    pub created_at: DateTime<Utc>,
    #[serde(rename = "updatedAt")]
    pub updated_at: DateTime<Utc>,
    #[serde(rename = "messageCount", default)]
    pub message_count: u32,
    /// Server truncates the last message to ~100 chars + `...`. Used for
    /// row tooltips, not the row label (the row shows `title`).
    #[serde(rename = "lastMessage", default)]
    pub last_message: Option<String>,
    #[serde(rename = "projectId", default)]
    pub project_id: Option<String>,
    /// Surface this chat lives under: `"chat"` / `"code"` /
    /// `"cowork"` / `"research"`. Drives sidebar Recents filtering.
    /// Defaults to `"chat"` for legacy chats without a server-set
    /// surface.
    #[serde(default = "default_surface")]
    pub surface: String,
    /// Not serialized into the wire shape — the field name doesn't
    /// exist on the server, so a Deserialize from the cloud list gets
    /// `false` via `Default`. Local-only entries set it explicitly
    /// when they're written by `sync_turn_pair_with_surface`'s
    /// short-circuit path. The on-disk `recents.json` and per-chat
    /// JSON DO carry the flag (round-tripped through Serialize).
    #[serde(default)]
    pub local_only: bool,
    /// Working directory this chat is scoped to, if any (Research /
    /// Code sessions). Drives the sidebar's folder grouping so chats
    /// file under the directory/device they were opened against. The
    /// server doesn't send this — it's enriched locally from the
    /// per-chat `PersistedChatData.workdir` (see `ChatStore::refresh`)
    /// and round-tripped through `recents.json`. `None` for plain Chat
    /// sessions and for legacy chats until they next sync.
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(rename = "parentChatId", default, skip_serializing_if = "Option::is_none")]
    pub parent_chat_id: Option<String>,
}

fn default_surface() -> String {
    "chat".to_string()
}

/// One model the user can pick. Slice 12b — pulled from the cloud at
/// `/api/oauth/v1/models`. The server now returns the FULL chat lineup
/// (no tier filter) and is the source of truth for which models exist,
/// each model's `min_tier`, its `available` flag (whether THIS user's
/// tier may actually run it — entitlement is enforced again at completion
/// time), and its `context_window`. Falls back to the hardcoded list in
/// `cn_core::models` if the fetch fails.
#[derive(Debug, Clone)]
pub struct ModelInfo {
    pub id: String,
    /// For a LOCKED model, the id of the alternative the user can actually run
    /// (server's `upgrade_alternative`). `None` when the model is available or
    /// the server sent no suggestion.
    pub upgrade_alternative: Option<String>,
    /// Human-readable name. The server now sends `display_name`/`name`;
    /// `crate::models::MODELS` is the offline fallback / last-resort copy.
    pub label: String,
    /// One-line description shown in the dropdown. Same source as `label`.
    pub description: String,
    /// Served context window in tokens (server's `context_window`). Drives
    /// the `Ctx` indicator + the compact "12K"/"200K" hint in the picker.
    pub context_tokens: usize,
    /// Minimum tier required to use this model (`"free"` / `"premium"` …),
    /// straight from the server's `min_tier`.
    pub min_tier: String,
    /// Whether THIS user's tier may actually run the model. The server now
    /// returns every model (greyed in the picker when `false`) so the user
    /// sees what an upgrade unlocks; we must NOT let them select/send an
    /// unavailable model (the server would reject the completion).
    pub available: bool,
    /// The server's recommended default for THIS account (`_meta.default_model`).
    /// The picker starts here instead of guessing from the lineup.
    pub is_default: bool,
}

/// Returned by [`fetch_chat_list`].
pub struct ChatList {
    pub chats: Vec<ChatSummary>,
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum ApiError {
    AuthExpired,
    Network(String),
    Server { status: u16, body: String },
    Decode(String),
}

impl ApiError {
    pub fn to_user_string(&self) -> String {
        match self {
            ApiError::AuthExpired => "Your session expired. Please sign in again.".into(),
            ApiError::Network(msg) => format!("Network error: {msg}"),
            ApiError::Server { status, body } => {
                if body.is_empty() {
                    format!("Server returned {status}")
                } else {
                    let trimmed: String = body.chars().take(160).collect();
                    format!("Server {status}: {trimmed}")
                }
            }
            ApiError::Decode(msg) => format!("Could not parse server response: {msg}"),
        }
    }
}

impl From<reqwest::Error> for ApiError {
    fn from(err: reqwest::Error) -> Self {
        ApiError::Network(err.to_string())
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(err: serde_json::Error) -> Self {
        ApiError::Decode(err.to_string())
    }
}

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ChatsListWire {
    pub chats: Vec<ChatSummary>,
    #[serde(rename = "hasMore", default)]
    #[allow(dead_code)]
    pub has_more: bool,
}

#[derive(Deserialize)]
pub struct ChatDetailWire {
    pub chat: ChatDetailMetaWire,
    pub messages: Vec<MessageWire>,
}

#[derive(Deserialize)]
pub struct ChatDetailMetaWire {
    pub id: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(rename = "createdAt")]
    pub created_at: DateTime<Utc>,
    #[serde(rename = "updatedAt", default)]
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
pub struct MessageWire {
    pub id: String,
    pub role: String,
    #[serde(default)]
    pub content: String,
    #[serde(rename = "createdAt")]
    pub created_at: DateTime<Utc>,
    /// With `?include=tools`, an assistant turn that called tools carries them
    /// here (OpenAI shape). Empty otherwise.
    #[serde(default)]
    pub tool_calls: Vec<WireToolCall>,
    /// Set on a `role:"tool"` message — the id of the call it answers.
    #[serde(default)]
    pub tool_call_id: Option<String>,
}

/// One OpenAI-shape tool call from `?include=tools`.
#[derive(Deserialize, Default)]
pub struct WireToolCall {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub function: WireToolFn,
}

#[derive(Deserialize, Default)]
pub struct WireToolFn {
    #[serde(default)]
    pub name: String,
    /// JSON string of the call arguments.
    #[serde(default)]
    pub arguments: String,
}

#[derive(Deserialize)]
pub struct CreateChatResponseWire {
    pub chat: CreateChatChatWire,
    /// Slice 48 — server may return non-fatal warnings (e.g. project
    /// attach 404'd silently). Treat any non-empty list as a real
    /// problem the user needs to know about, since the response still
    /// 200s with the chat created but mis-attached.
    #[serde(default)]
    #[allow(dead_code)]
    pub warnings: Vec<String>,
}

#[derive(Deserialize)]
pub struct CreateChatChatWire {
    pub id: String,
    /// Slice 48 — echoed projectId. If we requested one and this
    /// comes back null, the project↔chat attach failed silently.
    #[serde(rename = "projectId", default)]
    pub project_id: Option<String>,
}

#[derive(Serialize)]
pub struct CreateChatRequestWire<'a> {
    pub title: &'a str,
    pub visibility: &'a str,
    #[serde(rename = "projectId", skip_serializing_if = "Option::is_none")]
    pub project_id: Option<&'a str>,
    /// Slice 48 — surface this chat lives under: `"chat"`, `"code"`,
    /// or `"cowork"`. Defaults to `"chat"` server-side.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub surface: Option<&'a str>,
    /// A fork's parent (cloud id; the server 400s one you don't own or on another
    /// surface) and the last message copied from it.
    #[serde(rename = "parentChatId", skip_serializing_if = "Option::is_none")]
    pub parent_chat_id: Option<&'a str>,
    #[serde(rename = "forkedFromMessageId", skip_serializing_if = "Option::is_none")]
    pub forked_from_message_id: Option<&'a str>,
}

#[derive(Serialize)]
pub struct PatchChatRequestWire<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub surface: Option<&'a str>,
    /// Project-scoped chats — `PATCH /v1/chats/{id}` with
    /// `{ "projectId": <id> }` assigns/moves the chat into a project;
    /// `{ "projectId": null }` detaches it (back to a loose chat). The
    /// detach case requires the key to be sent *explicitly as null*, so
    /// this is a double `Option`: the OUTER `None` skips the key entirely
    /// (title/surface-only PATCHes), while `Some(None)` serializes
    /// `"projectId": null` and `Some(Some(id))` serializes the id.
    #[serde(skip_serializing_if = "Option::is_none", rename = "projectId")]
    pub project_id: Option<Option<&'a str>>,
}

#[derive(Serialize)]
pub struct SyncMessagesRequestWire<'a> {
    pub messages: Vec<SyncMessageWire<'a>>,
}

#[derive(Serialize)]
pub struct SyncMessageWire<'a> {
    pub role: &'a str,
    pub content: &'a str,
    #[serde(rename = "createdAt", skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(rename = "modelName", skip_serializing_if = "Option::is_none")]
    pub model_name: Option<&'a str>,
    /// Client-generated UUID v4 for race-safe dedup. Per
    ///.3, the server has a sparse
    /// partial-filter unique index `(chatId, clientMessageId)`. If a
    /// retry races with the original write, the second one 200s but
    /// returns the existing message — no duplicate row.
    ///
    /// Critical for multi-device safety: web + desktop both writing
    /// to the same chat. Without this, a transient network blip that
    /// triggered an internal retry would silently double-insert the
    /// turn.
    #[serde(rename = "clientMessageId", skip_serializing_if = "Option::is_none")]
    pub client_message_id: Option<&'a str>,
    /// The files attached to a user message (metadata only; their text stays in
    /// `content`). Taken on the FIRST sync of a message: an upsert doesn't
    /// rewrite it.
    #[serde(skip_serializing_if = "<[AttachmentMeta]>::is_empty")]
    pub attachments: &'a [AttachmentMeta],
    /// An assistant turn's agent steps (text / tool_use / tool_result, in order),
    /// so the turn reopens WITH its steps on the web and the phone. See
    /// [`turn_parts`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parts: Option<&'a [serde_json::Value]>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AttachmentMeta {
    pub name: String,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Bytes, from the block's size label ("18 B", "12 KB", "1.2 MB").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub truncated: bool,
    /// Characters of text included (the block's body).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chars: Option<u64>,
}

/// The files attached to a message: one entry per `<attachment …>` block (full,
/// or the self-closing marker), in order, capped at the route's 20.
pub fn attachment_meta(content: &str) -> Vec<AttachmentMeta> {
    const OPEN: &str = "<attachment ";
    const CLOSE: &str = "</attachment>";
    let attr = |attrs: &str, key: &str| -> Option<String> {
        let at = attrs.find(&format!("{key}=\""))? + key.len() + 2;
        let end = attrs[at..].find('"')?;
        Some(attrs[at..at + end].to_string())
    };
    let clip = |v: String, n: usize| v.chars().take(n).collect::<String>();
    let bytes_of = |label: &str| -> Option<u64> {
        let (num, unit) = label.trim().split_once(' ')?;
        let n: f64 = num.replace(',', "").parse().ok()?;
        let mult = match unit.trim() {
            "B" => 1.0,
            "KB" => 1024.0,
            "MB" => 1024.0 * 1024.0,
            "GB" => 1024.0 * 1024.0 * 1024.0,
            _ => return None,
        };
        (n >= 0.0).then(|| (n * mult).round() as u64)
    };
    let mut out = Vec::new();
    let mut rest = content;
    while let Some(i) = rest.find(OPEN) {
        let after = &rest[i + OPEN.len()..];
        let Some(gt) = after.find('>') else { break };
        let attrs = &after[..gt];
        let self_closing = attrs.trim_end().ends_with('/');
        let mut next = &after[gt + 1..];
        let mut chars = None;
        if !self_closing {
            match next.find(CLOSE) {
                Some(end) => {
                    let body = next[..end].strip_prefix('\n').unwrap_or(&next[..end]);
                    let body = body.strip_suffix('\n').unwrap_or(body);
                    chars = Some(body.chars().count() as u64);
                    next = &next[end + CLOSE.len()..];
                }
                // An unclosed block (cut by the sync trim): name it, no count.
                None => next = "",
            }
        }
        if let Some(name) = attr(attrs, "name").filter(|n| !n.trim().is_empty()) {
            let size_label = attr(attrs, "size");
            out.push(AttachmentMeta {
                name: clip(name, 255),
                kind: attr(attrs, "type").map(|t| clip(t, 64)),
                size: size_label.as_deref().and_then(bytes_of),
                path: attr(attrs, "path").filter(|p| p.chars().count() <= 1024),
                truncated: attr(attrs, "truncated").as_deref() == Some("true"),
                chars,
            });
        }
        if out.len() == 20 {
            break;
        }
        rest = next;
    }
    out
}

/// Slice 12b — `/api/oauth/v1/models` response shape.
#[derive(Deserialize)]
pub struct ModelsListWire {
    /// `data` per OpenAI's models list shape. Each entry is an object
    /// with `id` + optional spec fields (context window, tokenizer hint).
    pub data: Vec<ModelEntryWire>,
    /// Optional `_meta` block — the alternative shape for per-model specs
    /// keyed by id (`_meta.models.<id>.context_window`). Both this and the
    /// per-entry fields below are parsed so whichever shape the server
    /// adopts lights up the adaptive path. Absent today → `None`.
    #[serde(default, rename = "_meta")]
    pub meta: Option<ModelsMetaWire>,
}

#[derive(Deserialize, Default)]
pub struct ModelsMetaWire {
    /// Per-id spec map: `_meta.models.<id> = { context_window, chars_per_token }`.
    #[serde(default)]
    pub models: std::collections::HashMap<String, ModelSpecWire>,
    /// The account's recommended default model id (tier-aware, server-chosen).
    #[serde(default)]
    pub default_model: Option<String>,
}

#[derive(Deserialize, Default, Clone)]
pub struct CapabilitiesWire {
    #[serde(default)]
    pub vision: Option<bool>,
    #[serde(default, alias = "fileUpload")]
    pub file_upload: Option<bool>,
    #[serde(default)]
    pub reasoning: Option<bool>,
}

/// Per-model spec carried either per-entry (in [`ModelEntryWire`]) or under
/// `_meta.models.<id>`. All fields optional + defaulted so an older server
/// (which sends neither) deserializes cleanly.
#[derive(Deserialize, Default)]
pub struct ModelSpecWire {
    /// Served context window in tokens. Accepts a few likely field names so
    /// the desktop adapts regardless of which the server picks.
    #[serde(
        default,
        alias = "context_length",
        alias = "max_context_tokens",
        alias = "contextWindow"
    )]
    pub context_window: Option<usize>,
    #[serde(default, alias = "servedContextWindow")]
    pub served_context_window: Option<usize>,
    /// Optional tokenizer-density hint.
    #[serde(default, alias = "charsPerToken")]
    pub chars_per_token: Option<f32>,
    /// Max generation tokens the server allows for this model.
    #[serde(default, alias = "maxOutputTokens")]
    pub max_output_tokens: Option<usize>,
    /// Per-model capability flags (vision / file_upload / reasoning).
    #[serde(default)]
    pub capabilities: Option<CapabilitiesWire>,
    /// Friendly display name + one-line description (server copy).
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Deserialize)]
pub struct ModelEntryWire {
    pub id: String,
    /// Minimum tier that can use this model (`"free"` / `"premium"` …). The
    /// server is the source of truth; absent on an older server → `None`
    /// (the static map / `"free"` is the fallback).
    #[serde(default, alias = "minTier")]
    pub min_tier: Option<String>,
    /// Whether THIS user's tier may actually run the model. The server now
    /// returns the full lineup with this per-model flag; absent on an older
    /// server → `None` (caller assumes available so nothing is wrongly
    /// greyed out before the server starts sending it).
    #[serde(default)]
    pub available: Option<bool>,
    #[serde(default, alias = "upgradeAlternative")]
    pub upgrade_alternative: Option<String>,
    /// Per-entry served context window (the canonical field the server sends).
    /// The desktop adapts its compaction/ceiling/output budget to this window.
    ///
    /// NOTE: the live server ALSO sends a `context_length` key (same value), so
    /// `context_length` must NOT be a serde `alias` here — serde would reject
    /// the response with a "duplicate field" error. The speculative
    /// `max_context_tokens` / `contextWindow` shapes are kept as aliases only
    /// because the server does NOT also send them.
    #[serde(default, alias = "max_context_tokens", alias = "contextWindow")]
    pub context_window: Option<usize>,
    #[serde(default, alias = "servedContextWindow")]
    pub served_context_window: Option<usize>,
    /// Optional per-entry tokenizer-density hint.
    #[serde(default, alias = "charsPerToken")]
    pub chars_per_token: Option<f32>,
    /// Per-entry max generation tokens.
    #[serde(default, alias = "maxOutputTokens")]
    pub max_output_tokens: Option<usize>,
    /// Per-entry capability flags.
    #[serde(default)]
    pub capabilities: Option<CapabilitiesWire>,
    /// Per-entry friendly name + description (server copy). The server sends
    /// both `display_name` (canonical UI label) and `name` — both are parsed
    /// as separate fields (an alias would make serde reject the second as a
    /// "duplicate field"); `friendly_name()` prefers `display_name`.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, alias = "displayName")]
    pub display_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

impl ModelEntryWire {
    /// The friendly label to show: server's `display_name` (canonical UI copy)
    /// if present, else `name`. Empty strings are treated as absent.
    fn friendly_name(&self) -> Option<String> {
        self.display_name
            .clone()
            .or_else(|| self.name.clone())
            .filter(|s| !s.trim().is_empty())
    }
}

// ---------------------------------------------------------------------------
// HTTP plumbing
// ---------------------------------------------------------------------------

fn http_client() -> Result<reqwest::Client, ApiError> {
    let user_agent = crate::api::user_agent();
    reqwest::Client::builder()
        .user_agent(user_agent)
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| ApiError::Network(e.to_string()))
}

/// Map a shared [`TokenError`](crate::auth::TokenError) to this module's
/// `ApiError`. A dead refresh token surfaces as `AuthExpired` so ChatStore
/// drives the clean auto-logout.
fn map_token_err(e: crate::auth::TokenError) -> ApiError {
    match e {
        crate::auth::TokenError::AuthExpired => ApiError::AuthExpired,
        crate::auth::TokenError::Network(s) => ApiError::Network(s),
    }
}

/// Acquire a fresh-enough access token, refreshing if needed. Returns
/// `(user_id, access_token)`.
///
/// Delegates to the shared single-flight
/// [`get_fresh_access_token_blocking`](crate::auth::get_fresh_access_token_blocking)
/// so the shell's parallel store refreshes on launch don't stampede the
/// rotating refresh token.
async fn current_token() -> Result<(String, String), ApiError> {
    tokio::task::spawn_blocking(crate::auth::get_fresh_access_token_blocking)
        .await
        .map_err(|e| ApiError::Network(format!("refresh task join: {e}")))?
        .map_err(map_token_err)
}

/// Run an authenticated request with one-shot refresh-on-401 retry.
/// Crate-visible so sibling API modules (e.g. `account`) share the same
/// cached-token + coordinated-refresh path instead of re-reading the keyring.
pub(crate) async fn do_authenticated<T, F, Fut>(builder: F) -> Result<T, ApiError>
where
    F: Fn(reqwest::Client, String) -> Fut,
    Fut: std::future::Future<Output = Result<T, ApiError>>,
{
    let client = http_client()?;
    let (user_id, access) = current_token().await?;
    let access_used = access.clone();

    match builder(client.clone(), access).await {
        Ok(value) => Ok(value),
        Err(ApiError::AuthExpired) => {
            // Coordinated force-refresh: if a peer already rotated the token
            // since our request was built, `force_refresh_after_401_blocking`
            // reuses it instead of hitting the network again.
            let uid = user_id.clone();
            let new_access = tokio::task::spawn_blocking(move || {
                crate::auth::force_refresh_after_401_blocking(&uid, &access_used)
            })
            .await
            .map_err(|e| ApiError::Network(format!("refresh task join: {e}")))?
            .map_err(map_token_err)?;
            builder(client, new_access).await
        }
        Err(other) => Err(other),
    }
}

pub(crate) fn endpoint(path: &str) -> String {
    format!("{}{}", config::AUTH_BASE_URL, path)
}

/// Map a non-2xx response to [`ApiError`]. 401 → AuthExpired (caller may
/// refresh-and-retry), everything else → Server.
pub(crate) async fn handle_error_status(response: reqwest::Response) -> ApiError {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if status.as_u16() == 401 {
        ApiError::AuthExpired
    } else {
        ApiError::Server {
            status: status.as_u16(),
            body,
        }
    }
}

// ---------------------------------------------------------------------------
// Endpoint wrappers — one per logical operation
// ---------------------------------------------------------------------------

pub async fn fetch_chat_list() -> Result<ChatList, ApiError> {
    do_authenticated(|client, access| async move {
        // 50 is the server-side max per request (`Math.min(limit, 50)` in
        // `app/api/oauth/v1/chats/route.ts`).
        let url = endpoint("/api/oauth/v1/chats?limit=50");
        let resp = client.get(&url).bearer_auth(access).send().await?;
        if !resp.status().is_success() {
            return Err(handle_error_status(resp).await);
        }
        let parsed: ChatsListWire = resp.json().await?;
        Ok(ChatList {
            chats: parsed.chats,
        })
    })
    .await
}

/// List a single project's chats via the query-param route
/// `GET /api/oauth/v1/chats?projectId={id}`. Reuses the exact
/// [`fetch_chat_list`] parsing (same `ChatsListWire` → `ChatList`
/// shape), just with the `projectId` filter on the query string —
/// so the rows come back as full [`ChatSummary`]s (carrying `surface`,
/// `updatedAt`, `messageCount`, etc.), unlike the lighter
/// `projects::fetch_project_chats` `/projects/{id}/chats` route.
pub async fn fetch_chats_by_project(project_id: &str) -> Result<ChatList, ApiError> {
    let project_id = project_id.to_string();
    do_authenticated(|client, access| {
        let project_id = project_id.clone();
        async move {
            // Let reqwest's `.query()` builder URL-encode the params so an id
            // with reserved chars can't break the query string. `limit=50`
            // matches `fetch_chat_list`'s server-side cap.
            let url = endpoint("/api/oauth/v1/chats");
            let resp = client
                .get(&url)
                .query(&[("projectId", project_id.as_str()), ("limit", "50")])
                .bearer_auth(access)
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            let parsed: ChatsListWire = resp.json().await?;
            Ok(ChatList {
                chats: parsed.chats,
            })
        }
    })
    .await
}

/// Returns `(cloud_chat_id, persisted_data)` ready to feed into
/// `ChatModel::load_from_persisted_inplace`.
pub async fn fetch_chat_detail(
    chat_id: String,
) -> Result<(String, PersistedChatData), ApiError> {
    fetch_chat(chat_id, true).await
}

/// The chat's turns as TEXT only (no tool calls / results). What a send needs
/// to rebuild the model's history: the same `content`, without every agent
/// turn's steps, which are most of a long agent chat's payload, fetched before
/// every message.
pub async fn fetch_chat_text(chat_id: String) -> Result<(String, PersistedChatData), ApiError> {
    fetch_chat(chat_id, false).await
}

async fn fetch_chat(chat_id: String, with_tools: bool) -> Result<(String, PersistedChatData), ApiError> {
    let id_arc = Arc::new(chat_id);
    do_authenticated(|client, access| {
        let id = id_arc.clone();
        async move {
            // `?include=tools` returns each agent turn's `tool_calls` + the
            // `role:"tool"` results, so a reopened agent chat shows its STEPS
            // (not just the final text) on any device — fixing "reopened agent
            // chats lose their steps". Without it, `content` is still the whole
            // turn's text, so a plain chat is unaffected.
            let url = if with_tools {
                endpoint(&format!("/api/oauth/v1/chats/{id}?include=tools"))
            } else {
                endpoint(&format!("/api/oauth/v1/chats/{id}"))
            };
            let resp = client.get(&url).bearer_auth(access).send().await?;
            let status = resp.status();
            if !status.is_success() {
                if status.as_u16() == 404 {
                    log::warn!(
                        "[chat_store] fetch_chat_detail 404 for cloud_id={id} \
                         — likely engine-PG-only chat (created via atomic \
                         POST /v1/chats with projectId); MongoDB lookup \
                         doesn't see it yet."
                    );
                }
                return Err(handle_error_status(resp).await);
            }
            let parsed: ChatDetailWire = resp.json().await?;

            let turns = reconstruct_turns(parsed.messages);

            let last_modified = parsed.chat.updated_at.unwrap_or(parsed.chat.created_at);
            let data = PersistedChatData {
                title: parsed.chat.title,
                turns,
                created_at: parsed.chat.created_at,
                last_modified_at: last_modified,
                // Workdir is local-only — cloud doesn't track it.
                workdir: None,
                // Title flag is local — cloud doesn't track it either.
                // Defaults to false, so the next reopen will re-fire
                // title gen for any chat where the heuristic stuck.
                auto_title_generated: false,
            };
            Ok((parsed.chat.id, data))
        }
    })
    .await
}

// ---------------------------------------------------------------------------
// Chat change feed (`GET /chats/events`)
// ---------------------------------------------------------------------------

/// One frame of the account's chat change feed: chats made, renamed, pinned,
/// archived or deleted, and messages added or changed, on ANY device. Lets the
/// sidebar follow the web, the phone and other desktops without polling.
#[derive(Debug, Clone, PartialEq)]
pub enum ChatEvent {
    /// A chat's row changed (new, renamed, pinned, archived, moved).
    ChatUpdated { chat_id: String },
    /// A message was added to a chat or changed in place.
    Message { chat_id: String, message_id: String },
    ChatDeleted { chat_id: String },
    /// A method changed or was deleted on another device (`include=methods`):
    /// a notification only; pull the methods to get it.
    Method,
    /// Where to resume after a reconnect (`hello`, `cursor`, `heartbeat`,
    /// `stream_reset` all carry one).
    Cursor(String),
    /// The server is ending this stream (its 5-minute cap); reconnect from the
    /// last cursor.
    Reset,
    Other,
}

/// Parse one SSE frame of the feed: its `event:` name and `data:` JSON.
pub fn parse_chat_event(event: &str, data: &str) -> ChatEvent {
    let v: serde_json::Value = serde_json::from_str(data).unwrap_or_default();
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
    match event {
        "chat_updated" if !s("chat_id").is_empty() => ChatEvent::ChatUpdated { chat_id: s("chat_id") },
        "message_appended" | "message_updated" if !s("chat_id").is_empty() => {
            ChatEvent::Message { chat_id: s("chat_id"), message_id: s("message_id") }
        }
        "chat_deleted" if !s("chat_id").is_empty() => ChatEvent::ChatDeleted { chat_id: s("chat_id") },
        "method_updated" | "method_deleted" => ChatEvent::Method,
        "stream_reset" => ChatEvent::Reset,
        "hello" | "cursor" | "heartbeat" if !s("cursor").is_empty() => ChatEvent::Cursor(s("cursor")),
        _ => ChatEvent::Other,
    }
}

/// Open the feed, resuming after `cursor` when given (else only new changes).
/// Returns the raw streaming response; the caller reads SSE frames from it and
/// reconnects when it ends. 429 = the account already has 5 feeds open.
pub async fn chat_events_connect(cursor: Option<&str>) -> Result<reqwest::Response, ApiError> {
    let user_agent = crate::api::user_agent();
    let client = reqwest::Client::builder()
        .user_agent(user_agent)
        .connect_timeout(Duration::from_secs(20))
        // No overall timeout: the stream stays open for minutes.
        .build()
        .map_err(|e| ApiError::Network(e.to_string()))?;
    let (_user, access) = current_token().await?;
    // `include=methods`: also "a method changed" notifications (methods sync).
    let mut url = endpoint("/api/oauth/v1/chats/events?include=methods");
    if let Some(c) = cursor.filter(|c| !c.is_empty()) {
        url.push_str("&cursor=");
        url.push_str(&super::botsection::url_encode_query(c));
    }
    let resp = client
        .get(&url)
        .bearer_auth(access)
        .header("Accept", "text/event-stream")
        .send()
        .await
        .map_err(|e| ApiError::Network(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(handle_error_status(resp).await);
    }
    Ok(resp)
}

/// Collapse the `?include=tools` wire messages into `ChatTurn`s with step chips.
///
/// One agent turn spans several wire messages: an `assistant` message carrying
/// `tool_calls`, then `role:"tool"` result messages, possibly several such
/// rounds, then the final `assistant` text. We accumulate the tool calls (and
/// mark each ok/failed from its result) and the text across that span, flushing a
/// single assistant `ChatTurn` when a `user`/`system` message arrives or at the
/// end — so the reopened chat shows [step chips] + final prose, like the live run.
fn reconstruct_turns(messages: Vec<MessageWire>) -> Vec<ChatTurn> {
    let mut turns: Vec<ChatTurn> = Vec::new();
    // The assistant turn being accumulated.
    let mut pending: Option<ChatTurn> = None;

    let flush = |pending: &mut Option<ChatTurn>, turns: &mut Vec<ChatTurn>| {
        if let Some(t) = pending.take() {
            // Drop an empty, tool-less assistant shell (e.g. a bare tool-call
            // carrier with no text and nothing to show).
            if !t.content.trim().is_empty() || !t.tool_calls.is_empty() {
                turns.push(t);
            }
        }
    };

    for m in messages {
        match m.role.as_str() {
            "user" | "system" => {
                flush(&mut pending, &mut turns);
                let role = if m.role == "user" { ChatRole::User } else { ChatRole::System };
                turns.push(ChatTurn {
                    id: m.id,
                    role,
                    content: m.content,
                    created_at: m.created_at,
                    tool_calls: Vec::new(),
                    compaction_saved: None,
                });
            }
            "assistant" => {
                let t = pending.get_or_insert_with(|| ChatTurn {
                    id: m.id.clone(),
                    role: ChatRole::Assistant,
                    content: String::new(),
                    created_at: m.created_at,
                    tool_calls: Vec::new(),
                    compaction_saved: None,
                });
                // Append this round's text (turns can have narration between calls).
                // A desktop turn's last message is its WHOLE reply, narration
                // included: keep only what's new, or the narration shows twice.
                let text = after_repeated_prefix(&t.content, &m.content);
                if !text.trim().is_empty() {
                    if !t.content.is_empty() {
                        t.content.push_str("\n\n");
                    }
                    t.content.push_str(text.trim_start());
                }
                for tc in m.tool_calls {
                    t.tool_calls.push(TurnToolCall {
                        name: if tc.function.name.is_empty() { "tool".into() } else { tc.function.name.clone() },
                        ok: true, // updated when its tool result arrives
                        summary: summarize_tool_args(&tc.function.name, &tc.function.arguments),
                        primary_url: None,
                        result_urls: Vec::new(),
                        diff: None,
                        output: None,
                        file_read: None,
                        search_hits: Vec::new(),
                        // Where it was called: after the text so far, so a
                        // reopened reply puts each step back between its prose.
                        prose_offset: Some(t.content.chars().count()),
                    });
                    // Track id→chip index so the result can flip `ok`.
                    if !tc.id.is_empty() {
                        TOOL_IDX.with(|map| map.borrow_mut().insert(tc.id, (turns.len(), t.tool_calls.len() - 1)));
                    }
                }
            }
            "tool" => {
                // Mark the matching chip failed if the result looks like an error.
                if let (Some(id), Some(t)) = (m.tool_call_id.as_ref(), pending.as_mut()) {
                    if let Some(idx) = TOOL_IDX.with(|map| map.borrow().get(id).map(|(_, i)| *i)) {
                        if let Some(chip) = t.tool_calls.get_mut(idx) {
                            if tool_result_failed(&m.content) {
                                chip.ok = false;
                            }
                        }
                    }
                }
            }
            other => log::warn!("[chat_store] unknown role {other:?} skipped"),
        }
    }
    flush(&mut pending, &mut turns);
    TOOL_IDX.with(|map| map.borrow_mut().clear());
    turns
}

/// `new` minus a leading copy of `prior` (compared ignoring whitespace), else
/// `new` unchanged.
fn after_repeated_prefix<'a>(prior: &str, new: &'a str) -> &'a str {
    if prior.trim().is_empty() {
        return new;
    }
    let mut want = prior.chars().filter(|c| !c.is_whitespace()).peekable();
    for (i, c) in new.char_indices() {
        if c.is_whitespace() {
            continue;
        }
        if want.next() != Some(c) {
            return new;
        }
        if want.peek().is_none() {
            return &new[i + c.len_utf8()..];
        }
    }
    new
}

thread_local! {
    // Maps a tool_call id to (turn-slot, chip index) within the pending turn, so a
    // later `role:"tool"` result can flip its chip's ok flag. Cleared per rebuild.
    static TOOL_IDX: std::cell::RefCell<std::collections::HashMap<String, (usize, usize)>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

/// A short chip label from a tool call's name + arguments (JSON string). Picks a
/// representative value (path / url / query / command) so the chip reads like the
/// live one, falling back to the tool name.
fn summarize_tool_args(name: &str, arguments: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(arguments).unwrap_or(serde_json::Value::Null);
    for key in ["path", "url", "query", "command", "selector", "pattern", "file_path"] {
        if let Some(s) = v.get(key).and_then(|x| x.as_str()).filter(|s| !s.trim().is_empty()) {
            return s.chars().take(80).collect();
        }
    }
    // Else the first short string arg, else the tool name.
    if let Some(obj) = v.as_object() {
        for val in obj.values() {
            if let Some(s) = val.as_str().filter(|s| !s.trim().is_empty()) {
                return s.chars().take(80).collect();
            }
        }
    }
    if name.is_empty() { "tool".to_string() } else { name.to_string() }
}

/// A tool result body (capped text, often JSON) that indicates failure.
fn tool_result_failed(content: &str) -> bool {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(content) {
        if v.get("ok").and_then(|x| x.as_bool()) == Some(false) {
            return true;
        }
        if v.get("error").map_or(false, |e| !e.is_null()) {
            return true;
        }
    }
    false
}

pub async fn create_chat(title: &str) -> Result<String, ApiError> {
    create_chat_with_attrs(title, None, None).await
}

pub async fn generate_image(chat_id: &str, prompt: &str) -> Result<Vec<String>, ApiError> {
    let (_user_id, access) = current_token().await?;
    let client = reqwest::Client::builder()
        .user_agent(crate::api::user_agent())
        .timeout(std::time::Duration::from_secs(180))
        .build()
        .map_err(|e| ApiError::Network(e.to_string()))?;
    let url = endpoint("/api/oauth/v1/images/generate");
    let body = serde_json::json!({ "prompt": prompt });
    log::info!(
        "[chat_store] POST {url} generate_image: chat_id={chat_id} (client-side link) prompt_len={}",
        prompt.len()
    );
    let resp = match client.post(&url).bearer_auth(access).json(&body).send().await {
        Ok(r) => r,
        Err(e) => {
            log::error!("[chat_store] generate_image send failed: {e}");
            return Err(e.into());
        }
    };
    let status = resp.status();
    log::info!("[chat_store] generate_image response status={status}");
    if !status.is_success() {
        return Err(handle_error_status(resp).await);
    }
    let parsed: serde_json::Value = resp.json().await?;
    let images = parsed["images"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|img| img["url"].as_str().map(str::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    log::info!("[chat_store] generate_image parsed {} image url(s)", images.len());
    Ok(images)
}

/// Atomic create+attach variant. Slice 48 — uses the new server
/// fields `projectId` + `surface` so a chat is born already bound
/// to its project + surface. Eliminates the POST /chats → POST
/// /projects/{id}/chats two-step (and the race window where a
/// completion would 404 because the chat didn't exist yet).
pub async fn create_chat_with_attrs(
    title: &str,
    project_id: Option<&str>,
    surface: Option<&str>,
) -> Result<String, ApiError> {
    create_chat_full(title, project_id, surface, None).await
}

/// [`create_chat_with_attrs`] for a fork: `parent` = (the parent's cloud id, the
/// last message copied from it).
pub async fn create_chat_full(
    title: &str,
    project_id: Option<&str>,
    surface: Option<&str>,
    parent: Option<(&str, Option<&str>)>,
) -> Result<String, ApiError> {
    let title = title.to_string();
    let project_id = project_id.map(|s| s.to_string());
    let parent_id = parent.map(|(p, _)| p.to_string());
    let forked_from = parent.and_then(|(_, m)| m).map(str::to_string);
    let surface = surface.map(|s| s.to_string());
    do_authenticated(|client, access| {
        let title = title.clone();
        let project_id = project_id.clone();
        let surface = surface.clone();
        let parent_id = parent_id.clone();
        let forked_from = forked_from.clone();
        async move {
            let url = endpoint("/api/oauth/v1/chats");
            let body = CreateChatRequestWire {
                title: &title,
                visibility: "private",
                project_id: project_id.as_deref(),
                surface: surface.as_deref(),
                parent_chat_id: parent_id.as_deref(),
                forked_from_message_id: forked_from.as_deref(),
            };
            log::info!(
                "[chat_store] POST {url} create chat: title={title:?} project={:?} surface={:?}",
                project_id,
                surface
            );
            let resp = client
                .post(&url)
                .bearer_auth(access)
                .json(&body)
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            let parsed: CreateChatResponseWire = resp.json().await?;
            log::info!(
                "[chat_store] created chat id={} server_project_id={:?} warnings={:?}",
                parsed.chat.id,
                parsed.chat.project_id,
                parsed.warnings
            );
            // Slice 48 — diagnostic: detect silent project-attach
            // failure. Server returns 200 with `projectId: null` if
            // the engine couldn't link the chat to the requested
            // project. The chat is created but invisible to the
            // project detail page (because it's not in the
            // engine's project↔chat junction).
            if project_id.is_some() && parsed.chat.project_id.is_none() {
                log::warn!(
                    "[chat_store] CREATE CHAT MIS-ATTACH: requested project={:?} but \
                     server returned projectId=null. Chat {} is now an orphan loose chat. \
                     Likely cause: server's engine-PG project↔chat attach 404'd silently \
                     (project may not exist in engine PG yet). warnings={:?}",
                    project_id,
                    parsed.chat.id,
                    parsed.warnings
                );
            }
            Ok(parsed.chat.id)
        }
    })
    .await
}

pub const MAX_SYNC_CONTENT_CHARS: usize = 500_000;

/// `content` fitted to [`MAX_SYNC_CONTENT_CHARS`]. Keeps the head AND the tail
/// with a marker between: a user turn is the typed text followed by its
/// `<attachment>` blocks, so the head keeps what they typed and the tail keeps the
/// closing tag the chip parser needs. Char-safe; borrowed when it already fits.
pub fn fit_sync_content(s: &str) -> std::borrow::Cow<'_, str> {
    const TAIL: usize = 20_000;
    const MARKER_ROOM: usize = 100;
    // Bytes >= chars: most messages are rejected here without counting.
    if s.len() <= MAX_SYNC_CONTENT_CHARS {
        return std::borrow::Cow::Borrowed(s);
    }
    let n = s.chars().count();
    if n <= MAX_SYNC_CONTENT_CHARS {
        return std::borrow::Cow::Borrowed(s);
    }
    let head = MAX_SYNC_CONTENT_CHARS - TAIL - MARKER_ROOM;
    let byte_at = |chars: usize| s.char_indices().nth(chars).map_or(s.len(), |(i, _)| i);
    let (head_end, tail_start) = (byte_at(head), byte_at(n - TAIL));
    let cut = n - head - TAIL;
    std::borrow::Cow::Owned(format!(
        "{}\n\n[\u{2026} {cut} characters too long to sync \u{2026}]\n\n{}",
        &s[..head_end],
        &s[tail_start..]
    ))
}

/// One turn, owned, as the sync route wants it.
struct SyncTurn {
    role: String,
    content: String,
    created_at: String,
    client_id: String,
    attachments: Vec<AttachmentMeta>,
    parts: Option<Vec<serde_json::Value>>,
}

/// Size caps, the same the web uses (`lib/chat/tool-parts.ts`): a tool result's
/// text, one string field of a tool's input, and the whole turn's parts JSON
/// (the engine's per-turn limit is 400 KB).
const PART_RESULT_CAP: usize = 4_000;
const PART_INPUT_FIELD_CAP: usize = 2_000;
const PARTS_JSON_CAP: usize = 380_000;

fn cap_chars(s: &str, cap: usize) -> String {
    match s.char_indices().nth(cap) {
        Some((i, _)) => format!("{}\u{2026} (+{} chars)", &s[..i], s.chars().count() - cap),
        None => s.to_string(),
    }
}

/// The current turn's agent steps as the server's `parts`: the run's messages
/// after its last user message, as text / tool_use / tool_result blocks in
/// order, with `final_text` as the closing text (it's what the turn saves as
/// its `content`, notes included). `None` for a turn with no tool steps
/// (`content` already says everything) or when it can't fit the size cap.
pub fn turn_parts(messages: &[crate::auth::inference::ChatMessage], final_text: &str) -> Option<Vec<serde_json::Value>> {
    let start = messages.iter().rposition(|m| m.role == "user").map_or(0, |i| i + 1);
    let turn = &messages[start..];
    // The private problem-solving check (`Assess`) never leaves this device.
    let private = |name: &str| name == crate::tools::assess::NAME;
    let private_ids: std::collections::HashSet<&str> = turn
        .iter()
        .flat_map(|m| m.tool_calls.iter().flatten())
        .filter(|c| private(&c.function.name))
        .map(|c| c.id.as_str())
        .collect();
    if !turn.iter().any(|m| m.tool_calls.as_ref().is_some_and(|c| c.iter().any(|c| !private(&c.function.name)))) {
        return None;
    }
    // The last assistant text is replaced by `final_text` below.
    let last_text_at = turn
        .iter()
        .rposition(|m| m.role == "assistant" && m.content.as_deref().is_some_and(|c| !c.trim().is_empty()));
    let mut parts: Vec<serde_json::Value> = Vec::new();
    for (i, m) in turn.iter().enumerate() {
        match m.role.as_str() {
            "assistant" => {
                if Some(i) != last_text_at {
                    if let Some(text) = m.content.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
                        parts.push(serde_json::json!({ "type": "text", "text": text }));
                    }
                }
                for call in m.tool_calls.iter().flatten().filter(|c| !private(&c.function.name)) {
                    let input = match serde_json::from_str::<serde_json::Value>(&call.function.arguments) {
                        Ok(serde_json::Value::Object(map)) => serde_json::Value::Object(
                            map.into_iter()
                                .map(|(k, v)| match v {
                                    serde_json::Value::String(s) => (k, serde_json::Value::String(cap_chars(&s, PART_INPUT_FIELD_CAP))),
                                    other => (k, other),
                                })
                                .collect(),
                        ),
                        Ok(other) => other,
                        Err(_) => serde_json::Value::String(cap_chars(&call.function.arguments, PART_INPUT_FIELD_CAP)),
                    };
                    parts.push(serde_json::json!({ "type": "tool_use", "id": call.id, "name": call.function.name, "input": input }));
                }
            }
            "tool" if m.tool_call_id.as_deref().is_some_and(|id| private_ids.contains(id)) => {}
            "tool" => {
                let content = m.content.as_deref().unwrap_or("");
                let mut part = serde_json::json!({
                    "type": "tool_result",
                    "tool_use_id": m.tool_call_id.as_deref().unwrap_or(""),
                    "content": cap_chars(content, PART_RESULT_CAP),
                });
                if tool_result_failed(content) {
                    part["is_error"] = serde_json::Value::Bool(true);
                }
                parts.push(part);
            }
            _ => {}
        }
    }
    if !final_text.trim().is_empty() {
        parts.push(serde_json::json!({ "type": "text", "text": final_text.trim() }));
    }
    let size = |p: &[serde_json::Value]| serde_json::to_string(p).map_or(usize::MAX, |s| s.len());
    if size(&parts) > PARTS_JSON_CAP {
        for p in parts.iter_mut().filter(|p| p["type"] == "tool_result") {
            let short = p["content"].as_str().map(|c| cap_chars(c, 500));
            if let Some(short) = short {
                p["content"] = serde_json::Value::String(short);
            }
        }
        if size(&parts) > PARTS_JSON_CAP {
            return None;
        }
    }
    Some(parts)
}

impl SyncTurn {
    fn from_turn(t: &ChatTurn) -> Self {
        SyncTurn {
            role: t.role.as_wire().to_string(),
            content: fit_sync_content(&t.content).into_owned(),
            created_at: t.created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            client_id: t.id.clone(),
            // From the FULL text: the trim above can cut a block's closing tag.
            attachments: if t.role == ChatRole::User { attachment_meta(&t.content) } else { Vec::new() },
            parts: None,
        }
    }
}

pub async fn sync_messages(
    cloud_chat_id: &str,
    user_turn: &ChatTurn,
    assistant_turn: &ChatTurn,
    model_name: &str,
) -> Result<(), ApiError> {
    sync_messages_with_parts(cloud_chat_id, user_turn, assistant_turn, model_name, None).await
}

/// [`sync_messages`], with the assistant turn's agent steps (see [`turn_parts`]).
pub async fn sync_messages_with_parts(
    cloud_chat_id: &str,
    user_turn: &ChatTurn,
    assistant_turn: &ChatTurn,
    model_name: &str,
    parts: Option<&[serde_json::Value]>,
) -> Result<(), ApiError> {
    // `clientMessageId` (= ChatTurn::id, a UUID v4) gives the server's
    // sparse partial-filter unique index `(chatId, clientMessageId)`
    // a hook to dedup retries. If a network blip triggered an internal
    // retry, the server's second-write returns the existing message
    // instead of inserting a duplicate. Critical for multi-device
    // safety (web + desktop both writing), and what makes the
    // one-at-a-time retry below safe.
    let mut assistant = SyncTurn::from_turn(assistant_turn);
    assistant.parts = parts.map(<[serde_json::Value]>::to_vec);
    let mut turns = [SyncTurn::from_turn(user_turn), assistant];
    match post_sync(cloud_chat_id, &turns, model_name).await {
        // A 400 rejects the WHOLE batch. Send each message on its own, so one the
        // server refuses doesn't take the other down with it. The steps go too:
        // a turn whose parts the server won't take still saves as text.
        Err(ApiError::Server { status: 400, body }) => {
            log::warn!(
                "[chat_store] turn-pair sync rejected (400: {}); retrying each message on its own",
                body.chars().take(200).collect::<String>()
            );
            turns[1].parts = None;
            let mut first_err = None;
            for t in &turns {
                if let Err(e) = post_sync(cloud_chat_id, std::slice::from_ref(t), model_name).await {
                    first_err.get_or_insert(e);
                }
            }
            first_err.map_or(Ok(()), Err)
        }
        other => other,
    }
}

/// The step `/compact` leaves in the chat's stored history, as a tool step on the
/// last reply. Text-only reads drop it (no words in it), so it never reaches the
/// model as part of the conversation.
pub const COMPACT_STEP_TOOL: &str = "Compact";

/// What [`COMPACT_STEP_TOOL`]'s chip carries: how many messages, and the focus.
/// The frontend reads it back (`blocks.ts`, `compactedFromChip`).
pub fn compact_step_summary(removed: usize, focus: Option<&str>) -> String {
    match focus.map(str::trim).filter(|f| !f.is_empty()) {
        Some(f) => format!("{removed} \u{00B7} {}", f.chars().take(60).collect::<String>()),
        None => removed.to_string(),
    }
}

/// Save a `/compact` to the chat's stored history, as a lone assistant row with the
/// step in its `parts`. Consecutive assistant rows read back as one turn, so this
/// lands at the end of the last reply on every device, and the chat's turn count
/// doesn't change. `step_id` makes a retry a duplicate the server drops.
pub async fn sync_compaction_step(
    cloud_chat_id: &str,
    step_id: &str,
    removed: usize,
    focus: Option<&str>,
    model_name: &str,
) -> Result<(), ApiError> {
    let call_id = format!("{step_id}-c");
    let parts = vec![
        serde_json::json!({
            "type": "tool_use",
            "id": call_id,
            "name": COMPACT_STEP_TOOL,
            "input": { "summary": compact_step_summary(removed, focus) },
        }),
        serde_json::json!({
            "type": "tool_result",
            "tool_use_id": call_id,
            "content": format!("Summarised {removed} earlier messages to free room."),
        }),
    ];
    let turn = SyncTurn {
        role: ChatRole::Assistant.as_wire().to_string(),
        content: String::new(),
        created_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        client_id: step_id.to_string(),
        attachments: Vec::new(),
        parts: Some(parts),
    };
    post_sync(cloud_chat_id, std::slice::from_ref(&turn), model_name).await
}

/// `POST /chats/{id}/messages` with `turns`.
async fn post_sync(cloud_chat_id: &str, turns: &[SyncTurn], model_name: &str) -> Result<(), ApiError> {
    do_authenticated(|client, access| async move {
        let url = endpoint(&format!("/api/oauth/v1/chats/{cloud_chat_id}/messages"));
        let body = SyncMessagesRequestWire {
            messages: turns
                .iter()
                .map(|t| SyncMessageWire {
                    role: &t.role,
                    content: &t.content,
                    created_at: Some(t.created_at.clone()),
                    model_name: Some(model_name),
                    client_message_id: Some(&t.client_id),
                    attachments: &t.attachments,
                    parts: t.parts.as_deref(),
                })
                .collect(),
        };
        let resp = client.post(&url).bearer_auth(access).json(&body).send().await?;
        let status = resp.status();
        if !status.is_success() {
            // A 404 used to count as saved: the sync route once looked chats up in
            // MongoDB while new chats lived in the engine's Postgres. The route
            // reads Postgres now, so a 404 means the chat really is gone (deleted,
            // or another account's), and calling it saved hid a lost turn.
            return Err(handle_error_status(resp).await);
        }
        // We don't need the canonical ids server returns; success means
        // it landed.
        Ok(())
    })
    .await
}

pub async fn fetch_model_ids() -> Result<Vec<String>, ApiError> {
    do_authenticated(|client, access| async move {
        let url = endpoint("/api/oauth/v1/models");
        let resp = client.get(&url).bearer_auth(access).send().await?;
        if !resp.status().is_success() {
            return Err(handle_error_status(resp).await);
        }
        let parsed: ModelsListWire = resp.json().await?;
        record_specs_from_wire(&parsed);
        Ok(parsed.data.into_iter().map(|e| e.id).collect())
    })
    .await
}

/// Fetch the FULL server model lineup with metadata. The server now returns
/// every chat model (no tier filter) — each carrying `min_tier`, `available`
/// (whether THIS user's tier may run it), `context_window`, and friendly
/// `display_name`/`description`. This is the source of truth for which models
/// exist + their tier/availability/context; the static [`crate::models::MODELS`]
/// map is kept only as the OFFLINE fallback (used by the caller when this
/// fetch fails) and as last-resort label/description copy for a model the
/// server returns without one.
///
/// Side effect: records each model's per-model spec (context/tokenizer/output/
/// caps/name/description) into the runtime `LearnedModelSpec` cache so the
/// engine's compaction/ceiling/output budget + the `Ctx` indicator adapt to
/// the live lineup with no new build (same side effect as `fetch_model_ids`).
pub async fn fetch_models() -> Result<Vec<ModelInfo>, ApiError> {
    do_authenticated(|client, access| async move {
        let url = endpoint("/api/oauth/v1/models");
        let resp = client.get(&url).bearer_auth(access).send().await?;
        if !resp.status().is_success() {
            return Err(handle_error_status(resp).await);
        }
        let parsed: ModelsListWire = resp.json().await?;
        record_specs_from_wire(&parsed);

        use crate::models::{context_tokens_for, model_min_tier, MODELS};
        let meta_models = parsed.meta.as_ref().map(|m| &m.models);
        let default_model = parsed.meta.as_ref().and_then(|m| m.default_model.clone());
        let models = parsed
            .data
            .iter()
            .map(|entry| {
                let meta = meta_models.and_then(|m| m.get(&entry.id));
                let known = MODELS.iter().find(|m| m.id == entry.id);
                // Friendly copy: server's per-entry name/description wins, then
                // the `_meta` block, then the static map, then a generated label.
                let label = entry
                    .friendly_name()
                    .or_else(|| meta.and_then(|s| s.name.clone()).filter(|s| !s.trim().is_empty()))
                    .or_else(|| known.map(|m| m.label.to_string()))
                    .unwrap_or_else(|| generate_label(&entry.id));
                let description = entry
                    .description
                    .clone()
                    .or_else(|| meta.and_then(|s| s.description.clone()))
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| known.map(|m| m.description.to_string()))
                    .unwrap_or_default();
                ModelInfo {
                    // Straight from the server; only meaningful when locked.
                    upgrade_alternative: entry
                        .upgrade_alternative
                        .clone()
                        .filter(|a| !a.trim().is_empty()),
                    // Context window: server's value (recorded above → resolves
                    // via `context_tokens_for`), static map, then default.
                    context_tokens: context_tokens_for(&entry.id),
                    // min_tier: server's value is the truth; static map / "free"
                    // is the fallback for an older server that omits it.
                    min_tier: entry
                        .min_tier
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| model_min_tier(&entry.id).to_string()),
                    // available: server's per-user gate. Absent (older server)
                    // → assume available so nothing is wrongly greyed out.
                    available: entry.available.unwrap_or(true),
                    is_default: default_model.as_deref() == Some(entry.id.as_str()),
                    id: entry.id.clone(),
                    label,
                    description,
                }
            })
            .collect();
        Ok(models)
    })
    .await
}

/// Generate a sensible human label from a model id (`cyberneurova-gemma` →
/// `Cyberneurova Gemma`) for a model the server returns without a friendly name and
/// that the static map doesn't recognize.
fn generate_label(id: &str) -> String {
    let label = id
        .split(['-', '_'])
        .filter(|s| !s.is_empty())
        .map(|s| {
            let mut chars = s.chars();
            match chars.next() {
                Some(c) => c.to_uppercase().chain(chars).collect::<String>(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    if label.is_empty() {
        id.to_string()
    } else {
        label
    }
}

/// Record the server-provided per-model spec (context window, tokenizer
/// density, max output tokens, capabilities, friendly name/description) so the
/// engine's compaction/ceiling/output budget + the UI adapt to the live lineup
/// with no new build. The per-entry fields win; the `_meta.models.<id>` block
/// is a fallback for whichever shape the server adopts. Missing fields record
/// nothing (never clobber a good value). Shared by `fetch_model_ids` and
/// `fetch_models`.
fn record_specs_from_wire(parsed: &ModelsListWire) {
    use crate::models::LearnedModelSpec;
    let meta_models = parsed.meta.as_ref().map(|m| &m.models);
    for entry in &parsed.data {
        let meta = meta_models.and_then(|m| m.get(&entry.id));
        let entry_caps = entry.capabilities.as_ref();
        let meta_caps = meta.and_then(|s| s.capabilities.as_ref());
        let cap = |pick: fn(&CapabilitiesWire) -> Option<bool>| {
            entry_caps.and_then(pick).or_else(|| meta_caps.and_then(pick))
        };
        let spec = LearnedModelSpec {
            context_tokens: entry.context_window.or(meta.and_then(|s| s.context_window)),
            served_context_tokens: entry
                .served_context_window
                .or(meta.and_then(|s| s.served_context_window)),
            chars_per_token: entry.chars_per_token.or(meta.and_then(|s| s.chars_per_token)),
            max_output_tokens: entry
                .max_output_tokens
                .or(meta.and_then(|s| s.max_output_tokens)),
            vision: cap(|c| c.vision),
            file_upload: cap(|c| c.file_upload),
            reasoning: cap(|c| c.reasoning),
            name: entry
                .friendly_name()
                .or_else(|| meta.and_then(|s| s.name.clone())),
            description: entry
                .description
                .clone()
                .or_else(|| meta.and_then(|s| s.description.clone())),
        };
        crate::models::record_model_spec(&entry.id, spec);
    }
}

/// Enrich a list of server-returned model ids with human-friendly
/// labels + descriptions. Looks up `models::MODELS` for known ids;
/// falls back to a generated label (the id with prefix stripped, title-
/// cased) otherwise.
pub fn enrich_model_ids(ids: &[String]) -> Vec<ModelInfo> {
    use crate::models::{
        context_tokens_for, learned_description, learned_name, model_min_tier, MODELS,
    };
    ids.iter()
        .map(|id| {
            // Server-provided name/description win (live copy), then the static
            // MODELS map (this build's known models), then a generated label.
            let known = MODELS.iter().find(|m| m.id == id);
            let label = learned_name(id)
                .filter(|s| !s.trim().is_empty())
                .or_else(|| known.map(|m| m.label.to_string()))
                .unwrap_or_else(|| generate_label(id));
            let description = learned_description(id)
                .filter(|s| !s.trim().is_empty())
                .or_else(|| known.map(|m| m.description.to_string()))
                // Customer-facing fallback for a model the server offers but the
                // desktop doesn't have copy for yet. Neutral, no dev-speak.
                .unwrap_or_else(|| "Available on your plan.".to_string());
            ModelInfo {
                id: id.to_string(),
                label,
                description,
                // Legacy path: the old server pre-filtered to models the user can
                // run, so nothing here is locked and there is nothing to suggest.
                upgrade_alternative: None,
                context_tokens: context_tokens_for(id),
                min_tier: model_min_tier(id).to_string(),
                // This legacy path is fed already-tier-filtered ids (the old
                // server only returned models the user could use), so every id
                // here is available to them.
                available: true,
                is_default: false,
            }
        })
        .collect()
}

/// Slice 29 — rename a chat. Server accepts `PATCH /v1/chats/{id}`
/// with `{ "title": "..." }`. Returns `()` on success; the caller is
/// expected to have already done the optimistic local update.
pub async fn rename_chat(chat_id: &str, new_title: &str) -> Result<(), ApiError> {
    let id = chat_id.to_string();
    let new_title = new_title.to_string();
    do_authenticated(|client, access| {
        let id = id.clone();
        let new_title = new_title.clone();
        async move {
            let url = endpoint(&format!("/api/oauth/v1/chats/{id}"));
            let body = PatchChatRequestWire {
                title: Some(&new_title),
                surface: None,
                project_id: None,
            };
            let resp = client
                .patch(&url)
                .bearer_auth(access)
                .json(&body)
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            // Server response shape varies (echoes the updated chat,
            // sometimes a bare 204). We don't need it; success means
            // the rename landed.
            Ok(())
        }
    })
    .await
}

/// Generate a concise, human-friendly chat title from the first turn using the
/// MODEL — "named by the model after understanding the request", not a truncated
/// copy of the user's first message. Best-effort: returns `None` on any failure
/// (no auth, network error, empty/garbage output) so the caller keeps whatever
/// provisional heuristic title it created the chat with.
///
/// Runs on the SAME model the turn used (no hardcoded id) — a 3–6 word title is a
/// cheap single-shot call. Inputs are char-capped so a huge first message / reply
/// can't blow the title request's own budget.
pub async fn generate_chat_title(
    user_text: &str,
    assistant_reply: &str,
    model: &str,
) -> Option<String> {
    generate_chat_title_unique(user_text, assistant_reply, model, &[]).await
}

/// [`generate_chat_title`], told which titles already exist so it does not repeat
/// one.
///
/// Chats in the same project routinely touch the same file, and a generic
/// summariser gives them the same name: three chats called "Fix the auth bug"
/// under one folder are indistinguishable in the sidebar, which is exactly where
/// the user goes to find one of them. `siblings` is the titles already used in
/// that folder; the model is asked to name what makes THIS conversation
/// different. Empty `siblings` behaves exactly as before.
pub async fn generate_chat_title_unique(
    user_text: &str,
    assistant_reply: &str,
    model: &str,
    siblings: &[String],
) -> Option<String> {
    use crate::auth::inference::{ChatCompletionsClient, ChatMessage};
    use crate::tools::completer::{Completer, OauthCompleter};

    let client = match ChatCompletionsClient::shared() {
        Ok(c) => Arc::new(c),
        Err(e) => {
            log::warn!("[chat_title] no inference client: {e:?}");
            return None;
        }
    };
    let completer = match OauthCompleter::from_keyring(client, model.to_string()) {
        Ok(c) => c,
        Err(e) => {
            log::warn!("[chat_title] no signed-in completer: {e:?}");
            return None;
        }
    };

    // Cap inputs by CHARS (boundary-safe via `take`) so a long first message or
    // reply can't blow the title request.
    let user_snip: String = user_text.chars().take(1500).collect();
    let reply_snip: String = assistant_reply.chars().take(1500).collect();

    // Naming is a small enough job that the instruction can be exact: the
    // failure mode is a title that is technically correct and useless next to
    // its neighbours ("Bug fix", "Bug fix", "Bug fix").
    let uniqueness = if siblings.is_empty() {
        String::new()
    } else {
        format!(
            "\n\nThese titles are ALREADY used by other chats in the same folder:\n{}\n\
             Do not reuse or near-duplicate any of them. If this conversation covers \
             similar ground, name what makes it DIFFERENT (the specific symptom, file, \
             or step) so the two are tellable apart in a list.",
            siblings
                .iter()
                .take(20)
                .map(|t| format!("- {t}"))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    let system = "You generate a short title for a chat conversation. Reply with ONLY \
        the title: 3 to 6 words, no surrounding quotes, no trailing punctuation, no \
        prefix like 'Title:'. Use the same language as the conversation. Capture the \
        user's actual request or topic.";
    let user = format!(
        "Conversation to title:\n\nUser: {}\n\nAssistant: {}",
        user_snip.trim(),
        reply_snip.trim()
    );

    let mk = |role: &str, content: String| ChatMessage {
        role: role.to_string(),
        content: Some(content),
        content_parts: None,
        tool_calls: None,
        reasoning_content: None,
        tool_call_id: None,
        attachments: None,
    };
    let messages = vec![
        mk("system", format!("{system}{uniqueness}")),
        mk("user", user),
    ];

    // Failures used to vanish silently here (`.ok()?`), which is why an untitled
    // chat left no trace in the log. Say why, without the conversation text.
    let raw = match completer.complete(&messages).await {
        Ok(raw) => raw,
        Err(e) => {
            log::warn!("[chat_title] title completion failed: {e:?}");
            return None;
        }
    };
    let title = clean_generated_title(&raw);
    // A placeholder ("New Chat") from the model is no title at all — the caller
    // falls back rather than persisting the very label it is trying to replace.
    if crate::chat::title::is_placeholder_title(&title) {
        log::warn!(
            "[chat_title] model returned no usable title (raw_chars={}, cleaned={:?})",
            raw.chars().count(),
            title
        );
        None
    } else {
        Some(title)
    }
}

/// Clean a model-produced title: drop any `<think>…</think>` reasoning preamble,
/// take the first non-empty line, strip surrounding quotes + trailing sentence
/// punctuation, and cap the length at a char boundary. Pure (unit-tested).
fn clean_generated_title(raw: &str) -> String {
    // Some models (glm5.2) emit a `<think>…</think>` preamble; keep only what
    // follows the last closing tag. `rfind` returns a char-boundary byte index and
    // the tag is ASCII, so the slice is boundary-safe.
    let body = match raw.rfind("</think>") {
        Some(i) => &raw[i + "</think>".len()..],
        None => raw,
    };
    let first = body
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    // Peel surrounding quotes + trailing sentence punctuation to a fixpoint — one
    // pass mis-orders `"Title".` (quote OUTSIDE the period), leaving a stray quote.
    let mut trimmed = first;
    loop {
        let before = trimmed;
        trimmed = trimmed
            .trim()
            .trim_matches(|c| matches!(c, '"' | '\'' | '\u{201c}' | '\u{201d}' | '`'))
            .trim_end_matches(|c: char| matches!(c, '.' | '!' | '?' | ':' | ';' | ','))
            .trim();
        if trimmed == before {
            break;
        }
    }
    // Cap length (chars ⇒ boundary-safe). A well-behaved 3–6 word title is short;
    // this only bites a rambling model.
    trimmed.chars().take(60).collect::<String>().trim().to_string()
}

pub fn reply_invites_next_step(reply: &str) -> bool {
    let tail: String = {
        let chars: Vec<char> = reply.trim_end().chars().collect();
        chars[chars.len().saturating_sub(400)..].iter().collect::<String>().to_lowercase()
    };
    if tail.trim().is_empty() {
        return false;
    }
    if tail.trim_end().ends_with(['?', '？']) {
        return true;
    }
    const OFFERS: &[&str] = &[
        "want me to", "should i ", "shall i ", "would you like", "do you want",
        "next step", "next, i", "i can also", "if you want", "if you'd like", "say the word",
        "ready to ", "let me know",
    ];
    OFFERS.iter().any(|p| tail.contains(p))
}

/// What the user would most likely send next, for the composer to offer as
/// ghost text (Tab takes it). `None` unless the model is confident — it is told
/// to answer `NONE` otherwise — and nothing is asked unless
/// [`reply_invites_next_step`] says the reply leaves an obvious move.
pub async fn suggest_next_message(user_text: &str, assistant_reply: &str, model: &str) -> Option<String> {
    use crate::auth::inference::{ChatCompletionsClient, ChatMessage};
    use crate::tools::completer::{Completer, OauthCompleter};

    if !reply_invites_next_step(assistant_reply) {
        return None;
    }
    let client = Arc::new(ChatCompletionsClient::shared().ok()?);
    let completer = OauthCompleter::from_keyring(client, model.to_string()).ok()?;
    let user_snip: String = user_text.chars().take(1200).collect();
    // The END of the reply is where the offer/question is.
    let reply_chars: Vec<char> = assistant_reply.chars().collect();
    let reply_snip: String = reply_chars[reply_chars.len().saturating_sub(2000)..].iter().collect();
    let system = "You predict the user's NEXT message in a chat with an AI assistant, so \
        their message box can offer it. Reply with ONLY that message, written as the \
        user would type it: short (at most 15 words), first person, same language as \
        the user, no quotes, no prefix. Prefer a direct answer to the assistant's last \
        question or offer (e.g. \"Yes, fix it\", \"Do the second option\"). If the next \
        message is not clearly predictable, reply with exactly NONE.";
    let user = format!(
        "User said:\n{}\n\nAssistant replied (end of reply):\n{}",
        user_snip.trim(),
        reply_snip.trim()
    );
    let mk = |role: &str, content: String| ChatMessage {
        role: role.to_string(),
        content: Some(content),
        content_parts: None,
        tool_calls: None,
        reasoning_content: None,
        tool_call_id: None,
        attachments: None,
    };
    match completer.complete(&[mk("system", system.to_string()), mk("user", user)]).await {
        Ok(raw) => clean_suggestion(&raw),
        Err(e) => {
            log::warn!("[next_step] suggestion completion failed: {e:?}");
            None
        }
    }
}

/// The model's suggestion, or `None` for `NONE`, an empty answer, or anything
/// too long or shaped like the assistant talking. Pure (unit-tested).
fn clean_suggestion(raw: &str) -> Option<String> {
    let body = match raw.rfind("</think>") {
        Some(i) => &raw[i + "</think>".len()..],
        None => raw,
    };
    let line = body.lines().map(str::trim).find(|l| !l.is_empty())?;
    let line = line
        .trim_matches(|c| matches!(c, '"' | '\'' | '\u{201c}' | '\u{201d}' | '`'))
        .trim();
    let upper = line.trim_end_matches(['.', '!']).to_uppercase();
    if line.is_empty() || upper == "NONE" || upper.starts_with("NONE ") {
        return None;
    }
    let lower = line.to_lowercase();
    if ["user:", "assistant:", "i'll ", "i will ", "sure, i", "here is", "here's"].iter().any(|p| lower.starts_with(p)) {
        return None;
    }
    if line.chars().count() > 120 {
        return None;
    }
    Some(line.to_string())
}

/// Re-tag a chat's surface to one of `"chat"` / `"code"` / `"cowork"`
/// / `"research"`. Used by the "Move to..." row-menu action.
/// `surface_value` must be a server-accepted value; the caller
/// (`ChatStore::update_surface`) validates this.
pub async fn update_chat_surface(chat_id: &str, surface_value: &str) -> Result<(), ApiError> {
    let id = chat_id.to_string();
    let surface_value = surface_value.to_string();
    do_authenticated(|client, access| {
        let id = id.clone();
        let surface_value = surface_value.clone();
        async move {
            let url = endpoint(&format!("/api/oauth/v1/chats/{id}"));
            let body = PatchChatRequestWire {
                title: None,
                surface: Some(&surface_value),
                project_id: None,
            };
            let resp = client
                .patch(&url)
                .bearer_auth(access)
                .json(&body)
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            Ok(())
        }
    })
    .await
}

/// Assign (or move) a chat into a project — or detach it. Mirrors the
/// `PATCH /v1/chats/{id}` request style of [`rename_chat`] /
/// [`update_chat_surface`], but the body carries only `projectId`:
/// - `Some(id)` → `{ "projectId": "<id>" }` assigns/moves the chat into
///   that project;
/// - `None` → `{ "projectId": null }` detaches the chat (back to a loose
///   chat not bound to any project).
pub async fn assign_chat_to_project(
    chat_id: &str,
    project_id: Option<&str>,
) -> Result<(), ApiError> {
    let id = chat_id.to_string();
    let project_id = project_id.map(|s| s.to_string());
    do_authenticated(|client, access| {
        let id = id.clone();
        let project_id = project_id.clone();
        async move {
            let url = endpoint(&format!("/api/oauth/v1/chats/{id}"));
            // `Some(Some(id))` → `"projectId": "<id>"`; `Some(None)` →
            // `"projectId": null` (explicit detach). Never `None` here, so
            // the key is always present on this PATCH.
            let body = PatchChatRequestWire {
                title: None,
                surface: None,
                project_id: Some(project_id.as_deref()),
            };
            log::info!(
                "[chat_store] PATCH {url} assign chat: project={:?}",
                project_id
            );
            let resp = client
                .patch(&url)
                .bearer_auth(access)
                .json(&body)
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            Ok(())
        }
    })
    .await
}

pub async fn delete_chat(chat_id: &str) -> Result<(), ApiError> {
    let id = chat_id.to_string();
    do_authenticated(|client, access| {
        let id = id.clone();
        async move {
            let url = endpoint(&format!("/api/oauth/v1/chats/{id}"));
            let resp = client.delete(&url).bearer_auth(access).send().await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            Ok(())
        }
    })
    .await
}

#[cfg(test)]
mod sync_content_tests {
    use super::{attachment_meta, fit_sync_content, MAX_SYNC_CONTENT_CHARS};

    /// The blocks `attachments.ts` writes (full and self-closing) become the
    /// sync route's metadata; the typed text and non-block text are ignored.
    #[test]
    fn attachment_blocks_become_sync_metadata() {
        let s = "Reply with the qty.\n\n<attachment name=\"joint-test.csv\" type=\"CSV\" size=\"18 B\" path=\"C:/tmp/joint-test.csv\">\nitem,qty\nwidget,3\n</attachment>\n\n<attachment name=\"report.pdf\" type=\"PDF\" size=\"1.2 MB\" truncated=\"true\"/>";
        let got = attachment_meta(s);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[0].name, "joint-test.csv");
        assert_eq!(got[0].kind.as_deref(), Some("CSV"));
        assert_eq!(got[0].size, Some(18));
        assert_eq!(got[0].chars, Some("item,qty\nwidget,3".chars().count() as u64));
        assert_eq!(got[0].path.as_deref(), Some("C:/tmp/joint-test.csv"));
        assert!(!got[0].truncated);
        assert_eq!(got[1].name, "report.pdf");
        assert_eq!(got[1].size, Some((1.2f64 * 1024.0 * 1024.0).round() as u64));
        assert_eq!(got[1].chars, None);
        assert!(got[1].truncated);
        let wire = serde_json::to_value(&got[1]).unwrap();
        assert_eq!(wire["type"], "PDF");
        assert!(wire.get("path").is_none(), "absent fields are left out: {wire}");
        assert!(attachment_meta("no files here").is_empty());
        let many = "<attachment name=\"f\" type=\"Text\" size=\"1 B\"/>".repeat(25);
        assert_eq!(attachment_meta(&many).len(), 20, "the route takes at most 20");
    }

    /// Typed text, truncated blocks and junk attributes never panic (a review
    /// claimed a malformed block panics on the sync path).
    #[test]
    fn malformed_attachment_blocks_never_panic() {
        for s in [
            "<attachment ",
            "<attachment name=\"",
            "<attachment name=\"x",
            "<attachment name=\"x\" size=\"",
            "<attachment name=\"x\" size=\"1e309 KB\">",
            "<attachment name=\"x\" size=\"NaN MB\">body",
            "<attachment name=\"x\" size=\"-5 B\"/>",
            "<attachment name=\"ж\" type=\"日本\" size=\"9 B\">\u{1F600}</attachment>",
            "<attachment name=\"\" type=\"\" size=\"\"/>",
            "text <attachment>no attrs</attachment> <attachment x=y>",
            "<attachment name=\"a\"></attachment><attachment name=\"b\">",
            "<attachment name=\"a\" size=\"12\u{00A0}KB\"/>",
        ] {
            let _ = attachment_meta(s);
        }
        assert_eq!(attachment_meta("<attachment name=\"x\" size=\"-5 B\"/>")[0].size, None);
    }

    /// The real route: a synced user turn with a file comes back with its
    /// `attachments`, the assistant turn without. Uses a throwaway chat.
    ///   cargo test -p cn_core --lib live_synced_attachments_round_trip -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "live: hits cyberneurova.ai (needs login + network)"]
    async fn live_synced_attachments_round_trip() {
        use crate::chat::types::{ChatRole, ChatTurn};
        crate::test_support::ensure_crypto_provider();
        let turn = |role, content: &str| ChatTurn {
            id: uuid::Uuid::new_v4().to_string(),
            role,
            content: content.to_string(),
            created_at: chrono::Utc::now(),
            tool_calls: Vec::new(),
            compaction_saved: None,
        };
        let chat = super::create_chat("attachment metadata probe").await.expect("create chat");
        let user = turn(
            ChatRole::User,
            "What's the qty?\n\n<attachment name=\"probe.csv\" type=\"CSV\" size=\"18 B\">\nitem,qty\nwidget,3\n</attachment>",
        );
        let reply = turn(ChatRole::Assistant, "3");
        let synced = super::sync_messages(&chat, &user, &reply, "glm5.3").await;
        let id = chat.clone();
        let got: Result<serde_json::Value, super::ApiError> = super::do_authenticated(|client, access| {
            let id = id.clone();
            async move {
                let url = super::endpoint(&format!("/api/oauth/v1/chats/{id}/messages"));
                Ok(client.get(&url).bearer_auth(access).send().await?.json().await?)
            }
        })
        .await;
        let _ = super::delete_chat(&chat).await;
        synced.expect("sync");
        let got = got.expect("get messages");
        let msgs = got["messages"].as_array().cloned().unwrap_or_default();
        eprintln!("{}", serde_json::to_string_pretty(&msgs).unwrap_or_default());
        let user_row = msgs.iter().find(|m| m["role"] == "user").expect("user row");
        let files = user_row["attachments"].as_array().expect("attachments on the user row");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0]["name"], "probe.csv");
        assert_eq!(files[0]["size"], 18);
        assert_eq!(files[0]["chars"], 17);
        let reply_row = msgs.iter().find(|m| m["role"] == "assistant").expect("assistant row");
        assert!(reply_row.get("attachments").is_none_or(|a| a.as_array().is_some_and(|a| a.is_empty())));
    }

    /// What the live `/models` lineup says for the signed-in account (which models
    /// exist and which this account may run). A diagnostic: it asserts only that
    /// something came back.
    ///   cargo test -p cn_core --lib live_models_lineup -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "live: hits cyberneurova.ai (needs login + network)"]
    async fn live_models_lineup() {
        crate::test_support::ensure_crypto_provider();
        let raw: Result<String, super::ApiError> = super::do_authenticated(|client, access| async move {
            Ok(client.get(super::endpoint("/api/oauth/v1/models")).bearer_auth(access).send().await?.text().await?)
        })
        .await;
        eprintln!("RAW: {}", raw.map(|r| r.chars().take(1500).collect::<String>()).unwrap_or_else(|e| format!("{e:?}")));
        let models = super::fetch_models().await.expect("fetch models");
        for m in &models {
            eprintln!("{} available={} min_tier={:?} default={} ctx={:?}", m.id, m.available, m.min_tier, m.is_default, m.context_tokens);
        }
        assert!(!models.is_empty());
    }

    /// The real route takes a desktop turn's steps: synced with `parts`, the turn
    /// reopens (`fetch_chat_detail`, `?include=tools`) with its tool chips, and
    /// its text is the saved reply. A 404 for a missing chat is an error now.
    ///   cargo test -p cn_core --lib live_synced_steps_round_trip -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "live: hits cyberneurova.ai (needs login + network)"]
    async fn live_synced_steps_round_trip() {
        use crate::auth::inference::{ChatMessage, ToolCall, ToolCallFunction};
        use crate::chat::types::{ChatRole, ChatTurn};
        crate::test_support::ensure_crypto_provider();
        let turn = |role, content: &str| ChatTurn {
            id: uuid::Uuid::new_v4().to_string(),
            role,
            content: content.to_string(),
            created_at: chrono::Utc::now(),
            tool_calls: Vec::new(),
            compaction_saved: None,
        };
        let mut call = ChatMessage::assistant("Reading it.");
        call.tool_calls = Some(vec![ToolCall {
            id: "call_probe_1".into(),
            kind: "function".into(),
            function: ToolCallFunction { name: "FileRead".into(), arguments: r#"{"path":"src/main.rs"}"#.into() },
        }]);
        let mut result = ChatMessage::assistant("fn main() {}");
        result.role = "tool".into();
        result.tool_call_id = Some("call_probe_1".into());
        let messages = vec![ChatMessage::user("what's in main?"), call, result, ChatMessage::assistant("It's empty.")];
        let reply_text = "Reading it.

It's empty.";
        let parts = super::turn_parts(&messages, "It's empty.").expect("steps");

        let chat = super::create_chat("steps sync probe").await.expect("create chat");
        let user = turn(ChatRole::User, "what's in main?");
        let reply = turn(ChatRole::Assistant, reply_text);
        let synced = super::sync_messages_with_parts(&chat, &user, &reply, "glm5.3", Some(&parts)).await;
        let detail = super::fetch_chat_detail(chat.clone()).await;
        let _ = super::delete_chat(&chat).await;
        let gone = super::sync_messages(&chat, &turn(ChatRole::User, "x"), &turn(ChatRole::Assistant, "y"), "glm5.3").await;

        synced.expect("sync with parts");
        let (_, data) = detail.expect("reopen");
        eprintln!("{:#?}", data.turns);
        let a = data.turns.iter().find(|t| t.role == ChatRole::Assistant).expect("assistant turn");
        assert_eq!(a.tool_calls.len(), 1, "the step came back");
        assert_eq!(a.tool_calls[0].name, "FileRead");
        assert!(a.content.contains("It's empty."), "the reply text: {:?}", a.content);
        assert!(gone.is_err(), "saving into a deleted chat must not count as saved: {gone:?}");
    }

    /// Over the cap, the server 400s the whole pair. Fitted: under the cap, the
    /// typed text (head) and the closing attachment tag (tail) both kept.
    #[test]
    fn an_oversized_turn_is_fitted_keeping_head_and_tail() {
        let s = format!("What does this say?\n\n<attachment name=\"big.txt\">\n{}\n</attachment>", "файл ".repeat(150_000));
        let fitted = fit_sync_content(&s);
        let n = fitted.chars().count();
        assert!(n <= MAX_SYNC_CONTENT_CHARS, "{n}");
        assert!(fitted.starts_with("What does this say?"));
        assert!(fitted.ends_with("</attachment>"));
        assert!(fitted.contains("characters too long to sync"));
    }

    #[test]
    fn a_turn_that_fits_is_untouched() {
        let s = "ж".repeat(MAX_SYNC_CONTENT_CHARS);
        assert!(matches!(fit_sync_content(&s), std::borrow::Cow::Borrowed(_)));
        assert!(matches!(fit_sync_content("hello"), std::borrow::Cow::Borrowed(_)));
    }
}

#[cfg(test)]
mod turn_parts_tests {
    use super::turn_parts;
    use crate::auth::inference::{ChatMessage, ToolCall, ToolCallFunction};

    fn m(role: &str, content: &str) -> ChatMessage {
        let mut msg = ChatMessage::assistant(content);
        msg.role = role.into();
        msg
    }

    fn call(id: &str, name: &str, args: &str) -> ChatMessage {
        let mut msg = ChatMessage::assistant("Reading it.");
        msg.tool_calls = Some(vec![ToolCall { id: id.into(), kind: "function".into(), function: ToolCallFunction { name: name.into(), arguments: args.into() } }]);
        msg
    }

    fn result(id: &str, content: &str) -> ChatMessage {
        let mut msg = m("tool", content);
        msg.tool_call_id = Some(id.into());
        msg
    }

    /// This turn's steps only (after its user message), in order, closing with the
    /// saved reply; a failed result is marked.
    #[test]
    fn a_turn_saves_its_steps_in_order() {
        let msgs = vec![
            m("user", "old question"),
            m("assistant", "old answer"),
            m("user", "fix the test"),
            call("t1", "FileRead", r#"{"path":"a.rs"}"#),
            result("t1", "fn main() {}"),
            call("t2", "ShellExec", r#"{"command":"cargo test"}"#),
            result("t2", r#"{"ok":false,"error":"1 failed"}"#),
            m("assistant", "The test fails on line 3."),
        ];
        let parts = turn_parts(&msgs, "The test fails on line 3. (saved)").expect("has steps");
        let kinds: Vec<&str> = parts.iter().map(|p| p["type"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["text", "tool_use", "tool_result", "text", "tool_use", "tool_result", "text"]);
        assert_eq!(parts[1]["name"], "FileRead");
        assert_eq!(parts[1]["input"]["path"], "a.rs");
        assert_eq!(parts[2]["tool_use_id"], "t1");
        assert!(parts[2].get("is_error").is_none());
        assert_eq!(parts[5]["is_error"], true);
        assert_eq!(parts[6]["text"], "The test fails on line 3. (saved)", "the saved reply closes it, once");
        assert!(!parts.iter().any(|p| p["text"] == "old answer"), "earlier turns stay out");
    }

    /// The private check never leaves the device: not its call, not its result,
    /// and a turn whose only "step" was the check has no parts at all.
    #[test]
    fn the_private_check_is_never_synced() {
        let msgs = vec![
            m("user", "go"),
            call("a1", "Assess", r#"{"doing":"x","understood":true,"next":"y"}"#),
            result("a1", r#"{"guidance":"Noted."}"#),
            call("t1", "FileRead", r#"{"path":"a.rs"}"#),
            result("t1", "fn main() {}"),
            m("assistant", "done"),
        ];
        let parts = turn_parts(&msgs, "done").unwrap();
        let json = serde_json::to_string(&parts).unwrap();
        assert!(!json.contains("Assess") && !json.contains("guidance"), "{json}");
        assert!(json.contains("FileRead"));
        let only_check = vec![m("user", "go"), call("a1", "Assess", "{}"), result("a1", "{}"), m("assistant", "ok")];
        assert!(turn_parts(&only_check, "ok").is_none());
    }

    /// A plain answer has no steps: its content says it all.
    #[test]
    fn a_turn_without_tools_has_no_parts() {
        let msgs = vec![m("user", "hi"), m("assistant", "hello")];
        assert!(turn_parts(&msgs, "hello").is_none());
    }

    /// A long result is cut (char-safe) to the web's cap.
    #[test]
    fn long_results_are_capped() {
        let big = "文".repeat(10_000);
        let msgs = vec![m("user", "go"), call("t", "FileRead", "{}"), result("t", &big), m("assistant", "done")];
        let parts = turn_parts(&msgs, "done").unwrap();
        let content = parts[2]["content"].as_str().unwrap();
        assert!(content.chars().count() < 4_100, "capped near 4,000 chars");
    }
}

#[cfg(test)]
mod chat_event_tests {
    use super::*;

    /// The frames the server sends (from `chats/events/route.ts`).
    #[test]
    fn feed_frames_parse() {
        assert_eq!(
            parse_chat_event("chat_updated", r#"{"chat_id":"c1","title":"T","surface":"code"}"#),
            ChatEvent::ChatUpdated { chat_id: "c1".into() }
        );
        for ev in ["message_appended", "message_updated"] {
            assert_eq!(
                parse_chat_event(ev, r#"{"chat_id":"c1","message_id":"m1","role":"user"}"#),
                ChatEvent::Message { chat_id: "c1".into(), message_id: "m1".into() }
            );
        }
        assert_eq!(parse_chat_event("chat_deleted", r#"{"chat_id":"c2"}"#), ChatEvent::ChatDeleted { chat_id: "c2".into() });
        for ev in ["hello", "cursor", "heartbeat"] {
            assert_eq!(parse_chat_event(ev, r#"{"cursor":"abc","user_id":"u"}"#), ChatEvent::Cursor("abc".into()));
        }
        assert_eq!(parse_chat_event("stream_reset", r#"{"reason":"max_duration_reached","cursor":"x"}"#), ChatEvent::Reset);
        assert_eq!(parse_chat_event("method_updated", r#"{"id":"m","category":"c","slug":"s","updated_at":"t"}"#), ChatEvent::Method);
        assert_eq!(parse_chat_event("method_deleted", r#"{"id":"m","category":"c","slug":"s","deleted_at":"t"}"#), ChatEvent::Method);
        assert_eq!(parse_chat_event("chat_updated", "not json"), ChatEvent::Other);
        assert_eq!(parse_chat_event("something_new", "{}"), ChatEvent::Other);
    }

    /// The live feed opens and says hello with a cursor.
    #[tokio::test]
    #[ignore]
    async fn live_chat_events_feed_says_hello() {
        use futures::StreamExt as _;
        crate::test_support::ensure_crypto_provider();
        let resp = chat_events_connect(None).await.expect("connect");
        let mut body = resp.bytes_stream();
        let mut text = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while !text.contains("event: hello") {
            let chunk = tokio::time::timeout_at(deadline, body.next()).await.expect("no hello in 20 s");
            text.push_str(&String::from_utf8_lossy(&chunk.expect("stream ended").expect("read")));
        }
        let data = text.split("event: hello\ndata: ").nth(1).and_then(|r| r.lines().next()).unwrap_or_default();
        println!("hello: {data}");
        assert!(matches!(parse_chat_event("hello", data), ChatEvent::Cursor(c) if !c.is_empty()));
    }

    /// A chat made and deleted by another client reaches the feed both times.
    /// Holds the chat for `CN_FEED_HOLD_SECS` (default 0) so a running app's
    /// sidebar can be checked for it.
    #[tokio::test]
    #[ignore]
    async fn live_feed_sees_a_chat_made_elsewhere() {
        use futures::StreamExt as _;
        crate::test_support::ensure_crypto_provider();
        let mut body = chat_events_connect(None).await.expect("connect").bytes_stream();
        let mut buf = String::new();
        // Read frames until one matches, or 30 s pass.
        async fn wait_for(
            body: &mut (impl futures::Stream<Item = reqwest::Result<bytes::Bytes>> + Unpin),
            buf: &mut String,
            want: impl Fn(&ChatEvent) -> bool,
        ) -> bool {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            loop {
                while let Some(end) = buf.find("\n\n") {
                    let frame: String = buf.drain(..end + 2).collect();
                    let (mut ev, mut data) = ("", "");
                    for l in frame.lines() {
                        if let Some(v) = l.strip_prefix("event: ") { ev = v; }
                        if let Some(v) = l.strip_prefix("data: ") { data = v; }
                    }
                    if want(&parse_chat_event(ev, data)) {
                        return true;
                    }
                }
                match tokio::time::timeout_at(deadline, body.next()).await {
                    Ok(Some(Ok(b))) => buf.push_str(&String::from_utf8_lossy(&b)),
                    _ => return false,
                }
            }
        }
        assert!(wait_for(&mut body, &mut buf, |e| matches!(e, ChatEvent::Cursor(_))).await, "hello");
        let chat = create_chat("Feed probe — made elsewhere").await.expect("create chat");
        let seen = wait_for(&mut body, &mut buf, |e| matches!(e, ChatEvent::ChatUpdated { chat_id } if *chat_id == chat)).await;
        let hold: u64 = std::env::var("CN_FEED_HOLD_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        tokio::time::sleep(Duration::from_secs(hold)).await;
        let _ = delete_chat(&chat).await;
        let gone = wait_for(&mut body, &mut buf, |e| matches!(e, ChatEvent::ChatDeleted { chat_id } if *chat_id == chat)).await;
        assert!(seen, "the feed reported the new chat");
        assert!(gone, "the feed reported the deletion");
    }

    /// Continue an existing chat as another device would: add one turn pair to
    /// `CN_FEED_APPEND_CHAT`, so a running app that has it open can be checked.
    #[tokio::test]
    #[ignore]
    async fn live_append_a_turn_from_elsewhere() {
        use crate::chat::types::{ChatRole, ChatTurn};
        crate::test_support::ensure_crypto_provider();
        let Ok(chat) = std::env::var("CN_FEED_APPEND_CHAT") else { return };
        let turn = |role, content: &str| ChatTurn {
            id: uuid::Uuid::new_v4().to_string(),
            role,
            content: content.to_string(),
            created_at: chrono::Utc::now(),
            tool_calls: Vec::new(),
            compaction_saved: None,
        };
        sync_messages(&chat, &turn(ChatRole::User, "Feed check: sent from another device"), &turn(ChatRole::Assistant, "Feed check reply"), "glm5.3")
            .await
            .expect("append");
    }
}

#[cfg(test)]
mod models_wire_tests {
    use super::*;

    const SERVER_SAMPLE: &str = r#"{
      "object": "list",
      "_meta": { "default_model": "cyberneurova-qwen", "tier": "free" },
      "data": [
        {
          "id": "cyberneurova-gemma",
          "object": "model",
          "display_name": "CyberNeurova Gemma",
          "name": "CyberNeurova Gemma",
          "description": "Quick and capable everyday chat.",
          "min_tier": "free",
          "available": true,
          "context_window": 16384,
          "context_length": 16384,
          "chars_per_token": 4,
          "max_output_tokens": 6144
        },
        {
          "id": "cyberneurova-qwen",
          "object": "model",
          "display_name": "CyberNeurova Qwen",
          "name": "CyberNeurova Qwen",
          "description": "Most capable model.",
          "min_tier": "premium",
          "available": false,
          "context_window": 200000,
          "chars_per_token": 3.2,
          "max_output_tokens": 4096
        }
      ]
    }"#;

    #[test]
    fn reconstruct_turns_rebuilds_agent_steps_from_include_tools() {
        // Shape of GET /chats/{id}?include=tools for one agent turn: assistant with
        // tool_calls, a tool result, then the final assistant text.
        let wire: Vec<MessageWire> = serde_json::from_str(
            r#"[
              {"id":"u1","role":"user","content":"fix the bug","createdAt":"2026-01-01T00:00:00Z"},
              {"id":"a1","role":"assistant","content":"Looking at the file.","createdAt":"2026-01-01T00:00:01Z",
                "tool_calls":[{"id":"tc1","type":"function","function":{"name":"FileRead","arguments":"{\"path\":\"src/app.rs\"}"}},
                              {"id":"tc2","type":"function","function":{"name":"ShellExec","arguments":"{\"command\":\"cargo test\"}"}}]},
              {"id":"t1","role":"tool","tool_call_id":"tc1","content":"fn main() {}","createdAt":"2026-01-01T00:00:02Z"},
              {"id":"t2","role":"tool","tool_call_id":"tc2","content":"{\"ok\":false,\"error\":\"1 test failed\"}","createdAt":"2026-01-01T00:00:03Z"},
              {"id":"a2","role":"assistant","content":"Fixed it.","createdAt":"2026-01-01T00:00:04Z"}
            ]"#,
        )
        .unwrap();
        let turns = reconstruct_turns(wire);
        assert_eq!(turns.len(), 2, "one user + one collapsed assistant turn");
        assert_eq!(turns[0].role, ChatRole::User);
        let a = &turns[1];
        assert_eq!(a.role, ChatRole::Assistant);
        assert!(a.content.contains("Looking at the file") && a.content.contains("Fixed it."));
        assert_eq!(a.tool_calls.len(), 2);
        assert_eq!(a.tool_calls[0].name, "FileRead");
        assert_eq!(a.tool_calls[0].summary, "src/app.rs");
        assert!(a.tool_calls[0].ok, "FileRead result wasn't an error");
        assert_eq!(a.tool_calls[1].name, "ShellExec");
        assert_eq!(a.tool_calls[1].summary, "cargo test");
        assert!(!a.tool_calls[1].ok, "ShellExec result was ok:false");
        // Both ran after the narration and before the answer.
        let at = "Looking at the file.".chars().count();
        assert_eq!(a.tool_calls[0].prose_offset, Some(at));
        assert_eq!(a.tool_calls[1].prose_offset, Some(at));
        assert!(a.content[at..].trim_start().starts_with("Fixed it."));
    }

    /// A desktop turn's last message repeats its narration ahead of the answer:
    /// the rebuilt reply keeps one copy, and each call sits after its sentence.
    #[test]
    fn reconstruct_turns_drops_the_repeated_narration() {
        let wire: Vec<MessageWire> = serde_json::from_str(
            r#"[
              {"id":"u1","role":"user","content":"go","createdAt":"2026-01-01T00:00:00Z"},
              {"id":"a1","role":"assistant","content":"Проверяю git.","createdAt":"2026-01-01T00:00:01Z",
                "tool_calls":[{"id":"c1","type":"function","function":{"name":"ShellExec","arguments":"{\"command\":\"git --version\"}"}}]},
              {"id":"t1","role":"tool","tool_call_id":"c1","content":"git 2.51","createdAt":"2026-01-01T00:00:02Z"},
              {"id":"a2","role":"assistant","content":"Now the notes.","createdAt":"2026-01-01T00:00:03Z",
                "tool_calls":[{"id":"c2","type":"function","function":{"name":"FileRead","arguments":"{\"path\":\"notes.txt\"}"}}]},
              {"id":"t2","role":"tool","tool_call_id":"c2","content":"alpha","createdAt":"2026-01-01T00:00:04Z"},
              {"id":"a3","role":"assistant","content":"Проверяю git.\n\nNow the notes.\n\nBoth done.","createdAt":"2026-01-01T00:00:05Z"}
            ]"#,
        )
        .unwrap();
        let a = &reconstruct_turns(wire)[1];
        assert_eq!(a.content, "Проверяю git.\n\nNow the notes.\n\nBoth done.");
        assert_eq!(a.tool_calls[0].prose_offset, Some("Проверяю git.".chars().count()));
        assert_eq!(a.tool_calls[1].prose_offset, Some("Проверяю git.\n\nNow the notes.".chars().count()));
        // Text that doesn't repeat what came before is kept whole.
        assert_eq!(after_repeated_prefix("Look.", "Looked fine."), "Looked fine.");
    }

    #[test]
    fn parses_min_tier_available_and_metadata() {
        let parsed: ModelsListWire = serde_json::from_str(SERVER_SAMPLE).unwrap();
        assert_eq!(parsed.data.len(), 2);

        let free = &parsed.data[0];
        assert_eq!(free.id, "cyberneurova-gemma");
        assert_eq!(free.min_tier.as_deref(), Some("free"));
        assert_eq!(free.available, Some(true));
        assert_eq!(free.context_window, Some(16_384));
        // Both `display_name` and `name` parse as distinct fields (no
        // duplicate-field error); `friendly_name()` prefers `display_name`.
        assert_eq!(free.display_name.as_deref(), Some("CyberNeurova Gemma"));
        assert_eq!(free.name.as_deref(), Some("CyberNeurova Gemma"));
        assert_eq!(free.friendly_name().as_deref(), Some("CyberNeurova Gemma"));

        let qwen = &parsed.data[1];
        assert_eq!(qwen.id, "cyberneurova-qwen");
        assert_eq!(qwen.min_tier.as_deref(), Some("premium"));
        // The premium model is NOT available to this (free-tier) user → the
        // picker must grey it out + block selection.
        assert_eq!(qwen.available, Some(false));
        assert_eq!(qwen.context_window, Some(200_000));
    }

    #[test]
    fn older_server_omitting_min_tier_and_available_deserializes() {
        // An older server that only sends OpenAI-shaped ids must still parse;
        // the missing fields default so nothing is wrongly greyed out.
        let json = r#"{"object":"list","data":[{"id":"cyberneurova-gemma","object":"model"}]}"#;
        let parsed: ModelsListWire = serde_json::from_str(json).unwrap();
        let entry = &parsed.data[0];
        assert_eq!(entry.min_tier, None);
        assert_eq!(entry.available, None);
        assert_eq!(entry.context_window, None);
    }

    #[test]
    fn friendly_name_prefers_display_name() {
        let json = r#"{"object":"list","data":[
          {"id":"m","object":"model","name":"Internal","display_name":"Shiny"}
        ]}"#;
        let parsed: ModelsListWire = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.data[0].friendly_name().as_deref(), Some("Shiny"));
    }

    #[test]
    fn generate_label_titlecases_id() {
        assert_eq!(generate_label("cyberneurova-gemma"), "Cyberneurova Gemma");
        assert_eq!(generate_label("cyberneurova_qwen"), "Cyberneurova Qwen");
        assert_eq!(generate_label("solo"), "Solo");
    }

    #[test]
    fn patch_chat_project_id_serializes_assign_detach_and_skip() {
        // Assign: `Some(Some(id))` → the id is sent.
        let assign = PatchChatRequestWire {
            title: None,
            surface: None,
            project_id: Some(Some("proj_123")),
        };
        assert_eq!(
            serde_json::to_value(&assign).unwrap(),
            serde_json::json!({ "projectId": "proj_123" })
        );

        // Detach: `Some(None)` → the key is present as an explicit null (the
        // server needs the key to clear the binding, not absent).
        let detach = PatchChatRequestWire {
            title: None,
            surface: None,
            project_id: Some(None),
        };
        assert_eq!(
            serde_json::to_value(&detach).unwrap(),
            serde_json::json!({ "projectId": null })
        );

        // Title/surface-only PATCH: outer `None` → the key is omitted entirely
        // so a rename never accidentally detaches the chat from its project.
        let rename = PatchChatRequestWire {
            title: Some("New title"),
            surface: None,
            project_id: None,
        };
        assert_eq!(
            serde_json::to_value(&rename).unwrap(),
            serde_json::json!({ "title": "New title" })
        );
    }

    #[test]
    fn enrich_model_ids_fills_new_fields() {
        // Known ids resolve label/description/context/min_tier from the static
        // map; `available` is true on this already-tier-filtered legacy path.
        let infos = enrich_model_ids(&["cyberneurova-gemma".to_string()]);
        assert_eq!(infos.len(), 1);
        let m = &infos[0];
        assert_eq!(m.id, "cyberneurova-gemma");
        assert_eq!(m.label, "CyberNeurova Gemma");
        assert_eq!(m.min_tier, "free");
        assert!(m.available);
        assert!(m.context_tokens > 0);
    }

    #[test]
    fn parses_per_model_vision_capability() {
        let json = r#"{"object":"list","data":[
          {"id":"vis","object":"model","capabilities":{"vision":true}},
          {"id":"txt","object":"model","capabilities":{"vision":false}},
          {"id":"old","object":"model"}
        ]}"#;
        let parsed: ModelsListWire = serde_json::from_str(json).unwrap();
        assert_eq!(
            parsed.data[0].capabilities.as_ref().and_then(|c| c.vision),
            Some(true)
        );
        assert_eq!(
            parsed.data[1].capabilities.as_ref().and_then(|c| c.vision),
            Some(false)
        );
        assert!(parsed.data[2].capabilities.is_none());
    }

    #[test]
    fn clean_generated_title_strips_quotes_punctuation_and_think() {
        // Plain title.
        assert_eq!(clean_generated_title("Fix the login bug"), "Fix the login bug");
        // Surrounding quotes + trailing period.
        assert_eq!(clean_generated_title("\"Refactor auth flow\"."), "Refactor auth flow");
        // A `<think>` preamble is dropped; first non-empty line after it wins.
        assert_eq!(
            clean_generated_title("<think>the user wants X</think>\nDeploy pipeline setup"),
            "Deploy pipeline setup"
        );
        // Multi-line — first non-empty line only.
        assert_eq!(clean_generated_title("\n\nTitle: skip me\nActual Title"), "Title: skip me");
        // Empty / whitespace → empty (caller keeps its provisional title).
        assert_eq!(clean_generated_title("   \n  "), "");
        // Non-Latin stays intact (char-boundary-safe capping).
        assert_eq!(clean_generated_title("修复登录问题"), "修复登录问题");
    }

    #[test]
    fn next_step_is_asked_only_when_the_reply_leaves_a_move() {
        assert!(reply_invites_next_step("Done. Want me to commit it?"));
        assert!(reply_invites_next_step("Fixed the parser.\n\nShould I also update the docs"));
        assert!(reply_invites_next_step("Готово. Закоммитить?"));
        assert!(reply_invites_next_step("修好了。要我提交吗？"));
        // A plain finished answer leaves nothing to predict.
        assert!(!reply_invites_next_step("The capital of France is Paris."));
        assert!(!reply_invites_next_step("   "));
        // Only the END counts: an early question isn't the reply's last word.
        let long = format!("Is it the cache?{}", " It was the cache, now fixed.".repeat(20));
        assert!(!reply_invites_next_step(&long));
    }

    #[test]
    fn suggestion_cleaning_drops_none_and_assistant_voice() {
        assert_eq!(clean_suggestion("Yes, fix it"), Some("Yes, fix it".into()));
        assert_eq!(clean_suggestion("<think>hm</think>\n\"Commit it\""), Some("Commit it".into()));
        assert_eq!(clean_suggestion("NONE"), None);
        assert_eq!(clean_suggestion("None."), None);
        assert_eq!(clean_suggestion("  \n "), None);
        assert_eq!(clean_suggestion("I'll commit it now"), None);
        assert_eq!(clean_suggestion("User: yes"), None);
        assert_eq!(clean_suggestion(&"word ".repeat(40)), None);
        assert_eq!(clean_suggestion("Да, исправь"), Some("Да, исправь".into()));
    }
}
