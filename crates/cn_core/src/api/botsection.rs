//! Bot-section (Agent Contacts + Remote Control) REST client.
//!
//! Talks to the dedicated bot-section engine — a Slack-model messaging backbone
//! for **agent contacts, DMs, group rooms, runs, and remote control**. RULE #1
//! holds: the engine only STORES, ORDERS, and RELAYS; the **device executes**
//! (task-turns run on-device via `engine::run_headless`, gated by each agent's
//! capability whitelist). All transport is plain HTTP/SSE — no WebSockets.
//!
//! Contract: the server's API. This module is the
//! backbone (contacts / rooms / messages / runs); the remote command lane,
//! presence, binary transfer, and the SSE stream layer on top.
//!
//! ## Auth (two modes — dev token wins)
//! - **Prod / default:** the signed-in account's `cnat_` OAuth token against the
//!   chat proxy `https://cyberneurova.ai/api/oauth/v1/bot{path}`. No separate
//!   credential — the proxy validates the token and mints the internal core token;
//!   `{path}` maps 1:1 to the engine routes. This is the "connect through your
//!   account" path (the server's contract).
//! - **Dev override:** set `CN_BOTSECTION_TOKEN` (+ optional `CN_BOTSECTION_URL`) to
//!   talk DIRECTLY to the isolated instance at `{base}/api{path}` with a minted
//!   token — for building against a test server. NEVER hardcode a token here.

use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::chats::ApiError;

// ── Config ───────────────────────────────────────────────────────────────────

const DEFAULT_BASE: &str = "http://127.0.0.1:8080";

/// Dev/override base for the ISOLATED bot-section instance. Only used when a dev
/// token is present (`dev_token`); the prod path goes through the chat proxy.
fn base_url() -> String {
    #[cfg(debug_assertions)]
    if let Some(url) = std::env::var("CN_BOTSECTION_URL").ok().filter(|s| !s.trim().is_empty()) {
        return url;
    }
    DEFAULT_BASE.to_string()
}

/// A minted DEV token, if set. When present it wins and the client talks directly
/// to the isolated instance — the "build against a test server before the OAuth
/// path exists" escape hatch.
///
/// Debug builds only: in a release, an environment variable could point the app's
/// bot traffic at another token and server.
fn dev_token() -> Option<String> {
    #[cfg(debug_assertions)]
    return std::env::var("CN_BOTSECTION_TOKEN").ok().filter(|s| !s.trim().is_empty());
    #[cfg(not(debug_assertions))]
    None
}

/// A host's own way to get the signed-in account's `cnat_` access token, and
/// its account server (`https://chat.cyberneurova.ai`). CN Security signs in
/// itself (not through this app's keychain), so it supplies both; without one
/// the keychain path below is used, as in CyberNeurova Desktop.
pub type TokenSource =
    std::sync::Arc<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send>> + Send + Sync>;

static HOST_ACCOUNT: std::sync::RwLock<Option<(String, TokenSource)>> = std::sync::RwLock::new(None);

/// Use `source` for the account token and `base` as the account server.
pub fn set_host_account(base: &str, source: TokenSource) {
    if let Ok(mut g) = HOST_ACCOUNT.write() {
        *g = Some((base.trim_end_matches('/').to_string(), source));
    }
}

/// Stop using a host's account (signed out).
pub fn clear_host_account() {
    if let Ok(mut g) = HOST_ACCOUNT.write() {
        *g = None;
    }
}

fn host_account() -> Option<(String, TokenSource)> {
    HOST_ACCOUNT.read().ok().and_then(|g| g.clone())
}

/// Can the client authenticate a request? True when a dev token is set OR the user
/// is signed in (we can mint a fresh `cnat_` OAuth token per request). The UI uses
/// this to show a "connect your account" state instead of erroring.
pub fn is_configured() -> bool {
    if dev_token().is_some() || host_account().is_some() {
        return true;
    }
    // The non-secret account hint, not a keyring read (a locked Linux keyring
    // prompts on every read). An unreadable keyring isn't "not signed in".
    !matches!(crate::auth::storage::current_user_id(), Ok(None))
}

fn http_client() -> Result<reqwest::Client, ApiError> {
    let user_agent = crate::api::user_agent();
    reqwest::Client::builder()
        .user_agent(user_agent)
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| ApiError::Network(e.to_string()))
}

/// Build an authed request to a bot-section route. Two auth modes (dev token wins):
///
/// - **Dev:** `CN_BOTSECTION_TOKEN` set → `{CN_BOTSECTION_URL}/api{path}` with that
///   Bearer, straight to the isolated instance.
/// - **Prod/default:** the signed-in account's `cnat_` OAuth token against the chat
///   proxy `https://cyberneurova.ai/api/oauth/v1/bot{path}` (the proxy mints the
///   internal core token; `{path}` maps 1:1 to the engine routes). No dev token.
async fn request(method: reqwest::Method, path: &str) -> Result<reqwest::RequestBuilder, ApiError> {
    if let Some(tok) = dev_token() {
        let url = format!("{}/api{}", base_url(), path);
        return Ok(http_client()?.request(method, url).bearer_auth(tok));
    }
    gate()?;
    // A host that signs in itself supplies the token and the account server.
    if let Some((base, source)) = host_account() {
        let access = source().await.map_err(ApiError::Network)?;
        return Ok(http_client()?.request(method, format!("{base}/api/oauth/v1/bot{path}")).bearer_auth(access));
    }
    // Prod: mint a fresh OAuth access token (blocking keyring read + possible
    // refresh) off the async runtime, then hit the chat proxy.
    let access = tokio::task::spawn_blocking(crate::auth::get_fresh_access_token_blocking)
        .await
        .map_err(|e| ApiError::Network(format!("token task join: {e}")))?
        .map_err(|_| {
            ApiError::Network(
                "not signed in — sign in to use Co-workers (or set CN_BOTSECTION_TOKEN for dev)"
                    .to_string(),
            )
        })?
        .1; // (user_id, access_token)
    let url = format!("{}/api/oauth/v1/bot{}", crate::auth::config::AUTH_BASE_URL, path);
    Ok(http_client()?.request(method, url).bearer_auth(access))
}

// ── Paid-only gate ───────────────────────────────────────────────────────────

static UPGRADE_REQUIRED: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

const UPGRADE_CODE: &str = "feature_requires_upgrade";

fn signed_in_account() -> Option<String> {
    crate::auth::storage::current_user_id().ok().flatten()
}

/// The signed-in account can't use the bot section (the server said so this run).
pub fn upgrade_required() -> bool {
    let gated = UPGRADE_REQUIRED.lock().unwrap_or_else(|p| p.into_inner()).clone();
    gated.is_some() && gated == signed_in_account()
}

/// The account's plan as `/me` just reported it. A paid plan lifts the gate, so an
/// upgrade works without a restart.
pub fn plan_seen(tier: &str) {
    if is_paid(tier) {
        *UPGRADE_REQUIRED.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

fn is_paid(tier: &str) -> bool {
    !matches!(tier.trim().to_ascii_lowercase().as_str(), "" | "free" | "guest")
}

fn is_upgrade_refusal(status: u16, body: &str) -> bool {
    status == 403 && body.contains(UPGRADE_CODE)
}

/// Remember a paid-only refusal for the signed-in account.
fn note_refusal(status: u16, body: &str) {
    if !is_upgrade_refusal(status, body) {
        return;
    }
    if let Some(account) = signed_in_account() {
        let mut gated = UPGRADE_REQUIRED.lock().unwrap_or_else(|p| p.into_inner());
        if gated.as_deref() != Some(account.as_str()) {
            log::info!("[botsection] this plan doesn't include Co-workers; no more bot calls until the plan changes");
            *gated = Some(account);
        }
    }
}

/// Refuse here, the way the server would, while the gate is down for this account.
fn gate() -> Result<(), ApiError> {
    if upgrade_required() {
        return Err(ApiError::Server { status: 403, body: format!(r#"{{"code":"{UPGRADE_CODE}"}}"#) });
    }
    Ok(())
}

/// Send + deserialize, mapping a non-2xx to `ApiError::Server`.
async fn send_json<T: DeserializeOwned>(rb: reqwest::RequestBuilder) -> Result<T, ApiError> {
    let resp = rb.send().await.map_err(|e| ApiError::Network(e.to_string()))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        note_refusal(status.as_u16(), &body);
        return Err(ApiError::Server { status: status.as_u16(), body });
    }
    let text = resp.text().await.map_err(|e| ApiError::Network(e.to_string()))?;
    serde_json::from_str::<T>(&text).map_err(|e| {
        log::warn!(target: "cyberneurova::botsection", "couldn't read a {} reply: {e}", std::any::type_name::<T>());
        ApiError::Network(format!("couldn't read the server's reply: {e}"))
    })
}

/// Send, discarding the body (checks status only).
async fn send_ok(rb: reqwest::RequestBuilder) -> Result<(), ApiError> {
    let resp = rb.send().await.map_err(|e| ApiError::Network(e.to_string()))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        note_refusal(status.as_u16(), &body);
        return Err(ApiError::Server { status: status.as_u16(), body });
    }
    Ok(())
}

// ── Types ────────────────────────────────────────────────────────────────────

/// An agent contact — a persona + a device-enforced tool whitelist.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Agent {
    pub agent_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub avatar: Option<String>,
    #[serde(default)]
    pub instructions: Option<String>,
    #[serde(default)]
    pub bound_section: Option<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    // The server may send `null` for an empty list; `serde(default)` only covers
    // an ABSENT field, so a null would fail to decode — treat null as empty too.
    #[serde(default, deserialize_with = "de_null_vec")]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub archived_at: Option<String>,
    /// Computed server-side: `true` when the bot's capabilities grant no device-only
    /// tools (empty or research-only). When true, the server engine answers human
    /// messages itself — desktop must NOT run or claim a turn for this bot.
    #[serde(default)]
    pub server_answers: bool,
    #[serde(default)]
    pub is_assistant: bool,
    /// When `true`, mobile routes task runs to whichever desktop executor is online
    /// for this bot. Desktop can set it; mobile reads it alongside presence.
    #[serde(default)]
    pub remote_access: bool,
}

/// Deserialize a possibly-`null` string array as an empty Vec.
fn de_null_vec<'de, D>(d: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<String>>::deserialize(d)?.unwrap_or_default())
}

/// Create-agent body. `None` fields are omitted so the server applies defaults.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewAgent {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bound_section: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_access: Option<bool>,
    /// `Some("device")` for the hidden per-machine agent that speaks for this
    /// desktop in its Remote Control session rooms (never listed as a contact).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// A room — the universal chat/contact. `dm` = 1 human + 1 agent; `group` = N.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Room {
    pub room_id: String,
    #[serde(rename = "type", default)]
    pub kind: String, // "dm" | "group"
    /// The account that created the room. Being added to someone's room doesn't make
    /// it yours, so a desktop only serves rooms its own account owns.
    #[serde(default)]
    pub owner_user_id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub responder_agent_id: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub archived_at: Option<String>,
    /// Session rooms (Remote Control for a desktop chat): which device + chat this
    /// room mirrors, and whether the phone may currently drive it.
    #[serde(default)]
    pub source_device_id: Option<String>,
    #[serde(default)]
    pub source_chat_id: Option<String>,
    #[serde(default)]
    pub remote_enabled: Option<bool>,
    // ── List-row fields (`GET /rooms?withPreview=true` only) ──
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message_sender_type: Option<String>,
    /// The agent's name, or null for the human ("You").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message_sender_name: Option<String>,
    /// A DM's bot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// `{runId, status}` of a live run — Running / Needs you on the row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_run: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unread_count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_read_seq: Option<i64>,
}

/// One message. `(roomId, seq)` is the monotonic ordering + catch-up backbone.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    pub message_id: String,
    pub room_id: String,
    pub seq: i64,
    #[serde(default)]
    pub sender_id: Option<String>,
    #[serde(default)]
    pub sender_type: Option<String>, // "human" | "agent" | "system"
    #[serde(default)]
    pub blocks: serde_json::Value, // typed block array (text/task_*/approval/…)
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
}

/// A run — the record of a task-turn; execution is on-device (RULE #1).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    pub run_id: String,
    pub room_id: String,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub status: String, // pending|running|waiting_approval|done|failed|cancelled
    #[serde(default)]
    pub trigger: Option<String>,
    #[serde(default)]
    pub checkpoint: Option<serde_json::Value>,
}

// Response envelopes.
#[derive(Deserialize)]
struct AgentsResp {
    agents: Vec<Agent>,
}
#[derive(Deserialize)]
struct AgentResp {
    agent: Agent,
}
#[derive(Deserialize)]
struct RoomsResp {
    rooms: Vec<Room>,
}
#[derive(Deserialize)]
struct RoomResp {
    room: Room,
}
#[derive(Deserialize)]
struct MessagesResp {
    messages: Vec<Message>,
    /// The server's clock at the read (ISO or epoch ms): the next `updated_after`.
    #[serde(default, rename = "serverTime")]
    server_time: Option<serde_json::Value>,
}
#[derive(Deserialize)]
struct MessageResp {
    message: Message,
}
#[derive(Deserialize)]
struct RunResp {
    run: Run,
}

// ── Agents (contacts) ────────────────────────────────────────────────────────

pub async fn list_agents(include_archived: bool) -> Result<Vec<Agent>, ApiError> {
    let path = if include_archived { "/agents?includeArchived=1" } else { "/agents" };
    let r: AgentsResp = send_json(request(reqwest::Method::GET, path).await?).await?;
    Ok(r.agents)
}

pub async fn create_agent(input: &NewAgent) -> Result<Agent, ApiError> {
    let r: AgentResp = send_json(request(reqwest::Method::POST, "/agents").await?.json(input)).await?;
    Ok(r.agent)
}

pub async fn get_agent(agent_id: &str) -> Result<Agent, ApiError> {
    let r: AgentResp = send_json(request(reqwest::Method::GET, &format!("/agents/{agent_id}")).await?).await?;
    Ok(r.agent)
}

/// Update any subset of fields (raw JSON so partial patches — incl. `pinned` /
/// `archived` — are expressible without a wide struct).
pub async fn update_agent(agent_id: &str, patch: &serde_json::Value) -> Result<Agent, ApiError> {
    let r: AgentResp =
        send_json(request(reqwest::Method::POST, &format!("/agents/{agent_id}")).await?.json(patch)).await?;
    Ok(r.agent)
}

pub async fn delete_agent(agent_id: &str) -> Result<(), ApiError> {
    send_ok(request(reqwest::Method::DELETE, &format!("/agents/{agent_id}")).await?).await
}

// ── Rooms + participants ─────────────────────────────────────────────────────

pub async fn list_rooms() -> Result<Vec<Room>, ApiError> {
    let r: RoomsResp = send_json(request(reqwest::Method::GET, "/rooms").await?).await?;
    Ok(r.rooms)
}

/// The list view: every room incl. archived, each with its last-message preview,
/// live run and unread count — one call renders the whole sidebar.
pub async fn list_rooms_with_preview() -> Result<Vec<Room>, ApiError> {
    let r: RoomsResp = send_json(
        request(reqwest::Method::GET, "/rooms?withPreview=true&includeArchived=true&limit=200").await?,
    )
    .await?;
    Ok(r.rooms)
}

/// Advance the user's read cursor in a room (syncs unread across devices).
pub async fn mark_room_read(room_id: &str, seq: i64) -> Result<(), ApiError> {
    send_ok(
        request(reqwest::Method::POST, &format!("/rooms/{room_id}/read"))
            .await?
            .json(&serde_json::json!({ "seq": seq })),
    )
    .await
}

/// Create a DM (`kind="dm"`, `agent_id` required) or a group (`kind="group"`).
pub async fn create_room(
    kind: &str,
    agent_id: Option<&str>,
    title: Option<&str>,
) -> Result<Room, ApiError> {
    let mut body = serde_json::json!({ "type": kind });
    if let Some(a) = agent_id {
        body["agentId"] = serde_json::json!(a);
    }
    if let Some(t) = title {
        body["title"] = serde_json::json!(t);
    }
    let r: RoomResp = send_json(request(reqwest::Method::POST, "/rooms").await?.json(&body)).await?;
    Ok(r.room)
}

pub async fn create_dm_session(agent_id: &str) -> Result<Room, ApiError> {
    let body = serde_json::json!({ "type": "dm", "agentId": agent_id, "forceNew": true });
    let r: RoomResp = send_json(request(reqwest::Method::POST, "/rooms").await?.json(&body)).await?;
    Ok(r.room)
}

/// Every thread with one bot, newest first, with previews.
pub async fn list_dm_sessions(agent_id: &str) -> Result<Vec<Room>, ApiError> {
    let r: RoomsResp = send_json(
        request(
            reqwest::Method::GET,
            &format!("/rooms?type=dm&agentId={agent_id}&withPreview=true&limit=50"),
        )
        .await?,
    )
    .await?;
    Ok(r.rooms)
}

/// Create (or, idempotently, return) the SESSION room that mirrors one desktop
/// chat for Remote Control — one room per `(owner, sourceDeviceId, sourceChatId)`
/// server-side, so turning Remote Control off and on keeps the history.
pub async fn create_session_room(
    source_device_id: &str,
    source_chat_id: &str,
    title: Option<&str>,
    workdir: Option<&str>,
) -> Result<Room, ApiError> {
    let mut body = serde_json::json!({
        "type": "session",
        "sourceDeviceId": source_device_id,
        "sourceChatId": source_chat_id,
    });
    if let Some(t) = title {
        body["title"] = serde_json::json!(t);
    }
    if let Some(w) = workdir {
        body["workdir"] = serde_json::json!(w);
    }
    let r: RoomResp = send_json(request(reqwest::Method::POST, "/rooms").await?.json(&body)).await?;
    Ok(r.room)
}

pub async fn get_room(room_id: &str) -> Result<Room, ApiError> {
    let r: RoomResp = send_json(request(reqwest::Method::GET, &format!("/rooms/{room_id}")).await?).await?;
    Ok(r.room)
}

pub async fn update_room(room_id: &str, patch: &serde_json::Value) -> Result<Room, ApiError> {
    let r: RoomResp = send_json(request(reqwest::Method::POST, &format!("/rooms/{room_id}")).await?.json(patch)).await?;
    Ok(r.room)
}

pub async fn delete_room(room_id: &str) -> Result<(), ApiError> {
    send_ok(request(reqwest::Method::DELETE, &format!("/rooms/{room_id}")).await?).await
}

pub async fn add_participant(
    room_id: &str,
    member_id: &str,
    member_type: &str,
) -> Result<(), ApiError> {
    let body = serde_json::json!({ "memberId": member_id, "memberType": member_type });
    send_ok(request(reqwest::Method::POST, &format!("/rooms/{room_id}/participants")).await?.json(&body)).await
}

/// A room participant (human or agent). `member_id` is the agent id (for an
/// agent) or the human id.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Participant {
    pub member_id: String,
    #[serde(default)]
    pub member_type: String, // "human" | "agent"
    #[serde(default)]
    pub role: Option<String>,
}

/// A room's participants. Tolerant on purpose: any decode/shape mismatch surfaces
/// as an error the caller can swallow (the desktop falls back to its local
/// group-member cache), so a slightly different server shape never breaks groups.
pub async fn get_participants(room_id: &str) -> Result<Vec<Participant>, ApiError> {
    #[derive(serde::Deserialize)]
    struct Resp {
        #[serde(default)]
        participants: Vec<Participant>,
    }
    let r: Resp = send_json(request(reqwest::Method::GET, &format!("/rooms/{room_id}/participants")).await?).await?;
    Ok(r.participants)
}

// ── Messages ─────────────────────────────────────────────────────────────────

/// Ordered history / catch-up. `after_seq` fills the gap since your last seq.
pub async fn get_messages(room_id: &str, after_seq: Option<i64>, limit: Option<u32>) -> Result<Vec<Message>, ApiError> {
    let mut path = format!("/rooms/{room_id}/messages");
    let mut q: Vec<String> = Vec::new();
    if let Some(s) = after_seq {
        q.push(format!("after_seq={s}"));
    }
    if let Some(l) = limit {
        q.push(format!("limit={l}"));
    }
    if !q.is_empty() {
        path.push('?');
        path.push_str(&q.join("&"));
    }
    let r: MessagesResp = send_json(request(reqwest::Method::GET, &path).await?).await?;
    Ok(r.messages)
}

/// The server's largest page.
const MESSAGE_PAGE: u32 = 500;
/// A room's history is capped here when read: enough context for a reply and a full
/// screen of scrollback, while a years-long room stays cheap.
pub const RECENT_MESSAGES: usize = 300;

/// A room's NEWEST messages, oldest first. A plain read returns the OLDEST page, so
/// past 100 messages a bot answered an old message and the thread stopped short.
pub async fn get_recent_messages(room_id: &str) -> Result<Vec<Message>, ApiError> {
    let mut all: Vec<Message> = Vec::new();
    let mut after: Option<i64> = None;
    loop {
        let page = get_messages(room_id, after, Some(MESSAGE_PAGE)).await?;
        let full = page.len() >= MESSAGE_PAGE as usize;
        let Some(last) = page.last().map(|m| m.seq) else { break };
        after = Some(last);
        all.extend(page);
        keep_newest(&mut all, RECENT_MESSAGES);
        if !full {
            break;
        }
    }
    Ok(all)
}

fn keep_newest<T>(items: &mut Vec<T>, keep: usize) {
    if items.len() > keep {
        items.drain(..items.len() - keep);
    }
}

pub async fn get_messages_since(
    room_id: &str,
    after_seq: i64,
    updated_after: Option<&str>,
    limit: u32,
) -> Result<(Vec<Message>, Option<String>), ApiError> {
    let mut path = format!("/rooms/{room_id}/messages?after_seq={after_seq}&limit={limit}");
    if let Some(u) = updated_after {
        path.push_str("&updated_after=");
        path.push_str(&url_encode_query(u));
    }
    let r: MessagesResp = send_json(request(reqwest::Method::GET, &path).await?).await?;
    let server_time = r.server_time.and_then(|v| match v {
        serde_json::Value::String(s) => Some(s),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    });
    Ok((r.messages, server_time))
}

pub(crate) fn url_encode_query(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Post a human message. `blocks` is the typed block array; `client_nonce` makes
/// a network retry idempotent (returns the original message).
pub async fn post_message(
    room_id: &str,
    blocks: &serde_json::Value,
    client_nonce: Option<&str>,
) -> Result<Message, ApiError> {
    let mut body = serde_json::json!({ "blocks": blocks });
    if let Some(n) = client_nonce {
        body["clientNonce"] = serde_json::json!(n);
    }
    let r: MessageResp =
        send_json(request(reqwest::Method::POST, &format!("/rooms/{room_id}/messages")).await?.json(&body)).await?;
    Ok(r.message)
}

/// Post a message with a fully-custom body (so an agent reply can carry
/// `senderId`/`senderType`/`runId` if the engine attributes by those fields).
pub async fn post_message_full(room_id: &str, body: &serde_json::Value) -> Result<Message, ApiError> {
    let body = with_message_run_id(body);
    let r: MessageResp =
        send_json(request(reqwest::Method::POST, &format!("/rooms/{room_id}/messages")).await?.json(&body)).await?;
    Ok(r.message)
}

fn with_message_run_id(body: &serde_json::Value) -> serde_json::Value {
    let mut body = body.clone();
    if body.get("runId").is_none() {
        let run = body.get("blocks").and_then(|b| b.as_array()).and_then(|blocks| {
            blocks.iter().find_map(|b| b.get("runId").and_then(|r| r.as_str()).filter(|r| !r.is_empty()).map(str::to_string))
        });
        if let (Some(run), Some(obj)) = (run, body.as_object_mut()) {
            obj.insert("runId".into(), serde_json::Value::String(run));
        }
    }
    body
}

/// Post an AGENT reply (text block). Uses `senderType:"agent"` + `agentId` so the
/// message is attributed to the bot, not the human, on all clients.
pub async fn post_agent_reply(
    room_id: &str,
    text: &str,
    agent_id: &str,
    agent_name: &str,
) -> Result<Message, ApiError> {
    post_agent_block(room_id, "text", text, agent_id, agent_name).await
}

/// Post a single agent-authored block. Sets `senderType:"agent"` + `agentId` at
/// the message level (B2 contract) so the reply shows as the bot on all devices.
/// Also keeps `authorAgentId`/`authorName` at the block level for older clients.
pub async fn post_agent_block(
    room_id: &str,
    block_type: &str,
    text: &str,
    agent_id: &str,
    agent_name: &str,
) -> Result<Message, ApiError> {
    let body = serde_json::json!({
        "senderType": "agent",
        "agentId": agent_id,
        "blocks": [{
            "type": block_type,
            "text": text,
            "authorAgentId": agent_id,
            "authorName": agent_name,
        }]
    });
    post_message_full(room_id, &body).await
}

/// Post ARBITRARY `blocks` to a room AS THE AGENT (`senderType:"agent"`, `agentId`),
/// so the message ENVELOPE's sender is the bot, not the signed-in human.
/// [`post_agent_block`] only expresses one simple `{type,text}` block; a remote
/// approval/question carries a rich block (`questionId`, `options`, `critical`, …),
/// so the remote elicitation handlers use this. The phone renders the author from
/// `senderType`/`senderId` (NOT the in-block `authorAgentId` marker), so without
/// the agent envelope a remote approval showed up as the user's own message (B-4).
pub async fn post_agent_message(
    room_id: &str,
    blocks: &serde_json::Value,
    agent_id: &str,
) -> Result<Message, ApiError> {
    let body = serde_json::json!({
        "senderType": "agent",
        "agentId": agent_id,
        "blocks": blocks,
    });
    post_message_full(room_id, &body).await
}

// ── The room's task board ────────────────────────────────────────────────────

/// A task on a group room's board. Statuses: open, in_progress, blocked, done, cancelled.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoomTask {
    pub task_id: String,
}

#[derive(Deserialize)]
struct RoomTaskResp {
    task: RoomTask,
}

/// Add a task to a room's board, with no deadline: the server's autonomy sweep only
/// acts on a deadline, or in a room with an assistant.
pub async fn create_room_task(
    room_id: &str,
    title: &str,
    description: Option<&str>,
    assignee_agent_id: Option<&str>,
) -> Result<RoomTask, ApiError> {
    let body = serde_json::json!({ "title": title, "description": description, "assigneeAgentId": assignee_agent_id });
    let path = format!("/rooms/{room_id}/tasks");
    let resp: RoomTaskResp = send_json(request(reqwest::Method::POST, &path).await?.json(&body)).await?;
    Ok(resp.task)
}

pub async fn update_room_task(room_id: &str, task_id: &str, status: &str) -> Result<(), ApiError> {
    let path = format!("/rooms/{room_id}/tasks/{task_id}");
    send_ok(request(reqwest::Method::PATCH, &path).await?.json(&serde_json::json!({ "status": status }))).await
}

// ── Runs (task-turn RECORD; execution is on-device) ──────────────────────────

/// Create a run record. Pass `lease_owner` (this device id) + `lease_ttl_ms` to
/// create it WITH a lease (S0.4): the server's 60s reclaim sweep then marks it
/// `failed` if the holder stops renewing (a desktop that dies mid-run no longer
/// leaves it `running` forever). A run created WITHOUT a lease (`None`) is never
/// reclaimed — so local, non-remote runs are unaffected. The remote executor must
/// then heartbeat [`renew_lease`] every ~TTL/2 while the run is live.
pub async fn create_run(
    room_id: &str,
    agent_id: &str,
    trigger: Option<&str>,
    lease_owner: Option<&str>,
    lease_ttl_ms: Option<u64>,
) -> Result<Run, ApiError> {
    let mut body = serde_json::json!({ "agentId": agent_id });
    if let Some(t) = trigger {
        body["trigger"] = serde_json::json!(t);
    }
    if let Some(owner) = lease_owner {
        body["leaseOwner"] = serde_json::json!(owner);
    }
    if let Some(ttl) = lease_ttl_ms {
        body["leaseTtlMs"] = serde_json::json!(ttl);
    }
    let r: RunResp = send_json(request(reqwest::Method::POST, &format!("/rooms/{room_id}/runs")).await?.json(&body)).await?;
    Ok(r.run)
}

/// Default run-lease TTL (S0.4): the server reclaims a leased run after this with
/// no renewal. Heartbeat at ~TTL/2 (60s). The sweep runs every 60s.
pub const LEASE_TTL_MS: u64 = 120_000;

/// Renew a run's lease (S0.4): `POST /runs/{id}/lease { leaseOwner, ttlMs }`. Touches
/// ONLY `leaseExpiry` — it never clobbers a parked `waiting_approval` status and
/// fans no `run` SSE event, so a 60s heartbeat is silent to the phone. Returns
/// `Ok(true)` renewed, `Ok(false)` if the lease was lost (404 — another device took
/// it over, or membership gone) which is the signal to STOP, and `Err` on a
/// transient failure (the caller keeps going — a blip must not kill a healthy run).
pub async fn renew_lease(run_id: &str, lease_owner: &str) -> Result<bool, ApiError> {
    let body = serde_json::json!({ "leaseOwner": lease_owner, "ttlMs": LEASE_TTL_MS });
    match send_ok(request(reqwest::Method::POST, &format!("/runs/{run_id}/lease")).await?.json(&body)).await {
        Ok(()) => Ok(true),
        Err(ApiError::Server { status: 404, .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

pub async fn get_run(run_id: &str) -> Result<Run, ApiError> {
    let r: RunResp = send_json(request(reqwest::Method::GET, &format!("/runs/{run_id}")).await?).await?;
    Ok(r.run)
}

/// Advance a run's status (+ optional checkpoint). The desktop is the single
/// writer; pass `expect_fence` under contention for the fencing guard.
pub async fn advance_run(run_id: &str, patch: &serde_json::Value) -> Result<Run, ApiError> {
    let r: RunResp = send_json(request(reqwest::Method::POST, &format!("/runs/{run_id}")).await?.json(patch)).await?;
    Ok(r.run)
}

// ── Remote control: presence, up-lane commands, turn-taking ──────────────────
//
// Desktop is the AUTHORITY/EXECUTOR (RULE #1): it heartbeats presence (its being
// online is what makes a room writable for the user's other devices), CLAIMS the
// up-lane command queue a remote enqueues, executes on-device, and reports back.
// the server's contract.

/// An up-lane command — an instruction a REMOTE device enqueues for the executor
/// (desktop) to claim + act on. Writes NO authoritative state; results flow back
/// down the message log. `kind ∈ run|steer|change_model|upload_file|answer|
/// approve|reject|cancel`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Command {
    pub command_id: String,
    pub room_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub payload: serde_json::Value,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub status: String, // pending|claimed|done|failed|cancelled
    #[serde(default)]
    pub client_nonce: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    /// The account that sent it.
    #[serde(default)]
    pub issuer_user_id: Option<String>,
    /// The device that claimed it (`owner` of the claim).
    #[serde(default)]
    pub claimed_by: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    /// What the claimer reported. A Remote Control failure carries `{"code": …}`.
    #[serde(default)]
    pub result: Option<serde_json::Value>,
    /// When the server stops letting it be claimed (C3).
    #[serde(default)]
    pub expires_at: Option<String>,
    /// The only device allowed to claim it, when one is named (C3).
    #[serde(default)]
    pub target_device_id: Option<String>,
}

/// A device's presence. `online` = seen within the engine liveness window (~60s).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Presence {
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub role: Option<String>, // desktop|mobile|web
    #[serde(default)]
    pub status: Option<String>, // online|offline
    #[serde(default)]
    pub last_seen_at: Option<String>,
    #[serde(default, deserialize_with = "crate::api::lenient::null_as_default")]
    pub online: bool,
    /// Declared capabilities, e.g. `["executor"]` when the device has Remote control
    /// on. Empty for devices that don't declare any. Used by clients to distinguish
    /// "online" from "online + can run bots". The server sends `null` for a device
    /// that never declared any: one such row failed the whole presence read.
    #[serde(default, deserialize_with = "crate::api::lenient::null_as_default")]
    pub capabilities: Vec<String>,
}

#[derive(Deserialize)]
struct CommandsResp {
    #[serde(default)]
    commands: Vec<Command>,
}
#[derive(Deserialize)]
struct CommandResp {
    command: Command,
}
#[derive(Deserialize)]
struct PresenceListResp {
    #[serde(default)]
    presence: Vec<Presence>,
}
#[derive(Deserialize)]
struct PresenceOneResp {
    presence: Presence,
}

/// A stable per-install device id (for presence + run-lease ownership). Read-or-
/// create a UUID persisted next to the other config files
/// (`config_dir()/cyberneurova/device_id`). Falls back to a per-process id if
/// there's no config dir.
pub fn device_id() -> String {
    let path = crate::paths::config_root().map(|d| d.join("device_id"));
    if let Some(p) = &path {
        if let Ok(s) = std::fs::read_to_string(p) {
            let s = s.trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
        let id = uuid::Uuid::new_v4().to_string();
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(p, &id);
        return id;
    }
    uuid::Uuid::new_v4().to_string()
}

/// Heartbeat this device's presence. Being `online` is what makes a room writable
/// for the user's other devices (offline desktop ⇒ remote is read-only).
/// `capabilities`: when `Some`, included in the body so other devices can gate on
/// specific declared roles (e.g. `["executor"]` → "Desktop can run bots"). Pass
/// `None` for a plain online/offline heartbeat.
pub async fn post_presence(
    device_id: &str,
    role: &str,
    status: &str,
    capabilities: Option<&[&str]>,
) -> Result<Presence, ApiError> {
    let mut body = serde_json::json!({ "deviceId": device_id, "role": role, "status": status });
    if let Some(caps) = capabilities {
        body["capabilities"] = serde_json::json!(caps);
    }
    let r: PresenceOneResp =
        send_json(request(reqwest::Method::POST, "/presence").await?.json(&body)).await?;
    Ok(r.presence)
}

/// Why a device went offline. A device that said why gets no "your desktop went dark"
/// push; that push is for crashes and lost connections. Only offline posts carry one:
/// the server clears it when the device next posts online.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineReason {
    Quit,
    Sleep,
    SignedOut,
}

impl OfflineReason {
    pub fn as_str(self) -> &'static str {
        match self {
            OfflineReason::Quit => "quit",
            OfflineReason::Sleep => "sleep",
            OfflineReason::SignedOut => "signed_out",
        }
    }
}

/// No capabilities: the server keeps the last known set.
fn offline_body(device_id: &str, role: &str, reason: OfflineReason) -> serde_json::Value {
    serde_json::json!({ "deviceId": device_id, "role": role, "status": "offline", "reason": reason.as_str() })
}

/// This device is going offline, and why. `POST /presence` takes the status and ignores
/// unknown fields, so `reason` waits for the server to read it.
///
/// Sent as the machine sleeps or the app exits, so it only uses a token this process
/// already holds, and is simply not sent without one. A refresh rotates the token: one
/// cut off here would lose the reply, and the new token with it, and the session would
/// not survive the night (`auth::cached_access_token`).
pub async fn post_presence_offline(device_id: &str, role: &str, reason: OfflineReason) -> Result<(), ApiError> {
    let builder = if let Some(tok) = dev_token() {
        http_client()?.post(format!("{}/api/presence", base_url())).bearer_auth(tok)
    } else {
        let access = crate::auth::cached_access_token()
            .ok_or_else(|| ApiError::Network("no token at hand to say this device is going offline".to_string()))?;
        http_client()?.post(format!("{}/api/oauth/v1/bot/presence", crate::auth::config::AUTH_BASE_URL)).bearer_auth(access)
    };
    send_ok(builder.json(&offline_body(device_id, role, reason))).await
}

/// List the user's devices with an `online` flag (seen within the liveness window).
pub async fn get_presence() -> Result<Vec<Presence>, ApiError> {
    let r: PresenceListResp = send_json(request(reqwest::Method::GET, "/presence").await?).await?;
    Ok(r.presence)
}

/// Atomically claim the next pending up-lane commands for a room, in FIFO order
/// (`owner` = this device; `max` caps the batch). Single-writer: two desktops can
/// never grab the same command.
pub async fn claim_commands(room_id: &str, owner: &str, max: u32) -> Result<Vec<Command>, ApiError> {
    let body = serde_json::json!({ "owner": owner, "max": max });
    let r: CommandsResp = send_json(
        request(reqwest::Method::POST, &format!("/rooms/{room_id}/commands/claim"))
            .await?
            .json(&body),
    )
    .await?;
    Ok(r.commands)
}

/// List a room's commands (membership-gated). `status`/`after_id` filter the tail.
pub async fn list_commands(
    room_id: &str,
    status: Option<&str>,
    after_id: Option<&str>,
    limit: Option<u32>,
) -> Result<Vec<Command>, ApiError> {
    let mut path = format!("/rooms/{room_id}/commands");
    let mut q: Vec<String> = Vec::new();
    if let Some(s) = status {
        q.push(format!("status={s}"));
    }
    if let Some(a) = after_id {
        q.push(format!("after_id={a}"));
    }
    if let Some(l) = limit {
        q.push(format!("limit={l}"));
    }
    if !q.is_empty() {
        path.push('?');
        path.push_str(&q.join("&"));
    }
    let r: CommandsResp = send_json(request(reqwest::Method::GET, &path).await?).await?;
    Ok(r.commands)
}

/// Report a claimed command's outcome (`done`/`failed`/`cancelled`), closing the
/// loop for a remote awaiting an approval/answer.
pub async fn complete_command(
    command_id: &str,
    status: &str,
    result: Option<serde_json::Value>,
    error: Option<&str>,
) -> Result<Command, ApiError> {
    let mut body = serde_json::json!({ "status": status });
    if let Some(r) = result {
        body["result"] = r;
    }
    if let Some(e) = error {
        body["error"] = serde_json::json!(e);
    }
    let r: CommandResp =
        send_json(request(reqwest::Method::POST, &format!("/commands/{command_id}")).await?.json(&body))
            .await?;
    Ok(r.command)
}

/// Enqueue an up-lane command (the REMOTE side of the lane). `client_nonce` makes
/// a network retry idempotent so a task can never run twice.
pub async fn enqueue_command(
    room_id: &str,
    kind: &str,
    payload: serde_json::Value,
    run_id: Option<&str>,
    client_nonce: Option<&str>,
) -> Result<Command, ApiError> {
    enqueue_command_for(room_id, kind, payload, run_id, client_nonce, None).await
}

/// How long a command stays claimable. The server cancels an older one at claim
/// (`error: "expired"`), so a command captured or held up somewhere can't run days
/// later. Generous enough for an answer given late from the phone (away mode).
pub const COMMAND_TTL: chrono::Duration = chrono::Duration::hours(24);

/// The body of an up-lane command. `target_device`: only that device may claim it
/// (the server checks its claim `owner`), for a command meant for one desktop.
pub fn command_body(
    kind: &str,
    payload: serde_json::Value,
    run_id: Option<&str>,
    client_nonce: Option<&str>,
    target_device: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> serde_json::Value {
    let mut body = serde_json::json!({ "kind": kind, "payload": payload });
    if let Some(r) = run_id {
        body["runId"] = serde_json::json!(r);
    }
    if let Some(n) = client_nonce {
        body["clientNonce"] = serde_json::json!(n);
    }
    body["expiresAt"] = serde_json::json!((now + COMMAND_TTL).to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    if let Some(d) = target_device.filter(|d| !d.is_empty()) {
        body["targetDeviceId"] = serde_json::json!(d);
    }
    body
}

/// [`enqueue_command`] aimed at one device (see [`command_body`]).
pub async fn enqueue_command_for(
    room_id: &str,
    kind: &str,
    payload: serde_json::Value,
    run_id: Option<&str>,
    client_nonce: Option<&str>,
    target_device: Option<&str>,
) -> Result<Command, ApiError> {
    let body = command_body(kind, payload, run_id, client_nonce, target_device, chrono::Utc::now());
    let r: CommandResp = send_json(
        request(reqwest::Method::POST, &format!("/rooms/{room_id}/commands"))
            .await?
            .json(&body),
    )
    .await?;
    Ok(r.command)
}

// ── Binary transfer: files / images (§ remote control) ───────────────────────
//
// Upload raw bytes to a room (25 MiB cap, TTL-reaped) and fetch them back. After
// uploading, post an `image` (down) or `file_ref` (up) block referencing the
// `fileId`; the recipient fetches via `get_file`. Contract: BOT_SECTION_API.md §"
// Remote control — binary transfer".

/// A stored file's metadata (the upload response).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileMeta {
    pub file_id: String,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub sha256: Option<String>,
}
#[derive(Deserialize)]
struct FileResp {
    file: FileMeta,
}

/// Upload raw bytes to a room. `direction` = `"up"` (user→device) or `"down"`
/// (device→user, e.g. a screenshot). Returns the file metadata (incl. `fileId`).
/// Cap 25 MiB → `413`.
pub async fn upload_file(
    room_id: &str,
    bytes: Vec<u8>,
    filename: &str,
    content_type: &str,
    direction: &str,
) -> Result<FileMeta, ApiError> {
    let rb = request(reqwest::Method::POST, &format!("/rooms/{room_id}/files"))
        .await?
        .header("Content-Type", content_type)
        .header("X-Filename", filename)
        .header("X-Direction", direction)
        .body(bytes);
    let r: FileResp = send_json(rb).await?;
    Ok(r.file)
}

/// Fetch a file's raw bytes + its content-type (membership-gated; `410` if reaped).
pub async fn get_file(file_id: &str) -> Result<(Vec<u8>, String), ApiError> {
    let resp = request(reqwest::Method::GET, &format!("/files/{file_id}"))
        .await?
        .send()
        .await
        .map_err(|e| ApiError::Network(e.to_string()))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        note_refusal(status.as_u16(), &body);
        return Err(ApiError::Server { status: status.as_u16(), body });
    }
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| ApiError::Network(e.to_string()))?
        .to_vec();
    Ok((bytes, content_type))
}

// ── Durable files (the SHARED engine store, not the transient bot blob) ───────
//
// The transient `upload_file`/`get_file` above hit the bot-section blob store
// (TTL-reaped, 25 MiB). These hit chat/core's durable shims on the MAIN OAuth API
// (`POST /api/oauth/v1/files/upload`, `GET /api/core/files/<id>`) — NOT the `/bot`
// proxy — so an image survives. Used for persistent/project attachments.

/// Mint a fresh OAuth access token off the async runtime (blocking keyring read).
async fn access_token() -> Result<String, ApiError> {
    tokio::task::spawn_blocking(crate::auth::get_fresh_access_token_blocking)
        .await
        .map_err(|e| ApiError::Network(format!("token task join: {e}")))?
        .map(|(_uid, access)| access)
        .map_err(|_| ApiError::Network("not signed in — sign in to upload files".to_string()))
}

/// A file in the durable engine store (the `POST /files/upload` response).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DurableFile {
    /// Durable engine-store URL, e.g. `/api/core/files/<id>` — survives; not reaped.
    pub url: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
}

/// Upload bytes to the DURABLE engine store (paid tier only — the engine runs the
/// vision/parse pass on upload; `403` for free). `room_id` namespaces the file. The
/// returned `url` persists. Builds the request directly (main OAuth API, not `/bot`).
pub async fn upload_file_durable(
    bytes: Vec<u8>,
    filename: &str,
    content_type: &str,
    room_id: Option<&str>,
) -> Result<DurableFile, ApiError> {
    let access = access_token().await?;
    let part = reqwest::multipart::Part::bytes(bytes)
        .file_name(filename.to_string())
        .mime_str(content_type)
        .map_err(|e| ApiError::Network(format!("bad content-type {content_type}: {e}")))?;
    let mut form = reqwest::multipart::Form::new().part("file", part);
    if let Some(rid) = room_id {
        form = form.text("roomId", rid.to_string());
    }
    let url = format!("{}/api/oauth/v1/files/upload", crate::auth::config::AUTH_BASE_URL);
    let resp = http_client()?
        .post(url)
        .bearer_auth(access)
        .multipart(form)
        .send()
        .await
        .map_err(|e| ApiError::Network(e.to_string()))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(ApiError::Server { status: status.as_u16(), body });
    }
    resp.json::<DurableFile>().await.map_err(|e| ApiError::Network(e.to_string()))
}

/// Where a durable file may be fetched from, or why not. The fetch carries the
/// account's token and the URL comes from message blocks and command payloads, so
/// anything but an `/api/` path on our own host over https is refused: never another
/// host, plain http, a port, or a URL with a user part. Backslashes are refused before
/// parsing, because parsers disagree on them: `https://cyberneurova.ai\@evil.com` reads
/// as either host depending on who's reading.
pub fn durable_file_url(url: &str) -> Result<String, String> {
    const REFUSED: &str = "That file link doesn't point to CyberNeurova, so it wasn't opened.";
    let raw = url.trim();
    if raw.is_empty() || raw.contains('\\') || raw.chars().any(char::is_control) {
        return Err(REFUSED.to_string());
    }
    let base = url::Url::parse(crate::auth::config::AUTH_BASE_URL).map_err(|_| REFUSED.to_string())?;
    let parsed = if raw.starts_with('/') {
        // `//evil.com/x` is a link to another host, not a path.
        if raw.starts_with("//") {
            return Err(REFUSED.to_string());
        }
        base.join(raw)
    } else {
        url::Url::parse(raw)
    }
    .map_err(|_| REFUSED.to_string())?;
    let same_host = parsed.scheme() == "https"
        && parsed.host_str() == base.host_str()
        && parsed.port_or_known_default() == base.port_or_known_default()
        && parsed.username().is_empty()
        && parsed.password().is_none();
    // Checked after parsing, which has already resolved any `..`.
    if !same_host || !parsed.path().starts_with("/api/") {
        return Err(REFUSED.to_string());
    }
    Ok(parsed.to_string())
}

/// Fetch a durable file's bytes + content-type by its store URL (`/api/core/files/<id>`,
/// bare path or absolute). Sends the `cnat_` bearer (the engine's third auth path), so
/// only to [`durable_file_url`]'s answer.
pub async fn get_durable_file(url_path: &str) -> Result<(Vec<u8>, String), ApiError> {
    let url = durable_file_url(url_path).map_err(ApiError::Network)?;
    let access = access_token().await?;
    let resp = http_client()?
        .get(url)
        .bearer_auth(access)
        .send()
        .await
        .map_err(|e| ApiError::Network(e.to_string()))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(ApiError::Server { status: status.as_u16(), body });
    }
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let bytes = resp.bytes().await.map_err(|e| ApiError::Network(e.to_string()))?.to_vec();
    Ok((bytes, content_type))
}

// ── Real-time /stream (SSE, per-user multiplexed push) ───────────────────────
//
// A single long-lived SSE stream per signed-in user; the server sends a `ping`
// every 25s to keep the connection alive. Events: `message`, `run`, `command`,
// `presence` (+ protocol `ready`/`ping`). The caller owns reconnect logic.

/// A typed event from the per-user SSE `/stream`.
///
/// The stream carries `{ "type": "...", ...fields }` JSON in each `data:` line.
/// We use an untagged/flattened pattern: `type` drives the variant; unknown types
/// fall through to `Unknown` so a new server event type doesn't crash the loop.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum StreamEvent {
    /// A new message was posted to a room the user is in. `message` is the nested
    /// persisted row (its own camelCase struct).
    Message { room_id: String, message: Message },
    /// A message was rewritten IN PLACE (a `replaceStep` post: a running step's
    /// live output, the `:agents` / `:jobs` chips). Replace the row by
    /// `messageId`; an after_seq catch-up never returns these updates.
    #[serde(rename = "message_updated")]
    MessageUpdated { room_id: String, message: Message },
    /// A run's status changed. FLAT on the wire: `{roomId, runId, status}` — not a
    /// nested `run` object.
    Run {
        room_id: String,
        #[serde(default)]
        run_id: Option<String>,
        #[serde(default)]
        status: String,
    },
    /// An up-lane command is pending for this room (executor wake signal).
    /// Server sends this FLAT — `commandId`/`kind`/`runId` are top-level fields, NOT
    /// nested inside a `command` object. `runId` is present only for run-scoped
    /// kinds (steer/answer/approve/reject/cancel), absent for `run`/`upload_file`.
    /// The full payload comes from the claim call.
    Command { room_id: String, command_id: String, kind: String, #[serde(default)] run_id: Option<String> },
    /// A device presence record was updated. FLAT on the wire:
    /// `{userId, deviceId, status, role, capabilities?}`. Desktop polls presence
    /// itself, so this just has to PARSE (not be dropped) — the heartbeat loop owns
    /// the data.
    Presence {
        #[serde(default)]
        device_id: Option<String>,
        #[serde(default)]
        status: Option<String>,
        #[serde(default)]
        role: Option<String>,
        #[serde(default)]
        capabilities: Option<Vec<String>>,
    },
    /// A new agent was created (refresh the contact list).
    /// Server sends `"type":"agent_created"` (snake_case, not camelCase).
    #[serde(rename = "agent_created")]
    AgentCreated { agent: Agent },
    /// An existing agent was updated (refresh the contact list).
    /// Server sends `"type":"agent_updated"` (snake_case, not camelCase).
    #[serde(rename = "agent_updated")]
    AgentUpdated { agent: Agent },
    /// An agent was deleted (remove it from the contact list).
    /// Server sends `"type":"agent_deleted"` with `agentId`.
    #[serde(rename = "agent_deleted")]
    AgentDeleted { agent_id: String },
    /// A room's title, pin, archive or Remote Control switch changed (on another
    /// device, usually the phone). Only the fields that changed are sent.
    #[serde(rename = "room_updated")]
    RoomUpdated {
        room_id: String,
        #[serde(default)]
        remote_enabled: Option<bool>,
        #[serde(default)]
        archived_at: Option<serde_json::Value>,
    },
    /// A room was deleted for good.
    #[serde(rename = "room_deleted")]
    RoomDeleted { room_id: String },
    /// An agent left a group (room-scoped). Fired by
    /// `DELETE /rooms/:roomId/participants/:memberId` — refresh the open roster.
    #[serde(rename = "participant_removed")]
    ParticipantRemoved { room_id: String, member_id: String },
    /// Protocol keepalive — ignore.
    #[serde(rename = "ping")]
    Ping,
    /// Protocol connection-ready marker — ignore.
    #[serde(rename = "ready")]
    Ready,
    /// Unknown/future event type — ignore.
    #[serde(other)]
    Unknown,
}

/// A streaming (no-timeout) HTTP client — the regular client has a 20s request
/// timeout which would cut the SSE stream. Only a connect timeout is set here;
/// the server's 25s ping keepalive keeps the connection alive.
fn stream_client() -> Result<reqwest::Client, ApiError> {
    let user_agent = crate::api::user_agent();
    reqwest::Client::builder()
        .user_agent(user_agent)
        .connect_timeout(Duration::from_secs(20))
        // Deliberately no .timeout() — SSE is a long-lived stream.
        .build()
        .map_err(|e| ApiError::Network(e.to_string()))
}

/// Build an authed request using the streaming client (same two-auth-mode logic
/// as `request`, but on `stream_client`).
async fn stream_request(method: reqwest::Method, path: &str) -> Result<reqwest::RequestBuilder, ApiError> {
    if let Some(tok) = dev_token() {
        let url = format!("{}/api{}", base_url(), path);
        return Ok(stream_client()?.request(method, url).bearer_auth(tok));
    }
    gate()?;
    let access = tokio::task::spawn_blocking(crate::auth::get_fresh_access_token_blocking)
        .await
        .map_err(|e| ApiError::Network(format!("token task join: {e}")))?
        .map_err(|_| ApiError::Network("not signed in".to_string()))?
        .1;
    let url = format!("{}/api/oauth/v1/bot{}", crate::auth::config::AUTH_BASE_URL, path);
    Ok(stream_client()?.request(method, url).bearer_auth(access))
}

/// Connect to the per-user SSE `/stream`. Returns the raw streaming response —
/// the caller reads `.bytes_stream()` and parses SSE lines. Reconnect on drop.
pub async fn stream_connect() -> Result<reqwest::Response, ApiError> {
    let rb = stream_request(reqwest::Method::GET, "/stream").await?;
    let resp = rb
        .header("Accept", "text/event-stream")
        .send()
        .await
        .map_err(|e| ApiError::Network(e.to_string()))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        note_refusal(status.as_u16(), &body);
        return Err(ApiError::Server { status: status.as_u16(), body });
    }
    Ok(resp)
}

#[cfg(test)]
mod gate_tests {
    /// Only the paid-only code trips the Co-workers gate: any other 403 (a room
    /// someone else owns, a revoked token) is answered per call, as before.
    #[test]
    fn only_the_upgrade_code_closes_the_gate() {
        assert!(super::is_upgrade_refusal(403, r#"{"code":"feature_requires_upgrade","error":"Upgrade"}"#));
        assert!(!super::is_upgrade_refusal(403, r#"{"code":"forbidden"}"#));
        assert!(!super::is_upgrade_refusal(402, r#"{"code":"feature_requires_upgrade"}"#));
    }

    #[test]
    fn a_paid_plan_lifts_the_gate_and_free_or_guest_doesnt() {
        for tier in ["pro", "Pro", "max", "team"] {
            assert!(super::is_paid(tier), "{tier}");
        }
        for tier in ["free", "FREE", "guest", "", " "] {
            assert!(!super::is_paid(tier), "{tier:?}");
        }
    }
}

#[cfg(test)]
mod stream_frame_tests {
    use super::*;

    /// The server stores anything else as no reason, and then the push fires.
    #[test]
    fn offline_reasons_are_the_servers_words() {
        assert_eq!(OfflineReason::Quit.as_str(), "quit");
        assert_eq!(OfflineReason::Sleep.as_str(), "sleep");
        assert_eq!(OfflineReason::SignedOut.as_str(), "signed_out");
    }

    #[test]
    fn an_offline_post_says_offline_and_why() {
        let body = offline_body("d1", "desktop", OfflineReason::Sleep);
        assert_eq!(body, serde_json::json!({ "deviceId": "d1", "role": "desktop", "status": "offline", "reason": "sleep" }));
    }

    #[test]
    fn message_frame_parses_with_camelcase_fields() {
        let f = r#"{"type":"message","roomId":"R1","message":{"messageId":"M1","roomId":"R1","seq":2,"senderId":"A1","senderType":"agent","blocks":[{"type":"text","text":"pear"}],"runId":null,"clientNonce":"n","createdAt":"2026-10-14T08:33:17.362Z"}}"#;
        match serde_json::from_str::<StreamEvent>(f).expect("message frame must parse") {
            StreamEvent::Message { room_id, message } => {
                assert_eq!(room_id, "R1");
                assert_eq!(message.message_id, "M1");
                assert_eq!(message.sender_type.as_deref(), Some("agent"));
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    /// An in-place rewrite (`replaceStep`) arrives as its own frame type and must
    /// not fall through to `Unknown`, or a controller's live step never updates.
    #[test]
    fn message_updated_frame_parses() {
        let f = r#"{"type":"message_updated","roomId":"R1","message":{"messageId":"M9","roomId":"R1","seq":7,"senderType":"agent","blocks":[{"type":"task_progress","stepId":"run:s3","state":"running","output":"Compiling"}]}}"#;
        match serde_json::from_str::<StreamEvent>(f).expect("message_updated must parse") {
            StreamEvent::MessageUpdated { room_id, message } => {
                assert_eq!(room_id, "R1");
                assert_eq!(message.message_id, "M9");
                assert_eq!(message.seq, 7);
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn run_frame_is_flat() {
        let f = r#"{"type":"run","roomId":"R1","runId":"RUN1","status":"running"}"#;
        match serde_json::from_str::<StreamEvent>(f).expect("run frame must parse") {
            StreamEvent::Run { room_id, run_id, status } => {
                assert_eq!(room_id, "R1");
                assert_eq!(run_id.as_deref(), Some("RUN1"));
                assert_eq!(status, "running");
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn command_frame_parses_and_run_id_is_optional() {
        // Run-scoped: runId present.
        let f = r#"{"type":"command","roomId":"R1","commandId":"C1","kind":"cancel","runId":"RUN1"}"#;
        match serde_json::from_str::<StreamEvent>(f).unwrap() {
            StreamEvent::Command { room_id, command_id, kind, run_id } => {
                assert_eq!((room_id.as_str(), command_id.as_str(), kind.as_str()), ("R1", "C1", "cancel"));
                assert_eq!(run_id.as_deref(), Some("RUN1"));
            }
            other => panic!("wrong variant: {other:?}"),
        }
        // `run` wake: no runId.
        let f = r#"{"type":"command","roomId":"R1","commandId":"C2","kind":"run"}"#;
        match serde_json::from_str::<StreamEvent>(f).unwrap() {
            StreamEvent::Command { command_id, kind, run_id, .. } => {
                assert_eq!((command_id.as_str(), kind.as_str()), ("C2", "run"));
                assert!(run_id.is_none());
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn presence_frame_is_flat_and_parses() {
        let f = r#"{"type":"presence","userId":"U1","deviceId":"desktop-abc","status":"online","role":"desktop","capabilities":["executor"]}"#;
        match serde_json::from_str::<StreamEvent>(f).expect("presence frame must parse") {
            StreamEvent::Presence { device_id, status, capabilities, .. } => {
                assert_eq!(device_id.as_deref(), Some("desktop-abc"));
                assert_eq!(status.as_deref(), Some("online"));
                assert_eq!(capabilities, Some(vec!["executor".to_string()]));
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn agent_events_and_deleted_parse() {
        let upd = r#"{"type":"agent_updated","userId":"U1","agent":{"agentId":"A1","ownerUserId":"U1","name":"QA Test Bot","title":null,"model":null,"capabilities":["research"],"remoteAccess":false,"serverAnswers":true,"pinned":false}}"#;
        assert!(matches!(serde_json::from_str::<StreamEvent>(upd).unwrap(), StreamEvent::AgentUpdated { .. }));
        let del = r#"{"type":"agent_deleted","userId":"U1","agentId":"A1"}"#;
        match serde_json::from_str::<StreamEvent>(del).unwrap() {
            StreamEvent::AgentDeleted { agent_id } => assert_eq!(agent_id, "A1"),
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn participant_removed_parses() {
        let f = r#"{"type":"participant_removed","roomId":"R1","memberId":"A1"}"#;
        match serde_json::from_str::<StreamEvent>(f).unwrap() {
            StreamEvent::ParticipantRemoved { room_id, member_id } => {
                assert_eq!((room_id.as_str(), member_id.as_str()), ("R1", "A1"));
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn control_frames_and_unknown_are_inert() {
        assert!(matches!(serde_json::from_str::<StreamEvent>(r#"{"type":"ready","userId":"U1"}"#).unwrap(), StreamEvent::Ready));
        assert!(matches!(serde_json::from_str::<StreamEvent>(r#"{"type":"ping"}"#).unwrap(), StreamEvent::Ping));
        // A future event type must fall through to Unknown, never error.
        assert!(matches!(serde_json::from_str::<StreamEvent>(r#"{"type":"room_moved","roomId":"R1"}"#).unwrap(), StreamEvent::Unknown));
    }

    #[test]
    fn a_presence_row_with_nulls_still_reads() {
        let r: super::PresenceListResp = serde_json::from_str(
            r#"{"presence":[{"deviceId":"a","online":null,"capabilities":null},{"deviceId":"b","online":true,"capabilities":["executor"]}],"serverTime":"2026-11-12T06:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(r.presence.len(), 2);
        assert!(r.presence[0].capabilities.is_empty() && !r.presence[0].online);
        assert_eq!(r.presence[1].capabilities, ["executor"]);
    }

    #[test]
    fn a_command_expires_and_can_name_its_device() {
        let now = chrono::Utc::now();
        let b = super::command_body("answer", serde_json::json!({ "questionId": "q" }), Some("R"), Some("n"), Some("dev-1"), now);
        let at = chrono::DateTime::parse_from_rfc3339(b["expiresAt"].as_str().unwrap()).unwrap();
        // Written to the millisecond, so a hair under 24 h.
        assert!((86_399..=86_400).contains(&(at.with_timezone(&chrono::Utc) - now).num_seconds()));
        assert_eq!(b["targetDeviceId"], "dev-1");
        assert_eq!(b["runId"], "R");
        let open = super::command_body("message", serde_json::json!({}), None, None, None, now);
        assert!(open.get("targetDeviceId").is_none(), "no device named: any executor");
    }

    /// A run's posts carry its `runId` on the message, where the server counts turns.
    #[test]
    fn a_run_post_names_its_run_on_the_message() {
        let body = serde_json::json!({ "senderType": "agent", "blocks": [{ "type": "task_progress", "runId": "R7" }] });
        assert_eq!(super::with_message_run_id(&body)["runId"], "R7");
        let plain = serde_json::json!({ "blocks": [{ "type": "text", "text": "hi" }] });
        assert!(super::with_message_run_id(&plain).get("runId").is_none(), "a note outside a run has none");
        let set = serde_json::json!({ "runId": "A", "blocks": [{ "runId": "B" }] });
        assert_eq!(super::with_message_run_id(&set)["runId"], "A", "an explicit one is kept");
    }

    #[test]
    fn room_lifecycle_frames_parse() {
        let off = r#"{"type":"room_updated","roomId":"R1","remoteEnabled":false,"archivedAt":"2026-11-12T00:00:00Z"}"#;
        assert!(matches!(
            serde_json::from_str::<StreamEvent>(off).unwrap(),
            StreamEvent::RoomUpdated { room_id, remote_enabled: Some(false), archived_at: Some(_) } if room_id == "R1"
        ));
        let title = r#"{"type":"room_updated","roomId":"R1","title":"x"}"#;
        assert!(matches!(serde_json::from_str::<StreamEvent>(title).unwrap(), StreamEvent::RoomUpdated { remote_enabled: None, .. }));
        let gone = r#"{"type":"room_deleted","roomId":"R2"}"#;
        assert!(matches!(serde_json::from_str::<StreamEvent>(gone).unwrap(), StreamEvent::RoomDeleted { room_id } if room_id == "R2"));
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;

    #[test]
    fn a_long_room_keeps_its_newest_messages() {
        let mut items: Vec<i32> = (0..700).collect();
        keep_newest(&mut items, RECENT_MESSAGES);
        assert_eq!(items.len(), RECENT_MESSAGES);
        assert_eq!(items.last(), Some(&699), "the newest message is kept");

        let mut short = vec![1, 2];
        keep_newest(&mut short, RECENT_MESSAGES);
        assert_eq!(short, vec![1, 2]);
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;

    /// The live tests' OWN room — never one of the owner's (a test run left
    /// `pending` in "QA Team" showed it Running on every device, mobile 20:05).
    /// Created once as a group, archived so it never shows in a list.
    async fn arena_room() -> Room {
        const TITLE: &str = "cn-live-test-arena";
        let all: Result<RoomsResp, ApiError> =
            send_json(request(reqwest::Method::GET, "/rooms?includeArchived=true").await.expect("request")).await;
        if let Some(r) = all.ok().and_then(|a| a.rooms.into_iter().find(|r| r.title.as_deref() == Some(TITLE))) {
            return r;
        }
        let r = create_room("group", None, Some(TITLE)).await.expect("create the test arena room");
        let _ = update_room(&r.room_id, &serde_json::json!({ "archived": true })).await;
        r
    }

    /// Send a message into a room exactly as the phone does: post it as the human,
    /// then enqueue `message {messageId, seq}` with the phone's nonce.
    async fn phone_send(room_id: &str, text: &str) -> Message {
        let nonce = format!("lane-{}", chrono::Utc::now().timestamp_millis());
        let m = post_message(room_id, &serde_json::json!([{ "type": "text", "text": text }]), Some(&nonce))
            .await
            .expect("post the phone message");
        enqueue_command(
            room_id,
            "message",
            serde_json::json!({ "messageId": m.message_id, "seq": m.seq }),
            None,
            Some(&format!("message-{}", m.message_id)),
        )
        .await
        .expect("enqueue message");
        m
    }

    /// Wait for the desktop's `task_result` after `after_seq`: (the result block,
    /// every agent text posted in between).
    async fn wait_result(room_id: &str, after_seq: i64, secs: u64) -> (serde_json::Value, String) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
        loop {
            let msgs = get_messages(room_id, Some(after_seq), Some(200)).await.unwrap_or_default();
            let mut text = String::new();
            for m in &msgs {
                for b in m.blocks.as_array().cloned().unwrap_or_default() {
                    match b.get("type").and_then(|t| t.as_str()) {
                        Some("text") if m.sender_type.as_deref() == Some("agent") => {
                            text.push_str(b.get("text").and_then(|t| t.as_str()).unwrap_or(""));
                            text.push('\n');
                        }
                        Some("task_result") => return (b.clone(), text),
                        _ => {}
                    }
                }
            }
            if std::time::Instant::now() >= deadline {
                let cmds = list_commands(room_id, None, None, Some(200)).await.unwrap_or_default();
                let cmd = cmds
                    .iter()
                    .find(|c| c.kind == "message" && c.payload.get("seq").and_then(|v| v.as_i64()) == Some(after_seq));
                if let Some(c) = cmd.filter(|c| c.claimed_by.as_deref().is_some_and(|d| d != device_id())) {
                    panic!(
                        "the phone message was claimed by ANOTHER desktop on this account ({:?}: {} {:?}). \
                         Turn Remote control off in that machine's app for the gate (installs before \
                         0.1.64 take other desktops' Remote Control messages).",
                        c.claimed_by, c.status, c.error
                    );
                }
                panic!("no task_result within {secs}s (agent said: {text}) [command: {:?}]", cmd.map(|c| &c.status));
            }
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        }
    }

    // END-TO-END Remote Control, over the same server lane the phone uses (mobile
    // 20:05: "verify it yourself — green means ship"): a 3-file task must come back
    // ok with the files on disk; the follow-up question, answerable only from the
    // previous turn's tool history, must come back ok (not the false "Nothing was
    // done" Failed). Needs the desktop app running, Remote Control ON for the chat.
    //   CN_LIVE_SESSION_ROOM=<room> CN_LIVE_SESSION_DIR=<chat folder> \
    //   cargo test -p cn_core --lib live_remote_chat_end_to_end -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn live_remote_chat_end_to_end() {
        crate::test_support::ensure_crypto_provider();
        let picked = std::env::var("CN_LIVE_SESSION_ROOM").ok().map(|r| (None, r)).or_else(|| {
            let sub = crate::auth::storage::load_active_user_id().ok().flatten()?;
            crate::paths::cn_home()
                .map(|h| h.join("users").join(crate::paths::account_dir_name(sub.trim())).join("remote-sessions.json"))
                .and_then(|p| std::fs::read_to_string(p).ok())
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| {
                    v.get("chats")?
                        .as_object()?
                        .iter()
                        .find(|(_, e)| e.get("enabled").and_then(|b| b.as_bool()) == Some(true))
                        .and_then(|(id, e)| e.get("roomId").and_then(|r| r.as_str()).map(|r| (Some(id.clone()), r.to_string())))
                })
        });
        let Some((chat_id, room)) = picked else {
            eprintln!(
                "SKIP live_remote_chat_end_to_end: no Remote Control chat is enabled on the \
                 signed-in account (enable one in the app, or set CN_LIVE_SESSION_ROOM). \
                 This is a live-env precondition, not a code failure."
            );
            return;
        };
        // The chat runs in its own bound folder, which is where the files land.
        let dir = std::path::PathBuf::from(
            std::env::var("CN_LIVE_SESSION_DIR")
                .ok()
                .or_else(|| chat_id.as_deref().and_then(crate::chat::availability::bound_workdir))
                .unwrap_or_else(|| r"C:\Users\you\AppData\Local\Temp\cn_remote_test".into()),
        );
        eprintln!("remote chat {chat_id:?} room {room} folder {}", dir.display());
        let tag = format!("lane{}", chrono::Utc::now().timestamp() % 100_000);

        // 1) A real multi-step task.
        let m = phone_send(
            &room,
            &format!(
                "Create 3 files named {tag}-1.md, {tag}-2.md and {tag}-3.md in your folder, one at a \
                 time, each containing one short sentence. Then list the folder."
            ),
        )
        .await;
        let (result, said) = wait_result(&room, m.seq, 300).await;
        eprintln!("turn 1 result: {result}\nsaid: {said}");
        assert_eq!(result.get("ok").and_then(|v| v.as_bool()), Some(true), "turn 1 not ok: {result}");
        for i in 1..=3 {
            let f = dir.join(format!("{tag}-{i}.md"));
            assert!(f.exists(), "{} wasn't written", f.display());
        }

        // 2) A question only the previous turn's TOOL history can answer — must be
        // answered, and must not be posted as "Nothing was done".
        let q = phone_send(
            &room,
            &format!("Without opening or listing any files: how many files named {tag}-*.md did you create in your previous turn?"),
        )
        .await;
        let (result, said) = wait_result(&room, q.seq, 180).await;
        eprintln!("turn 2 result: {result}\nsaid: {said}");
        assert_eq!(result.get("ok").and_then(|v| v.as_bool()), Some(true), "question turn falsely failed: {result}");
        let l = said.to_lowercase();
        assert!(l.contains('3') || l.contains("three"), "didn't know it made 3 files: {said}");

        let w = phone_send(
            &room,
            "Answer in one word, no tools: am I messaging you from my phone or sitting at the desktop right now?",
        )
        .await;
        let (result, said) = wait_result(&room, w.seq, 180).await;
        eprintln!("turn 3 result: {result}\nsaid: {said}");
        assert!(said.to_lowercase().contains("phone"), "doesn't know the user is on the phone: {said}");

        for i in 1..=3 {
            let _ = std::fs::remove_file(dir.join(format!("{tag}-{i}.md")));
        }
    }

    // One-off: cancel the runs earlier live-test runs left `pending` in the owner's
    // QA Team (ids from mobile 20:05). Only these three prefixes are touched.
    //   cargo test -p cn_core --lib live_cleanup_stuck_test_runs -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn live_cleanup_stuck_test_runs() {
        crate::test_support::ensure_crypto_provider();
        const STUCK: &[&str] = &["01M4ZMQCEWAW", "01M4ZNHZCRBQ", "01M4ZNKDJW8Y"];
        for _ in 0..6 {
            let rooms = list_rooms_with_preview().await.expect("rooms");
            let stuck: Vec<String> = rooms
                .iter()
                .filter_map(|r| r.active_run.as_ref()?.get("runId")?.as_str().map(String::from))
                .filter(|id| STUCK.iter().any(|p| id.starts_with(p)))
                .collect();
            if stuck.is_empty() {
                break;
            }
            for id in stuck {
                let r = advance_run(&id, &serde_json::json!({ "status": "cancelled" })).await;
                eprintln!("cancelled {id}: {:?}", r.map(|r| r.status));
            }
        }
    }

    // Round-trips the up-lane command lifecycle against the live dev store using the
    // signed-in keyring token — enqueue -> list(pending) -> claim -> complete.
    // Proves the executor loop's plumbing (the endpoints exist + behave FIFO) before
    // we build the on-device consumer on top of it.
    //   cargo test -p cn_core --lib live_command_lane -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn live_command_lane() {
        crate::test_support::ensure_crypto_provider();
        assert!(is_configured(), "sign in first (keyring token needed)");
        let device = device_id();

        let room = arena_room().await;
        let room_id = room.room_id.clone();
        eprintln!("arena room: {room_id} ({})", room.title.clone().unwrap_or_default());

        // 1) enqueue a "run" command (a valid up-lane kind; idempotent by nonce).
        // We claim + complete it ourselves below — no executor runs in the test proc.
        // Unique per run: the lane is idempotent by nonce, so a fixed one returned the
        // first run's already-completed row on every later run.
        let nonce = format!("live-test-{}-{}", device, chrono::Utc::now().timestamp_millis());
        let enq = enqueue_command(&room_id, "run", serde_json::json!({"agentId": "live-test-noop"}), None, Some(&nonce))
            .await
            .expect("enqueue_command");
        eprintln!("enqueued: {} status={}", enq.command_id, enq.status);
        assert_eq!(enq.kind, "run");

        // 2) it shows up as pending.
        let pending = list_commands(&room_id, Some("pending"), None, Some(20)).await.expect("list pending");
        assert!(pending.iter().any(|c| c.command_id == enq.command_id), "enqueued command not in pending list");

        // 3) claim it (atomic FIFO — this is what the executor does).
        let claimed = claim_commands(&room_id, &device, 8).await.expect("claim_commands");
        eprintln!("claimed {} command(s)", claimed.len());
        let mine = claimed.iter().find(|c| c.command_id == enq.command_id);
        assert!(mine.is_some(), "our command wasn't claimed");

        // 4) report it done (closes the loop for a waiting remote).
        let done = complete_command(&enq.command_id, "done", Some(serde_json::json!({"pong": true})), None)
            .await
            .expect("complete_command");
        assert_eq!(done.status, "done");
        eprintln!("completed: {} -> {}", done.command_id, done.status);
    }

    // A retried mirror post carries the same `clientNonce`: the server must hand
    // back the FIRST message, not post a second copy (the desktop's mirror retries
    // depend on it).
    //   cargo test -p cn_core --lib live_client_nonce_dedups_a_retried_post -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn live_client_nonce_dedups_a_retried_post() {
        crate::test_support::ensure_crypto_provider();
        assert!(is_configured(), "sign in first (keyring token needed)");
        let room = arena_room().await;
        let nonce = format!("live-nonce-{}", uuid::Uuid::new_v4());
        let body = serde_json::json!({
            "blocks": [{ "type": "text", "text": "nonce dedup probe" }],
            "clientNonce": nonce,
        });
        let first = post_message_full(&room.room_id, &body).await.expect("first post");
        let again = post_message_full(&room.room_id, &body).await.expect("retried post");
        eprintln!("first {} seq {} / again {} seq {}", first.message_id, first.seq, again.message_id, again.seq);
        assert_eq!(first.message_id, again.message_id, "a retry must not post twice");
        assert_eq!(first.seq, again.seq);
    }

    // Catch-up: the server returns its clock, and a read with `updated_after` set
    // to it returns what changed since (here, a new message).
    //   cargo test -p cn_core --lib live_messages_since_returns_server_time -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn live_messages_since_returns_server_time() {
        crate::test_support::ensure_crypto_provider();
        let room = arena_room().await;
        let (first, t0) = get_messages_since(&room.room_id, 0, None, 500).await.expect("first read");
        let t0 = t0.expect("serverTime in the response");
        let max = first.iter().map(|m| m.seq).max().unwrap_or(0);
        let nonce = format!("live-since-{}", uuid::Uuid::new_v4());
        let posted = post_message_full(&room.room_id, &serde_json::json!({ "blocks": [{ "type": "text", "text": "since probe" }], "clientNonce": nonce }))
            .await
            .expect("post");
        let (next, t1) = get_messages_since(&room.room_id, max, Some(&t0), 500).await.expect("since read");
        eprintln!("serverTime {t0} -> {t1:?}; got {} message(s)", next.len());
        assert!(next.iter().any(|m| m.message_id == posted.message_id), "the new message came back");
        assert!(t1.is_some());
    }

    // Round-trips the run RECORD lifecycle the executor drives around each on-device
    // turn: create -> running -> done, then read it back.
    //   cargo test -p cn_core --lib live_run_lifecycle -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn live_run_lifecycle() {
        crate::test_support::ensure_crypto_provider();
        assert!(is_configured(), "sign in first (keyring token needed)");

        let rooms = list_rooms().await.expect("list_rooms");
        let room = rooms.first().expect("need at least one room");
        // create_run validates the agent is owned by the user, so use a real one.
        let agents = list_agents(false).await.expect("list_agents");
        let agent = agents.first().expect("need at least one agent — create one in the app");

        let run = create_run(&room.room_id, &agent.agent_id, Some("user"), None, None).await.expect("create_run");
        eprintln!("created run {} status={}", run.run_id, run.status);

        let running = advance_run(&run.run_id, &serde_json::json!({ "status": "running" }))
            .await
            .expect("advance running");
        assert_eq!(running.status, "running");

        let done = advance_run(&run.run_id, &serde_json::json!({ "status": "done" }))
            .await
            .expect("advance done");
        assert_eq!(done.status, "done");

        let fetched = get_run(&run.run_id).await.expect("get_run");
        assert_eq!(fetched.status, "done");
        eprintln!("run lifecycle ok: {} -> done", fetched.run_id);
    }

    // Round-trips the run-scoped Q&A command lane the executor's question/answer flow
    // rides on: create a run, enqueue an `answer` + an `approve` (both need a runId),
    // then claim them (what the executor does to route the reply to a parked run).
    //   cargo test -p cn_core --lib live_answer_command_lane -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn live_answer_command_lane() {
        crate::test_support::ensure_crypto_provider();
        assert!(is_configured(), "sign in first");
        let device = device_id();
        let room = arena_room().await;
        let agents = list_agents(false).await.expect("list_agents");
        let agent = agents.first().expect("need an agent");

        let run = create_run(&room.room_id, &agent.agent_id, Some("user"), None, None).await.expect("create_run");

        // `answer` is run-scoped → the server rejects it WITHOUT a runId; with one it
        // takes (this is what the executor's `answer`/`approve` dispatch relies on).
        let ans = enqueue_command(
            &room.room_id,
            "answer",
            serde_json::json!({ "questionId": format!("{}:q1", run.run_id), "optionId": "o1", "text": "yes" }),
            Some(&run.run_id),
            Some(&format!("ans-{device}-{}", chrono::Utc::now().timestamp_millis())),
        )
        .await
        .expect("enqueue answer");
        assert_eq!(ans.kind, "answer");
        assert_eq!(ans.run_id.as_deref(), Some(run.run_id.as_str()));

        let apr = enqueue_command(
            &room.room_id,
            "approve",
            serde_json::json!({}),
            Some(&run.run_id),
            Some(&format!("apr-{device}-{}", chrono::Utc::now().timestamp_millis())),
        )
        .await
        .expect("enqueue approve");
        assert_eq!(apr.kind, "approve");

        let claimed = claim_commands(&room.room_id, &device, 8).await.expect("claim");
        assert!(claimed.iter().any(|c| c.command_id == ans.command_id), "answer not claimed");
        for c in &claimed {
            let _ = complete_command(&c.command_id, "done", None, None).await;
        }
        // Never leave the run `pending` (it reads as Running everywhere).
        let _ = advance_run(&run.run_id, &serde_json::json!({ "status": "cancelled" })).await;
        eprintln!("answer+approve lane ok: run={} claimed={}", run.run_id, claimed.len());
    }

    // Round-trips the DURABLE file path (chat/core's shims): upload a 1x1 PNG to the
    // engine store, then fetch it back by its durable url with the cnat_ bearer.
    //   cargo test -p cn_core --lib live_durable_file -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn live_durable_file() {
        crate::test_support::ensure_crypto_provider();
        assert!(is_configured(), "sign in first (paid tier — durable upload is paid-only)");
        let rooms = list_rooms().await.expect("list_rooms");
        let room = rooms.first().expect("need a room");

        // A minimal valid 1x1 transparent PNG.
        let png: Vec<u8> = vec![
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
            0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78,
            0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
            0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ];

        let _ = &room; // (roomId namespacing returns "Invalid chatId" — flagged to chat)
        let up = upload_file_durable(png, "pixel.png", "image/png", None)
            .await
            .expect("upload_file_durable");
        eprintln!("durable url={} name={:?} size={:?}", up.url, up.name, up.size);
        assert!(up.url.contains("/files/"), "expected a durable /files/ url, got {}", up.url);

        let (bytes, ct) = get_durable_file(&up.url).await.expect("get_durable_file");
        eprintln!("fetched {} bytes, content-type={ct}", bytes.len());
        assert!(!bytes.is_empty(), "durable fetch returned no bytes");
    }
}

#[cfg(test)]
mod durable_file_url_tests {
    use super::durable_file_url;

    #[test]
    fn the_token_only_goes_to_our_host_over_https() {
        for ok in [
            "/api/core/files/abc",
            "https://cyberneurova.ai/api/core/files/abc",
            "https://cyberneurova.ai:443/api/core/files/abc",
            "HTTPS://CYBERNEUROVA.AI/api/core/files/abc",
            "/api/core/files/abc?download=1",
        ] {
            assert!(durable_file_url(ok).is_ok(), "should pass: {ok}");
        }
        assert_eq!(durable_file_url("/api/core/files/a").unwrap(), "https://cyberneurova.ai/api/core/files/a");
        for bad in [
            "",
            "   ",
            "http://cyberneurova.ai/api/core/files/abc",
            "https://cyberneurova.ai.evil.com/api/core/files/abc",
            "https://cyberneurova.ai@evil.com/api/core/files/abc",
            "https://user:pw@cyberneurova.ai/api/core/files/abc",
            "https://evil.com/api/core/files/abc",
            "https://evil.com/https://cyberneurova.ai/api/core/files/abc",
            "https://cyberneurova.ai:8443/api/core/files/abc",
            "http://localhost:8787/api/core/files/abc",
            "http://127.0.0.1/api/core/files/abc",
            "//evil.com/api/core/files/abc",
            "/\\evil.com/api/core/files/abc",
            "\\\\evil.com\\api\\core\\files\\abc",
            "https://cyberneurova.ai\\@evil.com/api/core/files/abc",
            "https:\\\\evil.com/api/core/files/abc",
            "https://evil.com\\.cyberneurova.ai/api/core/files/abc",
            "https://cyberneurova.ai/../../etc/passwd",
            "/api/../oauth/token",
            "/api/%2e%2e/oauth/token",
            "/not-api/x",
            "file:///etc/passwd",
            "ftp://cyberneurova.ai/api/x",
            "api/core/files/abc",
            "/api/core/files/abc\nHost: evil.com",
            "data:text/plain,hi",
        ] {
            assert!(durable_file_url(bad).is_err(), "should fail: {bad}");
        }
    }

    /// A refusal is plain words and needs no token, so it fails before any sign-in.
    #[tokio::test]
    async fn a_refused_link_fails_before_anything_is_sent() {
        let e = super::get_durable_file("http://localhost:1/x").await.unwrap_err();
        assert!(e.to_user_string().contains("point to CyberNeurova"), "{}", e.to_user_string());
    }
}
