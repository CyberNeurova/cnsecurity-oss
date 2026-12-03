//! Fork a chat: copy a conversation (whole, or up to a turn) into a NEW cloud chat.
//!
//! Claude Code-style forking. The server has no fork endpoint, so this composes
//! the ones that exist — and the server stays the source of truth throughout:
//!
//! 1. `GET  /api/oauth/v1/chats/{src}`                     — title / surface / project
//! 2. `GET  /api/oauth/v1/chats/{src}/messages?include=parts` — one row per stored
//!    message, assistant agent turns WITH their ordered tool timeline (`parts`),
//!    so the fork reopens with its step chips, not just prose. This route (unlike
//!    the detail route) is uncached and fails loudly instead of returning an empty
//!    list on a transient engine error — a fork must never silently copy nothing.
//! 3. `POST /api/oauth/v1/chats`                           — the fork (same surface + project)
//! 4. `POST /api/oauth/v1/chats/{fork}/messages`           — the copy, in order, in
//!    batches of ≤ 20 (the route's zod cap), each message keyed by a deterministic
//!    `clientMessageId` so a retried batch dedups instead of doubling.
//! 5. `GET  /api/oauth/v1/chats/{fork}/messages`           — verify every row landed.
//!
//! Any failure after step 3 DELETES the half-made fork: a ghost chat with half a
//! conversation in the sidebar is worse than a clear error.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::chats::{delete_chat, do_authenticated, endpoint, handle_error_status, ApiError};

/// The sync route's per-request message cap (`syncBodySchema … .max(20)`).
const MAX_BATCH_MESSAGES: usize = 20;
/// Soft cap on one batch's JSON body, so a history of tool-heavy turns doesn't
/// become one multi-megabyte POST that trips the route's 8s engine timeout.
const MAX_BATCH_BYTES: usize = 1_500_000;
const MAX_CONTENT_CHARS: usize = super::chats::MAX_SYNC_CONTENT_CHARS;
/// `modelName` cap on the sync route.
const MAX_MODEL_NAME_CHARS: usize = 100;
/// Chat title cap on the server (`title: z.string().min(1).max(200)`).
const MAX_TITLE_CHARS: usize = 200;
const FORK_SUFFIX: &str = " (fork)";

/// One stored message, as `GET /chats/{id}/messages?include=parts` returns it.
#[derive(Debug, Clone, Deserialize)]
pub struct StoredMessage {
    #[serde(default)]
    pub id: String,
    pub role: String,
    #[serde(default)]
    pub content: String,
    #[serde(rename = "createdAt")]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub metadata: Option<StoredMeta>,
    /// The ordered text / tool_use / tool_result timeline of an agent turn.
    /// Kept opaque: it is copied back verbatim, never interpreted here.
    #[serde(default)]
    pub parts: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct StoredMeta {
    #[serde(rename = "modelName", default)]
    pub model_name: Option<String>,
}

#[derive(Deserialize)]
struct MessagesWire {
    #[serde(default)]
    messages: Vec<StoredMessage>,
}

#[derive(Deserialize)]
struct DetailWire {
    chat: ChatMetaWire,
}

/// The chat-level fields of `GET /chats/{id}` (`toClientChat` server-side).
#[derive(Debug, Clone, Deserialize)]
pub struct ChatMetaWire {
    pub id: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub surface: Option<String>,
    #[serde(rename = "projectId", default)]
    pub project_id: Option<String>,
    #[serde(rename = "createdAt")]
    pub created_at: DateTime<Utc>,
    #[serde(rename = "updatedAt", default)]
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
struct SyncBodyWire<'a> {
    messages: &'a [OutgoingMessage],
}

/// One message as the sync route takes it.
#[derive(Debug, Clone, Serialize)]
pub struct OutgoingMessage {
    pub role: String,
    pub content: String,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    #[serde(rename = "modelName", skip_serializing_if = "Option::is_none")]
    pub model_name: Option<String>,
    #[serde(rename = "clientMessageId")]
    pub client_message_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parts: Option<serde_json::Value>,
    /// A user message's files, read from its `<attachment>` blocks.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<super::chats::AttachmentMeta>,
}

/// What a successful fork produced.
#[derive(Debug, Clone)]
pub struct ForkedChat {
    pub id: String,
    pub title: String,
    /// The server's surface string (`chat` / `code` / `research` / `cowork`).
    pub surface: String,
    pub project_id: Option<String>,
    pub updated_at: DateTime<Utc>,
    /// Messages copied into the fork.
    pub copied: usize,
    /// The fork's user-message texts, in order — what `transcript::reconcile`
    /// matches a copied local transcript against.
    pub user_turns: Vec<String>,
    /// True when the whole conversation was copied (no `upto_turn` cut).
    pub whole: bool,
    /// The parent as the server stored it (`None` if it refused the link).
    pub parent_chat_id: Option<String>,
    /// When the last copied message was saved: what was done after this isn't part
    /// of the fork's past. `None` when nothing was copied.
    pub cut_at: Option<DateTime<Utc>>,
}

/// `"<title> (fork)"`, capped at the server's 200-char title limit on a CHAR
/// boundary (never a byte offset — titles are CJK/Cyrillic as often as not).
/// A fork of a fork keeps one suffix rather than stacking `(fork) (fork)`: the
/// sidebar nests it under its parent, which already says what it is.
pub fn fork_title(source: &str) -> String {
    let base = source.trim();
    let base = if base.is_empty() { "New chat" } else { base };
    let base = base.strip_suffix(FORK_SUFFIX).unwrap_or(base).trim_end();
    let room = MAX_TITLE_CHARS - FORK_SUFFIX.chars().count();
    let base: String = if base.chars().count() > room {
        base.chars().take(room).collect::<String>().trim_end().to_string()
    } else {
        base.to_string()
    };
    format!("{base}{FORK_SUFFIX}")
}

fn has_parts(m: &StoredMessage) -> bool {
    m.parts
        .as_ref()
        .and_then(|p| p.as_array())
        .is_some_and(|a| !a.is_empty())
}

/// The text of each VISIBLE turn, counted exactly as [`select_fork_messages`]
/// (and `openChat`) count them: a user/system row is one turn, a run of assistant
/// rows with text or parts is one.
fn visible_turn_texts(msgs: &[StoredMessage]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut in_assistant_run = false;
    let mut run_visible = false;
    for m in msgs {
        if m.role == "assistant" {
            if !in_assistant_run {
                in_assistant_run = true;
                run_visible = false;
            }
            if m.content.trim().is_empty() && !has_parts(m) {
                continue;
            }
            if run_visible {
                if let Some(last) = out.last_mut() {
                    last.push_str(&m.content);
                }
            } else {
                run_visible = true;
                out.push(m.content.clone());
            }
        } else {
            in_assistant_run = false;
            out.push(m.content.clone());
        }
    }
    out
}

/// Where "fork from here" should cut, given an anchor turn's text.
///
/// The UI sends the index of the turn it SHOWS + 1, but a live thread can hold
/// turns the server stored differently (a message typed mid-run, a resumed
/// "continue"), so the index alone can cut a turn early or late. The anchor is
/// the USER message at or before the clicked turn (stored as typed; a live
/// assistant reply can differ from its stored row), and `back` how many turns
/// after it the cut ends (1 for "fork at this reply"). The cut keeps the stored
/// turn matching the anchor: the one where the index says if it matches, else
/// the matching one nearest it. No match (or no anchor): the index as given.
/// Matching is on the START of the text (a stored user turn may carry attachment
/// blocks after what was typed).
pub fn resolve_fork_cut(
    msgs: &[StoredMessage],
    upto_turn: Option<usize>,
    anchor: Option<&str>,
    back: usize,
) -> Option<usize> {
    let (Some(upto), Some(anchor)) = (upto_turn, anchor) else { return upto_turn };
    let norm = |s: &str| -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase().chars().take(60).collect()
    };
    let want = norm(anchor);
    if want.chars().count() < 4 {
        return upto_turn;
    }
    let matches = |t: &str| norm(t).starts_with(&want);
    let turns = visible_turn_texts(msgs);
    let Some(at) = upto.checked_sub(1 + back) else { return upto_turn };
    if turns.get(at).is_some_and(|t| matches(t)) {
        return upto_turn;
    }
    turns
        .iter()
        .enumerate()
        .filter(|(_, t)| matches(t))
        .min_by_key(|(j, _)| j.abs_diff(at))
        .map(|(j, _)| (j + 1 + back).min(turns.len()))
        .or(upto_turn)
}

/// The messages to copy for a fork of `upto_turn` turns (`None` = all).
///
/// A "turn" is counted EXACTLY as `openChat` counts the rows it returns
/// (`chats::reconstruct_turns`), so the frontend can pass the index of the turn
/// it is looking at + 1 and get precisely the thread on screen:
/// - each `user` / `system` row is one turn;
/// - a run of consecutive `assistant` rows is ONE turn (an agent turn can span
///   several rows), and only counts if some row in it has text or tool parts —
///   an empty, tool-less shell is dropped by `openChat`, so it is not a turn.
///
/// Returned rows exclude what the sync route refuses or what carries nothing:
/// `system` rows (a stored system message is an injection vector — the route
/// rejects them) and empty, part-less assistant rows.
pub fn select_fork_messages(msgs: &[StoredMessage], upto_turn: Option<usize>) -> Vec<&StoredMessage> {
    let limit = upto_turn.unwrap_or(usize::MAX);
    let mut out = Vec::new();
    let mut turns = 0usize; // visible turns COMPLETED or started so far
    let mut in_assistant_run = false;
    let mut run_visible = false; // the current assistant run already counted
    for m in msgs {
        match m.role.as_str() {
            "assistant" => {
                if !in_assistant_run {
                    in_assistant_run = true;
                    run_visible = false;
                }
                let visible = !m.content.trim().is_empty() || has_parts(m);
                if !visible {
                    continue;
                }
                if !run_visible {
                    if turns >= limit {
                        break;
                    }
                    turns += 1;
                    run_visible = true;
                }
                out.push(m);
            }
            role => {
                in_assistant_run = false;
                if turns >= limit {
                    break;
                }
                turns += 1;
                if role == "user" {
                    out.push(m);
                }
            }
        }
    }
    out
}

/// When the last message up to `upto_turn` turns was saved. A turn is saved when it
/// ends, so everything done after this time was done for later turns.
pub fn cut_time(msgs: &[StoredMessage], upto_turn: Option<usize>) -> Option<DateTime<Utc>> {
    select_fork_messages(msgs, upto_turn).last().map(|m| m.created_at)
}

/// Turn the selected rows into sync-route messages: strictly increasing
/// timestamps (the server orders by `createdAt`; equal stamps make order
/// ambiguous), deterministic dedup ids, and every field inside the route's caps.
pub fn to_outgoing(fork_id: &str, picked: &[&StoredMessage]) -> Vec<OutgoingMessage> {
    let mut last: Option<DateTime<Utc>> = None;
    picked
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let mut at = m.created_at;
            if let Some(prev) = last {
                if at <= prev {
                    at = prev + chrono::Duration::milliseconds(1);
                }
            }
            last = Some(at);
            let parts = if m.role == "assistant" && has_parts(m) { m.parts.clone() } else { None };
            let content = if m.content.chars().count() > MAX_CONTENT_CHARS {
                // With parts, the server re-derives content from them; without,
                // keep what fits (char-safe, head + tail) rather than failing the fork.
                if parts.is_some() {
                    String::new()
                } else {
                    super::chats::fit_sync_content(&m.content).into_owned()
                }
            } else {
                m.content.clone()
            };
            OutgoingMessage {
                role: m.role.clone(),
                content,
                created_at: at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                model_name: m
                    .metadata
                    .as_ref()
                    .and_then(|md| md.model_name.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.chars().take(MAX_MODEL_NAME_CHARS).collect()),
                client_message_id: format!("fork-{fork_id}-{i}"),
                parts,
                attachments: if m.role == "user" { super::chats::attachment_meta(&m.content) } else { Vec::new() },
            }
        })
        .collect()
}

/// Split into sync-route-sized batches (≤ 20 messages, ≤ ~1.5 MB each), in order.
pub fn batches(msgs: &[OutgoingMessage]) -> Vec<&[OutgoingMessage]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut bytes = 0usize;
    for (i, m) in msgs.iter().enumerate() {
        let size = serde_json::to_vec(m).map(|v| v.len()).unwrap_or(0);
        let full = i - start >= MAX_BATCH_MESSAGES || (i > start && bytes + size > MAX_BATCH_BYTES);
        if full {
            out.push(&msgs[start..i]);
            start = i;
            bytes = 0;
        }
        bytes += size;
    }
    if start < msgs.len() {
        out.push(&msgs[start..]);
    }
    out
}

/// `GET /chats/{id}` — the chat-level fields.
pub async fn fetch_chat_meta(chat_id: &str) -> Result<ChatMetaWire, ApiError> {
    let id = chat_id.to_string();
    do_authenticated(|client, access| {
        let id = id.clone();
        async move {
            let url = endpoint(&format!("/api/oauth/v1/chats/{id}"));
            let resp = client.get(&url).bearer_auth(access).send().await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            let parsed: DetailWire = resp.json().await?;
            Ok(parsed.chat)
        }
    })
    .await
}

/// `GET /chats/{id}/messages?include=parts` — every stored row, in order.
pub async fn fetch_messages_with_parts(chat_id: &str) -> Result<Vec<StoredMessage>, ApiError> {
    let id = chat_id.to_string();
    do_authenticated(|client, access| {
        let id = id.clone();
        async move {
            let url = endpoint(&format!("/api/oauth/v1/chats/{id}/messages?include=parts"));
            let resp = client.get(&url).bearer_auth(access).send().await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            let parsed: MessagesWire = resp.json().await?;
            Ok(parsed.messages)
        }
    })
    .await
}

/// `POST /chats/{id}/messages` with one batch (≤ 20) of messages.
pub async fn append_messages(chat_id: &str, batch: &[OutgoingMessage]) -> Result<(), ApiError> {
    let id = chat_id.to_string();
    let body = serde_json::to_vec(&SyncBodyWire { messages: batch })
        .map_err(|e| ApiError::Decode(e.to_string()))?;
    do_authenticated(|client, access| {
        let id = id.clone();
        let body = body.clone();
        async move {
            let url = endpoint(&format!("/api/oauth/v1/chats/{id}/messages"));
            let resp = client
                .post(&url)
                .bearer_auth(access)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body)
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

/// Copy the selected messages into `fork_id`, verifying the result. Errors are
/// user-facing strings; the caller deletes the fork on any of them.
async fn copy_into(fork_id: &str, outgoing: &[OutgoingMessage]) -> Result<(), String> {
    for (n, batch) in batches(outgoing).into_iter().enumerate() {
        match append_messages(fork_id, batch).await {
            Ok(()) => {}
            // A 400 on a batch carrying tool timelines: an old/odd part the
            // validator now refuses. Retry it as text so the CONVERSATION still
            // forks (its steps just show as prose). Validation rejects before any
            // write, and the ids are deterministic, so the retry can't double up.
            Err(ApiError::Server { status: 400, body }) if batch.iter().any(|m| m.parts.is_some()) => {
                log::warn!("[fork] batch {n} rejected with parts ({body}); retrying as text");
                let plain: Vec<OutgoingMessage> = batch
                    .iter()
                    .cloned()
                    .map(|mut m| {
                        m.parts = None;
                        m
                    })
                    .collect();
                append_messages(fork_id, &plain)
                    .await
                    .map_err(|e| format!("The server refused part of the history: {}", e.to_user_string()))?;
            }
            Err(e) => {
                return Err(format!("Copying the conversation failed: {}", e.to_user_string()));
            }
        }
    }
    // Verify against the server — the source of truth — not our own bookkeeping.
    let landed = fetch_messages_with_parts(fork_id)
        .await
        .map_err(|e| format!("Couldn't verify the fork: {}", e.to_user_string()))?;
    // At least what was sent: the fork opens before the copy finishes, so a
    // message the user already sent in it is a row more, not a broken copy (an
    // exact match deleted the fork, and that message with it).
    if landed.len() < outgoing.len() {
        return Err(format!(
            "The fork came out incomplete ({} of {} messages saved).",
            landed.len(),
            outgoing.len()
        ));
    }
    Ok(())
}

/// Fork `source_id` into a new cloud chat carrying its first `upto_turn` turns
/// (counted as `openChat` counts them — see [`select_fork_messages`]), or all of
/// them when `None`. Returns user-facing error strings. On any failure after the
/// fork was created, the fork is deleted again (best-effort, logged).
pub async fn fork_chat(source_id: &str, upto_turn: Option<usize>) -> Result<ForkedChat, String> {
    let (mut forked, outgoing) = create_fork(source_id, upto_turn, None).await?;
    if let Err(msg) = copy_fork(&forked.id, &outgoing).await {
        log::warn!("[fork] {} failed ({msg}); deleting the partial fork", forked.id);
        if let Err(e) = delete_chat(&forked.id).await {
            log::error!("[fork] could not delete partial fork {}: {}", forked.id, e.to_user_string());
        }
        return Err(msg);
    }
    forked.copied = outgoing.len();
    forked.updated_at = fetch_chat_meta(&forked.id)
        .await
        .ok()
        .and_then(|m| m.updated_at.or(Some(m.created_at)))
        .unwrap_or_else(Utc::now);
    Ok(forked)
}

/// PHASE 1 of a fork (fast): load the source, select the slice, and CREATE the
/// (still-empty) fork chat. A couple of GETs + one POST — seconds, not the
/// tens-of-seconds the message copy can take on a long chat. Returns the fork's
/// metadata (with `copied: 0`) plus the messages still to copy in phase 2
/// ([`copy_fork`]). On any error here nothing was created, so there's nothing to
/// clean up. Splitting create from copy lets the desktop OPEN the fork
/// immediately (from its local transcript) and copy in the background, instead of
/// blocking the open on the whole server copy (owner: "it just loads for a while").
pub async fn create_fork(
    source_id: &str,
    upto_turn: Option<usize>,
    // (the user message at or before the clicked turn, how many turns after it the cut ends)
    anchor: Option<(&str, usize)>,
) -> Result<(ForkedChat, Vec<OutgoingMessage>), String> {
    if upto_turn == Some(0) {
        return Err("Pick a message to fork from.".to_string());
    }
    let meta = fetch_chat_meta(source_id)
        .await
        .map_err(|e| format!("Couldn't load the chat to fork: {}", e.to_user_string()))?;
    let stored = fetch_messages_with_parts(source_id)
        .await
        .map_err(|e| format!("Couldn't load the conversation to fork: {}", e.to_user_string()))?;
    let cut = resolve_fork_cut(&stored, upto_turn, anchor.map(|(text, _)| text), anchor.map_or(0, |(_, back)| back));
    if cut != upto_turn {
        log::info!("[fork] {source_id}: the clicked turn is stored at turn {cut:?}, not {upto_turn:?}; cutting there");
    }
    let upto_turn = cut;
    let picked = select_fork_messages(&stored, upto_turn);
    if picked.is_empty() {
        return Err("This chat has no messages to fork yet.".to_string());
    }
    let whole = picked.len() == select_fork_messages(&stored, None).len();
    let title = fork_title(meta.title.as_deref().unwrap_or(""));
    let surface = meta.surface.clone().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "chat".into());
    let project_id = meta.project_id.clone().filter(|s| !s.trim().is_empty());

    let forked_from = picked.last().map(|m| m.id.as_str()).filter(|id| !id.is_empty());
    let created = super::chats::create_chat_full(
        &title,
        project_id.as_deref(),
        Some(&surface),
        Some((source_id, forked_from)),
    )
    .await;
    let (fork_id, parent_chat_id) = match created {
        Ok(id) => (id, Some(source_id.to_string())),
        Err(ApiError::Server { status: 400, body }) if body.contains("parent_") => {
            log::warn!("[fork] {source_id}: the server refused the parent link ({body}); forking unlinked");
            let id = super::chats::create_chat_with_attrs(&title, project_id.as_deref(), Some(&surface))
                .await
                .map_err(|e| format!("Couldn't create the fork: {}", e.to_user_string()))?;
            (id, None)
        }
        Err(e) => return Err(format!("Couldn't create the fork: {}", e.to_user_string())),
    };
    log::info!(
        "[fork] {source_id} -> {fork_id}: created; copying {} message(s) (upto_turn={upto_turn:?})",
        picked.len()
    );

    let user_turns = picked
        .iter()
        .filter(|m| m.role == "user")
        .map(|m| m.content.clone())
        .collect();
    let outgoing = to_outgoing(&fork_id, &picked);
    let cut_at = picked.last().map(|m| m.created_at);
    let forked = ForkedChat {
        id: fork_id,
        title,
        surface,
        project_id,
        updated_at: Utc::now(),
        copied: 0, // phase 2 fills this
        user_turns,
        whole,
        parent_chat_id,
        cut_at,
    };
    Ok((forked, outgoing))
}

/// PHASE 2 of a fork: copy the selected messages into the (already created) fork
/// and verify every row landed. Run this in the BACKGROUND after [`create_fork`];
/// on `Err` the caller deletes the fork (a half-made fork is worse than a clear
/// error) and tells the UI.
pub async fn copy_fork(fork_id: &str, outgoing: &[OutgoingMessage]) -> Result<(), String> {
    copy_into(fork_id, outgoing).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(role: &str, content: &str, secs: i64) -> StoredMessage {
        StoredMessage {
            id: format!("{role}-{secs}"),
            role: role.into(),
            content: content.into(),
            created_at: DateTime::from_timestamp(1_700_000_000 + secs, 0).unwrap(),
            metadata: None,
            parts: None,
        }
    }

    #[test]
    fn title_appends_fork_suffix() {
        assert_eq!(fork_title("Desktop app bug review"), "Desktop app bug review (fork)");
        assert_eq!(fork_title("  "), "New chat (fork)");
        // A fork of a fork does not stack suffixes.
        assert_eq!(fork_title("Kenya GDP (fork)"), "Kenya GDP (fork)");
    }

    #[test]
    fn title_caps_on_a_char_boundary() {
        // 300 three-byte chars: a byte slice at 193 would panic.
        let long: String = "経".repeat(300);
        let t = fork_title(&long);
        assert_eq!(t.chars().count(), MAX_TITLE_CHARS);
        assert!(t.ends_with(" (fork)"));
        let cyr: String = "ж".repeat(250);
        assert_eq!(fork_title(&cyr).chars().count(), MAX_TITLE_CHARS);
    }

    #[test]
    fn selects_whole_conversation_and_skips_system_and_empty_shells() {
        let rows = vec![
            msg("system", "sys", 0),
            msg("user", "q1", 1),
            msg("assistant", "", 2), // empty shell
            msg("assistant", "a1", 3),
            msg("user", "q2", 4),
            msg("assistant", "a2", 5),
        ];
        let got: Vec<&str> = select_fork_messages(&rows, None).iter().map(|m| m.content.as_str()).collect();
        assert_eq!(got, ["q1", "a1", "q2", "a2"]);
    }

    /// The live thread showed an extra bubble (a message typed mid-run) that the
    /// server stored inside the run, so "fork at the second reply" arrives as 5
    /// while that reply is stored turn 4. Anchored on the user turn before it.
    #[test]
    fn the_clicked_turn_is_found_from_the_user_message_before_it() {
        let rows = vec![
            msg("user", "build the login page", 1),
            msg("assistant", "Started on the login page.", 2),
            msg("user", "use the brand colours\n\n<attachment name=\"brand.txt\">...</attachment>", 3),
            msg("assistant", "Done: login page with brand colours.", 4),
        ];
        assert_eq!(resolve_fork_cut(&rows, Some(5), Some("use the brand colours"), 1), Some(4));
        // Index and anchor agree: unchanged.
        assert_eq!(resolve_fork_cut(&rows, Some(2), Some("build the login page"), 1), Some(2));
        // No anchor, or nothing matches: the index as given.
        assert_eq!(resolve_fork_cut(&rows, Some(3), None, 1), Some(3));
        assert_eq!(resolve_fork_cut(&rows, Some(3), Some("something never said"), 1), Some(3));
        assert_eq!(resolve_fork_cut(&rows, None, Some("build the login page"), 1), None, "a whole-chat fork stays whole");
    }

    #[test]
    fn upto_turn_counts_like_open_chat() {
        // openChat turns: [q1, a1(+a1b merged), q2, a2]
        let rows = vec![
            msg("user", "q1", 1),
            msg("assistant", "a1", 2),
            msg("assistant", "a1b", 3),
            msg("user", "q2", 4),
            msg("assistant", "a2", 5),
        ];
        let pick = |n| -> Vec<String> {
            select_fork_messages(&rows, Some(n)).iter().map(|m| m.content.clone()).collect()
        };
        assert_eq!(pick(1), ["q1"]);
        assert_eq!(pick(2), ["q1", "a1", "a1b"]);
        assert_eq!(pick(3), ["q1", "a1", "a1b", "q2"]);
        assert_eq!(pick(4), ["q1", "a1", "a1b", "q2", "a2"]);
        assert_eq!(pick(99).len(), 5);
    }

    #[test]
    fn a_tool_only_assistant_turn_counts_and_keeps_parts() {
        let mut tool_turn = msg("assistant", "", 2);
        tool_turn.parts = Some(serde_json::json!([{ "type": "tool_use", "id": "c1", "name": "ShellExec", "input": {} }]));
        let rows = vec![msg("user", "q1", 1), tool_turn, msg("user", "q2", 3)];
        let picked = select_fork_messages(&rows, Some(2));
        assert_eq!(picked.len(), 2);
        let out = to_outgoing("f", &picked);
        assert!(out[1].parts.is_some());
        assert!(out[0].parts.is_none());
    }

    #[test]
    fn outgoing_timestamps_strictly_increase_and_ids_are_deterministic() {
        let rows = vec![msg("user", "q", 5), msg("assistant", "a", 5), msg("user", "q2", 1)];
        let picked: Vec<&StoredMessage> = rows.iter().collect();
        let out = to_outgoing("abc", &picked);
        assert!(out[0].created_at < out[1].created_at);
        assert!(out[1].created_at < out[2].created_at);
        assert_eq!(out[2].client_message_id, "fork-abc-2");
        assert!(out[0].created_at.ends_with('Z'));
    }

    #[test]
    fn oversized_text_is_cut_on_a_char_boundary() {
        let big = format!("{}</attachment>", "ж".repeat(MAX_CONTENT_CHARS + 10));
        let rows = vec![msg("user", &big, 1)];
        let out = to_outgoing("f", &rows.iter().collect::<Vec<_>>());
        let n = out[0].content.chars().count();
        assert!(n <= MAX_CONTENT_CHARS && n > MAX_CONTENT_CHARS - 200, "{n}");
        assert!(out[0].content.ends_with("</attachment>"), "the tail survives the cut");
    }

    #[test]
    fn batches_respect_the_route_cap_and_order() {
        let rows: Vec<StoredMessage> = (0..45).map(|i| msg("user", "x", i)).collect();
        let out = to_outgoing("f", &rows.iter().collect::<Vec<_>>());
        let b = batches(&out);
        assert_eq!(b.iter().map(|s| s.len()).collect::<Vec<_>>(), [20, 20, 5]);
        assert_eq!(b[2][0].client_message_id, "fork-f-40");
        assert!(batches(&[]).is_empty());
    }

    /// The cut is the end of the last turn kept. A `/compact` step on that reply
    /// doesn't start a new turn, and nothing kept means there is no cut.
    #[test]
    fn the_cut_time_is_when_the_last_kept_turn_was_saved() {
        let mut step = msg("assistant", "", 3);
        step.parts = Some(serde_json::json!([{ "type": "tool_use", "id": "c", "name": "Compact", "input": {} }]));
        let rows = vec![msg("user", "q1", 1), msg("assistant", "a1", 2), step, msg("user", "q2", 4), msg("assistant", "a2", 5)];
        let at = |n: i64| DateTime::from_timestamp(1_700_000_000 + n, 0);
        assert_eq!(cut_time(&rows, Some(2)), at(3));
        assert_eq!(cut_time(&rows, Some(4)), at(5));
        assert_eq!(cut_time(&rows, Some(0)), None);
    }

    #[test]
    fn parses_the_include_parts_shape() {
        let wire = r#"{"messages":[
            {"id":"m1","role":"user","content":"hi","createdAt":"2026-10-14T10:00:00.000Z","metadata":{"modelName":null}},
            {"id":"m2","role":"assistant","content":"done","createdAt":"2026-10-14T10:00:01.000Z",
             "metadata":{"modelName":"x"},"parts":[{"type":"text","text":"done"}]}
        ],"hasMore":false}"#;
        let parsed: MessagesWire = serde_json::from_str(wire).unwrap();
        assert_eq!(parsed.messages.len(), 2);
        assert!(has_parts(&parsed.messages[1]));
        assert_eq!(parsed.messages[1].metadata.as_ref().unwrap().model_name.as_deref(), Some("x"));
    }

    /// The real server stores a fork's parent: create a throwaway Code chat, fork
    /// it, read the link back, delete the parent (the link goes null, the fork
    /// stays), delete the fork.
    ///   cargo test -p cn_core --lib live_fork_parent_link_round_trip -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "live: hits cyberneurova.ai (needs login + network)"]
    async fn live_fork_parent_link_round_trip() {
        use crate::chat::types::{ChatRole, ChatTurn};
        crate::test_support::ensure_crypto_provider();
        let turn = |role, content: &str| ChatTurn {
            id: uuid::Uuid::new_v4().to_string(),
            role,
            content: content.to_string(),
            created_at: Utc::now(),
            tool_calls: Vec::new(),
            compaction_saved: None,
        };
        let get = |id: String| async move {
            do_authenticated(|client, access| {
                let id = id.clone();
                async move {
                    let url = endpoint(&format!("/api/oauth/v1/chats/{id}"));
                    Ok::<serde_json::Value, ApiError>(client.get(&url).bearer_auth(access).send().await?.json().await?)
                }
            })
            .await
            .expect("get chat")
        };
        let src = super::super::chats::create_chat_with_attrs("fork parent probe", None, Some("code")).await.expect("create");
        super::super::chats::sync_messages(&src, &turn(ChatRole::User, "hello"), &turn(ChatRole::Assistant, "hi"), "glm5.3")
            .await
            .expect("sync");
        let (forked, outgoing) = create_fork(&src, None, None).await.expect("fork");
        let copied = copy_fork(&forked.id, &outgoing).await;
        let linked = get(forked.id.clone()).await;
        // CN_KEEP_FORK_SECS=<n>: leave the pair up that long first, to look at it
        // in the app (the sidebar nests it from the server's link).
        if let Some(secs) = std::env::var("CN_KEEP_FORK_SECS").ok().and_then(|s| s.parse().ok()) {
            eprintln!("keeping {src} and its fork {} for {secs}s", forked.id);
            tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
        }
        let deleted = delete_chat(&src).await;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let parent_after = get(src.clone()).await;
        let after = get(forked.id.clone()).await;
        let listed = super::super::chats::fetch_chat_list().await.ok().and_then(|l| {
            l.chats.into_iter().find(|c| c.id == forked.id).map(|c| c.parent_chat_id)
        });
        let _ = delete_chat(&forked.id).await;
        copied.expect("copy");
        deleted.expect("delete the parent");
        eprintln!("fork: {linked}\nparent after delete: {parent_after}\nfork after parent delete: {after}\nlist row parent: {listed:?}");
        assert_eq!(forked.parent_chat_id.as_deref(), Some(src.as_str()), "the server took the link");
        let chat = |v: &serde_json::Value| v.get("chat").cloned().unwrap_or_else(|| v.clone());
        assert_eq!(chat(&linked)["parentChatId"], src.as_str());
        assert!(chat(&linked)["forkedFromMessageId"].is_string(), "the last copied message is recorded");
        assert!(chat(&after)["parentChatId"].is_null(), "deleting the parent unlinks the fork");
    }
}
