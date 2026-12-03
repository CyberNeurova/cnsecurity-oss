//! Shared chat data/wire types — UI-framework-free.
//!
//! These are the serde types that cross every boundary: persisted to disk,
//! synced to the cloud, and serialized across the Tauri IPC bridge to the TSX
//! frontend. Any UI-coupled type (a stateful `ChatModel` + its events) belongs
//! in the host — the Tauri event surface comes from the `agent` module's
//! `AgentSink`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// One turn in a chat conversation. We intentionally use a flat
/// (role, content) shape so it serializes one-to-one with the OpenAI request
/// body — no translation needed before sending.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChatTurn {
    /// Stable per-turn id (uuid v4). Used for UI keying + eventual server
    /// reconciliation when sync ships.
    pub id: String,
    pub role: ChatRole,
    pub content: String,
    pub created_at: DateTime<Utc>,
    /// Tools the agent loop ran while producing this assistant turn,
    /// in order. Empty for user/system turns and for assistant turns
    /// that came back without invoking any tool. Used by the chat view
    /// to render activity chips above the prose.
    ///
    /// Backward-compat: turns persisted before this field shipped
    /// deserialize with `tool_calls = []` thanks to `serde(default)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<TurnToolCall>,
    /// #30 — set on the assistant turn whose request triggered a
    /// history compaction. Carries the approximate number of tokens
    /// reclaimed so the chat can render a clean "Compacted conversation
    /// · saved ~N tokens" divider just above this turn. `None` for the
    /// common case (no compaction). `serde(default)` so legacy persisted
    /// turns load as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_saved: Option<u32>,
}

/// Compact record of one tool invocation made by the agent loop while
/// producing the assistant turn. Surface for inline UI chips — the
/// full payload (search results / fetched page text) stays in the
/// loop's working messages and is dropped after the loop returns.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TurnToolCall {
    /// Tool name as the model emitted it ("WebSearch", "WebFetch", …).
    pub name: String,
    /// Whether the tool succeeded. Failed calls render with an error
    /// tint so the user understands why the answer might be thin.
    pub ok: bool,
    /// One-line summary used as the chip label.
    pub summary: String,
    /// Most-relevant URL the tool surfaced. May be empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_url: Option<String>,
    /// All URLs the tool surfaced, ranked best-first. Capped at 3 for
    /// WebSearch (see `extract_result_urls` in `agent_loop.rs`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub result_urls: Vec<String>,
    /// Diff payload for FileWrite / FileEdit chips. Live-session only
    /// (cloud sync drops it — snippet bodies aren't persisted).
    #[serde(default, skip)]
    pub diff: Option<ToolCallDiff>,
    /// Command-output payload for ShellExec / AdbShell / RunTests chips.
    /// Same live-session-only contract as `diff`.
    #[serde(default, skip)]
    pub output: Option<ToolCallOutput>,
    /// Read-file payload for FileRead chips — file content rendered inline
    /// (syntax-highlighted) instead of opening the side dock. Live-session
    /// only.
    #[serde(default, skip)]
    pub file_read: Option<ToolCallFileRead>,
    /// Rich search-result list for WebSearch chips. Falls back to
    /// `result_urls` when empty. Live-session only.
    #[serde(default, skip)]
    pub search_hits: Vec<ToolCallSearchHit>,
    /// Character offset in the assistant turn's prose (post-marker-strip)
    /// where the model invoked this tool, so the card renders inline at the
    /// call site. `None` for legacy turns / non-final-iteration calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prose_offset: Option<usize>,
}

/// Diff payload attached to a `TurnToolCall` for the file-mutation tools.
/// Only the live session carries this; cloud sync drops it.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallDiff {
    pub path: String,
    pub lines_added: u32,
    pub lines_removed: u32,
    /// Pre-edit content, when available (FileEdit `old_string`, or the
    /// previous file body for an overwrite). `None` for fresh creates.
    pub old_snippet: Option<String>,
    /// Post-edit content (FileEdit `new_string`, or the written body).
    pub new_snippet: Option<String>,
}

/// Read-file payload for FileRead chips — rendered inline as a
/// syntax-highlighted code card. Same live-session-only contract as
/// [`ToolCallDiff`].
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallFileRead {
    pub path: String,
    /// File body the agent read. Rendered (capped) in the drawer.
    pub content: String,
}

/// Command-output payload for ShellExec / AdbShell / RunTests chips.
/// Same live-session-only contract as [`ToolCallDiff`].
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallOutput {
    /// Display label for the command (full string / `adb argv` / cargo cmd).
    pub command: String,
    pub cwd: Option<String>,
    pub exit_code: Option<i64>,
    pub duration_ms: Option<u64>,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallSearchHit {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

/// Live status of one sub-agent in an in-flight `SpawnAgents` fan-out,
/// mirrored from the orchestrator so the streaming bubble shows progress.
#[derive(Debug, Clone, PartialEq)]
pub struct SubAgentLine {
    /// Short label the model gave this sub-task (e.g. "auth module").
    pub label: String,
    /// Current state.
    pub status: SubAgentStatus,
    /// Latest progress note (e.g. "iter 3", "FileWrite:ok"), or empty.
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubAgentStatus {
    /// Queued, waiting for a free slot in the ≤10-wide pool.
    Queued,
    /// Actively running.
    Running,
    /// Finished — `ok` is whether it completed without error.
    Done { ok: bool },
}

/// A pending interactive picker the bubble renders under the last assistant
/// turn — set when the model calls `AskUser` with `options`. The options come
/// straight from the tool-call args (the desktop OWNS them), so rendering never
/// depends on the model re-emitting a delimited marker.
#[derive(Debug, Clone, PartialEq)]
pub struct PickerSpec {
    /// The options/tasks to offer, already split — rendered one-per-row.
    pub options: Vec<String>,
    /// `true` → multi-select task checkboxes + Run button; `false` → single-
    /// select option pills (+ "type your own" via the composer).
    pub multi_select: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ChatRole {
    User,
    Assistant,
    System,
}

impl ChatRole {
    /// Map to the OpenAI wire-format role string.
    pub fn as_wire(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::System => "system",
        }
    }
}

/// Conversation status. Drives the input bar UI (disabled while awaiting,
/// shows error banner on Error).
#[derive(Debug, Clone, PartialEq)]
pub enum ChatStatus {
    /// Ready for a new user turn.
    Idle,
    /// Request in flight; user input disabled.
    AwaitingResponse,
    /// Last request failed. Carries a user-readable message.
    Error(String),
}

/// Which top-level surface a chat belongs to. Drives the per-section
/// `.neurova/` layout + (future) per-surface tool gating. Variant names mirror
/// the user-visible tab labels (Chat / Cowork / Code) plus `Research`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ChatSurface {
    Chat,
    Code,
    Cowork,
    Research,
}

impl Default for ChatSurface {
    fn default() -> Self {
        ChatSurface::Chat
    }
}

impl ChatSurface {
    /// Lowercase filesystem-safe label matching the `.neurova/<section>/`
    /// dir layout and `.neurova/agents/<name>.md` persona file naming.
    pub fn as_section_name(self) -> &'static str {
        match self {
            ChatSurface::Chat => "chat",
            ChatSurface::Code => "code",
            ChatSurface::Cowork => "cowork",
            ChatSurface::Research => "research",
        }
    }
}

// ---------------------------------------------------------------------------
// Persistence shape
// ---------------------------------------------------------------------------

/// Serialized chat conversation. Stored in `agent_conversations.conversation_data`
/// as JSON when `kind='chat'`. Versioned via the `v` field so we can evolve
/// the schema without breaking restored conversations.
///
/// Moved into `cn_core::chat::types` during the P0 `api` extraction so the
/// REST client (`cn_core::api::chats::fetch_chat_detail`) can build it directly
/// without depending on the UI-coupled `app::cyberneurova::chat::model`. The app
/// re-exports it via `pub use cn_core::chat::types::PersistedChatData` so every
/// existing `crate::cyberneurova::chat::model::PersistedChatData` call site keeps
/// working unchanged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedChatData {
    #[serde(default)]
    pub title: Option<String>,
    pub turns: Vec<ChatTurn>,
    pub created_at: DateTime<Utc>,
    pub last_modified_at: DateTime<Utc>,
    /// Slice 68v — workdir the chat was scoped to. Set by Research
    /// surface sessions; `None` for chat-only sessions. Restored on
    /// `load_from_persisted_inplace` so reopening a research chat
    /// brings back its working directory automatically. Plain
    /// `String` (not `PathBuf`) so the JSON survives cross-platform
    /// path quirks.
    #[serde(default)]
    pub workdir: Option<String>,
    /// Slice 68af — was the LLM-generated title already applied for
    /// this chat? Persisted so legacy chats (saved before this slice
    /// shipped) and chats whose first title-gen failed both get a
    /// chance to retry on reopen. Defaults to false on load when
    /// missing.
    #[serde(default)]
    pub auto_title_generated: bool,
}
