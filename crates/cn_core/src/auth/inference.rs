//! Async HTTP client for CyberNeurova's OpenAI-compatible chat completions
//! endpoint at `POST /api/oauth/v1/chat/completions`.
//!
//! Distinct from `token_client.rs` (which is blocking and handles OAuth token
//! lifecycle) because this client lives on the inference dispatch hot path
//! that's already inside a tokio runtime — using `reqwest::blocking` here
//! would deadlock the runtime.
//!
//!
//! - **Free user, no `tools` field** → 200, basic chat works.
//! - **Free user, `tools` array non-empty** → 403 `tools_require_premium`.
//! - **Paid user (`premium` / `pro` / `pro_max`)** → 200 either way.
//!
//! Caller decides whether to include tools based on the user's tier (UI hint
//! only — server is the source of truth, see § 3.3 of CYBERNEUROVA_INTEGRATION.md
//! for the threat model).
//!
//! # Refresh-on-401 wrapper
//!
//! [`ChatCompletionsClient::complete`] takes a callback that can refresh the
//! access token. If the server returns 401 once, we call the refresher, then
//! retry exactly once. A second 401 means the refresh token is also dead and
//! the user needs to re-authenticate.

use serde::{Deserialize, Serialize};
use std::future::Future;
use std::time::Duration;

use super::types::OAuthError;

/// Borrow the leading `≤ max_bytes` bytes of `s`, snapped DOWN to the nearest
/// UTF-8 character boundary so we never slice mid-codepoint.
///
/// Slicing a `&str` at a byte index that isn't a char boundary **panics**
/// (`byte index N is not a char boundary`). English text never triggers this
/// (every byte is its own char), but multibyte scripts — CJK (3 bytes),
/// Cyrillic / Arabic (2 bytes) — land mid-codepoint at any fixed byte offset
/// constantly. A raw `&s[..80]` in a log-preview line was therefore panicking
/// the whole completion for non-Latin users (freeze / "stuck thinking"), since
/// the panic unwound the run task with no terminal event ever reaching the UI.
/// Always route fixed-length previews of model/user text through this.
fn floor_char_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

// ---------------------------------------------------------------------------
// Request types — mirror the OpenAI Chat Completions API schema.
// ---------------------------------------------------------------------------

/// One content part in a multi-modal message body — the OpenAI Chat
/// Completions "content array" shape the server confirmed `qwen-vision`
/// accepts on `/v1/chat/completions`. A user turn carrying an image is sent as
/// `content: [{type:"text",text}, {type:"image_url",image_url:{url}}]` rather
/// than a bare string. Each variant serializes to its exact OpenAI shape:
///
/// ```json
///   {"type":"text","text":"what's in this image?"}
///   {"type":"image_url","image_url":{"url":"data:image/png;base64,iVBOR..."}}
/// ```
///
/// `url` is either a `data:` URL (the desktop reads a picked/pasted image to
/// base64) or an `http(s)://` URL. Tagged on `type` so serde emits the
/// discriminator OpenAI requires.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentPart {
    /// A plain-text part.
    Text {
        text: String,
    },
    /// An image, referenced by URL (`data:` or `http(s)://`).
    ImageUrl {
        image_url: ImageUrl,
    },
}

/// The `image_url` object inside an [`ContentPart::ImageUrl`]. OpenAI nests the
/// URL one level deep (`image_url:{url:...}`) so a future `detail` field has a
/// home; we mirror that exactly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ImageUrl {
    pub url: String,
}

impl ContentPart {
    /// Build a text part.
    pub fn text(s: impl Into<String>) -> Self {
        ContentPart::Text { text: s.into() }
    }

    /// Build an image part from a `data:`/`http(s)` URL.
    pub fn image_url(url: impl Into<String>) -> Self {
        ContentPart::ImageUrl {
            image_url: ImageUrl { url: url.into() },
        }
    }
}

/// One message in a chat completion request. Fields match OpenAI's spec
/// closely enough that the server's endpoint should accept them as-is.
///
/// # Multi-modal `content` (additive — string callers unchanged)
///
/// `content` stays a plain `Option<String>` so EVERY existing caller and the
/// server contract are byte-for-byte unaffected: a string-content message
/// serializes to `"content":"..."` exactly as before. To carry images, a user
/// turn sets [`content_parts`](ChatMessage::content_parts) (built via
/// [`ChatMessage::user_with_images`]); when present, the custom [`Serialize`]
/// impl emits `content` as the OpenAI **content array** instead of the string.
/// `content_parts` is `#[serde(skip)]` — it is never read off the wire (only the
/// REQUEST side ever populates it) and never auto-serialized as its own key.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct ChatMessage {
    /// `"system"` | `"user"` | `"assistant"` | `"tool"`.
    pub role: String,
    /// User-visible message body. May be empty when `tool_calls` is set.
    ///
    /// Reads either a string or an OpenAI content ARRAY (its text parts joined):
    /// this type serializes an image turn as the array, and reading it back as a
    /// plain string used to fail — a cached transcript with an image in it was
    /// unreadable (see `transcript::flatten_images`).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "content_string_or_parts")]
    pub content: Option<String>,
    /// Multi-modal content parts (text + image_url). When `Some`, the custom
    /// `Serialize` impl emits these as the wire `content` ARRAY (the OpenAI
    /// vision shape) INSTEAD of the `content` string. `None` ⇒ the message
    /// serializes exactly as a string-content message did. Skipped entirely by
    /// serde (request-build-only; never on the response wire) so it never adds a
    /// stray JSON key.
    #[serde(skip)]
    pub content_parts: Option<Vec<ContentPart>>,
    /// Tool calls the assistant wants to make. Only relevant on assistant turns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ToolCall>>,
    /// Reasoning tokens the model emitted separately from `content` (GLM-5.2 /
    /// DeepSeek style). RESPONSE-only — populated when a `tools` array is sent
    /// (native function-calling) so the reasoning arrives clean instead of
    /// leaking into `content`. Never sent on the request (the custom `Serialize`
    /// below omits it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_content: Option<String>,
    /// When `role == "tool"`, identifies which `tool_calls[].id` this responds to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    /// Only the freshly-sent user turn carries attachments — assistant
    /// replies, tool results, and prior history don't (their text content
    /// already captured the image-was-attached fact via inline references
    /// like "[Attachment 3 of 4 — image \"photo.png\"]").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachments: Option<Vec<MessageAttachment>>,
}

/// One multi-modal attachment carried alongside a [`ChatMessage`].
/// Currently only `type = "image"` is meaningful — future iterations
/// could add `"file"`, `"audio"`, etc. with the same envelope shape.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MessageAttachment {
    /// Kind discriminator. V0: always `"image"`.
    #[serde(rename = "type")]
    pub kind: String,
    /// MIME type — `"image/png"`, `"image/jpeg"`, `"image/webp"`,
    /// `"image/gif"`. Derived from the file extension at upload time.
    pub mime: String,
    /// Original basename (e.g. `"screenshot.png"`). Used both for
    /// model context (so it can reference the image by name) and for
    /// the inline placeholder in `content`.
    pub name: String,
    /// Base64-encoded bytes (no `data:` prefix; just the raw base64).
    /// Server is responsible for prepending the data URI scheme when
    /// forwarding to vision-capable models. Sized off by the desktop's
    /// per-image cap (see attachment.rs).
    pub data: String,
    /// 1-based correlation index that lines up with the
    /// "Attachment N of M" labels in [`ChatMessage::content`]. Lets
    /// the server (or, in degenerate text-only fallback, the model)
    /// match this attachment to its inline mention.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u32>,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: "system".into(),
            content: Some(content.into()),
            content_parts: None,
            tool_calls: None,
            reasoning_content: None,
            tool_call_id: None,
            attachments: None,
        }
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".into(),
            content: Some(content.into()),
            content_parts: None,
            tool_calls: None,
            reasoning_content: None,
            tool_call_id: None,
            attachments: None,
        }
    }

    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: "assistant".into(),
            content: Some(content.into()),
            content_parts: None,
            tool_calls: None,
            reasoning_content: None,
            tool_call_id: None,
            attachments: None,
        }
    }

    /// An assistant turn that CARRIES the structured `tool_calls` it emitted (native
    /// function-calling), so the transcript the model sees on the NEXT turn matches
    /// what it actually did — not `<tool_use>` text markup. Content is omitted when
    /// empty (a pure tool-call turn), matching the OpenAI convention.
    pub fn assistant_with_tool_calls(content: impl Into<String>, calls: Vec<ToolCall>) -> Self {
        let content = content.into();
        Self {
            role: "assistant".into(),
            content: if content.trim().is_empty() { None } else { Some(content) },
            content_parts: None,
            tool_calls: Some(calls),
            reasoning_content: None,
            tool_call_id: None,
            attachments: None,
        }
    }

    /// A `role:"tool"` turn answering a specific `tool_calls[].id` — the native way to
    /// feed a tool result back (what the CLI does). Keeps the model in native mode
    /// instead of flattening results to `<tool_result>` text in a user turn.
    pub fn tool(tool_call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: "tool".into(),
            content: Some(content.into()),
            content_parts: None,
            tool_calls: None,
            reasoning_content: None,
            tool_call_id: Some(tool_call_id.into()),
            attachments: None,
        }
    }

    /// Build a USER turn that carries `text` plus one or more images, as the
    /// OpenAI multi-modal content array (`[{type:"text"}, {type:"image_url"},
    /// …]`). Each entry in `image_urls` is a `data:`/`http(s)` URL. With an empty
    /// `image_urls` this is equivalent to [`ChatMessage::user`] (text-only) —
    /// callers don't need to branch. The `content` STRING is also set (to `text`)
    /// so any text-only consumer that reads `.content` (compaction token
    /// accounting, persistence) still sees the prompt; the custom `Serialize`
    /// emits the ARRAY on the wire whenever `content_parts` is `Some`.
    ///
    /// The text part is placed FIRST (OpenAI convention) followed by the images
    /// in order. If `text` is empty it's omitted from the array (an
    /// images-only message is valid).
    pub fn user_with_images(
        text: impl Into<String>,
        image_urls: impl IntoIterator<Item = String>,
    ) -> Self {
        let text = text.into();
        let images: Vec<String> = image_urls.into_iter().collect();
        if images.is_empty() {
            // No images → identical to a plain text user turn (no array on wire).
            return ChatMessage::user(text);
        }
        let mut parts: Vec<ContentPart> = Vec::with_capacity(images.len() * 2 + 1);
        if !text.is_empty() {
            parts.push(ContentPart::text(text.clone()));
        }
        // With MULTIPLE images, prefix each with an "Image N:" label so the model
        // (and the user) can refer to "image 2" unambiguously — content parts are
        // otherwise positional with no index the model can name. A single image
        // needs no label (it's just "the image").
        let label = images.len() > 1;
        for (i, url) in images.into_iter().enumerate() {
            if label {
                parts.push(ContentPart::text(format!("Image {}:", i + 1)));
            }
            parts.push(ContentPart::image_url(url));
        }
        Self {
            role: "user".into(),
            // Keep the text in `content` too so text-only readers still work.
            content: Some(text),
            content_parts: Some(parts),
            tool_calls: None,
            reasoning_content: None,
            tool_call_id: None,
            attachments: None,
        }
    }
}

/// `content` as a string, or an OpenAI content array (text parts joined).
fn content_string_or_parts<'de, D>(d: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Content {
        Text(String),
        Parts(Vec<serde_json::Value>),
    }
    Ok(match Option::<Content>::deserialize(d)? {
        None => None,
        Some(Content::Text(s)) => Some(s),
        Some(Content::Parts(parts)) => Some(
            parts
                .iter()
                .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
    })
}

// Custom `Serialize` so a multi-modal message (`content_parts == Some`) emits
// `content` as the OpenAI content ARRAY, while a plain message emits `content`
// as a STRING exactly as the derived impl did. This is what keeps the string
// wire format byte-for-byte identical for every existing caller (the
// `content_parts == None` branch reproduces the old field-by-field output, same
// `skip_serializing_if` semantics). `content_parts` itself is never emitted as
// its own key (it has no place in the OpenAI schema — it only redirects what
// `content` becomes).
impl Serialize for ChatMessage {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        // Field count must match what we actually serialize so formats that
        // care (not JSON, but be correct anyway) get the right arity.
        let mut n = 1; // role
        let assistant_tool_call = self.role == "assistant" && self.tool_calls.is_some();
        let has_content =
            self.content_parts.is_some() || self.content.is_some() || assistant_tool_call;
        if has_content {
            n += 1;
        }
        if self.tool_calls.is_some() {
            n += 1;
        }
        if self.tool_call_id.is_some() {
            n += 1;
        }
        if self.attachments.is_some() {
            n += 1;
        }
        let mut s = serializer.serialize_struct("ChatMessage", n)?;
        s.serialize_field("role", &self.role)?;
        // `content`: the parts ARRAY when multi-modal, else the STRING (omitted
        // when both are None — same as the old `skip_serializing_if`).
        match &self.content_parts {
            Some(parts) => s.serialize_field("content", parts)?,
            None => {
                if let Some(c) = &self.content {
                    s.serialize_field("content", c)?;
                } else if assistant_tool_call {
                    s.serialize_field("content", &Option::<String>::None)?;
                }
            }
        }
        if let Some(tc) = &self.tool_calls {
            s.serialize_field("tool_calls", tc)?;
        }
        if let Some(id) = &self.tool_call_id {
            s.serialize_field("tool_call_id", id)?;
        }
        if let Some(att) = &self.attachments {
            s.serialize_field("attachments", att)?;
        }
        s.end()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Tool {
    #[serde(rename = "type")]
    pub kind: String, // typically "function"
    pub function: ToolFunction,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ToolFunction {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// JSON Schema describing the tool's input parameters.
    pub parameters: serde_json::Value,
}

/// A tool call the model emitted in an assistant message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ToolCall {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String, // "function"
    pub function: ToolCallFunction,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ToolCallFunction {
    pub name: String,
    /// JSON-encoded string of the arguments. (OpenAI's odd choice — they
    /// stringify the JSON instead of nesting it. We pass through.)
    pub arguments: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChatCompletionRequest<'a> {
    pub model: String,
    /// BORROWED from the caller's message list — the engine keeps a single
    /// persistent `Vec<ChatMessage>` and appends to it each iteration, so the
    /// request must not force a full clone of the (compaction-bounded, up-to-~60%-
    /// of-window) history on every one of up to 250 iterations. serde serializes a
    /// slice fine; the request lives only long enough to be sent.
    pub messages: &'a [ChatMessage],
    /// Tools the model may call. **OMIT for free-tier basic chat** — the
    /// server's tier gate fires `403 tools_require_premium` if this is
    /// non-empty for a non-paid user. Borrowed for the same reason as `messages`
    /// (the ~30-tool schema array is constant for the whole run).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<&'a [Tool]>,
    /// `"none"` | `"auto"` | `{"type": "function", "function": {"name": "..."}}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<serde_json::Value>,
    /// Whether to stream tokens via SSE. We default to `false` for the
    /// non-streaming `complete()` and `true` for `complete_stream()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    /// `{"include_usage": true}` on a streaming request, so the final chunk carries
    /// `usage.completion_tokens`. That count is how a reply cut off at `max_tokens`
    /// is recognised: the server labels such a turn `finish_reason: "tool_calls"`,
    /// not `"length"` (see [`cut_at_output_limit`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_options: Option<StreamOptions>,
    /// `low` | `medium` | `high` | `xhigh`. Omitted unless set.
    ///
    /// The server measured this deployment and found it emits NO reasoning
    /// channel at all: deliberation and user-facing prose share the single
    /// `content` stream. That reframes #20 — asking for more narration competes
    /// with the tokens the model spends deciding what to do, which is why three
    /// prompt attempts made narration WORSE rather than better.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<&'a str>,
    /// Existing chat id this completion should be appended to. Per
    /// `DESKTOP_API_STRUCTURE.md` § 7.1: "If set, response is saved
    /// into that chat. If absent, server creates a new chat and
    /// returns `chat_id` in the final chunk." Letting the server
    /// own the chat lifecycle removes our separate `POST /v1/chats`
    /// roundtrip on first turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_id: Option<String>,
    #[serde(skip)]
    pub background: bool,
    /// CyberNeurova-specific extensions. Per § 7.1, the OpenAI SDK
    /// strips this field — using a raw fetch (which we are) preserves
    /// it. Fields:
    ///
    /// - `memory_enabled` — server queries user's stored memories +
    ///   silently prepends as a system message. Premium+ default
    ///   `true`; free-tier server-side default `false`.
    /// - `search_enabled` — `"auto"` / `"always"` / `"never"`.
    ///   `"auto"` runs an intent classifier + may fan out 3
    ///   sub-questions for research-intent prompts. This replaces
    ///   our client-side mock search loop.
    /// - `file_ids` — `file_id`s from `POST /files` to include as
    ///   context. Currently unused on desktop pending the file upload
    ///   slice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extras: Option<ChatCompletionExtras>,
    /// Provider-specific top-level body fields, merged into the request as-is
    /// (for example `max_completion_tokens`, which OpenAI's reasoning models
    /// require instead of `max_tokens`). `None` for the CyberNeurova API.
    /// Borrowed so the per-provider map is built once per completer, not per
    /// request (pitfall #8).
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub extra: Option<&'a serde_json::Map<String, serde_json::Value>>,
}

/// OpenAI `stream_options`.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct StreamOptions {
    pub include_usage: bool,
}

/// Was this reply CUT OFF at the output-token limit?
pub fn cut_at_output_limit(finish_reason: Option<&str>, used: Option<u32>, max: Option<u32>) -> bool {
    finish_reason == Some("length") || matches!((used, max), (Some(u), Some(m)) if m > 0 && u >= m)
}

/// Server-side feature toggles attached to a chat-completion request.
/// All fields optional — server applies tier-appropriate defaults
/// for anything omitted.
#[derive(Debug, Clone, Serialize, Default)]
pub struct ChatCompletionExtras {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_enabled: Option<bool>,
    /// `"auto"` | `"always"` | `"never"`. Default `"auto"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_enabled: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub file_ids: Vec<String>,
}

// ---------------------------------------------------------------------------
// Response types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct ChatCompletionResponse {
    pub id: String,
    pub model: String,
    pub choices: Vec<ChatChoice>,
    #[serde(default)]
    pub usage: Option<UsageStats>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChatChoice {
    pub index: u32,
    pub message: ChatMessage,
    #[serde(default)]
    pub finish_reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UsageStats {
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
}

// ---------------------------------------------------------------------------
// Errors specific to the inference path
// ---------------------------------------------------------------------------

/// Server-supplied rate-limit metadata parsed from the 429 response.
/// Per `DESKTOP_API_STRUCTURE.md` § 11.1, two distinct shapes share
/// HTTP 429: a per-minute burst (`error: "rate_limited"`) and a
/// daily-quota exhaustion (`error: "daily_limit_exceeded"`). Both
/// include `Retry-After` + `X-RateLimit-*` headers; the daily variant
/// adds a `usage` payload with reset timestamps + day counters.
#[derive(Debug, Clone, Default)]
pub struct RateLimitInfo {
    /// Server's machine-readable error code. `"rate_limited"` for
    /// burst limits, `"daily_limit_exceeded"` for quota exhaustion,
    /// `"too_many_streams"` for SSE concurrent-stream cap.
    pub code: String,
    /// Human-readable explanation from `error_description`. Safe to
    /// surface directly to the user.
    pub message: String,
    /// `Retry-After` header value in seconds. `None` if the server
    /// didn't include the header (shouldn't happen but defensive).
    pub retry_after_seconds: Option<u64>,
    /// `X-RateLimit-Limit` header — total bucket size.
    pub limit: Option<u64>,
    /// `X-RateLimit-Remaining` header — remaining in the bucket.
    /// Typically 0 when we hit the limit.
    pub remaining: Option<u64>,
    /// `X-RateLimit-Reset` header — unix epoch seconds when the
    /// bucket refills.
    pub reset_at_epoch: Option<u64>,
    /// Paid plans with an extra-usage option (body `can_buy_extra`).
    pub can_buy_extra: bool,
    /// The next plan up (body `next_plan`, `{key,name}`; `None` on Pro Max).
    pub next_plan: Option<NextPlan>,
    /// When the exhausted window resets, ISO-8601 — from the body when the
    /// server sends it (`reset_at` / `details.unlockAt` / `usage.<window>.reset_at`),
    /// else from the `X-RateLimit-Reset` header.
    pub reset_at: Option<String>,
}

/// The upgrade target a usage 429 offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NextPlan {
    pub key: String,
    pub name: String,
}

/// What the UI needs to render a usage-limit card: which limit, when it resets,
/// and which of "Buy extra usage" / "Upgrade to {plan}" to offer. Carried to the
/// frontend on the run's `done` event (the user-facing string alone lost all of it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LimitNotice {
    /// `session_exhausted` | `weekly_exhausted` | `premium_exhausted` | …
    pub code: String,
    /// `session` | `weekly` | `weekly_premium` when known — matches `/usage` windows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reset_at: Option<String>,
    pub can_buy_extra: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_plan: Option<NextPlan>,
}

/// Which `/usage` window a limit code (plus an optional `details.reason`) refers to.
pub fn limit_window_for(code: &str, reason: Option<&str>) -> Option<&'static str> {
    let probe = format!("{} {}", code, reason.unwrap_or("")).to_ascii_lowercase();
    if probe.contains("premium") || probe.contains("flagship") {
        Some("weekly_premium")
    } else if probe.contains("week") {
        Some("weekly")
    } else if probe.contains("session") || probe.contains("hour") {
        Some("session")
    } else {
        None
    }
}

impl std::fmt::Display for RateLimitInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.code)?;
        if let Some(secs) = self.retry_after_seconds {
            write!(f, " — retry in {secs}s")?;
        }
        Ok(())
    }
}

/// Parse a 429 response's headers + body into a [`RateLimitInfo`].
/// Caller has already confirmed the status code is 429.
pub(crate) fn parse_rate_limit(
    headers: &reqwest::header::HeaderMap,
    body: &str,
) -> RateLimitInfo {
    fn header_u64(
        headers: &reqwest::header::HeaderMap,
        name: &str,
    ) -> Option<u64> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
    }

    // The chat-completions 429 uses the NESTED envelope shape (2026-07):
    //   { "error": { "message": "<friendly, reset-aware>", "type": "tokens_exceeded",
    //                "code": "session_exhausted|weekly_exhausted|premium_exhausted" },
    //     "usage": { ... } }
    // Other/older endpoints use a FLAT shape { "error": "...", "error_description": "..." }.
    // Try nested FIRST (that's what completions actually sends — the old flat-only
    // parser silently mislabelled every quota 429 as a generic "rate_limited" burst
    // with a truncated-JSON message), then fall back to flat.
    let (code, message) = if let Ok(env) = serde_json::from_str::<ServerErrorEnvelope>(body) {
        (
            env.error.code.unwrap_or_else(|| "rate_limited".into()),
            env.error
                .message
                .filter(|m| !m.trim().is_empty())
                .unwrap_or_else(|| body.chars().take(200).collect()),
        )
    } else {
        #[derive(Deserialize)]
        struct Flat {
            error: Option<String>,
            error_description: Option<String>,
            /// The specific limit, when the server names one beside the generic
            /// `error` ({"error":"rate_limit_exceeded","code":"background_concurrency"}).
            code: Option<String>,
        }
        let flat: Flat = serde_json::from_str(body).unwrap_or(Flat {
            error: None,
            error_description: None,
            code: None,
        });
        (
            flat.code.or(flat.error).unwrap_or_else(|| "rate_limited".into()),
            flat.error_description
                .unwrap_or_else(|| body.chars().take(200).collect()),
        )
    };

    let reset_at_epoch = header_u64(headers, "x-ratelimit-reset");
    let extras = parse_limit_extras(body, &code);
    RateLimitInfo {
        code,
        message,
        retry_after_seconds: header_u64(headers, "retry-after"),
        limit: header_u64(headers, "x-ratelimit-limit"),
        remaining: header_u64(headers, "x-ratelimit-remaining"),
        reset_at: extras.reset_at.or_else(|| {
            reset_at_epoch
                .and_then(|e| chrono::DateTime::<chrono::Utc>::from_timestamp(e as i64, 0))
                .map(|t| t.to_rfc3339())
        }),
        reset_at_epoch,
        can_buy_extra: extras.can_buy_extra,
        next_plan: extras.next_plan,
    }
}

struct LimitExtras {
    can_buy_extra: bool,
    next_plan: Option<NextPlan>,
    reset_at: Option<String>,
}

/// Pull `can_buy_extra` / `next_plan` / the reset time out of a usage-429 body.
/// The fields have shipped in more than one place across endpoints (top level,
/// inside `error`, inside `details`, camelCase on the agent endpoints), so every
/// location is checked; the first hit wins.
fn parse_limit_extras(body: &str, code: &str) -> LimitExtras {
    use serde_json::Value;
    let root: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let scopes: Vec<&Value> = [
        Some(&root),
        root.get("error"),
        root.get("details"),
        root.get("error").and_then(|e| e.get("details")),
    ]
    .into_iter()
    .flatten()
    .filter(|v| v.is_object())
    .collect();
    let find = |keys: &[&str]| -> Option<&Value> {
        scopes
            .iter()
            .find_map(|s| keys.iter().find_map(|k| s.get(*k).filter(|v| !v.is_null())))
    };

    let can_buy_extra = find(&["can_buy_extra", "canBuyExtra"])
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let next_plan = find(&["next_plan", "nextPlan"]).and_then(|v| match v {
        Value::String(k) if !k.trim().is_empty() => Some(NextPlan {
            key: k.to_ascii_lowercase(),
            name: k.clone(),
        }),
        Value::Object(o) => {
            let key = o.get("key").and_then(Value::as_str).unwrap_or_default();
            let name = o.get("name").and_then(Value::as_str).unwrap_or(key);
            (!key.is_empty() || !name.is_empty()).then(|| NextPlan {
                key: key.to_string(),
                name: name.to_string(),
            })
        }
        _ => None,
    });

    let reason = find(&["reason"]).and_then(Value::as_str);
    let window = limit_window_for(code, reason);
    let reset_at = find(&["reset_at", "resetAt", "unlockAt", "unlock_at"])
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            root.get("usage")?
                .get(window?)?
                .get("reset_at")?
                .as_str()
                .map(str::to_string)
        })
        .filter(|s| !s.trim().is_empty());

    LimitExtras { can_buy_extra, next_plan, reset_at }
}

#[derive(Debug, thiserror::Error)]
pub enum InferenceError {
    /// Server returned 401 even after one refresh attempt — refresh token is
    /// dead, user must re-authenticate via the OAuth flow.
    #[error("authentication failed even after token refresh — user must re-login")]
    AuthExpired,
    /// Free-tier user requested a paid feature (tools array non-empty).
    /// The UI should surface an "upgrade required" prompt.
    #[error("this feature requires a paid subscription")]
    TierInsufficient { code: String, message: String },
    /// Per-user or per-org rate limit hit. Carries the parsed
    /// `Retry-After` seconds + the typed error code so the UI can
    /// distinguish per-minute burst (`rate_limited`) from daily-quota
    /// exhaustion (`daily_limit_exceeded`) and show the right copy.
    /// Per `DESKTOP_API_STRUCTURE.md` § 11.1.
    #[error("rate limited by server: {0}")]
    RateLimited(RateLimitInfo),
    #[error("context window exceeded: {message}")]
    ContextLengthExceeded { message: String },
    /// Any 4xx that's not 401 / 403 / 429.
    #[error("server rejected request ({status}): {body}")]
    BadRequest { status: u16, body: String },
    #[error("model unavailable: {message}")]
    ModelUnavailable { message: String },
    /// 5xx.
    #[error("server error ({status}): {body}")]
    ServerError { status: u16, body: String },
    /// Network / IO / TLS / JSON-decode error.
    #[error("transport error: {0}")]
    Transport(String),
    /// A fixed API key (the user's own provider key, or a service key) was
    /// refused with 401. Unlike [`AuthExpired`](Self::AuthExpired) there is no
    /// session to renew: the key itself is wrong, revoked or out of scope.
    #[error("the API key was rejected")]
    KeyRejected,
}

/// The `error` a key-based completer's "refresh" returns: a fixed key cannot be
/// renewed, so a 401 maps to [`InferenceError::KeyRejected`].
pub(crate) const KEY_REJECTED: &str = "invalid_api_key";

/// A failed 401-refresh as an [`InferenceError`].
fn refresh_failed(e: OAuthError) -> InferenceError {
    match e {
        OAuthError::Server { ref error, .. } if error == KEY_REJECTED => InferenceError::KeyRejected,
        e => InferenceError::Transport(format!("refresh failed: {e:?}")),
    }
}

impl From<reqwest::Error> for InferenceError {
    fn from(err: reqwest::Error) -> Self {
        Self::Transport(err.to_string())
    }
}

impl From<serde_json::Error> for InferenceError {
    fn from(err: serde_json::Error) -> Self {
        Self::Transport(format!("json: {err}"))
    }
}

impl InferenceError {
    /// The server's typed error code, for UI routing (plan gate vs usage limit).
    pub fn code(&self) -> Option<String> {
        match self {
            InferenceError::TierInsufficient { code, .. } => Some(code.clone()),
            InferenceError::RateLimited(info) => Some(info.code.clone()),
            InferenceError::ContextLengthExceeded { .. } => {
                Some("context_length_exceeded".to_string())
            }
            InferenceError::AuthExpired => Some("auth_expired".to_string()),
            InferenceError::ModelUnavailable { .. } => Some("model_unavailable".to_string()),
            InferenceError::KeyRejected => Some(KEY_REJECTED.to_string()),
            _ => None,
        }
    }

    /// The structured limit card for a usage 429, `None` for any other error.
    pub fn limit_notice(&self) -> Option<LimitNotice> {
        let InferenceError::RateLimited(info) = self else {
            return None;
        };
        Some(LimitNotice {
            code: info.code.clone(),
            window: limit_window_for(&info.code, None).map(str::to_string),
            reset_at: info.reset_at.clone(),
            can_buy_extra: info.can_buy_extra,
            next_plan: info.next_plan.clone(),
        })
    }

    /// A clear, user-facing message — NEVER the raw `{:?}` Debug struct the run
    /// loop used to dump. This is what makes "I don't know if it's my credit limit
    /// or something else" answerable: a temporary usage cap, being out of weekly
    /// budget, a too-long chat, and a transient server/network blip each get their
    /// own distinct, actionable copy (with the reset time the server provides).
    pub fn user_facing(&self) -> String {
        match self {
            InferenceError::AuthExpired => {
                "Your session expired. Sign in again to continue.".to_string()
            }
            InferenceError::TierInsufficient { message, .. } => {
                if message.trim().is_empty() {
                    "This feature needs a paid plan.".to_string()
                } else {
                    message.clone()
                }
            }
            InferenceError::RateLimited(info) => {
                // The server already sends a friendly, reset-aware message per
                // limit type (5-hour / weekly / weekly-premium). Prefer it verbatim;
                // fall back to code-specific copy if it's missing or raw JSON.
                let m = info.message.trim();
                if !m.is_empty() && !m.starts_with('{') {
                    return info.message.clone();
                }
                match info.code.as_str() {
                    "session_exhausted" => "You've hit your usage limit for now — it resets in a few hours. Switch to a standard model or upgrade to keep going.".to_string(),
                    "premium_exhausted" => "You've used this week's flagship-model allowance — switch to a standard model, or upgrade for more.".to_string(),
                    // The UI shows the real reset time next to this (from the
                    // server's `reset_at`), so the copy doesn't name a day.
                    "weekly_exhausted" => "You've used this week's usage. Add extra usage or upgrade to continue now.".to_string(),
                    _ => "You've reached a usage limit. Try again shortly, or upgrade for more.".to_string(),
                }
            }
            InferenceError::ContextLengthExceeded { .. } => {
                "This conversation got too long for the model. Start a new chat (or switch to a larger-context model) to continue.".to_string()
            }
            InferenceError::ModelUnavailable { message } => {
                if message.trim().is_empty() {
                    "This model is temporarily unavailable. Please try again in a few minutes.".to_string()
                } else {
                    message.clone()
                }
            }
            InferenceError::ServerError { .. } => {
                "The servers are busy or having trouble right now. Please try again in a moment.".to_string()
            }
            InferenceError::BadRequest { status: 429, body } => {
                // A 429 that slipped through as BadRequest — still a usage limit.
                let b = body.trim();
                if b.is_empty() || b.starts_with('{') {
                    "You've reached a usage limit. Try again shortly, or upgrade for more.".to_string()
                } else {
                    body.chars().take(300).collect()
                }
            }
            InferenceError::BadRequest { body, .. } => {
                let b = body.trim();
                if b.is_empty() || b.starts_with('{') {
                    "The request was rejected by the server. Please try again.".to_string()
                } else {
                    body.chars().take(300).collect()
                }
            }
            InferenceError::Transport(_) => {
                "Couldn't reach the server — check your connection and try again.".to_string()
            }
            InferenceError::KeyRejected => {
                "The model provider rejected the API key. Check the key, or replace it.".to_string()
            }
        }
    }
}

// Real server error envelope, observed in
// the server's API:
//   { "error": { "type": "tier_insufficient",
//                "code": "tools_require_premium",
//                "message": "..." } }
//
// Same nested shape for content_policy_violation, model_not_available,
// tokens_exceeded, auth_error, invalid_request_error, server_error.
#[derive(Deserialize)]
pub(crate) struct ServerErrorEnvelope {
    error: ServerErrorBody,
}

#[derive(Deserialize)]
pub(crate) struct ServerErrorBody {
    #[serde(default)]
    r#type: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

fn is_context_overflow(code: Option<&str>, message: Option<&str>) -> bool {
    if matches!(code, Some("context_length_exceeded")) {
        return true;
    }
    let m = message.unwrap_or("").to_ascii_lowercase();
    m.contains("context length")
        // Anthropic: "prompt is too long: 210000 tokens > 200000 maximum".
        || m.contains("prompt is too long")
        || m.contains("context window")
        || m.contains("context size")
        || m.contains("exceeds") && m.contains("context")
        || m.contains("n_ctx")
}

/// Map a parsed server error envelope to a typed [`InferenceError`].
/// Used by BOTH the non-streaming 4xx path and the streaming SSE
/// error-frame path so they classify identically. `status` is the HTTP
/// status when known (non-stream) or `0` for a mid-stream error frame
/// (the 200 + headers are already on the wire by then).
/// A 503 that says the MODEL is down (`Retry-After` of half a minute or more)
/// rather than a passing overload: a retry within seconds can't help.
pub(crate) fn model_down(response: &reqwest::Response) -> bool {
    response.status().as_u16() == 503
        && response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .is_some_and(|s| s >= 30)
}

/// The error envelope in a failed response body, when it really is one:
/// `{"error":{…}}`, or Gemini's `[{"error":{…}}]`. `None` when nothing in it
/// names the error, so the caller keeps the raw body. (serde reads a struct from
/// an array as well, so an unchecked parse of Gemini's body "succeeded" with
/// every field empty, and the message became a blank "completion failed".)
pub(crate) fn error_envelope(body: &str) -> Option<ServerErrorEnvelope> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let v = match v {
        serde_json::Value::Array(a) => a.into_iter().next()?,
        v => v,
    };
    if !v.get("error").is_some_and(|e| e.is_object()) {
        return None;
    }
    let env: ServerErrorEnvelope = serde_json::from_value(v).ok()?;
    (env.error.message.is_some() || env.error.code.is_some()).then_some(env)
}

pub(crate) fn classify_error_envelope(env: ServerErrorEnvelope, status: u16) -> InferenceError {
    let code = env.error.code.as_deref();
    let message = env.error.message.as_deref();
    if is_context_overflow(code, message) {
        return InferenceError::ContextLengthExceeded {
            message: env
                .error
                .message
                .unwrap_or_else(|| "The conversation is too long for this model.".into()),
        };
    }
    if matches!(code, Some("tools_require_premium"))
        || env.error.r#type.as_deref() == Some("tier_insufficient")
    {
        return InferenceError::TierInsufficient {
            code: code.unwrap_or("tools_require_premium").to_string(),
            message: env.error.message.clone().unwrap_or_default(),
        };
    }
    if matches!(code, Some("model_access_restricted")) {
        return InferenceError::TierInsufficient {
            code: "model_access_restricted".to_string(),
            message: env
                .error
                .message
                .unwrap_or_else(|| "That model isn't available on your plan.".into()),
        };
    }
    if matches!(code, Some("model_unavailable")) || env.error.r#type.as_deref() == Some("model_unavailable") {
        return InferenceError::ModelUnavailable { message: env.error.message.clone().unwrap_or_default() };
    }
    let body = env
        .error
        .message
        .unwrap_or_else(|| "completion failed".into());
    if (500..=599).contains(&status) || status == 0 {
        InferenceError::ServerError { status, body }
    } else {
        InferenceError::BadRequest { status, body }
    }
}

// ---------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------

/// Async HTTP client for `/api/oauth/v1/chat/completions`.
///
/// One client per process is fine — `reqwest::Client` is internally cheap to
/// clone and shares a connection pool across clones.
#[derive(Clone)]
pub struct ChatCompletionsClient {
    http: reqwest::Client,
    base_url: String,
    /// Full completions endpoint URL. `None` = derive from `base_url` using the
    /// default OAuth path (`/api/oauth/v1/chat/completions`). Set by
    /// [`ChatCompletionsClient::with_completions_url`] for OpenAI-compatible
    /// gateways (e.g. `https://openroute.cyberneurova.com/v1/chat/completions`).
    completions_url: Option<String>,
    /// Sent with every request (a provider's attribution or version headers).
    /// Empty for the CyberNeurova API.
    extra_headers: reqwest::header::HeaderMap,
}

impl ChatCompletionsClient {
    pub fn new() -> Result<Self, InferenceError> {
        // 300s, not 120s: the BUFFERED tools path (`complete_native`, glm5.2
        // grammar-constrained decoding) sends NO bytes until the whole reply is
        // ready, so the entire generation counts as one idle gap. A big-context
        // Code/Research turn (100K+ prompt tokens, then generation) genuinely
        // exceeds 120s and was being killed as a "transient" error → up to 4 silent
        // full restarts (the "it cuts off and takes minutes" bug). 300s covers a
        // realistic long generation while still catching a truly dead socket.
        let http = reqwest::Client::builder()
            .user_agent(crate::api::user_agent())
            .connect_timeout(Duration::from_secs(30))
            .read_timeout(Duration::from_secs(300))
            .build()
            .map_err(|e| InferenceError::Transport(e.to_string()))?;
        Ok(Self {
            http,
            base_url: super::config::AUTH_BASE_URL.to_string(),
            completions_url: None,
            extra_headers: Default::default(),
        })
    }

    /// The process-wide client. Its connection pool is what makes it worth
    /// sharing: every run (each message, each sub-agent, the chat-title call)
    /// built its own, so each opened a fresh TLS connection to the server; ten
    /// sub-agents meant ten handshakes before the first token. Clones share one
    /// pool, so a follow-up turn reuses the connection the last one left open.
    pub fn shared() -> Result<Self, InferenceError> {
        static SHARED: std::sync::OnceLock<ChatCompletionsClient> = std::sync::OnceLock::new();
        if let Some(c) = SHARED.get() {
            return Ok(c.clone());
        }
        let c = Self::new()?;
        Ok(SHARED.get_or_init(|| c).clone())
    }

    /// Test-only constructor: lets us point the client at a mock server URL.
    #[cfg(test)]
    pub fn with_base_url(base_url: impl Into<String>) -> Result<Self, InferenceError> {
        let http = reqwest::Client::builder()
            .user_agent("CyberNeurova-Desktop-Test")
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| InferenceError::Transport(e.to_string()))?;
        Ok(Self {
            http,
            base_url: base_url.into(),
            completions_url: None,
            extra_headers: Default::default(),
        })
    }

    /// Constructor for OpenAI-compatible gateways (e.g. OpenRoute).
    ///
    /// Pass the **full** completions URL including path, e.g.
    /// `"https://openroute.cyberneurova.com/v1/chat/completions"`.
    /// The bearer token is whatever the caller passes to `complete`/`complete_stream`
    /// — for OpenRoute that is an `sk-cnor-...` key.
    pub fn with_completions_url(url: impl Into<String>) -> Result<Self, InferenceError> {
        let http = reqwest::Client::builder()
            .user_agent("CyberNeurova-Security")
            .connect_timeout(Duration::from_secs(10))
            // Over the 110 s first-token guard, so that guard decides.
            .read_timeout(Duration::from_secs(300))
            .build()
            .map_err(|e| InferenceError::Transport(e.to_string()))?;
        let url = url.into();
        // Derive a base_url from the given URL (used only by code paths that fall
        // through to the OAuth default; with completions_url set they never fire).
        let base_url = {
            let u: url::Url = url
                .parse()
                .map_err(|e| InferenceError::Transport(format!("invalid completions_url: {e}")))?;
            format!("{}://{}", u.scheme(), u.host_str().unwrap_or_default())
        };
        Ok(Self {
            http,
            base_url,
            completions_url: Some(url),
            extra_headers: Default::default(),
        })
    }

    /// Client for a third-party OpenAI-compatible provider: the full
    /// completions URL plus any headers the provider wants on every request.
    /// Same timeouts as [`new`](Self::new): an idle read timeout, never a total
    /// deadline, because a reasoning model can think for minutes before its
    /// first byte on the buffered path.
    pub fn for_provider(
        url: impl Into<String>,
        headers: reqwest::header::HeaderMap,
    ) -> Result<Self, InferenceError> {
        let http = reqwest::Client::builder()
            .user_agent(crate::api::user_agent())
            .connect_timeout(Duration::from_secs(30))
            .read_timeout(Duration::from_secs(300))
            .build()
            .map_err(|e| InferenceError::Transport(e.to_string()))?;
        let url = url.into();
        let u: url::Url = url
            .parse()
            .map_err(|e| InferenceError::Transport(format!("invalid completions_url: {e}")))?;
        Ok(Self {
            http,
            base_url: format!("{}://{}", u.scheme(), u.host_str().unwrap_or_default()),
            completions_url: Some(url),
            extra_headers: headers,
        })
    }

    /// Headers for one request: the background marker plus this client's own.
    fn headers_for(&self, background: bool) -> reqwest::header::HeaderMap {
        let mut h = priority_headers(background);
        h.extend(self.extra_headers.clone());
        h
    }

    /// Returns the completions endpoint URL to POST to.
    fn completions_url(&self) -> String {
        self.completions_url
            .clone()
            .unwrap_or_else(|| format!("{}/api/oauth/v1/chat/completions", self.base_url))
    }

    /// Single-shot non-streaming completion. Use for short replies / bg tasks
    /// where streaming UX doesn't matter; for the chat surface use
    /// `complete_stream` once we've wired SSE through to the UI.
    ///
    /// `refresh` is called exactly once if the first attempt returns 401.
    /// Pass a closure that calls `super::refresh_if_expiring()` (or your
    /// preferred refresh implementation) and returns a fresh access token.
    pub async fn complete<F, Fut>(
        &self,
        access_token: &str,
        request: ChatCompletionRequest<'_>,
        refresh: F,
    ) -> Result<ChatCompletionResponse, InferenceError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<String, OAuthError>>,
    {
        match self.complete_inner(access_token, &request).await {
            Ok(response) => Ok(response),
            Err(InferenceError::AuthExpired) => {
                // First 401 — try to refresh, then retry exactly once.
                let new_token = refresh().await.map_err(refresh_failed)?;
                self.complete_inner(&new_token, &request).await
            }
            Err(other) => Err(other),
        }
    }

    /// Slice 49 — streaming variant. Same wire as `complete()` but
    /// sends `stream: true` and returns each token chunk as the
    /// server emits it. Caller is responsible for accumulating
    /// chunks into a final reply (and re-running for tool-use
    /// detection on the accumulated text once the stream ends).
    ///
    /// Returns a boxed stream of `Result<String, InferenceError>`
    /// where each `Ok(String)` is one delta of `choices[0].delta.content`.
    /// Stream ends naturally when the server sends `data: [DONE]`.
    ///
    /// SSE wire shape per OpenAI compat (and per
    /// `DESKTOP_API_STRUCTURE.md` §7.4):
    /// ```text
    ///   data: {"choices":[{"delta":{"content":"Hel"}}]}
    ///   data: {"choices":[{"delta":{"content":"lo"}}]}
    ///   data: [DONE]
    /// ```
    pub async fn complete_stream<F, Fut>(
        &self,
        access_token: &str,
        mut request: ChatCompletionRequest<'_>,
        refresh: F,
        // Out-of-band channel for tool calls + reasoning (see `parse_sse_chat_stream`).
        // `None` keeps the legacy `<tool_use>` marker behavior and ignores reasoning.
        side: Option<StreamSidechannel>,
    ) -> Result<
        std::pin::Pin<Box<dyn futures::Stream<Item = Result<String, InferenceError>> + Send>>,
        InferenceError,
    >
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<String, OAuthError>>,
    {
        request.stream = Some(true);
        let url = self.completions_url();
        log::info!(
            "[cyberneurova:inference] streaming POST {} model={}",
            url,
            request.model
        );
        let sent_at = std::time::Instant::now();
        simulated_fault(request.background).await?;
        if std::env::var("CN_DUMP_REQUEST").is_ok() {
            if let Ok(json) = serde_json::to_string(&request) {
                let _ = std::fs::write("/tmp/cn-request.json", json);
            }
        }

        let mut response = self
            .http
            .post(&url)
            .bearer_auth(access_token)
            .json(&request)
            .headers(self.headers_for(request.background))
            .send()
            .await?;

        // Track the token that actually works so the 503-retry below
        // reuses the refreshed one (refresh is FnOnce — only the 401
        // path may call it).
        let mut working_token = access_token.to_string();
        if response.status().as_u16() == 401 {
            // First 401 — try to refresh and retry exactly once.
            let new_token = refresh().await.map_err(refresh_failed)?;
            working_token = new_token.clone();
            response = self
                .http
                .post(&url)
                .bearer_auth(&new_token)
                .json(&request)
                .headers(self.headers_for(request.background))
                .send()
                .await?;
        }

        let mut attempt = 0u32;
        while matches!(response.status().as_u16(), 502 | 503 | 504) && attempt < 3 && !model_down(&response) {
            attempt += 1;
            let backoff = std::time::Duration::from_millis(500u64 * (1 << attempt)); // 1s, 2s, 4s
            log::warn!(
                "[cyberneurova:inference] transient {} on streaming POST; retrying in {:?} (attempt {attempt}/3)",
                response.status().as_u16(),
                backoff
            );
            tokio::time::sleep(backoff).await;
            response = self
                .http
                .post(&url)
                .bearer_auth(&working_token)
                .json(&request)
                .headers(self.headers_for(request.background))
                .send()
                .await?;
        }

        let status = response.status();
        if !status.is_success() {
            // Snapshot headers before `.text()` consumes the response — a 429's
            // rate-limit metadata (Retry-After / X-RateLimit-*) lives there.
            let headers = response.headers().clone();
            let body = response.text().await.unwrap_or_default();
            // A 429 is a usage/rate limit — classify it as RateLimited exactly like
            // the non-streaming path. Previously the streaming path fell through to
            // BadRequest, so the SAME server 429 became a different variant here,
            // and the friendly per-limit message was lost in a raw dump.
            if status.as_u16() == 429 {
                return Err(InferenceError::RateLimited(parse_rate_limit(&headers, &body)));
            }
            // Classify so context overflow / backend-down read cleanly
            // instead of all collapsing to BadRequest.
            if let Some(env) = error_envelope(&body) {
                return Err(classify_error_envelope(env, status.as_u16()));
            }
            if (500..=599).contains(&status.as_u16()) {
                return Err(InferenceError::ServerError {
                    status: status.as_u16(),
                    body,
                });
            }
            return Err(InferenceError::BadRequest {
                status: status.as_u16(),
                body,
            });
        }

        use futures::StreamExt;
        let headers_ms = sent_at.elapsed().as_millis() as u64;
        let byte_stream = response.bytes_stream();
        // Where a slow reply's time goes: the server answering at all (headers),
        // the first visible text (a reasoning model thinks silently before it), or
        // the generation itself. Logged once, when the stream is dropped.
        let mut timing = StreamTiming { sent_at, headers_ms, first_text_ms: None, chars: 0, model: request.model.to_string() };
        let parsed = parse_sse_chat_stream(byte_stream, side).map(move |item| {
            timing.note(&item);
            item
        });
        // Slice 64 — earlier (slice 62) this ran the stream through
        // `smooth_stream` which split each delta into 4-char
        // sub-deltas with 12ms `tokio::time::sleep` pacing. Turns
        // out the host executor didn't run a tokio reactor on
        // this code path, so the sleep was a no-op — chunks
        // arrived in their original bursts plus a bit of extra CPU.
        // Dropping the smoother entirely. If we want true smoothing
        // later we need a runtime-agnostic delay (e.g.
        // `futures_timer::Delay`) or move pacing to the view side
        // (timed re-renders consuming a queued char buffer).
        Ok(parsed.boxed())
    }

    /// Internal: send the HTTP request, parse the response, map status codes
    /// to typed errors. Caller wraps with refresh-on-401 logic.
    async fn complete_inner(
        &self,
        access_token: &str,
        request: &ChatCompletionRequest<'_>,
    ) -> Result<ChatCompletionResponse, InferenceError> {
        let url = self.completions_url();

        // Diagnostic: log the request shape (NOT the token) so server-side 500s
        // can be correlated with our exact body. Truncate messages content to
        // keep logs readable.
        if log::log_enabled!(log::Level::Info) {
            let preview = request
                .messages
                .iter()
                .map(|m| {
                    let body = m
                        .content
                        .as_deref()
                        .map(|c| {
                            if c.len() > 80 {
                                format!("{}...", floor_char_boundary(c, 80))
                            } else {
                                c.to_string()
                            }
                        })
                        .unwrap_or_else(|| "(no content)".into());
                    format!("{}: {}", m.role, body)
                })
                .collect::<Vec<_>>()
                .join(" | ");
            log::info!(
                "[cyberneurova:inference] POST {} model={} messages=[{}] tools={} stream={:?}",
                url,
                request.model,
                preview,
                request.tools.is_some(),
                request.stream
            );
        }

        // Guarded local dump of the request BODY (never the token), for
        // diagnosing gateway 400s. Off by default.
        if std::env::var("CN_DUMP_REQUEST").is_ok() {
            if let Ok(json) = serde_json::to_string(request) {
                let _ = std::fs::write("/tmp/cn-request.json", json);
            }
        }
        let response = self
            .http
            .post(&url)
            .bearer_auth(access_token)
            .json(request)
            .headers(self.headers_for(request.background))
            .send()
            .await?;

        let status = response.status();
        if status.is_success() {
            // Guarded raw-body dump — set CN_DUMP_RAW=1 to see the exact wire
            // fields (used to check whether reasoning_content is returned).
            if std::env::var("CN_DUMP_RAW").is_ok() {
                let text = response.text().await.unwrap_or_default();
                eprintln!(
                    "=== RAW RESPONSE ===\n{}\n=== END RAW ===",
                    floor_char_boundary(&text, 2500)
                );
                let body: ChatCompletionResponse = serde_json::from_str(&text)
                    .map_err(|e| InferenceError::Transport(format!("parse: {e}")))?;
                return Ok(body);
            }
            let body: ChatCompletionResponse = response.json().await?;
            return Ok(body);
        }

        // Map error statuses to typed variants. Snapshot headers
        // BEFORE consuming the body — `.text().await` moves the
        // response, but `parse_rate_limit` needs the headers
        // (Retry-After + X-RateLimit-*).
        let status_code = status.as_u16();
        let headers = response.headers().clone();
        let body_text = response.text().await.unwrap_or_default();

        match status_code {
            401 => Err(InferenceError::AuthExpired),
            403 => {
                // Try to parse the tier-gate envelope; fall back to BadRequest
                // if the server sent something else.
                let parsed: Result<ServerErrorEnvelope, _> =
                    serde_json::from_str(&body_text);
                match parsed {
                    Ok(env)
                        if env.error.code.as_deref() == Some("tools_require_premium") =>
                    {
                        Err(InferenceError::TierInsufficient {
                            code: env.error.code.unwrap_or_default(),
                            message: env.error.message.unwrap_or_else(|| {
                                "this feature requires a paid plan".into()
                            }),
                        })
                    }
                    _ => Err(InferenceError::BadRequest {
                        status: status_code,
                        body: body_text,
                    }),
                }
            }
            429 => Err(InferenceError::RateLimited(parse_rate_limit(&headers, &body_text))),
            400..=499 => {
                log::warn!(
                    "[cyberneurova:inference] client {status_code}: {}",
                    body_text.chars().take(2000).collect::<String>()
                );
                if let Some(env) = error_envelope(&body_text) {
                    return Err(classify_error_envelope(env, status_code));
                }
                Err(InferenceError::BadRequest {
                    status: status_code,
                    body: body_text,
                })
            }
            500..=599 => {
                // Try to parse the standard {error:{message,type}} envelope so
                // we surface a clean message instead of raw JSON.
                let parsed: Result<ServerErrorEnvelope, _> =
                    serde_json::from_str(&body_text);
                let pretty = match parsed {
                    Ok(env) => env
                        .error
                        .message
                        .unwrap_or_else(|| body_text.clone()),
                    Err(_) => body_text.clone(),
                };
                log::error!(
                    "[cyberneurova:inference] server {status_code}: {pretty}\n  full body: {body_text}"
                );
                Err(InferenceError::ServerError {
                    status: status_code,
                    body: pretty,
                })
            }
            other => Err(InferenceError::Transport(format!(
                "unexpected status {other}: {body_text}"
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// SSE stream parsing for `complete_stream`
// ---------------------------------------------------------------------------

/// Parses a chunked `text/event-stream` byte stream into the assistant's
/// delta strings.
///
/// Slice 65 — extended to ALSO capture OpenAI-native `tool_calls`
/// streamed across multiple SSE frames. The wormgpt-vN models
/// often emit tool calls in the native `delta.tool_calls` shape
/// instead of the `<tool_use>` text marker our system prompt
/// asks for. When that happens the old parser saw zero
/// `delta.content` and the agent loop dead-ended with "engine
/// returned no content". Now we accumulate the streamed tool-call
/// fragments (name + arguments arrive in pieces) and, at stream
/// end, synthesize an equivalent `<tool_use>{...}</tool_use>` text
/// marker so the rest of the loop processes it normally.
///
///
/// - `CN_FAULT_DELAY_SECS=N` holds the request N seconds before it is sent — a
///   server that takes N s to send its first byte — for BACKGROUND calls only
///   (sub-agents), or for every call with `CN_FAULT_ALL=1`.
/// - `CN_FAULT_524_PCT=P` fails P% of calls with an HTTP 524 (the proxy timeout).
/// - A file `cn-fault-offline` in the temp folder is a lost network for inference and
///   the reachability look, while it exists. A file, so a test can end the outage.
#[cfg(debug_assertions)]
async fn simulated_fault(background: bool) -> Result<(), InferenceError> {
    if fault_offline() {
        log::warn!("[fault] injected lost network (cn-fault-offline)");
        return Err(InferenceError::Transport("injected lost network (cn-fault-offline)".into()));
    }
    let env_num = |k: &str| std::env::var(k).ok().and_then(|v| v.trim().parse::<u64>().ok());
    if let Some(pct) = env_num("CN_FAULT_524_PCT") {
        if fault_roll() < pct.min(100) {
            log::warn!("[fault] injected 524 (CN_FAULT_524_PCT={pct})");
            return Err(InferenceError::ServerError { status: 524, body: "injected 524 (CN_FAULT_524_PCT)".into() });
        }
    }
    if let Some(secs) = env_num("CN_FAULT_DELAY_SECS") {
        // `CN_FAULT_DELAY_PCT` (default 100): only that share of calls is slow.
        let pct = env_num("CN_FAULT_DELAY_PCT").unwrap_or(100);
        if (background || std::env::var_os("CN_FAULT_ALL").is_some()) && fault_roll() < pct {
            log::warn!("[fault] holding a {} call for {secs}s (CN_FAULT_DELAY_SECS)", if background { "background" } else { "foreground" });
            tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
        }
    }
    Ok(())
}

#[cfg(debug_assertions)]
pub(crate) fn fault_offline() -> bool {
    std::env::temp_dir().join("cn-fault-offline").exists()
}

/// A roll in 0..100 for the fault switches: a counter mixed with the clock
/// (splitmix64). The clock alone is no dice on Windows: it ticks in 100 ns steps,
/// so `nanos % 100` was always 0 and every call "rolled" a fault.
#[cfg(debug_assertions)]
fn fault_roll() -> u64 {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    let mut z = t ^ N.fetch_add(0x9E37_79B9_7F4A_7C15, std::sync::atomic::Ordering::Relaxed);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (z ^ (z >> 31)) % 100
}

#[cfg(not(debug_assertions))]
async fn simulated_fault(_background: bool) -> Result<(), InferenceError> {
    Ok(())
}

/// The headers that mark a request as background work (see
/// `ChatCompletionRequest::background`); none for an interactive one.
fn priority_headers(background: bool) -> reqwest::header::HeaderMap {
    let mut h = reqwest::header::HeaderMap::new();
    if background {
        h.insert("X-CN-Priority", reqwest::header::HeaderValue::from_static("background"));
    }
    h
}

/// Timing of one streamed completion, logged when the stream is dropped.
struct StreamTiming {
    sent_at: std::time::Instant,
    headers_ms: u64,
    first_text_ms: Option<u64>,
    chars: usize,
    model: String,
}

impl StreamTiming {
    fn note(&mut self, item: &Result<String, InferenceError>) {
        if let Ok(t) = item {
            if !t.is_empty() {
                self.chars += t.len();
                if self.first_text_ms.is_none() {
                    self.first_text_ms = Some(self.sent_at.elapsed().as_millis() as u64);
                }
            }
        }
    }
}

impl Drop for StreamTiming {
    fn drop(&mut self) {
        log::info!(
            "[cyberneurova:inference] stream timing model={} headers={}ms first_text={} total={}ms text_chars={}",
            self.model,
            self.headers_ms,
            self.first_text_ms.map_or("none".to_string(), |m| format!("{m}ms")),
            self.sent_at.elapsed().as_millis(),
            self.chars
        );
    }
}

/// Emits one `Ok(String)` per `data:` chunk that carries non-
/// empty content. Terminates on `data: [DONE]` or stream end.
fn parse_sse_chat_stream<S>(
    byte_stream: S,
    // When Some, streamed `delta.tool_calls` are surfaced as STRUCTURED `ToolCall`s
    // written to `side.tool_calls` at end-of-stream (the robust path — no
    // `<tool_use>` marker round-trip), and `delta.reasoning_content` is captured
    // into `side.reasoning` INSTEAD of being yielded as visible text. When None,
    // tool calls fall back to synthetic markers and reasoning is ignored entirely
    // (the legacy behavior for callers that send no tools).
    side: Option<StreamSidechannel>,
) -> impl futures::Stream<Item = Result<String, InferenceError>> + Send
where
    S: futures::Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send + 'static,
{
    use futures::StreamExt;

    futures::stream::unfold(
        (
            byte_stream.boxed(),
            String::new(),
            false,
            // pending tool calls keyed by `index` (usually 0 for
            // single-call responses but the protocol allows
            // parallel calls). See module-level `PendingToolCall`.
            std::collections::HashMap::<u32, PendingToolCall>::new(),
            // Raw bytes carried over when a network chunk ends in the MIDDLE of a
            // multibyte UTF-8 codepoint. Prepended to the next chunk so a
            // CJK/Cyrillic/Arabic char split across a chunk boundary decodes
            // intact instead of being corrupted into U+FFFD replacement chars.
            Vec::<u8>::new(),
            // Whether ANY byte has arrived yet. Before the first byte we're waiting
            // on time-to-first-token (prompt processing — legitimately long on a big
            // context), so the read gets a generous timeout; only INTER-token gaps
            // get the short idle timeout (a real mid-stream stall).
            false,
            // Emissions produced by the SSE block currently being decoded, in order.
            // A blank-line-delimited block may carry MORE THAN ONE `data:` line (the SSE
            // spec allows it and proxies do coalesce frames). The block is drained
            // from `buf` before it is parsed, so returning from the middle of it
            // silently DROPPED every later line. Decode the whole block, queue what
            // it produced, and hand the queue out one item per poll.
            std::collections::VecDeque::<String>::new(),
        ),
        move |(mut stream, mut buf, mut done, mut pending_tools, mut carry, mut received_any, mut out_queue)| { let side = side.clone(); async move {
            // Anything the previously-decoded block produced comes out first, in
            // order, BEFORE we read more bytes or honor `done` — otherwise a block
            // that both emitted content and carried `[DONE]` would lose the content.
            if let Some(next) = out_queue.pop_front() {
                return Some((Ok(next), (stream, buf, done, pending_tools, carry, received_any, out_queue)));
            }
            if done {
                return None;
            }
            loop {
                // Decode completed blocks first. Stop scanning at `[DONE]` —
                // anything after it is not ours to interpret.
                while !done {
                    let Some(idx) = buf.find("

") else { break };
                    let event_block = buf[..idx].to_string();
                    // Drain the consumed prefix IN PLACE instead of
                    // `buf = buf[idx+2..].to_string()`, which re-allocated + copied
                    // the entire remaining buffer on every SSE frame (O(n²) over a
                    // long streamed reply).
                    buf.drain(..idx + 2);
                    for line in event_block.lines() {
                        let line = line.trim_start();
                        if let Some(payload) = line.strip_prefix("data:") {
                            let payload = payload.trim();
                            if payload == "[DONE]" {
                                done = true;
                                // PREFER structured tool calls: hand them to the
                                // sink directly (no <tool_use> marker round-trip —
                                // the fix for ParseFailures on complex args). Only
                                // when NO sink is provided do we fall back to the
                                // legacy synthetic markers the text-scraper reads.
                                if let Some(side) = &side {
                                    if !pending_tools.is_empty() {
                                        let calls = pending_to_tool_calls(&pending_tools);
                                        log::info!(
                                            "[cyberneurova:inference] surfaced {} native tool_call(s) as structured ToolCalls",
                                            calls.len()
                                        );
                                        if let Ok(mut g) = side.tool_calls.lock() {
                                            g.extend(calls);
                                        }
                                        pending_tools.clear();
                                    }
                                    break;
                                }
                                if let Some(synthetic) =
                                    flush_pending_tools_as_markers(&pending_tools)
                                {
                                    log::info!(
                                        "[cyberneurova:inference] flushed {} native tool_call(s) as <tool_use> markers ({} bytes)",
                                        pending_tools.len(),
                                        synthetic.len()
                                    );
                                    pending_tools.clear();
                                    out_queue.push_back(synthetic);
                                }
                                break;
                            }
                            // Parse the chunk for content AND tool_calls.
                            #[derive(serde::Deserialize)]
                            struct Chunk {
                                // The usage chunk (`stream_options.include_usage`)
                                // arrives with an EMPTY or absent `choices`.
                                #[serde(default)]
                                choices: Vec<ChunkChoice>,
                                #[serde(default)]
                                usage: Option<ChunkUsage>,
                            }
                            #[derive(serde::Deserialize)]
                            struct ChunkUsage {
                                #[serde(default)]
                                completion_tokens: u32,
                            }
                            #[derive(serde::Deserialize)]
                            struct ChunkChoice {
                                #[serde(default)]
                                delta: ChunkDelta,
                                // "length" = the reply hit max_tokens and was CUT
                                // OFF (a giant FileWrite dies here). Surfaced so the
                                // engine can say why, instead of seeing an empty turn.
                                #[serde(default)]
                                finish_reason: Option<String>,
                            }
                            #[derive(serde::Deserialize, Default)]
                            struct ChunkDelta {
                                #[serde(default)]
                                content: Option<String>,
                                // The adapter can route the model's pre-tool
                                // narration into a separate reasoning channel; we
                                // surface it as visible text so the run never looks
                                // silent while it "thinks" (mirrors the buffered
                                // path's reasoning-narration fallback).
                                // OpenRouter names the same stream `reasoning`.
                                #[serde(default, alias = "reasoning")]
                                reasoning_content: Option<String>,
                                #[serde(default)]
                                tool_calls: Option<Vec<ToolCallDelta>>,
                            }
                            #[derive(serde::Deserialize, Default)]
                            struct ToolCallDelta {
                                #[serde(default)]
                                index: Option<u32>,
                                #[serde(default)]
                                id: Option<String>,
                                #[serde(default)]
                                function: Option<FunctionDelta>,
                            }
                            #[derive(serde::Deserialize, Default)]
                            struct FunctionDelta {
                                #[serde(default)]
                                name: Option<String>,
                                #[serde(default)]
                                arguments: Option<String>,
                            }
                            match serde_json::from_str::<Chunk>(payload) {
                                Ok(parsed) => {
                                    if let (Some(u), Some(sc)) = (parsed.usage.as_ref(), side.as_ref()) {
                                        sc.completion_tokens.store(u.completion_tokens, std::sync::atomic::Ordering::Relaxed);
                                    }
                                    let choice = parsed.choices.into_iter().next();
                                    if let (Some(fr), Some(sc)) = (choice.as_ref().and_then(|c| c.finish_reason.clone()), side.as_ref()) {
                                        if let Ok(mut g) = sc.finish_reason.lock() {
                                            *g = Some(fr);
                                        }
                                    }
                                    if let Some(c) = choice {
                                        // Accumulate any tool_call deltas
                                        // BEFORE returning on text content,
                                        // so we don't lose them across
                                        // interleaved frames.
                                        if let Some(tcs) = c.delta.tool_calls {
                                            for tc in tcs {
                                                let idx = tc.index.unwrap_or(0);
                                                let entry = pending_tools
                                                    .entry(idx)
                                                    .or_default();
                                                if let Some(id) = tc.id {
                                                    if !id.is_empty() {
                                                        entry.id = Some(id);
                                                    }
                                                }
                                                if let Some(fnd) = tc.function {
                                                    if let Some(name) = fnd.name {
                                                        if !name.is_empty() {
                                                            entry.name = Some(name);
                                                        }
                                                    }
                                                    if let Some(args) = fnd.arguments {
                                                        entry.args_buffer.push_str(&args);
                                                    }
                                                }
                                                // Publish "what's being prepared" for the
                                                // engine's live progress (see `preparing`).
                                                if let (Some(side), Some(name)) = (&side, entry.name.clone()) {
                                                    if let Ok(mut g) = side.preparing.lock() {
                                                        *g = Some(ToolPreparing {
                                                            name,
                                                            target: preparing_target(&entry.args_buffer),
                                                            bytes: entry.args_buffer.len(),
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(content) = c.delta.content {
                                            if !content.is_empty() {
                                                out_queue.push_back(content);
                                            }
                                        }
                                        // Reasoning is NOT visible text. Capture it in
                                        // the side-channel so the engine can take a short
                                        // narration lead from it; yielding it here put raw
                                        // chain-of-thought in the bubble, in the persisted
                                        // turn, and back into the next request's history.
                                        if let Some(r) = c.delta.reasoning_content {
                                            if !r.is_empty() {
                                                if let Some(side) = &side {
                                                    if let Ok(mut g) = side.reasoning.lock() {
                                                        g.push_str(&r);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(err) => {
                                    if let Ok(env) =
                                        serde_json::from_str::<ServerErrorEnvelope>(payload)
                                    {
                                        let mapped = classify_error_envelope(env, 0);
                                        log::warn!(
                                            "[cyberneurova:inference] SSE error frame surfaced: {mapped}"
                                        );
                                        return Some((
                                            Err(mapped),
                                            (stream, buf, true, pending_tools, carry, received_any, out_queue),
                                        ));
                                    }
                                    log::debug!(
                                        "[cyberneurova:inference] skipping unparseable SSE chunk: {err} payload={}",
                                        floor_char_boundary(payload, 200)
                                    );
                                }
                            }
                        }
                        // ignore non-`data:` lines (event:, id:, retry:, comments)
                    }
                }
                // Hand out whatever this pass decoded, one item per poll (the
                // preamble at the top drains the rest). When `[DONE]` closed the
                // stream with nothing queued, we're finished.
                if let Some(next) = out_queue.pop_front() {
                    return Some((
                        Ok(next),
                        (stream, buf, done, pending_tools, carry, received_any, out_queue),
                    ));
                }
                if done {
                    return None;
                }
                // Need more bytes. Guard the read with a timeout so a silent stall
                // doesn't hang on the 120s overall request timeout: a mid-stream stall
                // surfaces a transient error, the run retries, and (if it stays down)
                // keeps the partial streamed so far (a resumable "connection lost").
                // BEFORE the first byte we're on time-to-first-token — legitimately
                // long while a big context is processed — so use a generous timeout
                // there; only INTER-token gaps get the short idle timeout.
                const SSE_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45);
                const SSE_FIRST_TOKEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(110);
                let read_timeout = if received_any { SSE_IDLE_TIMEOUT } else { SSE_FIRST_TOKEN_TIMEOUT };
                match tokio::time::timeout(read_timeout, stream.next()).await {
                    Ok(Some(Ok(chunk))) => {
                        received_any = true;
                        if let Some(side) = &side {
                            if carries_data(&chunk) {
                                side.activity
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                        // Prepend any bytes carried from a prior chunk that ended
                        // mid-codepoint, then decode the largest valid UTF-8 prefix
                        // and carry the incomplete trailing bytes (if any) forward.
                        // Keeps a multibyte char (CJK / Cyrillic / Arabic) that
                        // straddles a network-chunk boundary intact instead of
                        // mangling it into U+FFFD — the garbling non-Latin users
                        // were seeing mid-reply.
                        carry.extend_from_slice(&chunk);
                        match std::str::from_utf8(&carry) {
                            Ok(s) => {
                                buf.push_str(s);
                                carry.clear();
                            }
                            Err(e) if e.error_len().is_none() => {
                                // Valid prefix + an INCOMPLETE trailing codepoint:
                                // flush what's whole, keep the tail for next chunk.
                                let good = e.valid_up_to();
                                // `good` is a validated boundary, so this can't panic.
                                buf.push_str(std::str::from_utf8(&carry[..good]).unwrap_or(""));
                                carry.drain(..good);
                            }
                            Err(_) => {
                                // Genuinely malformed bytes (the server emits valid
                                // UTF-8, so this is unexpected) — lossy-decode so a
                                // bad byte can never stall the stream.
                                buf.push_str(&String::from_utf8_lossy(&carry));
                                carry.clear();
                            }
                        }
                    }
                    Ok(Some(Err(e))) => {
                        return Some((
                            Err(InferenceError::Transport(format!("sse stream: {e}"))),
                            (stream, buf, true, pending_tools, carry, received_any, out_queue),
                        ));
                    }
                    Err(_elapsed) => {
                        // No data for SSE_IDLE_TIMEOUT — the stream stalled. Transient
                        // (Transport) so the retry loop retries; the partial streamed
                        // so far is kept for a resume if it never recovers.
                        return Some((
                            Err(InferenceError::Transport(
                                "sse stream idle: no data (connection stalled)".to_string(),
                            )),
                            (stream, buf, true, pending_tools, carry, received_any, out_queue),
                        ));
                    }
                    Ok(None) => {
                        // Stream ended without [DONE]. Surface pending tool calls:
                        // structured into the sink when present, else legacy markers.
                        if let Some(side) = &side {
                            if !pending_tools.is_empty() {
                                if let Ok(mut g) = side.tool_calls.lock() {
                                    g.extend(pending_to_tool_calls(&pending_tools));
                                }
                                pending_tools.clear();
                            }
                            return None;
                        }
                        if let Some(synthetic) =
                            flush_pending_tools_as_markers(&pending_tools)
                        {
                            log::info!(
                                "[cyberneurova:inference] stream ended sans [DONE]; flushed {} tool_call(s) ({} bytes)",
                                pending_tools.len(),
                                synthetic.len()
                            );
                            pending_tools.clear();
                            return Some((
                                Ok(synthetic),
                                (stream, buf, true, pending_tools, carry, received_any, out_queue),
                            ));
                        }
                        return None;
                    }
                }
            }
        } },
    )
    .filter(|res| {
        // Drop the synthetic empty-string emitted on [DONE].
        let keep = !matches!(res, Ok(s) if s.is_empty());
        async move { keep }
    })
}

/// Out-of-band channel for a STREAMING native turn. Neither of these belongs in
/// the visible reply string, so they travel beside it instead of inside it:
///
/// - `tool_calls` — the model's structured `delta.tool_calls`, reassembled at
///   end-of-stream. Handing these back structurally is what avoids the lossy
///   `<tool_use>` marker round-trip that corrupted complex args.
/// - `reasoning`  — the model's `delta.reasoning_content` (GLM-5.2 / DeepSeek
///   style). This is raw chain-of-thought. Concatenating it into the reply put
///   it on screen, into the persisted turn, and back into the next request's
///   history — bloating context and breaking every "did the model finish?"
///   heuristic that reads the reply text. The engine takes a SHORT narration
///   lead from here (see `engine::narration_from_reasoning`) and drops the rest.
#[derive(Clone, Default)]
pub struct StreamSidechannel {
    pub tool_calls: std::sync::Arc<std::sync::Mutex<Vec<ToolCall>>>,
    pub reasoning: std::sync::Arc<std::sync::Mutex<String>>,
    /// Monotonic LIVENESS counter, bumped on every network chunk the parser
    /// reads. A turn can stream for minutes while producing zero visible tokens
    /// — a long tool-call `arguments` payload (a big FileWrite) or a reasoning
    /// block goes entirely into this side-channel. A stall watchdog that only
    /// watches visible tokens therefore kills healthy turns; poll this instead.
    pub activity: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// The tool call the model is CURRENTLY streaming (name + arguments size so
    /// far + a short target hint), updated as `delta.tool_calls` fragments land.
    /// A big FileWrite can take tens of seconds to generate with no visible
    /// token at all; the engine reads this to show "Writing index.html · 4 KB"
    /// instead of a dead-looking thread.
    pub preparing: std::sync::Arc<std::sync::Mutex<Option<ToolPreparing>>>,
    /// The stream's `finish_reason` ("stop" / "tool_calls" / "length" …).
    pub finish_reason: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    /// `usage.completion_tokens` from the final chunk (0 = not reported).
    pub completion_tokens: std::sync::Arc<std::sync::atomic::AtomicU32>,
    /// The request's `max_tokens` (0 = unknown), set by the completer.
    pub max_tokens: std::sync::Arc<std::sync::atomic::AtomicU32>,
}

/// Snapshot of a tool call still being generated (see `StreamSidechannel::preparing`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ToolPreparing {
    pub name: String,
    pub target: Option<String>,
    pub bytes: usize,
}

/// Best-effort target hint from PARTIAL JSON arguments: the first complete
/// `"path"` / `"file_path"` / `"url"` / `"query"` / `"command"` string value.
/// Char-safe (never slices at a byte offset).
pub(crate) fn preparing_target(args: &str) -> Option<String> {
    for key in ["\"path\"", "\"file_path\"", "\"url\"", "\"query\"", "\"command\""] {
        let Some(k) = args.find(key) else { continue };
        let rest = &args[k + key.len()..];
        let rest = rest.trim_start();
        let Some(rest) = rest.strip_prefix(':') else { continue };
        let rest = rest.trim_start();
        let Some(rest) = rest.strip_prefix('"') else { continue };
        // Value must be complete (closing quote present) — a half-streamed path
        // would flicker through every prefix.
        let mut out = String::new();
        let mut escaped = false;
        let mut closed = false;
        for c in rest.chars() {
            if escaped {
                out.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                closed = true;
                break;
            } else {
                out.push(c);
            }
        }
        if closed && !out.trim().is_empty() {
            let short: String = out.chars().take(80).collect();
            return Some(short);
        }
    }
    None
}

impl StreamSidechannel {
    /// True when the reply was cut off at the output-token limit.
    pub fn hit_length_limit(&self) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        let nonzero = |n: u32| (n > 0).then_some(n);
        let finish = self.finish_reason.lock().ok().and_then(|g| g.clone());
        cut_at_output_limit(
            finish.as_deref(),
            nonzero(self.completion_tokens.load(Relaxed)),
            nonzero(self.max_tokens.load(Relaxed)),
        )
    }

    /// The tool call currently being streamed, if any.
    pub fn preparing(&self) -> Option<ToolPreparing> {
        self.preparing.lock().ok().and_then(|g| g.clone())
    }

    /// Structured tool calls collected this stream (empty when the model called none).
    pub fn take_tool_calls(&self) -> Vec<ToolCall> {
        self.tool_calls
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }

    /// Current liveness count — compare against a previous read to tell "the
    /// stream is still delivering bytes" from "nothing has arrived at all".
    pub fn activity(&self) -> u64 {
        self.activity.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The raw reasoning text collected this stream, if any.
    pub fn take_reasoning(&self) -> Option<String> {
        let out = self
            .reasoning
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        if out.trim().is_empty() {
            None
        } else {
            Some(out)
        }
    }

    /// The stream ended without the server sending ANYTHING the model made
    /// (see [`transport_empty_completion`]). Read BEFORE `take_tool_calls` /
    /// `take_reasoning`, which drain the channel. `text` is the visible reply.
    pub fn is_transport_empty(&self, text: &str) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        let reasoning_empty = self.reasoning.lock().map_or(true, |g| g.trim().is_empty());
        let calls = self.tool_calls.lock().map_or(0, |g| g.len());
        let finish = self.finish_reason.lock().ok().and_then(|g| g.clone());
        transport_empty_completion(
            text,
            reasoning_empty,
            calls + usize::from(self.preparing().is_some()),
            finish.as_deref(),
            self.completion_tokens.load(Relaxed),
        )
    }
}

/// A completion that is empty because of the TRANSPORT, not the model: no
/// visible text, no reasoning, no tool call, no `finish_reason` and no
/// completion tokens. The headers came and the stream closed with nothing
/// (owner's 0.1.77 log: seven of these in a row, read as the model "thinking
/// without output"). A model that finished with `stop`/`length` but said
/// nothing, or only reasoned, is a real empty TURN and is not this.
pub fn transport_empty_completion(
    text: &str,
    reasoning_empty: bool,
    tool_calls: usize,
    finish_reason: Option<&str>,
    completion_tokens: u32,
) -> bool {
    text.trim().is_empty()
        && reasoning_empty
        && tool_calls == 0
        && finish_reason.map_or(true, |f| f.trim().is_empty())
        && completion_tokens == 0
}

/// Per-tool-call accumulator used by `parse_sse_chat_stream`.
/// OpenAI's tool-call streaming arrives in pieces: first chunk
/// has `index` + `id` + `function.name` + the first piece of
/// `arguments`; subsequent chunks for the same index carry more
/// `arguments` text to concatenate.
#[derive(Default, Clone)]
struct PendingToolCall {
    #[allow(dead_code)]
    id: Option<String>,
    name: Option<String>,
    args_buffer: String,
}

/// Convert accumulated streamed tool-call deltas into STRUCTURED [`ToolCall`]s —
/// the robust path that avoids the `<tool_use>` marker round-trip (re-embedding
/// the model's args JSON in another envelope, then text-scraping it back, which
/// corrupted complex args like a FileWrite's code and caused ParseFailures).
/// Stable order by index; skips nameless entries; empty args default to `{}`.
fn pending_to_tool_calls(
    pending: &std::collections::HashMap<u32, PendingToolCall>,
) -> Vec<ToolCall> {
    let mut keys: Vec<u32> = pending.keys().copied().collect();
    keys.sort_unstable();
    keys.into_iter()
        .filter_map(|k| {
            let p = pending.get(&k)?;
            let name = p.name.clone().filter(|n| !n.is_empty())?;
            let arguments = if p.args_buffer.trim().is_empty() {
                "{}".to_string()
            } else {
                p.args_buffer.clone()
            };
            Some(ToolCall {
                id: p.id.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| format!("call_{k}")),
                kind: "function".to_string(),
                function: ToolCallFunction { name, arguments },
            })
        })
        .collect()
}

/// Slice 65 — render accumulated OpenAI-native tool_calls as
/// `<tool_use>{...}</tool_use>` text markers. Empty / nameless
/// entries are skipped. Returns `None` when the map is empty so
/// callers can decide whether to emit anything. Legacy fallback used
/// only when no structured `tool_sink` is provided to the parser.
fn flush_pending_tools_as_markers(
    pending: &std::collections::HashMap<u32, PendingToolCall>,
) -> Option<String> {
    if pending.is_empty() {
        return None;
    }
    // Stable order by index so multi-call responses render
    // deterministically.
    let mut keys: Vec<u32> = pending.keys().copied().collect();
    keys.sort_unstable();
    let mut out = String::new();
    for k in keys {
        let entry = &pending[&k];
        let name = match entry.name.as_deref() {
            Some(n) if !n.is_empty() => n,
            _ => continue,
        };
        // args_buffer is what the model streamed verbatim;
        // it's a JSON string per OpenAI's protocol. We pass it
        // through unparsed so even partial/malformed JSON gets
        // surfaced to the agent loop (which already has its own
        // tolerant parser).
        let args = entry.args_buffer.trim();
        let body = if args.is_empty() {
            "{}".to_string()
        } else {
            args.to_string()
        };
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        // Match the exact `parse_tool_uses` expected shape:
        //   <tool_use>{"name":"X","args":{...}}</tool_use>
        out.push_str(&format!(
            "<tool_use>{{\"name\":\"{}\",\"args\":{}}}</tool_use>",
            name, body
        ));
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Slice 62 — typewriter smoother. Re-shapes a bursty stream of
/// `Ok(content)` deltas into a smoother stream of small deltas.
///
/// **Why:** the wormgpt-vN llama-server flushes SSE frames in
/// batches (10+ tokens at a time, then a pause). Rendering those
/// directly gives a "slot machine" UX where text appears in
/// chunks. We split each incoming delta into byte-bounded
/// sub-deltas (`CHUNK_BYTES` chars per emission) and yield them
/// with a tiny `tokio::time::sleep` between them so the chat
/// surface receives a steady ~80 chars/sec.
///
/// Total content is unchanged; only the cadence shifts. If the
/// server is ALREADY emitting fine-grained deltas (one token per
/// frame), this is a near-no-op — `CHUNK_BYTES` per emit + a
/// 12ms sleep adds at most ~12ms latency per token, imperceptible.
// Currently unused (the Tauri app drives its own typewriter cadence in the UI).
// Kept for future streaming-coalesce work.
#[allow(dead_code)]
fn smooth_stream<S>(
    inner: S,
) -> impl futures::Stream<Item = Result<String, InferenceError>> + Send
where
    S: futures::Stream<Item = Result<String, InferenceError>> + Send + 'static,
{
    use futures::StreamExt;
    /// Approximate # of chars per emission. ~3-4 chars per token,
    /// so 4 chars ≈ 1 token. Combined with [`SLEEP_MS`] of 12 ms
    /// this gives roughly 80 chars/sec or ~20 tok/sec which feels
    /// fast but still typewriter-y. Bumping CHUNK_BYTES to 8 or
    /// dropping SLEEP_MS to 8 makes it noticeably faster.
    const CHUNK_BYTES: usize = 4;
    const SLEEP_MS: u64 = 12;

    inner
        .flat_map(|res| {
            let stream: futures::stream::BoxStream<'static, Result<String, InferenceError>> =
                match res {
                    Err(e) => futures::stream::once(async move { Err(e) }).boxed(),
                    Ok(content) => {
                        // Split on CHAR boundaries (not bytes) so
                        // we never slice mid-codepoint.
                        let chars: Vec<char> = content.chars().collect();
                        let pieces: Vec<String> = chars
                            .chunks(CHUNK_BYTES)
                            .map(|c| c.iter().collect::<String>())
                            .collect();
                        futures::stream::iter(pieces)
                            .then(|s| async move {
                                if SLEEP_MS > 0 {
                                    tokio::time::sleep(std::time::Duration::from_millis(
                                        SLEEP_MS,
                                    ))
                                    .await;
                                }
                                Ok(s)
                            })
                            .boxed()
                    }
                };
            stream
        })
        .boxed()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Does this network chunk carry an SSE `data:` frame (model output), rather than
/// only `: keepalive` comments? A frame split across chunks still counts on the
/// chunk holding its `data:` prefix.
fn carries_data(chunk: &[u8]) -> bool {
    chunk.windows(5).any(|w| w == b"data:")
}

#[cfg(test)]
mod tests {

    /// `reasoning_effort` must be OMITTED unless set. The backend 400s on an
    /// unknown value, and sending `null` on every request would change the
    /// default behaviour of a dial we have not proven anything about yet.
    #[test]
    fn reasoning_effort_is_omitted_unless_set() {
        let msgs: Vec<ChatMessage> = vec![];
        let mk = |eff: Option<&'static str>| ChatCompletionRequest {
            extra: None,
            model: "m".into(),
            messages: &msgs,
            tools: None,
            tool_choice: None,
            stream: None,
            temperature: None,
            max_tokens: None,
            stream_options: None,
            reasoning_effort: eff,
            chat_id: None,
            extras: None,
            background: false,
        };
        let v = serde_json::to_value(mk(None)).unwrap();
        assert!(
            v.get("reasoning_effort").is_none(),
            "unset must not appear on the wire: {v}"
        );
        let v = serde_json::to_value(mk(Some("low"))).unwrap();
        assert_eq!(v.get("reasoning_effort").and_then(|x| x.as_str()), Some("low"));
    }
    use super::*;
    use serde_json::json;

    #[test]
    fn chat_message_serializes_minimally_when_no_tool_data() {
        let msg = ChatMessage::user("hello");
        let json = serde_json::to_value(&msg).expect("serialize");
        assert_eq!(json, json!({ "role": "user", "content": "hello" }));
    }

    #[test]
    fn string_content_wire_is_byte_for_byte_unchanged() {
        // CRITICAL additive-change invariant: a plain text message must
        // serialize to the EXACT same JSON it did before `content_parts` /
        // the custom Serialize existed — a bare string under `content`, with
        // no `content_parts` key ever appearing. (Server contract + every
        // existing caller depend on this.)
        let msg = ChatMessage::user("hello world");
        let s = serde_json::to_string(&msg).expect("serialize");
        assert_eq!(s, r#"{"role":"user","content":"hello world"}"#);
        assert!(!s.contains("content_parts"), "content_parts must never appear on the wire");

        // user_with_images with NO images degrades to a plain text message —
        // identical string wire format (callers don't branch).
        let none = ChatMessage::user_with_images("hi", Vec::<String>::new());
        assert_eq!(
            serde_json::to_string(&none).expect("serialize"),
            r#"{"role":"user","content":"hi"}"#
        );
        assert!(none.content_parts.is_none());
    }

    #[test]
    fn user_with_images_emits_openai_content_array() {
        // The multi-modal wire shape the server confirmed qwen-vision
        // accepts: content is an ARRAY of {type:text} + {type:image_url}.
        let msg = ChatMessage::user_with_images(
            "what's in this image?",
            vec!["data:image/png;base64,AAAA".to_string()],
        );
        let json = serde_json::to_value(&msg).expect("serialize");
        assert_eq!(
            json,
            json!({
                "role": "user",
                "content": [
                    { "type": "text", "text": "what's in this image?" },
                    { "type": "image_url", "image_url": { "url": "data:image/png;base64,AAAA" } }
                ]
            })
        );
        // The text is ALSO kept on `.content` (string) so text-only consumers
        // — compaction token accounting, persistence — still read the prompt.
        assert_eq!(msg.content.as_deref(), Some("what's in this image?"));
    }

    #[test]
    fn user_with_images_omits_empty_text_part() {
        // An images-only message (empty text) omits the text part but keeps
        // the image part(s) — a valid OpenAI vision message.
        let msg = ChatMessage::user_with_images(
            "",
            vec!["https://example.com/a.jpg".to_string()],
        );
        let json = serde_json::to_value(&msg).expect("serialize");
        assert_eq!(
            json,
            json!({
                "role": "user",
                "content": [
                    { "type": "image_url", "image_url": { "url": "https://example.com/a.jpg" } }
                ]
            })
        );
    }

    #[test]
    fn multi_image_user_turn_labels_each_image() {
        let msg = ChatMessage::user_with_images(
            "compare these",
            vec!["data:image/png;base64,A".to_string(), "data:image/jpeg;base64,B".to_string()],
        );
        let json = serde_json::to_value(&msg).expect("serialize");
        let arr = json["content"].as_array().expect("content array");
        // With MULTIPLE images each gets an "Image N:" text label (so the model
        // can reference "image 2"): [prompt, "Image 1:", A, "Image 2:", B].
        assert_eq!(arr.len(), 5);
        assert_eq!(arr[0]["text"], "compare these");
        assert_eq!(arr[1]["text"], "Image 1:");
        assert_eq!(arr[2]["image_url"]["url"], "data:image/png;base64,A");
        assert_eq!(arr[3]["text"], "Image 2:");
        assert_eq!(arr[4]["image_url"]["url"], "data:image/jpeg;base64,B");
    }

    #[test]
    fn classifies_context_overflow_by_code() {
        let body = r#"{"error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"The conversation exceeds the model context window."}}"#;
        let env: ServerErrorEnvelope = serde_json::from_str(body).expect("parse envelope");
        match classify_error_envelope(env, 400) {
            InferenceError::ContextLengthExceeded { message } => {
                assert!(message.contains("context window"));
            }
            other => panic!("expected ContextLengthExceeded, got {other:?}"),
        }
    }

    #[test]
    fn classifies_context_overflow_by_message_phrasing() {
        assert!(is_context_overflow(None, Some("n_ctx exceeded: prompt too long")));
        assert!(is_context_overflow(None, Some("requested tokens exceed the context length")));
        assert!(!is_context_overflow(None, Some("rate limited")));
    }

    #[test]
    fn classifies_non_overflow_400_as_bad_request() {
        let body = r#"{"error":{"type":"invalid_request_error","code":"missing_field","message":"model is required"}}"#;
        let env: ServerErrorEnvelope = serde_json::from_str(body).expect("parse envelope");
        match classify_error_envelope(env, 400) {
            InferenceError::BadRequest { status, .. } => assert_eq!(status, 400),
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    #[test]
    fn parse_rate_limit_reads_the_background_queue_429() {
        use reqwest::header::{HeaderMap, HeaderValue};
        let mut h = HeaderMap::new();
        h.insert("retry-after", HeaderValue::from_static("5"));
        h.insert("x-ratelimit-limit", HeaderValue::from_static("4"));
        let body = r#"{"error":"rate_limit_exceeded","code":"background_concurrency"}"#;
        let info = parse_rate_limit(&h, body);
        assert_eq!(info.code, "background_concurrency");
        assert_eq!(info.retry_after_seconds, Some(5));
        assert_eq!(info.limit, Some(4));
    }

    /// The flat body request headers ride on: priority only when asked for.
    #[test]
    fn background_requests_carry_the_priority_header() {
        assert_eq!(priority_headers(true).get("X-CN-Priority").map(|v| v.to_str().unwrap()), Some("background"));
        assert!(priority_headers(false).is_empty());
    }

    #[test]
    fn parse_rate_limit_reads_nested_completions_429() {
        use reqwest::header::HeaderMap;
        // The REAL chat-completions 429 shape (nested envelope + usage) — the old
        // flat-only parser mislabelled all of these as generic "rate_limited".
        let body = r#"{"error":{"message":"You've used your weekly usage budget. It resets Monday, Jun 2.","type":"tokens_exceeded","code":"weekly_exhausted"},"usage":{"weekly":0}}"#;
        let info = parse_rate_limit(&HeaderMap::new(), body);
        assert_eq!(info.code, "weekly_exhausted");
        assert!(info.message.contains("weekly usage budget"));
        assert!(!info.message.starts_with('{'), "message must be friendly text, not raw JSON");
    }

    #[test]
    fn parse_rate_limit_reads_upgrade_options_and_reset_time() {
        use reqwest::header::HeaderMap;
        // Completions shape: options next to the error, reset under usage.<window>.
        let body = r#"{"error":{"message":"Weekly limit reached.","type":"tokens_exceeded","code":"weekly_exhausted"},
            "can_buy_extra":true,"next_plan":{"key":"pro","name":"Pro"},
            "usage":{"weekly":{"units_used":40,"units_limit":40,"reset_at":"2026-10-05T00:00:00Z"}}}"#;
        let info = parse_rate_limit(&HeaderMap::new(), body);
        assert!(info.can_buy_extra);
        assert_eq!(info.next_plan, Some(NextPlan { key: "pro".into(), name: "Pro".into() }));
        assert_eq!(info.reset_at.as_deref(), Some("2026-10-05T00:00:00Z"));
        let notice = InferenceError::RateLimited(info).limit_notice().unwrap();
        assert_eq!(notice.window.as_deref(), Some("weekly"));

        // Agent-endpoint shape: camelCase under `details`; Pro Max has no next plan.
        let body = r#"{"error":{"code":"USAGE_WINDOW_EXCEEDED","message":"Limit reached.",
            "details":{"reason":"session","unlockAt":"2026-10-01T18:00:00Z","canBuyExtra":false,"nextPlan":null}}}"#;
        let info = parse_rate_limit(&HeaderMap::new(), body);
        assert!(!info.can_buy_extra);
        assert_eq!(info.next_plan, None);
        assert_eq!(info.reset_at.as_deref(), Some("2026-10-01T18:00:00Z"));

        // Nothing in the body → reset time from the header.
        let mut h = HeaderMap::new();
        h.insert("x-ratelimit-reset", "1790000000".parse().unwrap());
        let info = parse_rate_limit(&h, r#"{"error":{"code":"session_exhausted"}}"#);
        assert!(info.reset_at.unwrap().starts_with("2026-"));
    }

    #[test]
    fn weekly_fallback_copy_never_hardcodes_a_reset_day() {
        let e = InferenceError::RateLimited(RateLimitInfo {
            code: "weekly_exhausted".into(),
            message: String::new(),
            retry_after_seconds: None,
            limit: None,
            remaining: None,
            reset_at_epoch: None,
            can_buy_extra: false,
            next_plan: None,
            reset_at: None,
        });
        assert!(!e.user_facing().contains("Monday"));
    }

    #[test]
    fn parse_rate_limit_falls_back_to_flat_shape() {
        use reqwest::header::HeaderMap;
        // Other endpoints still use the flat shape.
        let body = r#"{"error":"rate_limited","error_description":"Per-minute burst limit."}"#;
        let info = parse_rate_limit(&HeaderMap::new(), body);
        assert_eq!(info.code, "rate_limited");
        assert!(info.message.contains("burst"));
    }

    #[test]
    fn the_model_down_503_is_its_own_error() {
        let body = r#"{"error":{"message":"This model is temporarily unavailable. Please try again in a few minutes.","type":"model_unavailable","code":"model_unavailable"}}"#;
        let env: ServerErrorEnvelope = serde_json::from_str(body).unwrap();
        let e = classify_error_envelope(env, 503);
        assert!(matches!(e, InferenceError::ModelUnavailable { .. }), "{e:?}");
        assert_eq!(e.code().as_deref(), Some("model_unavailable"));
        assert!(e.user_facing().starts_with("This model is temporarily unavailable"));
        assert!(!crate::engine::is_transient_inference_error(&e), "no burning iterations on a dead model");
    }

    #[test]
    fn transport_empty_is_nothing_at_all_and_no_finish() {
        // The 0.1.77 log line: first_text=none finish=None completion_tokens=0.
        assert!(transport_empty_completion("", true, 0, None, 0));
        assert!(transport_empty_completion("  \n", true, 0, Some(""), 0));
        // The model finished and said nothing: a real empty turn, not transport.
        assert!(!transport_empty_completion("", true, 0, Some("stop"), 0));
        assert!(!transport_empty_completion("", true, 0, Some("length"), 0));
        // Anything the model produced makes it a model turn.
        assert!(!transport_empty_completion("", false, 0, None, 0), "reasoning only");
        assert!(!transport_empty_completion("", true, 1, None, 0), "a tool call");
        assert!(!transport_empty_completion("hi", true, 0, None, 0), "text");
        assert!(!transport_empty_completion("", true, 0, None, 12), "tokens reported");
    }

    #[test]
    fn sidechannel_transport_empty_reads_every_field() {
        use std::sync::atomic::Ordering::Relaxed;
        let side = StreamSidechannel::default();
        assert!(side.is_transport_empty(""));
        assert!(!side.is_transport_empty("answer"));
        side.reasoning.lock().unwrap().push_str("thinking");
        assert!(!side.is_transport_empty(""));
        let side = StreamSidechannel::default();
        *side.finish_reason.lock().unwrap() = Some("stop".into());
        assert!(!side.is_transport_empty(""));
        let side = StreamSidechannel::default();
        side.completion_tokens.store(3, Relaxed);
        assert!(!side.is_transport_empty(""));
        let side = StreamSidechannel::default();
        *side.preparing.lock().unwrap() = Some(ToolPreparing::default());
        assert!(!side.is_transport_empty(""), "a half-streamed tool call is output");
        // max_tokens is the caller's cap, not model output.
        let side = StreamSidechannel::default();
        side.max_tokens.store(4096, Relaxed);
        assert!(side.is_transport_empty(""));
    }

    #[test]
    fn user_facing_gives_distinct_actionable_copy_per_failure() {
        let mk = |code: &str, msg: &str| {
            InferenceError::RateLimited(RateLimitInfo {
                code: code.into(),
                message: msg.into(),
                retry_after_seconds: None,
                limit: None,
                remaining: None,
                reset_at_epoch: None,
                can_buy_extra: false,
                next_plan: None,
                reset_at: None,
            })
        };
        // Friendly server message → surfaced verbatim.
        assert!(mk("weekly_exhausted", "You've used your weekly budget. Resets Monday.")
            .user_facing()
            .contains("weekly budget"));
        // No usable message → code-specific fallback; a SESSION limit reads as
        // temporary (resets soon), distinct from a weekly one.
        let session = mk("session_exhausted", "{}").user_facing();
        assert!(session.to_lowercase().contains("resets in a few hours"), "got: {session}");
        assert!(!session.contains('{'));
        // Context overflow is its OWN thing — NOT "out of tokens / limit".
        let ctx = InferenceError::ContextLengthExceeded { message: "too long".into() }.user_facing();
        assert!(ctx.to_lowercase().contains("too long"));
        assert!(!ctx.to_lowercase().contains("limit"));
        // Server / network read as "try again", never a usage limit.
        assert!(InferenceError::ServerError { status: 500, body: "x".into() }
            .user_facing()
            .to_lowercase()
            .contains("try again"));
        assert!(InferenceError::Transport("x".into())
            .user_facing()
            .to_lowercase()
            .contains("connection"));
        // No variant ever leaks a raw Debug struct prefix.
        for e in [
            InferenceError::AuthExpired,
            mk("weekly_exhausted", ""),
            InferenceError::ServerError { status: 503, body: "{}".into() },
        ] {
            assert!(!e.user_facing().contains("complete:"));
            assert!(!e.user_facing().starts_with('{'));
        }
    }

    #[test]
    fn stream_error_frame_parses_as_envelope() {
        // The exact shape the streaming path now surfaces (status 0 =
        // mid-stream, headers already sent). Confirms the SSE error
        // frame deserializes + maps to the typed overflow error.
        let frame = r#"{"error":{"message":"context length exceeded","type":"server_error","code":"context_length_exceeded"}}"#;
        let env: ServerErrorEnvelope = serde_json::from_str(frame).expect("parse frame");
        assert!(matches!(
            classify_error_envelope(env, 0),
            InferenceError::ContextLengthExceeded { .. }
        ));
    }

    #[test]
    fn normal_content_chunk_is_not_an_error_envelope() {
        // A real content chunk must NOT parse as an error envelope (else
        // the SSE loop would misfire). `error` is a required field.
        let chunk = r#"{"choices":[{"delta":{"content":"hi"}}]}"#;
        assert!(serde_json::from_str::<ServerErrorEnvelope>(chunk).is_err());
    }

    #[test]
    fn chat_message_omits_none_fields() {
        let msg = ChatMessage::system("you are helpful");
        let serialized = serde_json::to_string(&msg).expect("serialize");
        // `tool_calls` and `tool_call_id` should NOT appear in output.
        assert!(!serialized.contains("tool_calls"));
        assert!(!serialized.contains("tool_call_id"));
    }

    #[test]
    fn chat_completion_request_omits_tools_when_none() {
        let msgs = vec![ChatMessage::user("hi")];
        let req = ChatCompletionRequest {
            extra: None,
            model: "test-model".into(),
            messages: &msgs,
            tools: None,
            tool_choice: None,
            stream: None,
            temperature: None,
            max_tokens: None,
            stream_options: None,
            reasoning_effort: None,
            chat_id: None,
            extras: None,
            background: false,
        };
        let serialized = serde_json::to_string(&req).expect("serialize");
        // CRITICAL: free-tier users must not have `tools` in their request,
        // or the server's tier gate fires 403. Verify it's omitted (not
        // serialized as `null`).
        assert!(
            !serialized.contains("tools"),
            "tools field must be omitted entirely for free-tier requests, got: {serialized}"
        );
        assert!(!serialized.contains("tool_choice"));
        assert!(!serialized.contains("stream"));
    }

    #[test]
    fn chat_completion_request_includes_tools_when_set() {
        let msgs = vec![ChatMessage::user("read foo.txt")];
        let tools = vec![Tool {
            kind: "function".into(),
            function: ToolFunction {
                name: "read_file".into(),
                description: Some("Read a file".into()),
                parameters: json!({
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"]
                }),
            },
        }];
        let req = ChatCompletionRequest {
            extra: None,
            model: "test-model".into(),
            messages: &msgs,
            tools: Some(&tools),
            tool_choice: None,
            stream: Some(false),
            temperature: None,
            max_tokens: None,
            stream_options: None,
            reasoning_effort: None,
            chat_id: None,
            extras: None,
            background: false,
        };
        let serialized = serde_json::to_string(&req).expect("serialize");
        assert!(serialized.contains("\"tools\""));
        assert!(serialized.contains("\"read_file\""));
        assert!(serialized.contains("\"stream\":false"));
    }

    #[test]
    fn parse_completion_response() {
        let body = json!({
            "id": "chatcmpl-abc123",
            "model": "cyberneurova-chat-1",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "Hi! How can I help?"
                },
                "finish_reason": "stop"
            }],
            "usage": {
                "prompt_tokens": 12,
                "completion_tokens": 8,
                "total_tokens": 20
            }
        });
        let parsed: ChatCompletionResponse =
            serde_json::from_value(body).expect("parse");
        assert_eq!(parsed.id, "chatcmpl-abc123");
        assert_eq!(parsed.choices.len(), 1);
        assert_eq!(
            parsed.choices[0].message.content.as_deref(),
            Some("Hi! How can I help?")
        );
        assert_eq!(parsed.choices[0].finish_reason.as_deref(), Some("stop"));
        assert_eq!(parsed.usage.unwrap().total_tokens, 20);
    }

    #[test]
    fn parse_completion_response_with_tool_calls() {
        let body = json!({
            "id": "chatcmpl-xyz",
            "model": "cyberneurova-code-1",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "tool_calls": [{
                        "id": "call_abc",
                        "type": "function",
                        "function": {
                            "name": "read_file",
                            "arguments": "{\"path\":\"foo.txt\"}"
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        });
        let parsed: ChatCompletionResponse =
            serde_json::from_value(body).expect("parse");
        let calls = parsed.choices[0]
            .message
            .tool_calls
            .as_ref()
            .expect("tool_calls present");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "read_file");
        assert!(calls[0].function.arguments.contains("foo.txt"));
    }

    /// A locked model surfaces the SERVER's message, verbatim, and is not retried.
    ///
    /// The picker blocks locked models, so this only fires on a race or a stale
    /// cache — but the server's message names a concrete alternative ("Use
    /// cyberneurova-qwen3.8-lite instead"), which is exactly what the user needs
    /// and what a generic "request failed" would throw away. Typed as
    /// TierInsufficient so it is surfaced as-is and never retried; retrying a tier
    /// rejection cannot succeed.
    #[test]
    fn a_locked_model_surfaces_the_servers_alternative() {
        let body = json!({
            "error": {
                "message": "cyberneurova-qwen3.8 is reserved for Pro and Pro Max plans. Use cyberneurova-qwen3.8-lite instead - same model, 120K context.",
                "type": "invalid_request_error",
                "code": "model_access_restricted"
            }
        });
        let env: ServerErrorEnvelope = serde_json::from_value(body).expect("envelope");
        let err = classify_error_envelope(env, 400);
        match &err {
            InferenceError::TierInsufficient { code, message } => {
                assert_eq!(code, "model_access_restricted");
                assert!(message.contains("qwen3.8-lite"), "the alternative was lost: {message}");
            }
            other => panic!("expected TierInsufficient, got {other:?}"),
        }
        // The user sees the server's guidance, not generic copy.
        assert!(err.user_facing().contains("qwen3.8-lite"), "user_facing dropped it");
        assert!(
            !crate::engine::is_transient_inference_error(&err),
            "a tier rejection must not be retried"
        );
    }

    #[test]
    fn tier_error_envelope_parses() {
        // Real shape from the server's API:
        //   { "error": { "type": "tier_insufficient",
        //                "code": "tools_require_premium",
        //                "message": "..." } }
        let body = json!({
            "error": {
                "type": "tier_insufficient",
                "code": "tools_require_premium",
                "message": "Tool calls and function calling are premium features. \
                            Your current plan (free) supports basic chat only. \
                            Upgrade to Premium, Pro, or Pro Max at \
                            https://cyberneurova.ai/pricing to use tools / agent mode."
            }
        });
        let parsed: ServerErrorEnvelope =
            serde_json::from_value(body).expect("parse nested envelope");
        assert_eq!(parsed.error.code.as_deref(), Some("tools_require_premium"));
        assert!(parsed
            .error
            .message
            .as_deref()
            .unwrap_or_default()
            .contains("Premium"));
    }

    #[test]
    fn streaming_403_tier_gate_is_tier_insufficient_not_bad_request() {
        // The streaming path classifies every non-429 error through
        // `classify_error_envelope`. The plan gate must come out typed (so the UI
        // shows "See plans" and the engine never retries it), not as BadRequest.
        let env: ServerErrorEnvelope = serde_json::from_value(json!({
            "error": {
                "type": "tier_insufficient",
                "code": "tools_require_premium",
                "message": "The coding agent is available on Starter and above."
            }
        }))
        .unwrap();
        let err = classify_error_envelope(env, 403);
        assert!(matches!(err, InferenceError::TierInsufficient { .. }), "{err:?}");
        assert_eq!(err.code().as_deref(), Some("tools_require_premium"));
        assert_eq!(err.user_facing(), "The coding agent is available on Starter and above.");

        // Typed by `type` alone, with no message → still gated, generic copy.
        let env: ServerErrorEnvelope =
            serde_json::from_value(json!({ "error": { "type": "tier_insufficient" } })).unwrap();
        let err = classify_error_envelope(env, 403);
        assert_eq!(err.code().as_deref(), Some("tools_require_premium"));
        assert_eq!(err.user_facing(), "This feature needs a paid plan.");
    }

    #[test]
    fn floor_char_boundary_never_slices_mid_codepoint() {
        // Multibyte scripts (each glyph 2-3 bytes) — cutting at ANY byte length
        // must return a valid &str prefix, never panic.
        let s = "编写一个游戏应用程序"; // CJK, 3 bytes each
        for n in 0..=s.len() + 3 {
            let out = floor_char_boundary(s, n);
            assert!(s.starts_with(out), "must be a real prefix");
            assert!(out.len() <= n.min(s.len()));
        }
        // A cut landing mid-char snaps DOWN to the previous boundary.
        // '编' is bytes 0..3, '写' is bytes 3..6 — byte 4 is inside '写'.
        assert_eq!(floor_char_boundary("编写", 4), "编");
        // ASCII is unaffected.
        assert_eq!(floor_char_boundary("hello world", 5), "hello");
        // Cyrillic (2 bytes each): byte 1 is inside 'П'.
        assert_eq!(floor_char_boundary("Привет", 1), "");
        assert_eq!(floor_char_boundary("Привет", 2), "П");
    }

    /// Feed a whole SSE body through the parser in one chunk and collect what it
    /// yields as visible text.
    #[cfg(test)]
    async fn drain_sse(body: &str, side: Option<StreamSidechannel>) -> String {
        use futures::StreamExt;
        let chunks: Vec<Result<bytes::Bytes, reqwest::Error>> =
            vec![Ok(bytes::Bytes::copy_from_slice(body.as_bytes()))];
        parse_sse_chat_stream(futures::stream::iter(chunks), side)
            .filter_map(|r| async move { r.ok() })
            .collect::<Vec<_>>()
            .await
            .join("")
    }

    #[tokio::test]
    async fn sse_keeps_every_data_line_in_a_coalesced_block() {
        // The SSE spec allows several `data:` lines inside ONE blank-line-delimited
        // block, and proxies coalesce frames that way. The block is drained from the
        // buffer before it's parsed, so the old "return from the middle of the block"
        // decode silently dropped every line after the first — a reply missing whole
        // words with no error anywhere.
        let body = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"one \"}}]}
",
            "data: {\"choices\":[{\"delta\":{\"content\":\"two \"}}]}
",
            "data: {\"choices\":[{\"delta\":{\"content\":\"three\"}}]}

",
            "data: [DONE]

",
        );
        assert_eq!(drain_sse(body, None).await, "one two three");
    }

    #[tokio::test]
    async fn sse_emits_content_queued_alongside_done_in_the_same_block() {
        // A server that packs the last content frame and `[DONE]` into one block
        // must not lose that final frame to the terminator.
        let body = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"last words\"}}]}
",
            "data: [DONE]

",
        );
        assert_eq!(drain_sse(body, None).await, "last words");
    }

    #[test]
    fn a_reply_that_spent_its_whole_budget_is_cut_off_whatever_the_label() {
        assert!(cut_at_output_limit(Some("length"), None, None));
        assert!(cut_at_output_limit(Some("tool_calls"), Some(400), Some(400)));
        assert!(cut_at_output_limit(Some("tool_calls"), Some(401), Some(400)));
        assert!(!cut_at_output_limit(Some("tool_calls"), Some(2555), Some(8192)));
        assert!(!cut_at_output_limit(Some("stop"), None, Some(8192)), "no usage → trust the label");
        assert!(!cut_at_output_limit(Some("tool_calls"), Some(0), Some(0)), "unknown budget is not a cut");
    }

    #[tokio::test]
    async fn sse_usage_chunk_marks_a_full_budget_tool_call_as_cut_off() {
        // The real shape: arguments stop mid-string, `finish_reason` says
        // tool_calls, then a choices-less usage chunk reports the whole budget spent.
        let side = StreamSidechannel::default();
        side.max_tokens.store(400, std::sync::atomic::Ordering::Relaxed);
        let body = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"FileWrite\",\"arguments\":\"{\\\"path\\\": \\\"a.md\\\", \\\"content\\\": \\\"# Hist\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":90,\"completion_tokens\":400,\"total_tokens\":490}}\n\n",
            "data: [DONE]\n\n",
        );
        let _ = drain_sse(body, Some(side.clone())).await;
        assert!(side.hit_length_limit(), "a reply that used all 400 tokens was cut off");

        // Same stream with budget to spare: a finished call, not a cut.
        let side = StreamSidechannel::default();
        side.max_tokens.store(8192, std::sync::atomic::Ordering::Relaxed);
        let _ = drain_sse(body, Some(side.clone())).await;
        assert!(!side.hit_length_limit());
    }

    #[tokio::test]
    async fn sse_routes_reasoning_out_of_band_not_into_the_reply() {
        let side = StreamSidechannel::default();
        let body = concat!(
            "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"The user wants X. \"}}]}

",
            "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"I should read the file.\"}}]}

",
            "data: {\"choices\":[{\"delta\":{\"content\":\"Reading it now.\"}}]}

",
            "data: [DONE]

",
        );
        let visible = drain_sse(body, Some(side.clone())).await;
        assert_eq!(visible, "Reading it now.", "only `content` is visible text");
        assert_eq!(
            side.take_reasoning().as_deref(),
            Some("The user wants X. I should read the file.")
        );
    }

    #[tokio::test]
    async fn sse_surfaces_tool_calls_structurally_and_pulses_liveness() {
        // Tool-call `arguments` stream in pieces and produce NO visible token, so
        // the caller's stall watchdog needs the liveness pulse to tell a healthy
        // long FileWrite from a dead socket.
        let side = StreamSidechannel::default();
        let body = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"FileWrite\",\"arguments\":\"{\\\"path\\\":\"}}]}}]}

",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"a.txt\\\"}\"}}]}}]}

",
            "data: [DONE]

",
        );
        let visible = drain_sse(body, Some(side.clone())).await;
        assert!(visible.is_empty(), "a tool-only turn emits no visible text");
        let calls = side.take_tool_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "FileWrite");
        assert_eq!(calls[0].function.arguments, r#"{"path":"a.txt"}"#);
        assert_eq!(calls[0].id, "c1");
        assert!(side.activity() > 0, "bytes arrived — the watchdog must see life");
    }

    /// Keepalive comments are the server waiting, not the model producing: they
    /// must not count as progress for the stall watchdog.
    #[tokio::test]
    async fn sse_keepalives_are_not_model_activity() {
        assert!(!super::carries_data(b": keepalive

"));
        assert!(super::carries_data(b": keepalive

data: {}

"));
        let side = StreamSidechannel::default();
        let body = ": keepalive

: keepalive

";
        let _ = drain_sse(body, Some(side.clone())).await;
        assert_eq!(side.activity(), 0, "only keepalives arrived");
    }

    #[tokio::test]
    async fn sse_reassembles_multibyte_split_across_chunks() {
        use futures::StreamExt;
        // The exact failure mode from the field: a CJK reply streamed to
        // non-Latin users arrived one byte at a time (worst case), so every
        // 3-byte char straddled a chunk boundary. The OLD lossy-per-chunk decode
        // mangled each split char into U+FFFD; the carry-bytes decoder must
        // reassemble the reply byte-for-byte.
        let frame = "data: {\"choices\":[{\"delta\":{\"content\":\"你好世界，こんにちは，Привет\"}}]}\n\ndata: [DONE]\n\n";
        let raw = frame.as_bytes().to_vec();
        // Feed the stream ONE BYTE per chunk — guarantees every multibyte
        // codepoint is split across a boundary.
        let chunks: Vec<Result<bytes::Bytes, reqwest::Error>> = raw
            .iter()
            .map(|b| Ok(bytes::Bytes::copy_from_slice(std::slice::from_ref(b))))
            .collect();
        let stream = futures::stream::iter(chunks);
        let out: String = parse_sse_chat_stream(stream, None)
            .filter_map(|r| async move { r.ok() })
            .collect::<Vec<_>>()
            .await
            .concat();
        assert_eq!(out, "你好世界，こんにちは，Привет");
        assert!(!out.contains('\u{FFFD}'), "no replacement chars must appear");
    }
}

#[cfg(test)]
mod preparing_target_tests {
    use super::preparing_target;

    #[test]
    fn picks_a_complete_path_and_ignores_a_partial_one() {
        assert_eq!(preparing_target(r#"{"path": "index.html", "content": "<ht"#).as_deref(), Some("index.html"));
        assert_eq!(preparing_target(r#"{"path": "inde"#), None);
        assert_eq!(preparing_target(r#"{"command":"ls -la"}"#).as_deref(), Some("ls -la"));
        assert_eq!(preparing_target(r#"{"content": "x"}"#), None);
    }

    #[test]
    fn non_latin_paths_are_char_safe() {
        let p = "документ";
        let args = format!(r#"{{"path": "{}/{}.md"}}"#, "日本語ディレクトリ".repeat(10), p);
        let got = preparing_target(&args).unwrap();
        assert!(got.chars().count() <= 80);
    }
}

#[cfg(test)]
mod wire_shape_tests {
    use super::*;

    #[test]
    fn an_assistant_tool_call_always_carries_content() {
        let msg = ChatMessage {
            role: "assistant".into(),
            content: None,
            content_parts: None,
            tool_calls: Some(vec![ToolCall {
                id: "call-1".into(),
                kind: "function".into(),
                function: ToolCallFunction {
                    name: "FileWrite".into(),
                    arguments: "{}".into(),
                },
            }]),
            reasoning_content: None,
            tool_call_id: None,
            attachments: None,
        };
        let json = serde_json::to_value(&msg).unwrap();
        assert!(json.get("content").is_some(), "missing content: {json}");
        assert!(json["content"].is_null(), "{json}");
        assert_eq!(json["tool_calls"][0]["function"]["name"], "FileWrite");
    }
}
