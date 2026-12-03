//! Abstraction over "given a list of messages, produce the model's
//! next reply." Lets the agent loop run against either the real
//! [`ChatCompletionsClient`] (production) or a scripted stub (tests).
//!
//! # Why not just take `Arc<ChatCompletionsClient>` directly?
//!
//! Two reasons:
//!
//! 1. The integration test in `agent_loop.rs` needs to drive the loop
//!    through a known sequence of model replies. Spinning up a mock
//!    HTTP server is heavier than a trait object with a fixed
//!    response script.
//! 2. When we eventually run an on-device model (Phase 6+) the same
//!    agent loop wants to drive it without a code split. Adding the
//!    trait now is cheap.
//!
//! `OauthCompleter` is the production impl. It wraps the existing
//! keyring-token + refresh-on-401 plumbing previously inline in
//! `chat/model.rs`.

use std::sync::Arc;

use crate::auth::inference::{
    ChatCompletionRequest, ChatCompletionsClient, ChatMessage, InferenceError, StreamSidechannel,
    Tool,
};

/// Obtain a fresh-enough access token for the active user, refreshing
/// proactively if it's near expiry. Routes through the shared single-flight
/// [`get_fresh_access_token_blocking`](crate::auth::get_fresh_access_token_blocking)
/// so an in-flight agent completion doesn't race the shell stores (or a
/// concurrent iteration) into a rotating-refresh-token reuse → spurious logout.
async fn fresh_access_token(expected_user: &str) -> Result<String, InferenceError> {
    let expected = expected_user.to_string();
    tokio::task::spawn_blocking(crate::auth::get_fresh_access_token_blocking)
        .await
        .map_err(|e| InferenceError::Transport(format!("refresh task join: {e}")))?
        .and_then(|(user_id, access)| {
            if user_id == expected {
                Ok(access)
            } else {
                log::warn!("[completer] signed-in account changed mid-run; refusing to continue on the new account's token");
                Err(crate::auth::TokenError::AuthExpired)
            }
        })
        .map_err(|e| match e {
            crate::auth::TokenError::AuthExpired => InferenceError::AuthExpired,
            crate::auth::TokenError::Network(s) => InferenceError::Transport(s),
        })
}

/// 401-refresh callback: coordinated force-refresh via the shared lock. If a
/// peer already rotated the token since `stale_access` was issued, reuses it
/// rather than hitting the network again. Returns the refresh client's
/// [`OAuthError`](crate::auth::types::OAuthError) so it slots
/// into [`ChatCompletionsClient::complete`]'s refresh contract.
async fn force_refresh_token(
    user_id: String,
    stale_access: String,
) -> Result<String, crate::auth::types::OAuthError> {
    use crate::auth::types::OAuthError;
    tokio::task::spawn_blocking(move || {
        crate::auth::force_refresh_after_401_blocking(&user_id, &stale_access)
    })
    .await
    .map_err(|e| OAuthError::Loopback(format!("refresh task join: {e}")))?
    .map_err(|e| match e {
        // Surface a dead refresh token as the standard OAuth `invalid_grant`
        // so any downstream classifier treats it as a re-auth signal.
        crate::auth::TokenError::AuthExpired => OAuthError::Server {
            error: "invalid_grant".into(),
            error_description: "refresh token expired or revoked".into(),
        },
        crate::auth::TokenError::Network(s) => OAuthError::Loopback(s),
    })
}

/// Structured result of a NATIVE (tools-enabled) completion: the assistant's
/// visible text, its separate reasoning tokens (GLM-5.2 returns these cleanly
/// when a `tools` array is sent), and any structured tool calls it made.
pub struct CompletionOutput {
    pub content: String,
    pub reasoning: Option<String>,
    pub tool_calls: Vec<crate::auth::inference::ToolCall>,
    /// `finish_reason == "length"`: the reply was CUT OFF at max_tokens.
    pub truncated: bool,
}

/// Anything that can produce a model reply for a given message list.
#[async_trait::async_trait]
pub trait Completer: Send + Sync {
    /// Send the full message list (system prompt + history + any
    /// synthetic tool_result turns) and return the assistant's reply
    /// text. The agent loop appends tool_use/tool_result markers and
    /// re-calls; this trait stays single-shot.
    async fn complete(&self, messages: &[ChatMessage]) -> Result<String, InferenceError>;

    /// Streaming variant — same contract as [`complete`](Completer::complete)
    /// (send the messages, return the FULL assembled reply) but invoke
    /// `on_token` once per delta as the server emits it, so an opted-in caller
    /// (the Tauri app's `run_headless(stream_tokens=true)`) can render the reply
    /// per-token instead of once per iteration.
    ///
    /// The DEFAULT impl falls back to the buffered [`complete`](Completer::complete)
    /// and fires `on_token` once with the whole reply — so any other
    /// [`Completer`] (the test stub, a future on-device model) keeps working
    /// unchanged without implementing streaming. Production [`OauthCompleter`]
    /// overrides this to drive the real SSE stream.
    ///
    /// `on_token` is `&mut dyn FnMut` so the caller can mutate state (append to
    /// a buffer / emit an event) per delta; it's `Send` so the future stays
    /// `Send` across the `.await` points the engine drives it under.
    async fn complete_streaming(
        &self,
        messages: &[ChatMessage],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
    ) -> Result<String, InferenceError> {
        let reply = self.complete(messages).await?;
        on_token(reply.as_str());
        Ok(reply)
    }

    /// NATIVE function-calling completion: send a real `tools` array so the
    /// backend engages grammar-constrained tool-call decoding (the fix for
    /// glm5.2's inconsistent `<tool_use>` formats) and returns structured
    /// `tool_calls` + separate `reasoning_content`. Non-streaming (the server's
    /// `wantsTools` path is non-streaming anyway).
    ///
    /// The DEFAULT impl ignores `tools` and just wraps [`complete`] as text —
    /// so the test stub / any non-OAuth completer keeps working and the caller
    /// transparently falls back to prompt-markup parsing. Production
    /// [`OauthCompleter`] overrides this to actually send the tools.
    async fn complete_native(
        &self,
        messages: &[ChatMessage],
        _tools: &[crate::auth::inference::Tool],
    ) -> Result<CompletionOutput, InferenceError> {
        let content = self.complete(messages).await?;
        Ok(CompletionOutput {
            content,
            reasoning: None,
            tool_calls: Vec::new(),
            truncated: false,
        })
    }

    /// STREAMING native completion: send the `tools` array (grammar-constrained
    /// decoding — the glm5.2 reliability fix) AND stream tokens, so the reply
    /// renders progressively instead of "dumping" all at once when the run
    /// finishes. Returns the FULL assembled text (visible prose PLUS any
    /// synthesized `<tool_use>` markers the SSE parser flushes from streamed
    /// `delta.tool_calls`); the engine extracts tool calls from those markers via
    /// its existing `parse_tool_uses` fallback (the args are already valid JSON
    /// because they came through the grammar). `on_token` fires per visible
    /// content delta only — the tool-call marker flush is buffered, never shown.
    ///
    /// DEFAULT impl ignores `tools` and delegates to the plain
    /// [`complete_streaming`](Completer::complete_streaming), so the test stub and
    /// any non-OAuth completer keep working.
    async fn complete_streaming_tools(
        &self,
        messages: &[ChatMessage],
        _tools: &[crate::auth::inference::Tool],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
        _side: crate::auth::inference::StreamSidechannel,
    ) -> Result<String, InferenceError> {
        self.complete_streaming(messages, on_token).await
    }

    /// Make the NEXT tool-carrying request require a tool call
    /// (`tool_choice: "required"`), once; the request after it is `auto` again.
    ///
    /// The engine's lever for a model stuck ANNOUNCING an action without emitting
    /// it: text nudges failed six times running live (GLM-5.3: "reading the tail
    /// of chats.rs now" ×6 → the run ended with 20 of 27 files unreviewed), while
    /// the backend ENFORCES `required` (`live_tool_choice_required_is_honoured`).
    /// Default: no-op (test stubs and non-native completers).
    fn require_tool_next(&self) {}
}

/// `tool_choice` for a request: none without tools; otherwise `auto`, or
/// `required` exactly once after [`Completer::require_tool_next`] (the flag is
/// consumed here).
fn next_tool_choice(force: &std::sync::atomic::AtomicBool, has_tools: bool) -> Option<serde_json::Value> {
    if !has_tools {
        return None;
    }
    let required = force.swap(false, std::sync::atomic::Ordering::SeqCst);
    Some(serde_json::json!(if required { "required" } else { "auto" }))
}

#[cfg(test)]
mod tool_choice_tests {
    use super::next_tool_choice;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn required_is_one_shot_and_never_without_tools() {
        let f = AtomicBool::new(false);
        assert_eq!(next_tool_choice(&f, true), Some(serde_json::json!("auto")));
        f.store(true, Ordering::SeqCst);
        // No tools this turn (a forced prose reply): no tool_choice at all, and the
        // pending flag survives for the next tool-carrying request.
        assert_eq!(next_tool_choice(&f, false), None);
        assert_eq!(next_tool_choice(&f, true), Some(serde_json::json!("required")));
        assert_eq!(next_tool_choice(&f, true), Some(serde_json::json!("auto")), "one-shot");
    }
}

/// Production [`Completer`]: drives `POST /api/oauth/v1/chat/completions`
/// with keyring-backed tokens + refresh-on-401.
///
/// One instance lives for the duration of a single `send_user_message`
/// call. Reading the active user id once at construction is safe — the
/// user can't switch accounts mid-request because the chat UI is
/// blocked on `AwaitingResponse` status.
///
/// # `extras` configuration
///
/// Per `DESKTOP_API_STRUCTURE.md` § 7, the server has built-in:
/// - **Memory injection** (`extras.memory_enabled`) — server pulls
///   top-K relevant user memories from PG + prepends as a system
///   message. Free tier disabled by default; we opt in everywhere
///   the user has the right tier (server-side enforcement).
/// - **Smart search routing** (`extras.search_enabled: "auto"`) —
///   server runs intent classifier + may fan out 3 sub-questions
///   for research-intent prompts, injecting top-20 SearXNG results.
///   This is what the desktop's previous client-side agent loop
///   tried to do; the server's version is faster (1 roundtrip vs N)
///   and avoids the prompt-injection attack surface of our
///   `<tool_use>` text-marker protocol.
///
/// `chat_id` is threaded through so the server can attach the
/// completion to the right chat history; if `None`, the server
/// creates a new chat and returns the id in the final chunk
/// (we'd capture it via the streaming refactor; not yet wired).
pub struct OauthCompleter {
    client: Arc<ChatCompletionsClient>,
    model: String,
    user_id: String,
    /// Existing cloud chat id. `None` for brand-new chats — the
    /// server creates one and returns `chat_id` in the response.
    chat_id: Option<String>,
    /// `low` | `medium` | `high` | `xhigh`, or `None` to omit the field.
    ///
    /// Set from `CN_REASONING_EFFORT` so #20 can be MEASURED without a rebuild:
    /// deliberation and prose share one channel on this deployment, so lowering
    /// effort is the plausible way to shift the balance toward user-facing text.
    /// It is unproven (see the field on `ChatCompletionRequest`), which is why it
    /// is env-driven and off by default rather than a shipped behaviour change.
    reasoning_effort: Option<String>,
    /// One-shot: the next tool-carrying request sends `tool_choice: "required"`
    /// (see [`Completer::require_tool_next`]).
    force_tool: std::sync::atomic::AtomicBool,
    /// Send its requests as background work (see `background`).
    background: bool,
}

/// Read the requested reasoning effort once. Invalid values are ignored rather
/// than sent — the backend 400s on an unknown value, and a typo in an env var
/// should not break every request.
fn reasoning_effort_from_env() -> Option<String> {
    let v = std::env::var("CN_REASONING_EFFORT").ok()?;
    let v = v.trim().to_ascii_lowercase();
    matches!(v.as_str(), "low" | "medium" | "high" | "xhigh").then_some(v)
}

impl OauthCompleter {
    /// The output budget sent as `max_tokens`. Prefer the server's per-model
    /// `max_output_tokens` (the real generation cap), else ~1/4 of the window
    /// clamped to [1024, 8192] (see the note on the buffered path).
    fn max_output_tokens(&self) -> u32 {
        crate::models::max_output_tokens_for(&self.model)
            .unwrap_or_else(|| (crate::models::context_tokens_for(&self.model) / 4).clamp(1024, 8192))
            as u32
    }

    /// Build from the keyring's active user. Returns `AuthExpired` if
    /// there's no signed-in user (caller should surface a re-auth toast).
    pub fn from_keyring(
        client: Arc<ChatCompletionsClient>,
        model: String,
    ) -> Result<Self, InferenceError> {
        Self::from_keyring_with_chat_id(client, model, None)
    }

    /// Build from the keyring's active user, attaching the completion
    /// to an existing cloud chat id. Use this when continuing a chat
    /// that's already been synced to the cloud; the server appends
    /// the assistant turn to that chat's history server-side.
    pub fn from_keyring_with_chat_id(
        client: Arc<ChatCompletionsClient>,
        model: String,
        chat_id: Option<String>,
    ) -> Result<Self, InferenceError> {
        use crate::auth::storage;
        let user_id = storage::current_user_id()
            .map_err(|e| InferenceError::Transport(format!("keyring active user: {e:?}")))?
            .ok_or(InferenceError::AuthExpired)?;
        Ok(Self {
            client,
            model,
            user_id,
            chat_id,
            reasoning_effort: reasoning_effort_from_env(),
            force_tool: std::sync::atomic::AtomicBool::new(false),
            background: false,
        })
    }

    /// Mark every request from this completer as background work (sub-agents,
    /// bots, scheduled runs): see `ChatCompletionRequest::background`.
    pub fn background(mut self, on: bool) -> Self {
        self.background = on;
        self
    }
}

#[async_trait::async_trait]
impl Completer for OauthCompleter {
    fn require_tool_next(&self) {
        self.force_tool.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    async fn complete(&self, messages: &[ChatMessage]) -> Result<String, InferenceError> {
        use crate::auth::inference::ChatCompletionExtras;

        // Single-flight, proactively-refreshed token (shared lock + keyring
        // re-read) so iteration N's refresh is picked up by N+1 and we never
        // race the shell stores into a rotating-token reuse.
        let access = fresh_access_token(&self.user_id).await?;

        let request = ChatCompletionRequest {
            extra: None,
            reasoning_effort: self.reasoning_effort.as_deref(),
            background: self.background,
            model: self.model.clone(),
            messages,
            tools: None,
            tool_choice: None,
            stream: Some(false),
            temperature: None,
            // The agent emits whole files INLINE inside a `<tool_use>` FileWrite
            // call, so the completion must be large enough to finish that JSON.
            // With `None` the server applied a small default cap that truncated
            // any non-trivial file mid-JSON → the tool call never closed →
            // unparseable → the file silently never written (this is why simple
            // codegen passed but a full todo.py failed).
            //
            // Output budget: prefer the server's per-model `max_output_tokens`
            // (authoritative — the real generation cap), else scale with the
            // model's window. The fallback: ~1/4 of the window clamped to
            // [1024, 8192] — a large model (qwen 200K) gets the full 8192 for a
            // real file, while a small model (tiny 12K) doesn't reserve 2/3 of
            // its window for output. The prompt-side compaction/ceiling backstop
            // keeps the total within the window either way.
            max_tokens: Some(self.max_output_tokens()),
            stream_options: None,
            chat_id: self.chat_id.clone(),
            // Memory injection is DISABLED for now. The engine pulls
            // top-K relevant memories from the user's pool and silently
            // prepends them as a system message before the model sees
            // the prompt (per OAUTH.md / CHAT_APP_STRUCTURE.md §8).
            // Until the engine extractor refactor lands per-section
            // pools (today everything pools into `memories_chat`
            // regardless of which chat extracted it), turning this on
            // causes cross-section context leaks: a fresh Chat-tab
            // chat starts replying about the user's Code-tab Rust
            // project because the engine pulled a code-chat memory
            // and dropped it into the new chat's prompt. Off until
            // per-section memory is honored end-to-end.
            //
            // search_enabled stays on — it routes web search through
            // the server's SearXNG without leaking per-chat context.
            extras: Some(ChatCompletionExtras {
                memory_enabled: Some(false),
                search_enabled: Some("auto".into()),
                file_ids: Vec::new(),
            }),
        };

        let user_id_for_refresh = self.user_id.clone();
        let stale_access = access.clone();
        let response = self
            .client
            .complete(&access, request, move || {
                force_refresh_token(user_id_for_refresh, stale_access)
            })
            .await?;

        Ok(response
            .choices
            .first()
            .and_then(|c| c.message.content.clone())
            .unwrap_or_default())
    }

    async fn complete_native(
        &self,
        messages: &[ChatMessage],
        tools: &[crate::auth::inference::Tool],
    ) -> Result<CompletionOutput, InferenceError> {
        use crate::auth::inference::ChatCompletionExtras;
        let access = fresh_access_token(&self.user_id).await?;
        let max_tokens = self.max_output_tokens();
        let request = ChatCompletionRequest {
            extra: None,
            reasoning_effort: self.reasoning_effort.as_deref(),
            background: self.background,
            model: self.model.clone(),
            messages,
            // Sending a non-empty `tools` array is the whole point — it engages
            // llama.cpp grammar-constrained tool-call decoding for glm5.2. An
            // EMPTY slice is a deliberate signal from the engine: "no tools this
            // turn" (used to force a prose-only reply after an urgent stop). Send
            // `None`/`None` then — some servers reject `tool_choice` with an empty
            // tools array.
            tools: if tools.is_empty() { None } else { Some(tools) },
            tool_choice: next_tool_choice(&self.force_tool, !tools.is_empty()),
            stream: Some(false),
            temperature: None,
            max_tokens: Some(max_tokens),
            stream_options: None,
            chat_id: self.chat_id.clone(),
            extras: Some(ChatCompletionExtras {
                memory_enabled: Some(false),
                search_enabled: Some("auto".into()),
                file_ids: Vec::new(),
            }),
        };
        let user_id_for_refresh = self.user_id.clone();
        let stale_access = access.clone();
        let response = self
            .client
            .complete(&access, request, move || {
                force_refresh_token(user_id_for_refresh, stale_access)
            })
            .await?;
        let used = response.usage.as_ref().map(|u| u.completion_tokens);
        Ok(match response.choices.into_iter().next() {
            Some(c) => CompletionOutput {
                truncated: crate::auth::inference::cut_at_output_limit(
                    c.finish_reason.as_deref(),
                    used,
                    Some(max_tokens),
                ),
                content: c.message.content.unwrap_or_default(),
                reasoning: c.message.reasoning_content,
                tool_calls: c.message.tool_calls.unwrap_or_default(),
            },
            None => CompletionOutput {
                content: String::new(),
                reasoning: None,
                tool_calls: Vec::new(),
                truncated: false,
            },
        })
    }

    /// SSE-backed streaming completion. Reuses the existing
    /// [`OauthCompleter::complete_stream`] (which drives
    /// `ChatCompletionsClient::complete_stream` → `parse_sse_chat_stream`) —
    /// NO new HTTP/SSE client. Each `Ok(delta)` the stream yields is appended
    /// to the running reply AND handed to `on_token`; the assembled reply is
    /// returned so the engine's downstream logic (tool-call parsing, history,
    /// the final `AssistantReply`) is identical to the buffered path.
    async fn complete_streaming(
        &self,
        messages: &[ChatMessage],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
    ) -> Result<String, InferenceError> {
        use futures::StreamExt;

        let mut stream = self.complete_stream(messages).await?;
        let mut full = String::new();
        while let Some(item) = stream.next().await {
            let delta = item?;
            if delta.is_empty() {
                // `parse_sse_chat_stream` emits an empty `Ok("")` on `[DONE]`
                // when there's nothing to flush — skip it so we don't fire a
                // no-op token callback.
                continue;
            }
            full.push_str(&delta);
            on_token(delta.as_str());
        }
        Ok(full)
    }

    /// STREAMING + tools. Same SSE machinery as [`complete_streaming`], but the
    /// underlying request carries the `tools` array so glm5.2 gets
    /// grammar-constrained tool-call decoding. `parse_sse_chat_stream` already
    /// accumulates streamed `delta.tool_calls` and, at `[DONE]`, flushes them as a
    /// single synthetic `<tool_use>{…}</tool_use>` delta — we buffer THAT (so the
    /// UI never sees raw markers) while streaming the visible prose deltas live.
    async fn complete_streaming_tools(
        &self,
        messages: &[ChatMessage],
        tools: &[crate::auth::inference::Tool],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
        side: crate::auth::inference::StreamSidechannel,
    ) -> Result<String, InferenceError> {
        use futures::StreamExt;

        // Tool calls and reasoning both arrive OUT OF BAND via `side` (filled by the
        // SSE parser) — no `<tool_use>` marker round-trip, and no chain-of-thought
        // concatenated into the reply. The stream yields ONLY the model's visible
        // `content`, streamed live token-by-token.
        let mut stream = self
            .complete_stream_with_tools(messages, tools, side)
            .await?;
        let mut full = String::new();
        while let Some(item) = stream.next().await {
            let delta = item?;
            if delta.is_empty() {
                continue;
            }
            full.push_str(&delta);
            on_token(delta.as_str());
        }
        Ok(full)
    }
}

impl OauthCompleter {
    /// Slice 49 — streaming variant. Same wire as `complete()` but
    /// returns a boxed Stream of token deltas. Caller is responsible
    /// for accumulating deltas into a final reply.
    ///
    /// Token freshness + 401 refresh follows the same model as
    /// `complete()`: tokens read per-call, refresh closure invokes
    /// `refresh_if_expiring` from a blocking task.
    pub async fn complete_stream(
        &self,
        messages: &[ChatMessage],
    ) -> Result<
        std::pin::Pin<
            Box<dyn futures::Stream<Item = Result<String, InferenceError>> + Send>,
        >,
        InferenceError,
    > {
        use crate::auth::inference::ChatCompletionExtras;

        // Single-flight, proactively-refreshed token (see `complete`).
        let access = fresh_access_token(&self.user_id).await?;

        let request = ChatCompletionRequest {
            extra: None,
            reasoning_effort: self.reasoning_effort.as_deref(),
            background: self.background,
            model: self.model.clone(),
            messages,
            tools: None,
            tool_choice: None,
            stream: Some(true),
            temperature: None,
            // Same output budget as the non-streaming path — WITHOUT this the
            // server applies a small default cap that truncates a long reply
            // mid-JSON, so a big FileWrite/FileEdit tool call never closes and the
            // file is silently never written. The streaming path is the DEFAULT
            // desktop path, so it must carry the budget too.
            max_tokens: Some(self.max_output_tokens()),
            stream_options: None,
            chat_id: self.chat_id.clone(),
            // See the corresponding comment on the non-streaming path
            // above. memory_enabled OFF until per-section memory pools
            // are honored end-to-end on the server.
            extras: Some(ChatCompletionExtras {
                memory_enabled: Some(false),
                search_enabled: Some("auto".into()),
                file_ids: Vec::new(),
            }),
        };

        let user_id_for_refresh = self.user_id.clone();
        let stale_access = access.clone();
        // No tools on this path → no side-channel (no tool calls, no reasoning).
        self.client
            .complete_stream(&access, request, move || {
                force_refresh_token(user_id_for_refresh, stale_access)
            }, None)
            .await
    }

    /// Streaming request WITH a `tools` array. Identical wire to
    /// [`complete_stream`](OauthCompleter::complete_stream) except `tools` /
    /// `tool_choice` are populated, so llama.cpp engages grammar-constrained
    /// tool-call decoding. Backs [`complete_streaming_tools`].
    pub async fn complete_stream_with_tools(
        &self,
        messages: &[ChatMessage],
        tools: &[crate::auth::inference::Tool],
        // Structured tool calls + the model's separate reasoning stream out through
        // here rather than inside the reply text. Filled by the SSE parser.
        side: crate::auth::inference::StreamSidechannel,
    ) -> Result<
        std::pin::Pin<
            Box<dyn futures::Stream<Item = Result<String, InferenceError>> + Send>,
        >,
        InferenceError,
    > {
        use crate::auth::inference::ChatCompletionExtras;

        let access = fresh_access_token(&self.user_id).await?;
        let max_tokens = self.max_output_tokens();
        // Lets the side channel tell a reply that used its WHOLE budget (cut off,
        // whatever `finish_reason` says) from one that finished on its own.
        side.max_tokens.store(max_tokens, std::sync::atomic::Ordering::Relaxed);

        let request = ChatCompletionRequest {
            extra: None,
            reasoning_effort: self.reasoning_effort.as_deref(),
            background: self.background,
            model: self.model.clone(),
            messages,
            // Empty slice ⇒ no tools this turn (engine forces a prose-only turn,
            // e.g. after an urgent stop); `tool_choice` must go too.
            tools: if tools.is_empty() { None } else { Some(tools) },
            tool_choice: next_tool_choice(&self.force_tool, !tools.is_empty()),
            stream: Some(true),
            temperature: None,
            max_tokens: Some(max_tokens),
            stream_options: Some(crate::auth::inference::StreamOptions { include_usage: true }),
            chat_id: self.chat_id.clone(),
            extras: Some(ChatCompletionExtras {
                memory_enabled: Some(false),
                search_enabled: Some("auto".into()),
                file_ids: Vec::new(),
            }),
        };

        let user_id_for_refresh = self.user_id.clone();
        let stale_access = access.clone();
        self.client
            .complete_stream(&access, request, move || {
                force_refresh_token(user_id_for_refresh, stale_access)
            }, Some(side))
            .await
    }
}

/// A completer backed by a static service API key (Bearer token) instead of the
/// user's keyring. This is the web/cloud/CLI path: no refresh dance, because a
/// service key does not rotate. 401 means the key is invalid.
pub struct ApiKeyCompleter {
    client: Arc<ChatCompletionsClient>,
    model: String,
    api_key: String,
    force_tool: std::sync::atomic::AtomicBool,
    max_tokens_override: Option<u32>,
}

impl ApiKeyCompleter {
    pub fn new(client: Arc<ChatCompletionsClient>, model: String, api_key: String) -> Self {
        Self {
            client,
            model,
            api_key,
            force_tool: std::sync::atomic::AtomicBool::new(false),
            max_tokens_override: None,
        }
    }

    /// Cap generation per call (cost control for tests or tight budgets).
    pub fn with_max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens_override = Some(max_tokens);
        self
    }

    fn max_tokens(&self) -> u32 {
        self.max_tokens_override.unwrap_or_else(|| {
            crate::models::max_output_tokens_for(&self.model)
                .unwrap_or_else(|| {
                    (crate::models::context_tokens_for(&self.model) / 4).clamp(1024, 8192)
                }) as u32
        })
    }

    fn build_request<'a>(
        &'a self,
        messages: &'a [ChatMessage],
        tools: Option<&'a [Tool]>,
    ) -> ChatCompletionRequest<'a> {
        let force = self
            .force_tool
            .swap(false, std::sync::atomic::Ordering::SeqCst);
        let tool_choice = tools
            .filter(|t| !t.is_empty())
            .map(|_| serde_json::json!(if force { "required" } else { "auto" }));
        ChatCompletionRequest {
            extra: None,
            model: self.model.clone(),
            messages,
            tools: tools.filter(|t| !t.is_empty()),
            tool_choice,
            stream: Some(false),
            temperature: None,
            max_tokens: Some(self.max_tokens()),
            stream_options: None,
            chat_id: None,
            reasoning_effort: None,
            background: false,
            extras: None,
        }
    }

    async fn no_refresh() -> Result<String, crate::auth::types::OAuthError> {
        Err(crate::auth::types::OAuthError::Server {
            error: "invalid_api_key".into(),
            error_description: "service API key is invalid or revoked".into(),
        })
    }
}

#[async_trait::async_trait]
impl Completer for ApiKeyCompleter {
    fn require_tool_next(&self) {
        self.force_tool
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    async fn complete(&self, messages: &[ChatMessage]) -> Result<String, InferenceError> {
        let req = self.build_request(messages, None);
        let resp = self
            .client
            .complete(&self.api_key, req, Self::no_refresh)
            .await?;
        Ok(resp
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .unwrap_or_default())
    }

    async fn complete_streaming(
        &self,
        messages: &[ChatMessage],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
    ) -> Result<String, InferenceError> {
        use futures_util::StreamExt;
        let mut req = self.build_request(messages, None);
        req.stream = Some(true);
        let stream = self
            .client
            .complete_stream(&self.api_key, req, Self::no_refresh, None)
            .await?;
        let mut full = String::new();
        tokio::pin!(stream);
        while let Some(chunk) = stream.next().await {
            let token = chunk?;
            on_token(&token);
            full.push_str(&token);
        }
        Ok(full)
    }

    async fn complete_native(
        &self,
        messages: &[ChatMessage],
        tools: &[Tool],
    ) -> Result<CompletionOutput, InferenceError> {
        let req = self.build_request(messages, Some(tools));
        let resp = self
            .client
            .complete(&self.api_key, req, Self::no_refresh)
            .await?;
        let first = resp.choices.into_iter().next();
        let truncated =
            first.as_ref().and_then(|c| c.finish_reason.as_deref()) == Some("length");
        let content = first
            .as_ref()
            .and_then(|c| c.message.content.clone())
            .unwrap_or_default();
        let tool_calls = first.and_then(|c| c.message.tool_calls).unwrap_or_default();
        Ok(CompletionOutput {
            content,
            reasoning: None,
            tool_calls,
            truncated,
        })
    }

    async fn complete_streaming_tools(
        &self,
        messages: &[ChatMessage],
        tools: &[Tool],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
        side: StreamSidechannel,
    ) -> Result<String, InferenceError> {
        use futures_util::StreamExt;
        let mut req = self.build_request(messages, Some(tools));
        req.stream = Some(true);
        let stream = self
            .client
            .complete_stream(&self.api_key, req, Self::no_refresh, Some(side))
            .await?;
        let mut full = String::new();
        tokio::pin!(stream);
        while let Some(chunk) = stream.next().await {
            let token = chunk?;
            on_token(&token);
            full.push_str(&token);
        }
        Ok(full)
    }
}
