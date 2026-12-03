//! Claude through Anthropic's native Messages API.
//!
//! The engine keeps its history in the OpenAI shape ([`ChatMessage`]), so this
//! adapter translates on the way out and back:
//! - leading `system` turns become the `system` field; a later one becomes a
//!   note in the user turn (the Messages API has no mid-conversation system);
//! - an assistant turn's `tool_calls` become `tool_use` blocks, and `tool`
//!   turns become `tool_result` blocks in the following user turn;
//! - consecutive turns of one role are merged (the API needs them to
//!   alternate), and a `tool_use` left without a result, or a result without
//!   its `tool_use` (after compaction, say), is repaired instead of being sent
//!   as a request the API refuses.
//!
//! Prompt caching marks the system prompt, the tool list and the newest turn,
//! so each step of a run re-reads the long shared prefix from the cache instead
//! of paying for it again (pitfall #11: the prompt and schemas are sent on every
//! iteration).
//!
//! Extended thinking is not turned on: its signed thinking blocks would have to
//! be carried back on every later turn, which [`ChatMessage`] has no field for.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{json, Value};

use crate::auth::inference::{
    classify_error_envelope, parse_rate_limit, preparing_target, ChatMessage, ContentPart, InferenceError,
    ServerErrorEnvelope, StreamSidechannel, Tool, ToolCall, ToolCallFunction, ToolPreparing,
};
use crate::tools::completer::{CompletionOutput, Completer};

const API_VERSION: &str = "2023-06-01";

/// Add Anthropic's authentication and version headers to a request.
pub(super) fn with_auth(req: reqwest::RequestBuilder, api_key: &str) -> reqwest::RequestBuilder {
    req.header("x-api-key", api_key).header("anthropic-version", API_VERSION)
}

/// A [`Completer`] for one Claude model.
pub struct AnthropicCompleter {
    http: reqwest::Client,
    url: String,
    /// The model key (`anthropic:claude-…`).
    key: String,
    model: String,
    api_key: String,
    max_tokens: u32,
    force_tool: AtomicBool,
}

impl AnthropicCompleter {
    pub(super) fn new(
        base: String,
        headers: reqwest::header::HeaderMap,
        key: String,
        model: &str,
        api_key: String,
    ) -> Result<Self, reqwest::Error> {
        // An idle read timeout, never a total deadline: a long reply streams for
        // minutes (see `ChatCompletionsClient::new`).
        let http = reqwest::Client::builder()
            .user_agent(crate::api::user_agent())
            .connect_timeout(Duration::from_secs(30))
            .read_timeout(Duration::from_secs(300))
            .default_headers(headers)
            .build()?;
        let max_tokens = crate::models::max_output_tokens_for(&key).unwrap_or(8_192) as u32;
        Ok(Self {
            http,
            url: format!("{base}/messages"),
            key,
            model: model.to_string(),
            api_key: api_key.trim().to_string(),
            max_tokens,
            force_tool: AtomicBool::new(false),
        })
    }

    /// The model key this completer serves.
    pub fn key(&self) -> &str {
        &self.key
    }

    fn body(&self, messages: &[ChatMessage], tools: &[Tool], stream: bool) -> Value {
        let (system, turns) = to_anthropic(messages);
        let mut body = json!({
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": turns,
            "stream": stream,
        });
        if !system.trim().is_empty() {
            body["system"] = json!([{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}]);
        }
        if !tools.is_empty() {
            let mut list: Vec<Value> = tools.iter().map(tool_to_anthropic).collect();
            if let Some(last) = list.last_mut() {
                last["cache_control"] = json!({"type": "ephemeral"});
            }
            body["tools"] = Value::Array(list);
            let forced = self.force_tool.swap(false, Ordering::SeqCst);
            body["tool_choice"] = json!({"type": if forced { "any" } else { "auto" }});
        }
        body
    }

    /// POST the body; retry an overloaded or briefly failing server.
    async fn send(&self, body: &Value) -> Result<reqwest::Response, InferenceError> {
        let mut attempt = 0u32;
        loop {
            let resp = with_auth(self.http.post(&self.url), &self.api_key).json(body).send().await?;
            let status = resp.status().as_u16();
            if (200..300).contains(&status) {
                return Ok(resp);
            }
            if matches!(status, 500 | 502 | 503 | 504 | 529) && attempt < 3 {
                attempt += 1;
                let backoff = Duration::from_millis(500u64 * (1 << attempt));
                log::warn!("[providers:anthropic] HTTP {status}; retrying in {backoff:?} (attempt {attempt}/3)");
                tokio::time::sleep(backoff).await;
                continue;
            }
            let headers = resp.headers().clone();
            let text = resp.text().await.unwrap_or_default();
            return Err(http_error(status, &headers, &text));
        }
    }

    async fn stream_into(
        &self,
        messages: &[ChatMessage],
        tools: &[Tool],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
        side: Option<&StreamSidechannel>,
    ) -> Result<String, InferenceError> {
        use futures::StreamExt;
        let body = self.body(messages, tools, true);
        let resp = self.send(&body).await?;
        let mut bytes = resp.bytes_stream();
        let mut parser = SseParser::default();
        let mut state = StreamState::default();
        let mut text = String::new();
        while let Some(chunk) = bytes.next().await {
            let chunk = chunk?;
            if let Some(side) = side {
                side.activity.fetch_add(1, Ordering::Relaxed);
            }
            for data in parser.push(&chunk) {
                let event: Value = match serde_json::from_str(&data) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if let Some(t) = state.apply(&event, side)? {
                    on_token(&t);
                    text.push_str(&t);
                }
            }
            if state.done {
                break;
            }
        }
        if !state.done && text.is_empty() && state.blocks.is_empty() {
            return Err(InferenceError::Transport("the reply stream ended before any content".into()));
        }
        if let Some(side) = side {
            let calls = state.tool_calls(tools);
            if let Ok(mut g) = side.tool_calls.lock() {
                g.extend(calls);
            }
            if let Ok(mut g) = side.reasoning.lock() {
                g.push_str(&state.thinking);
            }
            if let Ok(mut g) = side.finish_reason.lock() {
                *g = state.stop_reason.as_deref().map(finish_reason);
            }
            side.completion_tokens.store(state.output_tokens, Ordering::Relaxed);
            if let Ok(mut g) = side.preparing.lock() {
                *g = None;
            }
        }
        Ok(text)
    }
}

#[async_trait::async_trait]
impl Completer for AnthropicCompleter {
    fn require_tool_next(&self) {
        self.force_tool.store(true, Ordering::SeqCst);
    }

    async fn complete(&self, messages: &[ChatMessage]) -> Result<String, InferenceError> {
        Ok(self.complete_native(messages, &[]).await?.content)
    }

    async fn complete_native(&self, messages: &[ChatMessage], tools: &[Tool]) -> Result<CompletionOutput, InferenceError> {
        let body = self.body(messages, tools, false);
        let resp = self.send(&body).await?;
        let v: Value = resp.json().await?;
        let mut content = String::new();
        let mut reasoning = String::new();
        let mut calls = Vec::new();
        for block in v.get("content").and_then(|c| c.as_array()).into_iter().flatten() {
            match block.get("type").and_then(|t| t.as_str()) {
                Some("text") => content.push_str(block.get("text").and_then(|t| t.as_str()).unwrap_or("")),
                Some("thinking") => reasoning.push_str(block.get("thinking").and_then(|t| t.as_str()).unwrap_or("")),
                Some("tool_use") => calls.push(ToolCall {
                    id: block.get("id").and_then(|s| s.as_str()).unwrap_or_default().to_string(),
                    kind: "function".into(),
                    function: ToolCallFunction {
                        name: original_name(block.get("name").and_then(|s| s.as_str()).unwrap_or_default(), tools),
                        arguments: block.get("input").map_or_else(|| "{}".to_string(), |i| i.to_string()),
                    },
                }),
                _ => {}
            }
        }
        Ok(CompletionOutput {
            content,
            reasoning: (!reasoning.trim().is_empty()).then_some(reasoning),
            tool_calls: calls,
            truncated: v.get("stop_reason").and_then(|s| s.as_str()) == Some("max_tokens"),
        })
    }

    async fn complete_streaming(
        &self,
        messages: &[ChatMessage],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
    ) -> Result<String, InferenceError> {
        self.stream_into(messages, &[], on_token, None).await
    }

    async fn complete_streaming_tools(
        &self,
        messages: &[ChatMessage],
        tools: &[Tool],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
        side: StreamSidechannel,
    ) -> Result<String, InferenceError> {
        side.max_tokens.store(self.max_tokens, Ordering::Relaxed);
        self.stream_into(messages, tools, on_token, Some(&side)).await
    }
}

/// An HTTP error from the Messages API as a typed error.
fn http_error(status: u16, headers: &reqwest::header::HeaderMap, body: &str) -> InferenceError {
    match status {
        401 => InferenceError::KeyRejected,
        429 => InferenceError::RateLimited(parse_rate_limit(headers, body)),
        413 => InferenceError::ContextLengthExceeded { message: "The request is too large for the model.".into() },
        _ => match serde_json::from_str::<ServerErrorEnvelope>(body) {
            Ok(env) => classify_error_envelope(env, status),
            Err(_) if status >= 500 => InferenceError::ServerError { status, body: body.chars().take(300).collect() },
            Err(_) => InferenceError::BadRequest { status, body: body.chars().take(300).collect() },
        },
    }
}

/// Anthropic's stop reason as the engine's OpenAI-style `finish_reason`.
fn finish_reason(stop: &str) -> String {
    match stop {
        "max_tokens" => "length",
        "tool_use" => "tool_calls",
        "end_turn" | "stop_sequence" => "stop",
        other => other,
    }
    .to_string()
}

// ---------------------------------------------------------------------------
// Request translation
// ---------------------------------------------------------------------------

/// A tool name the API accepts (`^[a-zA-Z0-9_-]{1,64}$`).
fn wire_name(name: &str) -> String {
    let mut s: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).collect();
    if s.is_empty() {
        s.push('_');
    }
    s.chars().take(64).collect()
}

/// Map a name the model used back to the engine's tool name.
fn original_name(wire: &str, tools: &[Tool]) -> String {
    tools
        .iter()
        .find(|t| t.function.name == wire)
        .or_else(|| tools.iter().find(|t| wire_name(&t.function.name) == wire))
        .map_or_else(|| wire.to_string(), |t| t.function.name.clone())
}

/// A tool-call id the API accepts (`^[a-zA-Z0-9_-]+$`), used identically for a
/// `tool_use` and its `tool_result` so they still pair up.
fn wire_id(id: &str) -> String {
    let s: String = id.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).collect();
    if s.is_empty() { "call".into() } else { s }
}

fn tool_to_anthropic(t: &Tool) -> Value {
    let mut schema = t.function.parameters.clone();
    if !schema.is_object() {
        schema = json!({"type": "object", "properties": {}});
    } else if schema.get("type").is_none() {
        schema["type"] = json!("object");
    }
    let mut v = json!({"name": wire_name(&t.function.name), "input_schema": schema});
    if let Some(d) = t.function.description.as_deref().filter(|d| !d.trim().is_empty()) {
        v["description"] = json!(d);
    }
    v
}

fn text_block(text: &str) -> Option<Value> {
    (!text.trim().is_empty()).then(|| json!({"type": "text", "text": text}))
}

/// An image part as an Anthropic image block: a `data:` URL becomes a base64
/// source, an http(s) URL a URL source. Other formats get a text placeholder.
fn image_block(url: &str) -> Value {
    if let Some(rest) = url.strip_prefix("data:") {
        if let Some((meta, data)) = rest.split_once(',') {
            let media = meta.trim_end_matches(";base64");
            if meta.ends_with(";base64") && matches!(media, "image/png" | "image/jpeg" | "image/gif" | "image/webp") {
                return json!({"type": "image", "source": {"type": "base64", "media_type": media, "data": data}});
            }
        }
        return json!({"type": "text", "text": "[an image in a format the model can't read]"});
    }
    json!({"type": "image", "source": {"type": "url", "url": url}})
}

fn user_blocks(m: &ChatMessage) -> Vec<Value> {
    let mut out = Vec::new();
    match &m.content_parts {
        Some(parts) => {
            for p in parts {
                match p {
                    ContentPart::Text { text } => out.extend(text_block(text)),
                    ContentPart::ImageUrl { image_url } => out.push(image_block(&image_url.url)),
                }
            }
        }
        None => out.extend(m.content.as_deref().and_then(text_block)),
    }
    for a in m.attachments.iter().flatten().filter(|a| a.kind == "image") {
        out.push(image_block(&format!("data:{};base64,{}", a.mime, a.data)));
    }
    out
}

/// Translate the engine's history into `(system, messages)`.
fn to_anthropic(messages: &[ChatMessage]) -> (String, Vec<Value>) {
    let mut system: Vec<&str> = Vec::new();
    let mut turns: Vec<(&'static str, Vec<Value>)> = Vec::new();
    let push = |role: &'static str, blocks: Vec<Value>, turns: &mut Vec<(&'static str, Vec<Value>)>| {
        if blocks.is_empty() {
            return;
        }
        match turns.last_mut() {
            Some((r, b)) if *r == role => b.extend(blocks),
            _ => turns.push((role, blocks)),
        }
    };
    for m in messages {
        match m.role.as_str() {
            "system" if turns.is_empty() => system.extend(m.content.as_deref()),
            "system" => {
                let note = format!("[System note]\n{}", m.content.as_deref().unwrap_or(""));
                push("user", text_block(&note).into_iter().collect(), &mut turns);
            }
            "assistant" => {
                let mut blocks: Vec<Value> = m.content.as_deref().and_then(text_block).into_iter().collect();
                for c in m.tool_calls.iter().flatten() {
                    let input = serde_json::from_str::<Value>(&c.function.arguments)
                        .ok()
                        .filter(|v| v.is_object())
                        .unwrap_or_else(|| json!({}));
                    blocks.push(json!({"type": "tool_use", "id": wire_id(&c.id), "name": wire_name(&c.function.name), "input": input}));
                }
                push("assistant", blocks, &mut turns);
            }
            "tool" => {
                let content = m.content.as_deref().filter(|c| !c.trim().is_empty()).unwrap_or("(no output)");
                let id = wire_id(m.tool_call_id.as_deref().unwrap_or(""));
                push("user", vec![json!({"type": "tool_result", "tool_use_id": id, "content": content})], &mut turns);
            }
            _ => push("user", user_blocks(m), &mut turns),
        }
    }
    let mut turns = repair(turns);
    // Cache the conversation so far: the newest turn's last block.
    if let Some((_, blocks)) = turns.last_mut() {
        if let Some(b) = blocks.last_mut() {
            b["cache_control"] = json!({"type": "ephemeral"});
        }
    }
    let messages = turns.into_iter().map(|(role, content)| json!({"role": role, "content": content})).collect();
    (system.join("\n\n"), messages)
}

/// Make the turn list one the Messages API accepts.
fn repair(turns: Vec<(&'static str, Vec<Value>)>) -> Vec<(&'static str, Vec<Value>)> {
    let ids_of = |blocks: &[Value], kind: &str, field: &str| -> Vec<String> {
        blocks
            .iter()
            .filter(|b| b["type"] == kind)
            .filter_map(|b| b[field].as_str().map(str::to_string))
            .collect()
    };
    let mut out: Vec<(&'static str, Vec<Value>)> = Vec::new();
    let mut i = 0;
    while i < turns.len() {
        let (role, blocks) = turns[i].clone();
        if role == "user" {
            // Results answer only the assistant turn right before them.
            let asked: HashSet<String> = match out.last() {
                Some(("assistant", prev)) => ids_of(prev, "tool_use", "id").into_iter().collect(),
                _ => HashSet::new(),
            };
            let mut results = Vec::new();
            let mut rest = Vec::new();
            for b in blocks {
                if b["type"] == "tool_result" {
                    let id = b["tool_use_id"].as_str().unwrap_or_default().to_string();
                    if asked.contains(&id) && !results.iter().any(|r: &Value| r["tool_use_id"] == id.as_str()) {
                        results.push(b);
                    } else {
                        let content = b["content"].as_str().unwrap_or_default();
                        rest.extend(text_block(&format!("[Result of an earlier tool call]\n{content}")));
                    }
                } else {
                    rest.push(b);
                }
            }
            // A tool_use without a result is refused: give it one.
            let answered: HashSet<String> = ids_of(&results, "tool_result", "tool_use_id").into_iter().collect();
            if let Some(("assistant", prev)) = out.last() {
                for id in ids_of(prev, "tool_use", "id") {
                    if !answered.contains(&id) {
                        results.push(json!({"type": "tool_result", "tool_use_id": id, "content": "(no result was recorded for this call)", "is_error": true}));
                    }
                }
            }
            // Results come first in the turn.
            results.extend(rest);
            if !results.is_empty() {
                out.push(("user", results));
            }
        } else {
            // Two assistant turns in a row once repairs dropped a user turn: merge.
            match out.last_mut() {
                Some(("assistant", prev)) => prev.extend(blocks),
                _ => out.push((role, blocks)),
            }
        }
        i += 1;
    }
    // An assistant turn with tool calls at the very end still needs results.
    if let Some(("assistant", prev)) = out.last() {
        let missing: Vec<Value> = ids_of(prev, "tool_use", "id")
            .into_iter()
            .map(|id| json!({"type": "tool_result", "tool_use_id": id, "content": "(no result was recorded for this call)", "is_error": true}))
            .collect();
        if !missing.is_empty() {
            out.push(("user", missing));
        }
    }
    // The conversation starts with the user and ends waiting on the model.
    if out.first().is_some_and(|(r, _)| *r == "assistant") {
        out.insert(0, ("user", vec![json!({"type": "text", "text": "(conversation start)"})]));
    }
    if out.last().is_none_or(|(r, _)| *r == "assistant") {
        out.push(("user", vec![json!({"type": "text", "text": "Continue."})]));
    }
    out
}

// ---------------------------------------------------------------------------
// Streaming
// ---------------------------------------------------------------------------

/// Splits a byte stream into SSE `data:` payloads. Bytes are held until an event
/// is complete, so a character split across network chunks is never decoded
/// half-way (pitfall #1).
#[derive(Default)]
struct SseParser {
    buf: Vec<u8>,
}

impl SseParser {
    fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        // CR never appears raw inside the JSON (it's escaped), so dropping it
        // turns CRLF framing into LF framing.
        self.buf.extend(chunk.iter().copied().filter(|&b| b != b'\r'));
        let mut out = Vec::new();
        while let Some(end) = self.buf.windows(2).position(|w| w == b"\n\n") {
            let event: Vec<u8> = self.buf.drain(..end + 2).collect();
            let text = String::from_utf8_lossy(&event);
            let data: Vec<&str> = text
                .lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .map(|d| d.strip_prefix(' ').unwrap_or(d))
                .collect();
            if !data.is_empty() {
                out.push(data.join("\n"));
            }
        }
        out
    }
}

#[derive(Default)]
struct Block {
    kind: String,
    id: String,
    name: String,
    json: String,
}

#[derive(Default)]
struct StreamState {
    blocks: HashMap<u64, Block>,
    thinking: String,
    stop_reason: Option<String>,
    output_tokens: u32,
    done: bool,
}

impl StreamState {
    /// Apply one event; returns visible text to show, if any.
    fn apply(&mut self, ev: &Value, side: Option<&StreamSidechannel>) -> Result<Option<String>, InferenceError> {
        let index = ev.get("index").and_then(|i| i.as_u64()).unwrap_or(0);
        match ev.get("type").and_then(|t| t.as_str()).unwrap_or("") {
            "content_block_start" => {
                let b = &ev["content_block"];
                let kind = b["type"].as_str().unwrap_or("").to_string();
                let mut text = None;
                if kind == "text" {
                    text = b["text"].as_str().filter(|t| !t.is_empty()).map(str::to_string);
                }
                self.blocks.insert(index, Block {
                    kind,
                    id: b["id"].as_str().unwrap_or("").to_string(),
                    name: b["name"].as_str().unwrap_or("").to_string(),
                    json: String::new(),
                });
                return Ok(text);
            }
            "content_block_delta" => {
                let d = &ev["delta"];
                match d["type"].as_str().unwrap_or("") {
                    "text_delta" => return Ok(d["text"].as_str().filter(|t| !t.is_empty()).map(str::to_string)),
                    "thinking_delta" => self.thinking.push_str(d["thinking"].as_str().unwrap_or("")),
                    "input_json_delta" => {
                        if let Some(b) = self.blocks.get_mut(&index) {
                            b.json.push_str(d["partial_json"].as_str().unwrap_or(""));
                            if let Some(side) = side {
                                if let Ok(mut g) = side.preparing.lock() {
                                    *g = Some(ToolPreparing { name: b.name.clone(), target: preparing_target(&b.json), bytes: b.json.len() });
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            "message_delta" => {
                if let Some(s) = ev.pointer("/delta/stop_reason").and_then(|s| s.as_str()) {
                    self.stop_reason = Some(s.to_string());
                }
                if let Some(n) = ev.pointer("/usage/output_tokens").and_then(|n| n.as_u64()) {
                    self.output_tokens = n as u32;
                }
            }
            "message_stop" => self.done = true,
            "error" => {
                let kind = ev.pointer("/error/type").and_then(|s| s.as_str()).unwrap_or("");
                let message = ev.pointer("/error/message").and_then(|s| s.as_str()).unwrap_or("the model stopped with an error").to_string();
                if kind == "overloaded_error" || kind == "api_error" {
                    return Err(InferenceError::ServerError { status: 529, body: message });
                }
                let env: Result<ServerErrorEnvelope, _> = serde_json::from_value(ev.clone());
                return Err(match env {
                    Ok(env) => classify_error_envelope(env, 0),
                    Err(_) => InferenceError::ServerError { status: 0, body: message },
                });
            }
            _ => {}
        }
        Ok(None)
    }

    /// The finished tool calls, in block order.
    fn tool_calls(&self, tools: &[Tool]) -> Vec<ToolCall> {
        let mut idx: Vec<&u64> = self.blocks.keys().collect();
        idx.sort_unstable();
        idx.into_iter()
            .filter_map(|i| {
                let b = &self.blocks[i];
                (b.kind == "tool_use" && !b.name.is_empty()).then(|| ToolCall {
                    id: b.id.clone(),
                    kind: "function".into(),
                    function: ToolCallFunction {
                        name: original_name(&b.name, tools),
                        arguments: if b.json.trim().is_empty() { "{}".into() } else { b.json.clone() },
                    },
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{completer, ProviderConfig};
    use crate::test_support::{ensure_crypto_provider, http_response, one_shot_http};

    fn call(id: &str, name: &str, args: &str) -> ToolCall {
        ToolCall { id: id.into(), kind: "function".into(), function: ToolCallFunction { name: name.into(), arguments: args.into() } }
    }

    fn tool(name: &str) -> Tool {
        Tool {
            kind: "function".into(),
            function: crate::auth::inference::ToolFunction {
                name: name.into(),
                description: Some("d".into()),
                parameters: json!({"properties": {"path": {"type": "string"}}}),
            },
        }
    }

    #[test]
    fn history_becomes_alternating_turns_with_paired_tool_blocks() {
        let history = vec![
            ChatMessage::system("You are an agent."),
            ChatMessage::system("Second rule."),
            ChatMessage::user("Read a.txt"),
            ChatMessage::assistant_with_tool_calls("Reading it.", vec![call("call:1", "read", r#"{"path":"a.txt"}"#), call("c2", "read", "not json")]),
            ChatMessage::tool("call:1", "hello"),
            ChatMessage::tool("c2", ""),
            ChatMessage::system("Mid-run note."),
            ChatMessage::user("Thanks"),
        ];
        let (system, turns) = to_anthropic(&history);
        assert_eq!(system, "You are an agent.\n\nSecond rule.");
        let roles: Vec<&str> = turns.iter().map(|t| t["role"].as_str().unwrap()).collect();
        assert_eq!(roles, ["user", "assistant", "user"]);
        let a = &turns[1]["content"];
        assert_eq!(a[0], json!({"type": "text", "text": "Reading it."}));
        assert_eq!(a[1]["id"], "call_1", "ids are made API-safe");
        assert_eq!(a[1]["input"], json!({"path": "a.txt"}));
        assert_eq!(a[2]["input"], json!({}), "unparseable arguments become an empty object");
        let u = turns[2]["content"].as_array().unwrap();
        assert_eq!((u[0]["type"].as_str(), u[0]["tool_use_id"].as_str()), (Some("tool_result"), Some("call_1")));
        assert_eq!(u[1]["content"], "(no output)");
        assert!(u[2]["text"].as_str().unwrap().contains("Mid-run note."));
        assert_eq!(u[3]["text"], "Thanks");
        assert_eq!(u[3]["cache_control"]["type"], "ephemeral", "the newest block is cached");
    }

    #[test]
    fn orphans_and_missing_results_are_repaired() {
        let history = vec![
            ChatMessage::assistant_with_tool_calls("", vec![call("a", "read", "{}"), call("b", "read", "{}")]),
            ChatMessage::tool("a", "ok"),
            ChatMessage::tool("zz", "stale result"),
            ChatMessage::assistant_with_tool_calls("", vec![call("c", "read", "{}")]),
        ];
        let (_, turns) = to_anthropic(&history);
        let roles: Vec<&str> = turns.iter().map(|t| t["role"].as_str().unwrap()).collect();
        assert_eq!(roles, ["user", "assistant", "user", "assistant", "user"]);
        let u = turns[2]["content"].as_array().unwrap();
        let ids: Vec<&str> = u.iter().filter_map(|b| b["tool_use_id"].as_str()).collect();
        assert_eq!(ids, ["a", "b"], "b gets a placeholder result");
        assert_eq!(u[1]["is_error"], true);
        assert!(u[2]["text"].as_str().unwrap().contains("stale result"), "an orphan result becomes text");
        assert_eq!(turns[4]["content"][0]["tool_use_id"], "c");
    }

    #[test]
    fn images_and_tools_are_translated() {
        let m = ChatMessage::user_with_images("look", vec!["data:image/png;base64,AAAA".into(), "https://x.example/a.jpg".into()]);
        let (_, turns) = to_anthropic(&[m]);
        let c = turns[0]["content"].as_array().unwrap();
        assert!(c.iter().any(|b| b["source"] == json!({"type": "base64", "media_type": "image/png", "data": "AAAA"})));
        assert!(c.iter().any(|b| b["source"] == json!({"type": "url", "url": "https://x.example/a.jpg"})));
        let t = tool_to_anthropic(&tool("mcp.server/do"));
        assert_eq!(t["name"], "mcp_server_do");
        assert_eq!(t["input_schema"]["type"], "object");
        assert_eq!(original_name("mcp_server_do", &[tool("mcp.server/do")]), "mcp.server/do");
    }

    #[test]
    fn sse_events_survive_split_chunks_and_multibyte_text() {
        let mut p = SseParser::default();
        let whole = "event: content_block_delta\r\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"h\u{e9}\"}}\r\n\r\n";
        let bytes = whole.as_bytes();
        let cut = whole.find('\u{e9}').unwrap() + 1; // inside the two-byte é
        assert!(p.push(&bytes[..cut]).is_empty());
        let got = p.push(&bytes[cut..]);
        assert_eq!(got.len(), 1);
        let v: Value = serde_json::from_str(&got[0]).unwrap();
        assert_eq!(v["delta"]["text"], "hé");
    }

    fn sse(events: &[Value]) -> String {
        events.iter().map(|e| format!("event: {}\ndata: {}\n\n", e["type"].as_str().unwrap(), e)).collect()
    }

    #[tokio::test]
    async fn streaming_with_tools_fills_the_side_channel() {
        ensure_crypto_provider();
        let body = sse(&[
            json!({"type": "message_start", "message": {"usage": {"input_tokens": 10}}}),
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "plan"}}),
            json!({"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}}),
            json!({"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Reading "}}),
            json!({"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "now"}}),
            json!({"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "toolu_1", "name": "mcp_server_do", "input": {}}}),
            json!({"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": "{\"path\": \"a"}}),
            json!({"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": ".txt\"}"}}),
            json!({"type": "content_block_stop", "index": 2}),
            json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 42}}),
            json!({"type": "message_stop"}),
        ]);
        let (url, req) = one_shot_http(http_response(200, "text/event-stream", &body)).await;
        let c = completer(&ProviderConfig::new("anthropic", "sk-ant-test").with_base_url(url), "claude-test-stream").unwrap();
        c.require_tool_next();
        let side = StreamSidechannel::default();
        let mut seen = String::new();
        let history = [ChatMessage::system("sys"), ChatMessage::user("go")];
        let text = c
            .complete_streaming_tools(&history, &[tool("mcp.server/do")], &mut |t: &str| seen.push_str(t), side.clone())
            .await
            .unwrap();
        assert_eq!(text, "Reading now");
        assert_eq!(seen, text);
        let calls = side.take_tool_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].id, "toolu_1");
        assert_eq!(calls[0].function.name, "mcp.server/do", "mapped back to the engine's name");
        assert_eq!(calls[0].function.arguments, "{\"path\": \"a.txt\"}");
        assert_eq!(side.take_reasoning().as_deref(), Some("plan"));
        assert_eq!(side.finish_reason.lock().unwrap().as_deref(), Some("tool_calls"));
        assert!(!side.hit_length_limit());

        let raw = req.await.unwrap();
        let lower = raw.to_ascii_lowercase();
        assert!(raw.starts_with("POST /messages "), "{raw}");
        assert!(lower.contains("x-api-key: sk-ant-test") && lower.contains("anthropic-version: 2023-06-01"));
        assert!(!lower.contains("authorization:"), "the key goes only in x-api-key");
        let body: Value = serde_json::from_str(raw.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body["model"], "claude-test-stream");
        assert_eq!(body["max_tokens"], 8192);
        assert_eq!(body["stream"], true);
        assert_eq!(body["tool_choice"], json!({"type": "any"}));
        assert_eq!(body["system"][0]["cache_control"]["type"], "ephemeral");
        assert_eq!(body["tools"][0]["cache_control"]["type"], "ephemeral");
    }

    #[tokio::test]
    async fn a_cut_off_reply_and_a_bad_key_are_reported() {
        ensure_crypto_provider();
        let reply = r#"{"id":"m","type":"message","role":"assistant","content":[{"type":"text","text":"partial"}],"stop_reason":"max_tokens","usage":{"output_tokens":8192}}"#;
        let (url, _req) = one_shot_http(http_response(200, "application/json", reply)).await;
        let c = completer(&ProviderConfig::new("anthropic", "k").with_base_url(url), "claude-test-cut").unwrap();
        let out = c.complete_native(&[ChatMessage::user("go")], &[]).await.unwrap();
        assert!(out.truncated);
        assert_eq!(out.content, "partial");

        let (url, _req) = one_shot_http(http_response(
            401,
            "application/json",
            r#"{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}"#,
        ))
        .await;
        let c = completer(&ProviderConfig::new("anthropic", "bad").with_base_url(url), "claude-test-401").unwrap();
        assert!(matches!(c.complete(&[ChatMessage::user("go")]).await, Err(InferenceError::KeyRejected)));
    }

    #[test]
    fn an_overloaded_stream_and_a_too_long_prompt_are_typed() {
        let mut st = StreamState::default();
        let err = st.apply(&json!({"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}), None).unwrap_err();
        assert!(matches!(err, InferenceError::ServerError { status: 529, .. }));
        let err = http_error(
            400,
            &Default::default(),
            r#"{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 210000 tokens > 200000 maximum"}}"#,
        );
        assert!(matches!(err, InferenceError::ContextLengthExceeded { .. }), "{err:?}");
    }
}
