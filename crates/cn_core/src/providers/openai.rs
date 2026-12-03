//! OpenAI-compatible providers (everyone but Anthropic), through the engine's
//! existing [`ChatCompletionsClient`] and its SSE parser.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::{ProviderSpec, Quirks};
use crate::auth::inference::{
    cut_at_output_limit, ChatCompletionRequest, ChatCompletionsClient, ChatMessage, InferenceError,
    StreamOptions, StreamSidechannel, Tool, KEY_REJECTED,
};
use crate::tools::completer::{CompletionOutput, Completer};

/// A [`Completer`] for one model at an OpenAI-compatible provider.
pub struct CompatCompleter {
    client: Arc<ChatCompletionsClient>,
    /// The model key (`openai:gpt-…`): what the window cache is keyed by.
    key: String,
    /// The bare model name sent on the wire.
    model: String,
    api_key: String,
    quirks: Quirks,
    max_tokens: u32,
    /// Provider-specific body fields, built once (pitfall #8).
    extra: Option<serde_json::Map<String, serde_json::Value>>,
    force_tool: AtomicBool,
}

impl CompatCompleter {
    pub(super) fn new(
        client: Arc<ChatCompletionsClient>,
        spec: &ProviderSpec,
        key: String,
        model: &str,
        api_key: String,
    ) -> Self {
        let max_tokens = crate::models::max_output_tokens_for(&key).unwrap_or(spec.default_max_output) as u32;
        let extra = spec.quirks.max_completion_tokens.then(|| {
            let mut m = serde_json::Map::new();
            m.insert("max_completion_tokens".into(), max_tokens.into());
            m
        });
        Self {
            client,
            key,
            model: model.to_string(),
            api_key,
            quirks: spec.quirks,
            max_tokens,
            extra,
            force_tool: AtomicBool::new(false),
        }
    }

    /// The model key this completer serves.
    pub fn key(&self) -> &str {
        &self.key
    }

    fn request<'a>(&'a self, messages: &'a [ChatMessage], tools: Option<&'a [Tool]>, stream: bool) -> ChatCompletionRequest<'a> {
        let tools = tools.filter(|t| !t.is_empty());
        // Consume the one-shot "a tool call is required" flag on a tool-carrying
        // request only; send `auto` where the provider can't honour `required`.
        let tool_choice = tools.map(|_| {
            let forced = self.force_tool.swap(false, Ordering::SeqCst) && self.quirks.tool_choice_required;
            serde_json::json!(if forced { "required" } else { "auto" })
        });
        ChatCompletionRequest {
            extra: self.extra.as_ref(),
            model: self.model.clone(),
            messages,
            tools,
            tool_choice,
            stream: Some(stream),
            temperature: None,
            max_tokens: (!self.quirks.max_completion_tokens).then_some(self.max_tokens),
            stream_options: (stream && self.quirks.stream_usage).then_some(StreamOptions { include_usage: true }),
            chat_id: None,
            reasoning_effort: None,
            background: false,
            // CyberNeurova-only fields never go to another provider.
            extras: None,
        }
    }

    /// A fixed key can't be refreshed: a 401 is a rejected key.
    async fn no_refresh() -> Result<String, crate::auth::types::OAuthError> {
        Err(crate::auth::types::OAuthError::Server {
            error: KEY_REJECTED.into(),
            error_description: "the provider rejected the API key".into(),
        })
    }

    /// The history as this provider may see it: the desktop chat's
    /// `attachments` field is a CyberNeurova extension that strict providers
    /// refuse, so it is dropped. Borrowed unchanged in the usual case (no
    /// attachments anywhere); cloned only when there is one to drop.
    fn outgoing(messages: &[ChatMessage]) -> std::borrow::Cow<'_, [ChatMessage]> {
        if messages.iter().any(|m| m.attachments.is_some()) {
            std::borrow::Cow::Owned(
                messages.iter().cloned().map(|mut m| {
                    m.attachments = None;
                    m
                }).collect(),
            )
        } else {
            std::borrow::Cow::Borrowed(messages)
        }
    }

    async fn stream_into(
        &self,
        messages: &[ChatMessage],
        tools: Option<&[Tool]>,
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
        side: Option<StreamSidechannel>,
    ) -> Result<String, InferenceError> {
        use futures::StreamExt;
        let messages = Self::outgoing(messages);
        let req = self.request(&messages, tools, true);
        let mut stream = self.client.complete_stream(&self.api_key, req, Self::no_refresh, side).await.map_err(super::key_refusal)?;
        let mut full = String::new();
        while let Some(chunk) = stream.next().await {
            let token = chunk?;
            if token.is_empty() {
                continue;
            }
            on_token(&token);
            full.push_str(&token);
        }
        Ok(full)
    }
}

#[async_trait::async_trait]
impl Completer for CompatCompleter {
    fn require_tool_next(&self) {
        self.force_tool.store(true, Ordering::SeqCst);
    }

    async fn complete(&self, messages: &[ChatMessage]) -> Result<String, InferenceError> {
        Ok(self.complete_native(messages, &[]).await?.content)
    }

    async fn complete_native(&self, messages: &[ChatMessage], tools: &[Tool]) -> Result<CompletionOutput, InferenceError> {
        let messages = Self::outgoing(messages);
        let req = self.request(&messages, Some(tools), false);
        let resp = self.client.complete(&self.api_key, req, Self::no_refresh).await.map_err(super::key_refusal)?;
        let used = resp.usage.as_ref().map(|u| u.completion_tokens);
        let Some(choice) = resp.choices.into_iter().next() else {
            return Ok(CompletionOutput { content: String::new(), reasoning: None, tool_calls: Vec::new(), truncated: false });
        };
        Ok(CompletionOutput {
            truncated: cut_at_output_limit(choice.finish_reason.as_deref(), used, Some(self.max_tokens)),
            content: choice.message.content.unwrap_or_default(),
            reasoning: choice.message.reasoning_content.filter(|r| !r.trim().is_empty()),
            tool_calls: choice.message.tool_calls.unwrap_or_default(),
        })
    }

    async fn complete_streaming(
        &self,
        messages: &[ChatMessage],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
    ) -> Result<String, InferenceError> {
        self.stream_into(messages, None, on_token, None).await
    }

    async fn complete_streaming_tools(
        &self,
        messages: &[ChatMessage],
        tools: &[Tool],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
        side: StreamSidechannel,
    ) -> Result<String, InferenceError> {
        side.max_tokens.store(self.max_tokens, Ordering::Relaxed);
        self.stream_into(messages, Some(tools), on_token, Some(side)).await
    }
}

#[cfg(test)]
mod tests {
    use super::super::{completer, ProviderConfig};
    use crate::auth::inference::{ChatMessage, InferenceError, Tool, ToolFunction};
    use crate::test_support::{ensure_crypto_provider, http_response, one_shot_http};

    fn tool() -> Tool {
        Tool {
            kind: "function".into(),
            function: ToolFunction { name: "read".into(), description: None, parameters: serde_json::json!({"type": "object"}) },
        }
    }

    fn body_of(raw: &str) -> serde_json::Value {
        serde_json::from_str(raw.split_once("\r\n\r\n").unwrap().1).unwrap()
    }

    const REPLY: &str = r#"{"id":"x","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"hi","reasoning_content":"thinking"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#;

    #[tokio::test]
    async fn openai_gets_max_completion_tokens_and_no_cyberneurova_fields() {
        ensure_crypto_provider();
        let (url, req) = one_shot_http(http_response(200, "application/json", REPLY)).await;
        let cfg = ProviderConfig::new("openai", "sk-test-openai").with_base_url(url).with_header("X-Title", "Test Host");
        let c = completer(&cfg, "gpt-test-wire").unwrap();
        c.require_tool_next();
        let out = c.complete_native(&[ChatMessage::user("hello")], &[tool()]).await.unwrap();
        assert_eq!(out.content, "hi");
        assert_eq!(out.reasoning.as_deref(), Some("thinking"));
        let raw = req.await.unwrap();
        let lower = raw.to_ascii_lowercase();
        assert!(raw.starts_with("POST /chat/completions "), "{raw}");
        assert!(lower.contains("authorization: bearer sk-test-openai"));
        assert!(lower.contains("x-title: test host"));
        let body = body_of(&raw);
        assert_eq!(body["model"], "gpt-test-wire", "the bare name goes on the wire, not the key");
        assert_eq!(body["max_completion_tokens"], 16384);
        assert!(body.get("max_tokens").is_none());
        assert!(body.get("extras").is_none() && body.get("chat_id").is_none());
        assert_eq!(body["tool_choice"], "required");
    }

    #[tokio::test]
    async fn a_provider_without_required_gets_auto_and_max_tokens() {
        ensure_crypto_provider();
        let (url, req) = one_shot_http(http_response(200, "application/json", REPLY)).await;
        let c = completer(&ProviderConfig::new("moonshot", "sk-kimi").with_base_url(url), "kimi-test").unwrap();
        c.require_tool_next();
        let mut msg = ChatMessage::user("look");
        msg.attachments = Some(vec![]);
        c.complete_native(&[msg], &[tool()]).await.unwrap();
        let body = body_of(&req.await.unwrap());
        assert_eq!(body["tool_choice"], "auto");
        assert_eq!(body["max_tokens"], 8192);
        assert!(body["messages"][0].get("attachments").is_none(), "{body}");
    }

    #[tokio::test]
    async fn a_401_is_a_rejected_key() {
        ensure_crypto_provider();
        let (url, _req) = one_shot_http(http_response(401, "application/json", r#"{"error":{"message":"Incorrect API key"}}"#)).await;
        let c = completer(&ProviderConfig::new("deepseek", "sk-bad").with_base_url(url), "deepseek-test").unwrap();
        let err = c.complete(&[ChatMessage::user("hi")]).await.unwrap_err();
        assert!(matches!(err, InferenceError::KeyRejected), "{err:?}");
        assert!(err.user_facing().contains("API key"));
    }

    #[tokio::test]
    async fn a_bad_key_refused_with_400_is_still_a_rejected_key() {
        ensure_crypto_provider();
        // Gemini wraps the envelope in a list; xAI sends a flat string.
        for body in [
            r#"[{"error":{"code":400,"message":"API key not valid. Please pass a valid API key.","status":"INVALID_ARGUMENT"}}]"#,
            r#"{"code":"invalid-argument","error":"Incorrect API key provided."}"#,
        ] {
            let (url, _req) = one_shot_http(http_response(400, "application/json", body)).await;
            let c = completer(&ProviderConfig::new("google", "bad").with_base_url(url), "gemini-test").unwrap();
            let err = c.complete(&[ChatMessage::user("hi")]).await.unwrap_err();
            assert!(matches!(err, InferenceError::KeyRejected), "{body}: {err:?}");
        }
        // Any other 400 keeps the provider's own message.
        let (url, _req) = one_shot_http(http_response(400, "application/json", r#"[{"error":{"code":400,"message":"model not found"}}]"#)).await;
        let c = completer(&ProviderConfig::new("google", "k").with_base_url(url), "gemini-test").unwrap();
        let err = c.complete(&[ChatMessage::user("hi")]).await.unwrap_err();
        assert!(matches!(&err, InferenceError::BadRequest { body, .. } if body.contains("model not found")), "{err:?}");
    }

    #[tokio::test]
    async fn streaming_collects_text_tool_calls_reasoning_and_usage() {
        ensure_crypto_provider();
        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"reasoning\":\"plan \"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"Read\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"ing \u{e9}\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"a.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":7,\"total_tokens\":12}}\n\n",
            "data: [DONE]\n\n",
        );
        let (url, req) = one_shot_http(http_response(200, "text/event-stream", sse)).await;
        let c = completer(&ProviderConfig::new("openrouter", "sk-or").with_base_url(url), "vendor/model-test").unwrap();
        let side = crate::auth::inference::StreamSidechannel::default();
        let mut seen = String::new();
        let text = c
            .complete_streaming_tools(&[ChatMessage::user("go")], &[tool()], &mut |t: &str| seen.push_str(t), side.clone())
            .await
            .unwrap();
        assert_eq!(text, "Reading é");
        assert_eq!(seen, text);
        let calls = side.take_tool_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!((calls[0].function.name.as_str(), calls[0].function.arguments.as_str()), ("read", "{\"path\":\"a.txt\"}"));
        assert_eq!(side.take_reasoning().as_deref(), Some("plan "));
        assert!(!side.hit_length_limit());
        let body = body_of(&req.await.unwrap());
        assert_eq!(body["stream"], true);
        assert_eq!(body["stream_options"]["include_usage"], true);
    }
}
