//! A server without a service key (`CN_API_KEY` empty) still runs CyberNeurova
//! models: each call goes to `<sign-in base>/api/oauth/v1/chat/completions`
//! with the person's own `cnat_` access token, so it counts against their
//! CyberNeurova plan like the desktop app does. A browser session's token is
//! refreshed through the sign-in session before it runs out, so a run longer
//! than the token's hour keeps going; an API caller's own token is used as is.
//!
//! The chat app knows the models by their plain ids (`glm5.3`), so the
//! `cyberneurova/` prefix of the engine's model key is dropped on the wire.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cn_core::auth::inference::{ChatCompletionsClient, ChatMessage, InferenceError, StreamSidechannel, Tool};
use cn_core::tools::completer::{ApiKeyCompleter, CompletionOutput};
use cn_core::tools::Completer;

use crate::signin::SignIn;

/// Whose CyberNeurova plan a run uses, and how to get a fresh token for it.
#[derive(Clone)]
pub enum PlanAuth {
    /// A browser session (the session cookie): refreshed as needed.
    Session(String),
    /// An API caller's own `cnat_` access token.
    Bearer(String),
    /// The app on the person's own computer: whoever is signed in there (in the
    /// app, else with `cnsecurity login`), refreshed as needed.
    Local,
}

// Tokens and cookies never reach a log.
impl fmt::Debug for PlanAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PlanAuth::Session(_) => "PlanAuth::Session(..)",
            PlanAuth::Bearer(_) => "PlanAuth::Bearer(..)",
            PlanAuth::Local => "PlanAuth::Local",
        })
    }
}

/// What a run needs to call models on the person's plan.
#[derive(Clone)]
pub struct PlanSource {
    pub signin: Arc<SignIn>,
    pub auth: PlanAuth,
    pub client: Arc<ChatCompletionsClient>,
}

impl PlanSource {
    pub fn new(signin: Arc<SignIn>, auth: PlanAuth) -> Result<Self, String> {
        let url = format!("{}/api/oauth/v1/chat/completions", signin.config().base.trim_end_matches('/'));
        let client = ChatCompletionsClient::with_completions_url(url).map_err(|e| e.to_string())?;
        Ok(Self { signin, auth, client: Arc::new(client) })
    }

    pub(crate) async fn token(&self) -> Result<String, InferenceError> {
        match &self.auth {
            PlanAuth::Bearer(t) => Ok(t.clone()),
            PlanAuth::Local => match self.signin.local_access().await {
                Ok(t) => Ok(t),
                Err(_) => crate::cloud_account::access_token(&crate::cloud_account::terminal_config()).await.map_err(|e| {
                    log::info!("[plan] no sign-in on this computer: {e}");
                    InferenceError::AuthExpired
                }),
            },
            PlanAuth::Session(cookie) => self.signin.access(cookie).await.map_err(|e| {
                log::info!("[plan] session token unavailable: {e}");
                InferenceError::AuthExpired
            }),
        }
    }
}

/// The model id the chat app knows: the engine's key without `cyberneurova/`.
pub fn wire_model(model: &str) -> String {
    model.strip_prefix("cyberneurova/").unwrap_or(model).to_string()
}

/// A completer on the person's plan. It keeps one inner client per token and
/// swaps it when the token is renewed.
pub struct PlanCompleter {
    src: PlanSource,
    model: String,
    current: Mutex<Option<(String, Arc<ApiKeyCompleter>)>>,
    force_tool: AtomicBool,
}

impl PlanCompleter {
    pub fn new(src: PlanSource, model: &str) -> Self {
        Self { src, model: wire_model(model), current: Mutex::new(None), force_tool: AtomicBool::new(false) }
    }

    async fn inner(&self) -> Result<Arc<ApiKeyCompleter>, InferenceError> {
        let token = self.src.token().await?;
        let mut g = self.current.lock().map_err(|_| InferenceError::AuthExpired)?;
        let inner = match g.as_ref() {
            Some((t, c)) if *t == token => c.clone(),
            _ => {
                let c = Arc::new(ApiKeyCompleter::new(self.src.client.clone(), self.model.clone(), token.clone()));
                *g = Some((token, c.clone()));
                c
            }
        };
        if self.force_tool.swap(false, Ordering::SeqCst) {
            inner.require_tool_next();
        }
        Ok(inner)
    }
}

#[async_trait::async_trait]
impl Completer for PlanCompleter {
    async fn complete(&self, messages: &[ChatMessage]) -> Result<String, InferenceError> {
        self.inner().await?.complete(messages).await
    }

    async fn complete_streaming(
        &self,
        messages: &[ChatMessage],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
    ) -> Result<String, InferenceError> {
        self.inner().await?.complete_streaming(messages, on_token).await
    }

    async fn complete_native(&self, messages: &[ChatMessage], tools: &[Tool]) -> Result<CompletionOutput, InferenceError> {
        self.inner().await?.complete_native(messages, tools).await
    }

    async fn complete_streaming_tools(
        &self,
        messages: &[ChatMessage],
        tools: &[Tool],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
        side: StreamSidechannel,
    ) -> Result<String, InferenceError> {
        self.inner().await?.complete_streaming_tools(messages, tools, on_token, side).await
    }

    fn require_tool_next(&self) {
        self.force_tool.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_model_drops_the_prefix_only() {
        assert_eq!(wire_model("cyberneurova/glm5.3"), "glm5.3");
        assert_eq!(wire_model("qwen3.8-flash"), "qwen3.8-flash");
    }

    #[test]
    fn plan_auth_debug_hides_the_secret() {
        let s = format!("{:?} {:?}", PlanAuth::Bearer("cnat_secret".into()), PlanAuth::Session("cookie".into()));
        assert!(!s.contains("cnat_secret") && !s.contains("cookie\""));
    }
}
