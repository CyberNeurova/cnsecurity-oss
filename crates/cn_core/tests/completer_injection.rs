//! A host that supplies its own model client must not need a signed-in keyring.
//!
//! `HeadlessConfig.completer` exists for web/cloud hosts (service API key),
//! custom providers and scripted tests. The engine used to run its keyring auth
//! pre-flight before consulting it, so every such run died with `auth_expired`
//! on a machine with no account. This pins the contract: an injected completer
//! is sufficient authentication.

use std::sync::Arc;

use async_trait::async_trait;
use cn_core::auth::inference::{ChatMessage, InferenceError};
use cn_core::chat::types::ChatSurface;
use cn_core::engine::{run_headless, HeadlessConfig};
use cn_core::tools::completer::Completer;
use cn_core::tools::ToolMode;

/// The smallest useful completer: one final answer, no tool calls.
struct Scripted;

#[async_trait]
impl Completer for Scripted {
    async fn complete(&self, _messages: &[ChatMessage]) -> Result<String, InferenceError> {
        Ok("done".to_string())
    }
}

#[tokio::test]
async fn injected_completer_runs_without_a_keyring_session() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    // Keep the run's incidental file writes (the served protocol cache) out of
    // the developer's real profile.
    let home = tempfile::tempdir().expect("temp home");
    std::env::set_var("CN_HOME", home.path());

    let cfg = HeadlessConfig::new("test-model", ChatSurface::Chat)
        .with_mode(ToolMode::ChatOnly)
        .with_completer(Arc::new(Scripted))
        .without_process_cwd();

    let outcome = run_headless(&cfg, "Say done.", |_| {}).await;

    assert!(
        outcome.error.is_none(),
        "a run with an injected completer must not require the keyring: {:?}",
        outcome.error
    );
    assert_eq!(outcome.final_reply, "done");
    assert_eq!(outcome.iterations, 1);
}
