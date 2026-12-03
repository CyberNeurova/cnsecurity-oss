//! `Chats`: this chat's agent talks to ANOTHER of the user's chats on this
//! desktop — asks it a question or hands it a piece of work — and gets that
//! chat's answer back as the tool result.
//!
//!
//! The other chat answers with ITS own history, folder and approvals: the host
//! sends the message into that chat like a typed one and returns its reply. The
//! engine intercepts the call (approval + Stop), the host owns the rest
//! ([`ChatsHook`]). Without a hook (the CLI, sub-agents, bots, a run that was
//! itself started by another chat) the tool isn't offered at all, so an exchange
//! is always one level deep.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::{Tool, ToolResult};

/// Host side of the tool.
#[derive(Clone)]
pub struct ChatsHook {
    /// Run one validated action (`list`, or `ask {chat, message}`) and return its
    /// result JSON or a user-facing error. `ask` resolves only once the other
    /// chat has answered.
    pub run: Arc<
        dyn Fn(serde_json::Value) -> Pin<Box<dyn Future<Output = Result<serde_json::Value, String>> + Send>>
            + Send
            + Sync,
    >,
    /// Has the user already let THIS chat talk with `chat` (an id or title)?
    pub linked: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    /// Remember that the user approved this pair.
    pub link: Arc<dyn Fn(&str) + Send + Sync>,
    /// The chat's title for the approval card (the model may pass an id).
    pub title: Arc<dyn Fn(&str) -> String + Send + Sync>,
}

const ACTIONS: &[&str] = &["list", "ask"];

fn action(args: &serde_json::Value) -> String {
    args.get("action").and_then(|v| v.as_str()).unwrap_or("list").trim().to_lowercase()
}

fn s(args: &serde_json::Value, k: &str) -> String {
    args.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string()
}

/// Is this call an `ask` (the part that needs the pair approved)?
pub fn is_ask(args: &serde_json::Value) -> bool {
    action(args) == "ask"
}

/// The chat an `ask` targets (id or title, as the model gave it).
pub fn target(args: &serde_json::Value) -> String {
    s(args, "chat")
}

/// The approval-card line for a pair not yet linked.
pub fn permission_summary(args: &serde_json::Value) -> String {
    permission_summary_for(args, &target(args))
}

/// [`permission_summary`] naming the chat by `title` (the host knows it).
pub fn permission_summary_for(args: &serde_json::Value, title: &str) -> String {
    let msg = s(args, "message");
    let cut = crate::text::floor_char_boundary(&msg, 160);
    let ell = if cut.len() < msg.len() { "\u{2026}" } else { "" };
    format!("Let this chat talk with your chat \"{title}\" (asked once per pair). It will send: {cut}{ell}")
}

fn result(ok: bool, data: serde_json::Value) -> ToolResult {
    ToolResult { name: "Chats".into(), ok, data }
}

/// Validate, then hand the action to the host.
pub async fn run_action(args: &serde_json::Value, hook: Option<&ChatsHook>) -> ToolResult {
    let act = action(args);
    if !ACTIONS.contains(&act.as_str()) {
        return result(false, serde_json::json!({ "error": format!("unknown action {act:?}"), "actions": ACTIONS }));
    }
    let Some(hook) = hook else {
        return result(false, serde_json::json!({
            "error": "talking to other chats isn't available here (only a chat in the desktop app can, and not one that was itself asked by another chat)",
        }));
    };
    if act == "ask" {
        if target(args).is_empty() {
            return result(false, serde_json::json!({ "error": "`chat` is required: the id or exact title of the other chat (see `list`)" }));
        }
        if s(args, "message").is_empty() {
            return result(false, serde_json::json!({ "error": "`message` is required: the question or task, written so the other chat can act on it without seeing this conversation" }));
        }
    }
    match (hook.run)(args.clone()).await {
        Ok(data) => result(true, data),
        Err(e) => result(false, serde_json::json!({ "error": e })),
    }
}

/// Registry entry (dispatch is intercepted by the engine, like `Schedules`).
pub struct Chats;

#[async_trait::async_trait]
impl Tool for Chats {
    fn name(&self) -> &'static str {
        "Chats"
    }
    fn description(&self) -> &'static str {
        "Work with the user's OTHER chats on this desktop. `list` shows them (id, title, kind, whether \
         you may already talk to it). `ask {chat, message}` sends a question or a piece of work to that \
         chat's agent, which answers with its own history, folder and tools; you get its reply back. Use \
         it when another chat already holds what this task needs (its findings, its codebase, a decision \
         made there) instead of asking the user to relay. Write `message` so it stands on its own. The \
         first time two chats talk, the user approves it. It can take minutes: the other chat finishes \
         its current work first."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"action": "ask", "chat": "API redesign", "message": "Which auth scheme did we settle on for the v2 endpoints, and why?"}"#
    }
    async fn run(&self, args: serde_json::Value) -> ToolResult {
        run_action(&args, None).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_ask_needs_the_pair_approved() {
        assert!(!is_ask(&json!({ "action": "list" })));
        assert!(!is_ask(&json!({})));
        assert!(is_ask(&json!({ "action": "ask", "chat": "x", "message": "y" })));
        let line = permission_summary(&json!({ "action": "ask", "chat": "API redesign", "message": "Which auth?" }));
        assert!(line.contains("\"API redesign\"") && line.contains("Which auth?"), "{line}");
    }

    #[tokio::test]
    async fn a_bad_ask_is_explained_before_the_host_sees_it() {
        let hook = ChatsHook {
            run: Arc::new(|_| Box::pin(async { Ok(json!({ "reply": "should not run" })) })),
            linked: Arc::new(|_| true),
            link: Arc::new(|_| {}),
            title: Arc::new(|c| c.to_string()),
        };
        let r = run_action(&json!({ "action": "ask", "message": "hi" }), Some(&hook)).await;
        assert!(!r.ok && r.data["error"].as_str().unwrap().contains("`chat`"));
        let r = run_action(&json!({ "action": "ask", "chat": "x" }), Some(&hook)).await;
        assert!(!r.ok && r.data["error"].as_str().unwrap().contains("`message`"));
        let r = run_action(&json!({ "action": "ask", "chat": "x", "message": "hi" }), Some(&hook)).await;
        assert!(r.ok && r.data["reply"] == "should not run");
        let r = run_action(&json!({ "action": "list" }), None).await;
        assert!(!r.ok, "no hook: not available");
    }
}
