//! `Schedules`: the agent sets up, lists and manages the app's SCHEDULED TASKS
//! (a prompt that runs on its own every N minutes, daily at a time, or once).
//!
//!
//! Approval: anything that creates or changes a schedule is CRITICAL (always
//! asks, see `engine::risk`): it runs a prompt later, unattended, as the user.
//! `list` is safe.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::{Tool, ToolResult};

/// Host side: run one validated action (`{"action": …, …}`) against the real
/// schedule store; returns its result JSON or a user-facing error.
pub type ScheduleHook = Arc<
    dyn Fn(serde_json::Value) -> Pin<Box<dyn Future<Output = Result<serde_json::Value, String>> + Send>>
        + Send
        + Sync,
>;

const ACTIONS: &[&str] = &["list", "create", "pause", "resume", "delete", "run_now"];

/// Does this call create or change a schedule (so it must ask)?
pub fn is_change(args: &serde_json::Value) -> bool {
    !matches!(action(args).as_str(), "list" | "")
}

fn action(args: &serde_json::Value) -> String {
    args.get("action").and_then(|v| v.as_str()).unwrap_or("list").trim().to_lowercase()
}

/// The approval-card line.
pub fn permission_summary(args: &serde_json::Value) -> String {
    let s = |k: &str| args.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    match action(args).as_str() {
        "create" => format!("Create a scheduled task \"{}\" ({})", s("name"), describe_when(args.get("schedule"))),
        "pause" => format!("Pause scheduled task {}", s("id")),
        "resume" => format!("Resume scheduled task {}", s("id")),
        "delete" => format!("Delete scheduled task {}", s("id")),
        "run_now" => format!("Run scheduled task {} now", s("id")),
        _ => "List scheduled tasks".to_string(),
    }
}

fn describe_when(spec: Option<&serde_json::Value>) -> String {
    let Some(spec) = spec else { return "no time given".into() };
    let n = |k: &str| spec.get(k).and_then(|v| v.as_u64());
    match spec.get("kind").and_then(|v| v.as_str()).unwrap_or("") {
        "interval" => format!("every {} min", n("minutes").unwrap_or(0)),
        "daily" => format!("daily at {:02}:{:02}", n("hour").unwrap_or(0), n("minute").unwrap_or(0)),
        "once" => format!("once at {}", spec.get("at").and_then(|v| v.as_str()).unwrap_or("?")),
        _ => "an unknown time".into(),
    }
}

/// Check a `create` before it reaches the host, so a bad call gets a precise fix.
fn validate_create(args: &serde_json::Value) -> Result<(), String> {
    let s = |k: &str| args.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if s("name").is_empty() {
        return Err("`name` is required: a short title the user will recognise in the Schedules list".into());
    }
    if s("prompt").is_empty() {
        return Err("`prompt` is required: the full instruction to run each time, written so it makes sense on its own (no \"as above\")".into());
    }
    let spec = args.get("schedule").ok_or("`schedule` is required: {kind: interval|daily|once, …}")?;
    let n = |k: &str| spec.get(k).and_then(|v| v.as_u64());
    let when: Result<(), String> = match spec.get("kind").and_then(|v| v.as_str()).unwrap_or("") {
        "interval" => match n("minutes") {
            Some(m) if m >= 1 => Ok(()),
            _ => Err("an interval schedule needs `minutes` >= 1".into()),
        },
        "daily" => match (n("hour"), n("minute")) {
            (Some(h), Some(m)) if h < 24 && m < 60 => Ok(()),
            _ => Err("a daily schedule needs `hour` 0-23 and `minute` 0-59, in the user's local time".into()),
        },
        "once" => {
            let at = spec.get("at").and_then(|v| v.as_str()).unwrap_or("");
            if chrono::DateTime::parse_from_rfc3339(at).is_ok() {
                Ok(())
            } else {
                Err("a once schedule needs `at` as an RFC 3339 time with its offset, e.g. 2026-10-21T07:30:00+03:00".into())
            }
        }
        _ => Err("`schedule.kind` must be interval, daily or once".into()),
    };
    when?;
    match s("surface").as_str() {
        "" | "chat" | "code" | "research" => Ok(()),
        _ => Err("`surface` must be chat, code or research".into()),
    }
}

fn result(ok: bool, data: serde_json::Value) -> ToolResult {
    ToolResult { name: "Schedules".to_string(), ok, data }
}

/// Run one call: validate, then hand it to the host. The engine adds the run's
/// model and folder as defaults (`model`, `workdir`) before calling this.
pub async fn run_action(args: &serde_json::Value, hook: Option<&ScheduleHook>) -> ToolResult {
    let act = action(args);
    if !ACTIONS.contains(&act.as_str()) {
        return result(false, serde_json::json!({ "error": format!("unknown action {act:?}"), "actions": ACTIONS }));
    }
    let Some(hook) = hook else {
        return result(false, serde_json::json!({
            "error": "scheduled tasks are only available in the CyberNeurova desktop app",
            "note": "Tell the user they can set this up from the desktop app (Schedules).",
        }));
    };
    if act == "create" {
        if let Err(e) = validate_create(args) {
            return result(false, serde_json::json!({ "error": e }));
        }
    } else if act != "list" && args.get("id").and_then(|v| v.as_str()).is_none_or(|s| s.trim().is_empty()) {
        return result(false, serde_json::json!({ "error": "`id` is required: take it from `list`" }));
    }
    match hook(args.clone()).await {
        Ok(data) => result(true, data),
        Err(e) => result(false, serde_json::json!({ "error": e })),
    }
}

/// Registry entry (dispatch is intercepted by the engine, like `AppSettings`).
pub struct Schedules;

#[async_trait::async_trait]
impl Tool for Schedules {
    fn name(&self) -> &'static str {
        "Schedules"
    }
    fn description(&self) -> &'static str {
        "The app's scheduled tasks: a prompt that runs ON ITS OWN on this device, every N minutes, daily at a \
         time (the user's local time), or once, each run in a new chat with a notification. Use it when the user \
         asks for something recurring or later (\"every morning\", \"nightly\", \"remind me Friday\"). Actions: \
         list; create {name, prompt, schedule, surface?, workdir?}; pause / resume / delete / run_now {id}. Write \
         `prompt` as a complete, standalone instruction. Creating or changing one asks the user first. Confirm \
         what you set up (name, when) in your reply."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"action": "create", "id": "", "name": "Morning news brief", "prompt": "Summarise today's top AI news in 5 bullets.", "schedule": {"kind": "daily", "hour": 7, "minute": 30, "minutes": 60, "at": ""}, "surface": "research", "workdir": ""}"#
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
    fn creating_or_changing_asks_listing_does_not() {
        assert!(!is_change(&json!({ "action": "list" })));
        for a in ["create", "pause", "resume", "delete", "run_now"] {
            assert!(is_change(&json!({ "action": a })), "{a}");
        }
        let s = permission_summary(&json!({ "action": "create", "name": "Nightly tests", "schedule": { "kind": "daily", "hour": 2, "minute": 0 } }));
        assert_eq!(s, "Create a scheduled task \"Nightly tests\" (daily at 02:00)");
    }

    #[test]
    fn a_bad_create_is_explained_before_the_host_sees_it() {
        let bad = |a: serde_json::Value| validate_create(&a).unwrap_err();
        assert!(bad(json!({ "prompt": "x", "schedule": { "kind": "daily", "hour": 7, "minute": 0 } })).contains("name"));
        assert!(bad(json!({ "name": "n", "prompt": "x", "schedule": { "kind": "daily", "hour": 25, "minute": 0 } })).contains("0-23"));
        assert!(bad(json!({ "name": "n", "prompt": "x", "schedule": { "kind": "once", "at": "tomorrow" } })).contains("RFC 3339"));
        assert!(bad(json!({ "name": "n", "prompt": "x", "schedule": { "kind": "weekly" } })).contains("interval, daily or once"));
        assert!(validate_create(&json!({ "name": "n", "prompt": "x", "schedule": { "kind": "interval", "minutes": 30 } })).is_ok());
    }

    #[tokio::test]
    async fn without_the_desktop_it_says_so() {
        let r = run_action(&json!({ "action": "list" }), None).await;
        assert!(!r.ok);
        assert!(r.data["error"].as_str().unwrap().contains("desktop app"));
    }

    #[tokio::test]
    async fn the_host_does_the_work() {
        let hook: ScheduleHook = Arc::new(|args: serde_json::Value| {
            Box::pin(async move { Ok(json!({ "did": args["action"] })) })
        });
        let r = run_action(&json!({ "action": "pause", "id": "abc" }), Some(&hook)).await;
        assert!(r.ok);
        assert_eq!(r.data["did"], "pause");
        let missing = run_action(&json!({ "action": "delete" }), Some(&hook)).await;
        assert!(!missing.ok, "an id is required");
    }
}
