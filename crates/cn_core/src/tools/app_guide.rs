//! The guide text (`app_guide.md`) is code-verified against the UI and served by
//! topic, so it costs nothing per iteration until it's asked for. `state` adds
//! live facts from this machine (preferences, connectors, methods).

use super::{Tool, ToolResult};

const GUIDE: &str = include_str!("app_guide.md");

/// `(key, title, body)` for each `## key: Title` section of the guide.
fn sections() -> Vec<(&'static str, &'static str, &'static str)> {
    let mut out = Vec::new();
    let mut rest = GUIDE;
    while let Some(at) = rest.find("## ") {
        let after = &rest[at + 3..];
        let head_end = after.find('\n').unwrap_or(after.len());
        let head = &after[..head_end];
        let body_start = (head_end + 1).min(after.len());
        let next = after[body_start..].find("\n## ").map(|i| body_start + i + 1).unwrap_or(after.len());
        if let Some((key, title)) = head.split_once(':') {
            out.push((key.trim(), title.trim(), after[body_start..next].trim()));
        }
        rest = &after[next..];
    }
    out
}

/// Live, machine-local facts the guide can't know statically.
fn live_state() -> serde_json::Value {
    // What runs actually get, which a mode written to the file doesn't change.
    let p = crate::preferences::Preferences::load().with_checked_mode();
    let permission = if p.permission_bypass {
        "Bypass"
    } else if p.approval_ask_all {
        "Ask"
    } else {
        "Auto"
    };
    let connectors: Vec<serde_json::Value> = crate::mcp::load_servers()
        .into_iter()
        .map(|s| serde_json::json!({ "name": s.name, "enabled": s.enabled, "for": s.description }))
        .collect();
    let methods = crate::methods::list();
    let connected = crate::browser_bridge::is_connected();
    let browser = serde_json::json!({
        "connected": connected,
        "browsers": crate::browser_bridge::browsers(),
        "refused": crate::browser_bridge::last_peer_error().map(|(code, message)| serde_json::json!({ "code": code, "message": message })),
        "tools": if connected && p.browser_control { "mcp__browser__* (the user's own signed-in browser)" } else { "none: the built-in Browser tool only" },
    });
    serde_json::json!({
        "permission_mode": permission,
        "sandbox": { "allowed": p.sandbox_enabled, "force_all": p.sandbox_force_all },
        "browser_control": p.browser_control,
        "users_browser": browser,
        "remote_control": p.remote_control,
        "run_in_background": p.background_run,
        "notifications": p.notifications_enabled,
        "plan_before_build": p.plan_before_build,
        "language": p.language,
        "mcp_connectors": connectors,
        "methods": { "count": methods.len(), "profile": methods.iter().filter(|m| m.category == crate::methods::PROFILE).count() },
        "note": "Local settings on this machine. The plan/tier and account data are not included.",
    })
}

pub struct AppGuide;
impl AppGuide {
    pub fn new() -> Self {
        Self
    }
}
impl Default for AppGuide {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Tool for AppGuide {
    fn name(&self) -> &'static str {
        "AppGuide"
    }
    fn description(&self) -> &'static str {
        "The manual for THIS app (CyberNeurova Desktop): where every feature and \
         setting is and how to use it — surfaces, Settings sections, connectors/MCP, \
         permission modes and approvals, the composer and slash commands, dock \
         panels and the session rail, Remote Control, Co-workers, shortcuts. Use it \
         when the user asks how to do something in the app, or when THEY must act \
         in the app (turn something on, add a connector) — then guide them with the \
         exact labels. topic=\"state\" returns what's set up on this machine right \
         now (permission mode, sandbox, browser control, connectors, methods). \
         topic=\"health\" is the app's report on its OWN harness this session: \
         warnings/errors and harness events (loop guards, retries, compaction, \
         timeouts) from its log, grouped, each with the source file it comes from \
         and a likely cause. Use it when the user asks how you or the app are running \
         or where a problem comes from. No topic lists the topics; `query` searches."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"topic": "connectors"}"#
    }
    fn parameters(&self) -> serde_json::Value {
        let keys: Vec<&str> = sections().iter().map(|s| s.0).chain(["state", "health"]).collect();
        serde_json::json!({
            "type": "object",
            "properties": {
                "topic": {"type": "string", "enum": keys, "description": "A guide topic, \"state\" for this machine's live setup, or \"health\" for the app's own harness report."},
                "query": {"type": "string", "description": "Words to search for across the guide (e.g. \"mcp server\", \"stop asking\")."}
            }
        })
    }
    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let topic = args.get("topic").and_then(|v| v.as_str()).unwrap_or("").trim().to_lowercase();
        let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("").trim().to_lowercase();
        let all = sections();
        let ok = |data| ToolResult { name: "AppGuide".to_string(), ok: true, data };
        if topic == "state" {
            return ok(live_state());
        }
        if topic == "health" {
            return ok(super::app_health::health_report());
        }
        if let Some((key, title, body)) = all.iter().find(|s| s.0 == topic) {
            return ok(serde_json::json!({ "topic": key, "title": title, "guide": body,
                "note": "Guide the user with these exact labels and paths. Don't claim you changed a setting yourself unless a tool did it." }));
        }
        if !query.is_empty() {
            let words: Vec<&str> = query.split_whitespace().filter(|w| w.len() > 1).collect();
            let mut hits: Vec<(usize, String)> = Vec::new();
            for (key, _, body) in &all {
                for line in body.lines() {
                    let l = line.to_lowercase();
                    let score = words.iter().filter(|w| l.contains(*w)).count();
                    if score > 0 {
                        hits.push((score, format!("[{key}] {}", line.trim())));
                    }
                }
            }
            hits.sort_by(|a, b| b.0.cmp(&a.0));
            if !hits.is_empty() {
                return ok(serde_json::json!({
                    "query": query,
                    "matches": hits.into_iter().take(12).map(|h| h.1).collect::<Vec<_>>(),
                    "note": "Read the full topic for steps: AppGuide {topic}.",
                }));
            }
        }
        ok(serde_json::json!({
            "topics": all.iter().map(|(k, t, _)| format!("{k}: {t}")).chain([
                "state: what's set up on this machine right now".to_string(),
                "health: how the app itself is running this session (its own warnings, errors and harness events, with source files)".to_string(),
            ]).collect::<Vec<_>>(),
            "note": if topic.is_empty() && query.is_empty() { "Pick a topic." } else { "No exact match — pick a topic." },
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_section_parses_with_a_body() {
        let s = sections();
        let keys: Vec<&str> = s.iter().map(|x| x.0).collect();
        for want in ["surfaces", "settings", "connectors", "permissions", "composer", "dock", "remote", "botchat", "shortcuts", "outputs"] {
            assert!(keys.contains(&want), "missing topic {want}: {keys:?}");
        }
        for (k, t, b) in &s {
            assert!(!t.is_empty() && b.len() > 80, "{k} is thin");
            assert!(!b.contains("\n## "), "{k} swallowed the next section");
        }
    }

    #[tokio::test]
    async fn topic_query_and_index() {
        let g = AppGuide::new();
        let r = g.run(serde_json::json!({"topic": "connectors"})).await;
        assert!(r.data["guide"].as_str().unwrap().contains("Add connector"));
        let r = g.run(serde_json::json!({"query": "mcp server"})).await;
        assert!(r.data["matches"].as_array().map_or(false, |m| !m.is_empty()));
        let r = g.run(serde_json::json!({})).await;
        assert!(r.data["topics"].as_array().unwrap().len() >= 11);
        let r = g.run(serde_json::json!({"topic": "state"})).await;
        assert!(r.data["permission_mode"].is_string());
    }

    #[test]
    fn schema_lists_the_topics() {
        let p = AppGuide::new().parameters();
        let e = p["properties"]["topic"]["enum"].as_array().unwrap();
        assert!(e.iter().any(|v| v == "state") && e.iter().any(|v| v == "permissions"));
    }
}
