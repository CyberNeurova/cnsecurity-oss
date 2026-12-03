//! The shared problem-solving protocol, served at
//! `GET /api/oauth/v1/agent/protocol` (public, versioned, ETag'd). One definition
//! for the desktop, CLI, mobile and web: the rule text, the private `Assess`
//! tool's description and schema, when to ask for the check, and the chip text.
//!
//! API-driven like `/models`: [`current`] is the last copy fetched (kept on disk
//! at `~/.cyberneurova/agent-protocol.json`, so a start offline still has it),
//! else the built-in copy below. [`refresh_if_stale`] re-fetches at most every
//! 5 minutes (the server's `max-age`), with `If-None-Match`.
//!
//! Test builds always use the built-in copy: prompt-size and schema tests must
//! not depend on what the server serves today.

use std::sync::{Arc, RwLock};

/// When the engine asks for the check.
#[derive(Debug, Clone, PartialEq)]
pub struct Triggers {
    pub start: bool,
    pub after_failure: bool,
    /// Failed steps in a row before a firmer STOP AND CHECK.
    pub repeated_failures: usize,
    /// Steps without progress before the check.
    pub no_progress_steps: usize,
}

#[derive(Debug, Clone)]
pub struct Protocol {
    /// 0 = the built-in copy.
    pub version: u64,
    pub rule: String,
    pub tool_description: String,
    pub tool_parameters: serde_json::Value,
    pub triggers: Triggers,
    pub chip: String,
}

/// Desktop-only addendum to the served rule: the names of this app's tools.
const DESKTOP_ADDENDUM: &str = "On this app, ask the owner with `AskUser`; with several tasks, finish the ones \
you can and mark the blocked one `fail`.";

/// The longest served rule we'll put in the prompt (the prompt has a hard
/// budget). A longer one falls back to the built-in copy.
const MAX_RULE_CHARS: usize = 2_400;

impl Protocol {
    pub fn builtin() -> Self {
        Protocol {
            version: 0,
            rule: crate::tools::PROBLEM_SOLVING.to_string(),
            tool_description: crate::tools::assess::BUILTIN_DESCRIPTION.to_string(),
            tool_parameters: crate::tools::assess::builtin_parameters(),
            triggers: Triggers { start: true, after_failure: true, repeated_failures: 2, no_progress_steps: 3 },
            chip: "Thinking it through".into(),
        }
    }

    /// The served JSON, or `None` when it's missing what we need or too long.
    pub fn from_served(v: &serde_json::Value) -> Option<Self> {
        let rule = v.get("rule")?.as_str()?.trim();
        let tool = v.get("tool")?;
        if tool.get("name")?.as_str()? != crate::tools::assess::NAME || rule.is_empty() || rule.chars().count() > MAX_RULE_CHARS {
            return None;
        }
        let params = tool.get("parameters")?;
        if params.get("type")?.as_str()? != "object" {
            return None;
        }
        let builtin = Self::builtin();
        let t = v.get("triggers");
        let flag = |k: &str, d: bool| t.and_then(|t| t.get(k)).and_then(|x| x.as_bool()).unwrap_or(d);
        let num = |k: &str, d: usize| t.and_then(|t| t.get(k)).and_then(|x| x.as_u64()).map_or(d, |n| (n as usize).clamp(1, 20));
        Some(Protocol {
            version: v.get("version").and_then(|x| x.as_u64()).unwrap_or(1),
            rule: format!("{rule}\n{DESKTOP_ADDENDUM}"),
            tool_description: tool.get("description").and_then(|d| d.as_str()).map_or(builtin.tool_description.clone(), str::to_string),
            tool_parameters: params.clone(),
            triggers: Triggers {
                start: flag("start", true),
                after_failure: flag("afterFailure", true),
                repeated_failures: num("repeatedFailures", builtin.triggers.repeated_failures),
                no_progress_steps: num("noProgressSteps", builtin.triggers.no_progress_steps),
            },
            chip: v
                .get("display")
                .and_then(|d| d.get("chip"))
                .and_then(|c| c.as_str())
                .filter(|c| !c.trim().is_empty())
                .map_or(builtin.chip, str::to_string),
        })
    }
}

/// Test builds use the built-in copy, unless a LIVE test opts into the served
/// one (`CN_LIVE_PROTOCOL=1`).
fn builtin_only() -> bool {
    cfg!(test) && std::env::var_os("CN_LIVE_PROTOCOL").is_none()
}

struct Cache {
    protocol: Arc<Protocol>,
    etag: Option<String>,
    fetched: Option<std::time::Instant>,
}

static CACHE: RwLock<Option<Cache>> = RwLock::new(None);

fn disk_path() -> Option<std::path::PathBuf> {
    crate::paths::cn_home().map(|h| h.join("agent-protocol.json"))
}

/// The protocol in force: the last served copy, else the built-in one.
pub fn current() -> Arc<Protocol> {
    if builtin_only() {
        return Arc::new(Protocol::builtin());
    }
    if let Some(c) = CACHE.read().ok().and_then(|g| g.as_ref().map(|c| c.protocol.clone())) {
        return c;
    }
    // First use: the copy saved by an earlier run, if any.
    let saved = disk_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
    let etag = saved.as_ref().and_then(|v| v.get("_etag")).and_then(|e| e.as_str()).map(String::from);
    let protocol = Arc::new(saved.as_ref().and_then(Protocol::from_served).unwrap_or_else(Protocol::builtin));
    if let Ok(mut g) = CACHE.write() {
        if g.is_none() {
            *g = Some(Cache { protocol: protocol.clone(), etag, fetched: None });
        }
    }
    protocol
}

/// Re-fetch when the copy is older than 5 minutes (or never fetched). Errors
/// keep the current copy; it's prompt config, never worth failing a run over.
pub async fn refresh_if_stale() {
    if builtin_only() {
        return;
    }
    let _ = current();
    let (etag, fresh) = CACHE
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|c| (c.etag.clone(), c.fetched.is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(300)))))
        .unwrap_or((None, false));
    if fresh {
        return;
    }
    let mark_fetched = || {
        if let Ok(mut g) = CACHE.write() {
            if let Some(c) = g.as_mut() {
                c.fetched = Some(std::time::Instant::now());
            }
        }
    };
    let Ok(client) = reqwest::Client::builder().timeout(std::time::Duration::from_secs(10)).build() else { return };
    let url = format!("{}/api/oauth/v1/agent/protocol", crate::auth::config::AUTH_BASE_URL);
    let mut req = client.get(&url);
    if let Some(e) = etag.as_deref() {
        req = req.header(reqwest::header::IF_NONE_MATCH, e);
    }
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            log::info!("[protocol] couldn't fetch the agent protocol ({e}); keeping the current copy");
            mark_fetched();
            return;
        }
    };
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED || !resp.status().is_success() {
        mark_fetched();
        return;
    }
    let new_etag = resp.headers().get(reqwest::header::ETAG).and_then(|v| v.to_str().ok()).map(String::from);
    let Ok(mut body) = resp.json::<serde_json::Value>().await else {
        mark_fetched();
        return;
    };
    let Some(protocol) = Protocol::from_served(&body) else {
        log::warn!("[protocol] the served agent protocol isn't usable here; keeping the current copy");
        mark_fetched();
        return;
    };
    log::info!("[protocol] agent protocol v{} in force", protocol.version);
    if let (Some(p), Some(e)) = (disk_path(), new_etag.as_deref()) {
        body["_etag"] = serde_json::Value::String(e.to_string());
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(p, serde_json::to_vec(&body).unwrap_or_default());
    }
    if let Ok(mut g) = CACHE.write() {
        *g = Some(Cache { protocol: Arc::new(protocol), etag: new_etag, fetched: Some(std::time::Instant::now()) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn served() -> serde_json::Value {
        serde_json::json!({
            "version": 3,
            "rule": "PROBLEM-SOLVING PROTOCOL (private). Answer four questions with Assess.",
            "tool": { "name": "Assess", "description": "Private self-check.", "parameters": { "type": "object", "properties": {} } },
            "triggers": { "start": false, "afterFailure": true, "repeatedFailures": 3, "noProgressSteps": 4 },
            "display": { "chip": "Working it out", "showNotes": false }
        })
    }

    /// The served copy is used as given, plus the desktop's own tool names.
    #[test]
    fn a_served_protocol_is_read() {
        let p = Protocol::from_served(&served()).expect("usable");
        assert_eq!(p.version, 3);
        assert!(p.rule.starts_with("PROBLEM-SOLVING PROTOCOL"));
        assert!(p.rule.contains("AskUser"), "the desktop addendum");
        assert_eq!(p.tool_description, "Private self-check.");
        assert_eq!(p.triggers, Triggers { start: false, after_failure: true, repeated_failures: 3, no_progress_steps: 4 });
        assert_eq!(p.chip, "Working it out");
    }

    /// Anything unusable falls back to the built-in copy rather than breaking runs.
    #[test]
    fn an_unusable_protocol_is_refused() {
        let mut v = served();
        v["tool"]["name"] = "Think".into();
        assert!(Protocol::from_served(&v).is_none(), "another tool name");
        let mut v = served();
        v["rule"] = "x".repeat(MAX_RULE_CHARS + 1).into();
        assert!(Protocol::from_served(&v).is_none(), "too long for the prompt budget");
        assert!(Protocol::from_served(&serde_json::json!({})).is_none());
        if std::env::var_os("CN_LIVE_PROTOCOL").is_none() {
            assert_eq!(current().version, 0, "tests use the built-in copy");
        }
    }
}
