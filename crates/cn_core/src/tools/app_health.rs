//! Source: the host's `app.log` since the last `[startup]` marker (this run of
//! the app). Every log line carries its Rust module path (`[WARN] cn_core::
//! engine::compaction: …`), so each problem is reported with the source file it
//! came from, grouped and counted, plus a plain-language suspect where a known
//! pattern matches.

use std::collections::HashMap;

/// Most problem groups returned (the busiest first).
const MAX_PROBLEMS: usize = 15;
/// Most harness-event groups returned.
const MAX_EVENTS: usize = 12;
/// Read at most this much of the log's tail (it rotates at ~5 MB).
const MAX_READ_BYTES: u64 = 2 * 1024 * 1024;

/// INFO lines that are harness decisions worth seeing in a self-check (the
/// engine's loop guards, recoveries, compaction, retries), not routine chatter.
const HARNESS_WORDS: &[&str] = &[
    "loop", "nudge", "stall", "compaction", "compact", "retry", "retrying", "downgrade",
    // Not "fallback": startup lines describe their fallbacks ("server fallback").
    "recover", "timed out", "timeout", "blocked", "truncat", "cancel", "watchdog",
    "oom", "memory guard", "reconnect", "rate limit", "429", "524",
];

/// Known patterns → what they usually mean. First match wins; lowercase.
const SUSPECTS: &[(&str, &str)] = &[
    ("network error", "The app couldn't reach the server (offline, VPN/proxy, DNS, or the server is down). Not a code bug unless it persists while the network is fine."),
    ("524", "The server timed out generating a reply (Cloudflare 524): a slow or overloaded model, or a very large request."),
    ("429", "Rate limited by the server: too many requests in a short time (many parallel agents or retries)."),
    ("rate limit", "Rate limited by the server: too many requests in a short time (many parallel agents or retries)."),
    ("401", "The session token was rejected: the sign-in expired or was revoked."),
    ("keyring", "The OS keyring (where the sign-in is stored) was locked or unavailable."),
    ("downgrade", "Native tool calling was switched off for this model after a failed probe, so tools run through a text fallback: slower and less reliable."),
    ("compaction", "The conversation was compacted to fit the context window; detail from early in the chat may be lost."),
    ("loop", "A loop guard fired: the agent repeated the same action without progress."),
    ("stall", "A stall watchdog fired: no output or progress for a long time."),
    ("finish_reason=length", "A reply hit the output-token limit and was cut off mid-way."),
    ("cut off", "A reply or tool call was cut off before it finished."),
    ("timed out", "Something took longer than its time limit (a command, a page load, or a server call)."),
    ("timeout", "Something took longer than its time limit (a command, a page load, or a server call)."),
    ("parse", "A response couldn't be parsed: malformed JSON or tool arguments from the model or server."),
    ("persist", "Saving the chat to the cloud failed; the local copy is still there."),
    ("permission", "A file or folder couldn't be accessed (permissions), or an approval was denied."),
    ("cdp", "The embedded browser's control socket (CDP) failed: the browser didn't start or exited."),
    ("webview", "The app's window renderer (WebView) reported a problem."),
    ("panick", "Code panicked (a crash in one task). This is a bug: report the source file."),
];

/// Rust module path → the source file it's in (best guess: `x.rs` or `x/mod.rs`).
pub(crate) fn source_file(target: &str) -> String {
    let mut parts = target.split("::");
    let krate = parts.next().unwrap_or("");
    let rest: Vec<&str> = parts.collect();
    let root = match krate {
        "cn_core" => "crates/cn_core/src",
        "cyberneurova_tauri_lib" | "cyberneurova_tauri" => "src-tauri/src",
        // A dependency or a custom log target (e.g. `cyberneurova::oauth`).
        _ => return target.to_string(),
    };
    if rest.is_empty() {
        return format!("{root}/lib.rs");
    }
    format!("{root}/{}.rs", rest.join("/"))
}

/// A log line split into level, module path, and message.
fn parse_line(line: &str) -> Option<(&str, &str, &str)> {
    let rest = line.strip_prefix('[')?;
    let (level, rest) = rest.split_once("] ")?;
    let (target, msg) = rest.split_once(": ")?;
    if target.contains(' ') {
        return None;
    }
    Some((level, target, msg))
}

/// The message with numbers, ids and paths blurred, so the same problem with a
/// different chat id / count groups together. Char-safe.
fn signature(msg: &str) -> String {
    let mut out = String::new();
    let mut in_num = false;
    for c in msg.chars().take(140) {
        if c.is_ascii_hexdigit() && (c.is_ascii_digit() || in_num) {
            if !in_num {
                out.push('#');
            }
            in_num = true;
        } else {
            in_num = false;
            out.push(c);
        }
    }
    out
}

fn suspect(msg: &str) -> Option<&'static str> {
    let m = msg.to_lowercase();
    SUSPECTS.iter().find(|(k, _)| has_word(&m, k)).map(|(_, s)| *s)
}

/// `kw` at the START of a word in `hay` (both lowercase): "stall" matches
/// "stalled" but not "installed", "429" not "14290".
fn has_word(hay: &str, kw: &str) -> bool {
    hay.match_indices(kw).any(|(i, _)| !hay[..i].chars().next_back().is_some_and(char::is_alphanumeric))
}

/// The lines of this run of the app: everything after the last `[startup]`.
fn this_session(log: &str) -> Vec<&str> {
    let lines: Vec<&str> = log.lines().collect();
    let start = lines.iter().rposition(|l| l.contains("[startup] CyberNeurova")).map(|i| i + 1).unwrap_or(0);
    lines[start..].to_vec()
}

struct Group {
    level: String,
    target: String,
    sample: String,
    count: u64,
    last_line: usize,
}

/// Build the health report from log text. Pure (unit-tested).
pub(crate) fn report_from_log(log: &str) -> serde_json::Value {
    let lines = this_session(log);
    let total = lines.len();
    let mut problems: HashMap<String, Group> = HashMap::new();
    let mut events: HashMap<String, Group> = HashMap::new();
    for (i, line) in lines.iter().enumerate() {
        // The dedup line "  … previous line repeated N more times" adds to the
        // group of the line above it.
        if let Some(n) = line.trim_start().strip_prefix("\u{2026} previous line repeated ") {
            let n: u64 = n.split_whitespace().next().and_then(|d| d.parse().ok()).unwrap_or(0);
            if let Some(prev) = lines.get(i.wrapping_sub(1)).and_then(|l| parse_line(l)) {
                let key = format!("{}|{}", prev.1, signature(prev.2));
                if let Some(g) = problems.get_mut(&key).or_else(|| events.get_mut(&key)) {
                    g.count += n;
                }
            }
            continue;
        }
        let Some((level, target, msg)) = parse_line(line) else { continue };
        let is_problem = level == "WARN" || level == "ERROR";
        let lower = msg.to_lowercase();
        if !is_problem && !HARNESS_WORDS.iter().any(|w| has_word(&lower, w)) {
            continue;
        }
        let key = format!("{target}|{}", signature(msg));
        let map = if is_problem { &mut problems } else { &mut events };
        let g = map.entry(key).or_insert_with(|| Group {
            level: level.to_string(),
            target: target.to_string(),
            sample: String::new(),
            count: 0,
            last_line: 0,
        });
        g.count += 1;
        g.last_line = i;
        g.sample = msg.chars().take(300).collect();
    }
    let render = |map: HashMap<String, Group>, cap: usize| -> Vec<serde_json::Value> {
        let mut v: Vec<Group> = map.into_values().collect();
        // Errors first, then the most frequent, then the most recent.
        v.sort_by(|a, b| {
            (b.level == "ERROR").cmp(&(a.level == "ERROR")).then(b.count.cmp(&a.count)).then(b.last_line.cmp(&a.last_line))
        });
        v.into_iter()
            .take(cap)
            .map(|g| {
                let mut o = serde_json::json!({
                    "level": g.level,
                    "count": g.count,
                    "source": source_file(&g.target),
                    "module": g.target,
                    "message": g.sample,
                    "lines_ago": total.saturating_sub(g.last_line + 1),
                });
                if let Some(s) = suspect(&g.sample) {
                    o["suspect"] = serde_json::Value::String(s.to_string());
                }
                o
            })
            .collect()
    };
    let n_problems = problems.len();
    serde_json::json!({
        "session_lines": total,
        "problem_kinds": n_problems,
        "problems": render(problems, MAX_PROBLEMS),
        "harness_events": render(events, MAX_EVENTS),
        "how_to_report": "Report on the app's own harness, not just the task: list each problem with \
            its count, what it most likely means (`suspect`, or your own reading of the message), and \
            the `source` file it comes from. Separate app/harness faults from network or server ones \
            and from your own behaviour in this chat (loops, retries, cut-off replies). Say what the \
            log can't tell you. `lines_ago` is how recent it is (0 = the latest line). Source paths \
            are relative to the CyberNeurova Desktop repo; a module may live in `<name>/mod.rs`.",
    })
}

/// The health report for this run of the app, or a note when there's no log.
pub fn health_report() -> serde_json::Value {
    use std::io::{Read, Seek, SeekFrom};
    log::logger().flush();
    let path = crate::paths::logs_dir().join("app.log");
    let Ok(mut f) = std::fs::File::open(&path) else {
        return serde_json::json!({
            "note": format!("No app log at {} — this surface may not write one (the CLI and the phone don't).", path.display()),
        });
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len > MAX_READ_BYTES {
        let _ = f.seek(SeekFrom::Start(len - MAX_READ_BYTES));
    }
    let mut bytes = Vec::new();
    let _ = f.read_to_end(&mut bytes);
    // The tail may start mid-character; lossy decoding only touches that edge.
    let text = String::from_utf8_lossy(&bytes);
    let mut report = report_from_log(&text);
    report["log"] = serde_json::Value::String(path.display().to_string());
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "\
[WARN] cn_core::api::chats: [old] from an earlier run
[INFO] cyberneurova_tauri_lib: [startup] CyberNeurova 0.1.70 pid=1
[INFO] cn_core::agent_protocol: [protocol] agent protocol v1 in force
[INFO] cyberneurova_tauri_lib::commands::window: [webview] renderer watch installed
[INFO] cn_core::tools::web_search: using HybridSearchClient (on-device first, server fallback)
[WARN] cyberneurova_tauri_lib::commands::models: [list_models] models fetch failed: Network error: error sending request
  \u{2026} previous line repeated 74 more times
[INFO] cn_core::engine: [loop] blocked-loop detector fired after 4 identical calls
[ERROR] cn_core::engine::compaction: compaction failed for chat 9f3a2b: Ошибка разбора
[WARN] cyberneurova_tauri_lib::commands::models: [list_models] models fetch failed: Network error: error sending request
";

    #[test]
    fn reports_only_this_session_grouped_with_sources() {
        let r = report_from_log(LOG);
        let problems = r["problems"].as_array().unwrap();
        // The pre-startup warning is from an earlier run of the app.
        assert!(!problems.iter().any(|p| p["message"].as_str().unwrap().contains("[old]")));
        // Errors come first.
        assert_eq!(problems[0]["level"], "ERROR");
        assert_eq!(problems[0]["source"], "crates/cn_core/src/engine/compaction.rs");
        // 2 lines + 74 repeats, grouped, with the host file and a suspect.
        let net = problems.iter().find(|p| p["module"] == "cyberneurova_tauri_lib::commands::models").unwrap();
        assert_eq!(net["count"], 76);
        assert_eq!(net["source"], "src-tauri/src/commands/models.rs");
        assert!(net["suspect"].as_str().unwrap().contains("server"));
        // A harness INFO decision is surfaced as an event; routine INFO is not.
        let events = r["harness_events"].as_array().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["source"], "crates/cn_core/src/engine.rs");
    }

    #[test]
    fn source_file_maps_crates_and_leaves_others() {
        assert_eq!(source_file("cn_core::tools::shell_exec"), "crates/cn_core/src/tools/shell_exec.rs");
        assert_eq!(source_file("cyberneurova_tauri_lib"), "src-tauri/src/lib.rs");
        assert_eq!(source_file("cyberneurova::oauth"), "cyberneurova::oauth");
    }

    #[test]
    fn ids_and_counts_group_together() {
        assert_eq!(signature("chat 9f3a2b failed after 3 tries"), signature("chat 1c0d77 failed after 12 tries"));
    }
}
