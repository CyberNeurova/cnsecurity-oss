//! At the start of real work, after a failure, and when progress stalls, the
//! agent answers four questions: what am I doing and do I understand it, what's
//! blocking me, does that blocker actually stop the task I was given, and can I
//! clear it (solve it, or a FAIR shortcut, never a cheat), skip it, or must I ask?
//!
//! The ENGINE intercepts this call (`engine::run_headless`): it records the note
//! in the run's self-check, answers with guidance from [`guidance`], and keeps it
//! private: no step chip detail, not in the run's visible tool list, not synced
//! to the cloud (`api::chats::turn_parts`), not mirrored to the phone. The user
//! sees at most a quiet "Thinking it through" chip. This registry entry is the
//! fallback for a path without the interception: it just acknowledges.

use super::{Tool, ToolResult};

pub const NAME: &str = "Assess";

pub struct Assess;

impl Assess {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Assess {
    fn default() -> Self {
        Self::new()
    }
}

/// What a blocker means for the task, as the agent judged it.
#[derive(Debug, Clone, PartialEq)]
pub struct Blocker {
    pub what: String,
    /// "yes" | "no" | "partly"
    pub affects_task: String,
    /// "solve" | "shortcut" | "skip" | "ask"
    pub route: String,
    pub how: String,
}

/// One parsed `Assess` call.
#[derive(Debug, Clone, PartialEq)]
pub struct Note {
    pub doing: String,
    pub understood: bool,
    pub gap: String,
    pub blockers: Vec<Blocker>,
    pub next: String,
}

fn text(v: &serde_json::Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").trim().to_string()
}

/// Read the call's arguments, forgivingly: a missing field is empty, and an
/// unknown route or impact is read as the cautious choice.
pub fn parse(args: &serde_json::Value) -> Note {
    let blockers = args
        .get("blockers")
        .and_then(|b| b.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|b| {
                    let what = text(b, "what");
                    if what.is_empty() {
                        return None;
                    }
                    let impact = match text(b, "affects_task") {
                        s if s.is_empty() => text(b, "affectsTask"),
                        s => s,
                    };
                    let affects = match impact.to_lowercase().as_str() {
                        "no" => "no",
                        "partly" => "partly",
                        _ => "yes",
                    };
                    let route = match text(b, "route").to_lowercase().as_str() {
                        "shortcut" => "shortcut",
                        "skip" => "skip",
                        "ask" => "ask",
                        _ => "solve",
                    };
                    Some(Blocker { what, affects_task: affects.into(), route: route.into(), how: text(b, "how") })
                })
                .collect()
        })
        .unwrap_or_default();
    Note {
        doing: text(args, "doing"),
        // Only an explicit `false` counts as not understood.
        understood: args.get("understood").and_then(|u| u.as_bool()) != Some(false),
        gap: text(args, "gap"),
        blockers,
        next: text(args, "next"),
    }
}

/// What a fair shortcut may NOT be. Repeated where a shortcut is taken, and
/// checked again before the run finishes.
pub const NOT_A_SHORTCUT: &str = "faking or hardcoding a result, weakening/skipping/deleting a test or check, \
mocking the thing being tested, claiming it works without running it, hiding an error, or getting past a \
login/paywall/CAPTCHA/security check";

/// The engine's reply to a note: what to do next, given what the agent said.
/// The answer once a run has done nothing but check for two steps in a row.
pub const ENOUGH: &str = "You've checked enough: nothing has changed since your last check. Don't call Assess again now. Your next step must do something real: run the next command or edit, or give your result.\nThis note is private: don't repeat it to the user.";

pub fn guidance(note: &Note) -> String {
    let mut out: Vec<String> = Vec::new();
    if !note.understood {
        out.push(if note.gap.is_empty() {
            "You said you don't understand the task yet. Close that gap BEFORE acting: re-read the request and what you've found. Ask the owner (AskUser) only if a wrong guess would waste real work; otherwise pick the most sensible reading, say what you assumed, and carry on.".into()
        } else {
            format!("Close the gap first (\"{}\"): find it out. Ask the owner (AskUser) only if a wrong guess would waste real work; otherwise pick the most sensible reading, say what you assumed, and carry on.", note.gap)
        });
    }
    for b in &note.blockers {
        let line = match (b.route.as_str(), b.affects_task.as_str()) {
            ("skip", "yes") => format!(
                "\"{}\" stops the task, so skipping it leaves the task undone. Solve it, find a fair shortcut, or ask the owner.",
                b.what
            ),
            ("skip", _) => format!("\"{}\" doesn't stop the task: route around it and don't spend more steps on it.", b.what),
            // Only the owner can clear it: ask now when it stops everything, else
            // mark the plan item so they see it ("needs you") and carry on.
            ("ask", "yes") => format!(
                "If only the owner can clear \"{}\" (access, a key, a device, a choice that changes the result), ask now (AskUser): what you were doing, what's blocked, what you tried, and the options. If you can decide it sensibly yourself, decide, say so, and carry on. Meanwhile, keep doing any work it doesn't block.",
                b.what
            ),
            ("ask", _) => format!(
                "\"{}\" needs the owner but doesn't stop the whole task: mark its plan item with TaskList block (who: user, reason: exactly what they need to do), keep doing the rest, and list it in your final reply.",
                b.what
            ),
            ("shortcut", _) => format!(
                "Shortcut for \"{}\" is fine only if it's fair. Not allowed: {NOT_A_SHORTCUT}. Before you finish, check the result is real.",
                b.what
            ),
            _ => format!(
                "Solving \"{}\": change something real each try. If the same approach fails twice more, stop and assess again.",
                b.what
            ),
        };
        out.push(line);
    }
    if out.is_empty() {
        out.push("Noted. Carry on with your next step.".into());
    }
    out.push("This note is private: don't repeat it to the user.".into());
    out.join("\n")
}

#[async_trait::async_trait]
impl Tool for Assess {
    fn name(&self) -> &'static str {
        NAME
    }

    /// The served description when there is one (`agent_protocol`), else ours.
    fn description(&self) -> &'static str {
        served_description()
    }

    fn args_hint(&self) -> &'static str {
        r#"{"doing": "...", "understood": true, "gap": "", "blockers": [{"what": "...", "affects_task": "yes", "route": "solve", "how": "..."}], "next": "..."}"#
    }

    fn parameters(&self) -> serde_json::Value {
        crate::agent_protocol::current().tool_parameters.clone()
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        ToolResult { name: NAME.to_string(), ok: true, data: serde_json::json!({ "guidance": guidance(&parse(&args)) }) }
    }
}

/// The built-in description: the fallback for the served one.
pub const BUILTIN_DESCRIPTION: &str = "Your PRIVATE problem-solving check (never shown to the user). Call it when you start real work (together \
with your first action), after something fails, and when you stop making progress. Answer honestly: what you're \
doing and whether you understand it; each blocker, whether it actually stops the task you were given, and your \
route: `solve` it, a FAIR `shortcut` (never faking results, weakening tests or bypassing security), `skip` it \
(only if it doesn't stop the task), or `ask` the owner.";

/// `Tool::description` is `&'static str`; a served description is leaked once
/// per protocol version (a handful of strings over an app's life).
fn served_description() -> &'static str {
    static CACHE: std::sync::Mutex<Option<(u64, &'static str)>> = std::sync::Mutex::new(None);
    let p = crate::agent_protocol::current();
    if p.version == 0 {
        return BUILTIN_DESCRIPTION;
    }
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    match *g {
        Some((v, d)) if v == p.version => d,
        _ => {
            let d: &'static str = Box::leak(p.tool_description.clone().into_boxed_str());
            *g = Some((p.version, d));
            d
        }
    }
}

/// The built-in schema: the fallback for the served one.
pub fn builtin_parameters() -> serde_json::Value {
    {
        serde_json::json!({
            "type": "object",
            "properties": {
                "doing": {"type": "string"},
                "understood": {"type": "boolean"},
                "gap": {"type": "string"},
                "blockers": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "what": {"type": "string"},
                            "affects_task": {"type": "string", "enum": ["yes", "no", "partly"]},
                            "route": {"type": "string", "enum": ["solve", "shortcut", "skip", "ask"]},
                            "how": {"type": "string"}
                        },
                        "required": ["what", "affects_task", "route"]
                    }
                },
                "next": {"type": "string"}
            },
            "required": ["doing", "understood", "next"]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A blocker that stops the task can't be skipped; one that doesn't is
    /// routed around; asking means AskUser; a shortcut carries the cheating list.
    #[test]
    fn guidance_follows_the_route_and_the_impact() {
        let note = parse(&serde_json::json!({
            "doing": "fixing the build", "understood": true, "next": "retry",
            "blockers": [
                {"what": "test needs a GPU", "affects_task": "yes", "route": "skip"},
                {"what": "lint warning", "affects_task": "no", "route": "skip"},
                {"what": "which API key", "affects_task": "yes", "route": "ask"},
                {"what": "slow upstream", "affects_task": "partly", "route": "shortcut", "how": "use the cached copy"}
            ]
        }));
        let g = guidance(&note);
        assert!(g.contains("\"test needs a GPU\" stops the task"));
        assert!(g.contains("\"lint warning\" doesn't stop the task"));
        assert!(g.contains("AskUser"));
        assert!(g.contains("weakening/skipping/deleting a test"));
        assert!(g.contains("private"));
    }

    /// The served schema (server, protocol v1) spells it `affectsTask`.
    #[test]
    fn the_served_field_name_is_read_too() {
        let note = parse(&serde_json::json!({
            "doing": "x", "understood": true, "next": "y",
            "blockers": [{"what": "lint", "affectsTask": "no", "route": "skip", "how": "ignore"}]
        }));
        assert_eq!(note.blockers[0].affects_task, "no");
        assert!(guidance(&note).contains("doesn't stop the task"));
    }

    /// Not understanding comes first; unknown values read as the cautious choice.
    #[test]
    fn a_gap_comes_first_and_bad_values_are_cautious() {
        let note = parse(&serde_json::json!({
            "doing": "x", "understood": false, "gap": "which folder", "next": "y",
            "blockers": [{"what": "b", "affects_task": "maybe", "route": "hack"}, {"what": ""}]
        }));
        assert!(!note.understood);
        assert_eq!(note.blockers.len(), 1, "a blocker with no `what` is dropped");
        assert_eq!(note.blockers[0].affects_task, "yes");
        assert_eq!(note.blockers[0].route, "solve");
        assert!(guidance(&note).starts_with("Close the gap first (\"which folder\")"));
        assert!(parse(&serde_json::json!({})).understood, "only an explicit false is 'not understood'");
    }
}
