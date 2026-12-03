//! `AgentSwarm` tool — fan the SAME task out over a LIST of items, one parallel
//! sub-agent per item, and get a merged, per-item result envelope back.
//!
//! Where [`SpawnAgents`](super::spawn_agents) takes N hand-written prompts,
//! AgentSwarm takes ONE `prompt_template` (with a `{{item}}` placeholder) and an
//! `items[]` list, and renders one sub-agent per item. It's the "map a prompt
//! over a batch" shape: review N files, triage N advisories, port N modules.
//!
//! Like `SpawnAgents`, the real work is INTERCEPTED in
//! [`engine::run_headless`](crate::engine) (via `engine::run_agent_swarm`) — that
//! path has the parent context + cancel flag a stateless registry `Tool` can't
//! reach. This registry entry is the catalog/fallback only; its
//! [`run`](Tool::run) just reports the capability wasn't wired if it's ever hit.
//!
//! Phase 1 (this file): fan-out templating + validation + capped parallel
//! execution + per-task timeout + the `<agent_swarm_result>` envelope. Resume by
//! `agent_id` is Phase 2 (needs a session-scoped sub-agent store).

use super::{Tool, ToolResult};

/// Max sub-agents one swarm may fan out to (a device shares one backend account,
/// so this is well below the CLI's 128). Extra items past the cap are rejected.
pub const MAX_SWARM_AGENTS: usize = 64;

/// One rendered sub-agent: a stable id (for the envelope / future resume), the
/// `item` it was rendered from, and the prompt it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmSpec {
    pub agent_id: String,
    pub item: Option<String>,
    pub prompt: String,
}

/// A request to RESUME an existing sub-agent by its `agent_id` (from a prior
/// swarm's envelope) with a follow-up `prompt`. The engine resolves the id
/// against the session sub-agent store and re-runs it seeded with its history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeReq {
    pub agent_id: String,
    pub prompt: String,
}

/// A validated swarm ready to run: the human `description`, an optional per-child
/// `model` override, the rendered NEW-item specs, and any RESUME requests.
/// Resumes run before new items (matching the CLI).
#[derive(Debug, Clone)]
pub struct SwarmPlan {
    pub description: String,
    pub model: Option<String>,
    /// Optional child role hint (`explore` / `code` / …). The engine maps a few
    /// known names to a tool profile (e.g. an explore/review type → read-only
    /// tools); unknown/absent = the full toolset. Advisory, never an error.
    pub subagent_type: Option<String>,
    pub specs: Vec<SwarmSpec>,
    pub resumes: Vec<ResumeReq>,
    /// What was read leniently (a list sent as text, a missing description, …),
    /// shown in the result's note so the model sends the clean shape next time.
    pub notes: Vec<String>,
}

/// One child's finished state, for the result envelope.
pub struct SwarmChildResult {
    pub agent_id: String,
    pub item: Option<String>,
    /// `"completed" | "partial" | "failed" | "timed_out" | "stopped"`
    /// (`engine::orchestration::child_status`).
    pub outcome: &'static str,
    /// `"started" | "not_started"`.
    pub state: &'static str,
    pub body: String,
}

/// Parse + validate an `AgentSwarm` tool call into a runnable [`SwarmPlan`].
/// Ports the CLI's `createAgentSwarmSpecs`: `{{item}}` required when `items`
/// present, ≥2 items (unless resuming), combined ≤[`MAX_SWARM_AGENTS`], duplicate
/// rendered prompts rejected, `resume_agent_ids` (id→prompt) re-runs stored
/// children. `gen_id` supplies a stable id per NEW child (the engine passes a
/// uuid generator; tests pass a deterministic one).
pub fn build_swarm_specs(
    args: &serde_json::Value,
    mut gen_id: impl FnMut() -> String,
) -> Result<SwarmPlan, String> {
    let mut errors: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    // Resume requests: `resume_agent_ids` is an object { agentId: followupPrompt }.
    let mut resumes: Vec<ResumeReq> = Vec::new();
    if let Some(obj) = args.get("resume_agent_ids").and_then(|v| v.as_object()) {
        for (id, prompt) in obj {
            match prompt.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                Some(p) => resumes.push(ResumeReq { agent_id: id.clone(), prompt: p.to_string() }),
                None => errors.push(format!("resume_agent_ids[\"{id}\"] needs a non-empty follow-up prompt.")),
            }
        }
    }

    let model = opt_str(args, "model");
    let subagent_type = opt_str(args, "subagent_type");

    let (raw_items, from_key, as_text) = read_items(args);
    match from_key {
        Some(k) if k != "items" => notes.push(format!("read the item list from `{k}`; the field is `items`")),
        Some(_) if as_text => notes.push("`items` came as text, not an array; read it anyway".to_string()),
        _ => {}
    }
    // Repeats would render the same sub-agent twice: drop them.
    let mut seen_items = std::collections::HashSet::new();
    let total = raw_items.len();
    let items: Vec<Item> = raw_items.into_iter().filter(|i| seen_items.insert(i.key())).collect();
    if items.len() < total {
        notes.push(format!("dropped {} repeated item(s)", total - items.len()));
    }

    let template = TEMPLATE_KEYS.iter().find_map(|k| opt_str(args, k));
    let description = opt_str(args, "description").unwrap_or_else(|| {
        let basis: String = template.as_deref().unwrap_or("items").chars().take(60).collect();
        format!("{} item(s): {basis}", items.len())
    });

    if items.is_empty() && resumes.is_empty() {
        let empty_call = args.as_object().is_none_or(|o| o.is_empty());
        errors.push(if empty_call {
            "It got no arguments at all. A long call is often CUT OFF at the output limit before \
             its fields arrive: send at most ~20 items per call (several calls for a big batch)."
                .to_string()
        } else {
            "It got no items: give `items` as a list of strings (one sub-agent each), or \
             `resume_agent_ids` to continue earlier ones. A long list may have been CUT OFF at \
             the output limit: send at most ~20 items per call."
                .to_string()
        });
    }
    if items.len() + resumes.len() > MAX_SWARM_AGENTS {
        errors.push(format!(
            "{} sub-agents is over the cap of {MAX_SWARM_AGENTS}: split it into calls of {MAX_SWARM_AGENTS} or fewer.",
            items.len() + resumes.len()
        ));
    }
    if !errors.is_empty() {
        return Err(format!(
            "AgentSwarm can't run this call. {} A valid call: {SWARM_EXAMPLE}",
            errors.join(" ")
        ));
    }

    let template = match template {
        Some(t) => {
            let t = normalize_placeholder(&t);
            if t.contains("{{item}}") || item_field_re().is_match(&t) {
                Some(t)
            } else {
                notes.push("the template had no {{item}} placeholder, so each item was added after it".to_string());
                Some(format!("{t}\n\nYour item: {{{{item}}}}"))
            }
        }
        // No template: each item is a whole prompt of its own.
        None if !items.is_empty() => {
            notes.push("there was no `prompt_template`, so each item ran as its own prompt".to_string());
            Some("{{item}}".to_string())
        }
        None => None,
    };

    let mut specs = Vec::with_capacity(items.len());
    if let Some(template) = template {
        let mut seen = std::collections::HashSet::new();
        for item in items {
            let prompt = render(&template, &item);
            if seen.insert(prompt.clone()) {
                specs.push(SwarmSpec { agent_id: gen_id(), item: Some(item.label), prompt });
            } else {
                // Different items that render the same prompt: the template doesn't
                // use what tells them apart. Say so instead of losing one silently.
                notes.push(format!(
                    "item `{}` rendered the same prompt as an earlier one and didn't run: put the field that tells them apart in the template",
                    item.label
                ));
            }
        }
    }

    Ok(SwarmPlan { description, model, subagent_type, specs, resumes, notes })
}

/// A non-empty, trimmed string argument.
fn opt_str(args: &serde_json::Value, key: &str) -> Option<String> {
    args.get(key).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

/// Keys a model uses for the item list when it doesn't write `items`.
const ITEM_KEYS: &[&str] = &["items", "inputs", "targets", "list", "values", "files", "tasks", "item_list"];
/// Keys a model uses for the template when it doesn't write `prompt_template`.
const TEMPLATE_KEYS: &[&str] = &["prompt_template", "template", "prompt", "task", "instruction"];

/// The shape the errors point back to: one complete, valid call.
pub const SWARM_EXAMPLE: &str = r#"{"description": "Review 3 files", "prompt_template": "Review {{item}} and reply with a 2-line verdict.", "items": ["C:/proj/a.rs", "C:/proj/b.rs", "C:/proj/c.rs"], "subagent_type": "explore"}"#;

/// One item as text: a string as is, a number or bool as text, an object by its
/// most item-like field, else its JSON.
fn item_text(v: &serde_json::Value) -> Option<String> {
    let s = match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) => v.to_string(),
        serde_json::Value::Object(o) => ["item", "name", "path", "file", "value", "text", "id"]
            .iter()
            .find_map(|k| o.get(*k).and_then(|x| x.as_str()).map(String::from))
            .unwrap_or_else(|| v.to_string()),
        serde_json::Value::Array(_) => v.to_string(),
        serde_json::Value::Null => return None,
    };
    let s = s.trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// One item: how it reads (`label`) and what was sent (`value`). An object item
/// keeps all its fields: reduced to one (its `name`), two queue entries for the
/// same function in different files read as a repeat, and one silently never ran.
struct Item {
    label: String,
    value: serde_json::Value,
}

impl Item {
    /// What `{{item}}` becomes: the text for a plain item or a one-field object,
    /// else the whole object, so no field the sub-agent needs is lost.
    fn whole(&self) -> String {
        match &self.value {
            serde_json::Value::Object(o) if o.len() > 1 => self.value.to_string(),
            _ => self.label.clone(),
        }
    }

    /// What `{{item.<field>}}` becomes: that field of an object item; the item
    /// itself when it isn't an object or has no such field.
    fn field(&self, name: &str) -> String {
        match self.value.get(name) {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(v) if !v.is_null() => v.to_string(),
            _ => self.label.clone(),
        }
    }

    /// Two items are the same only if everything sent is the same.
    fn key(&self) -> String {
        self.value.to_string()
    }
}

/// `{{item.<field>}}` in a template.
fn item_field_re() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"\{\{\s*item\.(\w+)\s*\}\}").expect("valid"))
}

fn render(template: &str, item: &Item) -> String {
    let filled = item_field_re().replace_all(template, |c: &regex::Captures| item.field(&c[1]));
    filled.replace("{{item}}", &item.whole())
}

/// The item list in whatever shape it came: an array, a JSON array sent as a
/// STRING (a common native-call slip), or text with one item per line. Returns
/// the items in order (repeats included), the key they came from, and whether
/// they arrived as text rather than an array.
fn read_items(args: &serde_json::Value) -> (Vec<Item>, Option<&'static str>, bool) {
    let items = |a: &Vec<serde_json::Value>| -> Vec<Item> {
        a.iter().filter_map(|v| item_text(v).map(|label| Item { label, value: v.clone() })).collect()
    };
    for key in ITEM_KEYS {
        let Some(v) = args.get(*key) else { continue };
        let (list, as_text): (Vec<Item>, bool) = match v {
            serde_json::Value::Array(a) => (items(a), false),
            serde_json::Value::String(s) => match serde_json::from_str::<serde_json::Value>(s.trim()) {
                Ok(serde_json::Value::Array(a)) => (items(&a), true),
                _ => (
                    s.lines()
                        .map(|l| l.trim().trim_start_matches(['-', '*']).trim().to_string())
                        .filter(|l| !l.is_empty())
                        .map(|l| Item { value: serde_json::Value::String(l.clone()), label: l })
                        .collect(),
                    true,
                ),
            },
            _ => (Vec::new(), false),
        };
        if !list.is_empty() {
            return (list, Some(*key), as_text);
        }
    }
    (Vec::new(), None, false)
}

/// The item placeholder written the ways models write it (`{{ item }}`,
/// `{{items}}`, `{item}`), as the literal `{{item}}`.
fn normalize_placeholder(t: &str) -> String {
    let mut s = t.to_string();
    for v in ["{{ item }}", "{{item }}", "{{ item}}", "{{items}}", "{{ITEM}}", "{{Item}}"] {
        s = s.replace(v, "{{item}}");
    }
    if !s.contains("{{item}}") {
        if let Some(v) = ["{item}", "<item>", "[item]"].into_iter().find(|v| s.contains(v)) {
            s = s.replace(v, "{{item}}");
        }
    }
    s
}

/// Format the finished children into the CLI's `<agent_swarm_result>` envelope,
/// so a model reads swarm output identically across surfaces. `agent_id`s are
/// what a (future) resume call passes back.
pub fn format_swarm_envelope(description: &str, results: &[SwarmChildResult]) -> String {
    let count = |o: &str| results.iter().filter(|r| r.outcome == o).count();
    let (completed, failed) = (count("completed"), count("failed"));
    let mut summary = format!("completed: {completed}, failed: {failed}");
    for other in ["partial", "timed_out", "stopped"] {
        let n = count(other);
        if n > 0 {
            summary.push_str(&format!(", {other}: {n}"));
        }
    }
    let unfinished = results.len() - completed;

    let mut out = String::from("<agent_swarm_result>\n");
    out.push_str(&format!("  <description>{}</description>\n", xml_text(description)));
    out.push_str(&format!("  <summary>{}</summary>\n", xml_text(&summary)));
    if unfinished > 0 {
        out.push_str(
            "  <resume_hint>Some sub-agents didn't complete. Each one's row says what it got done. To finish them, pass their agent_ids as resume_agent_ids (they pick up where they stopped), or re-run just those items; or synthesize what you have and say what's missing.</resume_hint>\n",
        );
    }
    for r in results {
        let item_attr = r
            .item
            .as_deref()
            .map(|i| format!(" item=\"{}\"", xml_attr(i)))
            .unwrap_or_default();
        out.push_str(&format!(
            "  <subagent agent_id=\"{}\"{item_attr} state=\"{}\" outcome=\"{}\">{}</subagent>\n",
            xml_attr(&r.agent_id),
            r.state,
            r.outcome,
            xml_text(r.body.trim()),
        ));
    }
    out.push_str("</agent_swarm_result>");
    out
}

fn xml_text(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn xml_attr(s: &str) -> String {
    xml_text(s).replace('"', "&quot;")
}

pub struct AgentSwarm;

impl AgentSwarm {
    pub fn new() -> Self {
        Self
    }
}

impl Default for AgentSwarm {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Tool for AgentSwarm {
    fn name(&self) -> &'static str {
        "AgentSwarm"
    }

    fn description(&self) -> &'static str {
        "Run the SAME task over a LIST of items IN PARALLEL — one sub-agent per item. Give a `prompt_template` containing the literal `{{item}}` and an `items` array; each item is substituted in and run as its own focused sub-agent (bounded pool, results returned per item in order). Use it to map one instruction over a batch: review N files, triage N advisories, port N modules. Rules: one AgentSwarm per turn (a TaskList update alongside is fine; other work waits for the next turn); use ABSOLUTE paths in the template; up to 64 items, and keep each call to about 20 so it isn't cut off at the output limit (several calls for a big batch). Set `model` to a large-context model for big fan-outs. Each result carries an `agent_id`; to CONTINUE a sub-agent (e.g. re-run one that failed, or push it further) call AgentSwarm again with `resume_agent_ids` = { that agent_id: \"your follow-up prompt\" } — it re-runs seeded with that sub-agent's prior history. When they finish, SYNTHESIZE the per-item results — don't relay them verbatim. For a handful of DIFFERENT prompts use SpawnAgents instead."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"description": "one line", "prompt_template": "…{{item}}…", "items": ["item one", "item two"], "subagent_type": "explore", "model": "optional big-context model id"}"#
    }

    /// A real schema (the old hint wasn't JSON → an empty schema was sent).
    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "description": {"type": "string", "description": "One line: what the swarm does."},
                "prompt_template": {"type": "string", "description": "The instruction for each item; contains the literal {{item}}."},
                "items": {"type": "array", "items": {"type": "string"}, "description": "One sub-agent per item (up to 64; about 20 per call)."},
                "subagent_type": {"type": "string", "enum": ["explore", "code"], "description": "explore = read-only (reviews, audits)."},
                "model": {"type": "string"},
                "resume_agent_ids": {"type": "object", "additionalProperties": {"type": "string"}},
                "background": {"type": "boolean", "description": "true = return at once and keep working while the swarm runs; results are delivered when it finishes."}
            },
            "required": ["prompt_template", "items"]
        })
    }

    async fn run(&self, _args: serde_json::Value) -> ToolResult {
        // Fallback only — run_headless intercepts AgentSwarm before this (it has
        // the parent context + cancel flag this stateless tool doesn't).
        ToolResult {
            name: "AgentSwarm".to_string(),
            ok: false,
            data: serde_json::json!({
                "error": "swarm orchestration is not available in this run",
                "note": "Do the task yourself in this single agent loop."
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A deterministic id generator so tests don't depend on uuid/randomness.
    fn counter() -> impl FnMut() -> String {
        let mut n = 0;
        move || {
            n += 1;
            format!("a{n}")
        }
    }

    #[test]
    fn builds_one_spec_per_item() {
        let args = serde_json::json!({
            "description": "review files",
            "prompt_template": "Review {{item}} and report issues.",
            "items": ["/a.rs", "/b.rs", "/c.rs"],
        });
        let plan = build_swarm_specs(&args, counter()).expect("valid");
        assert_eq!(plan.specs.len(), 3);
        assert_eq!(plan.specs[0].prompt, "Review /a.rs and report issues.");
        assert_eq!(plan.specs[1].item.as_deref(), Some("/b.rs"));
        assert_eq!(plan.specs[0].agent_id, "a1");
        assert!(plan.model.is_none());
    }

    #[test]
    fn threads_model_override() {
        let args = serde_json::json!({
            "description": "d", "prompt_template": "{{item}}",
            "items": ["x", "y"], "model": "big-ctx",
        });
        let plan = build_swarm_specs(&args, counter()).unwrap();
        assert_eq!(plan.model.as_deref(), Some("big-ctx"));
    }

    #[test]
    fn threads_subagent_type() {
        let args = serde_json::json!({
            "description": "d", "prompt_template": "{{item}}",
            "items": ["x", "y"], "subagent_type": "explore",
        });
        let plan = build_swarm_specs(&args, counter()).unwrap();
        assert_eq!(plan.subagent_type.as_deref(), Some("explore"));
        // Absent → None (advisory, never an error).
        let args2 = serde_json::json!({ "description": "d", "prompt_template": "{{item}}", "items": ["x", "y"] });
        assert!(build_swarm_specs(&args2, counter()).unwrap().subagent_type.is_none());
    }

    /// A template without the placeholder still runs: each item is added after it,
    /// and the note says so (it used to be a refusal that cost the model a turn).
    #[test]
    fn a_missing_placeholder_appends_the_item() {
        let args = serde_json::json!({
            "description": "d", "prompt_template": "no placeholder here",
            "items": ["x", "y"],
        });
        let plan = build_swarm_specs(&args, counter()).unwrap();
        assert_eq!(plan.specs[0].prompt, "no placeholder here\n\nYour item: x");
        assert!(plan.notes.iter().any(|n| n.contains("{{item}}")));
        // The ways models spell it are read as the placeholder.
        for t in ["Review {{ item }} now", "Review {item} now", "Review {{items}} now"] {
            let args = serde_json::json!({ "description": "d", "prompt_template": t, "items": ["a.rs", "b.rs"] });
            assert_eq!(build_swarm_specs(&args, counter()).unwrap().specs[0].prompt, "Review a.rs now", "{t}");
        }
    }

    /// One item is just one sub-agent, not an error.
    #[test]
    fn a_single_item_runs() {
        let args = serde_json::json!({
            "description": "d", "prompt_template": "{{item}}", "items": ["only"],
        });
        assert_eq!(build_swarm_specs(&args, counter()).unwrap().specs.len(), 1);
    }

    #[test]
    fn items_in_the_shapes_models_send_are_read() {
        let shapes = [
            serde_json::json!({ "description": "d", "prompt_template": "do {{item}}", "items": "[\"a\", \"b\", \"c\"]" }),
            serde_json::json!({ "description": "d", "prompt_template": "do {{item}}", "items": "a\nb\n- c" }),
            serde_json::json!({ "description": "d", "prompt_template": "do {{item}}", "targets": ["a", "b", "c"] }),
            serde_json::json!({ "description": "d", "template": "do {{item}}", "items": [{"name": "a"}, {"name": "b"}, {"path": "c"}] }),
            serde_json::json!({ "prompt_template": "do {{item}}", "items": ["a", "b", "c"] }),
        ];
        for args in shapes {
            let plan = build_swarm_specs(&args, counter()).unwrap_or_else(|e| panic!("{args}: {e}"));
            let prompts: Vec<&str> = plan.specs.iter().map(|s| s.prompt.as_str()).collect();
            assert_eq!(prompts, ["do a", "do b", "do c"], "{args}");
        }
        // Numbers are items too; a missing description is filled in.
        let plan = build_swarm_specs(&serde_json::json!({ "prompt_template": "page {{item}}", "items": [1, 2] }), counter()).unwrap();
        assert_eq!(plan.specs[1].prompt, "page 2");
        assert!(!plan.description.is_empty());
    }

    /// Nothing to run: ONE error that names every problem, suspects a cut-off,
    /// and shows a valid call (it used to name one field per rejection).
    #[test]
    fn nothing_to_run_is_one_error_with_an_example() {
        let e = build_swarm_specs(&serde_json::json!({ "description": "d", "prompt_template": "do {{item}}" }), counter()).unwrap_err();
        assert!(e.contains("no items") && e.contains("CUT OFF") && e.contains("\"items\": ["), "{e}");
        let e = build_swarm_specs(&serde_json::json!({}), counter()).unwrap_err();
        assert!(e.contains("no arguments at all"), "{e}");
        let items: Vec<String> = (0..MAX_SWARM_AGENTS + 1).map(|i| format!("i{i}")).collect();
        let e = build_swarm_specs(&serde_json::json!({ "items": items, "resume_agent_ids": {"x": ""} }), counter()).unwrap_err();
        assert!(e.contains("over the cap") && e.contains("non-empty follow-up"), "both problems at once: {e}");
    }

    #[test]
    fn rejects_over_cap() {
        let items: Vec<String> = (0..MAX_SWARM_AGENTS + 1).map(|i| format!("item{i}")).collect();
        let args = serde_json::json!({
            "description": "d", "prompt_template": "{{item}}", "items": items,
        });
        assert!(build_swarm_specs(&args, counter()).unwrap_err().contains("cap"));
    }

    /// The owner's audit (V2-A-001): 25 queue entries, 24 ran. Two objects for the
    /// same function name in different files were reduced to the name and dropped
    /// as a repeat, and `{{item.name}}` was never filled.
    #[test]
    fn object_items_keep_their_fields() {
        let args = serde_json::json!({
            "description": "d",
            "prompt_template": "Read {{item.name}} at {{item.file}}:{{item.line}}",
            "items": [
                {"name": "parse", "file": "a.c", "line": 10},
                {"name": "parse", "file": "b.c", "line": 20},
                {"name": "emit", "file": "a.c", "line": 30},
            ],
        });
        let plan = build_swarm_specs(&args, counter()).unwrap();
        let prompts: Vec<&str> = plan.specs.iter().map(|s| s.prompt.as_str()).collect();
        assert_eq!(prompts, ["Read parse at a.c:10", "Read parse at b.c:20", "Read emit at a.c:30"]);
        assert!(!plan.notes.iter().any(|n| n.contains("placeholder")), "{:?}", plan.notes);
        // `{{item}}` on a many-field object carries all of it.
        let args = serde_json::json!({
            "description": "d", "prompt_template": "Do {{item}}",
            "items": [{"name": "parse", "file": "a.c"}, {"name": "parse", "file": "b.c"}],
        });
        let plan = build_swarm_specs(&args, counter()).unwrap();
        assert_eq!(plan.specs.len(), 2);
        assert!(plan.specs[1].prompt.contains("b.c"), "{}", plan.specs[1].prompt);
        // A template that can't tell two items apart says so.
        let args = serde_json::json!({
            "description": "d", "prompt_template": "Do {{item.name}}",
            "items": [{"name": "parse", "file": "a.c"}, {"name": "parse", "file": "b.c"}],
        });
        let plan = build_swarm_specs(&args, counter()).unwrap();
        assert_eq!(plan.specs.len(), 1);
        assert!(plan.notes.iter().any(|n| n.contains("didn't run")), "{:?}", plan.notes);
    }

    /// Repeated items would run the same sub-agent twice: dropped, with a note.
    #[test]
    fn repeated_items_are_dropped() {
        let args = serde_json::json!({
            "description": "d", "prompt_template": "do {{item}}", "items": ["same", "same", "other"],
        });
        let plan = build_swarm_specs(&args, counter()).unwrap();
        assert_eq!(plan.specs.len(), 2);
        assert!(plan.notes.iter().any(|n| n.contains("repeated")));
    }

    #[test]
    fn accepts_resume_only_call() {
        let args = serde_json::json!({
            "description": "keep going",
            "resume_agent_ids": { "sw-abc": "now add tests", "sw-def": "fix the lint" },
        });
        let plan = build_swarm_specs(&args, counter()).expect("resume-only is valid");
        assert!(plan.specs.is_empty()); // no new items
        assert_eq!(plan.resumes.len(), 2);
        assert!(plan.resumes.iter().any(|r| r.agent_id == "sw-abc" && r.prompt == "now add tests"));
    }

    #[test]
    fn accepts_resume_plus_new_items() {
        // Resume relaxes the >=2-items rule: one new item + one resume is fine.
        let args = serde_json::json!({
            "description": "d",
            "prompt_template": "do {{item}}",
            "items": ["extra"],
            "resume_agent_ids": { "sw-1": "continue" },
        });
        let plan = build_swarm_specs(&args, counter()).expect("valid");
        assert_eq!(plan.specs.len(), 1);
        assert_eq!(plan.resumes.len(), 1);
    }

    #[test]
    fn rejects_resume_with_empty_prompt() {
        let args = serde_json::json!({
            "description": "d", "resume_agent_ids": { "sw-1": "   " },
        });
        assert!(build_swarm_specs(&args, counter()).unwrap_err().contains("follow-up"));
    }

    #[test]
    fn combined_cap_counts_resumes() {
        let items: Vec<String> = (0..MAX_SWARM_AGENTS).map(|i| format!("item{i}")).collect();
        let args = serde_json::json!({
            "description": "d", "prompt_template": "{{item}}", "items": items,
            "resume_agent_ids": { "sw-1": "more" }, // pushes total to cap+1
        });
        assert!(build_swarm_specs(&args, counter()).unwrap_err().contains("cap"));
    }

    #[test]
    fn envelope_shape_and_counts() {
        let results = vec![
            SwarmChildResult { agent_id: "a1".into(), item: Some("/a.rs".into()), outcome: "completed", state: "started", body: "found 2 bugs".into() },
            SwarmChildResult { agent_id: "a2".into(), item: Some("/b.rs".into()), outcome: "failed", state: "started", body: "error: x".into() },
        ];
        let xml = format_swarm_envelope("review files", &results);
        assert!(xml.starts_with("<agent_swarm_result>"));
        assert!(xml.contains("<summary>completed: 1, failed: 1</summary>"));
        assert!(xml.contains("agent_id=\"a1\""));
        assert!(xml.contains("item=\"/a.rs\""));
        assert!(xml.contains("outcome=\"completed\""));
        assert!(xml.contains("<resume_hint>")); // present because one failed
        assert!(xml.trim_end().ends_with("</agent_swarm_result>"));
    }

    #[test]
    fn registered_for_fullagent_only() {
        use crate::tools::agent_loop::registry_for_mode;
        use crate::tools::ToolMode;
        // Building the registry constructs tools that create reqwest (rustls)
        // clients; install the crypto provider so `::new()` doesn't panic.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let full = registry_for_mode(ToolMode::FullAgent);
        assert!(full.iter().any(|t| t.name() == "AgentSwarm"), "FullAgent has AgentSwarm");
        let chat = registry_for_mode(ToolMode::ChatOnly);
        assert!(!chat.iter().any(|t| t.name() == "AgentSwarm"), "ChatOnly must NOT have AgentSwarm");
    }

    #[test]
    fn envelope_escapes_xml() {
        let results = vec![SwarmChildResult {
            agent_id: "a1".into(),
            item: Some("a<b>&\"c\"".into()),
            outcome: "completed",
            state: "started",
            body: "1 < 2 && 3 > 2".into(),
        }];
        let xml = format_swarm_envelope("d & <e>", &results);
        assert!(xml.contains("&amp;"));
        assert!(xml.contains("&lt;"));
        assert!(!xml.contains("1 < 2")); // body angle brackets escaped
        assert!(xml.contains("item=\"a&lt;b&gt;&amp;&quot;c&quot;\""));
    }
}
