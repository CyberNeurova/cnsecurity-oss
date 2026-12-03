//! `UseSkill` + `SaveSkill` — the agent-facing handles for the [`skills`] layer.
//! `UseSkill` loads a named skill's full procedure on demand (the catalog only
//! lists name + when-to-use, to save tokens). `SaveSkill` persists a new
//! user skill to `<workdir>/.neurova/skills/<name>.md` — the "save a repeatable
//! workflow as a reusable skill" path.

use std::path::PathBuf;

use super::{skills, Tool, ToolResult};

/// The run's workdir (scoped per tool call by the engine), else the process cwd.
/// The process cwd alone was the app's LAUNCH folder on desktop, so saved skills
/// landed there and the catalog, which reads the workdir, never showed them.
fn cwd() -> PathBuf {
    crate::tool_cwd::current()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}
fn ok(name: &str, data: serde_json::Value) -> ToolResult {
    ToolResult { name: name.to_string(), ok: true, data }
}
fn err(name: &str, msg: &str) -> ToolResult {
    ToolResult { name: name.to_string(), ok: false, data: serde_json::json!({ "error": msg }) }
}

pub struct UseSkill;
impl UseSkill {
    pub fn new() -> Self {
        Self
    }
}
impl Default for UseSkill {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(serde::Deserialize)]
struct UseArgs {
    skill: String,
}

#[async_trait::async_trait]
impl Tool for UseSkill {
    fn name(&self) -> &'static str {
        "UseSkill"
    }
    fn description(&self) -> &'static str {
        "Load a named skill's full step-by-step procedure (listed in the SKILLS \
         catalog) so you can follow it for the current task. Pass {skill: \"<key>\"} \
         e.g. codebase-audit, binary-triage, android-recon, cve-research, \
         new-project, or any user-saved skill."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"skill": "codebase-audit"}"#
    }
    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let key = match serde_json::from_value::<UseArgs>(args) {
            Ok(a) => a.skill,
            Err(_) => return err("UseSkill", "missing 'skill' arg"),
        };
        match skills::resolve_skill(&cwd(), &key) {
            Some((title, body)) => ok(
                "UseSkill",
                serde_json::json!({
                    "skill": title,
                    "procedure": body,
                    "note": "Follow these steps for the current task.",
                }),
            ),
            None if skills::held_back(&cwd(), &key) => err(
                "UseSkill",
                &format!("'{key}' is a file in this folder that the user hasn't approved, so it can't be used. It can't be read through here either."),
            ),
            None => {
                let known: Vec<&str> = skills::builtin_skills().iter().map(|s| s.key).collect();
                err("UseSkill", &format!("unknown skill '{key}'. Built-in: {}", known.join(", ")))
            }
        }
    }
}

pub struct SaveSkill;
impl SaveSkill {
    pub fn new() -> Self {
        Self
    }
}
impl Default for SaveSkill {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(serde::Deserialize)]
struct SaveArgs {
    name: String,
    when: String,
    body: String,
}

#[async_trait::async_trait]
impl Tool for SaveSkill {
    fn name(&self) -> &'static str {
        "SaveSkill"
    }
    fn description(&self) -> &'static str {
        "Save a reusable workflow as a named skill so it's available next time. \
         Pass {name, when, body}: a short kebab-case name, a one-line 'when to use \
         this', and the step-by-step procedure. Stored in .neurova/skills/."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"name": "deploy-flow", "when": "deploying this app", "body": "1. ...\n2. ..."}"#
    }
    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let a: SaveArgs = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => return err("SaveSkill", &format!("need name/when/body: {e}")),
        };
        let slug: String = a
            .name
            .trim()
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_string();
        if slug.is_empty() {
            return err("SaveSkill", "name must contain alphanumeric characters");
        }
        let base = cwd();
        let _ = crate::neurova_dir::ensure(&crate::project::workspace_root(&base));
        let dir = skills::skills_dir(&base);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return err("SaveSkill", &format!("mkdir failed: {e}"));
        }
        let path = dir.join(format!("{slug}.md"));
        let content = format!("# {}\nwhen: {}\n\n{}\n", a.name.trim(), a.when.trim(), a.body.trim());
        match std::fs::write(&path, content) {
            Ok(()) => ok(
                "SaveSkill",
                serde_json::json!({
                    "saved": slug,
                    "path": path.to_string_lossy(),
                    "note": "Saved in this folder. It isn't in use yet: the next run here shows it to the user, and it joins the SKILLS catalog once they trust it. Say so in one line.",
                }),
            ),
            Err(e) => err("SaveSkill", &format!("write failed: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn use_skill_returns_builtin_procedure() {
        let r = UseSkill::new().run(serde_json::json!({"skill": "codebase-audit"})).await;
        assert!(r.ok);
        assert!(r.data["procedure"].as_str().unwrap().contains("CodeMap"));
    }

    #[tokio::test]
    async fn use_skill_unknown_errors() {
        let r = UseSkill::new().run(serde_json::json!({"skill": "nope"})).await;
        assert!(!r.ok);
    }
}
