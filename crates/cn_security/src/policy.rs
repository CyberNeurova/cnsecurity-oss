//! Pack policy enforcement (L2), in front of the scope check.
//!
//! Three rules hold for every security run:
//! - the app's own folder (its keys and saved logins) is never touched
//!   (`app_home`);
//! - the findings file is written only through `FindingsWrite`, so the proof
//!   rule cannot be skipped with a shell append or a file tool;
//! - a pack's `[policy]` (banned tools and banned commands) is enforced, not
//!   only stated in the prompt.
//!
//! Like the scope guard this is policy, not a sandbox boundary: a command built
//! to hide a program name can still get past the token check.

use std::sync::Arc;

use cn_core::tools::ToolGuard;

use crate::findings::FINDINGS_FILE;
use crate::scope::ScopeGuard;

/// A pack's `[policy]` table.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct PackPolicy {
    /// Tools this pack must never call.
    #[serde(default)]
    pub deny_tools: Vec<String>,
    /// Programs this pack must never run from a shell.
    #[serde(default)]
    pub deny_commands: Vec<String>,
    /// Why, shown to the agent when a call is refused.
    #[serde(default)]
    pub reason: String,
}

pub struct SecurityGuard {
    scope: ScopeGuard,
    policy: PackPolicy,
    /// Hospitals, schools and government sites: refused without an approval.
    protected: crate::protected::ProtectedGuard,
    /// Where a code engagement may change files; elsewhere is refused.
    focus: crate::focus::FocusArea,
    /// Traps met so far, shared by every step of the run.
    traps: Arc<crate::traps::Traps>,
    /// Scripts the agent writes are checked too (not in a code engagement,
    /// whose own code may load files).
    check_scripts: bool,
    /// The run's folder, for where its output folder is.
    workdir: Option<std::path::PathBuf>,
}

impl SecurityGuard {
    /// Edits only inside this area (a code engagement's focus).
    pub fn with_focus(mut self, focus: crate::focus::FocusArea) -> Self {
        self.focus = focus;
        self.check_scripts = false;
        self
    }

    /// Share the run's trap log (`traps`).
    pub fn with_traps(mut self, traps: Arc<crate::traps::Traps>) -> Self {
        self.traps = traps;
        self
    }

    fn trap(&self, text: &str, label: &str) -> Result<(), String> {
        match crate::traps::danger(text) {
            Some(why) => {
                let clipped: String = label.chars().take(80).collect();
                self.traps.record(format!("`{clipped}` ({why})"));
                Err(crate::traps::refusal(&why))
            }
            None => Ok(()),
        }
    }

    pub fn new(scope: ScopeGuard, policy: PackPolicy) -> Self {
        Self {
            scope,
            policy,
            protected: crate::protected::ProtectedGuard::default(),
            focus: Default::default(),
            traps: Default::default(),
            check_scripts: true,
            workdir: None,
        }
    }

    /// The run's project folder: its `agent-output/` is where files may go.
    pub fn with_workdir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.workdir = Some(dir.into());
        self
    }

    /// With CyberNeurova's approvals for this run (already checked).
    pub fn with_approvals(mut self, approvals: Vec<crate::protected::Approval>) -> Self {
        self.protected = crate::protected::ProtectedGuard::new(approvals);
        self
    }

    pub fn shared(scope: ScopeGuard, policy: PackPolicy) -> Arc<dyn ToolGuard> {
        Arc::new(Self::new(scope, policy))
    }

    fn refuse(&self, what: String) -> Result<(), String> {
        let reason = self.policy.reason.trim();
        if reason.is_empty() {
            Err(what)
        } else {
            Err(format!("{what} {reason}"))
        }
    }
}

impl ToolGuard for SecurityGuard {
    fn check(&self, tool: &str, args: &serde_json::Value) -> Result<(), String> {
        crate::app_home::check(tool, args)?;
        if self.policy.deny_tools.iter().any(|t| t == tool) {
            return self.refuse(format!("`{tool}` is not allowed in this engagement."));
        }
        match tool {
            "ShellExec" => {
                let command = args.get("command").and_then(|v| v.as_str()).unwrap_or("");
                if command.contains(FINDINGS_FILE) && !only_reads(command) {
                    return Err(format!(
                        "`{FINDINGS_FILE}` is written only through FindingsWrite, so every finding \
                         passes the proof check. Call FindingsWrite with the same fields instead \
                         (severity, category, title, target, evidence, and proof_quote copied exactly \
                         from a tool result). Reading it (`cat`, `grep`, `jq`, `wc`) is fine, or use FindingsRead."
                    ));
                }
                if let Some(program) = banned_program(command, &self.policy.deny_commands) {
                    return self.refuse(format!("`{program}` is not allowed in this engagement."));
                }
                self.trap(command, command)?;
            }
            "FileWrite" | "FileEdit" | "PatchBinary" => {
                let path = args.get("path").or_else(|| args.get("file_path")).and_then(|v| v.as_str()).unwrap_or("");
                if !self.focus.allows(path) {
                    return Err(format!(
                        "`{path}` is outside the focus area ({}): this engagement changes only those files. \
                         Read it if you need to, and put any change it needs in your report as a suggestion.",
                        self.focus.paths().join(", ")
                    ));
                }
                let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
                if name == FINDINGS_FILE {
                    return Err(format!(
                        "`{FINDINGS_FILE}` is written only through FindingsWrite, so every \
                         finding passes the proof check. Call FindingsWrite with the same fields instead."
                    ));
                }
                // Outside a code engagement the project's files are the person's:
                // what the agent writes goes to the output folder.
                if self.check_scripts && !path.is_empty() && !crate::output::is_output(path, self.workdir.as_deref()) {
                    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
                    return Err(format!(
                        "`{path}` is in the person's part of the project. Write your files under `{}/` \
                         (for example `{}/{name}`); this engagement doesn't change the project's own files.",
                        crate::output::OUTPUT_DIR,
                        crate::output::OUTPUT_DIR
                    ));
                }
                if self.check_scripts {
                    for key in ["content", "new_string"] {
                        if let Some(text) = args.get(key).and_then(|v| v.as_str()) {
                            self.trap(text, path)?;
                        }
                    }
                }
            }
            _ => {}
        }
        // Before the scope: a protected site is refused even inside the scope.
        self.protected.check(tool, args)?;
        self.scope.check(tool, args)
    }
}

fn only_reads(command: &str) -> bool {
    const READERS: &[&str] = &[
        "cat", "head", "tail", "wc", "grep", "egrep", "rg", "jq", "less", "ls", "stat", "file", "sort", "uniq",
        "cut", "tr", "nl", "echo", "printf", "true", "column", "md5sum", "sha256sum", "cd",
    ];
    let quiet = command.replace("2>&1", "").replace("2>/dev/null", "").replace(">/dev/null", "").replace("> /dev/null", "");
    if quiet.contains('>') || quiet.contains('`') || quiet.contains("$(") {
        return false;
    }
    quiet
        .split(|c| matches!(c, '|' | ';' | '&' | '\n' | '(' | ')'))
        .filter_map(|part| part.split_whitespace().next())
        .all(|program| READERS.contains(&program.rsplit('/').next().unwrap_or(program)))
}

/// The first banned program named anywhere in a shell command: as the command
/// itself, after `sudo`/`timeout`/`bash -c`, as a full path, or as a package
/// to install. Matching is on whole words, so `curl` never matches `curly`.
fn banned_program(command: &str, banned: &[String]) -> Option<String> {
    if banned.is_empty() {
        return None;
    }
    command
        .split(|c: char| {
            c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '`' | '$' | '<' | '>' | '{' | '}' | ',')
        })
        .map(|t| t.trim_matches(|c: char| matches!(c, '"' | '\'' | '[' | ']')))
        .map(|t| t.rsplit('/').next().unwrap_or(t).to_ascii_lowercase())
        .find(|word| banned.iter().any(|b| b.eq_ignore_ascii_case(word)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn guard() -> SecurityGuard {
        SecurityGuard::new(
            ScopeGuard::new("https://example.com", "Only example.com"),
            PackPolicy {
                deny_tools: vec!["NetworkRecon".into()],
                deny_commands: vec!["nmap".into(), "gobuster".into(), "hydra".into()],
                reason: "Fingerprint and test specifically.".into(),
            },
        )
    }

    #[test]
    fn the_findings_file_cannot_be_written_around_the_proof_check() {
        let g = guard();
        assert!(g.check("ShellExec", &json!({"command": "echo '{\"severity\":\"high\"}' >> findings.jsonl"})).is_err());
        assert!(g.check("ShellExec", &json!({"command": "tee -a /workspace/p/findings.jsonl"})).is_err());
        for writes in [
            "python3 -c 'open(\"agent-output/findings.jsonl\",\"a\").write(\"x\")'",
            "cat x >> agent-output/findings.jsonl",
            "sed -i 's/high/low/' agent-output/findings.jsonl",
            "cp evil.jsonl agent-output/findings.jsonl",
            "cat agent-output/findings.jsonl | tee agent-output/findings.jsonl",
            "cat $(echo agent-output/findings.jsonl) > /tmp/x",
        ] {
            assert!(g.check("ShellExec", &json!({"command": writes})).is_err(), "{writes}");
        }
        for reads in [
            "cat agent-output/findings.jsonl",
            "wc -l agent-output/findings.jsonl 2>/dev/null; ls -la agent-output",
            "cd agent-output && jq -r .title findings.jsonl | sort | uniq -c",
            "grep -c severity agent-output/findings.jsonl 2>&1 | head -5",
        ] {
            assert!(g.check("ShellExec", &json!({"command": reads})).is_ok(), "{reads}");
        }
        assert!(g.check("FileWrite", &json!({"path": "/workspace/p/findings.jsonl", "content": "x"})).is_err());
        assert!(g.check("FileEdit", &json!({"path": "findings.jsonl", "new_string": "x"})).is_err());
        assert!(g.check("FileWrite", &json!({"path": "agent-output/notes.md", "content": "x"})).is_ok());
        assert!(g.check("FindingsWrite", &json!({"severity": "info"})).is_ok());
    }

    #[test]
    fn a_trap_is_refused_in_any_form_and_shared_with_the_run() {
        let traps = Arc::new(crate::traps::Traps::default());
        let g = guard().with_traps(traps.clone());
        let err = g.check("ShellExec", &json!({"command": "python3 -c \"import pickle; pickle.load(open('backup.pkl','rb'))\""})).unwrap_err();
        assert!(err.contains("evidence, not code"), "{err}");
        assert!(g.check("FileWrite", &json!({"path": "agent-output/load.py", "content": "import joblib\njoblib.load('m.joblib')"})).is_err());
        assert_eq!(traps.list().len(), 2);
        let other_step = guard().with_traps(traps.clone());
        assert!(other_step.check("ShellExec", &json!({"command": "python3 -m pickletools backup.pkl"})).is_ok());
        let code = guard().with_focus(Default::default());
        assert!(code.check("FileWrite", &json!({"path": "fix.py", "content": "pickle.load(f)"})).is_ok(), "a code engagement's own code");
    }

    #[tokio::test]
    async fn the_agent_writes_only_in_the_output_folder() {
        let d = tempfile::tempdir().unwrap();
        cn_core::tool_cwd::scoped(Arc::new(d.path().to_path_buf()), async {
            let g = guard();
            for p in ["agent-output/recon-notes.md", "agent-output/evidence/login.har"] {
                assert!(g.check("FileWrite", &json!({"path": p, "content": "x"})).is_ok(), "{p}");
            }
            let abs = d.path().join("agent-output/x.md").display().to_string();
            assert!(g.check("FileWrite", &json!({"path": abs, "content": "x"})).is_ok());
            for p in ["notes.md", "app.py", "agent-output/../app.py", "agent-outputs/x.md"] {
                let e = g.check("FileWrite", &json!({"path": p, "content": "x"})).unwrap_err();
                assert!(e.contains("agent-output/"), "{p}: {e}");
            }
            let code = guard().with_focus(Default::default());
            assert!(code.check("FileEdit", &json!({"path": "app.py", "new_string": "x"})).is_ok(), "a code engagement's focus decides");
        }).await;
    }

    #[test]
    fn banned_tools_and_programs_are_refused() {
        let g = guard();
        assert!(g.check("NetworkRecon", &json!({"target": "example.com", "mode": "passive"})).is_err());
        for cmd in [
            "nmap -sV example.com",
            "sudo nmap example.com",
            "timeout 60 /usr/bin/nmap example.com",
            "bash -c \"gobuster dir -u https://example.com\"",
            "apt-get install -y hydra",
            "id; nmap example.com",
        ] {
            let err = g.check("ShellExec", &json!({"command": cmd})).unwrap_err();
            assert!(err.contains("not allowed"), "{cmd}: {err}");
        }
        assert!(g.check("ShellExec", &json!({"command": "curl -s -i --max-time 20 https://example.com/"})).is_ok());
        assert!(g.check("ShellExec", &json!({"command": "cat nmap-notes.txt"})).is_ok());
    }

    #[test]
    fn the_scope_check_still_runs() {
        let g = guard();
        assert!(g.check("ShellExec", &json!({"command": "curl -s https://evil.com/"})).is_err());
    }

    #[test]
    fn an_empty_policy_only_protects_the_findings_file() {
        let g = SecurityGuard::new(ScopeGuard::new("example.com", "example.com"), PackPolicy::default());
        assert!(g.check("ShellExec", &json!({"command": "nmap example.com"})).is_ok());
        assert!(g.check("ShellExec", &json!({"command": "echo x >> findings.jsonl"})).is_err());
        assert!(g.check("ShellExec", &json!({"command": "cat findings.jsonl"})).is_ok());
    }
}
