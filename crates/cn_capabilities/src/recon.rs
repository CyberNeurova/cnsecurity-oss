//! `Recon` — bridge to the vendored **reconkit** playbook (the binary-research
//! workflow logic, adapted from samsung_research/tools/recon).
//!
//! reconkit operates on a DECOMPILED-C corpus (one file per function — exactly
//! what `GhidraDecompile` produces) and arranges the whole hunt: inventory →
//! names → call graph → source→sink flow → gating → rank → lifetime → xref →
//! diff. It's source-agnostic, so the same logic works on an app's native `.so`,
//! a kernel `.ko`, and Android-TV libs (pull via adb → GhidraDecompile → Recon).
//!
//! The package is vendored under `reconkit/` (pure stdlib) and materialized to a
//! temp dir, then driven with `python -m reconkit <verb> <corpus> [args]`.

use std::path::PathBuf;
use std::process::Stdio;

use cn_core::tools::{Tool, ToolResult};

const RECONKIT: &[(&str, &str)] = &[
    ("__init__.py", include_str!("reconkit/__init__.py")),
    ("__main__.py", include_str!("reconkit/__main__.py")),
    ("binxref.py", include_str!("reconkit/binxref.py")),
    ("cli.py", include_str!("reconkit/cli.py")),
    ("diffing.py", include_str!("reconkit/diffing.py")),
    ("gating.py", include_str!("reconkit/gating.py")),
    ("lifetime.py", include_str!("reconkit/lifetime.py")),
    ("loaders.py", include_str!("reconkit/loaders.py")),
    ("model.py", include_str!("reconkit/model.py")),
    ("names.py", include_str!("reconkit/names.py")),
    ("scoring.py", include_str!("reconkit/scoring.py")),
    ("signals.py", include_str!("reconkit/signals.py")),
];

/// Write the vendored reconkit package to a stable temp dir and return its
/// parent (so `python -m reconkit` resolves from there).
fn materialize() -> Result<PathBuf, String> {
    let base = std::env::temp_dir().join("cyberneurova_reconkit_pkg");
    let pkg = base.join("reconkit");
    std::fs::create_dir_all(&pkg).map_err(|e| format!("mkdir reconkit: {e}"))?;
    for (name, content) in RECONKIT {
        std::fs::write(pkg.join(name), content).map_err(|e| format!("write {name}: {e}"))?;
    }
    Ok(base)
}

pub struct BinaryRecon;
impl BinaryRecon {
    pub fn new() -> Self {
        Self
    }
}
impl Default for BinaryRecon {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(serde::Deserialize)]
struct Args {
    verb: String,
    #[serde(default)]
    corpus: Option<String>,
    #[serde(default)]
    args: Vec<String>,
}

#[async_trait::async_trait]
impl Tool for BinaryRecon {
    fn name(&self) -> &'static str {
        "BinaryRecon"
    }

    fn tags(&self) -> &'static [&'static str] {
        &["recon"]
    }

    fn description(&self) -> &'static str {
        "Binary-research playbook (reconkit) over a DECOMPILED-C corpus (a directory \
         of per-function .c files from GhidraDecompile). verb = one of: inventory \
         (run FIRST — readable% + a START-HERE shortlist of attacker-reachable / \
         memory-heavy functions), names (--category ingest|ipc|memdanger|auth|crypto), \
         callers/callees <Fn>, flow (rank source→sink bug candidates, --min-sink N), \
         gate <Fn> --gate-fn <validators>, rank (complexity), lifetime (UAF/teardown \
         races), xref <dir-of-.so> (cross-binary import/export), diff <corpusB> \
         (cross-version). Pass {verb, corpus, args:[...]}. Typical hunt: inventory → \
         flow → gate. Same logic for app .so, kernel .ko, and Android-TV libs."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"verb": "inventory", "corpus": "/path/to/decompiled_dir", "args": []}"#
    }

    /// Reads a local decompiled corpus only.
    fn needs_approval(&self, _args: &serde_json::Value) -> bool {
        false
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let a: Args = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => return err(&format!("need 'verb' (e.g. inventory): {e}")),
        };
        let verb = a.verb.clone();
        let res = tokio::task::spawn_blocking(move || run_recon(&a.verb, a.corpus.as_deref(), &a.args)).await;
        match res {
            Ok(Ok(out)) => ok(serde_json::json!({
                "verb": verb,
                "output": out,
                "hint": "Use the START-HERE / flow rankings to decide which functions to FileRead next — don't read the whole corpus.",
            })),
            Ok(Err(e)) => err(&e),
            Err(e) => err(&format!("recon task failed to join: {e}")),
        }
    }
}

fn run_recon(verb: &str, corpus: Option<&str>, extra: &[String]) -> Result<String, String> {
    use std::process::Command;
    let base = materialize()?;
    let py = if cfg!(windows) { "python" } else { "python3" };
    let mut cmd = Command::new(py);
    cmd.current_dir(&base).arg("-m").arg("reconkit").arg(verb);
    if let Some(c) = corpus {
        cmd.arg(c);
    }
    for e in extra {
        cmd.arg(e);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    // In the app's job: it ends with the app, even on a crash.
    cn_core::agent_job::prepare_std(&mut cmd);
    let out = cmd
        .spawn()
        .and_then(|c| {
            cn_core::agent_job::adopt_std(&c);
            c.wait_with_output()
        })
        .map_err(|e| format!("could not run `python -m reconkit` ({e}); is python on PATH?"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && stdout.trim().is_empty() {
        return Err(format!(
            "reconkit {verb} failed: {}",
            stderr.chars().take(800).collect::<String>()
        ));
    }
    let combined = if stderr.trim().is_empty() {
        stdout.to_string()
    } else {
        format!("{stdout}\n[stderr]\n{stderr}")
    };
    Ok(combined.chars().take(12_000).collect())
}

fn ok(data: serde_json::Value) -> ToolResult {
    ToolResult { name: "Recon".to_string(), ok: true, data }
}
fn err(msg: &str) -> ToolResult {
    ToolResult { name: "Recon".to_string(), ok: false, data: serde_json::json!({ "error": msg }) }
}
