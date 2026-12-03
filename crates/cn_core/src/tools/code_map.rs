//! `CodeMap` tool — the polyglot "what's where" map of a codebase (Pillar A of
//! codebase comprehension).
//!
//! Instead of brute-reading every file, the agent calls `CodeMap` on a
//! directory to get every function / class / struct / etc. (+ file:line) across
//! the repo, so it can navigate BY NAME to the right files. Cross-language
//! symbol extraction is the wrong job for Rust, so we bridge to a bundled
//! Python helper (`codemap.py`, embedded via `include_str!`) — the engine's
//! polyglot approach in practice. Covers Rust/Python/JS/TS/Go/Java/C/C++.
//!
//! Writes the full structured map to `<path>/.neurova/cache/codemap.json`
//! (durable + greppable for a specific symbol) and returns a compact summary +
//! densest-files preview so the model can orient immediately.
//!
//! Prereq: `python` (3.x) on PATH (the polyglot bridge).

use std::process::Stdio;

use serde::Deserialize;

use super::{Tool, ToolResult};

const CODEMAP_PY: &str = include_str!("codemap.py");

pub struct CodeMap;

impl CodeMap {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Deserialize)]
struct Args {
    path: Option<String>,
}

#[async_trait::async_trait]
impl Tool for CodeMap {
    fn name(&self) -> &'static str {
        "CodeMap"
    }

    fn description(&self) -> &'static str {
        "Build a polyglot symbol map of a codebase: every function/class/struct/etc with its file:line, across Rust/Python/JS/TS/Go/Java/C/C++, PLUS a call graph and a START-HERE shortlist of the functions most worth reading (ranked by attacker-input x dangerous-sink x centrality x size — the reconkit method). Call this FIRST to understand or review/security-audit a repo: navigate by symbol names and start at the shortlisted functions instead of reading every file. Writes the full map to a JSON file whose path comes back as full_map (Grep it for a specific symbol)."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"path": "<directory to map; defaults to the working directory>"}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: Args = serde_json::from_value(args).unwrap_or(Args { path: None });
        let path = parsed.path.unwrap_or_else(|| ".".to_string());
        // Carry the ambient Stop token INTO the blocking task (task-locals don't
        // cross `spawn_blocking`), so a user Stop kills the python walk instead of
        // letting it run a huge-repo scan to completion on an abandoned call.
        let cancel = crate::cancel::current();
        match tokio::task::spawn_blocking(move || run_codemap(&path, cancel.as_ref())).await {
            Ok(Ok((summary, preview, json_path))) => ToolResult {
                name: "CodeMap".to_string(),
                ok: true,
                data: serde_json::json!({
                    "summary": summary,
                    "preview": preview,
                    "full_map": json_path,
                    "hint": "Navigate by these symbol names: Grep the full_map JSON or FileRead the file a relevant symbol points to. Don't re-read the whole repo.",
                }),
            },
            Ok(Err(e)) => ToolResult {
                name: "CodeMap".to_string(),
                ok: false,
                data: serde_json::json!({ "error": e }),
            },
            Err(e) => ToolResult {
                name: "CodeMap".to_string(),
                ok: false,
                data: serde_json::json!({ "error": format!("join error: {e}") }),
            },
        }
    }
}

/// Path to the materialized `codemap.py` helper, writing it out only when a
/// matching copy isn't already on disk.
///
/// The workspace-map refresh calls `run_codemap` once per model turn (every
/// ~20s across a long agent run), and the previous code re-wrote the whole
/// `include_str!` blob to the same temp path every single time — pure churn.
/// The filename carries a content hash so a new app version (different embedded
/// script) writes a fresh copy under its own name instead of clobbering, and so
/// an already-present matching file lets us skip the write entirely. Best-effort:
/// if a temp cleaner removed the file, the next call rewrites it.
fn codemap_script_path() -> Result<std::path::PathBuf, String> {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    CODEMAP_PY.hash(&mut h);
    let script =
        std::env::temp_dir().join(format!("cyberneurova_codemap_{:016x}.py", h.finish()));
    if !script.exists() {
        std::fs::write(&script, CODEMAP_PY).map_err(|e| format!("write helper: {e}"))?;
    }
    Ok(script)
}

/// Where the map of `mapped` is written (and read back by the workspace digest):
/// the app's cache folder, per project — `<cache>/codemaps/<project identity>/`.
/// It is a derived cache, so it stays out of the user's repository, and the
/// workspace digest (which maps the workdir at the start of runs) no longer
/// drops a `.neurova/` into every folder it looks at. The tool hands the model
/// the absolute path (`full_map`). Falls back to the project's `.neurova/cache/`
/// when the OS has no cache folder.
fn codemap_json_path(mapped: &std::path::Path) -> std::path::PathBuf {
    let workspace = crate::tool_cwd::current().unwrap_or_else(|| mapped.to_path_buf());
    let root = crate::project::project_root(mapped, &workspace);
    let mem = match crate::paths::cache_dir() {
        Some(c) => c.join("codemaps").join(crate::project::identity_key(&root)),
        None => root.join(".neurova").join("cache"),
    };
    let _ = std::fs::create_dir_all(&mem);
    if crate::project::normalize(mapped) == root {
        mem.join("codemap.json")
    } else {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        crate::project::normalize(mapped).hash(&mut h);
        mem.join(format!("codemap-{:016x}.json", h.finish()))
    }
}

/// The longest a code-map scan may run (a huge checkout takes minutes).
const CODEMAP_MAX_RUNTIME: std::time::Duration = std::time::Duration::from_secs(300);

pub(crate) fn run_codemap(
    path: &str,
    cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Result<(String, String, String), String> {
    use std::process::Command;

    // Materialize the bundled python helper (write-once; see `codemap_script_path`).
    let script = codemap_script_path()?;

    // Durable artifact under the mapped path's PROJECT `.neurova/cache/` — a
    // derived cache of the project's symbols, so it stays with the project and
    // out of the memory store. It used to go under the mapped folder itself,
    // dropping a `.neurova/` into any subfolder that was ever mapped. A map of a
    // subfolder gets its own file, keyed by its path.
    let json_path = codemap_json_path(std::path::Path::new(path));

    let py = if cfg!(windows) { "python" } else { "python3" };
    let mut cmd = Command::new(py);
    cmd.arg(&script)
        .arg(path)
        .arg("--json")
        .arg(&json_path)
        // Never the app's stdin: a child that reads it would wait forever.
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW — no console flash
    }

    // Spawn + poll rather than a blocking `output()`: the python walk runs for
    // MINUTES on a huge checkout (chromium / a kernel tree), and a blocking wait
    // can't honour a user Stop — the scan walks to completion on an abandoned run,
    // burning CPU/IO. Poll every 100ms; on cancel, kill the child and bail. Safe
    // to poll-then-collect because codemap.py writes its real output to the --json
    // FILE and prints only a short summary line to stdout, so the pipes never fill.
    crate::agent_job::prepare_std(&mut cmd);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("could not run python ({e}); CodeMap needs python 3.x on PATH"))?;
    // A scan of a big tree runs for minutes; it must not outlive a crashed app.
    crate::agent_job::adopt_std(&child);
    // A hard bound as well as the cancel flag: a caller without one (a test, a
    // detached refresh) waited as long as the walk took, and the blocking thread
    // it runs on held up the runtime's shutdown with it.
    let deadline = std::time::Instant::now() + CODEMAP_MAX_RUNTIME;
    loop {
        if cancel.map_or(false, |c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("cancelled".to_string());
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("codemap.py ran past {}s and was stopped", CODEMAP_MAX_RUNTIME.as_secs()));
        }
        match child.try_wait() {
            Ok(Some(_status)) => break,
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(e) => return Err(format!("codemap.py wait failed: {e}")),
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("codemap.py output failed: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "codemap.py failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut lines = stdout.lines();
    let summary = lines.next().unwrap_or("").to_string();
    let preview = lines.collect::<Vec<_>>().join("\n");
    Ok((summary, preview, json_path.to_string_lossy().to_string()))
}

/// Build a COMPACT "live workspace map" of `path`: one line per file listing the
/// symbols (functions/classes) defined in it, sorted by symbol density, capped to
/// `max_chars`. This is the agent's working memory of the code IT has written —
/// cheap (names only), always accurate (read from disk, not the chat), and small
/// enough to keep in the system prompt across compaction so the model always has
/// "the previous functions in mind" while writing the next one. Returns `None`
/// when there's no code yet (empty/new dir) or python isn't available.
pub fn build_workspace_digest(
    path: &str,
    max_chars: usize,
    cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Option<String> {
    use std::path::Path;
    // Refresh the map, then read it from where `run_codemap` wrote it. This read
    // `.neurova/memory/codemap.json` after the writer had moved to `cache/`, so
    // the digest silently found nothing and the live workspace map never showed.
    run_codemap(path, cancel).ok()?;
    let json_path = codemap_json_path(Path::new(path));
    let text = std::fs::read_to_string(&json_path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let files = v["summary"]["files"].as_u64().unwrap_or(0);
    let symbols = v["summary"]["symbols"].as_u64().unwrap_or(0);
    if symbols == 0 {
        return None; // nothing written yet
    }
    let map = v["map"].as_object()?;
    // (file, [kind name, …]) per file, then sort by symbol count desc.
    let mut entries: Vec<(String, Vec<String>)> = map
        .iter()
        .map(|(file, info)| {
            let syms: Vec<String> = info["symbols"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|s| {
                            let kind = s["kind"].as_str().unwrap_or("");
                            let name = s["name"].as_str().unwrap_or("");
                            if name.is_empty() {
                                None
                            } else {
                                Some(format!("{kind} {name}").trim().to_string())
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();
            (file.clone(), syms)
        })
        .filter(|(_, s)| !s.is_empty())
        .collect();
    entries.sort_by(|a, b| b.1.len().cmp(&a.1.len()));

    let mut out = format!("{symbols} symbols across {files} files:\n");
    let total = entries.len();
    let mut shown = 0usize;
    for (file, syms) in &entries {
        let line = format!("- {file}: {}\n", syms.join(", "));
        if out.len() + line.len() > max_chars {
            break;
        }
        out.push_str(&line);
        shown += 1;
    }
    if shown < total {
        out.push_str(&format!("- … (+{} more files — CodeMap for the full map)\n", total - shown));
    }
    Some(out)
}
