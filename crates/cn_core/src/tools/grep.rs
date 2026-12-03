//! `Grep` tool — search file contents under a root path.
//!
//! Uses `regex` for the pattern and `walkdir` for the walk. Runs
//! entirely client-side on the user's filesystem.
//!
//! # Behavior
//!
//! - **Pattern**: a Rust `regex` crate regex (no PCRE backrefs).
//!   Use raw `\b`/`\d`/`(?i)`/etc.
//! - **Default root**: process CWD; override via `root`.
//! - **Default include**: text files only — same UTF-8/NUL sniff
//!   as `FileRead` so we don't dump binary noise into the chat.
//! - **Optional `glob` filter**: scope to a file pattern
//!   (`*.rs`, `**/*.py`).
//! - **Skip dirs**: same default set as `Glob` (`.git`,
//!   `node_modules`, `target`, …) unless `include_skipped`.
//! - **Credentials below the root are left out**, and the result names any
//!   that would have matched (`sensitive_paths::LeftOut`). `FileRead` on one
//!   asks the user, so a project-wide search never prompts or leaks a `.env`.
//! - **Result shape**: per-match record with `file`, `line`, the
//!   matched line text. Cap on results (default 200, hard 1000)
//!   AND on per-file matches (default 50) so a single noisy file
//!   doesn't drown the response.


use globset::{Glob as GlobPattern, GlobSetBuilder};
use regex::Regex;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use super::{Tool, ToolResult};

const DEFAULT_MAX_TOTAL: usize = 200;
const HARD_MAX_TOTAL: usize = 1000;
const DEFAULT_MAX_PER_FILE: usize = 50;
const DEFAULT_MAX_DEPTH: usize = 12;
const SNIFF_BYTES: usize = 4096;
/// Lines longer than this are truncated in the result so a minified
/// JS bundle that happens to contain the pattern doesn't ship 200KB
/// per match.
const MAX_LINE_CHARS: usize = 400;

const DEFAULT_SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".idea",
    ".vscode",
    ".next",
    ".cache",
];

pub struct Grep;

impl Grep {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Grep {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GrepArgs {
    /// Regex pattern (Rust `regex` syntax). Use `(?i)` prefix for
    /// case-insensitive search.
    pattern: String,
    /// Root to search from; relative to CWD if relative, else
    /// CWD if omitted.
    #[serde(default)]
    root: Option<String>,
    /// Optional file-glob filter (e.g. `**/*.rs`, `*.py`). When
    /// set, only files matching this glob are searched.
    #[serde(default)]
    glob: Option<String>,
    /// Cap on total matches. Default 200, hard cap 1000.
    #[serde(default, deserialize_with = "super::lenient::opt_usize")]
    max_matches: Option<usize>,
    /// Cap on matches PER FILE. Default 50 — keeps a noisy file
    /// from drowning the result.
    #[serde(default)]
    max_per_file: Option<usize>,
    /// Don't apply the default skip-dir list.
    #[serde(default)]
    include_skipped: bool,
    /// Max recursion depth.
    #[serde(default, deserialize_with = "super::lenient::opt_usize")]
    max_depth: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
struct Match {
    file: String,
    line: usize,
    text: String,
}

#[async_trait::async_trait]
impl Tool for Grep {
    fn name(&self) -> &'static str {
        "Grep"
    }

    fn description(&self) -> &'static str {
        "Search file contents for a regex pattern under a root directory. Returns file/line/text per match. Use the optional 'glob' arg to scope to a file pattern. Skips node_modules/.git/target by default."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"pattern": "<regex>", "root": "<abs dir>", "glob": "**/*.rs", "max_matches": 200, "max_per_file": 50, "max_depth": 12, "include_skipped": false}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: GrepArgs = match serde_json::from_value(args.clone()) {
            Ok(p) => p,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("invalid args: {e}"),
                        "args_received": args,
                    }),
                };
            }
        };

        if parsed.pattern.trim().is_empty() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({"error": "empty 'pattern' arg"}),
            };
        }
        let pattern = parsed.pattern.clone();
        let re = match Regex::new(&pattern) {
            Ok(r) => r,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("invalid regex: {e}"),
                        "pattern": pattern,
                    }),
                };
            }
        };

        let max_total = parsed
            .max_matches
            .unwrap_or(DEFAULT_MAX_TOTAL)
            .min(HARD_MAX_TOTAL);
        let max_per_file = parsed.max_per_file.unwrap_or(DEFAULT_MAX_PER_FILE);
        let max_depth = parsed.max_depth.unwrap_or(DEFAULT_MAX_DEPTH);
        let include_skipped = parsed.include_skipped;

        let root = match parsed.root.as_deref().map(str::trim) {
            Some(r) if !r.is_empty() => crate::tool_cwd::resolve(r),
            // The RUN's workdir when the engine installed one, else the process
            // CWD as before. Without this the desktop app — which deliberately
            // never `set_current_dir`s — ran this in whatever directory the
            // executable was launched from instead of the user's project. See
            // `crate::tool_cwd`. The workdir, not the shell's last `cd` (F-009).
            _ => crate::tool_cwd::anchor(),
        };

        // Optional file-glob filter
        let glob_set = match parsed.glob.as_deref() {
            Some(g) if !g.trim().is_empty() => {
                let mut b = GlobSetBuilder::new();
                let gp = match GlobPattern::new(g) {
                    Ok(p) => p,
                    Err(e) => {
                        return ToolResult {
                            name: self.name().to_string(),
                            ok: false,
                            data: serde_json::json!({
                                "error": format!("invalid glob {g:?}: {e}"),
                            }),
                        };
                    }
                };
                b.add(gp);
                Some(b.build().expect("globset build"))
            }
            _ => None,
        };

        log::info!(
            "[cyberneurova::tools::Grep] pattern={pattern:?} root={} glob={:?} max={max_total}",
            root.display(),
            parsed.glob,
        );

        let skip_set: std::collections::HashSet<&str> = if include_skipped {
            std::collections::HashSet::new()
        } else {
            DEFAULT_SKIP_DIRS.iter().copied().collect()
        };
        if let Some(remote) = crate::environment::current() {
            let root_text = root.to_string_lossy().to_string();
            let skip: Vec<&str> = skip_set.iter().copied().collect();
            let query = crate::environment::GrepQuery {
                root: &root_text,
                pattern: &pattern,
                include: parsed.glob.as_deref().map(str::trim).filter(|g| !g.is_empty()),
                skip: &skip,
                max_total: max_total + 1,
                max_per_file,
            };
            let mut found = match remote.env.grep(&query).await {
                Ok(f) => f,
                Err(e) => {
                    return ToolResult {
                        name: self.name().to_string(),
                        ok: false,
                        data: serde_json::json!({ "error": format!("search failed: {e}"), "pattern": pattern }),
                    };
                }
            };
            let mut left_out = crate::sensitive_paths::LeftOut::new(&root);
            found.retain(|h| !left_out.check_file(std::path::Path::new(&h.file), &root));
            let truncated = found.len() > max_total;
            found.truncate(max_total);
            let prefix = format!("{}/", root_text.trim_end_matches('/'));
            let matches: Vec<Match> = found
                .into_iter()
                .map(|h| Match {
                    file: h.file.strip_prefix(&prefix).unwrap_or(&h.file).to_string(),
                    line: h.line,
                    text: h.text.chars().take(MAX_LINE_CHARS).collect(),
                })
                .collect();
            let mut data = serde_json::json!({
                "pattern": pattern,
                "root": root_text,
                "count": matches.len(),
                "matches": matches,
                "truncated": truncated,
            });
            left_out.report(&mut data);
            return ToolResult { name: self.name().to_string(), ok: true, data };
        }
        let root_for_walk = root.clone();
        let pattern_for_walk = pattern.clone();

        let collected = tokio::task::spawn_blocking(move || -> (Vec<Match>, bool, usize, crate::sensitive_paths::LeftOut) {
            let mut hits: Vec<Match> = Vec::new();
            let mut truncated = false;
            let mut files_scanned = 0usize;
            let mut left_out = crate::sensitive_paths::LeftOut::new(&root_for_walk);
            let left_out_dirs = std::cell::RefCell::new(crate::sensitive_paths::LeftOut::new(&root_for_walk));

            let walker = WalkDir::new(&root_for_walk)
                .max_depth(max_depth)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| {
                    if !e.file_type().is_dir() {
                        return true;
                    }
                    if left_out_dirs.borrow_mut().check_dir(e.path(), &root_for_walk) {
                        return false;
                    }
                    let name = e.file_name().to_string_lossy();
                    let name_str: &str = name.as_ref();
                    !skip_set.contains(name_str)
                });

            'outer: for entry in walker.flatten() {
                if !entry.file_type().is_file() {
                    continue;
                }
                let path = entry.path();

                // Glob filter (basename or relative path)
                if let Some(ref gs) = glob_set {
                    let rel = path.strip_prefix(&root_for_walk).unwrap_or(path);
                    let basename = entry.file_name();
                    if !gs.is_match(rel) && !gs.is_match(basename) {
                        continue;
                    }
                }

                // Read up to a generous cap so we can grep even
                // big logs. 4 MB upper bound — bigger than that
                // and the user should narrow the search.
                let content = match std::fs::read(path) {
                    Ok(c) if c.len() <= 4 * 1024 * 1024 => c,
                    _ => continue,
                };

                // Text-file sniff: skip binaries to avoid noisy
                // hits in compiled output.
                let sniff_end = SNIFF_BYTES.min(content.len());
                let sniff = &content[..sniff_end];
                if crate::text::looks_binary(sniff) {
                    continue;
                }

                files_scanned += 1;

                // Best-effort UTF-8 decode (lossy on the rare bad
                // byte so we still get hits).
                let s = crate::text::decode_text(&content);

                // Credentials: searched only to say so if the search would have hit
                // one. Nothing of the file goes back. No hit, no mention, so an
                // ordinary search of a project with a `.env` stays quiet.
                if left_out.is_credential_file(path) {
                    if s.lines().any(|line| re.is_match(line)) {
                        left_out.add(path, &root_for_walk);
                    }
                    continue;
                }

                let mut per_file = 0usize;
                for (idx, line) in s.lines().enumerate() {
                    if re.is_match(line) {
                        let text: String = if line.chars().count() > MAX_LINE_CHARS {
                            let mut t: String = line.chars().take(MAX_LINE_CHARS).collect();
                            t.push_str(" …[truncated]");
                            t
                        } else {
                            line.to_string()
                        };
                        let rel = path
                            .strip_prefix(&root_for_walk)
                            .unwrap_or(path)
                            .to_string_lossy()
                            .to_string();
                        hits.push(Match {
                            file: rel,
                            line: idx + 1,
                            text,
                        });
                        per_file += 1;
                        if hits.len() >= max_total {
                            truncated = true;
                            break 'outer;
                        }
                        if per_file >= max_per_file {
                            break; // move on to next file
                        }
                    }
                }
            }
            // Silence unused-warning; could log this later
            let _ = pattern_for_walk;
            left_out.absorb(left_out_dirs.into_inner());
            (hits, truncated, files_scanned, left_out)
        })
        .await;

        let (matches, truncated, files_scanned, left_out) = match collected {
            Ok(t) => t,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("walk task failed: {e}"),
                    }),
                };
            }
        };

        let mut data = serde_json::json!({
            "pattern": pattern,
            "root": root.to_string_lossy().to_string(),
            "matches": matches,
            "count": matches.len(),
            "files_scanned": files_scanned,
            "truncated": truncated,
        });
        left_out.report(&mut data);
        ToolResult { name: self.name().to_string(), ok: true, data }
    }
}

#[cfg(test)]
mod tests {
    /// A search across a tree gives nothing of a credential file, and says so only
    /// when one would have matched.
    #[tokio::test]
    async fn credentials_are_left_out_of_a_search_and_it_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join(".env"), "API_KEY=hunter2").unwrap();
        std::fs::write(root.join(".env.example"), "API_KEY=changeme").unwrap();
        std::fs::write(root.join("app.py"), "API_KEY = load()").unwrap();
        std::fs::create_dir(root.join(".ssh")).unwrap();
        std::fs::write(root.join(".ssh/id_rsa"), "API_KEY secret").unwrap();
        let grep = |pattern: &str, dir: &std::path::Path| {
            let args = serde_json::json!({ "pattern": pattern, "root": dir.to_string_lossy() });
            async move { super::Grep::new().run(args).await }
        };
        use super::Tool;

        let found = grep("API_KEY", root).await;
        let text = found.data.to_string();
        assert!(found.ok);
        assert!(!text.contains("hunter2"), "leaked: {text}");
        assert!(!text.contains("API_KEY secret"), "leaked: {text}");
        assert!(text.contains("changeme") && text.contains("load()"), "ordinary files still found: {text}");
        let left: Vec<&str> = found.data["left_out"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert!(left.contains(&".env") && left.contains(&".ssh"), "{left:?}");
        assert!(found.data["left_out_note"].as_str().unwrap().contains("FileRead"));

        // No hit in the `.env`, no folder either: not a word about it.
        let quiet = tempfile::tempdir().unwrap();
        std::fs::write(quiet.path().join(".env"), "SECRET=1").unwrap();
        std::fs::write(quiet.path().join("app.py"), "load()").unwrap();
        let clean = grep("load", quiet.path()).await;
        assert!(clean.data.get("left_out").is_none(), "{}", clean.data);

        // Asked about and approved at the gate: a walk of the folder itself finds it.
        let inside = grep("API_KEY", &root.join(".ssh")).await;
        assert!(inside.data.to_string().contains("API_KEY secret"), "{}", inside.data);
    }

    use super::*;
    use serde_json::json;

    async fn tree() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        tokio::fs::write(p.join("a.rs"), b"fn main() {\n    println!(\"hi\");\n}\n")
            .await
            .unwrap();
        tokio::fs::write(p.join("b.py"), b"def hi():\n    print('hello')\n")
            .await
            .unwrap();
        tokio::fs::create_dir_all(p.join("node_modules")).await.unwrap();
        tokio::fs::write(p.join("node_modules/n.js"), b"print(\"NOPE\")\n")
            .await
            .unwrap();
        d
    }

    #[tokio::test]
    async fn finds_text_across_files() {
        let d = tree().await;
        let tool = Grep::new();
        let res = tool
            .run(json!({
                "pattern": "print",
                "root": d.path().to_string_lossy().to_string(),
            }))
            .await;
        assert!(res.ok, "{:?}", res.data);
        let count = res.data["count"].as_u64().unwrap();
        assert!(count >= 2, "expected matches in a.rs + b.py, got {count}");
        // node_modules is skipped by default
        let files: Vec<String> = res.data["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["file"].as_str().unwrap().replace('\\', "/"))
            .collect();
        assert!(!files.iter().any(|f| f.contains("node_modules")));
    }

    #[tokio::test]
    async fn glob_scopes_search() {
        let d = tree().await;
        let tool = Grep::new();
        let res = tool
            .run(json!({
                "pattern": "print",
                "glob": "*.py",
                "root": d.path().to_string_lossy().to_string(),
            }))
            .await;
        assert!(res.ok);
        let files: Vec<String> = res.data["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["file"].as_str().unwrap().replace('\\', "/"))
            .collect();
        assert!(files.iter().all(|f| f.ends_with(".py")));
    }

    #[tokio::test]
    async fn invalid_regex_errors() {
        let d = tree().await;
        let tool = Grep::new();
        let res = tool
            .run(json!({
                "pattern": "[unclosed",
                "root": d.path().to_string_lossy().to_string(),
            }))
            .await;
        assert!(!res.ok);
        assert!(res.data["error"].as_str().unwrap().contains("regex"));
    }
}
