//! `Glob` tool — find files matching a pattern under a root path.
//!
//! Uses `globset` for pattern compilation + `walkdir` for the
//! directory walk. Runs entirely client-side on the user's
//! filesystem.
//!
//! # Behavior
//!
//! - **Pattern syntax**: standard glob (`*`, `?`, `[…]`, `**`).
//!   `**` matches across directory separators (`src/**/*.rs`
//!   matches every `.rs` under `src/`).
//! - **Default root**: process CWD. Can be overridden via `root`.
//! - **Skip-dirs**: by default we skip `.git`, `node_modules`,
//!   `target`, `dist`, `.venv`, `__pycache__`, `.idea`, `.vscode`
//!   to keep walks fast. Override via `include_skipped`.
//! - **Credentials below the root are left out**, and the result names any
//!   the pattern matched (`sensitive_paths::LeftOut`). A root that is itself a
//!   credential path has already asked (`engine::risk`), so nothing's left out.
//! - **Match cap**: 500 results by default. Truncates with a
//!   `truncated: true` flag so the model knows to narrow the
//!   pattern. Configurable up to a hard cap of 5000.
//! - **Match basename or full path**: globs that don't contain `/`
//!   match basenames (`*.rs` finds all .rs files anywhere under
//!   the root). Globs with `/` match the relative path from root
//!   (`src/*.rs` finds .rs files in `src/` only).


use globset::{Glob as GlobPattern, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use super::{Tool, ToolResult};

const DEFAULT_MAX_MATCHES: usize = 500;
const HARD_MAX_MATCHES: usize = 5000;
const DEFAULT_MAX_DEPTH: usize = 12;

/// Directory names we skip during the walk by default. Chosen for
/// the noise-to-signal ratio: research / pentest / dev workflows
/// almost never need to recurse into these.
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

pub struct Glob;

impl Glob {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Glob {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GlobArgs {
    /// One or more glob patterns. Single pattern as a string is
    /// also accepted (see [`PatternsOrSingle`] custom deserialize).
    ///
    /// `pattern` (singular) is accepted as an alias because the sibling `Grep`
    /// tool spells it that way. Two search tools with near-identical purpose and
    /// different required field names is a trap for a model that just used the
    /// other one, and the miss was a hard failure that burned a whole iteration.
    #[serde(alias = "pattern", alias = "globs", alias = "glob")]
    patterns: PatternsOrSingle,
    /// Root to walk from. Absolute or relative to CWD. If omitted,
    /// uses CWD.
    #[serde(default)]
    root: Option<String>,
    /// Cap on results returned. Default 500, hard cap 5000.
    ///
    /// Deserialized leniently: models routinely emit numbers as STRINGS in tool
    /// arguments (`"max_matches": "500"`), and a strict `usize` turns that into a
    /// whole-call failure — for a field that is merely a cap and has a perfectly
    /// good default. Observed live (`s2b`): a `Glob` call carrying a valid
    /// `patterns` still failed to deserialize, costing an iteration.
    #[serde(default, deserialize_with = "super::lenient::opt_usize")]
    max_matches: Option<usize>,
    /// Override the default skip list (don't skip
    /// `target/`/`node_modules/`/etc.). Defaults `false`.
    #[serde(default, deserialize_with = "super::lenient::boolean")]
    include_skipped: bool,
    /// Max recursion depth. Default 12 — deep enough for almost
    /// every project, shallow enough that a pathological tree
    /// can't hang the walk.
    #[serde(default, deserialize_with = "super::lenient::opt_usize")]
    max_depth: Option<usize>,
}


/// Accept either a single string ("**/*.rs") or an array
/// (["**/*.rs", "**/*.toml"]) for `patterns`. Models often emit
/// the single-string form even though our hint shows an array.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum PatternsOrSingle {
    One(String),
    Many(Vec<String>),
}

impl PatternsOrSingle {
    fn into_vec(self) -> Vec<String> {
        match self {
            PatternsOrSingle::One(s) => vec![s],
            PatternsOrSingle::Many(v) => v,
        }
    }
}

#[async_trait::async_trait]
impl Tool for Glob {
    fn name(&self) -> &'static str {
        "Glob"
    }

    fn description(&self) -> &'static str {
        "Find files matching a glob pattern under a root directory. Use ** to recurse (e.g. 'src/**/*.rs'). Returns relative paths. Skips node_modules/.git/target by default."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"patterns": ["**/*.rs"], "root": "<absolute dir>", "max_matches": 500, "max_depth": 12, "include_skipped": false}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: GlobArgs = match serde_json::from_value(args.clone()) {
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

        let patterns = parsed.patterns.into_vec();
        if patterns.is_empty() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({"error": "empty 'patterns' arg"}),
            };
        }
        let max_matches = parsed
            .max_matches
            .unwrap_or(DEFAULT_MAX_MATCHES)
            .min(HARD_MAX_MATCHES);
        let max_depth = parsed.max_depth.unwrap_or(DEFAULT_MAX_DEPTH);
        let include_skipped = parsed.include_skipped;

        let root = match parsed.root {
            Some(r) if !r.trim().is_empty() => crate::tool_cwd::resolve(r.trim()),
            // The RUN's workdir when the engine installed one, else the process
            // CWD as before. Without this the desktop app — which deliberately
            // never `set_current_dir`s — ran this in whatever directory the
            // executable was launched from instead of the user's project. See
            // `crate::tool_cwd`. The workdir, not the shell's last `cd` (F-009).
            _ => crate::tool_cwd::anchor(),
        };

        log::info!(
            "[cyberneurova::tools::Glob] root={} patterns={:?} max={}",
            root.display(),
            patterns,
            max_matches
        );

        // Build globset.
        let mut builder = GlobSetBuilder::new();
        for p in &patterns {
            match GlobPattern::new(p) {
                Ok(g) => {
                    builder.add(g);
                }
                Err(e) => {
                    return ToolResult {
                        name: self.name().to_string(),
                        ok: false,
                        data: serde_json::json!({
                            "error": format!("invalid glob {p:?}: {e}"),
                        }),
                    };
                }
            }
        }
        let set = match builder.build() {
            Ok(s) => s,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("globset build failed: {e}"),
                    }),
                };
            }
        };

        // walkdir runs on the calling thread. For tiny directory
        // trees this is fine. For huge ones we'd want
        // tokio::task::spawn_blocking, but the time budget here is
        // already capped by `max_matches` so we keep it simple.
        let root_clone = root.clone();
        let skip_set: std::collections::HashSet<&str> = if include_skipped {
            std::collections::HashSet::new()
        } else {
            DEFAULT_SKIP_DIRS.iter().copied().collect()
        };

        if let Some(remote) = crate::environment::current() {
            let skip: Vec<&str> = skip_set.iter().copied().collect();
            let files = match remote.env.walk_files(&root.to_string_lossy(), max_depth, &skip).await {
                Ok(f) => f,
                Err(e) => {
                    return ToolResult {
                        name: self.name().to_string(),
                        ok: false,
                        data: serde_json::json!({ "error": format!("walk failed: {e}") }),
                    };
                }
            };
            let mut hits: Vec<String> = Vec::new();
            let mut truncated = false;
            let mut left_out = crate::sensitive_paths::LeftOut::new(&root);
            for rel in files {
                let path = std::path::Path::new(&rel);
                let base = rel.rsplit('/').next().unwrap_or(&rel);
                if set.is_match(path) || set.is_match(std::path::Path::new(base)) {
                    if left_out.check_file(&root.join(&rel), &root) {
                        continue;
                    }
                    if hits.len() >= max_matches {
                        truncated = true;
                        break;
                    }
                    hits.push(rel);
                }
            }
            let mut data = serde_json::json!({
                "root": root.to_string_lossy().to_string(),
                "matches": hits,
                "count": hits.len(),
                "truncated": truncated,
            });
            left_out.report(&mut data);
            return ToolResult { name: self.name().to_string(), ok: true, data };
        }

        let collect = tokio::task::spawn_blocking(move || {
            let mut hits: Vec<String> = Vec::new();
            let mut truncated = false;
            let mut left_out = crate::sensitive_paths::LeftOut::new(&root_clone);
            let left_out_dirs = std::cell::RefCell::new(crate::sensitive_paths::LeftOut::new(&root_clone));
            let walker = WalkDir::new(&root_clone)
                .max_depth(max_depth)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| {
                    if !e.file_type().is_dir() {
                        return true;
                    }
                    if left_out_dirs.borrow_mut().check_dir(e.path(), &root_clone) {
                        return false;
                    }
                    // Skip well-known noise dirs at any depth.
                    let name = e.file_name().to_string_lossy();
                    let name_str: &str = name.as_ref();
                    !skip_set.contains(name_str)
                });
            for entry in walker.flatten() {
                if !entry.file_type().is_file() {
                    continue;
                }
                let rel = match entry.path().strip_prefix(&root_clone) {
                    Ok(r) => r,
                    Err(_) => entry.path(),
                };
                // Test against both the relative path AND the
                // basename, so `*.rs` matches deep files and
                // `src/*.rs` matches scoped patterns.
                let rel_str = rel.to_string_lossy();
                let basename_owned = entry.file_name().to_string_lossy().into_owned();
                let basename_path = std::path::Path::new(&basename_owned);
                let matches = set.is_match(rel) || set.is_match(basename_path);
                if matches {
                    if left_out.check_file(entry.path(), &root_clone) {
                        continue;
                    }
                    hits.push(rel_str.to_string());
                    if hits.len() >= max_matches {
                        truncated = true;
                        break;
                    }
                }
            }
            left_out.absorb(left_out_dirs.into_inner());
            (hits, truncated, left_out)
        })
        .await;

        let (hits, truncated, left_out) = match collect {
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
            "root": root.to_string_lossy().to_string(),
            "patterns": patterns,
            "matches": hits,
            "count": hits.len(),
            "truncated": truncated,
        });
        left_out.report(&mut data);
        ToolResult {
            name: self.name().to_string(),
            ok: true,
            data,
        }
    }
}

#[cfg(test)]
mod tests {
    /// A pattern that matches a credential file leaves it out and says so; a pattern
    /// that doesn't, says nothing.
    #[tokio::test]
    async fn credentials_are_left_out_of_a_listing_and_it_says_so() {
        use super::Tool;
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(".env"), "x").unwrap();
        std::fs::write(tmp.path().join(".env.example"), "x").unwrap();
        std::fs::write(tmp.path().join("main.rs"), "x").unwrap();
        let glob = |pattern: &str| {
            let args = serde_json::json!({ "patterns": [pattern], "root": tmp.path().to_string_lossy() });
            async move { super::Glob::new().run(args).await }
        };
        let env = glob(".env*").await;
        let hits: Vec<&str> = env.data["matches"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert_eq!(hits, [".env.example"]);
        assert_eq!(env.data["left_out"], serde_json::json!([".env"]));
        let rust = glob("*.rs").await;
        assert!(rust.data.get("left_out").is_none(), "{}", rust.data);
    }

    /// Argument shapes a model actually emits. Each of these used to be a HARD
    /// failure that burned a whole iteration and (before issue #13) reported no
    /// reason — `s2b` lost an iteration to exactly this.
    #[test]
    fn accepts_the_arg_shapes_models_actually_send() {
        let cases = [
            // The sibling Grep tool spells it `pattern`, singular.
            serde_json::json!({"pattern": "*"}),
            serde_json::json!({"glob": "**/*.rs"}),
            serde_json::json!({"globs": ["**/*.rs", "**/*.toml"]}),
            // Numbers as strings — routine in tool-call arguments.
            serde_json::json!({"patterns": "*", "max_matches": "500"}),
            serde_json::json!({"patterns": "*", "max_depth": "3"}),
            // Booleans as strings / 0-1.
            serde_json::json!({"patterns": "*", "include_skipped": "true"}),
            serde_json::json!({"patterns": "*", "include_skipped": 1}),
            // Nulls for optional fields.
            serde_json::json!({"patterns": "*", "root": null, "max_matches": null}),
        ];
        for c in cases {
            let parsed = serde_json::from_value::<GlobArgs>(c.clone());
            assert!(parsed.is_ok(), "should parse {c}: {:?}", parsed.err());
        }
    }

    #[test]
    fn lenient_numbers_keep_their_value() {
        let a: GlobArgs =
            serde_json::from_value(serde_json::json!({"patterns": "*", "max_matches": "250"}))
                .unwrap();
        assert_eq!(a.max_matches, Some(250));
        let b: GlobArgs =
            serde_json::from_value(serde_json::json!({"patterns": "*", "max_matches": 250}))
                .unwrap();
        assert_eq!(b.max_matches, Some(250));
    }

    #[test]
    fn lenient_bools_keep_their_meaning() {
        for (v, want) in [
            (serde_json::json!("true"), true),
            (serde_json::json!("yes"), true),
            (serde_json::json!(1), true),
            (serde_json::json!("false"), false),
            (serde_json::json!(0), false),
            (serde_json::json!(true), true),
        ] {
            let a: GlobArgs =
                serde_json::from_value(serde_json::json!({"patterns": "*", "include_skipped": v}))
                    .unwrap();
            assert_eq!(a.include_skipped, want, "for {v}");
        }
    }

    /// Tolerance must not become "accept anything" — a call with no pattern at
    /// all is still a real error the model needs to hear about.
    #[test]
    fn still_rejects_a_call_with_no_pattern() {
        assert!(serde_json::from_value::<GlobArgs>(serde_json::json!({})).is_err());
        assert!(serde_json::from_value::<GlobArgs>(serde_json::json!({"root": "/tmp"})).is_err());
    }

    use super::*;
    use serde_json::json;

    async fn setup_tree() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        tokio::fs::create_dir_all(p.join("src/inner")).await.unwrap();
        tokio::fs::create_dir_all(p.join("node_modules/x")).await.unwrap();
        tokio::fs::write(p.join("a.rs"), b"//").await.unwrap();
        tokio::fs::write(p.join("README.md"), b"#").await.unwrap();
        tokio::fs::write(p.join("src/main.rs"), b"fn main(){}").await.unwrap();
        tokio::fs::write(p.join("src/inner/lib.rs"), b"//").await.unwrap();
        tokio::fs::write(p.join("node_modules/x/pkg.rs"), b"//").await.unwrap();
        dir
    }

    #[tokio::test]
    async fn finds_rust_files_recursively() {
        let dir = setup_tree().await;
        let tool = Glob::new();
        let res = tool
            .run(json!({
                "patterns": ["**/*.rs"],
                "root": dir.path().to_string_lossy().to_string(),
            }))
            .await;
        assert!(res.ok);
        let matches: Vec<String> = res.data["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().replace('\\', "/"))
            .collect();
        assert!(matches.contains(&"a.rs".to_string()));
        assert!(matches.contains(&"src/main.rs".to_string()));
        assert!(matches.contains(&"src/inner/lib.rs".to_string()));
        // node_modules is skipped by default
        assert!(!matches.iter().any(|m| m.contains("node_modules")));
    }

    #[tokio::test]
    async fn include_skipped_returns_node_modules() {
        let dir = setup_tree().await;
        let tool = Glob::new();
        let res = tool
            .run(json!({
                "patterns": ["**/*.rs"],
                "root": dir.path().to_string_lossy().to_string(),
                "include_skipped": true,
            }))
            .await;
        assert!(res.ok);
        let matches: Vec<String> = res.data["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().replace('\\', "/"))
            .collect();
        assert!(matches.iter().any(|m| m.contains("node_modules")));
    }

    #[tokio::test]
    async fn basename_pattern_matches_anywhere() {
        let dir = setup_tree().await;
        let tool = Glob::new();
        let res = tool
            .run(json!({
                "patterns": "*.md",
                "root": dir.path().to_string_lossy().to_string(),
            }))
            .await;
        assert!(res.ok);
        assert_eq!(res.data["count"], 1);
        assert_eq!(
            res.data["matches"][0].as_str().unwrap().replace('\\', "/"),
            "README.md"
        );
    }

    #[tokio::test]
    async fn invalid_pattern_errors_cleanly() {
        let dir = setup_tree().await;
        let tool = Glob::new();
        let res = tool
            .run(json!({
                "patterns": ["[unclosed"],
                "root": dir.path().to_string_lossy().to_string(),
            }))
            .await;
        assert!(!res.ok);
        assert!(res.data["error"].as_str().unwrap().contains("invalid glob"));
    }
}
