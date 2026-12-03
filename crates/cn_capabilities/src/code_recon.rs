//! `CodeRecon` — structured repository/codebase inventory.
//!
//! No network: this is the local "what is this codebase?" capability. It records
//! languages, manifests, entry points and sensitive files as observations. L2
//! decides what any of it means for the engagement.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use cn_core::tools::{Tool, ToolResult};

use crate::common::now;
use crate::observation::Observation;

#[derive(Debug, Deserialize, Default)]
struct Args {
    path: String,
    #[serde(default)]
    max_files: Option<usize>,
}

pub struct CodeRecon;

impl CodeRecon {
    pub fn new() -> Self {
        Self
    }
}

impl Default for CodeRecon {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Tool for CodeRecon {
    fn name(&self) -> &'static str {
        "CodeRecon"
    }

    fn description(&self) -> &'static str {
        "Inventory a repository: languages, dependency manifests, entry points and \
         sensitive files. Returns structured code-asset observations (no network)."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"path": "/abs/repo", "max_files": 500}"#
    }

    fn tags(&self) -> &'static [&'static str] {
        &["recon"]
    }

    /// Reads local files only.
    fn needs_approval(&self, _args: &serde_json::Value) -> bool {
        false
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let a: Args = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => return err(&format!("bad args: {e}")),
        };
        if a.path.trim().is_empty() {
            return err("path is required");
        }
        let root = PathBuf::from(&a.path);
        if !root.is_dir() {
            return err(&format!("not a directory: {}", root.display()));
        }
        let max = a.max_files.unwrap_or(500).clamp(1, 5_000);
        let started = now();
        let mut files = Vec::new();
        let mut languages: HashMap<String, usize> = HashMap::new();
        walk(&root, 0, max, &mut files);
        for f in &files {
            if let Some(ext) = f.extension().and_then(|e| e.to_str()) {
                *languages.entry(ext.to_ascii_lowercase()).or_default() += 1;
            }
        }

        let mut observations = Vec::new();
        let mut obs = |kind: &str, value: String, summary: String| {
            let mut o = Observation::asset(
                &a.path,
                "code-recon",
                "builtin",
                "builtin",
                &started,
                false,
                kind,
                value,
            );
            o.evidence.summary = summary;
            o.evidence.excerpt = o.evidence.summary.clone();
            observations.push(o);
        };

        obs(
            "repository",
            root.display().to_string(),
            format!("{} files scanned (max {max})", files.len()),
        );
        let mut langs: Vec<(String, usize)> = languages.into_iter().collect();
        langs.sort_by(|a, b| b.1.cmp(&a.1));
        for (ext, count) in langs.into_iter().take(12) {
            obs(
                "language",
                ext,
                format!("{count} file(s) with this extension"),
            );
        }

        for f in &files {
            let name = f.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let path = f.display().to_string();
            if is_manifest(name) {
                obs("manifest", path.clone(), format!("dependency/build manifest: {name}"));
            }
            if is_entrypoint(name) {
                obs("entrypoint", path.clone(), format!("likely entry point: {name}"));
            }
            if is_sensitive(name) {
                obs("sensitive", path.clone(), format!("sensitive-looking file: {name}"));
            }
        }

        ToolResult {
            name: self.name().to_string(),
            ok: true,
            data: serde_json::json!({
                "observations": observations,
                "files_scanned": files.len(),
            }),
        }
    }
}

fn err(message: &str) -> ToolResult {
    ToolResult {
        name: "CodeRecon".into(),
        ok: false,
        data: serde_json::json!({ "error": message }),
    }
}

fn walk(dir: &Path, depth: usize, max: usize, out: &mut Vec<PathBuf>) {
    if depth > 12 || out.len() >= max {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= max {
            return;
        }
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if matches!(
                name.as_ref(),
                ".git" | "target" | "node_modules" | ".venv" | "venv" | "dist" | "build" | ".next"
            ) {
                continue;
            }
            walk(&path, depth + 1, max, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn is_manifest(name: &str) -> bool {
    matches!(
        name,
        "Cargo.toml"
            | "package.json"
            | "go.mod"
            | "requirements.txt"
            | "pyproject.toml"
            | "pom.xml"
            | "build.gradle"
            | "Gemfile"
            | "composer.json"
            | "Dockerfile"
            | "docker-compose.yml"
            | "docker-compose.yaml"
    )
}

fn is_entrypoint(name: &str) -> bool {
    matches!(
        name,
        "main.rs" | "lib.rs" | "main.py" | "app.py" | "server.py" | "index.js" | "index.ts"
            | "main.go" | "main.ts" | "server.js" | "server.ts"
    )
}

fn is_sensitive(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == ".env"
        || lower.starts_with(".env.")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.contains("secret")
        || lower.contains("credential")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn inventories_a_repository() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname='x'").unwrap();
        std::fs::write(dir.path().join("main.rs"), "fn main(){}").unwrap();
        std::fs::write(dir.path().join(".env"), "SECRET=1").unwrap();
        let tool = CodeRecon::new();
        let res = tool
            .run(serde_json::json!({"path": dir.path(), "max_files": 50}))
            .await;
        assert!(res.ok);
        let obs = res.data["observations"].as_array().unwrap();
        assert!(obs.iter().any(|o| o["asset"]["kind"] == "manifest"));
        assert!(obs.iter().any(|o| o["asset"]["kind"] == "sensitive"));
    }
}
