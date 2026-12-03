//! `FindFolders` + `SetWorkdir` — help the user pick a proper working folder.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Deserialize;

use super::{Tool, ToolResult};

/// Files whose presence marks a folder as a project root, with the kind shown.
const MARKERS: &[(&str, &str)] = &[
    (".git", "git"),
    ("package.json", "node"),
    ("Cargo.toml", "rust"),
    ("pyproject.toml", "python"),
    ("requirements.txt", "python"),
    ("go.mod", "go"),
    ("pom.xml", "java"),
    ("build.gradle", "java"),
    ("build.gradle.kts", "kotlin"),
    ("composer.json", "php"),
    ("Gemfile", "ruby"),
    ("pubspec.yaml", "flutter"),
    ("CMakeLists.txt", "c/c++"),
];

/// Never descend into these (huge, generated, or system).
const SKIP: &[&str] = &[
    "node_modules", ".git", "target", "dist", "build", ".next", ".venv", "venv",
    "__pycache__", ".cache", "AppData", "Library", "Windows", "Program Files",
    "Program Files (x86)", "ProgramData", "$Recycle.Bin", "System Volume Information",
    ".cargo", ".rustup", ".npm", ".gradle", ".m2", ".nuget", "Pods", ".Trash",
];

const MAX_DEPTH: usize = 3;
const MAX_VISITS: usize = 6000;
const BUDGET: Duration = Duration::from_secs(4);

#[derive(Debug, Clone, serde::Serialize)]
pub struct Candidate {
    pub path: String,
    pub name: String,
    pub kind: String,
    /// Unix seconds of the folder's last change (newest first).
    pub modified: u64,
}

/// Where people keep projects: home + its usual subfolders, and (Windows) the
/// top level of each non-system drive (`D:\code`).
fn roots() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(home) = dirs::home_dir() {
        for sub in [
            "", "Documents", "Desktop", "Projects", "projects", "dev", "Dev", "code", "Code",
            "src", "source/repos", "workspace", "Workspace", "git", "GitHub", "repos",
        ] {
            let p = if sub.is_empty() { home.clone() } else { home.join(sub) };
            if p.is_dir() {
                out.push(p);
            }
        }
    }
    #[cfg(windows)]
    for letter in b'C'..=b'Z' {
        let p = PathBuf::from(format!("{}:\\", letter as char));
        if p.is_dir() {
            out.push(p);
        }
    }
    out.dedup();
    out
}

fn kind_of(dir: &Path) -> Option<&'static str> {
    MARKERS.iter().find(|(f, _)| dir.join(f).exists()).map(|(_, k)| *k)
}

fn modified(dir: &Path) -> u64 {
    std::fs::metadata(dir)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Scan for project folders under `roots`, bounded by depth, visits and time.
/// A project root isn't descended into (its subfolders are the project's own).
pub fn scan(roots: &[PathBuf], query: Option<&str>, limit: usize) -> Vec<Candidate> {
    let q = query.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
    let start = Instant::now();
    let mut visits = 0usize;
    let mut seen = std::collections::HashSet::new();
    let mut found: Vec<Candidate> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = roots.iter().map(|r| (r.clone(), 0)).collect();
    while let Some((dir, depth)) = stack.pop() {
        if visits >= MAX_VISITS || start.elapsed() > BUDGET {
            break;
        }
        visits += 1;
        let canon = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !seen.insert(canon) {
            continue;
        }
        if depth > 0 {
            if let Some(kind) = kind_of(&dir) {
                let name = dir.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                let path = dir.to_string_lossy().to_string();
                if q.as_deref().is_none_or(|q| path.to_lowercase().contains(q)) {
                    found.push(Candidate { path, name, kind: kind.to_string(), modified: modified(&dir) });
                }
                continue;
            }
        }
        if depth >= MAX_DEPTH {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || SKIP.iter().any(|s| s.eq_ignore_ascii_case(&name)) {
                continue;
            }
            stack.push((e.path(), depth + 1));
        }
    }
    found.sort_by(|a, b| b.modified.cmp(&a.modified));
    found.truncate(limit);
    found
}

/// Likely project folders on this machine (newest first) — the same scan the
/// `FindFolders` tool runs, for the desktop's "Suggest" button.
pub fn candidates(query: Option<&str>, limit: usize) -> Vec<Candidate> {
    scan(&roots(), query, limit)
}

pub struct FindFolders;
impl FindFolders {
    pub fn new() -> Self {
        Self
    }
}
impl Default for FindFolders {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize, Default)]
struct FindArgs {
    #[serde(default)]
    query: String,
    #[serde(default)]
    limit: usize,
}

#[async_trait::async_trait]
impl Tool for FindFolders {
    fn name(&self) -> &'static str {
        "FindFolders"
    }
    fn description(&self) -> &'static str {
        "List likely project folders on this machine (git repos and folders with a \
         package.json, Cargo.toml, pyproject.toml, go.mod, …), most recently changed \
         first. Use it when the user needs a working folder and doesn't know the \
         path: then offer the best few as AskUser options (full paths). `query` \
         filters by part of the path/name; `limit` defaults to 12."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"query": "shop", "limit": 12}"#
    }
    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let a: FindArgs = serde_json::from_value(args).unwrap_or_default();
        let limit = if a.limit == 0 { 12 } else { a.limit.min(40) };
        let query = a.query.clone();
        let found = tokio::task::spawn_blocking(move || scan(&roots(), Some(&query), limit))
            .await
            .unwrap_or_default();
        ToolResult {
            name: self.name().to_string(),
            ok: true,
            data: serde_json::json!({
                "folders": found,
                "note": if found.is_empty() {
                    "No project folders found. Ask the user for the path instead."
                } else {
                    "Offer the best few to the user with AskUser (full paths as the options); only set one they picked."
                },
            }),
        }
    }
}

pub struct SetWorkdir;
impl SetWorkdir {
    pub fn new() -> Self {
        Self
    }
}
impl Default for SetWorkdir {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Tool for SetWorkdir {
    fn name(&self) -> &'static str {
        "SetWorkdir"
    }
    fn description(&self) -> &'static str {
        "Save a folder as YOUR working folder (where your files and commands run \
         from next time). Only call it with a folder the USER chose — offer options \
         with AskUser first (FindFolders finds candidates). `path` must be an \
         existing folder. Takes effect from the next message."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"path": "C:\\Users\\me\\projects\\shop"}"#
    }
    async fn run(&self, _args: serde_json::Value) -> ToolResult {
        // The engine intercepts SetWorkdir when the host can save it; reaching the
        // registry means nothing can.
        ToolResult {
            name: self.name().to_string(),
            ok: false,
            data: serde_json::json!({
                "error": "SetWorkdir isn't available here — tell the user the path to set in the co-worker's settings instead."
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_finds_project_roots_and_skips_noise() {
        let root_scratch = crate::test_support::ScratchDir::new("cn_findfolders");
        let root = root_scratch.path().to_path_buf();
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("work/shop/src")).unwrap();
        std::fs::write(root.join("work/shop/package.json"), "{}").unwrap();
        std::fs::create_dir_all(root.join("work/api")).unwrap();
        std::fs::write(root.join("work/api/Cargo.toml"), "").unwrap();
        // Inside a project / a skipped dir: never reported separately.
        std::fs::create_dir_all(root.join("work/shop/node_modules/lib")).unwrap();
        std::fs::write(root.join("work/shop/node_modules/lib/package.json"), "{}").unwrap();
        std::fs::create_dir_all(root.join("plain")).unwrap();

        let all = scan(std::slice::from_ref(&root), None, 20);
        let names: Vec<&str> = all.iter().map(|c| c.name.as_str()).collect();
        assert!(names.contains(&"shop") && names.contains(&"api"), "{names:?}");
        assert_eq!(all.len(), 2, "{names:?}");
        let shop = all.iter().find(|c| c.name == "shop").unwrap();
        assert_eq!(shop.kind, "node");

        let only = scan(std::slice::from_ref(&root), Some("API"), 20);
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].name, "api");
        let _ = std::fs::remove_dir_all(&root);
    }
}
