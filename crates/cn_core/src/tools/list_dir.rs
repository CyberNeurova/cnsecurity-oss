//! `ListDir` tool — list the entries in a directory on the user's
//! machine.
//!
//! Runs entirely client-side (`tokio::fs::read_dir`). Returns entry
//! names + kinds (file / dir / symlink) + size for files. Designed
//! for the agentic research surface: the model can walk a project
//! tree, inspect a directory before deciding what to read or run.
//!
//! # Behavior
//!
//! - Default sort: directories first (alphabetical), then files
//!   (alphabetical). Matches `ls` with the user expectation.
//! - Entry cap: 200 entries by default to keep the response from
//!   flooding the chat. Configurable via `max_entries` up to 2000.
//!   When capped, the result carries `truncated: true` + a hint to
//!   `Glob` for a more targeted listing.
//! - Hidden files: included by default (dot-files matter for
//!   security/config research). Configurable via `include_hidden`.
//! - Symlink handling: `entry_type` is reported as `"symlink"`;
//!   we do NOT follow them in this tool (`Glob` follows).
//! - No recursion. Use `Glob` for `**/*.py`-style walks.


use serde::{Deserialize, Serialize};

use super::{Tool, ToolResult};

const DEFAULT_MAX_ENTRIES: usize = 200;
const HARD_MAX_ENTRIES: usize = 2000;

pub struct ListDir;

impl ListDir {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ListDir {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ListDirArgs {
    /// Absolute or relative directory path.
    path: String,
    /// Maximum entries to return. Defaults to
    /// [`DEFAULT_MAX_ENTRIES`]; clamped to [`HARD_MAX_ENTRIES`].
    #[serde(default, deserialize_with = "super::lenient::opt_usize")]
    max_entries: Option<usize>,
    /// Include dot-files / hidden entries. Defaults `true` because
    /// security research often cares about `.env`, `.git`,
    /// `.ssh`, etc.
    #[serde(default = "default_true")]
    include_hidden: bool,
}

fn default_true() -> bool {
    true
}

#[async_trait::async_trait]
impl Tool for ListDir {
    fn name(&self) -> &'static str {
        "ListDir"
    }

    fn description(&self) -> &'static str {
        "List the entries of a directory on the user's local filesystem. Returns names, kinds (file/dir/symlink), and file sizes. Use to walk a project tree before deciding what to read or run."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"path": "<absolute dir>", "max_entries": 200, "include_hidden": true}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: ListDirArgs = match serde_json::from_value(args.clone()) {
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

        let path_str = parsed.path.trim().to_string();
        if path_str.is_empty() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({"error": "empty 'path' arg"}),
            };
        }
        // Relative to the workdir, not the app's own directory (F-009).
        let path = crate::tool_cwd::resolve(&path_str);
        let max_entries = parsed
            .max_entries
            .unwrap_or(DEFAULT_MAX_ENTRIES)
            .min(HARD_MAX_ENTRIES);
        let include_hidden = parsed.include_hidden;

        log::info!(
            "[cyberneurova::tools::ListDir] path={path_str} max={max_entries} hidden={include_hidden}"
        );

        if let Some(remote) = crate::environment::current() {
            let listed = remote.env.list(&path.to_string_lossy()).await;
            let mut entries: Vec<Entry> = match listed {
                Ok(found) => found
                    .into_iter()
                    .filter(|e| include_hidden || !e.name.starts_with('.'))
                    .map(|e| Entry {
                        size_bytes: (e.kind == "file").then_some(e.size),
                        name: e.name,
                        entry_type: e.kind.to_string(),
                    })
                    .collect(),
                Err(e) => {
                    return ToolResult {
                        name: self.name().to_string(),
                        ok: false,
                        data: serde_json::json!({ "error": format!("read_dir failed: {e}"), "path": path_str }),
                    };
                }
            };
            entries.sort_by(|a, b| {
                (b.entry_type == "dir")
                    .cmp(&(a.entry_type == "dir"))
                    .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            });
            let truncated = entries.len() > max_entries;
            entries.truncate(max_entries);
            return ToolResult {
                name: self.name().to_string(),
                ok: true,
                data: serde_json::json!({ "path": path_str, "entries": entries, "truncated": truncated }),
            };
        }

        // Verify the path is a directory before opening read_dir,
        // so we can return a clearer error than the OS's.
        let meta = match tokio::fs::metadata(&path).await {
            Ok(m) => m,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("stat failed: {e}"),
                        "path": path_str,
                    }),
                };
            }
        };
        if !meta.is_dir() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": "path is not a directory",
                    "path": path_str,
                    "is_file": meta.is_file(),
                }),
            };
        }

        // Walk one level. We collect everything first because we
        // need to sort + apply the entry cap on the sorted result
        // (otherwise an early `truncated: true` would drop entries
        // the user actually cared about).
        let mut entries: Vec<Entry> = Vec::new();
        let mut total_seen = 0usize;
        let mut reader = match tokio::fs::read_dir(&path).await {
            Ok(r) => r,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("read_dir failed: {e}"),
                        "path": path_str,
                    }),
                };
            }
        };
        while let Ok(Some(dirent)) = reader.next_entry().await {
            total_seen += 1;
            let name = dirent.file_name().to_string_lossy().to_string();
            if !include_hidden && name.starts_with('.') {
                continue;
            }
            // file_type() doesn't follow symlinks; metadata()
            // would. We want the raw kind, so use file_type.
            let ft = match dirent.file_type().await {
                Ok(t) => t,
                Err(_) => continue, // skip unreadable entries silently
            };
            let entry_type = if ft.is_dir() {
                "dir"
            } else if ft.is_symlink() {
                "symlink"
            } else if ft.is_file() {
                "file"
            } else {
                "other"
            };
            // Size only for regular files. Symlink target size is
            // misleading; directory size on most filesystems is
            // not what users mean by "size".
            let size = if entry_type == "file" {
                dirent.metadata().await.ok().map(|m| m.len())
            } else {
                None
            };
            entries.push(Entry {
                name,
                entry_type: entry_type.to_string(),
                size_bytes: size,
            });
        }

        // Dirs-first, then alphabetical within group. Matches
        // `ls --group-directories-first` / Windows Explorer's
        // default. Helps the model scan large trees quickly.
        entries.sort_by(|a, b| {
            let kind_cmp = (b.entry_type == "dir").cmp(&(a.entry_type == "dir"));
            if kind_cmp != std::cmp::Ordering::Equal {
                kind_cmp
            } else {
                a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase())
            }
        });

        let truncated = entries.len() > max_entries;
        entries.truncate(max_entries);

        ToolResult {
            name: self.name().to_string(),
            ok: true,
            data: serde_json::json!({
                "path": path_str,
                "entries": entries,
                "count": entries.len(),
                "total_in_dir": total_seen,
                "truncated": truncated,
                "include_hidden": include_hidden,
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    name: String,
    entry_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_bytes: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn lists_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("a.txt"), b"a").await.unwrap();
        tokio::fs::write(dir.path().join("b.txt"), b"bb").await.unwrap();
        tokio::fs::create_dir(dir.path().join("sub")).await.unwrap();

        let tool = ListDir::new();
        let res = tool
            .run(json!({"path": dir.path().to_string_lossy().to_string()}))
            .await;
        assert!(res.ok);
        let entries = res.data["entries"].as_array().unwrap();
        // Dirs first
        assert_eq!(entries[0]["name"], "sub");
        assert_eq!(entries[0]["entry_type"], "dir");
        // Then files alphabetical
        assert_eq!(entries[1]["name"], "a.txt");
        assert_eq!(entries[1]["entry_type"], "file");
        assert_eq!(entries[1]["size_bytes"], 1);
        assert_eq!(entries[2]["name"], "b.txt");
        assert_eq!(entries[2]["size_bytes"], 2);
    }

    #[tokio::test]
    async fn hidden_filter_works() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join(".env"), b"x").await.unwrap();
        tokio::fs::write(dir.path().join("a.txt"), b"y").await.unwrap();

        let tool = ListDir::new();
        let res_with = tool
            .run(json!({"path": dir.path().to_string_lossy().to_string(), "include_hidden": true}))
            .await;
        assert_eq!(res_with.data["entries"].as_array().unwrap().len(), 2);

        let res_without = tool
            .run(json!({"path": dir.path().to_string_lossy().to_string(), "include_hidden": false}))
            .await;
        assert_eq!(res_without.data["entries"].as_array().unwrap().len(), 1);
        assert_eq!(res_without.data["entries"][0]["name"], "a.txt");
    }

    #[tokio::test]
    async fn rejects_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-dir.txt");
        tokio::fs::write(&file, b"x").await.unwrap();
        let tool = ListDir::new();
        let res = tool
            .run(json!({"path": file.to_string_lossy().to_string()}))
            .await;
        assert!(!res.ok);
        assert_eq!(res.data["is_file"], true);
    }

    #[tokio::test]
    async fn caps_at_max_entries() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..10 {
            tokio::fs::write(dir.path().join(format!("f{i:02}.txt")), b"x")
                .await
                .unwrap();
        }
        let tool = ListDir::new();
        let res = tool
            .run(json!({"path": dir.path().to_string_lossy().to_string(), "max_entries": 5}))
            .await;
        assert!(res.ok);
        assert_eq!(res.data["truncated"], true);
        assert_eq!(res.data["entries"].as_array().unwrap().len(), 5);
        assert_eq!(res.data["total_in_dir"], 10);
    }
}
