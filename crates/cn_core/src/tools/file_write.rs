//! `FileWrite` tool — create or overwrite a file on the user's
//! machine.
//!
//! Runs entirely client-side (`tokio::fs::write`). The model can
//! write source code, configs, exploits, scripts, anything — same
//! threat model as Claude Code, the USER is the operator.
//!
//! # Behavior
//!
//! - **Create-only by default; existing files are protected.** Writing a path
//!   that already exists is REFUSED unless the caller passes an explicit
//!   `overwrite: true`. FileWrite replaces the ENTIRE file, so on an existing
//!   file it's almost always the wrong tool — `FileEdit` should be used for a
//!   targeted change. This guard stops the model from silently clobbering a large
//!   file it only meant to patch. (`overwrite: false` also refuses, explicitly.)
//! - **`create_dirs: true`** (default) — parent directories are
//!   `mkdir -p`'d as needed. If false and the parent doesn't
//!   exist, return an error.
//! - **Size cap**: 4 MB per call. Bigger writes should chunk or
//!   use ShellExec with redirects.
//! - **Returns** `{path, bytes_written, existed_before}` so the
//!   model knows whether it created or overwrote.


use serde::{Deserialize, Serialize};

use super::{Tool, ToolResult};

const HARD_MAX_BYTES: usize = 4 * 1024 * 1024;

pub struct FileWrite;

impl FileWrite {
    pub fn new() -> Self {
        Self
    }
}

impl Default for FileWrite {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileWriteArgs {
    path: String,
    content: String,
    /// EXPLICIT intent to replace an existing file's ENTIRE contents. Leave it
    /// UNSET to create a new file. Unset + the file already exists is REFUSED
    /// (use FileEdit for a targeted change, or pass `overwrite:true` to knowingly
    /// replace the whole file). `false` also refuses. This guard stops the model
    /// from silently clobbering a large existing file when it meant to patch it.
    #[serde(default, deserialize_with = "super::lenient::opt_bool")]
    overwrite: Option<bool>,
    /// Create parent directories if they don't exist. Default true.
    #[serde(default = "default_true", deserialize_with = "super::lenient::boolean_default_true")]
    create_dirs: bool,
    /// Add `content` to the END of the file (created if missing) instead of
    /// replacing it — how a big file/report is written in parts so no single
    /// reply exceeds the output limit. Never clobbers, so no overwrite guard.
    #[serde(default, deserialize_with = "super::lenient::opt_bool")]
    append: Option<bool>,
}

fn default_true() -> bool {
    true
}

#[async_trait::async_trait]
impl Tool for FileWrite {
    fn name(&self) -> &'static str {
        "FileWrite"
    }

    fn description(&self) -> &'static str {
        "Create a NEW file on the user's local filesystem (scripts, configs, source code). To CHANGE a file that ALREADY EXISTS, use FileEdit, NOT FileWrite — FileWrite replaces the whole file. Overwriting an existing file requires an explicit overwrite:true. append:true adds content to the END instead (creating the file if needed) — write a big file or report in parts that way, a few sections per call. 4 MB cap."
    }

    fn args_hint(&self) -> &'static str {
        // Every accepted arg MUST appear here: the schema is derived from this hint
        // with additionalProperties:false, so a missing key (overwrite/append used
        // to be missing) can't be sent at all under constrained decoding.
        r#"{"path": "<absolute path>", "content": "<full file body>", "create_dirs": true, "overwrite": false, "append": false}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: FileWriteArgs = match serde_json::from_value(args.clone()) {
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
        // A relative path is the run's folder, like the approval check assumes
        // (not the app's own working directory, where it used to land).
        let path = crate::tool_cwd::resolve(&path_str);
        // Held to the end of this call: another agent's write to this file waits
        // (see `file_lock`).
        let _file_lock = super::file_lock::lock(&path).await;
        let bytes = parsed.content.as_bytes();
        if bytes.len() > HARD_MAX_BYTES {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("content over {} MB cap", HARD_MAX_BYTES / 1024 / 1024),
                    "content_bytes": bytes.len(),
                }),
            };
        }

        let existed_before_meta = crate::environment::fs::metadata(&path).await.ok();
        let existed_before = existed_before_meta.is_some();
        if parsed.append == Some(true) {
            if parsed.create_dirs {
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    let _ = crate::environment::fs::create_dir_all(parent).await;
                }
            }
            use tokio::io::AsyncWriteExt;
            let res = async {
                if let Some(remote) = crate::environment::current() {
                    return remote.env.append(&path.to_string_lossy(), bytes).await;
                }
                let mut f = tokio::fs::OpenOptions::new().create(true).append(true).open(&path).await?;
                f.write_all(bytes).await?;
                f.flush().await
            }
            .await;
            return match res {
                Ok(()) => {
                    let total = crate::environment::fs::metadata(&path).await.map(|m| m.len()).unwrap_or(0);
                    let added = bytes.iter().filter(|b| **b == b'\n').count()
                        + usize::from(!bytes.is_empty() && bytes.last() != Some(&b'\n'));
                    ToolResult {
                        name: self.name().to_string(),
                        ok: true,
                        data: serde_json::json!({
                            "path": path_str,
                            "appended_bytes": bytes.len(),
                            "total_bytes": total,
                            "existed_before": existed_before,
                            "lines_added": added,
                            "lines_removed": 0,
                        }),
                    }
                }
                Err(e) => ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({ "error": format!("append failed: {e}"), "path": path_str }),
                },
            };
        }
        if existed_before {
            match parsed.overwrite {
                // Explicit intent to replace the whole file — allowed.
                Some(true) => {}
                Some(false) => {
                    return ToolResult {
                        name: self.name().to_string(),
                        ok: false,
                        data: serde_json::json!({
                            "error": "file exists and overwrite=false",
                            "path": path_str,
                        }),
                    };
                }
                // Unset + the file exists: refuse the IMPLICIT whole-file rewrite.
                // FileWrite replaces the ENTIRE file, so on an existing file it's
                // almost always the wrong tool — it discards everything the model
                // didn't retype (the reported "rewrote the whole file" bug). Make
                // the model choose consciously and point it at FileEdit.
                None => {
                    return ToolResult {
                        name: self.name().to_string(),
                        ok: false,
                        data: serde_json::json!({
                            "error": "refusing to implicitly overwrite an existing file",
                            "path": path_str,
                            "existing_bytes": existed_before_meta.map(|m| m.len()).unwrap_or(0),
                            // Says it may be NEW: a sub-agent that listed the folder
                            // earlier trusted "empty" while another agent had since
                            // created this shared log (owner's ponytail run).
                            "recover": "This file already exists (it may have been created since you last looked, e.g. by another agent). To ADD to it, call FileWrite again with \"append\": true — your content goes at the end and nothing is lost. To change part of it, use FileEdit (old_string→new_string). DO NOT create a new file with a different name (e.g. foo_v2.py, foo2.py) — that creates clutter and does not fix the original. Only call FileWrite again with \"overwrite\": true if you genuinely intend to replace the ENTIRE file.",
                        }),
                    };
                }
            }
        }

        // Slice 68ab — capture the existing content (if any) so the
        // UI diff card can show what's being replaced. Cap at 64 KB
        // to keep ToolResult payloads bounded; longer files get the
        // first 64 KB only with `old_content_truncated: true`.
        const DIFF_PREVIEW_CAP: usize = 64 * 1024;
        let old_content_str: Option<String> = if existed_before {
            match crate::environment::fs::read(&path).await {
                Ok(b) => {
                    let truncated = b.len() > DIFF_PREVIEW_CAP;
                    let slice = &b[..b.len().min(DIFF_PREVIEW_CAP)];
                    // Best-effort UTF-8; binary files just yield None
                    // so the diff card falls back to "binary file" text.
                    String::from_utf8(slice.to_vec())
                        .ok()
                        .map(|s| if truncated { format!("{s}\n…[truncated]…") } else { s })
                }
                Err(_) => None,
            }
        } else {
            None
        };

        if parsed.create_dirs {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    if let Err(e) = crate::environment::fs::create_dir_all(parent).await {
                        return ToolResult {
                            name: self.name().to_string(),
                            ok: false,
                            data: serde_json::json!({
                                "error": format!("create_dir_all failed: {e}"),
                                "parent": parent.to_string_lossy().to_string(),
                            }),
                        };
                    }
                }
            }
        }

        match crate::environment::fs::write(&path, bytes).await {
            Ok(()) => {
                log::info!(
                    "[cyberneurova::tools::FileWrite] wrote {} bytes to {}",
                    bytes.len(),
                    path.display()
                );
                // Slice 68ab — line counts + diff preview for the UI
                // chip drawer. For a fresh create, lines_removed=0
                // and lines_added=line_count(new). For an overwrite,
                // we report both. Counting via `lines().count()`
                // includes the trailing partial line for fidelity
                // with what the user expects to see in `wc -l +1`.
                let new_content_str = std::str::from_utf8(bytes).ok().map(|s| {
                    let truncated = s.len() > DIFF_PREVIEW_CAP;
                    let slice: String = s.chars().take(DIFF_PREVIEW_CAP).collect();
                    if truncated { format!("{slice}\n…[truncated]…") } else { slice }
                });
                let new_lines = bytes.iter().filter(|b| **b == b'\n').count()
                    + if !bytes.is_empty() && bytes.last() != Some(&b'\n') { 1 } else { 0 };
                let old_lines = old_content_str
                    .as_deref()
                    .map(|s| {
                        let n = s.matches('\n').count();
                        if !s.is_empty() && !s.ends_with('\n') { n + 1 } else { n }
                    })
                    .unwrap_or(0);
                ToolResult {
                    name: self.name().to_string(),
                    ok: true,
                    data: serde_json::json!({
                        "path": path_str,
                        "bytes_written": bytes.len(),
                        "existed_before": existed_before,
                        // Slice 68ab — chip-drawer diff fields.
                        "lines_added": new_lines,
                        "lines_removed": old_lines,
                        "old_content": old_content_str,
                        "new_content": new_content_str,
                    }),
                }
            }
            Err(e) => ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("write failed: {e}"),
                    "path": path_str,
                }),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn writes_new_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new.txt");
        let tool = FileWrite::new();
        let res = tool
            .run(json!({
                "path": path.to_string_lossy().to_string(),
                "content": "hello",
            }))
            .await;
        assert!(res.ok, "{:?}", res.data);
        assert_eq!(res.data["bytes_written"], 5);
        assert_eq!(res.data["existed_before"], false);
        let on_disk = tokio::fs::read_to_string(&path).await.unwrap();
        assert_eq!(on_disk, "hello");
    }

    #[tokio::test]
    async fn refuses_clobber_when_overwrite_false() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exists.txt");
        tokio::fs::write(&path, b"original").await.unwrap();
        let tool = FileWrite::new();
        let res = tool
            .run(json!({
                "path": path.to_string_lossy().to_string(),
                "content": "new",
                "overwrite": false,
            }))
            .await;
        assert!(!res.ok);
        assert!(res.data["error"]
            .as_str()
            .unwrap()
            .contains("overwrite=false"));
        let on_disk = tokio::fs::read_to_string(&path).await.unwrap();
        assert_eq!(on_disk, "original");
    }

    #[tokio::test]
    async fn refuses_implicit_overwrite_of_existing() {
        // The reported "rewrote the whole file instead of patching" guard: an
        // existing file may NOT be clobbered unless overwrite is set explicitly.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exists.rs");
        tokio::fs::write(&path, b"fn important() {}").await.unwrap();
        let tool = FileWrite::new();
        let res = tool
            .run(json!({
                "path": path.to_string_lossy().to_string(),
                "content": "fn replaced() {}",
            }))
            .await;
        assert!(!res.ok, "must refuse implicit overwrite: {:?}", res.data);
        assert!(res.data["error"].as_str().unwrap().contains("implicitly overwrite"));
        assert!(res.data["recover"].as_str().unwrap().contains("FileEdit"));
        // Original content must be intact — nothing was clobbered.
        let on_disk = tokio::fs::read_to_string(&path).await.unwrap();
        assert_eq!(on_disk, "fn important() {}");
    }

    #[tokio::test]
    async fn allows_explicit_overwrite_true() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("exists.txt");
        tokio::fs::write(&path, b"old").await.unwrap();
        let tool = FileWrite::new();
        let res = tool
            .run(json!({
                "path": path.to_string_lossy().to_string(),
                "content": "new",
                "overwrite": true,
            }))
            .await;
        assert!(res.ok, "{:?}", res.data);
        let on_disk = tokio::fs::read_to_string(&path).await.unwrap();
        assert_eq!(on_disk, "new");
    }

    #[tokio::test]
    async fn create_dirs_mkdirs_parent() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a/b/c/file.txt");
        let tool = FileWrite::new();
        let res = tool
            .run(json!({
                "path": nested.to_string_lossy().to_string(),
                "content": "x",
            }))
            .await;
        assert!(res.ok, "{:?}", res.data);
        assert!(nested.exists());
    }
}
