//! `ShowInApp` — let the agent put a file in front of the user.
//!
//! # Why this exists
//!
//! The desktop shows a side dock (Web / Terminal / Preview / Files / Versions /
//! Tasks / Binary), and until now **no agent action could reach it**: `setTab`
//! was called only from a user click, and the dock received no agent events at
//! all. So "open that file in the editor" was something the user could ask for
//! and the agent could not do — it would describe the file, or paste it into
//! chat, because it had no other option.
//!
//! The dock now FOLLOWS file writes passively (see `RightDock`'s agent-file
//! effect), which covers "show me what you just changed". This tool covers the
//! other half: pointing at a file the agent did **not** just edit — the one it
//! wants the user to look at, review, or confirm before it proceeds.
//!
//! Deliberately narrow. It shows a file; it cannot close the dock, switch to
//! Terminal, or otherwise drive the UI. An agent that can rearrange the window
//! out from under someone is worse than one that cannot, and every extra verb
//! here is a way for the model to take the user's focus for its own reasons.

use serde::Deserialize;

use super::{Tool, ToolResult};

pub struct ShowInApp;

impl ShowInApp {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ShowInApp {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize)]
struct ShowInAppArgs {
    /// File to open in the user's Preview panel. Absolute, or relative to the
    /// run's working directory.
    #[serde(alias = "file", alias = "file_path")]
    path: String,
    /// Optional one-line reason shown with it ("this is the failing test").
    #[serde(default)]
    reason: Option<String>,
}

#[async_trait::async_trait]
impl Tool for ShowInApp {
    fn name(&self) -> &'static str {
        "ShowInApp"
    }

    fn description(&self) -> &'static str {
        "Open a file in the user's Preview panel so they can SEE it while you talk about it. \
         Use it when you want the user looking at something specific — the file you are about \
         to change, the failing test, the config you need them to confirm. Files you WRITE or \
         EDIT already appear there automatically, so you do not need this for those. Showing a \
         file does not read it, and you can't see what it shows: use FileRead if you need the \
         contents yourself (an image comes back as a picture). Show a file once, only when the \
         user should look at it."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"path": "<file to show>", "reason": "why the user should look"}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: ShowInAppArgs = match serde_json::from_value(args.clone()) {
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
        let raw = parsed.path.trim();
        if raw.is_empty() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({ "error": "`path` must not be empty" }),
            };
        }

        // Resolve against the RUN's workdir, not the process CWD — the desktop
        // deliberately never `set_current_dir`s (see `crate::tool_cwd`).
        let p = std::path::Path::new(raw);
        let resolved = if p.is_absolute() {
            p.to_path_buf()
        } else {
            crate::tool_cwd::effective().join(p)
        };

        // Fail if it isn't there. Silently "showing" a missing file would leave
        // the user staring at an error panel wondering what the agent meant.
        if !resolved.is_file() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("no such file: {}", resolved.display()),
                    "note": "Pass a path that exists. Use Glob or ListDir to find it first.",
                }),
            };
        }

        let path = resolved.to_string_lossy().to_string();
        let name = resolved
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.clone());
        ToolResult {
            name: self.name().to_string(),
            ok: true,
            data: serde_json::json!({
                "shown": path,
                "name": name,
                "reason": parsed.reason,
                // Headless callers (cn_agent, sub-agents, the probe) have no UI;
                // saying so keeps the model from assuming the user saw anything.
                "note": "Opened in the user's Preview panel if they have the app open. That is for the USER: \
                         it shows you nothing. To look at an image or file yourself, use FileRead. Don't \
                         show the same file again; it takes the user's screen.",
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn show(v: serde_json::Value) -> ToolResult {
        ShowInApp.run(v).await
    }

    #[tokio::test]
    async fn shows_an_existing_file() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("notes.md");
        std::fs::write(&f, "hi").unwrap();
        let r = show(serde_json::json!({ "path": f.to_string_lossy() })).await;
        assert!(r.ok, "{:?}", r.data);
        assert_eq!(r.data.get("name").and_then(|v| v.as_str()), Some("notes.md"));
    }

    /// A missing file must FAIL. "Showing" nothing would leave the user looking
    /// at an error panel with no idea what the agent meant.
    #[tokio::test]
    async fn refuses_a_missing_file() {
        let r = show(serde_json::json!({ "path": "/definitely/not/here.txt" })).await;
        assert!(!r.ok);
        assert!(r.data.get("error").is_some());
    }

    #[tokio::test]
    async fn refuses_an_empty_path() {
        assert!(!show(serde_json::json!({ "path": "   " })).await.ok);
        assert!(!show(serde_json::json!({})).await.ok);
    }

    /// Models reach for `file` and `file_path` as often as `path`.
    #[tokio::test]
    async fn accepts_the_usual_argument_names() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("a.txt");
        std::fs::write(&f, "x").unwrap();
        for key in ["path", "file", "file_path"] {
            let r = show(serde_json::json!({ key: f.to_string_lossy() })).await;
            assert!(r.ok, "`{key}` should be accepted: {:?}", r.data);
        }
    }
}
