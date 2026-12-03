//! `Artifact` tool — the agent publishes a SHAREABLE, self-contained HTML page
//! (report, dashboard, styled write-up, small interactive) that the desktop
//! renders in an in-app viewer and the user can open in their browser to save or
//! send on.
//!
//! Like [`super::chart::Chart`], this is a render+persist directive, not a
//! machine-mutating action: it writes ONLY into the app's own artifacts dir
//! (`config_dir()/cyberneurova/artifacts/`), never the user's files, so it is
//! NOT permission-gated. The model decides WHEN a response lands better as a
//! standalone page than as chat prose (a multi-section report, a comparison, a
//! visual summary, a tiny interactive) and emits the full HTML in one call. The
//! desktop reads the saved file on demand and renders it in a sandboxed iframe.

use serde::Deserialize;

use super::{Tool, ToolResult};

#[derive(Debug, Clone, Deserialize)]
struct ArtifactArgs {
    title: String,
    /// A COMPLETE, self-contained HTML document — all CSS/JS inlined, NO external
    /// requests (no CDN links, remote fonts, or images by URL; embed as data URIs).
    html: String,
}

pub struct Artifact;

impl Artifact {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Artifact {
    fn default() -> Self {
        Self::new()
    }
}

/// `<config root>/artifacts/` — created on demand. `None` if there's no config
/// dir (headless/unusual environments). Follows the host identity and `CN_HOME`.
pub fn artifacts_dir() -> Option<std::path::PathBuf> {
    let d = crate::paths::config_root()?.join("artifacts");
    let _ = std::fs::create_dir_all(&d);
    Some(d)
}

/// ASCII-slug a title for a filename: lowercase alphanumerics, runs of anything
/// else collapse to a single dash, capped at 48 chars. Empty → "artifact".
fn slugify(s: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    let base = if trimmed.is_empty() { "artifact" } else { trimmed };
    base.chars().take(48).collect()
}

#[async_trait::async_trait]
impl Tool for Artifact {
    fn name(&self) -> &'static str {
        "Artifact"
    }

    fn description(&self) -> &'static str {
        "Publish a SELF-CONTAINED HTML page (report, dashboard, styled write-up, \
         small interactive) the user can view in-app and open in their browser to \
         save or share. Pass a `title` and a COMPLETE html document with ALL CSS \
         and JS inlined and NO external requests (no CDN links, remote fonts, or \
         images by URL — embed as data URIs). Reach for this when the answer is \
         better as a standalone page than as chat text: a multi-section report, a \
         comparison, a visual summary. Returns the saved file path."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"title": "Q4 Report", "html": "<!doctype html><html>…</html>"}"#
    }

    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "html": {
                    "type": "string",
                    "description": "Complete self-contained HTML document. Inline all CSS/JS; no external requests."
                }
            },
            "required": ["title", "html"],
            "additionalProperties": false
        })
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let err = |msg: String| ToolResult {
            name: "Artifact".to_string(),
            ok: false,
            data: serde_json::json!({ "error": msg }),
        };
        let parsed: ArtifactArgs = match serde_json::from_value(args) {
            Ok(p) => p,
            Err(e) => return err(format!("invalid artifact args: {e}")),
        };
        if parsed.html.trim().is_empty() {
            return err("artifact `html` is empty — provide a complete HTML document".to_string());
        }
        let title = if parsed.title.trim().is_empty() {
            "Artifact".to_string()
        } else {
            parsed.title.trim().to_string()
        };
        let Some(dir) = artifacts_dir() else {
            return err("could not resolve the artifacts directory".to_string());
        };
        let short = uuid::Uuid::new_v4().simple().to_string();
        let fname = format!("{}-{}.html", slugify(&title), &short[..8]);
        let path = dir.join(&fname);
        if let Err(e) = std::fs::write(&path, parsed.html.as_bytes()) {
            return err(format!("failed to write artifact: {e}"));
        }
        // Concise result for the model (it just wrote the html — don't echo it
        // back and burn context). The UI reads the file to render it.
        ToolResult {
            name: "Artifact".to_string(),
            ok: true,
            data: serde_json::json!({
                "title": title,
                "path": path.to_string_lossy(),
                "bytes": parsed.html.len(),
                "rendered": true,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugify_basics() {
        assert_eq!(slugify("Q4 Report!"), "q4-report");
        assert_eq!(slugify("   "), "artifact");
        assert_eq!(slugify("a/b\\c"), "a-b-c");
    }

    #[tokio::test]
    async fn empty_html_rejected() {
        let r = Artifact::new()
            .run(serde_json::json!({ "title": "x", "html": "   " }))
            .await;
        assert!(!r.ok);
    }

    #[tokio::test]
    async fn writes_and_returns_path() {
        let r = Artifact::new()
            .run(serde_json::json!({ "title": "Test Page", "html": "<!doctype html><h1>hi</h1>" }))
            .await;
        assert!(r.ok, "expected ok, got {:?}", r.data);
        let path = r.data["path"].as_str().unwrap();
        assert!(path.ends_with(".html"));
        assert!(std::path::Path::new(path).exists());
        let body = std::fs::read_to_string(path).unwrap();
        assert!(body.contains("<h1>hi</h1>"));
        let _ = std::fs::remove_file(path); // tidy up the test artifact
    }
}
