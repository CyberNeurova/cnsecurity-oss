//! `AppPanel` — let the agent drive the desktop's side dock.
//!
//! # Why this exists
//!
//! The desktop shows a side dock with five panels (Web / Terminal / Files /
//! Versions / Tasks). Until recently **no agent action could
//! reach it**: `setTab` was called only from a user click. [`ShowInApp`] fixed
//! half of that (point at a FILE); this is the other half — open the panel that
//! matches what the agent is doing, and close the dock when it's in the way.
//!
//! (The former standalone `Preview` and `Binary` tabs are gone: a file now opens
//! as a tab inside the `Files` split, and binaries are analysed by the tools
//! without a dedicated page. So showing a file lands in `Files`, not `Preview`.)
//!
//! [`ShowInApp`]: super::show_in_app::ShowInApp
//!
//! # On letting a model close the user's panel
//!
//! `ShowInApp` was written deliberately narrow — it shows a file and cannot
//! close anything — on the reasoning that an agent which rearranges the window
//! out from under someone is worse than one that cannot. The user asked for the
//! close verb explicitly, so it is here, but the concern was real and the guard
//! for it lives on the UI side rather than in the tool: passive following (a
//! file write, agent browsing) never steals a tab the user picked and never
//! forces the dock open, while an EXPLICIT `AppPanel` call does act, because an
//! explicit call is nearly always the agent doing what the user just asked.
//!
//! This tool changes what the user is LOOKING AT. It reads nothing, writes
//! nothing, and runs nothing — `AppPanel {panel: "Terminal"}` does not run a
//! command, it shows the terminal. Doing the work is still the other tools' job.

use serde::Deserialize;

use super::{Tool, ToolResult};

/// The dock's panels, in the order the UI shows them. Kept as a literal list so
/// a bad `panel` argument can name the real options back to the model instead of
/// failing with "invalid".
///
/// Mirrors `DOCK_TABS` in `frontend/src/components/RightDock.tsx`. If a panel is
/// added there, add it here — an unknown name is refused, so the two drifting
/// apart shows up as a tool the agent cannot use rather than a silent no-op.
const PANELS: [&str; 6] = [
    "Web", "Monitor", "Terminal", "Files", "Versions", "Tasks",
];

/// One line per panel, folded into the tool description so the model picks the
/// right one instead of guessing from the name.
const PANEL_HELP: &str = "Web (the in-app browser — the SAME page your Browser tool drives), \
     Terminal (a live shell), Files (the project tree + open files as tabs), \
     Versions (per-file history with restore), Tasks (your TaskList)";

pub struct AppPanel;

impl AppPanel {
    pub fn new() -> Self {
        Self
    }
}

impl Default for AppPanel {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize)]
struct AppPanelArgs {
    /// Which panel to bring up. Case-insensitive.
    #[serde(default, alias = "tab", alias = "name")]
    panel: Option<String>,
    /// Close the dock entirely instead of switching panels.
    #[serde(default, alias = "hide", deserialize_with = "super::lenient::opt_bool")]
    close: Option<bool>,
}

/// Case-insensitive match onto the canonical panel name, so `"web"`, `"WEB"` and
/// `"Web"` all land. Models are inconsistent about casing and refusing on it
/// would burn an iteration for nothing.
fn canonical(raw: &str) -> Option<&'static str> {
    PANELS
        .iter()
        .find(|p| p.eq_ignore_ascii_case(raw.trim()))
        .copied()
}

#[async_trait::async_trait]
impl Tool for AppPanel {
    fn name(&self) -> &'static str {
        "AppPanel"
    }

    fn description(&self) -> &'static str {
        "Open one of the panels in the user's side dock, or close the dock. Use it to put the \
         user in front of the right view: the Terminal while a build runs, Files while you \
         explain a layout, Tasks when you lay out a plan, Web when you want them watching you \
         browse. Panels: Web (the in-app browser — the SAME page your Browser tool drives), \
         Terminal (a live shell), Files (the project tree + open files as tabs), Versions \
         (per-file history with restore), Tasks (your TaskList). \
         Pass `close: true` to get the dock out of the way. This only changes what is DISPLAYED \
         — it does not run, read, or write anything. To show a specific file use ShowInApp; \
         files you write or edit already open as a tab in Files on their own."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"panel": "Terminal"}  |  {"close": true}"#
    }

    /// Two alternatives in the hint → spell the schema out.
    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "panel": {"type": "string", "description": "The panel to show, e.g. Terminal, Files, Web, Versions, Tasks."},
                "close": {"type": "boolean", "description": "true closes the side panel instead."}
            }
        })
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let fail = |data: serde_json::Value| ToolResult {
            name: "AppPanel".to_string(),
            ok: false,
            data,
        };
        let parsed: AppPanelArgs = match serde_json::from_value(args.clone()) {
            Ok(p) => p,
            Err(e) => {
                return fail(serde_json::json!({
                    "error": format!("invalid args: {e}"),
                    "args_received": args,
                }));
            }
        };

        // `close` wins when both are given: "close the dock and show Files" is
        // contradictory, and closing is the more explicit of the two intents.
        if parsed.close.unwrap_or(false) {
            return ToolResult {
                name: "AppPanel".to_string(),
                ok: true,
                data: serde_json::json!({
                    "closed": true,
                    "note": "Side dock closed. The user can reopen it from the panel button.",
                }),
            };
        }

        let Some(raw) = parsed.panel.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            return fail(serde_json::json!({
                "error": "pass `panel` (which panel to open) or `close: true`",
                "panels": PANELS,
            }));
        };

        // Refuse an unknown panel and NAME the real ones. A silent no-op would be
        // worse: the agent would tell the user to look at a panel that never
        // opened, which reads as the app being broken.
        let Some(panel) = canonical(raw) else {
            return fail(serde_json::json!({
                "error": format!("no such panel: {raw}"),
                "panels": PANELS,
                "note": PANEL_HELP,
            }));
        };

        ToolResult {
            name: "AppPanel".to_string(),
            ok: true,
            data: serde_json::json!({
                "panel": panel,
                // Headless callers (cn_agent, sub-agents, cn_probe) have no dock;
                // saying so keeps the model from asserting the user saw anything.
                "note": "Opened in the user's side dock if they have the app open.",
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn panel(v: serde_json::Value) -> ToolResult {
        AppPanel.run(v).await
    }

    #[tokio::test]
    async fn opens_every_panel_the_dock_has() {
        for p in PANELS {
            let r = panel(serde_json::json!({ "panel": p })).await;
            assert!(r.ok, "{p} should open: {:?}", r.data);
            assert_eq!(r.data.get("panel").and_then(|v| v.as_str()), Some(p));
        }
    }

    /// Models are inconsistent about casing; refusing on it would burn a turn.
    #[tokio::test]
    async fn panel_names_are_case_insensitive() {
        for raw in ["web", "WEB", " Web ", "tErMiNaL"] {
            let r = panel(serde_json::json!({ "panel": raw })).await;
            assert!(r.ok, "`{raw}` should resolve: {:?}", r.data);
        }
    }

    /// An unknown panel must FAIL and list the real ones — a silent no-op would
    /// have the agent tell the user to look at a panel that never opened.
    #[tokio::test]
    async fn unknown_panel_fails_and_names_the_real_ones() {
        let r = panel(serde_json::json!({ "panel": "Console" })).await;
        assert!(!r.ok);
        let listed = r.data.get("panels").and_then(|v| v.as_array()).expect("panels listed");
        assert_eq!(listed.len(), PANELS.len());
    }

    #[tokio::test]
    async fn closes_the_dock() {
        let r = panel(serde_json::json!({ "close": true })).await;
        assert!(r.ok, "{:?}", r.data);
        assert_eq!(r.data.get("closed").and_then(|v| v.as_bool()), Some(true));
    }

    /// "Close it and show Files" is contradictory; closing is the more explicit
    /// intent, so it wins rather than the call failing.
    #[tokio::test]
    async fn close_wins_over_a_panel_given_at_the_same_time() {
        let r = panel(serde_json::json!({ "close": true, "panel": "Files" })).await;
        assert!(r.ok);
        assert_eq!(r.data.get("closed").and_then(|v| v.as_bool()), Some(true));
    }

    #[tokio::test]
    async fn needs_one_of_panel_or_close() {
        assert!(!panel(serde_json::json!({})).await.ok);
        assert!(!panel(serde_json::json!({ "panel": "  " })).await.ok);
        // `close: false` alone is not a request to do anything.
        assert!(!panel(serde_json::json!({ "close": false })).await.ok);
    }

    /// Models reach for `tab` as often as `panel`, and send `"true"` for booleans.
    #[tokio::test]
    async fn accepts_the_usual_argument_shapes() {
        assert!(panel(serde_json::json!({ "tab": "Files" })).await.ok);
        assert!(panel(serde_json::json!({ "name": "Tasks" })).await.ok);
        let r = panel(serde_json::json!({ "close": "true" })).await;
        assert!(r.ok, "string booleans must parse: {:?}", r.data);
    }

    /// The dock's tab list is the contract. If a panel is added to the UI without
    /// being added here the agent simply cannot open it, so keep the two aligned.
    #[test]
    fn panel_list_matches_the_docks_tabs() {
        // The dock's panel list lives in dock/panels.ts (DOCK_PANELS, one
        // `{ id: "…", … }` entry per panel) since the multi-panel dock.
        let dock = std::fs::read_to_string(
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../frontend/src/components/dock/panels.ts"),
        );
        let Ok(src) = dock else { return }; // frontend not present (packaged crate)
        for p in PANELS {
            assert!(
                src.contains(&format!("id: \"{p}\"")),
                "dock/panels.ts DOCK_PANELS is missing panel `{p}`"
            );
        }
    }
}
