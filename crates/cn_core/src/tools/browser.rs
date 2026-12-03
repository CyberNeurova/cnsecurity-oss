//! `Browser` tool — lets the agent drive a REAL embedded browser: navigate, read
//! the page, click, type, and screenshot. This is the "the model can browse, test
//! a feature it built, and SEE it" capability.
//!
//! Like `AskUser` / `SpawnAgents`, the actual work happens in the ENGINE:
//! `engine::run_headless` intercepts this call and dispatches to the
//! caller-supplied **browser handler** (the Tauri app drives its native WebView2
//! via the Chrome DevTools Protocol; tests use a stub / headless CDP session). So
//! the UI-free engine never depends on a webview. This registry `Tool` is the
//! FALLBACK used when no browser is wired — it tells the model the browser isn't
//! available on this surface (e.g. orchestrated sub-agents, headless runs before
//! the webview exists), so it falls back to `WebFetch` for plain page text.

use super::{Tool, ToolResult};

pub struct Browser;

impl Browser {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Browser {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Tool for Browser {
    fn name(&self) -> &'static str {
        "Browser"
    }

    fn description(&self) -> &'static str {
        "Drive an ISOLATED web browser to open pages, read them, interact, and SEE \
         them. It starts from a FRESH profile, with none of the user's own cookies or \
         history: sign in to a site only through SAVED LOGINS (below). It can't \
         open local files or addresses on the user's network, and on localhost only \
         a server this run started (ShellExec background=true). \
         `action`: \"navigate\" (open `url`); \"read\" (get the page's text + the \
         interactive elements so you can decide what to click/type); \"click\" (a \
         CSS `selector`); \"type\" (`text` into `selector`); \"screenshot\" (capture \
         what the page looks like right now — use it to VERIFY a web app you built, \
         to see a visual page, or to SHOW the user what a page looks like: a \
         screenshot you take is rendered inline in your reply for the user to see, \
         so reach for it whenever a picture explains more than words — the design \
         you just built, a bug they reported, the state of a page; add `path`, a \
         file in the working folder such as `evidence/page.png`, to also save it); \
         \"back\" / \
         \"forward\" / \"reload\". TABS: \"open_tab\" (a new tab, optionally with a \
         `url`; it becomes active), \"list_tabs\" (see the open tabs with their \
         index/title/url and which is active), \"switch_tab\" (make tab `index` \
         active), \"close_tab\" (close `index`, or the active tab). Every other \
         action runs on the ACTIVE tab, so switch first to act on another one. \
         TRAFFIC: every request the pages make is recorded. \"network\" lists them \
         (`filter`: part of the URL); \"request\" shows one in full by its `index` \
         (headers, request and response bodies); \"save_har\" writes them all to \
         `path` as HAR; \"clear_network\" starts the record over; \"replay\" \
         sends request `index` again from the page (its cookies go with it) to \
         `url` (required: the same or a changed address), changing `method`, \
         `headers` (set a value, null removes) or `body`, and compares the \
         response with the original's. SAVED LOGINS (when the task lists \
         accounts): \"login\" with `account` signs in, reusing its saved session \
         when it still works; the engine fills the password and you never see it. \
         For a form it can't fill, \"type\" with `secret` = \"account:username\", \
         \"account:password\" or \"account:otp\" fills one field. No saved login, \
         or a sign-in a form fill can't pass (SSO, two-factor, a CAPTCHA): \
         \"ask_sign_in\" with `url` hands the page to the person (in a web run) and \
         waits until they've signed in; you never see what they type. Use \
         this to \
         TEST a web feature you just built (open its URL, click through it, \
         screenshot the result to confirm it works), or to browse a public page \
         WebFetch can't render (JavaScript apps). To act on the user's OWN \
         logged-in tabs (their email, posting as them, what they have open), use \
         the `mcp__browser__*` tools instead — those drive the user's real browser \
         (available when Browser control is enabled). For plain article text, \
         WebFetch is lighter."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"action": "navigate", "url": "https://example.com", "selector": "", "text": "", "index": 0, "path": "", "filter": "", "method": "", "headers": {}, "body": "", "account": "", "secret": ""}"#
    }

    async fn run(&self, _args: serde_json::Value) -> ToolResult {
        // Fallback only — the engine intercepts `Browser` whenever a browser
        // handler is wired. Reaching here means no browser is available.
        ToolResult {
            name: "Browser".to_string(),
            ok: false,
            data: serde_json::json!({
                "error": "No browser is available in this run — the in-app browser isn't wired to this surface. Use WebFetch to read a page's text instead."
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fallback_reports_no_browser() {
        // With no handler wired, the registry tool must fail cleanly and point the
        // model at WebFetch (not crash, not hang).
        let r = Browser::new()
            .run(serde_json::json!({ "action": "navigate", "url": "https://example.com" }))
            .await;
        assert!(!r.ok);
        assert!(r.data["error"].as_str().unwrap().to_lowercase().contains("browser"));
    }
}
