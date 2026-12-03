//! Native browser-control tools — the agent's `mcp__browser__*` tool set backed
//! by the native bridge host ([`crate::browser_bridge`]) instead of the Node MCP
//! bridge. Exposed to the agent (via `mcp::tools_for_agent`) only while the host
//! is running + the extension is connected, so the model drives the user's REAL
//! browser through the Rust host — no Node process.
//!
//! The names keep the `mcp__browser__*` namespace so the engine's existing
//! routing, prompt copy, and `classify_risk` gate apply unchanged. Each tool maps
//! to a bridge command `kind` + payload (the extension validates the payload and
//! refuses malformed ones as `ok:false`).

use std::time::Duration;

use serde_json::{json, Value};

use crate::browser_bridge;
use crate::tools::{Tool, ToolResult};

/// One native browser tool: a fixed name/description + the bridge command `kind`
/// it sends. The payload is the model's args (pass-through; the extension's zod
/// schema is the validator), with a per-kind default folded in where useful.
struct NativeBrowserTool {
    name: &'static str,
    /// The bridge command kind, or for an ACTION tool (`actions` non-empty) the
    /// kind's family prefix: `browser_network {action: "list"}` → `network.list`.
    kind: &'static str,
    description: &'static str,
    args_hint: &'static str,
    timeout_s: u64,
    /// Accepted `action` values for a family tool; empty for a single-kind tool.
    actions: &'static [&'static str],
}

#[async_trait::async_trait]
impl Tool for NativeBrowserTool {
    fn name(&self) -> &'static str {
        self.name
    }
    fn description(&self) -> &'static str {
        self.description
    }
    fn args_hint(&self) -> &'static str {
        self.args_hint
    }
    async fn run(&self, args: Value) -> ToolResult {
        let name = self.name.to_string();
        let mut payload = if args.is_object() { args } else { json!({}) };
        // Optional `browser` picks which connected browser runs it (see
        // browser_list); it's ours, not part of the extension's payload.
        let target = payload.as_object_mut().and_then(|o| o.remove("browser")).and_then(|v| v.as_str().map(str::to_string));
        // A family tool: `action` picks the kind and is not part of the payload.
        let kind: std::borrow::Cow<'static, str> = if self.actions.is_empty() {
            self.kind.into()
        } else {
            let action = payload.as_object_mut().and_then(|o| o.remove("action")).and_then(|v| v.as_str().map(str::to_string));
            match action {
                Some(a) if self.actions.contains(&a.as_str()) => format!("{}.{a}", self.kind).into(),
                other => {
                    return ToolResult {
                        name,
                        ok: false,
                        data: json!({ "error": format!(
                            "`action` must be one of: {} (got {})",
                            self.actions.join(", "),
                            other.map_or("none".to_string(), |a| format!("{a:?}"))
                        ) }),
                    }
                }
            }
        };
        if !browser_bridge::is_connected() {
            return ToolResult { name, ok: false, data: json!({ "error": NOT_CONNECTED }) };
        }
        // Navigate: default the settle condition the extension understands.
        if kind == "navigate" && payload.get("waitFor").is_none() {
            payload["waitFor"] = json!("networkidle");
        }
        // Read: `mode` is required by the extension's schema; without it the
        // command is refused as malformed.
        if kind == "extract" && payload.get("mode").is_none() {
            payload["mode"] = json!("accessibility_tree");
        }
        // Scroll: the extension takes {direction, amount}. Translate a pixel
        // delta ({dy}) so a model using that shape isn't refused as malformed.
        if kind == "scroll" && payload.get("direction").is_none() {
            let dy = payload.get("dy").and_then(|v| v.as_f64()).unwrap_or(600.0);
            payload = json!({ "direction": if dy < 0.0 { "up" } else { "down" }, "amount": dy.abs() });
        }
        // Batch: each step in the extension's own shape.
        if kind == "batch" {
            if let Some(steps) = payload.get_mut("steps").and_then(|v| v.as_array_mut()) {
                steps.iter_mut().for_each(normalize_batch_step);
            }
        }
        let timeout = Duration::from_secs(self.timeout_s);
        let mut sent = browser_bridge::send_to(target.as_deref(), &kind, payload.clone(), timeout).await;
        if matches!(sent, Err(browser_bridge::BridgeError::Timeout)) && is_read_only(&kind) {
            tokio::time::sleep(Duration::from_secs(1)).await;
            sent = browser_bridge::send_to(target.as_deref(), &kind, payload, timeout).await;
        }
        match sent {
            Ok(r) => {
                // Keep the extension's shape visible to the model: data on success,
                // error on refusal, plus which tab it ran on.
                let mut data = json!({ "ok": r.ok, "data": r.data, "error": r.error, "tabId": r.tab_id });
                if let Some(h) = result_hint(&kind, r.ok, &data["data"], r.tab_id) {
                    data["hint"] = json!(h);
                }
                if !r.ok && is_domain_blocked(&data) {
                    data["hint"] = json!(DOMAIN_BLOCKED_HINT);
                }
                ToolResult { name, ok: r.ok, data }
            }
            Err(browser_bridge::BridgeError::Timeout) => ToolResult {
                name,
                ok: false,
                data: json!({ "error": "the browser didn't answer in time", "hint": TIMEOUT_HINT }),
            },
            Err(browser_bridge::BridgeError::NotConnected) => ToolResult { name, ok: false, data: json!({ "error": NOT_CONNECTED }) },
            Err(e) => ToolResult { name, ok: false, data: json!({ "error": e.to_string() }) },
        }
    }
}

/// The user's own blocklist in the extension stopped the call. Sites blocked there
/// aren't reported up front, so this is the first anyone hears of it.
const DOMAIN_BLOCKED_HINT: &str = "The user blocked this site in the CyberNeurova extension, so it can't be reached in \
     their browser. That's their choice: don't retry and don't try to get round it. Tell them, and say they can remove \
     the site from the extension's blocklist if they want this done.";

fn is_domain_blocked(result: &Value) -> bool {
    let has = |v: &Value| v.as_str().is_some_and(|s| s.contains("domain_blocked"));
    has(&result["error"]) || has(&result["data"]["code"]) || has(&result["data"]["error"])
}

/// Kinds that only look: safe to send twice.
fn is_read_only(kind: &str) -> bool {
    matches!(kind, "screenshot" | "extract" | "tabs.list" | "network.list" | "network.get" | "network.search" | "console.list")
}

const TIMEOUT_HINT: &str = "Asked twice for a read. The tab may still be loading, or the page is very heavy: wait a moment and \
     read it again (a screenshot of only the visible part is lighter). If calls keep timing out, the extension may need \
     the user to click its icon to reconnect: tell them.";

fn result_hint(kind: &str, ok: bool, data: &Value, tab: Option<i64>) -> Option<String> {
    if !ok {
        return None;
    }
    let flag = |k: &str| data.get("effect").and_then(|e| e.get(k)).and_then(|v| v.as_bool());
    match kind {
        "click" if ["domChanged", "urlChanged", "navigated"].iter().all(|k| flag(k) == Some(false)) => Some(
            "This click changed NOTHING on the page (no DOM change, no navigation). Don't repeat it: take a screenshot \
             or re-read to see what's really there, then try a different target."
                .into(),
        ),
        "screenshot" => Some(
            "Before your next action, say in one line what this screenshot shows (signed in? a form? an error? a \
             dialog?). That keeps what you saw in the conversation."
                .into(),
        ),
        "network.list" if data.get("capturing").and_then(|v| v.as_bool()) == Some(false) => Some(format!(
            "Capture is NOT on for tab {}: nothing here is recorded. Enable it on the tab the user is acting in \
             (tabs.list), before the action you want to see, or monitor the whole site.",
            tab.map_or("?".into(), |t| t.to_string())
        )),
        "network.list" if data.as_array().is_some_and(|a| a.is_empty())
            || data.get("requests").and_then(|v| v.as_array()).is_some_and(|a| a.is_empty()) =>
        {
            Some(format!(
                "No requests recorded on tab {}. That may mean capture isn't on for THIS tab: check it's the tab the \
                 user is acting in (tabs.list), and enable capture there before the action you want to see.",
                tab.map_or("?".into(), |t| t.to_string())
            ))
        }
        "navigate" if data.get("status").and_then(|v| v.as_i64()).is_some_and(|s| s >= 400) => Some(format!(
            "This page answered {}. Don't guess URL variants: {}",
            data["status"],
            if data.get("similarLinks").and_then(|v| v.as_array()).is_some_and(|a| !a.is_empty()) {
                "pick from `similarLinks` (real links on the page), or read the page for the right one."
            } else {
                "read the page you came from for the real link, or find what the button actually opens."
            }
        )),
        _ => None,
    }
}

/// One `batch` step as the extension takes it: `{kind, payload?, tabId?}` with a
/// bridge kind. Models name steps after the tools (`browser_read`,
/// `tabs_activate`) and put the args beside `kind`; both are accepted.
fn normalize_batch_step(step: &mut Value) {
    let Some(obj) = step.as_object_mut() else { return };
    if let Some(k) = obj.get("kind").and_then(|v| v.as_str()) {
        let k = k.trim_start_matches("mcp__browser__").trim_start_matches("browser_");
        let k = match k {
            "read" => "extract".to_string(),
            k if k.starts_with("tabs_") => k.replacen("tabs_", "tabs.", 1),
            k => k.to_string(),
        };
        obj.insert("kind".into(), json!(k));
    }
    let loose: Vec<String> =
        obj.keys().filter(|k| !matches!(k.as_str(), "kind" | "payload" | "tabId")).cloned().collect();
    if !loose.is_empty() {
        let mut payload = obj.remove("payload").filter(Value::is_object).unwrap_or_else(|| json!({}));
        for k in loose {
            if let Some(v) = obj.remove(&k) {
                payload[k] = v;
            }
        }
        obj.insert("payload".into(), payload);
    }
    if obj.get("kind").and_then(|v| v.as_str()) == Some("extract") {
        let payload = obj.entry("payload").or_insert_with(|| json!({}));
        if payload.get("mode").is_none() {
            payload["mode"] = json!("accessibility_tree");
        }
    }
}

const NOT_CONNECTED: &str = "no browser is connected — the user needs Chrome, Edge or Brave open with the CyberNeurova extension installed (it connects by itself)";

/// Lists the connected browsers so the model can target one with `browser`.
struct BrowserListTool;

#[async_trait::async_trait]
impl Tool for BrowserListTool {
    fn name(&self) -> &'static str {
        "mcp__browser__browser_list"
    }
    fn description(&self) -> &'static str {
        "List the user's connected browsers (which browser, version, OS, profile). Every other browser tool takes an optional `browser` (\"brave\", \"edge\", \"chrome\", a profileId or sessionId) to pick one; default is the most recently connected."
    }
    fn args_hint(&self) -> &'static str {
        "{}"
    }
    async fn run(&self, _args: Value) -> ToolResult {
        let browsers = browser_bridge::browsers();
        ToolResult { name: self.name().to_string(), ok: !browsers.is_empty(), data: json!({ "browsers": browsers }) }
    }
}

/// The debugging tools (traffic, console, WebSocket, interception, headers,
/// storage, page source). Behind the extension's Advanced switch, and deferred
/// here: the `browser-debug` LoadTools family, so their schemas cost nothing
/// until a run needs them (see `tools::disclosure`).
pub const BROWSER_DEBUG_TOOLS: &[&str] = &[
    "mcp__browser__browser_network",
    "mcp__browser__browser_console",
    "mcp__browser__browser_ws",
    "mcp__browser__browser_intercept",
    "mcp__browser__browser_headers",
    "mcp__browser__browser_storage",
    "mcp__browser__browser_sources",
    "mcp__browser__browser_monitor",
];

/// The browser-control tools for the connected extension(s). Element refs (and
/// the extension's own feature switches) only from 1.1.3, batch / click effect /
/// screenshot width from 1.1.4, so the tool text follows what the browser can
/// actually do.
pub fn native_browser_tools() -> Vec<Box<dyn Tool>> {
    native_browser_tools_at(browser_bridge::extension_supports_refs(), browser_bridge::extension_supports_batch())
}

/// The tools for an extension before 1.1.4, with (`refs`, 1.1.3) or without
/// element refs.
pub fn native_browser_tools_for(refs: bool) -> Vec<Box<dyn Tool>> {
    native_browser_tools_at(refs, false)
}

pub fn native_browser_tools_at(refs: bool, batch: bool) -> Vec<Box<dyn Tool>> {
    let batch = batch && refs;
    macro_rules! t {
        ($name:literal, $kind:literal, $to:literal, $hint:literal, $desc:literal) => {
            Box::new(NativeBrowserTool { name: $name, kind: $kind, description: $desc, args_hint: $hint, timeout_s: $to, actions: &[] }) as Box<dyn Tool>
        };
        ($name:literal, $kind:literal, $to:literal, $actions:expr, $hint:literal, $desc:literal) => {
            Box::new(NativeBrowserTool { name: $name, kind: $kind, description: $desc, args_hint: $hint, timeout_s: $to, actions: $actions }) as Box<dyn Tool>
        };
    }
    let mut tools: Vec<Box<dyn Tool>> = vec![
        t!("mcp__browser__browser_navigate", "navigate", 25, r#"{"url": "https://example.com", "tabId": 42, "browser": "edge"}"#,
            "Open a URL in the user's real browser (their logged-in tabs)."),
    ];
    if refs {
        tools.extend([
            t!("mcp__browser__browser_read", "extract", 15, r#"{"mode": "accessibility_tree", "selector": "main", "offset": 0, "limit": 200, "tabId": 42, "browser": "edge"}"#,
                "Read the active tab: visible text + each interactive element's role/name/value and its `ref`. Act on elements by the `ref` from the LATEST read: the browser re-finds the element when you act, so scrolling or a re-render doesn't misdirect the click. Re-read after an action that changes the page. mode \"text\" reads the page text (shadow DOM included). Every page tool (read, navigate, click, click_at, type, select, scroll, screenshot) takes an optional `tabId`: pass the id of the tab you are working in so the action stays there even if the user switches tabs; without it, it runs on whichever tab is active right now."),
        ]);
        if batch {
            // 1.1.4: a click reports what it changed (`effect`), click_at checks
            // what it hit (`expect`), and a known sequence goes in one call.
            tools.extend([
                t!("mcp__browser__browser_click", "click", 120, r#"{"ref": "e48213", "selector": "button.submit", "text": "Sign in", "ariaLabel": "Search", "tabId": 42, "browser": "edge"}"#,
                    "Click an element. Use its `ref` from the latest read: it is the reliable way. The result's `effect` says what the click changed: if `domChanged`, `urlChanged` and `navigated` are all false, it didn't take, so re-read before trying again. If the click is refused because the target is COVERED (a popup, menu or dialog over it), close the cover (press Escape) or act on it first, then retry. `ariaLabel` (the accessible name) works for an element you can't get a ref for; never cycle through selectors. (Gated.)"),
                t!("mcp__browser__browser_click_at", "click_at", 20, r#"{"x": 420, "y": 260, "expect": {"name": "Log out", "role": "link"}, "tabId": 42, "browser": "edge"}"#,
                    "Click at x,y. Only for things that have no ref (a canvas, a map, a drawn control); page scrolling since the last read is compensated. Pass `expect` {name, role} of what you mean to hit: the result's `hit` is what the click landed on, and `effect.hitMatchesTarget` false means it hit something else (re-read; don't retry the same point). `effect` also says whether anything changed. Can submit forms. (Gated.)"),
                t!("mcp__browser__browser_batch", "batch", 120, r#"{"steps": [{"kind": "type", "payload": {"ref": "e50110", "text": "hello"}}, {"kind": "click", "payload": {"ref": "e48213"}}], "stopOnError": true, "gapMs": 150, "tabId": 42, "browser": "edge"}"#,
                    "Run 2-10 page actions in ONE call, in order. Each step is {kind, payload}: kind click | click_at | type | select | scroll | navigate | read | screenshot, and the payload that tool takes. Use it for a sequence you already know (fill a form's fields, then submit) instead of one call per step; refs come from the latest read. A step that can change the page (navigate, click, click_at, select, a submit) must be the last. Stops at the first failed step (stopOnError, default true); `gapMs` waits between steps (default 150). The result has each step's outcome (`completed`, `results`). Not for evaluate, closing tabs or settings: send those on their own. (Gated: asks like its riskiest step.)"),
            ]);
        } else {
            tools.extend([
                t!("mcp__browser__browser_click", "click", 120, r#"{"ref": "e48213", "selector": "button.submit", "text": "Sign in", "ariaLabel": "Search", "tabId": 42, "browser": "edge"}"#,
                    "Click an element. Use its `ref` from the latest read: it is the reliable way. If the click is refused because the target is COVERED (a popup, menu or dialog over it), close the cover (press Escape) or act on it first, then retry. `ariaLabel` (the accessible name) works for an element you can't get a ref for; never cycle through selectors. (Gated.)"),
                t!("mcp__browser__browser_click_at", "click_at", 20, r#"{"x": 420, "y": 260, "tabId": 42, "browser": "edge"}"#,
                    "Click at x,y. Only for things that have no ref (a canvas, a map, a drawn control); page scrolling since the last read is compensated. Can submit forms. (Gated.)"),
            ]);
        }
        tools.extend([
            t!("mcp__browser__browser_select", "select", 20, r#"{"ref": "e50177", "x": 420, "y": 300, "nodeId": 17, "option": "United States", "tabId": 42, "browser": "edge"}"#,
                "Set a dropdown's value (native <select> AND custom comboboxes: opens the list, scrolls to the option, clicks it). `click` can't operate a dropdown. Target it by `ref` from the latest read. (Gated.)"),
            t!("mcp__browser__browser_type", "type", 120, r#"{"ref": "e50110", "x": 420, "y": 180, "text": "hello", "submit": false, "clearFirst": true, "tabId": 42, "browser": "edge"}"#,
                "Type into a field, targeted by `ref` from the latest read; `submit: true` presses Enter after (type and send in one call). With no target it types into the focused field: to just press Enter there, send text \"\" with submit: true and clearFirst: false (clearFirst defaults to true and would wipe the field). (Gated.)"),
        ]);
    } else {
        tools.extend([
            t!("mcp__browser__browser_read", "extract", 15, r#"{"mode": "accessibility_tree", "selector": "main", "offset": 0, "limit": 200, "tabId": 42, "browser": "edge"}"#,
                "Read the active tab: visible text + each interactive element's role/name/value/nodeId AND its x,y (viewport center). Re-read after every action — then act on the x,y, not a selector/nodeId (those go stale when the DOM changes). Every page tool (read, navigate, click, click_at, type, select, scroll, screenshot) takes an optional `tabId`: pass the id of the tab you are working in so the action stays there even if the user switches tabs; without it, it runs on whichever tab is active right now."),
            t!("mcp__browser__browser_click_at", "click_at", 20, r#"{"x": 420, "y": 260, "tabId": 42, "browser": "edge"}"#,
                "Click at x,y from the latest read. The MOST reliable click — use this for almost everything (no element lookup to go stale). Can submit forms. (Gated.)"),
            t!("mcp__browser__browser_click", "click", 120, r#"{"selector": "button.submit", "text": "Sign in", "ariaLabel": "Search", "tabId": 42, "browser": "edge"}"#,
                "Click an element by CSS selector, text, or `ariaLabel` (its accessible name, looked up live at click time). Prefer `browser_click_at` with x,y from the latest read — selectors go stale. (Gated.)"),
            t!("mcp__browser__browser_select", "select", 20, r#"{"x": 420, "y": 300, "nodeId": 17, "option": "United States", "tabId": 42, "browser": "edge"}"#,
                "Set a dropdown's value (native <select> AND custom comboboxes — opens the list, scrolls to the option, clicks it). `click` can't operate a dropdown. Target by x,y (or nodeId). (Gated.)"),
            t!("mcp__browser__browser_type", "type", 120, r#"{"x": 420, "y": 180, "text": "hello", "submit": false, "clearFirst": true, "tabId": 42, "browser": "edge"}"#,
                "Type text into a field. Give x,y (from the latest read) to click-to-focus first, or omit to type into the focused field; `submit: true` presses Enter after. To just press Enter in the focused field, send text \"\" with submit: true and clearFirst: false (clearFirst defaults to true and would wipe it). (Gated.)"),
        ]);
    }
    tools.push(if batch {
        t!("mcp__browser__browser_screenshot", "screenshot", 25, r#"{"fullPage": false, "maxWidth": 1024, "tabId": 42, "browser": "edge"}"#,
            "Screenshot the active tab (rendered inline for the user). `maxWidth` (100-4000) caps the image width. The result's `scale` is image pixels per page pixel: a point you see in the image is click_at {x: imgX / scale, y: imgY / scale}. Clicking by `ref` is better.")
    } else {
        t!("mcp__browser__browser_screenshot", "screenshot", 25, r#"{"fullPage": false, "tabId": 42, "browser": "edge"}"#,
            "Screenshot the active tab (rendered inline for the user).")
    });
    tools.extend([
        t!("mcp__browser__browser_scroll", "scroll", 10, r#"{"direction": "down", "amount": 600, "tabId": 42, "browser": "edge"}"#,
            "Scroll the active tab. direction: up | down | top | bottom; amount in pixels (optional)."),
        t!("mcp__browser__browser_tabs_list", "tabs.list", 10, r#"{"browser": "edge"}"#,
            "List the user's open browser tabs (tabId, title, url, which is active). Use a tabId from here as `tabId` on page tools to work in that tab."),
        t!("mcp__browser__browser_tabs_open", "tabs.open", 20, r#"{"url": "https://example.com", "browser": "edge"}"#,
            "Open a new tab (optionally at a URL). Returns its tabId: pass it as `tabId` on the page tools that follow so they keep acting on this tab."),
        t!("mcp__browser__browser_tabs_activate", "tabs.activate", 10, r#"{"tabId": 42, "browser": "edge"}"#,
            "Switch to a tab by its id."),
        t!("mcp__browser__browser_tabs_close", "tabs.close", 120, r#"{"tabId": 42, "browser": "edge"}"#,
            "Close a tab by its id. (Gated.)"),
        t!("mcp__browser__browser_evaluate", "evaluate", 30, r#"{"expression": "document.title", "returnByValue": true, "tabId": 42, "browser": "edge"}"#,
            "Run a JavaScript expression in the page and return its value — for one-off reads the page tools can't get (a global, window.location, a computed value). (Gated: always asks.)"),
        t!("mcp__browser__browser_cookies_get", "cookies.get", 10, r#"{"urls": ["https://example.com"], "namesOnly": true, "tabId": 42, "browser": "edge"}"#,
            "Read the cookies for the current page (or the given URLs). `namesOnly: true` returns names and attributes without values and doesn't ask: use it to see how the site keeps its session. Values are the user's login sessions: only when the task truly needs them, and never paste them into chat unless the user asked (that read always asks). Needs the extension's advanced tools switch."),
        t!("mcp__browser__browser_session_state", "session.state", 15, r#"{"tabId": 42, "browser": "edge"}"#,
            "Is the user signed in on this tab, and how? One call, no secrets: signedIn (yes / likely / no / unknown) with its evidence, the auth type (cookie / bearer), session cookie names, whether a CSRF token is present, recent login/logout/401/403 traffic, and the page's account / logout / login controls. Call it BEFORE any login or form, instead of guessing from how the page looks. Stronger with capture or monitor on."),
        t!("mcp__browser__browser_downloads_list", "downloads.list", 10, r#"{"limit": 20, "state": "complete", "browser": "edge"}"#,
            "List the browser's recent downloads (downloadId, filename, URL, state, bytes). Call right after triggering a download to get the downloadId for browser_downloads_wait."),
        t!("mcp__browser__browser_downloads_wait", "downloads.wait", 310, r#"{"downloadId": 7, "browser": "edge"}"#,
            "Wait (up to 5 min) for a download to finish; returns the saved filename and full path on disk."),
    ]);
    if refs {
        tools.extend([
            t!("mcp__browser__browser_settings_get", "settings.get", 10, r#"{"browser": "edge"}"#,
                "Read the extension's feature switches: advancedToolsEnabled (traffic / console / WebSocket capture, interception, cookies, storage, page source) and allowEvaluate."),
            t!("mcp__browser__browser_settings_set", "settings.set", 15, r#"{"advancedToolsEnabled": true, "allowEvaluate": false, "browser": "edge"}"#,
                "Turn an extension feature switch on or off. When a browser tool is refused with gated: advanced_tools, turn advancedToolsEnabled on here and retry; don't send the user to Settings. Turn on only what the task needs, and off again when it's done."),
        ]);
    }
    // Debugging (all extension versions; refused while the Advanced switch is off).
    tools.extend([
        t!("mcp__browser__browser_network", "network", 30, &["enable", "disable", "clear", "list", "get", "search", "har", "replay"],
            r#"{"action": "list", "urlPattern": "/api/", "method": "GET", "statusCode": 500, "mimeType": "json", "limit": 100, "requestId": "1234.5", "includeBodies": true, "url": "https://example.com/api", "headers": {}, "body": "", "tabId": 42, "browser": "edge"}"#,
            "The page's HTTP traffic (fetch, XHR, every resource): enable BEFORE loading or reloading the page (capture only sees requests made after it starts), then list (filter by urlPattern / method / statusCode), get one by requestId (headers + bodies), search across all tabs, har (a file for DevTools / Postman / Burp), replay (re-sends with the user's session). disable when done."),
        t!("mcp__browser__browser_console", "console", 15, &["enable", "clear", "list"],
            r#"{"action": "list", "level": "error", "pattern": "TypeError", "limit": 100, "tabId": 42, "browser": "edge"}"#,
            "The page's console: enable, reload, then list (level, regex pattern) to read errors and logs."),
        t!("mcp__browser__browser_ws", "ws", 15, &["enable", "disable", "connections", "clear", "frames"],
            r#"{"action": "frames", "requestId": "1234.5", "direction": "received", "pattern": "", "limit": 100, "tabId": 42, "browser": "edge"}"#,
            "WebSocket traffic: enable before the page connects, then connections and frames (by requestId, direction sent / received, pattern)."),
        t!("mcp__browser__browser_intercept", "intercept", 20, &["enable", "disable", "list", "continue", "fail", "fulfill"],
            r#"{"action": "enable", "urlPatterns": ["*/api/*"], "stages": ["Response"], "requestId": "1234.5", "url": "", "method": "POST", "headers": [{"name": "X-Debug", "value": "1"}], "postData": "", "reason": "BlockedByClient", "responseCode": 200, "responseHeaders": [{"name": "Content-Type", "value": "application/json"}], "body": "{}", "tabId": 42, "browser": "edge"}"#,
            "Pause matching requests to mock or break them: enable with urlPatterns (stages [\"Response\"] to mock a reply), list paused ones, then continue (optionally changed), fail, or fulfill with your own response. disable when done (paused requests continue)."),
        t!("mcp__browser__browser_headers", "headers", 10, &["set", "remove", "clear", "get"],
            r#"{"action": "set", "headers": {}, "names": ["X-Debug"], "tabId": 42, "browser": "edge"}"#,
            "Extra request headers for the tab's traffic: set (a name → value map), remove (names), clear, get."),
        t!("mcp__browser__browser_storage", "storage.get", 10,
            r#"{"type": "both", "keyPattern": "token", "tabId": 42, "browser": "edge"}"#,
            "Read the page's localStorage / sessionStorage (type: localStorage | sessionStorage | both). Often holds login tokens: never paste values into chat unless the user asked. (Gated: always asks.)"),
        t!("mcp__browser__browser_monitor", "monitor", 30, &["start", "stop", "status", "read", "export"],
            r#"{"action": "start", "site": "*.example.com", "include": ["network", "console"], "durationMin": 120, "kind": "errors", "sinceId": 0, "statusIn": [401, 403], "host": "api.example.com", "download": true, "browser": "edge"}"#,
            "Monitor mode: keep a whole SITE under watch (every tab on it, through reloads, navigation and new tabs) for testing an app. start {site: origin or \"*.example.com\", include: network | console | ws, durationMin?}; status; read {kind: errors | network | console, since / sinceId, filters} (errors merges console errors, exceptions and 4xx/5xx/failed requests: poll it to stay on top of problems); export (a HAR + console JSON, download: true saves them); stop when done. The user sees a MON badge and can stop it too."),
        t!("mcp__browser__browser_sources", "sources", 15, &["list", "get"],
            r#"{"action": "list", "urlPattern": "app", "includeAll": false, "limit": 50, "scriptId": "12", "url": "", "resolveSourceMap": true, "tabId": 42, "browser": "edge"}"#,
            "The page's loaded scripts: list them, get one's source (by scriptId or url; source maps resolved)."),
        Box::new(BrowserListTool),
    ]);
    tools
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn misread_results_carry_a_hint() {
        let noop = json!({ "clicked": true, "effect": { "domChanged": false, "urlChanged": false, "navigated": false } });
        assert!(result_hint("click", true, &noop, Some(3)).unwrap().contains("changed NOTHING"));
        let did = json!({ "clicked": true, "effect": { "domChanged": true, "urlChanged": false, "navigated": false } });
        assert!(result_hint("click", true, &did, Some(3)).is_none());
        assert!(result_hint("screenshot", true, &json!({}), None).unwrap().contains("say in one line"));
        assert!(result_hint("network.list", true, &json!([]), Some(7)).unwrap().contains("tab 7"));
        assert!(result_hint("network.list", true, &json!([{ "url": "x" }]), Some(7)).is_none());
        assert!(result_hint("navigate", true, &json!({ "status": 404 }), None).unwrap().contains("404"));
        let moved = json!({ "status": 404, "similarLinks": [{ "href": "/a" }] });
        assert!(result_hint("navigate", true, &moved, None).unwrap().contains("similarLinks"));
        let off = json!({ "capturing": false, "count": 0, "total": 0, "requests": [] });
        assert!(result_hint("network.list", true, &off, Some(7)).unwrap().contains("NOT on"));
        assert!(result_hint("navigate", true, &json!({ "status": 200 }), None).is_none());
        assert!(result_hint("click", false, &noop, None).is_none(), "a refusal speaks for itself");
        assert!(is_read_only("screenshot") && !is_read_only("click") && !is_read_only("navigate"));
    }

    #[test]
    fn a_site_the_user_blocked_is_named_as_their_choice() {
        for blocked in [
            json!({ "ok": false, "error": "domain_blocked" }),
            json!({ "ok": false, "error": "domain_blocked: https://x.com" }),
            json!({ "ok": false, "data": { "code": "domain_blocked" } }),
        ] {
            assert!(is_domain_blocked(&blocked), "{blocked}");
        }
        assert!(!is_domain_blocked(&json!({ "ok": false, "error": "navigation_failed" })));
        assert!(DOMAIN_BLOCKED_HINT.contains("user blocked this site"));
    }

    #[test]
    fn exposes_the_baseline_set_with_the_browser_namespace() {
        for refs in [false, true] {
            let tools = native_browser_tools_for(refs);
            for t in &tools {
                assert!(t.name().starts_with("mcp__browser__"), "{} must be in the browser namespace", t.name());
            }
            for n in ["browser_navigate", "browser_click_at", "browser_select", "browser_evaluate", "browser_cookies_get",
                      "browser_downloads_list", "browser_downloads_wait", "browser_network", "browser_storage"] {
                assert!(tools.iter().any(|t| t.name() == format!("mcp__browser__{n}")), "{n} not exposed (refs={refs})");
            }
            // The extension's own switches exist only from 1.1.3.
            let has_settings = tools.iter().any(|t| t.name() == "mcp__browser__browser_settings_set");
            assert_eq!(has_settings, refs);
        }
    }

    /// From 1.1.3 the model is taught to act by `ref`; before it, by x,y (an
    /// older extension would refuse a `ref` it doesn't know).
    #[test]
    fn element_refs_are_offered_only_to_an_extension_that_has_them() {
        let click = |refs: bool| {
            native_browser_tools_for(refs).into_iter().find(|t| t.name() == "mcp__browser__browser_click").unwrap()
        };
        assert!(click(true).parameters()["properties"].get("ref").is_some());
        assert!(click(true).description().contains("ref"));
        assert!(click(false).parameters()["properties"].get("ref").is_none());
        let at = native_browser_tools_for(true).into_iter().find(|t| t.name() == "mcp__browser__browser_click_at").unwrap();
        assert!(at.description().contains("no ref"), "click_at is the fallback, not the default");
    }

    /// 1.1.4 adds batch, click_at's `expect` and screenshot `maxWidth`; older
    /// extensions get none of them (they'd refuse the unknown kind / keys).
    #[test]
    fn batch_and_click_effect_are_offered_only_from_1_1_4() {
        let find = |tools: &[Box<dyn Tool>], n: &str| tools.iter().any(|t| t.name() == format!("mcp__browser__{n}"));
        let prop = |tools: &[Box<dyn Tool>], n: &str, key: &str| {
            tools.iter().find(|t| t.name() == format!("mcp__browser__{n}")).unwrap().parameters()["properties"].get(key).is_some()
        };
        let new = native_browser_tools_at(true, true);
        assert!(find(&new, "browser_batch"));
        assert!(prop(&new, "browser_click_at", "expect") && prop(&new, "browser_screenshot", "maxWidth"));
        assert!(prop(&new, "browser_click", "ref"), "1.1.4 keeps everything 1.1.3 has");
        assert!(find(&new, "browser_settings_set"));
        for old in [native_browser_tools_for(true), native_browser_tools_for(false), native_browser_tools_at(false, true)] {
            assert!(!find(&old, "browser_batch"));
            assert!(!prop(&old, "browser_click_at", "expect") && !prop(&old, "browser_screenshot", "maxWidth"));
        }
        // Each tool once.
        let mut names: Vec<&str> = new.iter().map(|t| t.name()).collect();
        let n = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), n, "a tool is listed twice");
    }

    /// Batch steps reach the extension in its own shape whatever the model sent.
    #[test]
    fn batch_steps_are_put_in_the_extensions_shape() {
        let mut steps = json!([
            {"kind": "browser_read"},
            {"kind": "mcp__browser__browser_type", "ref": "e1", "text": "hi"},
            {"kind": "tabs_activate", "payload": {"tabId": 4}},
            {"kind": "click", "payload": {"ref": "e2"}, "tabId": 9}
        ]);
        steps.as_array_mut().unwrap().iter_mut().for_each(normalize_batch_step);
        assert_eq!(steps[0], json!({"kind": "extract", "payload": {"mode": "accessibility_tree"}}));
        assert_eq!(steps[1], json!({"kind": "type", "payload": {"ref": "e1", "text": "hi"}}));
        assert_eq!(steps[2]["kind"], "tabs.activate");
        assert_eq!(steps[3], json!({"kind": "click", "payload": {"ref": "e2"}, "tabId": 9}));
    }

    #[test]
    fn the_refs_gate_is_the_extension_version() {
        use crate::browser_bridge::parse_version;
        assert_eq!(parse_version("1.1.3"), Some((1, 1, 3)));
        assert_eq!(parse_version("1.2"), Some((1, 2, 0)));
        assert_eq!(parse_version("1.1.3.0"), Some((1, 1, 3)));
        assert!(parse_version("1.1.2").unwrap() < crate::browser_bridge::REFS_MIN_VERSION);
        assert!(parse_version("1.10.0").unwrap() > crate::browser_bridge::REFS_MIN_VERSION);
        assert_eq!(parse_version("dev"), None);
    }

    /// A family tool turns `action` into the bridge kind and refuses an unknown one
    /// before anything is sent.
    #[tokio::test]
    async fn a_family_tool_rejects_an_unknown_action() {
        let net = native_browser_tools_for(true).into_iter().find(|t| t.name() == "mcp__browser__browser_network").unwrap();
        let r = net.run(json!({ "action": "explode" })).await;
        assert!(!r.ok);
        let err = r.data["error"].as_str().unwrap();
        assert!(err.contains("must be one of") && err.contains("replay"), "{err}");
    }

    #[tokio::test]
    async fn run_without_a_connected_host_fails_cleanly() {
        // No host active → a clean, non-panicking refusal (not a hang).
        let tools = native_browser_tools();
        let nav = tools.iter().find(|t| t.name() == "mcp__browser__browser_navigate").unwrap();
        let r = nav.run(json!({ "url": "https://example.com" })).await;
        assert!(!r.ok);
        assert!(r.data["error"].as_str().unwrap().to_lowercase().contains("browser"));
    }
}
