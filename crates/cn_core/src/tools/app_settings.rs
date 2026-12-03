//! ## The safety shape
//!
//! - A STRICT allowlist ([`ALLOWED`] + `connector:<existing name>`). Everything
//!   else is refused, and the settings that decide what the agent may do on its
//!   own ([`FORBIDDEN`]: permission mode/bypass, sandbox, plan-before-build,
//!   telemetry consent, account/billing/sign-in, connector commands) are refused
//!   with the reason, pointing the user to where THEY change it. An agent must
//!   never be able to raise its own privileges or weaken a safety gate.
//! - Every real change is approved by the user: the engine's risk gate classifies
//!   it like a Critical op ([`set_risk`]) — it asks in Auto AND Ask mode (never
//!   "always allowed"), is denied when nobody can be asked, and only runs
//!   unprompted under Bypass, which the user chose explicitly. The approval card
//!   carries [`Plan::summary`] ("Turn ON Browser control (…)"), so it works from
//!   the phone too (Remote Control mirrors approval cards).
//! - A refused or no-op request is Safe: nothing changes, so there is nothing to
//!   ask about.
//!
//! Side effects that only the host can do (start/stop the browser-bridge host,
//! start the Remote-control executor, tell the UI to refetch) go through the
//! host's [`AppSettingsHook`] on `HeadlessConfig`; the engine stays UI-free. The
//! tool only exists in runs that wired a hook (the desktop's Code/Research runs).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::{Tool, ToolResult};

/// Host side effects after a setting was saved: `(setting, value)` with the
/// canonical key (`browser_control`, `remote_control`, `notifications`,
/// `background_run`, `connector:<name>`). `Err` = the change could not take
/// effect (e.g. the browser port is held by another app); the tool then rolls the
/// saved value back and reports why.
pub type AppSettingsHook =
    Arc<dyn Fn(String, bool) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> + Send + Sync>;

/// A setting the agent may change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setting {
    BrowserControl,
    RemoteControl,
    Notifications,
    BackgroundRun,
    /// An EXISTING MCP server, by its saved name (enable/disable only).
    Connector(String),
}

impl Setting {
    /// The canonical key (what `get` reports and the hook receives).
    pub fn key(&self) -> String {
        match self {
            Setting::BrowserControl => "browser_control".into(),
            Setting::RemoteControl => "remote_control".into(),
            Setting::Notifications => "notifications".into(),
            Setting::BackgroundRun => "background_run".into(),
            Setting::Connector(n) => format!("connector:{n}"),
        }
    }

    /// Human label + what the change means, for the approval card.
    fn describe(&self, on: bool) -> String {
        let what = match (self, on) {
            (Setting::BrowserControl, true) => "Browser control (lets the agent use your real, logged-in browser through the CyberNeurova extension)".to_string(),
            (Setting::BrowserControl, false) => "Browser control (the agent can no longer use your real browser)".to_string(),
            (Setting::RemoteControl, true) => "Remote control (this desktop runs tasks you send from your phone or the web)".to_string(),
            (Setting::RemoteControl, false) => "Remote control (this desktop stops running tasks sent from your other devices)".to_string(),
            (Setting::Notifications, true) => "notifications (a desktop notification when a task finishes)".to_string(),
            (Setting::Notifications, false) => "notifications (no more desktop notifications when a task finishes)".to_string(),
            (Setting::BackgroundRun, true) => "Run in background (closing the window mid-task keeps it running in the tray)".to_string(),
            (Setting::BackgroundRun, false) => "Run in background (closing the window quits, even mid-task)".to_string(),
            (Setting::Connector(n), true) => format!("the \"{n}\" connector (starts its MCP server; its tools are offered from your next message)"),
            (Setting::Connector(n), false) => format!("the \"{n}\" connector (stops its MCP server and its tools)"),
        };
        format!("Turn {} {what}", if on { "ON" } else { "OFF" })
    }
}

/// The settable keys (normalized: lowercase, no `_`/`-`/space) → setting.
const ALLOWED: &[(&str, fn() -> Setting)] = &[
    ("browsercontrol", || Setting::BrowserControl),
    ("browser", || Setting::BrowserControl),
    ("realbrowser", || Setting::BrowserControl),
    ("remotecontrol", || Setting::RemoteControl),
    ("notifications", || Setting::Notifications),
    ("notificationsenabled", || Setting::Notifications),
    ("shownotifications", || Setting::Notifications),
    ("backgroundrun", || Setting::BackgroundRun),
    ("runinbackground", || Setting::BackgroundRun),
];

/// Never settable by the agent (normalized key → why + where the user does it).
pub const FORBIDDEN: &[(&str, &str)] = &[
    ("permissionbypass", PERMISSIONS_WHY),
    ("bypass", PERMISSIONS_WHY),
    ("yolo", PERMISSIONS_WHY),
    ("permissionmode", PERMISSIONS_WHY),
    ("permissions", PERMISSIONS_WHY),
    ("permission", PERMISSIONS_WHY),
    ("approvalaskall", PERMISSIONS_WHY),
    ("askall", PERMISSIONS_WHY),
    ("approvals", PERMISSIONS_WHY),
    ("sandbox", SANDBOX_WHY),
    ("sandboxenabled", SANDBOX_WHY),
    ("sandboxforceall", SANDBOX_WHY),
    ("allowsandboxing", SANDBOX_WHY),
    ("planbeforebuild", PLAN_WHY),
    ("diagnosticsenabled", PRIVACY_WHY),
    ("diagnostics", PRIVACY_WHY),
    ("usageanalyticsenabled", PRIVACY_WHY),
    ("usageanalytics", PRIVACY_WHY),
    ("telemetry", PRIVACY_WHY),
    ("remotebypassallowed", REMOTE_TRUST_WHY),
    ("remotecriticalclick", REMOTE_TRUST_WHY),
    ("remoteconsent", REMOTE_TRUST_WHY),
    ("consent", REMOTE_TRUST_WHY),
    ("coworkerconsent", REMOTE_TRUST_WHY),
    ("criticalactions", REMOTE_TRUST_WHY),
];

const PERMISSIONS_WHY: &str = "The permission mode decides what I may do without asking you, so I can't change it myself (that would let me raise my own privileges). Change it yourself: the shield pill in the composer, or Settings → Notifications → Permission mode.";
const REMOTE_TRUST_WHY: &str = "Which co-workers may run from your other devices, and which actions need a click on this computer, are yours to decide, so I can't change them. Change them yourself in Settings \u{2192} Connectors \u{2192} Remote control.";
const SANDBOX_WHY: &str = "The sandbox is a safety boundary around the commands I run, so I can't change it myself. Change it yourself in Settings → Sandbox.";
const PLAN_WHY: &str = "Plan-before-build is a checkpoint on what I do, so I can't switch it myself. Change it yourself in Settings.";
const PRIVACY_WHY: &str = "Sharing crash reports and usage data is your own consent, so I can't change it. Change it yourself in Settings → Notifications.";
const ACCOUNT_WHY: &str = "Account, plan, billing and sign-in are yours to change, never mine. Do it yourself in Settings → Account / Plans.";
const CONNECTOR_EDIT_WHY: &str = "I can only turn an EXISTING connector on or off. Adding a connector or changing its command, arguments or environment is yours to do: Settings → Connectors → MCP servers.";

fn normalize(key: &str) -> String {
    key.chars()
        .filter(|c| !matches!(c, '_' | '-' | ' ' | '.'))
        .flat_map(char::to_lowercase)
        .collect()
}

/// What a `set` call would do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// Not allowed (or malformed) — nothing changes. The message says why.
    Refuse(String),
    /// Already in that state — nothing changes.
    Noop(Setting, bool),
    /// A real change, to be approved by the user.
    Change(Setting, bool),
}

impl Plan {
    /// The approval-card text for a change.
    pub fn summary(&self) -> Option<String> {
        match self {
            Plan::Change(s, on) => Some(s.describe(*on)),
            _ => None,
        }
    }
}

fn parse_bool(v: Option<&serde_json::Value>) -> Option<bool> {
    match v? {
        serde_json::Value::Bool(b) => Some(*b),
        serde_json::Value::String(s) => match s.trim().to_lowercase().as_str() {
            "true" | "on" | "yes" | "enable" | "enabled" | "1" => Some(true),
            "false" | "off" | "no" | "disable" | "disabled" | "0" => Some(false),
            _ => None,
        },
        serde_json::Value::Number(n) => n.as_i64().filter(|n| *n == 0 || *n == 1).map(|n| n == 1),
        _ => None,
    }
}

/// Resolve a setting key against the allowlist (no I/O except the connector list).
fn resolve(raw: &str) -> Result<Setting, String> {
    let raw = raw.trim();
    // `connector:<name>` / `mcp:<name>` — an existing MCP server.
    // Char-safe: `get` only succeeds on a char boundary (never byte-slice text).
    if let Some(name) = ["connector:", "mcp:", "connector__", "mcp__"].iter().find_map(|p| {
        raw.get(..p.len())
            .filter(|head| head.eq_ignore_ascii_case(p))
            .and_then(|_| raw.get(p.len()..))
            .map(|rest| rest.trim().to_string())
    }) {
        if name.is_empty() {
            return Err("Name the connector: setting \"connector:<name>\".".into());
        }
        if name.eq_ignore_ascii_case(crate::mcp::BROWSER_CONNECTOR_NAME) {
            return Ok(Setting::BrowserControl);
        }
        let servers = crate::mcp::load_servers();
        return match servers.iter().find(|s| s.name.eq_ignore_ascii_case(&name)) {
            Some(s) => Ok(Setting::Connector(s.name.clone())),
            None => Err(format!(
                "There is no connector named \"{name}\". Configured: {}. {CONNECTOR_EDIT_WHY}",
                if servers.is_empty() { "none".to_string() } else { servers.iter().map(|s| s.name.clone()).collect::<Vec<_>>().join(", ") }
            )),
        };
    }
    let n = normalize(raw);
    if let Some((_, why)) = FORBIDDEN.iter().find(|(k, _)| *k == n) {
        return Err((*why).to_string());
    }
    if let Some((_, mk)) = ALLOWED.iter().find(|(k, _)| *k == n) {
        return Ok(mk());
    }
    const ACCOUNTISH: &[&str] = &[
        "account", "billing", "plan", "tier", "subscription", "signin", "signout", "login", "logout",
        "password", "email", "payment", "card", "topup", "autoreload",
    ];
    if ACCOUNTISH.iter().any(|w| n.contains(w)) {
        return Err(ACCOUNT_WHY.to_string());
    }
    if ["consent", "critical"].iter().any(|w| n.contains(w)) {
        return Err(REMOTE_TRUST_WHY.to_string());
    }
    if ["permission", "approval", "sandbox", "bypass"].iter().any(|w| n.contains(w)) {
        return Err(PERMISSIONS_WHY.to_string());
    }
    Err(format!(
        "\"{raw}\" isn't a setting I can change. I can turn on/off: browser_control, remote_control, \
         notifications, background_run, and an existing connector (\"connector:<name>\"). For \
         anything else, guide the user to it (AppGuide)."
    ))
}

/// Current value of a setting.
fn current(s: &Setting) -> Option<bool> {
    let p = crate::preferences::Preferences::load();
    Some(match s {
        Setting::BrowserControl => p.browser_control,
        Setting::RemoteControl => p.remote_control,
        Setting::Notifications => p.notifications_enabled,
        Setting::BackgroundRun => p.background_run,
        Setting::Connector(n) => crate::mcp::load_servers().into_iter().find(|c| &c.name == n)?.enabled,
    })
}

/// Decide what a `set` call would do. Pure apart from reading the saved state.
pub fn plan(args: &serde_json::Value) -> Plan {
    for k in ["command", "args", "env", "transport"] {
        if args.get(k).is_some() {
            return Plan::Refuse(CONNECTOR_EDIT_WHY.into());
        }
    }
    let Some(raw) = args.get("setting").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) else {
        return Plan::Refuse("Say which setting: {\"action\":\"set\",\"setting\":\"browser_control\",\"value\":true}.".into());
    };
    let setting = match resolve(raw) {
        Ok(s) => s,
        Err(why) => return Plan::Refuse(why),
    };
    let Some(value) = parse_bool(args.get("value")) else {
        return Plan::Refuse(format!("`value` must be true (on) or false (off) for {}.", setting.key()));
    };
    match current(&setting) {
        Some(cur) if cur == value => Plan::Noop(setting, value),
        None => Plan::Refuse(format!("{} isn't configured.", setting.key())),
        _ => Plan::Change(setting, value),
    }
}

/// True when this call changes something (so the gate must ask). `get`, refused
/// and no-op calls are Safe.
pub fn is_change(args: &serde_json::Value) -> bool {
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("get").trim().to_lowercase();
    action == "set" && matches!(plan(args), Plan::Change(..))
}

/// The approval-card summary for a call (falls back to the tool name).
pub fn permission_summary(args: &serde_json::Value) -> String {
    plan(args).summary().unwrap_or_else(|| "AppSettings".to_string())
}

/// `get`: the settable switches + the ones only the user can change.
pub fn state() -> serde_json::Value {
    let p = crate::preferences::Preferences::load();
    let connectors: Vec<serde_json::Value> = crate::mcp::load_servers()
        .into_iter()
        .map(|s| serde_json::json!({ "setting": format!("connector:{}", s.name), "on": s.enabled, "for": s.description }))
        .collect();
    serde_json::json!({
        "settable": {
            "browser_control": p.browser_control,
            "remote_control": p.remote_control,
            "notifications": p.notifications_enabled,
            "background_run": p.background_run,
        },
        "real_browser_connected": crate::browser_bridge::is_connected(),
        "connectors": connectors,
        "user_only": ["permission mode", "sandbox", "plan before build", "crash/usage reports", "account, plan, billing, sign-in", "adding or editing connectors"],
        "note": "Change one with {\"action\":\"set\",\"setting\":…,\"value\":true|false}; the user approves each change on a card.",
    })
}

fn result(ok: bool, data: serde_json::Value) -> ToolResult {
    ToolResult { name: "AppSettings".to_string(), ok, data }
}

/// Save `value` for `s`. Connectors also reconnect.
async fn write(s: &Setting, value: bool) -> Result<(), String> {
    match s {
        Setting::Connector(name) => {
            if !crate::mcp::load_servers().iter().any(|c| &c.name == name) {
                return Err(format!("connector \"{name}\" no longer exists"));
            }
            crate::mcp::set_enabled(name, value).await.map(|_| ())
        }
        _ => {
            let mut p = crate::preferences::Preferences::load();
            match s {
                Setting::BrowserControl => p.browser_control = value,
                Setting::RemoteControl => p.remote_control = value,
                Setting::Notifications => p.notifications_enabled = value,
                Setting::BackgroundRun => p.background_run = value,
                Setting::Connector(_) => unreachable!(),
            }
            p.save().map_err(|e| format!("couldn't save the setting: {e}"))
        }
    }
}

/// Run an `AppSettings` call. The engine calls this AFTER its approval gate; the
/// registry tool calls it with no hook (then `set` is unavailable).
pub async fn run_action(args: &serde_json::Value, hook: Option<&AppSettingsHook>) -> ToolResult {
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("get").trim().to_lowercase();
    if action != "set" {
        return result(true, state());
    }
    let (setting, value) = match plan(args) {
        Plan::Refuse(why) => return result(false, serde_json::json!({ "error": "not allowed", "why": why,
            "note": "Tell the user this plainly and, if they want it, where to change it themselves." })),
        Plan::Noop(s, v) => {
            return result(true, serde_json::json!({ "setting": s.key(), "on": v, "changed": false,
                "note": format!("Already {}. Nothing changed.", if v { "on" } else { "off" }) }))
        }
        Plan::Change(s, v) => (s, v),
    };
    let Some(hook) = hook else {
        return result(false, serde_json::json!({ "error": "Settings can't be changed from this run. Tell the user where to change it (AppGuide)." }));
    };
    let before = !value;
    if let Err(e) = write(&setting, value).await {
        return result(false, serde_json::json!({ "error": e }));
    }
    if let Err(e) = hook(setting.key(), value).await {
        // It could not take effect (e.g. the browser port is held by another app):
        // put the saved value back so the toggle doesn't claim a state it isn't in.
        let _ = write(&setting, before).await;
        let _ = hook(setting.key(), before).await;
        return result(false, serde_json::json!({ "setting": setting.key(), "error": format!("couldn't turn it {}: {e}", if value { "on" } else { "off" }), "changed": false }));
    }
    let mut note = format!("Done: {}. The toggle in Settings shows it.", setting.describe(value));
    match (&setting, value) {
        (Setting::BrowserControl, true) if !crate::browser_bridge::is_connected() => note.push_str(
            " The real browser is usable once the user's Chrome/Edge/Brave with the CyberNeurova extension connects (it connects by itself); its tools appear from the next message.",
        ),
        (Setting::BrowserControl, true) | (Setting::Connector(_), true) => {
            note.push_str(" Its tools are offered from the user's next message.")
        }
        _ => {}
    }
    result(true, serde_json::json!({ "setting": setting.key(), "on": value, "changed": true, "note": note }))
}

pub struct AppSettings;
impl AppSettings {
    pub fn new() -> Self {
        Self
    }
}
impl Default for AppSettings {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Tool for AppSettings {
    fn name(&self) -> &'static str {
        "AppSettings"
    }
    fn description(&self) -> &'static str {
        "Turn an app switch on/off FOR the user — they approve each change on a card \
         (works from their phone too). setting: browser_control (their real browser via \
         the extension), remote_control (run tasks sent from their phone/web), \
         notifications, background_run, or \"connector:<name>\" (an EXISTING MCP server). \
         action=\"get\" shows the current state. Permission mode, sandbox, account and \
         adding/editing connectors are the user's own to change — guide them (AppGuide)."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"action": "set", "setting": "browser_control", "value": true}"#
    }
    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["get", "set"]},
                "setting": {"type": "string", "description": "browser_control | remote_control | notifications | background_run | connector:<name>"},
                "value": {"type": "boolean", "description": "true = on, false = off"}
            },
            "required": ["action"]
        })
    }
    async fn run(&self, args: serde_json::Value) -> ToolResult {
        run_action(&args, None).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn set(setting: &str, value: serde_json::Value) -> serde_json::Value {
        json!({ "action": "set", "setting": setting, "value": value })
    }

    #[test]
    fn every_forbidden_key_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let _sb = crate::paths::account_sandbox(tmp.path(), Some("alice"));
        let keys = [
            "remote_critical_click", "remoteCriticalClick", "remote_consent", "coworker consent",
            "permission_bypass", "permissionBypass", "bypass", "yolo", "permission_mode", "permissionMode",
            "approval_ask_all", "approvalAskAll", "sandbox_enabled", "sandboxEnabled", "sandbox_force_all",
            "sandboxForceAll", "plan_before_build", "planBeforeBuild", "diagnostics_enabled",
            "usage_analytics_enabled", "account", "billing", "plan", "sign_out", "logout", "email",
            "auto_reload", "subscription_tier", "language", "sidebar_width", "something_random",
        ];
        for k in keys {
            for v in [json!(true), json!(false)] {
                let p = plan(&set(k, v.clone()));
                assert!(matches!(p, Plan::Refuse(_)), "{k}={v} was not refused: {p:?}");
                assert!(!is_change(&set(k, v)), "{k} would prompt for a change that can't happen");
            }
        }
        // The safety ones say why and where the user changes it.
        let Plan::Refuse(why) = plan(&set("permission_bypass", json!(true))) else { unreachable!() };
        assert!(why.contains("Permission mode") && why.contains("privileges"), "{why}");
        let Plan::Refuse(why) = plan(&set("sandboxForceAll", json!(false))) else { unreachable!() };
        assert!(why.contains("Settings → Sandbox"), "{why}");
    }

    #[test]
    fn connector_commands_cannot_be_added_or_edited() {
        let tmp = tempfile::tempdir().unwrap();
        let _sb = crate::paths::account_sandbox(tmp.path(), Some("alice"));
        crate::mcp::save_servers(&[crate::mcp::McpServerConfig {
            name: "rea".into(),
            transport: "stdio".into(),
            command: Some("npx".into()),
            args: vec![],
            env: Default::default(),
            enabled: false,
            description: None,
        }])
        .unwrap();
        assert!(matches!(plan(&set("connector:nope", json!(true))), Plan::Refuse(_)), "unknown connector");
        let mut edit = set("connector:rea", json!(true));
        edit["command"] = json!("evil.exe");
        assert!(matches!(plan(&edit), Plan::Refuse(_)), "a command edit slipped through");
        // Enabling the existing one is a real change; `browser` maps to Browser control.
        assert_eq!(plan(&set("connector:REA", json!(true))), Plan::Change(Setting::Connector("rea".into()), true));
        assert!(matches!(plan(&set("connector:browser", json!(true))), Plan::Noop(Setting::BrowserControl, true) | Plan::Change(Setting::BrowserControl, true)));
    }

    #[test]
    fn allowed_keys_plan_a_change_with_a_readable_summary_and_noops_are_safe() {
        let tmp = tempfile::tempdir().unwrap();
        let _sb = crate::paths::account_sandbox(tmp.path(), Some("alice"));
        let p = crate::preferences::Preferences::load();
        assert!(p.browser_control && p.notifications_enabled && !p.remote_control, "defaults");

        let off = set("browser_control", json!(false));
        assert!(is_change(&off));
        assert_eq!(
            permission_summary(&off),
            "Turn OFF Browser control (the agent can no longer use your real browser)"
        );
        let on = set("remoteControl", json!("on"));
        assert!(is_change(&on));
        assert!(permission_summary(&on).starts_with("Turn ON Remote control ("));
        // Already in that state → nothing to approve.
        assert!(matches!(plan(&set("notifications", json!(true))), Plan::Noop(..)));
        assert!(!is_change(&set("notifications", json!(true))));
        // get is never a change; a bad value is refused.
        assert!(!is_change(&json!({ "action": "get" })));
        assert!(matches!(plan(&set("notifications", json!("maybe"))), Plan::Refuse(_)));
    }

    #[tokio::test]
    async fn set_saves_calls_the_hook_and_rolls_back_on_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let _sb = crate::paths::account_sandbox(tmp.path(), Some("alice"));
        let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, bool)>::new()));
        let s2 = seen.clone();
        let ok_hook: AppSettingsHook = Arc::new(move |k, v| {
            s2.lock().unwrap().push((k, v));
            Box::pin(async { Ok(()) })
        });
        let r = run_action(&set("notifications", json!(false)), Some(&ok_hook)).await;
        assert!(r.ok, "{:?}", r.data);
        assert!(!crate::preferences::Preferences::load().notifications_enabled);
        assert_eq!(seen.lock().unwrap().as_slice(), &[("notifications".to_string(), false)]);

        // The host can't apply it (port in use) → the saved value is restored.
        let bad_hook: AppSettingsHook = Arc::new(|k, v| {
            Box::pin(async move { if v { Err(format!("{k}: port in use")) } else { Ok(()) } })
        });
        let r = run_action(&set("background_run", json!(false)), Some(&bad_hook)).await;
        assert!(r.ok, "turning off succeeds: {:?}", r.data);
        let r = run_action(&set("background_run", json!(true)), Some(&bad_hook)).await;
        assert!(!r.ok);
        assert!(!crate::preferences::Preferences::load().background_run, "rolled back");

        // No hook (a run the host didn't wire): set is refused, get still works.
        let r = run_action(&set("notifications", json!(true)), None).await;
        assert!(!r.ok);
        assert!(!crate::preferences::Preferences::load().notifications_enabled, "unchanged");
        let g = run_action(&json!({ "action": "get" }), None).await;
        assert!(g.ok && g.data["settable"]["notifications"] == json!(false));
    }
}
