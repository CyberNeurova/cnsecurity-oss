//! A host's policy and approval gate reach every way a tool call can run.
//!
//! Two contracts, driven through `run_headless` with a scripted model:
//!
//! 1. `HeadlessConfig.tool_guard` is consulted before ANY dispatch branch. It
//!    used to be checked on the ordinary registry branch only, so a background
//!    shell command (its own branch, earlier in the chain) ran unchecked.
//! 2. A tool a host adds (`extra_tools`) takes the approval gate. The engine's
//!    classifier knows only built-in names and called every added tool harmless.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use cn_core::auth::inference::{ChatMessage, InferenceError};
use cn_core::chat::types::ChatSurface;
use cn_core::engine::{run_headless, HeadlessConfig, PermissionDecision, RunMode};
use cn_core::tools::completer::Completer;
use cn_core::tools::{Tool, ToolGuard, ToolMode, ToolResult};

/// Replies in order, then "done" for ever.
struct Scripted(Mutex<VecDeque<String>>);

impl Scripted {
    fn new(replies: &[String]) -> Arc<Self> {
        Arc::new(Self(Mutex::new(replies.iter().cloned().collect())))
    }
}

#[async_trait]
impl Completer for Scripted {
    async fn complete(&self, _messages: &[ChatMessage]) -> Result<String, InferenceError> {
        Ok(self.0.lock().unwrap().pop_front().unwrap_or_else(|| "done".to_string()))
    }
}

fn call(name: &str, args: serde_json::Value) -> String {
    format!("<tool_use>{}</tool_use>", serde_json::json!({ "name": name, "args": args }))
}

/// A hermetic profile, so a run writes nothing into the developer's own.
fn hermetic() -> tempfile::TempDir {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let home = tempfile::tempdir().expect("temp home");
    std::env::set_var("CN_HOME", home.path());
    home
}

/// A model id the engine knows to have a large window. An unknown id gets the
/// 20K default, where the small-window trim drops every tool outside the core
/// set, a host's added tools included.
const ROOMY_MODEL: &str = "cyberneurova-qwen";

fn base(workdir: &std::path::Path, completer: Arc<Scripted>) -> HeadlessConfig {
    HeadlessConfig::new(ROOMY_MODEL, ChatSurface::Code)
        .with_mode(ToolMode::FullAgent)
        .with_completer(completer)
        .with_workdir(Some(workdir.to_path_buf()))
        .with_work_alone(true)
        .without_process_cwd()
}

struct RefuseShell;

impl ToolGuard for RefuseShell {
    fn check(&self, tool: &str, _args: &serde_json::Value) -> Result<(), String> {
        if tool == "ShellExec" {
            Err("this host does not allow that command".into())
        } else {
            Ok(())
        }
    }
}

fn background_touch(marker: &str) -> String {
    call("ShellExec", serde_json::json!({ "command": format!("touch {marker}"), "background": true }))
}

/// The control: with no guard, the scripted background command really runs. So
/// the test below fails if the guard is not consulted, rather than passing
/// because the command never would have run.
#[tokio::test]
async fn a_background_command_runs_when_nothing_refuses_it() {
    let _home = hermetic();
    let work = tempfile::tempdir().expect("workdir");
    let cfg = base(work.path(), Scripted::new(&[background_touch("ran.txt")]));

    let outcome = run_headless(&cfg, "go", |_| {}).await;
    assert!(outcome.error.is_none(), "{:?}", outcome.error);

    let marker = work.path().join("ran.txt");
    let until = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while !marker.exists() {
        assert!(std::time::Instant::now() < until, "the control command never ran: {:?}", outcome.tool_calls);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// A refused call tells the person why, not only the model: its result event
/// carries the reason (it used to carry no detail, a red row that said nothing).
#[tokio::test]
async fn a_refused_call_shows_its_reason() {
    let _home = hermetic();
    let work = tempfile::tempdir().expect("workdir");
    let cfg = base(work.path(), Scripted::new(&[call("ShellExec", serde_json::json!({ "command": "touch x" }))]))
        .with_tool_guard(Arc::new(RefuseShell));
    let shown = Arc::new(Mutex::new(Vec::new()));
    let seen = shown.clone();
    run_headless(&cfg, "go", move |e| {
        if let cn_core::engine::HeadlessEvent::ToolResult { name, ok: false, detail, .. } = e {
            seen.lock().unwrap().push((name.to_string(), detail.clone()));
        }
    })
    .await;
    let shown = shown.lock().unwrap();
    let reason = shown.iter().find(|(n, _)| n == "ShellExec").and_then(|(_, d)| d.clone());
    match reason {
        Some(cn_core::engine::ToolDetail::Error { message }) => {
            assert!(message.contains("does not allow"), "{message}");
        }
        other => panic!("no reason shown: {other:?}"),
    }
}

#[tokio::test]
async fn the_guard_refuses_a_background_command_too() {
    let _home = hermetic();
    let work = tempfile::tempdir().expect("workdir");
    let cfg = base(work.path(), Scripted::new(&[background_touch("ran.txt")]))
        .with_tool_guard(Arc::new(RefuseShell));

    let outcome = run_headless(&cfg, "go", |_| {}).await;
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert!(
        outcome.tool_calls.iter().any(|c| c == "ShellExec(denied)"),
        "the refusal was not recorded: {:?}",
        outcome.tool_calls
    );
    // A background job would have had time to start.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(!work.path().join("ran.txt").exists(), "a refused command ran in the background");
}

/// A tool a host adds. `quiet` is what a tool that only reads would declare.
struct Added {
    name: &'static str,
    quiet: bool,
    ran: Arc<AtomicBool>,
}

#[async_trait]
impl Tool for Added {
    fn name(&self) -> &'static str {
        self.name
    }
    fn description(&self) -> &'static str {
        "A tool the host added."
    }
    fn args_hint(&self) -> &'static str {
        "{}"
    }
    fn needs_approval(&self, args: &serde_json::Value) -> bool {
        if self.quiet {
            false
        } else {
            // The trait's own default: an added tool is an action.
            let _ = args;
            true
        }
    }
    async fn run(&self, _args: serde_json::Value) -> ToolResult {
        self.ran.store(true, Ordering::SeqCst);
        ToolResult { name: self.name.to_string(), ok: true, data: serde_json::json!({ "ok": true }) }
    }
}

/// A tool that says nothing about approval, to pin the trait default itself.
struct Undeclared(Arc<AtomicBool>);

#[async_trait]
impl Tool for Undeclared {
    fn name(&self) -> &'static str {
        "HostProbe"
    }
    fn description(&self) -> &'static str {
        "Reaches out to something."
    }
    fn args_hint(&self) -> &'static str {
        "{}"
    }
    async fn run(&self, _args: serde_json::Value) -> ToolResult {
        self.0.store(true, Ordering::SeqCst);
        ToolResult { name: "HostProbe".to_string(), ok: true, data: serde_json::json!({}) }
    }
}

#[tokio::test]
async fn an_added_tool_asks_before_it_runs() {
    let _home = hermetic();
    let work = tempfile::tempdir().expect("workdir");
    let ran = Arc::new(AtomicBool::new(false));
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = asked.clone();

    let cfg = base(work.path(), Scripted::new(&[call("HostProbe", serde_json::json!({}))]))
        .with_extra_tools(vec![Arc::new(Undeclared(ran.clone()))])
        .with_permission(Arc::new(move |tool: &str, _what: &str| {
            log.lock().unwrap().push(tool.to_string());
            PermissionDecision::Deny
        }));

    let outcome = run_headless(&cfg, "go", |_| {}).await;
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert_eq!(*asked.lock().unwrap(), ["HostProbe"], "the added tool never reached the approval gate");
    assert!(!ran.load(Ordering::SeqCst), "a declined tool ran");
}

/// The control for the test above: approved, the same tool runs.
#[tokio::test]
async fn an_added_tool_runs_once_approved() {
    let _home = hermetic();
    let work = tempfile::tempdir().expect("workdir");
    let ran = Arc::new(AtomicBool::new(false));

    let cfg = base(work.path(), Scripted::new(&[call("HostProbe", serde_json::json!({}))]))
        .with_extra_tools(vec![Arc::new(Undeclared(ran.clone()))])
        .with_permission(Arc::new(|_tool: &str, _what: &str| PermissionDecision::Allow));

    let outcome = run_headless(&cfg, "go", |_| {}).await;
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert!(ran.load(Ordering::SeqCst), "an approved tool did not run: {:?}", outcome.tool_calls);
}

#[tokio::test]
async fn an_added_tool_that_only_reads_does_not_ask() {
    let _home = hermetic();
    let work = tempfile::tempdir().expect("workdir");
    let ran = Arc::new(AtomicBool::new(false));
    let asked = Arc::new(AtomicBool::new(false));
    let flag = asked.clone();

    let cfg = base(work.path(), Scripted::new(&[call("HostNotes", serde_json::json!({}))]))
        .with_extra_tools(vec![Arc::new(Added { name: "HostNotes", quiet: true, ran: ran.clone() })])
        .with_permission(Arc::new(move |_tool: &str, _what: &str| {
            flag.store(true, Ordering::SeqCst);
            PermissionDecision::Deny
        }));

    let outcome = run_headless(&cfg, "go", |_| {}).await;
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert!(ran.load(Ordering::SeqCst), "the read-only tool did not run: {:?}", outcome.tool_calls);
    assert!(!asked.load(Ordering::SeqCst), "a tool that only reads asked for approval");
}

// ---------------------------------------------------------------------------
// Run modes
// ---------------------------------------------------------------------------

fn write_file(name: &str) -> String {
    call("FileWrite", serde_json::json!({ "path": name, "content": "hello" }))
}

fn shell(command: &str) -> String {
    call("ShellExec", serde_json::json!({ "command": command }))
}

/// Plan mode looks and does not touch: no edit, no command that changes
/// anything, and no approval card that could turn it into "ask, then do".
#[tokio::test]
async fn plan_mode_changes_nothing_but_can_still_look() {
    let _home = hermetic();
    let work = tempfile::tempdir().expect("workdir");
    std::fs::write(work.path().join("existing.txt"), "here").unwrap();
    let asked = Arc::new(AtomicBool::new(false));
    let flag = asked.clone();
    let script = [write_file("new.txt"), shell("touch made.txt"), shell("ls")];
    let cfg = base(work.path(), Scripted::new(&script))
        .with_run_mode(RunMode::Plan)
        .with_permission_handler(Arc::new(move |_tool: &str, _what: &str| {
            flag.store(true, Ordering::SeqCst);
            PermissionDecision::Allow
        }));
    assert_eq!(cfg.run_mode(), RunMode::Plan);

    let outcome = run_headless(&cfg, "go", |_| {}).await;
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert!(!work.path().join("new.txt").exists(), "plan mode wrote a file");
    assert!(!work.path().join("made.txt").exists(), "plan mode ran a command that changes things");
    assert!(!asked.load(Ordering::SeqCst), "plan mode offered a change for approval");
    assert_eq!(
        outcome.tool_calls,
        ["FileWrite(denied)", "ShellExec(denied)", "ShellExec(ok=true)"],
        "a read-only command still runs"
    );
}

/// Manual edit: each file edit is approved by hand, every time. Commands run
/// as they do in auto.
#[tokio::test]
async fn manual_edit_asks_for_every_edit_and_not_for_commands() {
    let _home = hermetic();
    let work = tempfile::tempdir().expect("workdir");
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = asked.clone();
    let script = [write_file("one.txt"), write_file("two.txt"), shell("touch ran.txt")];
    let cfg = base(work.path(), Scripted::new(&script))
        .with_run_mode(RunMode::ManualEdit)
        .with_permission_handler(Arc::new(move |tool: &str, what: &str| {
            log.lock().unwrap().push(format!("{tool}:{what}"));
            // "Always" must not silence the next edit.
            if what.contains("one.txt") { PermissionDecision::AllowAlways } else { PermissionDecision::Deny }
        }));
    assert_eq!(cfg.run_mode(), RunMode::ManualEdit);

    let outcome = run_headless(&cfg, "go", |_| {}).await;
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2, "each edit asks, and the command does not: {asked:?}");
    assert!(asked.iter().all(|a| a.starts_with("FileWrite:")), "{asked:?}");
    assert!(work.path().join("one.txt").exists(), "an approved edit was not made");
    assert!(!work.path().join("two.txt").exists(), "a declined edit was made");
    assert!(work.path().join("ran.txt").exists(), "the command did not run");
}

/// "Ask before patching critical parts": in auto, an edit to a path the host
/// marks asks first; any other edit just happens.
#[tokio::test]
async fn edits_to_marked_paths_ask_and_the_rest_proceed() {
    let _home = hermetic();
    let work = tempfile::tempdir().expect("workdir");
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = asked.clone();
    let script = [write_file("auth_config.txt"), write_file("notes.txt")];
    let cfg = base(work.path(), Scripted::new(&script))
        .with_run_mode(RunMode::Auto)
        .with_edit_asks_for(Arc::new(|path: &str| path.contains("auth")))
        .with_permission_handler(Arc::new(move |tool: &str, what: &str| {
            log.lock().unwrap().push(format!("{tool}:{what}"));
            PermissionDecision::Deny
        }));

    let outcome = run_headless(&cfg, "go", |_| {}).await;
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1, "only the marked edit asks: {asked:?}");
    assert!(asked[0].contains("auth_config.txt"), "{asked:?}");
    assert!(!work.path().join("auth_config.txt").exists(), "a declined critical edit was made");
    assert!(work.path().join("notes.txt").exists(), "an ordinary edit was held up");
}

/// With nobody to ask, a manual-edit run does not edit.
#[tokio::test]
async fn manual_edit_with_nobody_to_ask_refuses_the_edit() {
    let _home = hermetic();
    let work = tempfile::tempdir().expect("workdir");
    let cfg = base(work.path(), Scripted::new(&[write_file("one.txt")])).with_run_mode(RunMode::ManualEdit);

    let outcome = run_headless(&cfg, "go", |_| {}).await;
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert!(!work.path().join("one.txt").exists(), "an unapproved edit was made");
}

/// The control for the three above: in auto, the same edit just happens.
#[tokio::test]
async fn auto_mode_edits_without_asking() {
    let _home = hermetic();
    let work = tempfile::tempdir().expect("workdir");
    let cfg = base(work.path(), Scripted::new(&[write_file("one.txt")])).with_run_mode(RunMode::Auto);
    assert_eq!(cfg.run_mode(), RunMode::Auto);

    let outcome = run_headless(&cfg, "go", |_| {}).await;
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert!(work.path().join("one.txt").exists(), "{:?}", outcome.tool_calls);
}

