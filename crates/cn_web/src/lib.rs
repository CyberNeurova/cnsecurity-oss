//! CN Security web host.
//!
//! # Endpoints
//!
//! | Method | Path | Description |
//! |--------|------|-------------|
//! | POST | `/v1/jobs` | Start a new security job |
//! | GET  | `/v1/jobs` | The caller's jobs, newest first |
//! | GET  | `/v1/jobs/:id/stream` | SSE: the job's events so far, then live (owner only; Bearer or `?token=`) |
//! | GET  | `/v1/jobs/:id/findings` | Findings (owner only; Bearer or `?token=`) |
//! | GET  | `/v1/jobs/:id/report` | Report (owner only; Bearer or `?token=`) |
//! | GET  | `/v1/jobs/:id/files` | Workspace file list (owner only) |
//! | GET  | `/v1/jobs/:id/file?path=` | One workspace file, text or hex head (owner only) |
//! | POST | `/v1/jobs/:id/cancel` | Ask the mission to stop where it is |
//! | GET/POST | `/v1/projects` | The user's projects (folders in their sandbox); create one |
//! | POST | `/v1/imports/git` | Clone a public https repository into a new project (`imports.rs`) |
//! | POST | `/v1/imports/zip?file=&name=` | Unpack an uploaded zip (the body) into a new project |
//! | GET  | `/v1/sessions?mode=&limit=` | Sessions across all the user's projects, newest first |
//! | GET  | `/v1/findings` | Findings across all the user's projects, each with its `project` |
//! | GET/POST | `/v1/projects/:name/sessions` | A project's sessions; start one (its first run) |
//! | GET  | `/v1/projects/:name/sessions/:id` | A session and its turns |
//! | POST | `/v1/projects/:name/sessions/:id/turns` | A follow-up: the session's next run |
//! | GET  | `/v1/projects/:name/runs/:run/events` | A run's saved events |
//! | GET  | `/v1/projects/:name/{findings,report,files,file}` | The project's results and files |
//! | GET  | `/v1/projects/:name/views[/:id]` | Views the agent drew (diagrams, tables), merged across calls |
//! | GET  | `/v1/profiles` | List available domain profiles |
//! | GET  | `/health` | Liveness probe |
//! | POST | `/v1/scans` | Alias for `/v1/jobs` (backwards compat) |
//! | GET  | `/v1/scans/:id/stream` | Alias (backwards compat) |
//! | GET  | `/v1/scans/:id/findings` | Alias (backwards compat) |
//!
//! # Job architecture
//!
//! A job is one `cn_core::mission::run_mission` run with a
//! `cn_security::SecurityProfile` (mode × domain): plan → goals (execute,
//! verify, diagnose) → review → report. The target classifier picks the domain
//! profile from the target + scope unless the caller names one.
//!
//! # Configuration
//!
//! `config.toml` is loaded from `CN_CONFIG` (when set), next to the binary, the
//! working directory, or `crates/cn_web/config.toml`. Environment variables win.
//! Secrets never belong in the file: the key comes from `CN_API_KEY` (rename
//! with `[api] key_env`) or `[api] key_file`. See `docs/CONFIG.md`.
//!
//! # Environment variables
//!
//! | Variable | Default | Description |
//! |----------|---------|-------------|
//! | `CN_CONFIG` | *(discovered)* | Explicit config file path |
//! | `CN_API_KEY` | optional | Service API key; or a private `config.local.toml` `[api] key` / `[api] key_file` |
//! | `CN_API_BASE` | `https://openroute.cyberneurova.com` | Inference gateway base URL |
//! | `CN_MODEL` | `cyberneurova/glm5.3` | Model for worker + reporter passes |
//! | `CN_PLAN_MODEL` | `cyberneurova/qwen3.8-flash` | Model for the planner pass |
//! | `CN_BIND` | `127.0.0.1:7700` | Listen address (nginx in front) |
//! | `CN_SUBCALL_PERMITS` | `5` | Per-job sub-agent concurrency |
//! | `CN_MAX_SCAN_SECS` | `1800` | Per-job time limit (seconds) |
//! | `CN_SANDBOX_IDLE_SECS` | `900` | Local app: stop the sandbox after this long without a run (0 = never) |
//! | `CN_PROFILES_DIR` | `profiles/` | Directory containing `*.toml` profile files |
// The public build leaves out the cloud parts that use some shared helpers.
#![cfg_attr(not(feature = "cloud"), allow(dead_code, unused_imports))]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::Query;
use axum::{
    Router,
    extract::{Path, State},
    http::StatusCode,
    response::{
        IntoResponse,
        sse::{Event, KeepAlive},
        Sse,
    },
    routing::{delete, get, post},
    Json,
};
use cn_core::auth::inference::ChatCompletionsClient;
use cn_core::chat::types::ChatSurface;
use cn_core::engine::{HeadlessConfig, HeadlessEvent, RunMode};
use cn_core::mission::{run_mission, HeadlessAgent, MissionEvent, MissionStore, StepEventSink};
use cn_core::tools::ToolMode;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

mod approvals;
mod attachments;
mod plan;
#[cfg(feature = "cloud")]
mod slots;
mod funding;
#[cfg(feature = "cloud")]
mod org;
#[cfg(feature = "cloud")]
mod slot_billing;
mod paths;
mod diag;
pub mod local_key;
mod local_models;
mod local_sandboxes;
mod accounts;
mod browser_sessions;
mod keys_api;
mod protected_api;
mod notify;
mod maintenance;
#[cfg(feature = "cloud")]
mod ops_api;
mod selftest;
mod findings_api;
mod relay;
#[cfg(feature = "cloud")]
mod billing;
mod signin;
mod subdomains;
#[cfg(feature = "cloud")]
pub mod lite;
#[cfg(feature = "cloud")]
mod cloud;
#[cfg(not(feature = "cloud"))]
mod no_cloud;
#[cfg(not(feature = "cloud"))]
use no_cloud::{org, slots};
pub mod cloud_account;
mod targets;
mod programs_api;
mod model_keys;
mod auth;
mod classifier;
mod config;
pub use config::{ignored_cwd_configs, user_config_dirs};

/// Was the web UI (`ui/dist`) built into this binary? Without it the app
/// serves a bare fallback page.
pub fn has_web_ui() -> bool {
    ui_assets::has_build()
}

/// What to do about a binary built without the web UI.
pub const NO_WEB_UI: &str = "this build has no web UI (ui/dist was missing when it was compiled), so the app shows a \
bare fallback page. Build the UI, then the binary: npm --prefix ui ci && npm --prefix ui run build";
mod db;
mod profile;
mod imports;
mod project_api;
mod helper;
mod methods_api;
mod patches;
mod projects;
mod releases;
mod ui_assets;
pub mod updater;
mod views;
mod workspace;
use cn_core::sandbox::docker::{
    with_container, DockerSandbox, DockerSandboxConfig, SandboxContainer,
};
use cn_core::sandbox::user::UserSandbox;
use cn_core::tools::completer::ApiKeyCompleter;
use cn_security::{Domain, Mode, SecurityProfile};
use config::{seed_model_windows, Config};
use profile::{DomainProfile, ProfileRegistry};

// ---------------------------------------------------------------------------
// Job store
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ScanEvent {
    Phase { name: String },
    /// The session got its name.
    Title { title: String },
    // Goal-driven mission events
    Goal { id: String, title: String, index: usize, total: usize, phase: String },
    TaskStarted { id: String, title: String },
    TaskFinished { id: String, ok: bool },
    Diagnosis { id: String, cause: String, action: String },
    // Per-step engine events
    Iteration { n: usize },
    Delta { text: String },
    Reply { preview: String },
    ToolStarted { name: String, target: Option<String>, label: Option<String> },
    ToolResult {
        name: String,
        ok: bool,
        added: usize,
        removed: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<WebDetail>,
    },
    ToolProgress { name: String, elapsed_ms: u64, output: Option<String> },
    SubAgent { index: usize, label: String, phase: String, note: Option<String> },
    /// The run waits for a person: an approval card (`kind` "approval") or the
    /// agent's question (`kind` "question", with its `options`).
    Approval { id: String, kind: String, tool: String, summary: String, options: Vec<String> },
    /// How card `id` ended: allow, allow_always, deny, answered, timeout or stopped.
    Answered {
        id: String,
        outcome: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        answer: Option<String>,
    },
    Notice { message: String },
    /// A note the person sent while the run worked (`mission::MissionNotes`).
    UserNote { text: String },
    /// A message the person sent while the run worked, and the reply.
    /// `noted`: it was also an instruction, so the run took it in as a note.
    Aside {
        question: String,
        answer: String,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        noted: bool,
    },
    /// The model's context in use, and its whole window (0 when unknown).
    Usage { context_tokens: usize, window: usize },
    /// The run answered the person directly: their message needed no work.
    Answer { text: String },
    Done { reply: String },
    Error { message: String },
}

/// What a finished tool call showed, for the dashboard's viewers.
#[derive(Clone, Serialize, Debug)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum WebDetail {
    Diff { path: String, old: String, new: String },
    File { path: String, content: String },
    Output { command: String, exit_code: Option<i64>, stdout: String, stderr: String },
    Site { url: String, title: String },
    Image { alt: String, data_url: String },
    Listing { target: String, content: String },
    Error { message: String },
    Data { content: String },
    /// A `Chart` spec: kind, title and labelled values.
    Chart { spec: serde_json::Value },
    /// A view tool's output (`Diagram`, `Table`), also saved per project (`views.rs`).
    View { spec: serde_json::Value },
}

fn web_detail(d: &cn_core::engine::ToolDetail) -> Option<WebDetail> {
    use cn_core::engine::ToolDetail as D;
    Some(match d {
        D::Diff { path, old, new } => WebDetail::Diff { path: path.clone(), old: old.clone(), new: new.clone() },
        D::FileRead { path, content } => WebDetail::File { path: path.clone(), content: content.clone() },
        D::Output { command, exit_code, stdout, stderr } => WebDetail::Output {
            command: command.clone(),
            exit_code: *exit_code,
            stdout: stdout.clone(),
            stderr: stderr.clone(),
        },
        D::Site { url, title } => WebDetail::Site { url: url.clone(), title: title.clone() },
        D::Image { alt, data_url } if data_url.starts_with("data:image/") => {
            WebDetail::Image { alt: alt.clone(), data_url: data_url.clone() }
        }
        D::Listing { target, content } => WebDetail::Listing { target: target.clone(), content: content.clone() },
        D::Error { message } => WebDetail::Error { message: message.clone() },
        D::Data { content } => WebDetail::Data { content: content.clone() },
        D::Chart { spec } => WebDetail::Chart { spec: spec.clone() },
        D::View { spec } => WebDetail::View { spec: spec.clone() },
        _ => return None,
    })
}

/// Replay kept per job, in serialized bytes. Token deltas are not kept: each
/// iteration's full reply follows them.
const HISTORY_MAX_BYTES: usize = 4 * 1024 * 1024;

/// A job's events: live fan-out plus a bounded replay, so a page that reloads
/// or opens the job later sees the mission so far. A project run also keeps
/// every event in a file, for after the server is gone.
struct EventLog {
    tx: broadcast::Sender<Arc<str>>,
    history: Mutex<History>,
    /// The run's folder as the server writes it; made relative in every event.
    roots: Vec<String>,
    /// Where this run's records go in the platform log (see [`diag`]).
    ctx: std::sync::OnceLock<diag::RunCtx>,
    /// When each tool started (oldest first per tool), and the last pause reason.
    watch: Mutex<Watch>,
    /// What the run is doing, for the sidebar (see [`Busy`]).
    busy: Mutex<Busy>,
}

/// How busy a run is: what it is doing now, how many steps it took, how many
/// in the last minute, and when it last did something.
#[derive(Default, Clone, serde::Serialize)]
struct Busy {
    doing: Option<String>,
    steps: usize,
    #[serde(skip)]
    recent: VecDeque<u64>,
    per_minute: usize,
    last: u64,
}

#[derive(Default)]
struct Watch {
    started: HashMap<String, VecDeque<std::time::Instant>>,
    paused: Option<String>,
}

/// A notice about the model service having trouble, not about the work.
fn model_trouble(message: &str) -> bool {
    let m = message.to_lowercase();
    ["slow to respond", "couldn't reach the server", "retrying", "rate limit", "timed out", "server error", "overloaded"]
        .iter()
        .any(|k| m.contains(k))
}

/// Which gate refused a step, from its error text: the scope, a person (or
/// the approval rules), or a pack's policy. `None` for an ordinary failure.
fn refusal_area(message: &str) -> Option<&'static str> {
    let m = message.to_lowercase();
    if m.contains("outside the engagement scope") || m.contains("scope is passive-only") || m.contains("outside the scope") {
        Some("scope")
    } else if m.contains("denied") || m.contains("not approved") || m.contains("declined") || m.contains("needs approval") {
        Some("approval")
    } else if m.contains("this engagement") || m.contains("is refused") || m.contains("not allowed") || m.contains("refused") {
        Some("policy")
    } else {
        None
    }
}

#[derive(Default)]
struct History {
    events: VecDeque<Arc<str>>,
    bytes: usize,
    file: Option<std::fs::File>,
}

impl EventLog {
    /// A log with no run folder, for tests: real runs use [`EventLog::persisted`]
    /// or [`EventLog::for_workdir`].
    #[cfg(test)]
    fn new() -> Arc<Self> {
        Self::with_file(None, Vec::new())
    }

    /// A log whose events never name the server's own path to `workdir`.
    fn for_workdir(workdir: &std::path::Path) -> Arc<Self> {
        Self::with_file(None, paths::roots_of(workdir))
    }

    fn persisted(path: &std::path::Path, workdir: &std::path::Path) -> Arc<Self> {
        let file = path
            .parent()
            .map(std::fs::create_dir_all)
            .and_then(|_| std::fs::OpenOptions::new().create(true).append(true).open(path).ok());
        if file.is_none() {
            log::warn!("[cn_web] cannot keep events at {}", path.display());
        }
        Self::with_file(file, paths::roots_of(workdir))
    }

    fn with_file(file: Option<std::fs::File>, roots: Vec<String>) -> Arc<Self> {
        let (tx, _) = broadcast::channel(1024);
        Arc::new(Self {
            tx,
            history: Mutex::new(History { file, ..History::default() }),
            roots,
            ctx: std::sync::OnceLock::new(),
            watch: Mutex::new(Watch::default()),
            busy: Mutex::new(Busy::default()),
        })
    }

    /// From now on, what this run does is also kept in the platform log.
    fn set_ctx(&self, ctx: diag::RunCtx) {
        let _ = self.ctx.set(ctx);
    }

    /// Why the run last paused, if it did.
    fn pause_reason(&self) -> Option<String> {
        self.watch.lock().unwrap().paused.clone()
    }

    /// The platform log's view of one event: failures, refusals, model trouble,
    /// approvals and errors in full; successful steps briefly; streaming text not at all.
    fn observe(&self, ev: &ScanEvent) {
        if let ScanEvent::ToolStarted { name, target, label } = ev {
            let now = projects::now();
            let mut b = self.busy.lock().unwrap();
            b.steps += 1;
            b.last = now;
            b.recent.push_back(now);
            while b.recent.front().is_some_and(|t| now.saturating_sub(*t) > 60) {
                b.recent.pop_front();
            }
            b.per_minute = b.recent.len();
            // The step's own label ("Reading app.js"), else the tool and its target.
            let what = label.clone().filter(|l| !l.trim().is_empty()).unwrap_or_else(|| match target.as_deref().map(str::trim) {
                Some(t) if !t.is_empty() && t != "." => format!("{name} {t}"),
                _ => name.clone(),
            });
            b.doing = Some(what.chars().take(80).collect());
        }
        use diag::{Level, Record};
        let Some(ctx) = self.ctx.get() else { return };
        let rec = |level, area: &str, event: &str| Record::new(level, area, event).ctx(ctx);
        let out = match ev {
            ScanEvent::ToolStarted { name, .. } => {
                self.watch.lock().unwrap().started.entry(name.clone()).or_default().push_back(std::time::Instant::now());
                None
            }
            ScanEvent::ToolResult { name, ok, detail, .. } => {
                let ms = self
                    .watch
                    .lock()
                    .unwrap()
                    .started
                    .get_mut(name)
                    .and_then(VecDeque::pop_front)
                    .map(|t| t.elapsed().as_millis() as u64);
                let data = serde_json::json!({ "tool": name });
                let r = if *ok {
                    rec(Level::Info, "tool", "ok").data(data)
                } else {
                    let message = match detail {
                        Some(WebDetail::Error { message }) => message.clone(),
                        Some(WebDetail::Output { stderr, exit_code, .. }) => {
                            format!("exit {}: {}", exit_code.map_or("?".into(), |c| c.to_string()), stderr.lines().last().unwrap_or(""))
                        }
                        _ => "failed".into(),
                    };
                    match refusal_area(&message) {
                        Some(area) => rec(Level::Warn, area, "refused").msg(message).data(data),
                        None => rec(Level::Warn, "tool", "failed").msg(message).data(data),
                    }
                };
                Some(match ms {
                    Some(ms) => r.ms(ms),
                    None => r,
                })
            }
            ScanEvent::Notice { message } => {
                if message.starts_with("Working\u{2026}") || message.starts_with("Working on the next step") {
                    None
                } else if model_trouble(message) {
                    Some(rec(Level::Warn, "model", "slow").msg(message.clone()))
                } else if let Some(why) = message.strip_prefix("Paused: ") {
                    self.watch.lock().unwrap().paused = Some(why.to_string());
                    Some(rec(Level::Warn, "run", "paused").msg(why.to_string()))
                } else {
                    None
                }
            }
            ScanEvent::Diagnosis { cause, action, .. } => {
                Some(rec(Level::Warn, "run", "recovering").msg(cause.clone()).data(serde_json::json!({ "next": action })))
            }
            ScanEvent::Approval { kind, tool, summary, .. } => {
                Some(rec(Level::Info, "approval", "asked").msg(summary.clone()).data(serde_json::json!({ "kind": kind, "tool": tool })))
            }
            ScanEvent::Answered { outcome, .. } => {
                let level = if matches!(outcome.as_str(), "deny" | "timeout") { Level::Warn } else { Level::Info };
                Some(rec(level, "approval", "answered").msg(outcome.clone()))
            }
            ScanEvent::Phase { name } => Some(rec(Level::Info, "run", "phase").msg(name.clone())),
            ScanEvent::Error { message } => Some(rec(Level::Error, "run", "error").msg(message.clone())),
            _ => None,
        };
        if let Some(r) = out {
            diag::record(r);
        }
    }

    /// What the run did lately, a line each (steps, goals, notices), for
    /// answering a question about it.
    fn recent_lines(&self, max: usize) -> Vec<String> {
        let events: Vec<Arc<str>> = self.history.lock().unwrap().events.iter().rev().take(400).cloned().collect();
        let mut out = Vec::new();
        for raw in events {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else { continue };
            let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
            let line = match v.get("type").and_then(|t| t.as_str()).unwrap_or_default() {
                "tool_started" => {
                    let label = s("label");
                    if label.trim().is_empty() { format!("step: {} {}", s("name"), s("target")) } else { format!("step: {label}") }
                }
                "tool_result" if v.get("ok") == Some(&serde_json::Value::Bool(false)) => format!("step failed: {}", s("name")),
                "goal" => format!("goal: {}", s("title")),
                "task_finished" => format!("task {} {}", s("id"), if v.get("ok") == Some(&serde_json::Value::Bool(true)) { "done" } else { "failed" }),
                "diagnosis" => format!("problem: {} -> {}", s("cause"), s("action")),
                "notice" => format!("notice: {}", s("message")),
                "user_note" => format!("the person's note: {}", s("text")),
                "answer" => format!("the agent's answer: {}", s("text")),
                _ => continue,
            };
            out.push(line.chars().take(200).collect());
            if out.len() >= max {
                break;
            }
        }
        out.reverse();
        out
    }

    /// The last messages the person sent while the run worked, with the
    /// replies, oldest first.
    fn recent_asides(&self, max: usize) -> Vec<(String, String)> {
        let events: Vec<Arc<str>> = self.history.lock().unwrap().events.iter().cloned().collect();
        let mut out: Vec<(String, String)> = events
            .iter()
            .rev()
            .filter(|raw| raw.contains("\"aside\""))
            .filter_map(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
            .filter(|v| v["type"] == "aside")
            .filter_map(|v| Some((v["question"].as_str()?.to_string(), v["answer"].as_str()?.to_string())))
            .take(max)
            .collect();
        out.reverse();
        out
    }

    fn send(&self, ev: ScanEvent) {
        self.observe(&ev);
        let json = if self.roots.is_empty() {
            serde_json::to_string(&ev)
        } else {
            serde_json::to_value(&ev).and_then(|mut v| {
                paths::relativize_value(&mut v, &self.roots);
                serde_json::to_string(&v)
            })
        };
        let Ok(json) = json else { return };
        let json: Arc<str> = json.into();
        // Held across the send so a subscriber sees each event exactly once:
        // in its snapshot or on its receiver, never both or neither.
        let mut history = self.history.lock().unwrap();
        if !matches!(ev, ScanEvent::Delta { .. }) {
            if let Some(file) = history.file.as_mut() {
                use std::io::Write;
                let _ = writeln!(file, "{json}");
            }
            history.bytes += json.len();
            history.events.push_back(json.clone());
            while history.bytes > HISTORY_MAX_BYTES {
                match history.events.pop_front() {
                    Some(old) => history.bytes -= old.len(),
                    None => break,
                }
            }
        }
        let _ = self.tx.send(json);
    }

    fn subscribe(&self) -> (Vec<Arc<str>>, broadcast::Receiver<Arc<str>>) {
        let history = self.history.lock().unwrap();
        (history.events.iter().cloned().collect(), self.tx.subscribe())
    }
}

#[derive(Clone, Debug)]
enum ScanStatus {
    Pending,
    Running,
    Done,
    Failed,
}

impl ScanStatus {
    fn as_str(&self) -> &'static str {
        match self {
            ScanStatus::Pending => "pending",
            ScanStatus::Running => "running",
            ScanStatus::Done => "done",
            ScanStatus::Failed => "failed",
        }
    }
}

struct ScanState {
    workdir: PathBuf,
    log: Arc<EventLog>,
    status: ScanStatus,
    target: String,
    /// The run's scope, as the person wrote it (checked before opening a link
    /// in the run's browser for them).
    scope: String,
    mode: &'static str,
    /// Unix seconds.
    created: u64,
    /// The project folder a session run works in.
    project_dir: Option<PathBuf>,
    /// The session it is a turn of.
    session: Option<String>,
    /// Owner. `Uuid::nil()` only in local/dev mode (no database).
    user_id: uuid::Uuid,
    /// Profile name used for this job (for findings/report file name lookup).
    profile_name: String,
    /// Domain labels the classifier returned (kept for future DB persistence).
    #[allow(dead_code)]
    domains: Vec<String>,
    /// Set to `true` to request a graceful stop of the running mission.
    cancel: Arc<AtomicBool>,
    /// The person's sign-in the run uses, so an update can resume it as them.
    plan: Option<plan::PlanAuth>,
    /// The run's open approval cards and questions.
    approvals: Arc<approvals::Broker>,
    /// A read-only window on the run's sandbox browser, once the run has one.
    browser_view: BrowserViewSlot,
    /// The newest frame the page was shown, kept when the run ends.
    last_frame: LastFrame,
    /// The person's notes while it runs (`POST …/runs/:run/notes`).
    notes: Arc<cn_core::mission::MissionNotes>,
    /// What answers a question about the run while it works: its model and
    /// where its mission state is. Set once the run starts its mission.
    side: SideSlot,
    /// The run's model use (calls, tokens, failovers), live.
    meter: Arc<cn_core::providers::failover::Meter>,
}

/// A running run's model client and mission state file, for side questions.
pub(crate) type SideSlot = Arc<Mutex<Option<(Arc<dyn cn_core::tools::Completer>, PathBuf)>>>;

type BrowserViewSlot = Arc<Mutex<Option<cn_core::sandbox::browser::BrowserView>>>;

/// A browser frame the page was shown: the page's address and the JPEG, base64.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct SavedFrame {
    pub url: Option<String>,
    #[serde(skip)]
    pub jpeg: String,
}
type LastFrame = Arc<Mutex<Option<SavedFrame>>>;

/// Where a project run keeps its browser traffic (HAR 1.2), next to its event log.
pub(crate) fn traffic_file(run_log: &std::path::Path) -> PathBuf {
    run_log.with_extension("har")
}

/// Where a project run keeps its model use, next to its event log.
pub(crate) fn usage_file(run_log: &std::path::Path) -> PathBuf {
    run_log.with_extension("usage.json")
}

/// Where a project run keeps its last browser frame, next to its event log.
pub(crate) fn frame_files(run_log: &std::path::Path) -> (PathBuf, PathBuf) {
    (run_log.with_extension("frame.jpg"), run_log.with_extension("frame.json"))
}

/// Keep a run's last browser frame beside its log, so a finished run still shows its page.
fn save_last_frame(run_log: &std::path::Path, frame: &SavedFrame) {
    use base64::Engine as _;
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&frame.jpeg) else { return };
    let (jpg, meta) = frame_files(run_log);
    if std::fs::write(&jpg, bytes).is_ok() {
        let _ = std::fs::write(&meta, serde_json::to_vec(frame).unwrap_or_default());
    }
}

type Store = Arc<Mutex<HashMap<String, ScanState>>>;

// ---------------------------------------------------------------------------
// Request / response types
// ---------------------------------------------------------------------------

/// Start a new security job.
#[derive(Deserialize, Default)]
struct TokenQuery {
    token: Option<String>,
}

#[derive(Deserialize)]
struct StartJobReq {
    target: String,
    scope: String,
    /// High-level goal / instructions. Replaces `instructions` from the old API.
    goal: Option<String>,
    /// Set by the server only: what the person typed, alone (`goal` may hold more).
    #[serde(skip)]
    message: Option<String>,
    /// Explicit profile override. If absent the classifier picks one.
    profile: Option<String>,
    model: Option<String>,
    time_limit_secs: Option<u64>,
    /// Security mode: "offensive" (default), "defensive", or "research".
    mode: Option<String>,
    /// What waits for a person: "plan", "ask", "manual-edit" or "auto" (default).
    #[serde(default)]
    run_mode: Option<String>,
    /// Set by the server only (a session's Resume): carry on this run's mission.
    #[serde(skip)]
    resume_of: Option<String>,
    /// Models to fall back on, in order, when `model` fails (none given: the
    /// server's `[models] fallbacks`; an empty list: none).
    #[serde(default)]
    fallbacks: Option<Vec<String>>,
}

/// Backwards-compat alias — the old `/v1/scans` body shape.
#[derive(Deserialize)]
struct StartScanReq {
    target: String,
    scope: String,
    instructions: Option<String>,
    model: Option<String>,
    time_limit_secs: Option<u64>,
}

impl From<StartScanReq> for StartJobReq {
    fn from(r: StartScanReq) -> Self {
        Self {
            target: r.target,
            scope: r.scope,
            goal: r.instructions,
            message: None,
            profile: None,
            model: r.model,
            time_limit_secs: r.time_limit_secs,
            mode: None,
            run_mode: None,
            resume_of: None,
            fallbacks: None,
        }
    }
}

#[derive(Serialize)]
struct StartJobResp {
    /// Canonical job id.
    job_id: String,
    /// Same value — kept for backwards compat.
    scan_id: String,
    stream_url: String,
    findings_url: String,
    /// Profile that was selected for this job.
    profile: String,
    /// Mode the job runs in: the request's, or the one read from its words.
    mode: &'static str,
    /// Domain labels the classifier returned.
    domains: Vec<String>,
}

#[derive(Deserialize, Default)]
struct FileQuery {
    token: Option<String>,
    path: Option<String>,
}

#[derive(Serialize)]
struct JobSummary {
    id: String,
    target: String,
    mode: &'static str,
    profile: String,
    status: &'static str,
    created: u64,
}

#[derive(Serialize)]
struct JobsResp {
    jobs: Vec<JobSummary>,
}

pub(crate) const SECURITY: &str = "security";

fn security_mode(labels: &[classifier::DomainLabel]) -> &'static str {
    use classifier::DomainLabel;
    let code = labels.iter().any(|l| matches!(l, DomainLabel::Codebase));
    let other = labels.iter().any(|l| matches!(l, DomainLabel::Web | DomainLabel::Network | DomainLabel::Binary));
    if code && !other { Mode::Defensive.as_str() } else { Mode::Offensive.as_str() }
}

fn resolve_mode(mode: Option<&str>, request: &str, labels: &[classifier::DomainLabel]) -> Result<&'static str, String> {
    match mode.map(str::trim).filter(|m| !m.is_empty()) {
        None => Ok(Mode::infer(request).as_str()),
        Some(SECURITY) => Ok(security_mode(labels)),
        Some(m) => Mode::parse(m)
            .map(Mode::as_str)
            .ok_or_else(|| format!("unknown mode {m:?}: use security or research")),
    }
}

/// What a web run asks a person about.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Approvals {
    mode: RunMode,
    autonomous: bool,
    /// Works on its own, but edits to critical parts ask first.
    critical_edits: bool,
}

impl Approvals {
    const AUTONOMOUS: Approvals = Approvals { mode: RunMode::Auto, autonomous: true, critical_edits: false };

    fn name(self) -> &'static str {
        if self.critical_edits { "critical-edits" } else if self.autonomous { "autonomous" } else { self.mode.as_str() }
    }
}

fn resolve_run_mode(run_mode: Option<&str>) -> Result<Approvals, String> {
    match run_mode.map(str::trim).filter(|m| !m.is_empty()) {
        None | Some("autonomous") => Ok(Approvals::AUTONOMOUS),
        Some("critical-edits") => Ok(Approvals { critical_edits: true, ..Approvals::AUTONOMOUS }),
        Some(m) => match RunMode::parse(m) {
            Some(RunMode::Bypass) => Err("bypass is not available here: a person approves destructive steps".into()),
            Some(mode) => Ok(Approvals { mode, autonomous: false, critical_edits: false }),
            None => Err(format!("unknown run mode {m:?}: use autonomous, critical-edits, auto, ask, manual-edit or plan")),
        },
    }
}

#[derive(Serialize)]
struct ModeInfo {
    id: &'static str,
    title: &'static str,
    summary: &'static str,
}

async fn list_modes() -> Json<serde_json::Value> {
    // Offensive and defensive are one choice for people: the target picks the method.
    let modes = vec![
        ModeInfo {
            id: SECURITY,
            title: "Security testing",
            summary: "Finds what an attacker could use and how to fix it: sites and networks are tested, source code is audited, binaries are taken apart.",
        },
        ModeInfo { id: Mode::Research.as_str(), title: Mode::Research.title(), summary: Mode::Research.summary() },
    ];
    Json(serde_json::json!({ "modes": modes }))
}

#[derive(Serialize)]
struct FindingsResp {
    scan_id: String,
    findings: Vec<serde_json::Value>,
}

#[derive(Serialize)]
struct ProfileInfo {
    name: String,
    display_name: String,
    domains: Vec<String>,
}

#[derive(Serialize)]
struct ProfilesResp {
    profiles: Vec<ProfileInfo>,
}

#[derive(Serialize, Debug)]
struct ErrorResp {
    error: String,
}

fn err(code: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<ErrorResp>) {
    (code, Json(ErrorResp { error: msg.into() }))
}

// ---------------------------------------------------------------------------
// App state
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct App {
    cfg: Arc<Config>,
    store: Store,
    client: Arc<ChatCompletionsClient>,
    registry: Arc<ProfileRegistry>,
    /// None when DATABASE_URL is not set (dev mode — auth bypassed).
    pool: Option<Arc<sqlx::PgPool>>,
    sandbox: DockerSandbox,
    /// Local `cnsecurity serve`: a persistent sandbox per project, one job at a time.
    local: bool,
    user_sandbox: Option<local_sandboxes::LocalSandboxes>,
    /// Unix seconds of the last run start or end: the local sandbox's idle clock.
    sandbox_active: Arc<std::sync::atomic::AtomicU64>,
    /// Saved logins (`accounts`); `None` when there is no key for them.
    vault: Option<Arc<accounts::Vault>>,
    /// People's own model-provider keys; `None` when there is no master key.
    keys: Option<Arc<model_keys::Keys>>,
    /// Bug bounty programs to start projects from.
    programs: Arc<programs_api::Catalog>,
    /// Signing in with a CyberNeurova account; `None` until configured.
    signin: Option<Arc<signin::SignIn>>,
    /// Plans and the payment service's webhooks; servers only.
    #[cfg(feature = "cloud")]
    billing: Option<Arc<billing::Billing>>,
    /// The payment service, for selling target slots; servers only.
    #[cfg(feature = "cloud")]
    gateway: Option<Arc<slot_billing::Gateway>>,
    /// This computer's id for the phone relay (local app).
    device: String,
    /// CyberNeurova's approvals for protected sites.
    site_approvals: Arc<protected_api::Approvals>,
    /// The sandbox isolation self-test's result (a server, at startup).
    selftest: Arc<Mutex<Option<selftest::Report>>>,
    /// An update in progress: runs paused, new ones refused, a notice shown.
    maintenance: Arc<maintenance::Maintenance>,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// The single-file page, served when there is no `ui/dist` build.
const INDEX_HTML: &str = include_str!("index.html");

/// L1 shared capabilities made available to every mission step.
/// The L2 findings tools are injected by `SecurityProfile::extra_tools` via the
/// harness's `StepPolicy`; they are not added here to avoid duplicates.
fn agent_base_tools() -> Vec<Arc<dyn cn_core::tools::Tool>> {
    // Recon results are kept as the project's assets as they come in.
    cn_security::assets::recording(cn_capabilities::tools())
}

/// Authenticate a read/stream request. SSE clients may pass `?token=` because
/// `EventSource` cannot set an Authorization header.
/// Sign-in settings from `[signin]`. A server signs in only when a client id
/// is set; the local app uses CN Security's public desktop client unless
/// `client_id = ""` turns sign-in off. The local app makes its loopback
/// redirect from the port it listens on.
fn signin_config(cfg: &Config, local: bool) -> Option<signin::SignInConfig> {
    let client_id = signin_client_id(cfg.signin.client_id.as_deref(), local)?;
    let redirect = match (&cfg.signin.redirect, local) {
        (Some(r), _) if !r.trim().is_empty() => r.trim().to_string(),
        (_, true) => format!("http://127.0.0.1:{}/callback", cfg.bind.port()),
        (_, false) => {
            log::error!("[signin] [signin] redirect is required on a server; sign-in stays off");
            return None;
        }
    };
    let c = signin::SignInConfig {
        base: cfg.signin.base.clone().unwrap_or_else(|| "https://chat.cyberneurova.ai".into()).trim_end_matches('/').to_string(),
        client_id,
        // The local app is a public client: it never holds a secret.
        client_secret: if local { None } else { cfg.signin_secret.clone() },
        redirect,
        scopes: cfg.signin.scopes.clone().unwrap_or_else(|| "profile email subscription".into()),
        cloud: cfg.signin.cloud.clone().unwrap_or_else(|| "https://cnsecurity.cyberneurova.ai".into()).trim_end_matches('/').to_string(),
    };
    log::info!("[signin] on: {c:?}");
    Some(c)
}

/// The client to sign in with: the one set, none when set empty, else the
/// public desktop client for the local app and none for a server.
fn signin_client_id(set: Option<&str>, local: bool) -> Option<String> {
    match set.map(str::trim) {
        Some("") => None,
        Some(id) => Some(id.to_string()),
        None if local => Some(cn_security::OAUTH_CLIENT_ID.to_string()),
        None => None,
    }
}

async fn require_user(
    app: &App,
    headers: &axum::http::HeaderMap,
    token: Option<&str>,
) -> Result<auth::AuthUser, (StatusCode, Json<ErrorResp>)> {
    // A server with sign-in: the session cookie, or the account's own
    // `cnat_` access token. The local app stays single-user.
    if let (Some(s), false) = (app.signin.as_deref(), app.local) {
        if let Some(c) = signin::cookie_of(headers) {
            if let Some(a) = s.account(&c) {
                return Ok(auth::AuthUser { user_id: a.user, plan: Some(plan::PlanAuth::Session(c)), tier: a.tier, email: a.email, name: a.name });
            }
        }
        let bearer = token
            .map(str::to_string)
            .or_else(|| headers.get(axum::http::header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ").map(|t| t.trim().to_string()));
        if let Some(t) = bearer.filter(|t| t.starts_with("cnat_")) {
            return match s.bearer(&t).await {
                Some(a) => Ok(auth::AuthUser { user_id: a.user, plan: Some(plan::PlanAuth::Bearer(t.clone())), tier: a.tier, email: a.email, name: a.name }),
                None => Err(err(StatusCode::UNAUTHORIZED, "this CyberNeurova token isn't valid: sign in again")),
            };
        }
        if app.pool.is_none() {
            return Err(err(StatusCode::UNAUTHORIZED, "sign in with your CyberNeurova account"));
        }
    }
    let user = auth::extract_with_token(headers, &app.pool, token)
        .await
        .map_err(|(s, j)| {
            (
                s,
                Json(ErrorResp {
                    error: j["error"].as_str().unwrap_or("auth failed").into(),
                }),
            )
        })?;
    Ok(auth::AuthUser { plan: user.plan.or_else(|| local_plan(app)), ..user })
}

/// The local app's runs may use the CyberNeurova plan of whoever is signed in on
/// this computer. Still the same single local person: only the models differ.
fn local_plan(app: &App) -> Option<plan::PlanAuth> {
    let s = app.signin.as_deref().filter(|_| app.local)?;
    let signed_in = s.newest_account().is_some() || cloud_account::account(&cloud_account::terminal_config()).is_some();
    signed_in.then_some(plan::PlanAuth::Local)
}

/// A job is visible only to its owner. Return 404 (not 403) so job existence
/// does not leak across tenants.
fn visible_to(app: &App, user: &auth::AuthUser, owner: uuid::Uuid) -> bool {
    owns(app.local, user.user_id, owner)
}

/// Whether `user` may see a run `owner` started: their own, or anything on the
/// local single-person app. A server never shows one person's run to another,
/// with or without a database (it used to whenever there was none).
fn owns(local: bool, user: uuid::Uuid, owner: uuid::Uuid) -> bool {
    local || user == owner
}

async fn health(State(app): State<App>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "profiles": app.registry.names().len()
    }))
}

/// List available domain profiles.
async fn list_profiles(State(app): State<App>) -> Json<ProfilesResp> {
    let profiles = app
        .registry
        .names()
        .into_iter()
        .filter_map(|name| app.registry.get(&name))
        .map(|p| ProfileInfo {
            name: p.name.clone(),
            display_name: p.display_name.clone(),
            domains: p.domains.clone(),
        })
        .collect();
    Json(ProfilesResp { profiles })
}

/// A job's time limit: the request's own, within what this server allows.
/// Unchecked, a caller could ask for any length of run, or for zero.
fn job_time_limit(requested: Option<u64>, max: u64) -> Result<u64, String> {
    match requested {
        None => Ok(max),
        Some(secs) if (60..=max).contains(&secs) => Ok(secs),
        Some(secs) => Err(format!("time_limit_secs must be 60..={max} (got {secs})")),
    }
}

/// Whether a request may choose `model`. A server runs every job on its own
/// service key, so a caller may only pick a model the operator declared: the
/// configured worker and planner models, a `[models.windows]` entry, or the
/// profile's overrides. The local single-user host runs on the user's own key
/// and takes any model.
fn model_offered(local: bool, cfg: &Config, profile: &DomainProfile, model: &str) -> bool {
    if local {
        return true;
    }
    model == cfg.model
        || model == cfg.plan_model
        || cfg.model_windows.contains_key(model)
        || profile.worker_model_override.as_deref() == Some(model)
        || profile.planner_model_override.as_deref() == Some(model)
}

/// A model client for `model` (the engine's name for it): on the person's
/// own provider account when there is one, else the server's gateway key.
fn model_client(
    client: &Arc<ChatCompletionsClient>,
    provider: &Option<cn_core::providers::ProviderConfig>,
    model: &str,
    api_key: &str,
    plan: Option<&plan::PlanSource>,
) -> Result<Arc<dyn cn_core::tools::Completer>, String> {
    match (provider, plan) {
        (Some(cfg), _) => cn_core::providers::completer_for_key(cfg, model).map_err(|e| e.to_string()),
        (None, Some(p)) if api_key.is_empty() => Ok(Arc::new(plan::PlanCompleter::new(p.clone(), model))),
        (None, _) => Ok(Arc::new(ApiKeyCompleter::new(client.clone(), model.to_string(), api_key.to_string()))),
    }
}

/// A model client for a short call outside any run (a question about a file):
/// the person's default model, on their own key, their plan or the server's,
/// as a run would get it.
pub(crate) async fn quick_completer(
    app: &App,
    user: &auth::AuthUser,
    profile: Option<&str>,
) -> Result<Arc<dyn cn_core::tools::Completer>, (StatusCode, Json<ErrorResp>)> {
    let p = profile
        .and_then(|n| app.registry.get(n))
        .or_else(|| app.registry.default_for_domains(&[]))
        .ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "no profiles loaded"))?;
    let (model, provider) = resolve_model(app, user, p, None).await?;
    let plan_source = if app.cfg.api_key.is_empty() {
        match (user.plan.clone(), app.signin.clone()) {
            (Some(a), Some(s)) => plan::PlanSource::new(s, a).ok(),
            _ => None,
        }
    } else {
        None
    };
    model_client(&app.client, &provider, &model, &app.cfg.api_key, plan_source.as_ref()).map_err(|e| err(StatusCode::BAD_GATEWAY, e))
}

pub(crate) fn shown_model(names: &BTreeMap<String, String>, key: &str) -> String {
    let id = match cn_core::providers::split_model_key(key) {
        Some((spec, m)) if spec.id == cn_core::providers::CYBERNEUROVA => m,
        Some(_) => return key.to_string(),
        None => key,
    };
    names.get(id).cloned().unwrap_or_else(|| "a CyberNeurova model".to_string())
}

/// At most this many models to fall back on.
const MAX_FALLBACKS: usize = 3;

/// The model a run uses for `requested` (or the profile's, or the server's),
/// as the engine names it, and the person's own provider account when it
/// runs on one. A provider model (`provider:model`) runs on the person's own
/// key (or their company's); a CyberNeurova model on their own CyberNeurova
/// key when they added one, else on the server's.
async fn resolve_model(
    app: &App,
    user: &auth::AuthUser,
    profile: &DomainProfile,
    requested: Option<&str>,
) -> Result<(String, Option<cn_core::providers::ProviderConfig>), (StatusCode, Json<ErrorResp>)> {
    match requested {
        Some(model) if cn_core::providers::split_model_key(model).is_some() => {
            let keys = app.keys.as_deref().ok_or_else(|| {
                err(StatusCode::SERVICE_UNAVAILABLE, "own model keys are off on this server: it needs CN_KEYS_KEY")
            })?;
            let who = keys_api::who(app, user).await;
            let cfg = keys
                .resolve(&who, model, None)
                .await
                .map_err(|e| err(StatusCode::from_u16(e.0).unwrap_or(StatusCode::BAD_REQUEST), e.1))?;
            return Ok((model.to_string(), Some(cfg)));
        }
        _ => {}
    }
    // The models the person's own plan offers (signed in, no service key).
    let plan = funding::plan_models(app, user).await;
    let on_plan = |m: &str| plan.as_ref().is_some_and(|p| p.models.iter().any(|x| x.id == m));
    if let Some(model) = requested {
        if !on_plan(model) && !model_offered(app.local, &app.cfg, profile, model) {
            return Err(err(StatusCode::BAD_REQUEST, format!("model {model:?} is not offered by this server")));
        }
    }
    let id = requested.map(str::to_string).unwrap_or_else(|| {
        profile.worker_model_override.clone().unwrap_or_else(|| match &plan {
            // The server's default when the plan has it, else the plan's own.
            Some(p) if !on_plan(&app.cfg.model) => p.default.clone().unwrap_or_else(|| app.cfg.model.clone()),
            _ => app.cfg.model.clone(),
        })
    });
    let key = cn_core::providers::model_key(cn_core::providers::CYBERNEUROVA, &id);
    let own = match app.keys.as_deref() {
        Some(keys) => keys.resolve(&keys_api::who(app, user).await, &key, None).await.ok(),
        None => None,
    };
    match own {
        Some(cfg) => Ok((key, Some(cfg))),
        // No service key: the person's own CyberNeurova plan (plan.rs).
        None if app.cfg.api_key.is_empty() && user.plan.is_some() && app.signin.is_some() => Ok((id, None)),
        None if app.cfg.api_key.is_empty() => Err(err(
            StatusCode::BAD_REQUEST,
            "add your CyberNeurova API key in Settings → Models & keys to run CyberNeurova models",
        )),
        None => Ok((id, None)),
    }
}

/// Where a session run works: a project folder, and the session it is a turn of.
struct ProjectRun {
    dir: PathBuf,
    /// The folder as its sandbox sees it (`/workspace`: only the project is mounted).
    container_dir: String,
    session: String,
    request: String,
}

struct Launched {
    job_id: String,
    profile: String,
    mode: &'static str,
    run_mode: &'static str,
    domains: Vec<String>,
    /// The run's own model, for small side calls (naming the session).
    small: Option<Arc<dyn cn_core::tools::Completer>>,
}

/// Starts each command in the project folder. The local user sandbox mounts
/// the whole workspace at `/workspace` and runs commands from there.
struct ProjectShell {
    inner: Arc<dyn cn_core::sandbox::docker::ContainerShell>,
    dir: String,
}

#[async_trait::async_trait]
impl cn_core::sandbox::docker::ContainerShell for ProjectShell {
    async fn exec_in_container(
        &self,
        cmd: &str,
        timeout: Duration,
    ) -> anyhow::Result<cn_core::sandbox::docker::ContainerOutput> {
        let dir = format!("'{}'", self.dir.replace('\'', r"'\''"));
        self.inner.exec_in_container(&format!("cd {dir} || exit 1\n{cmd}"), timeout).await
    }

    fn label(&self) -> String {
        self.inner.label()
    }

    fn mount(&self) -> Option<(PathBuf, String)> {
        self.inner.mount()
    }

    fn docker_name(&self) -> Option<String> {
        self.inner.docker_name()
    }

    fn traffic(&self) -> Option<Arc<cn_core::browser_net::NetLog>> {
        self.inner.traffic()
    }

    fn unrecorded(&self) -> Option<Arc<dyn cn_core::sandbox::docker::ContainerShell>> {
        self.inner.unrecorded()
    }
}

/// The local app's sandbox runs only while someone works: stopped (not removed,
/// so installed tools and the home volume stay) once no run has started or
/// ended for `idle_secs`. The next run's `ensure` starts it again in about a
/// second.
async fn stop_idle_sandbox(sandboxes: local_sandboxes::LocalSandboxes, store: Store, active: Arc<std::sync::atomic::AtomicU64>, idle_secs: u64) {
    let tick = Duration::from_secs(idle_secs.clamp(30, 60));
    loop {
        tokio::time::sleep(tick).await;
        let busy = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|s| matches!(s.status, ScanStatus::Pending | ScanStatus::Running));
        let quiet_for = projects::now().saturating_sub(active.load(std::sync::atomic::Ordering::Relaxed));
        if busy || quiet_for < idle_secs {
            continue;
        }
        for user in sandboxes.all() {
            if user.stop().await {
                log::info!("[cn_web] stopped the idle sandbox {} after {quiet_for}s without a run", user.label());
            }
        }
    }
}

/// Server: besides the sweep at startup, every few minutes remove job
/// containers whose run is no longer pending or running (a removal that failed
/// when the run ended), and any a dead process of this app left.
async fn sweep_job_containers(sandbox: DockerSandbox, store: Store) {
    loop {
        tokio::time::sleep(Duration::from_secs(600)).await;
        let orphans = sandbox.sweep_orphans().await;
        if orphans > 0 {
            log::info!("[cn_web] removed {orphans} stale sandbox container(s)");
        }
        for (name, mission) in sandbox.own_containers().await {
            let active = store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&mission)
                .is_some_and(|s| matches!(s.status, ScanStatus::Pending | ScanStatus::Running));
            if !active {
                log::warn!("[cn_web] removing {name}: its run {mission} is over");
                sandbox.kill(&mission).await;
            }
        }
    }
}

/// Record how a session's turn ended, and keep the report it wrote.
fn finish_turn(project: Option<&ProjectRun>, run: &str, status: &str, started: u64) {
    let Some(p) = project else { return };
    projects::update(&p.dir, &p.session, |s| {
        if let Some(turn) = s.turns.iter_mut().find(|t| t.run == run) {
            turn.status = status.into();
        }
    });
    projects::keep_report(&p.dir, run, started);
}

/// Start one mission run: a bare job (`project: None`) or a turn of a project session.
async fn launch_run(
    app: &App,
    user: &auth::AuthUser,
    req: StartJobReq,
    project: Option<ProjectRun>,
) -> Result<Launched, (StatusCode, Json<ErrorResp>)> {
    // No new runs while the server is being updated.
    if let Some(f) = updater::refusal() {
        return Err(f);
    }
    if let Some(f) = maintenance::refusal(app) {
        return Err(f);
    }
    if !app.local {
        let report = app.selftest.lock().unwrap().clone();
        selftest::gate(report.as_ref()).map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, e))?;
    }
    if let Some(f) = org::access_refusal(app, user).await {
        return Err(f);
    }
    // A target that isn't a slot yet takes a free one (the person needn't visit Targets first).
    slots::claim_for_run(app, user, &req.target).await?;
    auth::check_scope(&app.pool, user, &req.target)
        .await
        .map_err(|(s, j)| (s, Json(ErrorResp { error: j["error"].as_str().unwrap_or("forbidden").into() })))?;
    // Hospitals, schools and government sites: never without CyberNeurova's
    // approval. Every host in the target and the scope, by name (code).
    let site_approvals = app.site_approvals.for_owners(&protected_api::owners_of(app, user).await);
    if let Err(p) = protected_api::check_run(&req.target, &req.scope, &site_approvals) {
        diag::record(diag::Record::new(diag::Level::Warn, "protected", "refused").user(Some(user.user_id.to_string())).msg(p.refusal()));
        return Err(err(StatusCode::FORBIDDEN, p.refusal()));
    }
    // A server that sells plans runs sessions on an active one.
    #[cfg(feature = "cloud")]
    if let Some(b) = app.billing.as_deref() {
        if let Some(why) = b.refusal(user.user_id).await {
            return Err(err(StatusCode::PAYMENT_REQUIRED, why));
        }
    }

    // Classify target → pick profile.
    let labels = classifier::classify(&req.target, &req.scope);
    let profile: &DomainProfile = if let Some(ref name) = req.profile {
        app.registry
            .get(name)
            .ok_or_else(|| err(StatusCode::BAD_REQUEST, format!("unknown profile: {name}")))?
    } else {
        app.registry
            .default_for_domains(&labels)
            .ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "no profiles loaded"))?
    };

    let domains: Vec<String> = labels.iter().map(|l| l.as_str().to_string()).collect();
    let profile_name = profile.name.clone();

    // The caller's limits, held to what this server allows.
    let max_secs = job_time_limit(req.time_limit_secs, app.cfg.max_scan_secs)
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    let mode = resolve_mode(req.mode.as_deref(), req.goal.as_deref().unwrap_or(""), &labels)
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    let run_mode = resolve_run_mode(req.run_mode.as_deref()).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    let (model, provider) = resolve_model(app, user, profile, req.model.as_deref()).await?;
    // Models to fall back on when this one fails: the request's, else the
    // server's. One that doesn't resolve for this person is left out.
    let mut fallbacks: Vec<(String, Option<cn_core::providers::ProviderConfig>)> = Vec::new();
    let wanted = req.fallbacks.clone().unwrap_or_else(|| app.cfg.model_fallbacks.clone());
    for key in wanted.iter().map(|k| k.trim()).filter(|k| !k.is_empty()).take(MAX_FALLBACKS) {
        if key == model || fallbacks.iter().any(|(m, _)| m == key) {
            continue;
        }
        match resolve_model(app, user, profile, Some(key)).await {
            Ok(f) if f.0 != model => fallbacks.push(f),
            Ok(_) => {}
            Err((_, e)) => log::info!("[cn_web] backup model {key} left out: {}", e.error),
        }
    }

    let job_id = uuid::Uuid::new_v4().to_string();
    // A session run works in its project. Otherwise — server: one workspace
    // per job under the server's own state folder; local: the user's workspace.
    let job_dir = || app.cfg.state_dir.join("jobs").join(&job_id);
    let workdir = match &project {
        Some(p) => p.dir.clone(),
        None if app.local => app
            .user_sandbox
            .as_ref()
            .map(|s| s.scratch().to_path_buf())
            .unwrap_or_else(job_dir),
        None => job_dir(),
    };
    std::fs::create_dir_all(&workdir)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("workdir: {e}")))?;

    let events_path = match &project {
        Some(p) => Some(
            projects::run_log(&p.dir, &job_id)
                .ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "bad run id"))?,
        ),
        None => None,
    };
    let tx = match &events_path {
        Some(path) => EventLog::persisted(path, &workdir),
        None => EventLog::for_workdir(&workdir),
    };
    let run_ctx = diag::RunCtx {
        run: job_id.clone(),
        session: project.as_ref().map(|p| p.session.clone()),
        project: project.as_ref().and_then(|p| p.dir.file_name()).map(|n| n.to_string_lossy().to_string()),
        user: Some(user.user_id.to_string()),
    };
    tx.set_ctx(run_ctx.clone());
    // Saved logins: the owner's accounts whose sign-in page this run's scope covers.
    // The person's own methods library.
    let run_methods_dir = methods_api::dir_for(app, user.user_id);
    // The project's browser sessions: kept per project for the sites this run's scope covers.
    let run_sessions = match (app.vault.clone(), project.as_ref()) {
        (Some(vault), Some(p)) => {
            let guard = cn_security::scope::ScopeGuard::new(&req.target, &req.scope);
            Some(Arc::new(browser_sessions::ProjectSessions::new(vault, user.user_id.to_string(), p.dir.clone(), move |url| {
                cn_core::tools::ToolGuard::check(&guard, "Browser", &serde_json::json!({ "action": "navigate", "url": url })).is_ok()
            })))
        }
        _ => None,
    };
    let run_logins = app.vault.clone().map(|vault| {
        let guard = cn_security::scope::ScopeGuard::new(&req.target, &req.scope);
        Arc::new(accounts::RunLogins::new(vault, user.user_id.to_string(), run_ctx.clone(), move |url| {
            cn_core::tools::ToolGuard::check(&guard, "Browser", &serde_json::json!({ "action": "navigate", "url": url })).is_ok()
        }))
    });
    let cancel = Arc::new(AtomicBool::new(false));
    let approvals = approvals::Broker::with_waits(
        tx.clone(),
        cancel.clone(),
        approvals::APPROVAL_WAIT,
        approvals::QUESTION_WAIT_UNATTENDED,
    );
    approvals.set_critical_edits(run_mode.critical_edits);
    approvals.set_mode(run_mode.mode);
    approvals.set_autonomous(run_mode.autonomous);
    approvals.set_scope(cn_security::scope::ScopeGuard::new(&req.target, &req.scope));
    let browser_view: BrowserViewSlot = Arc::new(Mutex::new(None));
    let last_frame: LastFrame = Arc::new(Mutex::new(None));
    let notes = cn_core::mission::MissionNotes::new();
    let side: SideSlot = Arc::new(Mutex::new(None));
    let meter = cn_core::providers::failover::Meter::new();
    let frame_log = events_path.clone();
    // Without a service key, CyberNeurova models run on the person's own plan.
    let plan_source: Option<plan::PlanSource> = if app.cfg.api_key.is_empty() {
        match (user.plan.clone(), app.signin.clone()) {
            (Some(a), Some(s)) => plan::PlanSource::new(s, a).ok(),
            _ => None,
        }
    } else {
        None
    };

    // The run's model, the person's own key or plan included, for short side
    // calls: the protected-site check below and the session's name.
    let small: Option<Arc<dyn cn_core::tools::Completer>> = match &provider {
        Some(cfg) => cn_core::providers::completer_for_key(cfg, &model).ok(),
        None if !app.cfg.api_key.is_empty() => Some(Arc::new(ApiKeyCompleter::new(app.client.clone(), model.clone(), app.cfg.api_key.clone()))),
        None => plan_source.as_ref().map(|p| Arc::new(plan::PlanCompleter::new(p.clone(), &model)) as Arc<dyn cn_core::tools::Completer>),
    };

    // Before the run is registered: a refusal leaves nothing behind (a refused
    // run once stayed "pending" for good, holding a slot). What each site is, from its own front page: the model reads it and must
    // quote the page for a block to count. A page that can't be read, or a
    // model that can't answer, lets the run go ahead: a name never refuses one.
    if let Some(c) = small.clone() {
        let mut hosts = cn_security::scope::hosts_in(&req.target);
        for h in cn_security::scope::hosts_in(&req.scope) {
            if !hosts.contains(&h) {
                hosts.push(h);
            }
        }
        let now = projects::now();
        for host in hosts.into_iter().filter(|h| !site_approvals.iter().any(|a| a.covers(h, now))).take(6) {
            if let Some((sector, quote)) = protected_api::page_check(c.as_ref(), &host).await {
                let why = format!("its own page says \"{quote}\"");
                let p = cn_security::protected::Protected { host: host.clone(), sector, why };
                diag::record(diag::Record::new(diag::Level::Warn, "protected", "refused_by_model").user(Some(user.user_id.to_string())).msg(p.refusal()));
                if let Some(path) = &events_path {
                    let _ = std::fs::remove_file(path);
                }
                return Err(err(StatusCode::FORBIDDEN, p.refusal()));
            }
        }
    }

    let created = projects::now();

    // Checked and claimed under one lock, so two requests cannot both start.
    {
        let mut s = app.store.lock().unwrap();
        let active = |st: &&ScanState| matches!(st.status, ScanStatus::Pending | ScanStatus::Running);
        // Sessions run side by side, in one project or across sections: each run
        // has its own state, report, browser and model client. Only a session's
        // turns are one at a time, and the server's limits hold.
        let running = s.values().filter(|st| active(st)).count();
        let mine = s.values().filter(|st| active(st) && st.user_id == user.user_id).count();
        let refusal = if project.as_ref().is_some_and(|p| {
            s.values().any(|st| {
                active(&st)
                    && st.project_dir.as_deref() == Some(p.dir.as_path())
                    && st.session.as_deref() == Some(p.session.as_str())
            })
        }) {
            Some("this session already has a run going: wait for it to finish or stop it".to_string())
        } else if mine >= app.cfg.max_runs_per_user {
            Some(format!(
                "you have {mine} runs going, the most at once: wait for one to finish or stop one"
            ))
        } else if running >= app.cfg.max_runs {
            Some(format!("{running} runs are going on this server, the most at once: try again shortly"))
        } else {
            None
        };
        if let Some(message) = refusal {
            if let Some(path) = &events_path {
                let _ = std::fs::remove_file(path);
            }
            return Err(err(StatusCode::CONFLICT, message));
        }
        s.insert(
            job_id.clone(),
            ScanState {
                workdir: workdir.clone(),
                log: tx.clone(),
                status: ScanStatus::Pending,
                target: req.target.clone(),
                scope: req.scope.clone(),
                mode,
                created,
                project_dir: project.as_ref().map(|p| p.dir.clone()),
                session: project.as_ref().map(|p| p.session.clone()),
                user_id: user.user_id,
                profile_name: profile_name.clone(),
                domains: domains.clone(),
                cancel: cancel.clone(),
                plan: user.plan.clone(),
                approvals: approvals.clone(),
                browser_view: browser_view.clone(),
                last_frame: last_frame.clone(),
                notes: notes.clone(),
                side: side.clone(),
                meter: meter.clone(),
            },
        );
    }

    // The local app, signed in: follow this run on the phone.
    if let (true, Some(p)) = (app.local, &project) {
        let title = if p.request.trim().is_empty() { req.target.clone() } else { p.request.chars().take(80).collect() };
        relay::spawn_if_signed_in(
            app.signin.as_ref(),
            relay::RunLink {
                device: app.device.clone(),
                run: job_id.clone(),
                title,
                project: p.dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                dir: p.dir.clone(),
                cancel: cancel.clone(),
                note: {
                    let (notes, log) = (notes.clone(), tx.clone());
                    Arc::new(move |t: &str| {
                        notes.push(t)?;
                        log.send(ScanEvent::UserNote { text: notes.all().pop().unwrap_or_default() });
                        Ok(())
                    })
                },
            },
            tx.subscribe(),
        );
    }

    // The person's notification channels hear about this run.
    if let Some(p) = &project {
        let channels = notify::channels_of(app, user).await;
        if !channels.is_empty() {
            let title = if p.request.trim().is_empty() { req.target.clone() } else { p.request.chars().take(80).collect() };
            let watch = notify::RunWatch {
                project: p.dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                run: job_id.clone(),
                title,
                dir: p.dir.clone(),
            };
            tokio::spawn(notify::follow(channels, watch, tx.subscribe().1));
        }
    }

    if let Some(p) = &project {
        projects::archive_mission_state(&p.dir);
        projects::update(&p.dir, &p.session, |s| {
            s.turns.push(projects::Turn {
                run: job_id.clone(),
                request: p.request.clone(),
                created,
                status: "running".into(),
            });
        });
    }

    let goal = req.goal.clone().unwrap_or_else(|| {
        "Find as many security vulnerabilities as possible. Prioritize critical and high severity."
            .into()
    });
    let api_key = app.cfg.api_key.clone();
    let permits = app.cfg.subcall_permits;
    diag::record(diag::Record::new(diag::Level::Info, "run", "start").ctx(&run_ctx).data(serde_json::json!({
        "profile": profile_name,
        "mode": mode.to_string(),
        "approvals": run_mode.name(),
        "model": model,
        "target": url::Url::parse(req.target.trim()).ok().and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_else(|| req.target.chars().take(80).collect()),
    })));

    let store_ref = app.store.clone();
    let id_ref = job_id.clone();
    let client_ref = app.client.clone();
    let pool_ref = app.pool.clone();
    let sandbox_ref = app.sandbox.clone();
    let rps = app.cfg.requests_per_second;
    let model_names_ref = app.cfg.model_names.clone();
    let user_sandbox_ref = app.user_sandbox.as_ref().map(|s| s.for_dir(&workdir));
    let active_ref = app.sandbox_active.clone();
    active_ref.store(projects::now(), std::sync::atomic::Ordering::Relaxed);
    let user_id = user.user_id;
    let target_ref = req.target.clone();
    let scope_ref = req.scope.clone();
    let goal_ref = goal.clone();
    let local_app = app.local;
    let message = req.message.clone();
    let pname_ref = profile_name.clone();
    let workdir_ref = workdir.clone();
    let mode_ref = Some(mode.to_string());
    let domains_ref = labels.clone();

    tokio::spawn(async move {
        {
            let mut s = store_ref.lock().unwrap();
            if let Some(st) = s.get_mut(&id_ref) {
                st.status = ScanStatus::Running;
            }
        }

        // Persist job start to DB if available.
        if let Some(ref pool) = pool_ref {
            let job_uuid = uuid::Uuid::parse_str(&id_ref).unwrap_or_default();
            if let Some(company_id) = db::user_company_id(pool, user_id).await.ok().flatten() {
                let _ = db::insert_job(
                    pool, job_uuid, company_id, user_id,
                    &target_ref, &scope_ref, &goal_ref, &pname_ref,
                    workdir_ref.to_string_lossy().as_ref(),
                ).await;
            }
        }

        // Local: reuse/start the persistent user sandbox. Server: one
        // container per job, with its folder mounted at /workspace.
        let sandbox_ready: Result<String, String> = if let Some(user) = &user_sandbox_ref {
            match user.ensure().await {
                Ok(()) => Ok(user.label()),
                Err(e) => Err(e.to_string()),
            }
        } else {
            sandbox_ref
                .launch(&id_ref, &workdir_ref)
                .await
                .map_err(|e| e.to_string())
        };
        let container_active = match sandbox_ready {
            Ok(cid) => {
                log::info!("[cn_web] sandbox container {cid} ready for job {id_ref}");
                true
            }
            Err(e) => {
                let message = format!("sandbox unavailable: {e}");
                log::error!("[cn_web] {message}");
                diag::record(diag::Record::new(diag::Level::Error, "sandbox", "unavailable").ctx(&run_ctx).msg(message.clone()));
                // A security job must not silently attack from the host. An
                // operator can opt into that for local development only.
                if std::env::var_os("CN_ALLOW_UNSANDBOXED").is_none() {
                    if let Some(ref pool) = pool_ref {
                        let job_uuid = uuid::Uuid::parse_str(&id_ref).unwrap_or_default();
                        let _ = db::finish_job(pool, job_uuid, Some(message.as_str())).await;
                    }
                    tx.send(ScanEvent::Error { message });
                    if let Some(st) = store_ref.lock().unwrap().get_mut(&id_ref) {
                        st.status = ScanStatus::Failed;
                    }
                    finish_turn(project.as_ref(), &id_ref, "failed", created);
                    return;
                }
                log::warn!(
                    "[cn_web] CN_ALLOW_UNSANDBOXED is set; running job {id_ref} on the host"
                );
                false
            }
        };
        // Autonomous may then run shell steps "outside the folder" without asking:
        // outside is the container's own space (`approvals::sandbox_covers`).
        approvals.set_sandboxed(container_active);

        let job_args = JobMissionArgs {
            private_targets: if local_app { cn_core::browser_policy::target_keys(&target_ref) } else { Vec::new() },
            target: target_ref.clone(),
            scope: scope_ref.clone(),
            goal: goal_ref.clone(),
            message: message.clone(),
            profile_name: pname_ref.clone(),
            domains: domains_ref,
            mode: mode_ref,
            model,
            api_key,
            plan: plan_source.clone(),
            provider,
            resume_of: req.resume_of.clone(),
            site_approvals: site_approvals.clone(),
            permits,
            max_secs,
            workdir: workdir.clone(),
            tx: tx.clone(),
            client: client_ref,
            approvals: approvals.clone(),
            run_mode,
            browser_view: browser_view.clone(),
            job_id: id_ref.clone(),
            cancel: cancel.clone(),
            notes: notes.clone(),
            side: side.clone(),
            meter: meter.clone(),
            fallbacks: fallbacks.clone(),
            model_names: model_names_ref.clone(),
            pool: pool_ref.clone(),
            logins: run_logins.clone(),
            sessions: run_sessions.clone(),
            methods_dir: run_methods_dir.clone(),
            session_runs: project
                .as_ref()
                .and_then(|p| projects::load(&p.dir, &p.session))
                .map(|s| s.turns.iter().map(|t| t.run.clone()).filter(|r| r != &id_ref).collect())
                .unwrap_or_default(),
        };

        // Route all ShellExec tool calls through the Docker container when
        // the launch succeeded. Falls back to host execution transparently.
        // A panic inside the job must not skip what follows: without it the
        // job stayed "running" for ever, its container was never removed and
        // (local mode) every later job was refused as busy.
        let job = std::panic::AssertUnwindSafe(async {
            if container_active {
                let container: Arc<dyn cn_core::sandbox::docker::ContainerShell> =
                    match (user_sandbox_ref.clone(), project.as_ref()) {
                        (Some(user), Some(p)) => Arc::new(ProjectShell {
                            inner: Arc::new(user),
                            dir: p.container_dir.clone(),
                        }),
                        (Some(user), None) => Arc::new(user),
                        (None, _) => Arc::new(
                            SandboxContainer::new(sandbox_ref.clone(), id_ref.clone()).with_workdir(workdir_ref.to_path_buf()),
                        ),
                    };
                // Behind an egress gateway, the run's network is its scope: set
                // before anything runs, or the run doesn't start (the gateway
                // would keep the last run's policy, or none).
                if let Some(name) = container.docker_name() {
                    if cn_core::sandbox::egress::gateway_ip(&name).await.is_some() {
                        let policy = cn_security::scope::egress_policy(&target_ref, &scope_ref);
                        if let Err(e) = cn_core::sandbox::egress::apply(&name, &policy).await {
                            let message = format!("couldn't limit the sandbox's network to the scope: {e}");
                            log::error!("[cn_web] job {id_ref}: {message}");
                            return (ScanEvent::Error { message }, "failed");
                        }
                        let handle = tokio::runtime::Handle::current();
                        let dir = workdir_ref.to_path_buf();
                        let held_secrets = tokio::task::spawn_blocking(move || approvals::holds_secrets(&dir, None)).await.unwrap_or(true);
                        approvals.set_own_logins(approvals::OwnLogins {
                            held_secrets,
                            project: workdir_ref.to_path_buf(),
                            inside: project.as_ref().filter(|_| user_sandbox_ref.is_some()).map_or_else(|| "/workspace".to_string(), |p| p.container_dir.clone()),
                            as_run: {
                                let shell = container.clone();
                                Arc::new(move |c| cn_core::sandbox::docker::command_in(c, shell.as_ref()))
                            },
                            since: std::time::UNIX_EPOCH + std::time::Duration::from_secs(created),
                            // Called from the gate's blocking thread.
                            lock: Arc::new(move || match handle.block_on(cn_core::sandbox::egress::lock(&name, &policy)) {
                                Ok(()) => true,
                                Err(e) => {
                                    log::warn!("[cn_web] a login step was refused: {e}");
                                    false
                                }
                            }),
                        });
                    }
                }
                // Every program's HTTP(S) traffic into the run's request log,
                // paced per host (`cn_core::sandbox::recording`). An image
                // without the proxy runs as before.
                let container: Arc<dyn cn_core::sandbox::docker::ContainerShell> = match container.docker_name() {
                    Some(name) => match cn_core::sandbox::recording::RecordingProxy::for_container(&name, rps).await {
                        Some(proxy) => Arc::new(cn_core::sandbox::recording::RecordingShell::new(
                            container,
                            proxy,
                            &id_ref,
                            None,
                            cn_core::browser_net::NetLog::new(),
                        )),
                        None => container,
                    },
                    None => container,
                };
                with_container(container, run_job_mission(job_args)).await
            } else {
                run_job_mission(job_args).await
            }
        });
        let (final_ev, end) = match futures::FutureExt::catch_unwind(job).await {
            Ok(done) => done,
            Err(_) => {
                log::error!("[cn_web] job {id_ref} panicked");
                (ScanEvent::Error { message: "the job stopped on an internal error".into() }, "failed")
            }
        };
        // A card still open when the run ends (a time budget, a panic) ends as stopped.
        approvals.close();
        {
            let ms = projects::now().saturating_sub(created) * 1000;
            let (level, msg) = match (end, &final_ev) {
                ("done", _) => (diag::Level::Info, String::new()),
                ("paused", ScanEvent::Done { reply }) => (
                    diag::Level::Warn,
                    tx.pause_reason().or_else(|| reply.strip_prefix("Mission paused: ").map(str::to_string)).unwrap_or_default(),
                ),
                (_, ScanEvent::Error { message }) => (diag::Level::Error, message.clone()),
                _ => (diag::Level::Warn, String::new()),
            };
            diag::record(
                diag::Record::new(level, "run", "end").ctx(&run_ctx).msg(msg).ms(ms).data(serde_json::json!({ "outcome": end })),
            );
        }
        if let (Some(path), Some(frame)) = (&frame_log, last_frame.lock().unwrap().clone()) {
            save_last_frame(path, &frame);
        }
        // The run's model use, kept with it (`…/runs/<run>.usage.json`).
        if let Some(path) = &frame_log {
            let usage = meter.usage();
            if usage.calls > 0 {
                let _ = std::fs::write(usage_file(path), serde_json::to_vec(&usage).unwrap_or_default());
            }
        }
        // The browser's traffic outlives it: saved with the run, then let go.
        let view = browser_view.lock().unwrap().take();
        if let (Some(path), Some(view)) = (&frame_log, view) {
            let net = view.traffic().clone();
            if !net.is_empty() {
                let har = net.har_now();
                let file = traffic_file(path);
                if let Err(e) = std::fs::write(&file, serde_json::to_vec(&har).unwrap_or_default()) {
                    log::warn!("[cn_web] couldn't keep the run's traffic at {}: {e}", file.display());
                }
            }
        }

        let new_status = match &final_ev {
            ScanEvent::Done { .. } => ScanStatus::Done,
            _ => ScanStatus::Failed,
        };

        active_ref.store(projects::now(), std::sync::atomic::Ordering::Relaxed);
        // Per-job containers die with the job. The local user sandbox stays
        // alive so installed tools and files persist; just fix ownership.
        if container_active {
            if let Some(user) = &user_sandbox_ref {
                user.fix_permissions().await;
            } else {
                sandbox_ref.kill(&id_ref).await;
            }
        }

        // Persist job finish to DB if available.
        if let Some(ref pool) = pool_ref {
            let job_uuid = uuid::Uuid::parse_str(&id_ref).unwrap_or_default();
            let error = match &final_ev {
                ScanEvent::Error { message } => Some(message.as_str()),
                _ => None,
            };
            let _ = db::finish_job(pool, job_uuid, error).await;
        }

        tx.send(final_ev);
        finish_turn(project.as_ref(), &id_ref, end, created);
        {
            let mut s = store_ref.lock().unwrap();
            if let Some(st) = s.get_mut(&id_ref) {
                st.status = new_status;
            }
        }
    });

    Ok(Launched { job_id, profile: profile_name, mode, run_mode: run_mode.name(), domains, small })
}

/// Start a new job (POST /v1/jobs).
async fn start_job(
    State(app): State<App>,
    headers: axum::http::HeaderMap,
    Json(req): Json<StartJobReq>,
) -> Result<Json<StartJobResp>, (StatusCode, Json<ErrorResp>)> {
    let user = auth::extract(&headers, &app.pool)
        .await
        .map_err(|(s, j)| (s, Json(ErrorResp { error: j["error"].as_str().unwrap_or("auth failed").into() })))?;
    let run = launch_run(&app, &user, req, None).await?;
    Ok(Json(StartJobResp {
        stream_url: format!("/v1/jobs/{}/stream", run.job_id),
        findings_url: format!("/v1/jobs/{}/findings", run.job_id),
        scan_id: run.job_id.clone(),
        job_id: run.job_id,
        profile: run.profile,
        mode: run.mode,
        domains: run.domains,
    }))
}

/// Backwards-compat handler for POST /v1/scans.
async fn start_scan(
    State(app): State<App>,
    headers: axum::http::HeaderMap,
    Json(req): Json<StartScanReq>,
) -> Result<Json<StartJobResp>, (StatusCode, Json<ErrorResp>)> {
    start_job(State(app), headers, Json(req.into())).await
}

// ---------------------------------------------------------------------------
// Goal-driven mission runner
// ---------------------------------------------------------------------------

struct JobMissionArgs {
    target: String,
    /// The local app only: private addresses its browser may open (the target itself).
    private_targets: Vec<String>,
    scope: String,
    goal: String,
    message: Option<String>,
    profile_name: String,
    domains: Vec<classifier::DomainLabel>,
    /// Security mode: "offensive" (default), "defensive", or "research".
    mode: Option<String>,
    model: String,
    api_key: String,
    /// The person's own CyberNeurova plan, when the server has no service key.
    plan: Option<plan::PlanSource>,
    /// The person's own provider account, for a `provider:model` run. Its
    /// `Debug` hides the key.
    provider: Option<cn_core::providers::ProviderConfig>,
    /// Carry on this earlier run's mission instead of starting one.
    resume_of: Option<String>,
    /// CyberNeurova's approvals for protected sites this run may touch.
    site_approvals: Vec<cn_security::protected::Approval>,
    permits: usize,
    max_secs: u64,
    workdir: PathBuf,
    tx: Arc<EventLog>,
    client: Arc<ChatCompletionsClient>,
    approvals: Arc<approvals::Broker>,
    run_mode: Approvals,
    browser_view: BrowserViewSlot,
    job_id: String,
    cancel: Arc<AtomicBool>,
    /// Pool for persisting the report on completion. None in dev mode.
    pool: Option<Arc<sqlx::PgPool>>,
    /// The saved logins this run may use.
    logins: Option<Arc<accounts::RunLogins>>,
    /// The project's browser sessions, kept and put back by the run's browser.
    sessions: Option<Arc<browser_sessions::ProjectSessions>>,
    /// The person's own methods library (how they like work done).
    methods_dir: PathBuf,
    /// The session's earlier runs: one engagement with this one.
    session_runs: Vec<String>,
    /// The person's notes while it runs.
    notes: Arc<cn_core::mission::MissionNotes>,
    /// Filled in for side questions once the mission starts.
    side: SideSlot,
    /// Counts the run's model use.
    meter: Arc<cn_core::providers::failover::Meter>,
    /// Models to fall back on, in order, resolved for this person.
    fallbacks: Vec<(String, Option<cn_core::providers::ProviderConfig>)>,
    /// The names customers see for CyberNeurova models.
    model_names: BTreeMap<String, String>,
}

/// Map a profile name + labels to a (`Mode`, `Domain`) pair for `SecurityProfile`.
fn profile_security_pair(
    profile_name: &str,
    labels: &[classifier::DomainLabel],
    mode_override: Option<&str>,
) -> (Mode, Domain) {
    let mode = match mode_override {
        Some("defensive") => Mode::Defensive,
        Some("research") => Mode::Research,
        _ => Mode::Offensive,
    };
    let domain = match profile_name {
        "web-pentest" => Domain::Web,
        "networking" => Domain::Network,
        "reverse-engineering" | "reverse_engineering" => Domain::Code,
        "code-analysis" | "code_analysis" => Domain::Code,
        _ => {
            // Fall back based on classifier labels when the profile name is unknown.
            if labels.iter().any(|l| matches!(l, classifier::DomainLabel::Network)) {
                Domain::Network
            } else if labels
                .iter()
                .any(|l| matches!(l, classifier::DomainLabel::Binary | classifier::DomainLabel::Codebase))
            {
                Domain::Code
            } else {
                Domain::Web
            }
        }
    };
    (mode, domain)
}

fn phase_str(p: cn_core::mission::Phase) -> String {
    use cn_core::mission::Phase;
    match p {
        Phase::Plan => "plan",
        Phase::Execute => "execute",
        Phase::Verify => "verify",
        Phase::Review => "review",
        Phase::Report => "report",
        Phase::Paused => "paused",
        Phase::Done => "done",
        Phase::Failed => "failed",
    }
    .into()
}

/// The run's last event, and how it ended: done, paused or failed.
async fn run_job_mission(a: JobMissionArgs) -> (ScanEvent, &'static str) {
    // Choose the SecurityProfile from profile name and optional mode override.
    let (mode, domain) = profile_security_pair(&a.profile_name, &a.domains, a.mode.as_deref());
    // Its findings name this run, whose captured traffic holds their proof.
    // Each finding's quote must be in what the run observed: every tool result
    // is fed to `run_proof` below, and the browser's traffic once it has one.
    let run_proof = cn_security::proof::RunProof::new();
    let security_profile = SecurityProfile::new(mode, domain)
        .with_run(a.job_id.clone())
        .with_session_runs(a.session_runs.clone())
        .with_approvals(a.site_approvals.clone())
        .with_proof(run_proof.clone());

    // Base agent config — the mission harness sets workdir, task_store,
    // tool_tags, extra_tools and tool_guard per step via the StepPolicy.
    // The run's model, then the ones to fall back on: each counted in the
    // run's meter, chained with circuit breakers (`providers::failover`).
    let primary = match model_client(&a.client, &a.provider, &a.model, &a.api_key, a.plan.as_ref()) {
        Ok(c) => c,
        Err(e) => {
            let message = format!("couldn't start the model: {e}");
            a.tx.send(ScanEvent::Error { message: message.clone() });
            return (ScanEvent::Error { message }, "failed");
        }
    };
    let completer: Arc<dyn cn_core::tools::Completer> = {
        use cn_core::providers::failover::{FailoverCompleter, Link, MeteredCompleter};
        let metered = |c: Arc<dyn cn_core::tools::Completer>, label: &str| -> Arc<dyn cn_core::tools::Completer> {
            Arc::new(MeteredCompleter::new(c, label, a.meter.clone()))
        };
        let mut links = vec![Link::new(a.model.clone(), metered(primary, &a.model))];
        for (key, provider) in &a.fallbacks {
            match model_client(&a.client, provider, key, &a.api_key, a.plan.as_ref()) {
                Ok(c) => links.push(Link::new(key.clone(), metered(c, key))),
                Err(e) => log::info!("[cn_web] backup model {key} left out: {e}"),
            }
        }
        if links.len() > 1 {
            a.tx.send(ScanEvent::Notice {
                message: format!("If the model fails, the run moves on to: {}", links[1..].iter().map(|l| shown_model(&a.model_names, &l.label)).collect::<Vec<_>>().join(", ")),
            });
            Arc::new(FailoverCompleter::new(links).with_meter(a.meter.clone()))
        } else {
            links.pop().map(|l| l.completer).expect("one link")
        }
    };
    let raw_completer = completer.clone();
    // Each model call is timed and kept in the platform log with the run.
    let completer: Arc<dyn cn_core::tools::Completer> = match a.tx.ctx.get() {
        Some(ctx) => Arc::new(diag::TimedCompleter::new(completer, ctx.clone())),
        None => completer,
    };
    // A person answers this run's approval cards and questions in the page
    // (`approvals.rs`). The run mode decides what asks; the handler must be set
    // after it, since a mode change can clear the handler.
    let journal = Arc::new(patches::Journal::new(
        a.workdir.clone(),
        format!("/workspace/{}", a.workdir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()),
        a.job_id.clone(),
    ));
    let mut base_cfg = HeadlessConfig::new(a.model.clone(), ChatSurface::Code)
        // Anything outside the project needs the person's approval.
        .with_confine_to_workdir(true)
        .with_completer(completer)
        .with_subcall_concurrency(a.permits)
        .with_mode(ToolMode::FullAgent)
        .with_token_streaming(true)
        .with_extra_tools(agent_base_tools())
        .with_run_mode(a.run_mode.mode)
        .with_live_mode({
            let broker = a.approvals.clone();
            Arc::new(move || broker.mode())
        })
        .with_work_alone(a.run_mode.autonomous)
        .with_permission_handler(a.approvals.permission_handler())
        .with_ask(a.approvals.ask_handler())
        // "Ask before critical patches": an edit to a critical part asks first.
        .with_edit_asks_for({
            let broker = a.approvals.clone();
            let journal = journal.clone();
            Arc::new(move |path: &str| broker.critical_edits() && journal.is_critical(path))
        })
        // The person's methods: listed in the prompt, read and saved with `Methods`.
        .with_methods_dir(a.methods_dir.clone())
        // Every file a run changes is kept before and after, so each patch can be
        // seen and undone (`patches.rs`).
        .with_before_edit({
            let journal = journal.clone();
            Arc::new(move |path: &str| { journal.before(path); false })
        })
        // Every tool result, sub-agents' too, is kept for checking findings' quotes.
        .with_tool_observer({
            let proof = run_proof.clone();
            let journal = journal.clone();
            Arc::new(move |name: &str, detail: Option<&cn_core::engine::ToolDetail>| {
                journal.after(name, detail);
                proof.record(name, detail)
            })
        });
    if a.run_mode.autonomous {
        // Commands after reading pages are this run's normal work; the scope
        // guard and pack policy, not a card, keep them in bounds. Shared by
        // every step and sub-agent (clones share the grant).
        base_cfg.outside_content.allow_in_chat();
        // Tools it needs install into the run's own container without a card;
        // the registry and malware checks still refuse. Never on the host.
        if cn_core::sandbox::docker::active_container().is_some() {
            base_cfg = base_cfg.with_unattended_installs(true);
        }
    }
    // The `Browser` tool gets a browser of this run's own, inside its sandbox.
    // A run without a container gets none: pages never render on the server.
    // The page can watch it live through `browser_view` (`project_api::run_browser_frame`).
    if let Some(container) = cn_core::sandbox::docker::active_container() {
        let logins = a.logins.clone().map(|l| l as Arc<dyn cn_core::browser_logins::Logins>);
        let sessions = a.sessions.clone().map(|s| s as Arc<dyn cn_core::browser_logins::SessionStore>);
        if let Some((browser, view)) =
            cn_core::sandbox::browser::sandbox_browser_for_run(container, logins, sessions, Some(a.approvals.hand_off()), a.private_targets.clone())
        {
            base_cfg = base_cfg.with_browser(browser);
            run_proof.set_traffic(Arc::new(findings_api::NetTraffic(view.traffic().clone())));
            *a.browser_view.lock().unwrap() = Some(view);
        }
    }

    // Forward every step's engine events to the SSE channel.
    // A view the agent drew is also saved in the run's folder (the project, for a
    // session run), so the Views tab can show it whole, merged across calls.
    let tx_ev = a.tx.clone();
    let views_dir = a.workdir.clone();
    let window = cn_core::models::context_tokens_for(&a.model);
    let sink: StepEventSink = Arc::new(move |_kind, ev| {
        if let Some(mut se) = to_scan_event(ev) {
            if let ScanEvent::Usage { window: w, .. } = &mut se {
                *w = window;
            }
            if let ScanEvent::ToolResult { detail: Some(WebDetail::View { spec }), .. } = &se {
                if let Err(e) = views::save(&views_dir, spec) {
                    log::warn!("[views] not saved: {e}");
                    let _ = tx_ev.send(ScanEvent::Notice { message: format!("A view was not saved: {e}") });
                }
            }
            let _ = tx_ev.send(se);
        }
    });
    // A server has no keyring: WebSearch's server fallback asks the person's plan
    // for a current token on each search (a run outlives one token). It replaces
    // the built-in WebSearch in every step, planning included, and in sub-agents.
    let base_cfg = match a.plan.clone() {
        Some(plan) => {
            use cn_core::tools::web_search::{HybridSearchClient, TokenSource, WebSearch};
            let tokens = TokenSource::new(move || {
                let plan = plan.clone();
                async move { plan.token().await.ok() }
            });
            let search: Arc<dyn cn_core::tools::Tool> =
                Arc::new(WebSearch::with_client(Box::new(HybridSearchClient::new().with_server_token_source(tokens))));
            base_cfg.with_tool_overrides(vec![search])
        }
        None => base_cfg,
    };
    let agent = HeadlessAgent::new(base_cfg).with_events(sink);

    // Build the mission spec. The harness uses the job id as the mission id so
    // a local run can be resumed by the CLI or the UI.
    // The accounts it may sign in with are named in its objective (never a secret).
    let goal = match a.logins.as_ref().and_then(|l| l.note()) {
        Some(note) => format!("{}\n\n{note}", a.goal),
        None => a.goal.clone(),
    };
    // This run's own state and report, so other runs can work in the same
    // folder at once (two sessions of one project). A resumed run carries on
    // the earlier run's mission: its state, under its id, with its own
    // objective and inputs (the harness refuses a changed spec), and writes
    // its report under this run.
    let mission_id = a.resume_of.clone().unwrap_or_else(|| a.job_id.clone());
    let (state_path, _) = projects::run_paths(&a.workdir, &mission_id);
    let (_, report_path) = projects::run_paths(&a.workdir, &a.job_id);
    *a.side.lock().unwrap() = Some((raw_completer, state_path.clone()));
    let store = MissionStore::with_paths(a.workdir.clone(), state_path, report_path);
    let (goal, inputs) = match (a.resume_of.is_some(), store.load()) {
        (true, Ok(Some(saved))) => (saved.objective, saved.inputs),
        _ => (goal, vec![a.target.clone(), a.scope.clone()]),
    };
    let spec = security_profile
        .spec(goal, a.workdir.clone())
        .with_message(a.message.clone())
        .with_id(mission_id)
        .with_inputs(inputs)
        .with_time_budget(Duration::from_secs(a.max_secs))
        .with_cancel(a.cancel)
        .with_notes(a.notes.clone());

    // Forward mission-level events (phase changes, goals, task lifecycle).
    let tx_me = a.tx.clone();
    let mut on_event = |ev: MissionEvent| {
        let se = match ev {
            MissionEvent::Phase(p) => ScanEvent::Phase { name: phase_str(p) },
            MissionEvent::Goal { id, title, index, total, phase } => {
                // The engine counts from 1; every reader of these events counts from 0.
                ScanEvent::Goal { id, title, index: index.saturating_sub(1), total, phase }
            }
            MissionEvent::TaskStarted { id, title, .. } => ScanEvent::TaskStarted { id, title },
            MissionEvent::TaskFinished { id, ok } => ScanEvent::TaskFinished { id, ok },
            MissionEvent::Diagnosis { id, cause, action } => {
                ScanEvent::Diagnosis { id, cause, action }
            }
            MissionEvent::Paused { detail, .. } => {
                ScanEvent::Notice { message: format!("Paused: {detail}") }
            }
            MissionEvent::Notice(m) => ScanEvent::Notice { message: m },
        };
        let _ = tx_me.send(se);
    };

    let outcome = run_mission(spec, &security_profile, &agent, &store, &mut on_event).await;

    // The folder's `report.md` shows the latest finished run's report; the run
    // keeps its own beside its events.
    if let Some(ref report) = outcome.report_path {
        // What was and wasn't tested goes in every report.
        cn_security::coverage::append_to_report(report, &a.workdir);
        let latest = cn_security::output::report_in(&a.workdir);
        if latest.parent().is_some_and(|d| std::fs::create_dir_all(d).is_ok()) {
            let _ = std::fs::copy(report, latest);
        }
    }

    // Persist the report to the database when available.
    if let Some(ref report_path) = outcome.report_path {
        if let Some(ref pool) = a.pool {
            if let Ok(report_md) = std::fs::read_to_string(report_path) {
                if let Ok(job_uuid) = uuid::Uuid::parse_str(&a.job_id) {
                    let _ = db::upsert_report(pool, job_uuid, &report_md).await;
                }
            }
        }
    }

    use cn_core::mission::Phase;
    if let (Phase::Done, Some(answer)) = (&outcome.state.phase, &outcome.state.answer) {
        let _ = a.tx.send(ScanEvent::Answer { text: answer.clone() });
        return (ScanEvent::Done { reply: answer.clone() }, "done");
    }
    match outcome.state.phase {
        Phase::Done | Phase::Paused => {
            let reply = outcome
                .report_path
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .unwrap_or_else(|| {
                    if let Some(ref stop) = outcome.stop {
                        format!("Mission paused: {}", stop.detail)
                    } else {
                        "Mission complete.".into()
                    }
                });
            let end = if outcome.state.phase == Phase::Paused { "paused" } else { "done" };
            (ScanEvent::Done { reply }, end)
        }
        Phase::Failed => (
            ScanEvent::Error { message: outcome.error.unwrap_or_else(|| "mission failed".into()) },
            "failed",
        ),
        _ => (ScanEvent::Error { message: "mission ended in unexpected state".into() }, "failed"),
    }
}

// ---------------------------------------------------------------------------
// SSE stream + findings + report
// ---------------------------------------------------------------------------

async fn stream_job(
    State(app): State<App>,
    Path(job_id): Path<String>,
    Query(query): Query<TokenQuery>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let user = match require_user(&app, &headers, query.token.as_deref()).await {
        Ok(user) => user,
        Err(e) => return Err(e),
    };
    let (past, rx) = {
        let s = app.store.lock().unwrap();
        match s.get(&job_id) {
            Some(st) if visible_to(&app, &user, st.user_id) => st.log.subscribe(),
            _ => return Err(err(StatusCode::NOT_FOUND, "job not found")),
        }
    };

    let event = |json: Arc<str>| Ok::<_, std::convert::Infallible>(Event::default().data(json.as_ref()));
    let live = tokio_stream::wrappers::BroadcastStream::new(rx)
        .filter_map(move |r| futures::future::ready(r.ok().map(event)));
    let stream = futures::stream::iter(past.into_iter().map(event)).chain(live);

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

/// The caller's jobs, newest first.
async fn list_jobs(
    State(app): State<App>,
    Query(query): Query<TokenQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<JobsResp>, (StatusCode, Json<ErrorResp>)> {
    let user = require_user(&app, &headers, query.token.as_deref()).await?;
    let mut jobs: Vec<JobSummary> = app
        .store
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, st)| visible_to(&app, &user, st.user_id))
        .map(|(id, st)| JobSummary {
            id: id.clone(),
            target: st.target.clone(),
            mode: st.mode,
            profile: st.profile_name.clone(),
            status: st.status.as_str(),
            created: st.created,
        })
        .collect();
    jobs.sort_by(|a, b| b.created.cmp(&a.created));
    jobs.truncate(50);
    Ok(Json(JobsResp { jobs }))
}

/// The workspace of a job the caller owns.
async fn owned_workdir(
    app: &App,
    headers: &axum::http::HeaderMap,
    job_id: &str,
    token: Option<&str>,
) -> Result<PathBuf, (StatusCode, Json<ErrorResp>)> {
    let user = require_user(app, headers, token).await?;
    let s = app.store.lock().unwrap();
    match s.get(job_id) {
        Some(st) if visible_to(app, &user, st.user_id) => Ok(st.workdir.clone()),
        _ => Err(err(StatusCode::NOT_FOUND, "job not found")),
    }
}

async fn list_files(
    State(app): State<App>,
    Path(job_id): Path<String>,
    Query(query): Query<FileQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<workspace::Listing>, (StatusCode, Json<ErrorResp>)> {
    let workdir = owned_workdir(&app, &headers, &job_id, query.token.as_deref()).await?;
    let listing = tokio::task::spawn_blocking(move || workspace::list(&workdir))
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "listing failed"))?;
    Ok(Json(listing))
}

async fn read_file(
    State(app): State<App>,
    Path(job_id): Path<String>,
    Query(query): Query<FileQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<workspace::FileBody>, (StatusCode, Json<ErrorResp>)> {
    let workdir = owned_workdir(&app, &headers, &job_id, query.token.as_deref()).await?;
    let rel = query.path.unwrap_or_default();
    let body = tokio::task::spawn_blocking(move || workspace::read(&workdir, &rel))
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "read failed"))?;
    body.map(Json).map_err(|e| match e {
        workspace::ReadError::BadPath => err(StatusCode::BAD_REQUEST, "path must be relative to the workspace"),
        workspace::ReadError::NotAFile => err(StatusCode::BAD_REQUEST, "not a file"),
        workspace::ReadError::NotFound => err(StatusCode::NOT_FOUND, "file not found"),
        workspace::ReadError::TooLarge => err(StatusCode::PAYLOAD_TOO_LARGE, "file too large"),
    })
}

async fn get_findings(
    State(app): State<App>,
    Path(job_id): Path<String>,
    Query(query): Query<TokenQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<FindingsResp>, (StatusCode, Json<ErrorResp>)> {
    let user = require_user(&app, &headers, query.token.as_deref()).await?;
    let (workdir, profile_name) = {
        let s = app.store.lock().unwrap();
        let st = s.get(&job_id).ok_or_else(|| err(StatusCode::NOT_FOUND, "job not found"))?;
        if !visible_to(&app, &user, st.user_id) {
            return Err(err(StatusCode::NOT_FOUND, "job not found"));
        }
        (st.workdir.clone(), st.profile_name.clone())
    };

    // Use the profile's configured findings file name if available.
    let findings_file = app
        .registry
        .get(&profile_name)
        .map(|p| p.findings_file.as_str())
        .unwrap_or("findings.jsonl");

    let path = if findings_file == cn_security::findings::FINDINGS_FILE { cn_security::output::findings_in(&workdir) } else { workdir.join(findings_file) };
    let roots = paths::roots_of(&workdir);
    let findings: Vec<serde_json::Value> = if path.exists() {
        std::fs::read_to_string(&path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .map(|mut v: serde_json::Value| {
                paths::relativize_value(&mut v, &roots);
                v
            })
            .collect()
    } else {
        Vec::new()
    };

    Ok(Json(FindingsResp { scan_id: job_id, findings }))
}

async fn get_report(
    State(app): State<App>,
    Path(job_id): Path<String>,
    Query(query): Query<TokenQuery>,
    headers: axum::http::HeaderMap,
) -> Result<String, (StatusCode, Json<ErrorResp>)> {
    let user = require_user(&app, &headers, query.token.as_deref()).await?;
    let (workdir, profile_name) = {
        let s = app.store.lock().unwrap();
        let st = s.get(&job_id).ok_or_else(|| err(StatusCode::NOT_FOUND, "job not found"))?;
        if !visible_to(&app, &user, st.user_id) {
            return Err(err(StatusCode::NOT_FOUND, "job not found"));
        }
        (st.workdir.clone(), st.profile_name.clone())
    };

    let report_file = app
        .registry
        .get(&profile_name)
        .map(|p| p.report_file.as_str())
        .unwrap_or("report.md");

    let path = if report_file == cn_security::output::REPORT_FILE { cn_security::output::report_in(&workdir) } else { workdir.join(report_file) };
    let report = std::fs::read_to_string(&path).map_err(|_| err(StatusCode::NOT_FOUND, "report not yet available"))?;
    Ok(paths::relativize(&report, &paths::roots_of(&workdir)).into_owned())
}

/// GET /v1/selftest: the sandbox isolation self-test (servers run it at startup).
async fn selftest_result(
    State(app): State<App>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResp>)> {
    require_user(&app, &headers, None).await?;
    let report = app.selftest.lock().unwrap().clone();
    Ok(Json(serde_json::json!({ "local": app.local, "report": report })))
}

/// Cancel a running job. The mission pauses gracefully where it is.
async fn cancel_job(
    State(app): State<App>,
    Path(job_id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResp>)> {
    let user = auth::extract(&headers, &app.pool)
        .await
        .map_err(|(s, j)| (s, Json(ErrorResp { error: j["error"].as_str().unwrap_or("auth failed").into() })))?;
    let cancel = {
        let s = app.store.lock().unwrap();
        match s.get(&job_id) {
            Some(st) if visible_to(&app, &user, st.user_id) => st.cancel.clone(),
            _ => return Err(err(StatusCode::NOT_FOUND, "job not found")),
        }
    };
    cancel.store(true, Ordering::Relaxed);
    Ok(Json(serde_json::json!({ "status": "cancelling" })))
}

/// The page's answer to an approval card (`decision`) or a question (`answer`).
#[derive(Deserialize)]
struct AnswerReq {
    decision: Option<String>,
    answer: Option<String>,
}

fn answer_card(
    broker: &approvals::Broker,
    card: &str,
    req: AnswerReq,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResp>)> {
    use approvals::{AnswerError, Reply};
    let reply = match (req.decision.as_deref(), req.answer) {
        (Some(d), None) => Reply::Decision(
            approvals::parse_decision(d)
                .ok_or_else(|| err(StatusCode::BAD_REQUEST, "decision must be allow, allow_always or deny"))?,
        ),
        (None, Some(text)) => Reply::Text(text),
        _ => return Err(err(StatusCode::BAD_REQUEST, "send either a decision or an answer")),
    };
    broker.answer(card, reply).map_err(|e| match e {
        AnswerError::NotOpen => err(
            StatusCode::CONFLICT,
            "this card is no longer open: it was answered, timed out, or its run stopped",
        ),
        AnswerError::WrongKind => {
            err(StatusCode::BAD_REQUEST, "an approval takes a decision and a question takes an answer")
        }
        AnswerError::Empty => err(StatusCode::BAD_REQUEST, "the answer is empty"),
    })?;
    Ok(Json(serde_json::json!({ "status": "answered" })))
}

/// Answer a card of a bare job (POST /v1/jobs/:id/approvals/:card).
async fn answer_job(
    State(app): State<App>,
    Path((job_id, card)): Path<(String, String)>,
    headers: axum::http::HeaderMap,
    Json(req): Json<AnswerReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResp>)> {
    let user = auth::extract(&headers, &app.pool)
        .await
        .map_err(|(s, j)| (s, Json(ErrorResp { error: j["error"].as_str().unwrap_or("auth failed").into() })))?;
    let broker = {
        let s = app.store.lock().unwrap();
        match s.get(&job_id) {
            Some(st) if visible_to(&app, &user, st.user_id) => st.approvals.clone(),
            _ => return Err(err(StatusCode::NOT_FOUND, "job not found")),
        }
    };
    answer_card(&broker, &card, req)
}

// ---------------------------------------------------------------------------
// HeadlessEvent → ScanEvent
// ---------------------------------------------------------------------------

fn to_scan_event(ev: &HeadlessEvent<'_>) -> Option<ScanEvent> {
    Some(match ev {
        HeadlessEvent::Iteration { n } => ScanEvent::Iteration { n: *n },
        HeadlessEvent::AssistantDelta { text } => ScanEvent::Delta { text: text.clone() },
        HeadlessEvent::AssistantReply { preview } => {
            ScanEvent::Reply { preview: preview.to_string() }
        }
        HeadlessEvent::ToolStarted { name, target, label } => ScanEvent::ToolStarted {
            name: name.clone(),
            target: target.clone(),
            label: label.clone(),
        },
        HeadlessEvent::ToolResult { name, ok, lines_added, lines_removed, detail } => {
            ScanEvent::ToolResult {
                name: name.to_string(),
                ok: *ok,
                added: *lines_added,
                removed: *lines_removed,
                detail: detail.as_ref().and_then(web_detail),
            }
        }
        HeadlessEvent::ToolProgress { name, elapsed_ms, output, .. } => ScanEvent::ToolProgress {
            name: name.to_string(),
            elapsed_ms: *elapsed_ms,
            output: output.map(str::to_string),
        },
        HeadlessEvent::SubAgent { index, label, phase, note, .. } => ScanEvent::SubAgent {
            index: *index,
            label: label.clone(),
            phase: format!("{phase:?}"),
            note: note.clone(),
        },
        HeadlessEvent::Notice { message } => ScanEvent::Notice { message: message.to_string() },
        HeadlessEvent::Usage { context_tokens } => {
            ScanEvent::Usage { context_tokens: *context_tokens, window: 0 }
        }
        HeadlessEvent::ReplyReset
        | HeadlessEvent::ReplyRetract { .. }
        | HeadlessEvent::ReplyDropOpening { .. }
        | HeadlessEvent::Compaction { .. }
        | HeadlessEvent::SteerApplied
        | HeadlessEvent::PackageNote { .. }
        | HeadlessEvent::ContextBreakdown { .. }
        | HeadlessEvent::BackgroundJob(_)
        | HeadlessEvent::ToolPreparing { .. } => return None,
    })
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

/// The multi-tenant/server web host, as built by `cn_web`.
/// API requests in the platform log: every server error, refusals of the
/// API's own (4xx) briefly, and anything slow. Live streams and frame polls
/// are long or frequent by design and only count when they fail.
/// Whether a `Host` or `Origin` names this computer (any port).
fn is_loopback_host(host: &str) -> bool {
    let host = host.trim().trim_start_matches("http://").trim_start_matches("https://");
    let host = host.split('/').next().unwrap_or("");
    // Strip the port: `[::1]:7700`, `127.0.0.1:7700`, `localhost:7700`.
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host.rsplit_once(':').map_or(host, |(h, p)| if p.chars().all(|c| c.is_ascii_digit()) { h } else { host })
    };
    matches!(name.to_ascii_lowercase().as_str(), "127.0.0.1" | "localhost" | "::1")
}

/// The local app answers only this computer's own pages. It has no login, so
/// without this a website could use it: by DNS rebinding (its own name pointed
/// at 127.0.0.1, which the browser then treats as that site) it could read
/// projects and start runs from this computer. Every request must name
/// 127.0.0.1, localhost or ::1 as its `Host`, and a change (anything but GET or
/// HEAD) sent from a page must come from one of those origins.
pub(crate) async fn local_only(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    use axum::response::IntoResponse;
    let headers = req.headers();
    let host_ok = headers.get(axum::http::header::HOST).and_then(|h| h.to_str().ok()).is_some_and(is_loopback_host);
    let reading = matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD);
    let origin_ok = reading
        || headers
            .get(axum::http::header::ORIGIN)
            .and_then(|o| o.to_str().ok())
            // No Origin: not sent by a page (curl, the CLI); "null" is a sandboxed page.
            .is_none_or(|o| o != "null" && is_loopback_host(o));
    let site_ok = reading
        || headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()).is_none_or(|v| v != "cross-site");
    if host_ok && origin_ok && site_ok {
        return next.run(req).await;
    }
    diag::record(
        diag::Record::new(diag::Level::Warn, "server", "refused_origin")
            .msg(format!("{} {} from a page that isn't this computer's", req.method(), req.uri().path())),
    );
    err(StatusCode::FORBIDDEN, "the local app only answers pages on this computer").into_response()
}

/// On a server, a change (anything but GET or HEAD) from a page must come from
/// the app's own site: with a session cookie, another site's page could
/// otherwise make one in the person's name. SameSite=Lax already keeps the
/// cookie off such requests; this is the second lock.
async fn same_site_changes(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    use axum::response::IntoResponse;
    let headers = req.headers();
    let reading = matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD);
    let host = headers.get(axum::http::header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    let origin_ok = headers.get(axum::http::header::ORIGIN).and_then(|o| o.to_str().ok()).is_none_or(|o| {
        let o = o.trim_start_matches("https://").trim_start_matches("http://");
        !host.is_empty() && o.eq_ignore_ascii_case(host)
    });
    let site_ok = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()).is_none_or(|v| v != "cross-site");
    if reading || (origin_ok && site_ok) {
        return next.run(req).await;
    }
    err(StatusCode::FORBIDDEN, "changes must come from this app's own pages").into_response()
}

async fn log_requests(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let method = req.method().clone();
    let route = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let started = std::time::Instant::now();
    let res = next.run(req).await;
    let ms = started.elapsed().as_millis() as u64;
    let status = res.status();
    let streaming = route.ends_with("/stream") || route.ends_with("/frame") || route.ends_with("/traffic");
    let level = if status.is_server_error() {
        Some(diag::Level::Error)
    } else if status.is_client_error() && status != StatusCode::NOT_FOUND {
        Some(diag::Level::Info)
    } else if ms > 10_000 && !streaming {
        Some(diag::Level::Warn)
    } else {
        None
    };
    if let Some(level) = level {
        let event = if status.is_server_error() { "error" } else if status.is_client_error() { "rejected" } else { "slow" };
        diag::record(
            diag::Record::new(level, "api", event)
                .msg(format!("{method} {route} → {}", status.as_u16()))
                .ms(ms)
                .data(serde_json::json!({ "status": status.as_u16(), "route": route })),
        );
    }
    res
}

pub async fn run() -> anyhow::Result<()> {
    run_with(None, false).await
}

/// `cn_web --selftest [--port N] [--egress-image IMAGE] [--no-gateway]`: run
/// the sandbox isolation self-test once on this host and print every check,
/// without starting a server, touching its runs or sweeping its containers.
/// An operator tries a new gateway image this way before switching runs to it.
/// Exit code 0 when every check passed (warnings allowed).
pub async fn selftest_cli(args: &[String]) -> anyhow::Result<i32> {
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn,cn_core::sandbox=info,cn_web=info"))
        .format_timestamp_millis()
        .try_init();
    let mut port: u16 = 7700;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" => port = it.next().and_then(|p| p.parse().ok()).ok_or_else(|| anyhow::anyhow!("--port needs a number"))?,
            // Read by `egress::image()` through the identity's env prefix.
            "--egress-image" => {
                let image = it.next().ok_or_else(|| anyhow::anyhow!("--egress-image needs an image"))?;
                std::env::set_var("CN_EGRESS_IMAGE", image);
            }
            "--no-gateway" => cn_core::sandbox::egress::turn_off("--no-gateway"),
            other => anyhow::bail!("unknown option {other} (cn_web --selftest [--port N] [--egress-image IMAGE] [--no-gateway])"),
        }
    }
    cn_core::identity::set_identity(cn_security::identity());
    let network = "cnsecurity-sandbox";
    cn_core::sandbox::docker::ensure_isolated_network(network, "cnsec-sbx0").await?;
    let sandbox = DockerSandbox::new(DockerSandboxConfig { network: Some(network.to_string()), ..DockerSandboxConfig::default() });
    let gateway = cn_core::sandbox::egress::available().await;
    println!(
        "sandbox self-test on {network}, server port {port}, egress gateway: {}",
        if gateway { cn_core::sandbox::egress::image() } else { "none".into() }
    );
    let report = selftest::run(&sandbox, network, port).await;
    if let Some(e) = &report.error {
        println!("ERROR  {e}");
    }
    for c in &report.checks {
        println!("{:<5}  {:<20} {}", c.state.to_uppercase(), c.id, c.text);
    }
    println!("{}", if report.ok { "self-test: all checks passed" } else { "self-test: FAILED" });
    Ok(if report.ok { 0 } else { 1 })
}

/// Shared server entry. `local` is the desktop/CLI mode: loopback only, no
/// database, no bearer auth. The deployed server keeps `local = false`.
pub async fn run_with(
    bind: Option<std::net::SocketAddr>,
    local: bool,
) -> anyhow::Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let _ = env_logger::Builder::from_env(
        env_logger::Env::default()
            .default_filter_or("warn,cn_web=info,cn_core::engine=info"),
    )
    .format_timestamp_millis()
    .try_init();

    // Model metadata is host-supplied (`[models.windows]`); the engine's
    // `/models` fetch is OAuth-only and targets a different gateway, so it
    // would just touch the keyring and fail here.
    let identity = cn_security::identity();
    cn_core::identity::set_identity(identity);
    cn_core::api::set_app_version(updater::VERSION);
    if local {
        // The desktop app downloads the release's sandbox image; a server builds its own.
        cn_security::use_release_sandbox_image();
    }

    // Panics go to the platform log (opened once the config says where).
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let at = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
        let what = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "panic".into());
        diag::record(diag::Record::new(diag::Level::Error, "server", "panic").msg(what).data(serde_json::json!({ "at": at })));
        previous(info);
    }));
    log::info!(
        "[cn_web] identity: {} (home {}, bridge :{})",
        identity.display_name,
        identity.home_dir_name,
        identity.bridge_port
    );

    let mut cfg = Config::load(local)?;
    // The platform log: what happens and why it fails (see `diag`).
    let logs = diag::init(config::logs_dir(local, &cfg.state_dir));
    log::info!("[cn_web] platform log in {}", logs.dir().display());
    if local && std::env::var_os("CN_CONFIG").is_none() {
        for path in config::ignored_cwd_configs() {
            log::warn!(
                "[cn_web] {} in the current folder was NOT loaded: config is read from next to the \
                 binary or the app home folder. Use CN_CONFIG to choose this file.",
                path.display()
            );
        }
    }
    if let Some(bind) = bind {
        cfg.bind = bind;
    }
    if local {
        if !cfg.bind.ip().is_loopback() {
            anyhow::bail!("local mode requires a loopback bind address");
        }
        cfg.database_url = None;
        log::info!("[cn_web] local mode: single-user, loopback only, database disabled");
    }
    let cfg = Arc::new(cfg);
    if config::discover_models(&cfg).await == 0 {
        log::warn!("[cn_web] no model metadata learned; model windows fall back to config/20K");
    }
    seed_model_windows(&cfg);

    let registry = Arc::new(ProfileRegistry::load(&cfg.profiles_dir)?);
    log::info!(
        "[cn_web] loaded {} profile(s): {:?}",
        registry.names().len(),
        registry.names()
    );

    let completions_url = format!("{}/v1/chat/completions", cfg.api_base);
    let client = Arc::new(ChatCompletionsClient::with_completions_url(completions_url)?);

    let pool: Option<Arc<sqlx::PgPool>> = if let Some(ref url) = cfg.database_url {
        match db::connect(url).await {
            Ok(p) => {
                log::info!("[cn_web] connected to Postgres");
                Some(Arc::new(p))
            }
            Err(e) => {
                // Never turn a configured-but-broken database into an open,
                // unauthenticated API. Local mode (`cnsecurity serve`) has no
                // DATABASE_URL by construction.
                anyhow::bail!("[cn_web] Postgres connection failed (auth cannot be enforced): {e}");
            }
        }
    } else if local {
        None
    } else if std::env::var_os("CN_ALLOW_INSECURE_DEV").is_some() {
        log::warn!(
            "[cn_web] CN_ALLOW_INSECURE_DEV is set: server is running WITHOUT authentication"
        );
        None
    } else {
        anyhow::bail!(
            "[cn_web] DATABASE_URL is required in server mode (auth + company scope). \
             Use `cnsecurity serve` for local single-user mode, or set \
             CN_ALLOW_INSECURE_DEV=1 for an explicit unauthenticated dev server."
        );
    };

    // A server is not a user's app: it keeps the engine's files and its job
    // workspaces in a folder of its own, never in anyone's home folder.
    if !local {
        let engine = cfg.state_dir.join("engine");
        std::fs::create_dir_all(cfg.state_dir.join("jobs"))
            .and_then(|()| std::fs::create_dir_all(&engine))
            .map_err(|e| anyhow::anyhow!("create state folder {}: {e}", cfg.state_dir.display()))?;
        #[cfg(unix)]
        {
            // It holds every tenant's job files: this account only.
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&cfg.state_dir, std::fs::Permissions::from_mode(0o700));
        }
        cn_core::paths::set_state_root(engine);
        log::info!("[cn_web] state folder: {}", cfg.state_dir.display());
    }

    // A server's sandboxes run on their own network, where one user's sandbox
    // can't reach another's. If it can't be made, runs fail to start rather
    // than run on the shared default network.
    let sandbox_config = if local {
        DockerSandboxConfig::default()
    } else {
        let name = "cnsecurity-sandbox";
        if let Err(e) = cn_core::sandbox::docker::ensure_isolated_network(name, "cnsec-sbx0").await {
            log::error!("[cn_web] sandbox network: {e}");
            diag::record(diag::Record::new(diag::Level::Error, "sandbox", "network").msg(e.to_string()));
        }
        DockerSandboxConfig { network: Some(name.to_string()), ..DockerSandboxConfig::default() }
    };
    let sandbox = DockerSandbox::new(sandbox_config);
    let swept = sandbox.sweep_orphans().await;
    if swept > 0 {
        log::info!("[cn_web] removed {swept} stale sandbox container(s)");
    }
    let user_sandbox = if local {
        let home = cn_core::paths::cn_home()
            .unwrap_or_else(|| std::env::temp_dir().join("cnsecurity"));
        let workspace = home.join("workspace");
        std::fs::create_dir_all(&workspace).ok();
        log::info!(
            "[cn_web] local projects: {} (a sandbox per project)",
            workspace.display()
        );
        // The one container that had every project mounted is retired; its
        // home volume stays until `cnsecurity doctor` lists it.
        let old = UserSandbox::new(workspace.clone());
        tokio::spawn(async move { old.remove().await });
        Some(local_sandboxes::LocalSandboxes::new(workspace, home.join("scratch")))
    } else {
        None
    };
    let signin = signin_config(&cfg, local).map(|c| Arc::new(signin::SignIn::new(c)));
    // The local app, once signed in, follows its runs on the phone through
    // CyberNeurova's relay, with its own sign-in's token (see `relay`).
    if let (true, Some(s)) = (local, &signin) {
        let s = s.clone();
        let base = s.config().base.clone();
        cn_core::api::botsection::set_host_account(&base, Arc::new(move || {
            let s = s.clone();
            Box::pin(async move { s.local_access().await })
        }));
    }
    let app = App {
        cfg: cfg.clone(),
        store: Arc::new(Mutex::new(HashMap::new())),
        client,
        registry,
        pool: pool.clone(),
        sandbox,
        local,
        user_sandbox,
        sandbox_active: Arc::new(std::sync::atomic::AtomicU64::new(projects::now())),
        vault: {
            let (dir, key_dir) = config::accounts_dirs(local, &cfg.state_dir);
            match accounts::Vault::open(dir, local, key_dir.as_deref()) {
                Ok(Some((v, from))) => {
                    log::info!("[cn_web] saved logins on (key from {})", match from {
                        accounts::KeyFrom::Env => "CN_ACCOUNTS_KEY".to_string(),
                        accounts::KeyFrom::File(p) => p.display().to_string(),
                    });
                    Some(Arc::new(v))
                }
                Ok(None) => {
                    log::info!("[cn_web] saved logins off: set CN_ACCOUNTS_KEY to turn them on");
                    None
                }
                Err(e) => {
                    log::error!("[cn_web] saved logins off: {e}");
                    diag::record(diag::Record::new(diag::Level::Error, "server", "accounts_off").msg(e));
                    None
                }
            }
        },
        programs: Arc::new(programs_api::Catalog::new(config::programs_dir(local, &cfg.state_dir))),
        signin: signin.clone(),
        device: relay::device_id(config::model_keys_paths(local, &cfg.state_dir).1.as_deref()),
        selftest: Arc::new(Mutex::new(None)),
        maintenance: Arc::new(maintenance::Maintenance::load(cfg.state_dir.join("maintenance.json"))),
        site_approvals: Arc::new(protected_api::Approvals::new(
            config::programs_dir(local, &cfg.state_dir).with_file_name("protected-approvals.json"),
            &cfg.protected.approval_keys,
            local,
        )),
        #[cfg(feature = "cloud")]
        billing: (!local && (cfg.billing.required || cfg.billing_secret.is_some())).then(|| {
            let store: Arc<dyn billing::Store> = match &pool {
                Some(pool) => Arc::new(billing::PgStore::new(pool.clone())),
                None => Arc::new(billing::FileStore::new(cfg.state_dir.join("billing.json"))),
            };
            log::info!("[cn_web] billing on (plans required: {})", cfg.billing.required);
            Arc::new(billing::Billing::new(
                store,
                cfg.billing_secret.clone().map(String::into_bytes),
                cfg.billing.required,
                cfg.billing.plans.clone(),
                cfg.billing.checkout_url.clone(),
            ))
        }),
        #[cfg(feature = "cloud")]
        gateway: match (&pool, &cfg.billing.gateway_url, &cfg.payment_api_key, &cfg.billing.webhook_url) {
            (Some(_), Some(url), Some(key), Some(hook)) if !local => {
                log::info!("[cn_web] slot billing on");
                Some(Arc::new(slot_billing::Gateway::new(
                    url.clone(),
                    key.clone(),
                    hook.clone(),
                    cfg.billing.return_url.clone().unwrap_or_else(|| "https://cnsecurity.cyberneurova.ai/#/targets".into()),
                )))
            }
            _ => None,
        },
        keys: if !cfg.own_model_keys {
            log::info!("[cn_web] own model keys off ([models] own_keys = false): runs use this server's models only");
            None
        } else {
            let (file, key_dir) = config::model_keys_paths(local, &cfg.state_dir);
            match model_keys::Sealer::open(local, key_dir.as_deref()) {
                Ok(Some((sealer, from))) => {
                    // A server with a database keeps keys there; else one sealed file.
                    let store: Arc<dyn model_keys::Store> = match &pool {
                        Some(pool) => Arc::new(model_keys::PgStore::new(pool.clone())),
                        None => Arc::new(model_keys::FileStore::new(file)),
                    };
                    log::info!("[cn_web] own model keys on (master key from {})", match from {
                        accounts::KeyFrom::Env => "CN_KEYS_KEY".to_string(),
                        accounts::KeyFrom::File(p) => p.display().to_string(),
                    });
                    Some(Arc::new(model_keys::Keys::new(store, sealer, local)))
                }
                Ok(None) => {
                    log::info!("[cn_web] own model keys off: set CN_KEYS_KEY to turn them on");
                    None
                }
                Err(e) => {
                    log::error!("[cn_web] own model keys off: {e}");
                    diag::record(diag::Record::new(diag::Level::Error, "server", "keys_off").msg(e));
                    None
                }
            }
        },
    };
    // Sign-ins survive restarts: kept encrypted with the saved-logins key.
    if let (Some(s), Some(v)) = (&app.signin, &app.vault) {
        s.persist(cfg.state_dir.join("signin-sessions.sealed"), v.clone());
    }
    if !local {
        // Jobs left in 'running' by the previous process will never finish; mark them now.
        if let Some(pool) = &pool {
            match db::cleanup_stale_jobs(pool).await {
                Ok(0) => {}
                Ok(n) => log::warn!("[cn_web] marked {n} in-flight job(s) as error (interrupted by restart)"),
                Err(e) => log::error!("[cn_web] stale job cleanup failed: {e}"),
            }
        }
        tokio::spawn(sweep_job_containers(app.sandbox.clone(), app.store.clone()));
        // Prove the sandboxes are as isolated as they should be.
        let (sandbox, slot, port) = (app.sandbox.clone(), app.selftest.clone(), cfg.bind.port());
        // Again every minute until it passes: the firewall is usually added
        // after the first start (it needs the network this start creates), and
        // runs open then without a restart.
        tokio::spawn(async move {
            loop {
                // A broken egress gateway turns itself off rather than every run.
                let report = selftest::run_or_fall_back(&sandbox, "cnsecurity-sandbox", port).await;
                selftest::record(&report);
                let ok = report.ok;
                *slot.lock().unwrap() = Some(report);
                if ok {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        });
        // Started during an update: the new build is in, carry on the paused runs.
        maintenance::resume_after_start(app.clone());
    }
    if let Some(user) = app.user_sandbox.clone() {
        if cfg.sandbox_idle_secs > 0 {
            tokio::spawn(stop_idle_sandbox(user, app.store.clone(), app.sandbox_active.clone(), cfg.sandbox_idle_secs));
        }
    }

    if ui_assets::has_build() {
        log::info!("[cn_web] serving the web UI build");
    } else {
        log::warn!("[cn_web] no web UI build (ui/dist); serving the fallback page. Build it with: npm --prefix ui run build");
    }

    let router = Router::new()
        .route("/health", get(health))
        // CN Security's own updates and installers (`releases.rs`): public.
        .route("/updates/:platform/:channel", get(releases::manifest))
        .route("/downloads", get(releases::downloads_page))
        .route("/downloads/:file", get(releases::download))
        .route("/v1/modes", get(list_modes))
        // New canonical routes
        .route("/v1/jobs", get(list_jobs).post(start_job))
        .route("/v1/jobs/:id/stream", get(stream_job))
        .route("/v1/projects", get(project_api::list_projects).post(project_api::create_project))
        .route("/v1/imports/git", post(imports::import_git))
        .route("/v1/imports/zip", post(imports::import_zip))
        .route("/v1/sessions", get(project_api::all_sessions))
        .route("/v1/findings", get(project_api::all_findings))
        .route("/v1/projects/:name/brief", get(project_api::get_brief).put(project_api::put_brief))
        .route("/v1/projects/:name/browser-sessions", get(project_api::browser_sessions).delete(project_api::forget_browser_sessions))
        .route("/v1/projects/:name/sessions", get(project_api::list_sessions).post(project_api::start_session))
        .route("/v1/projects/:name/sessions/:id", get(project_api::get_session).patch(project_api::update_session).delete(project_api::delete_session))
        .route("/v1/projects/:name/sessions/:id/move", post(project_api::move_session))
        .route("/v1/projects/:name/rename", post(project_api::rename_project))
        .route("/v1/projects/:name/delete", post(project_api::delete_project))
        .route("/v1/projects/:name/sessions/:id/turns", post(project_api::follow_up))
        .route("/v1/projects/:name/sessions/:id/resume", post(project_api::resume_session))
        .route("/v1/projects/:name/runs/:run/events", get(project_api::run_events))
        .route("/v1/projects/:name/runs/:run/approvals/:card", post(project_api::answer_run_card))
        .route("/v1/projects/:name/runs/:run/browser/frame", get(project_api::run_browser_frame))
        .route("/v1/projects/:name/runs/:run/browser/open", post(project_api::run_browser_open))
        .route("/v1/projects/:name/runs/:run/browser/input", post(project_api::run_browser_input))
        .route("/v1/projects/:name/runs/:run/traffic", get(project_api::run_traffic))
        .route("/v1/projects/:name/runs/:run/notes", post(project_api::run_note))
        .route("/v1/projects/:name/runs/:run/usage", get(project_api::run_usage))
        .route("/v1/projects/:name/usage", get(project_api::project_usage))
        .route("/v1/projects/:name/assets", get(project_api::project_assets))
        .route("/v1/projects/:name/related", get(project_api::related_hosts).post(project_api::add_related_host))
        .route("/v1/usage", get(project_api::all_usage))
        .route("/v1/projects/:name/runs/:run/ask", post(project_api::run_ask))
        .route("/v1/projects/:name/runs/:run/traffic/:n", get(project_api::run_exchange))
        .route("/v1/projects/:name/findings", get(project_api::project_findings))
        .route("/v1/projects/:name/chains", get(project_api::project_chains))
        .route("/v1/subdomains", get(subdomains::find))
        .route("/v1/subdomains/zone", post(subdomains::from_zone))
        .route("/v1/subdomains/cloudflare", post(subdomains::from_cloudflare))
        .route("/v1/projects/:name/discover", post(project_api::discover))
        .route("/v1/projects/:name/findings/export", get(findings_api::export))
        .route("/v1/projects/:name/findings/:id", axum::routing::patch(findings_api::update))
        .route("/v1/projects/:name/findings/:id/review", post(findings_api::review))
        .route("/v1/projects/:name/report", get(project_api::project_report))
        .route("/v1/projects/:name/files", get(project_api::project_files))
        .route("/v1/projects/:name/files/ask", post(project_api::ask_about_file))
        .route("/v1/projects/:name/attachments", post(attachments::upload))
        .route("/v1/projects/:name/view-ask", post(helper::view_ask))
        .route("/v1/projects/:name/patches", get(patches::list_patches))
        .route("/v1/projects/:name/patches/:run/:seq/undo", post(patches::undo_patch))
        .route("/v1/projects/:name/runs/:run/brief", post(helper::report_brief))
        .route("/v1/methods", get(methods_api::list).post(methods_api::save))
        .route("/v1/methods/import", post(methods_api::import))
        .route("/v1/methods/:category/:slug", delete(methods_api::remove))
        .route("/v1/methods/:category/:slug/approve", post(methods_api::approve))
        .route("/v1/methods/:category/:slug/discard", post(methods_api::discard))
        .route("/v1/projects/:name/view-ask/:id", get(helper::proposal).post(helper::decide_now))
        .route("/v1/projects/:name/file", get(project_api::project_file))
        .route("/v1/projects/:name/file/raw", get(project_api::project_file_raw))
        .route("/v1/projects/:name/views", get(project_api::project_views))
        .route("/v1/projects/:name/views/:id", get(project_api::project_view))
        .route("/v1/jobs/:id/files", get(list_files))
        .route("/v1/jobs/:id/file", get(read_file))
        .route("/v1/jobs/:id/findings", get(get_findings))
        .route("/v1/jobs/:id/report", get(get_report))
        .route("/v1/jobs/:id/cancel", post(cancel_job))
        .route("/v1/jobs/:id/approvals/:card", post(answer_job))
        .route("/v1/profiles", get(list_profiles))
        // Backwards-compat aliases
        .route("/v1/scans", post(start_scan))
        .route("/v1/scans/:id/stream", get(stream_job))
        .route("/v1/scans/:id/findings", get(get_findings))
        .route("/v1/me", get(signin::me))
        .route("/v1/protected", get(protected_api::list))
        .route("/v1/selftest", get(selftest_result))
        .route("/v1/notifications", get(notify::list).post(notify::add))
        .route("/v1/notifications/:id", axum::routing::delete(notify::remove))
        .route("/v1/protected/approvals", post(protected_api::add))
        .route("/auth/login", get(signin::login))
        .route("/auth/callback", get(signin::callback))
        .route("/callback", get(signin::callback))
        .route("/auth/logout", post(signin::logout))
        .route("/v1/programs", get(programs_api::list))
        .route("/v1/programs/refresh", post(programs_api::refresh))
        .route("/v1/programs/accounts", get(programs_api::accounts).post(programs_api::add_account))
        .route("/v1/programs/accounts/:id", axum::routing::delete(programs_api::delete_account))
        .route("/v1/programs/:platform/:handle", get(programs_api::detail))
        .route("/v1/programs/:platform/:handle/logo", get(programs_api::logo))
        .route("/v1/programs/:platform/:handle/disclosed", get(programs_api::disclosed))
        .route("/v1/models", get(keys_api::list_models))
        .route("/v1/model-keys", get(keys_api::list_keys).post(keys_api::add_key))
        .route("/v1/model-keys/policy", axum::routing::put(keys_api::set_policy))
        .route("/v1/model-keys/:id", axum::routing::patch(keys_api::update_key).delete(keys_api::delete_key))
        .route("/v1/model-keys/:id/test", post(keys_api::test_key))
        .route("/v1/model-keys/:id/sync", post(keys_api::sync_key))
        .route("/v1/accounts", get(project_api::list_accounts).post(project_api::create_account))
        .route("/v1/accounts/:id", axum::routing::patch(project_api::update_account).delete(project_api::delete_account))
        .route("/v1/accounts/:id/forget", post(project_api::forget_session))
        .route("/v1/diag/records", get(project_api::diag_records))
        .route("/v1/diag/summary", get(project_api::diag_summary))
        .route("/v1/diag/client", post(project_api::diag_client))
        .route("/v1/projects/:name/runs/:run/why", get(project_api::run_why))
        .route("/v1/local-models", get(local_models::list))
        .route("/v1/local-models/pulls", get(local_models::downloads))
        .route("/v1/local-models/check", get(local_models::check))
        .route("/v1/local-models/start", post(local_models::start))
        .route("/v1/local-models/pull", post(local_models::pull_now))
        .route("/v1/local-models/cancel", post(local_models::cancel))
        .route("/v1/local-models/use", post(local_models::use_now))
        .route("/v1/local-models/remove", post(local_models::remove))
        .route("/v1/local-models/lmstudio", post(local_models::connect_lm_studio))
        .route("/v1/update", get(updater::get))
        .route("/v1/update/check", post(updater::check_now))
        .route("/v1/update/install", post(updater::install_now))
        .route("/v1/notice", get(maintenance::public));
    // The cloud service's plans, companies, paid targets and operator pages.
    #[cfg(feature = "cloud")]
    let router = cloud::routes(router);
    let router = router
        // On the API routes only (not the UI's files), where the route template is known.
        .route_layer(axum::middleware::from_fn(log_requests))
        .fallback(ui_assets::serve)
        .with_state(app);
    // The local app has no login: only this computer's own pages may use it.
    let router = if local {
        router.layer(axum::middleware::from_fn(local_key::require)).layer(axum::middleware::from_fn(local_only))
    } else {
        router.layer(axum::middleware::from_fn(same_site_changes))
    };

    let listener = TcpListener::bind(cfg.bind).await?;
    log::info!("CN Security web host listening on {}", cfg.bind);
    diag::record(diag::Record::new(diag::Level::Info, "server", "start").data(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "local": local,
        "bind": cfg.bind.to_string(),
    })));
    if local {
        updater::watch();
    }
    tokio::select! {
        out = async { axum::serve(listener, router).await } => out?,
        // An update was installed: the host starts the new version.
        () = updater::restart_wanted() => {}
    }
    Ok(())
}

#[cfg(test)]
mod signin_client_tests {
    use super::signin_client_id;

    #[test]
    fn the_local_app_signs_in_with_its_own_client_unless_turned_off() {
        assert_eq!(signin_client_id(None, true).as_deref(), Some("cyberneurova_cnsecurity_desktop"));
        assert_eq!(signin_client_id(Some(" "), true), None);
        assert_eq!(signin_client_id(Some("other"), true).as_deref(), Some("other"));
        // A server never falls back to the public desktop client.
        assert_eq!(signin_client_id(None, false), None);
        assert_eq!(signin_client_id(Some("cyberneurova_cnsecurity_web"), false).as_deref(), Some("cyberneurova_cnsecurity_web"));
    }

    #[test]
    fn cn_security_never_signs_in_as_cyberneurova_desktop() {
        let id = cn_security::identity();
        assert_ne!(id.oauth_client_id, cn_core::auth::config::CLIENT_ID);
        assert_eq!(id.oauth_scopes, &["profile", "email", "subscription"]);
    }
}

#[cfg(test)]
mod local_only_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn app() -> axum::Router {
        axum::Router::new()
            .route("/v1/x", axum::routing::get(|| async { "ok" }).post(|| async { "ok" }))
            .layer(axum::middleware::from_fn(local_only))
    }

    async fn status(req: Request<Body>) -> u16 {
        app().oneshot(req).await.unwrap().status().as_u16()
    }

    #[test]
    fn customers_never_see_a_base_model_name() {
        let mut names = BTreeMap::new();
        names.insert("glm5.3".to_string(), "CyberNeurova Pro".to_string());
        assert_eq!(shown_model(&names, "glm5.3"), "CyberNeurova Pro");
        assert_eq!(shown_model(&names, "cyberneurova:glm5.3"), "CyberNeurova Pro");
        assert_eq!(shown_model(&BTreeMap::new(), "qwen3-coder"), "a CyberNeurova model");
        assert_eq!(shown_model(&names, "anthropic:claude-x"), "anthropic:claude-x", "a person's own provider model keeps its name");
    }

    #[test]
    fn loopback_names_with_and_without_ports() {
        for h in ["127.0.0.1:7700", "localhost:7700", "[::1]:7700", "LOCALHOST", "http://127.0.0.1:7700", "127.0.0.1"] {
            assert!(is_loopback_host(h), "{h}");
        }
        for h in ["evil.example:7700", "127.0.0.1.evil.example", "localhost.evil.example:7700", "[::2]:7700", "0.0.0.0:7700", ""] {
            assert!(!is_loopback_host(h), "{h}");
        }
    }

    #[tokio::test]
    async fn a_rebinding_site_and_cross_site_changes_are_refused() {
        let get = |host: &str| Request::get("/v1/x").header("host", host).body(Body::empty()).unwrap();
        assert_eq!(status(get("127.0.0.1:7700")).await, 200);
        assert_eq!(status(get("localhost:7700")).await, 200);
        assert_eq!(status(get("evil.example:7700")).await, 403, "DNS rebinding: another name");
        let post = |origin: Option<&str>, site: Option<&str>| {
            let mut r = Request::post("/v1/x").header("host", "127.0.0.1:7700");
            if let Some(o) = origin {
                r = r.header("origin", o);
            }
            if let Some(s) = site {
                r = r.header("sec-fetch-site", s);
            }
            r.body(Body::empty()).unwrap()
        };
        assert_eq!(status(post(Some("http://127.0.0.1:7700"), Some("same-origin"))).await, 200, "the app's own page");
        assert_eq!(status(post(None, None)).await, 200, "the CLI or curl");
        assert_eq!(status(post(Some("https://evil.example"), Some("cross-site"))).await, 403);
        assert_eq!(status(post(Some("null"), None)).await, 403, "a sandboxed page");
        assert_eq!(status(post(None, Some("cross-site"))).await, 403);
    }
}

/// Isolation between people on a server: nothing of one person's reaches
/// another, whatever the route.
#[cfg(test)]
mod isolation_tests {
    use super::*;

    #[test]
    fn one_persons_runs_are_never_anothers() {
        let (a, b) = (uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2));
        assert!(owns(false, a, a));
        assert!(!owns(false, b, a), "a server never shows A's run to B");
        assert!(owns(true, b, a), "the local app has one person");
    }

    #[test]
    fn each_person_has_their_own_folders() {
        let state = std::path::Path::new("/srv/cn");
        let (a, b) = (uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2));
        let (pa, pb) = (project_api::user_projects_dir(state, a), project_api::user_projects_dir(state, b));
        assert_ne!(pa, pb);
        assert!(!pa.starts_with(&pb) && !pb.starts_with(&pa), "neither is inside the other");
        // A project name can't reach out of its person's folder.
        for bad in ["..", "../x", "x/../../y", "/etc", "a/b", "."] {
            assert!(!projects::valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn saved_logins_are_never_shared_between_people() {
        let dir = tempfile::tempdir().unwrap();
        let (v, _) = accounts::Vault::open(dir.path().join("accounts"), true, Some(dir.path())).unwrap().unwrap();
        let v = Arc::new(v);
        v.update("user-a", |l| {
            l.push(accounts::Stored {
                id: "1".into(), name: "shop-admin".into(), login_url: "https://shop.test/login".into(),
                username: "a@shop.test".into(), password: "a-secret-pw".into(), otp_secret: None, notes: String::new(),
                created: 1, updated: 1, last_used: None, session: None, session_saved: None, status: None,
            });
            Ok(())
        })
        .unwrap();
        // B's run, scoped to the same site, sees none of A's logins.
        use cn_core::browser_logins::Logins as _;
        let b_run = accounts::RunLogins::new(v.clone(), "user-b".into(), diag::RunCtx::default(), |_| true);
        assert!(b_run.accounts().is_empty());
        assert!(b_run.credentials("shop-admin").is_err());
        assert!(b_run.session("shop-admin").is_none());
        // A's file, copied over B's, doesn't open as B's.
        std::fs::copy(dir.path().join("accounts/user-a.vault"), dir.path().join("accounts/user-b.vault")).unwrap();
        assert!(v.list("user-b").is_err());
    }
}

#[cfg(test)]
mod event_log_tests {
    use super::{EventLog, ScanEvent};

    #[test]
    fn a_late_subscriber_gets_the_past_then_the_live_events() {
        let log = EventLog::new();
        log.send(ScanEvent::Phase { name: "plan".into() });
        log.send(ScanEvent::Delta { text: "tok".into() });
        let (past, mut rx) = log.subscribe();
        log.send(ScanEvent::Notice { message: "later".into() });
        assert_eq!(past.len(), 1, "deltas are not replayed");
        assert!(past[0].contains("\"plan\""));
        assert!(rx.try_recv().unwrap().contains("later"));
        assert!(rx.try_recv().is_err());
    }
}

#[cfg(test)]
mod request_tests {
    use super::{job_time_limit, resolve_mode, resolve_run_mode, Approvals};
    use cn_core::engine::RunMode;

    #[test]
    fn a_web_run_is_autonomous_by_default_and_can_never_bypass() {
        let mode = |m: Option<&str>| resolve_run_mode(m).map(|a| (a.mode, a.autonomous, a.name()));
        assert_eq!(mode(None), Ok((RunMode::Auto, true, "autonomous")));
        assert_eq!(mode(Some(" ")), Ok((RunMode::Auto, true, "autonomous")));
        assert_eq!(mode(Some("autonomous")), Ok((RunMode::Auto, true, "autonomous")));
        assert_eq!(mode(Some("auto")), Ok((RunMode::Auto, false, "auto")));
        assert_eq!(mode(Some("ask")), Ok((RunMode::Ask, false, "ask")));
        assert_eq!(mode(Some("plan")), Ok((RunMode::Plan, false, "plan")));
        assert_eq!(mode(Some("manual-edit")), Ok((RunMode::ManualEdit, false, "manual-edit")));
        assert_eq!(mode(Some("critical-edits")), Ok((RunMode::Auto, true, "critical-edits")), "on its own, critical patches ask");
        assert_eq!(resolve_run_mode(None), Ok(Approvals::AUTONOMOUS));
        for bypass in ["bypass", "Bypass", "yolo"] {
            assert!(resolve_run_mode(Some(bypass)).is_err(), "{bypass} was accepted");
        }
        assert!(resolve_run_mode(Some("whatever")).is_err());
    }

    #[test]
    fn the_mode_is_one_of_three_or_read_from_the_request() {
        assert_eq!(resolve_mode(None, "check the login form", &[]), Ok("offensive"));
        assert_eq!(resolve_mode(Some(" "), "explain what this binary does", &[]), Ok("research"));
        assert_eq!(resolve_mode(None, "harden our headers", &[]), Ok("defensive"));
        assert_eq!(resolve_mode(Some("defensive"), "explain", &[]), Ok("defensive"));
        assert_eq!(resolve_mode(Some("research"), "", &[]), Ok("research"));
        assert!(resolve_mode(Some("Bypass"), "", &[]).is_err());
        // One choice for testing: the target picks the method.
        use crate::classifier::DomainLabel::*;
        assert_eq!(resolve_mode(Some("security"), "review it", &[Codebase]), Ok("defensive"), "source code is audited");
        assert_eq!(resolve_mode(Some("security"), "", &[Web]), Ok("offensive"));
        assert_eq!(resolve_mode(Some("security"), "", &[Network]), Ok("offensive"));
        assert_eq!(resolve_mode(Some("security"), "", &[Binary]), Ok("offensive"), "a binary is reversed");
        assert_eq!(resolve_mode(Some("security"), "", &[]), Ok("offensive"));
    }

    #[test]
    fn a_requested_time_limit_stays_within_the_servers() {
        assert_eq!(job_time_limit(None, 1800), Ok(1800));
        assert_eq!(job_time_limit(Some(60), 1800), Ok(60));
        assert_eq!(job_time_limit(Some(1800), 1800), Ok(1800));
        for bad in [0, 59, 1801, u64::MAX] {
            assert!(job_time_limit(Some(bad), 1800).is_err(), "{bad} was accepted");
        }
    }
}

#[cfg(test)]
mod ui_tests {
    #[test]
    fn the_local_ui_has_the_job_form() {
        assert!(super::INDEX_HTML.contains("id=\"job-form\""));
        assert!(super::INDEX_HTML.contains("/v1/jobs"));
    }

    /// The page is served to a machine that may be offline, and it must not
    /// call out to anyone: one file, nothing loaded from elsewhere.
    #[test]
    fn the_ui_loads_nothing_from_outside() {
        let page = super::INDEX_HTML;
        for loader in ["<link", "<script src", "<img", "<iframe", "@import", "url("] {
            assert!(!page.contains(loader), "the page loads an outside resource with {loader:?}");
        }
    }

    /// Model and target text reaches this page (findings, the report, live
    /// output). It is placed as text, never parsed as HTML.
    #[test]
    fn the_ui_never_parses_text_as_html() {
        let page = super::INDEX_HTML;
        for sink in ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("] {
            assert!(!page.contains(sink), "the page uses {sink}");
        }
    }

    #[test]
    fn the_ui_has_both_themes() {
        let page = super::INDEX_HTML;
        assert!(page.contains("--bg: #faf9f5"), "the light theme is missing");
        assert!(page.contains("[data-theme=\"dark\"]"), "the dark theme is missing");
    }
}

#[cfg(test)]
mod diag_capture_tests {
    use super::*;

    #[test]
    fn a_runs_events_become_log_records() {
        let dir = tempfile::tempdir().unwrap();
        let log = diag::init(dir.path().to_path_buf());
        let tx = EventLog::new();
        let run = format!("t-{}", uuid::Uuid::new_v4());
        tx.set_ctx(diag::RunCtx { run: run.clone(), user: Some("u".into()), ..Default::default() });
        let failed = |name: &str, message: &str| ScanEvent::ToolResult {
            name: name.into(),
            ok: false,
            added: 0,
            removed: 0,
            detail: Some(WebDetail::Error { message: message.into() }),
        };
        tx.send(ScanEvent::ToolStarted { name: "WebFetch".into(), target: None, label: None });
        tx.send(failed("WebFetch", "target `evil.test` is outside the engagement scope"));
        tx.send(failed("ShellExec", "command not found: foo"));
        tx.send(ScanEvent::Notice { message: "The server is slow to respond \u{2014} still waiting (45s).".into() });
        tx.send(ScanEvent::Notice { message: "Working\u{2026} (step 2: 8s)".into() });
        tx.send(ScanEvent::Notice { message: "Paused: the 30-minute limit was reached".into() });
        tx.send(ScanEvent::Delta { text: "streaming text".into() });
        let recs = log.query(&diag::Filter { days: 1, run: Some(run.clone()), ..Default::default() }, 100);
        let seen: Vec<String> = recs.iter().rev().map(|r| format!("{}/{}", r.area, r.event)).collect();
        assert_eq!(seen, ["scope/refused", "tool/failed", "model/slow", "run/paused"], "heartbeats and text are not kept");
        let refused = recs.iter().find(|r| r.event == "refused").unwrap();
        assert!(refused.ms.is_some(), "a step's time is measured from its start");
        assert_eq!(refused.data.as_ref().unwrap()["tool"], "WebFetch");
        assert_eq!(tx.pause_reason().as_deref(), Some("the 30-minute limit was reached"));
        assert_eq!(refusal_area("The person denied this step"), Some("approval"));
        assert_eq!(refusal_area("connection reset"), None);
        assert!(model_trouble("Couldn't reach the server \u{2014} Retrying (1/8)") && !model_trouble("Fetching example.com"));
    }
}
