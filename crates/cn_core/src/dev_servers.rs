//! Named dev servers for a project: what the Web panel's Servers menu, the Session
//! rail and the agent's `DevServer` tool all share.
//!
//! A background shell job belongs to one run and is capped at hours. A server is the
//! user's: it's defined per folder, outlives any run, and is stopped by hand or when
//! the app quits. It runs through the same spawn as a background job, so it's in the
//! app's job object, follows the chat's environment (`wsl://`, `ssh://`) and gets the
//! same safety checks.
//!
//! Definitions live in `<account>/dev-servers.json`. Nothing here runs until someone
//! starts it; [`detect`] only reads project files to suggest servers.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};

const LOG_MAX_LINES: usize = 2000;
const LOG_LINE_MAX_CHARS: usize = 2000;
/// With no port to confirm, a server still alive after this long counts as running.
const NO_PORT_SETTLE_SECS: u64 = 15;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerDef {
    pub id: String,
    pub name: String,
    pub command: String,
    /// The port it should listen on, when known. Else it's read from its output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The folder it runs in: a local path or an environment URI.
    pub workdir: String,
}

/// A server and how it's doing now.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerInfo {
    #[serde(flatten)]
    pub def: ServerDef,
    /// stopped | starting | running | exited | failed
    pub state: &'static str,
    /// The port it's listening on, once seen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_port: Option<u16>,
    /// What to open in the browser. Absent for SSH: the port is on the other machine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Who started it: "you", or "agent".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

/// A server suggested by the project's files. Not saved or run until chosen.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedServer {
    pub name: String,
    pub command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub workdir: String,
}

struct Status {
    state: &'static str,
    port: Option<u16>,
    started_by: String,
    started_at_ms: i64,
    exit_code: Option<i32>,
}

struct Live {
    status: Arc<Mutex<Status>>,
    logs: Arc<Mutex<VecDeque<String>>>,
    stop: Arc<AtomicBool>,
}

static LIVE: LazyLock<Mutex<HashMap<String, Live>>> = LazyLock::new(Default::default);
/// One write at a time to the definitions file.
static DEFS: Mutex<()> = Mutex::new(());
/// Its own runtime: a server outlives the run (and that run's runtime) that started it.
static RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("dev-servers")
        .enable_all()
        .build()
        .expect("dev server runtime")
});

fn live() -> std::sync::MutexGuard<'static, HashMap<String, Live>> {
    LIVE.lock().unwrap_or_else(|p| p.into_inner())
}

fn is_active(state: &str) -> bool {
    matches!(state, "starting" | "running")
}

// ── Definitions ──────────────────────────────────────────────────────────────

fn defs_path() -> Option<PathBuf> {
    crate::paths::account_dir().map(|d| d.join("dev-servers.json"))
}

fn all_defs() -> Vec<ServerDef> {
    defs_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn write_defs(defs: &[ServerDef]) -> Result<(), String> {
    let path = defs_path().ok_or("Sign in to save servers.")?;
    let json = serde_json::to_vec_pretty(defs).map_err(|e| e.to_string())?;
    std::fs::write(path, json).map_err(|e| e.to_string())
}

fn normal(dir: &str) -> String {
    let d = dir.replace('\\', "/");
    let d = d.trim_end_matches('/');
    if cfg!(windows) && !d.contains("://") { d.to_lowercase() } else { d.to_string() }
}

/// Is `dir` the project folder or a folder inside it?
fn belongs_to(dir: &str, project: &str) -> bool {
    let (d, p) = (normal(dir), normal(project));
    d == p || d.strip_prefix(&p).is_some_and(|rest| rest.starts_with('/'))
}

/// Save a server (the same name in the same folder is replaced).
pub fn add(name: &str, command: &str, port: Option<u16>, workdir: &str) -> Result<ServerDef, String> {
    let (name, command) = (name.trim(), command.trim());
    if name.is_empty() || command.is_empty() {
        return Err("A server needs a name and a command.".into());
    }
    let _g = DEFS.lock().unwrap_or_else(|p| p.into_inner());
    let mut defs = all_defs();
    let same = |d: &ServerDef| d.name.eq_ignore_ascii_case(name) && normal(&d.workdir) == normal(workdir);
    let id = defs.iter().find(|d| same(d)).map(|d| d.id.clone()).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    defs.retain(|d| !same(d));
    let def = ServerDef { id, name: name.to_string(), command: command.to_string(), port, workdir: workdir.to_string() };
    defs.insert(0, def.clone());
    write_defs(&defs)?;
    Ok(def)
}

/// Forget a server, stopping it first.
pub async fn remove(id: &str) -> Result<(), String> {
    stop(id).await;
    live().remove(id);
    let _g = DEFS.lock().unwrap_or_else(|p| p.into_inner());
    let mut defs = all_defs();
    defs.retain(|d| d.id != id);
    write_defs(&defs)
}

fn info_for(def: ServerDef) -> ServerInfo {
    let map = live();
    let Some(l) = map.get(&def.id) else {
        return ServerInfo { def, state: "stopped", live_port: None, url: None, started_by: None, started_at_ms: None, exit_code: None };
    };
    let s = l.status.lock().unwrap_or_else(|p| p.into_inner());
    let active = is_active(s.state);
    let here = crate::environment::ports_reach_localhost(&def.workdir);
    let url = s.port.filter(|_| active && here).map(|p| format!("http://localhost:{p}"));
    ServerInfo {
        state: s.state,
        live_port: s.port.filter(|_| active),
        url,
        started_by: Some(s.started_by.clone()),
        started_at_ms: Some(s.started_at_ms),
        exit_code: s.exit_code,
        def,
    }
}

/// This project's servers, running ones first.
pub fn list(project: &str) -> Vec<ServerInfo> {
    let mut out: Vec<ServerInfo> =
        all_defs().into_iter().filter(|d| belongs_to(&d.workdir, project)).map(info_for).collect();
    out.sort_by_key(|i| !is_active(i.state));
    out
}

fn def_by_id(id: &str) -> Option<ServerDef> {
    all_defs().into_iter().find(|d| d.id == id)
}

/// The latest `limit` log lines, oldest first.
pub fn logs(id: &str, limit: usize) -> Vec<String> {
    let map = live();
    let Some(l) = map.get(id) else { return Vec::new() };
    let lines = l.logs.lock().unwrap_or_else(|p| p.into_inner());
    lines.iter().skip(lines.len().saturating_sub(limit)).cloned().collect()
}

// ── Running ──────────────────────────────────────────────────────────────────

fn port_answers(port: u16) -> bool {
    let timeout = Duration::from_millis(300);
    ["127.0.0.1", "[::1]"].iter().any(|host| {
        format!("{host}:{port}")
            .parse()
            .is_ok_and(|addr| std::net::TcpStream::connect_timeout(&addr, timeout).is_ok())
    })
}

fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.next() == Some('[') {
                for e in chars.by_ref() {
                    if e.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

static PORT_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1?\]|\bport)[:\s=]+(\d{2,5})\b").expect("port regex")
});

/// Is a server this app started listening on this port right now?
pub(crate) fn is_live_port(port: u16) -> bool {
    // A server still starting has no port from its output yet, but its definition
    // may name one.
    let defs = all_defs();
    live().iter().any(|(id, l)| {
        let s = l.status.lock().unwrap_or_else(|p| p.into_inner());
        is_active(s.state) && (s.port == Some(port) || defs.iter().any(|d| d.id == *id && d.port == Some(port)))
    })
}

/// The port a server's log line announces, if any.
pub(crate) fn port_in_line(line: &str) -> Option<u16> {
    let clean = strip_ansi(line);
    PORT_RE.captures(&clean)?.get(1)?.as_str().parse().ok().filter(|p| *p > 0)
}

fn pump<R>(reader: Option<R>, logs: Arc<Mutex<VecDeque<String>>>, seen: Arc<Mutex<Option<u16>>>) -> tokio::task::JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let Some(reader) = reader else { return };
        let mut lines = BufReader::new(reader);
        let mut buf = Vec::new();
        // Whole lines only, so a multi-byte character is never split.
        while matches!(lines.read_until(b'\n', &mut buf).await, Ok(n) if n > 0) {
            let text = String::from_utf8_lossy(&buf);
            let text = strip_ansi(text.trim_end());
            buf.clear();
            let port = port_in_line(&text);
            if port.is_some() {
                let mut s = seen.lock().unwrap_or_else(|p| p.into_inner());
                if s.is_none() {
                    *s = port;
                }
            }
            let short: String = text.chars().take(LOG_LINE_MAX_CHARS).collect();
            let mut l = logs.lock().unwrap_or_else(|p| p.into_inner());
            if l.len() >= LOG_MAX_LINES {
                l.pop_front();
            }
            l.push_back(short);
        }
    })
}

/// Start a server. Already running is fine; that's what you get back.
pub async fn start(id: &str, started_by: &str) -> Result<ServerInfo, String> {
    let def = def_by_id(id).ok_or("That server no longer exists.")?;
    log::info!("[dev_servers] start {id} by {started_by}: {:?}", def.command);
    if live().get(id).is_some_and(|l| is_active(l.status.lock().unwrap_or_else(|p| p.into_inner()).state)) {
        return Ok(info_for(def));
    }
    if let Some(reason) = crate::memory_guard::pressure() {
        return Err(reason);
    }
    let not_here = !crate::environment::ports_reach_localhost(&def.workdir);
    if let Some(port) = def.port.filter(|_| !not_here) {
        let taken = tokio::task::spawn_blocking(move || port_answers(port)).await.unwrap_or(false);
        if taken {
            return Err(format!("Port {port} is already in use. Stop what's using it, or change this server's port."));
        }
    }

    let status = Arc::new(Mutex::new(Status {
        state: "starting",
        port: None,
        started_by: started_by.to_string(),
        started_at_ms: chrono::Utc::now().timestamp_millis(),
        exit_code: None,
    }));
    let logs: Arc<Mutex<VecDeque<String>>> = Arc::default();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let (command, workdir, wanted) = (def.command.clone(), def.workdir.clone(), def.port);
    // Spawned inside the server runtime: it owns the process's reaper.
    let crate::tools::shell_exec::ServerProcess { mut child, stdout: out, stderr: err } = RUNTIME
        .spawn(async move { crate::tools::shell_exec::spawn_server_process(&command, &workdir).await })
        .await
        .map_err(|e| e.to_string())??;
    let pid = child.id();
    let cmd_label = def.command.clone();
    live().insert(id.to_string(), Live { status: status.clone(), logs: logs.clone(), stop: stop_flag.clone() });

    // `wait` closes stdin, and in a container that ends the command.
    let hold_stdin = child.stdin.take();
    let (st, lg, stop) = (status, logs, stop_flag);
    RUNTIME.spawn(async move {
        let _hold_stdin = hold_stdin;
        if let Some(pid) = pid {
            crate::memory_guard::track(pid, &cmd_label);
        }
        let seen: Arc<Mutex<Option<u16>>> = Arc::new(Mutex::new(wanted));
        let readers = [pump(out, lg.clone(), seen.clone()), pump(err, lg, seen.clone())];
        let started = tokio::time::Instant::now();
        let mut poll = tokio::time::interval(Duration::from_millis(500));
        let end = loop {
            tokio::select! {
                r = child.wait() => break r.ok().and_then(|s| s.code()).map_or(("failed", None), |c| (if c == 0 { "exited" } else { "failed" }, Some(c))),
                _ = poll.tick() => {
                    if stop.load(Ordering::SeqCst) {
                        log::info!("[dev_servers] stopping {cmd_label:?}");
                        crate::agent_job::kill_tree(&mut child);
                        let _ = child.wait().await;
                        break ("stopped", None);
                    }
                    let waiting = st.lock().unwrap_or_else(|p| p.into_inner()).state == "starting";
                    if !waiting {
                        continue;
                    }
                    let port = *seen.lock().unwrap_or_else(|p| p.into_inner());
                    let up = match port {
                        // SSH: the port is on the other machine, so its word is all there is.
                        Some(_) if not_here => true,
                        Some(p) => tokio::task::spawn_blocking(move || port_answers(p)).await.unwrap_or(false),
                        None => started.elapsed() > Duration::from_secs(NO_PORT_SETTLE_SECS),
                    };
                    if up {
                        let mut s = st.lock().unwrap_or_else(|p| p.into_inner());
                        s.state = "running";
                        s.port = port;
                    }
                }
            }
        };
        if let Some(pid) = pid {
            crate::memory_guard::finished(pid);
        }
        {
            let mut s = st.lock().unwrap_or_else(|p| p.into_inner());
            s.state = end.0;
            s.exit_code = end.1;
        }
        // A process the server started can hold the pipes open; don't wait on it forever.
        for r in readers {
            let abort = r.abort_handle();
            if tokio::time::timeout(Duration::from_secs(2), r).await.is_err() {
                abort.abort();
            }
        }
    });
    Ok(info_for(def))
}

/// Stop a server and wait for it to end (bounded).
pub async fn stop(id: &str) {
    log::info!("[dev_servers] stop requested for {id}");
    let status = {
        let map = live();
        let Some(l) = map.get(id) else { return };
        l.stop.store(true, Ordering::SeqCst);
        l.status.clone()
    };
    for _ in 0..50 {
        if !is_active(status.lock().unwrap_or_else(|p| p.into_inner()).state) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    log::warn!("[dev_servers] {id} didn't stop within 5 s");
}

pub async fn restart(id: &str, started_by: &str) -> Result<ServerInfo, String> {
    stop(id).await;
    start(id, started_by).await
}

/// Stop every running server. Returns how many there were.
pub async fn stop_all() -> usize {
    let ids: Vec<String> = live()
        .iter()
        .filter(|(_, l)| is_active(l.status.lock().unwrap_or_else(|p| p.into_inner()).state))
        .map(|(id, _)| id.clone())
        .collect();
    let n = ids.len();
    for id in ids {
        stop(&id).await;
    }
    n
}

/// The account in use changed or was only confirmed. Confirming happens on every
/// session restore and page load, and must leave running servers alone; signing out
/// or switching stops them, since the next account's servers aren't these.
pub fn on_account(sub: Option<&str>) {
    static LAST: Mutex<Option<String>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
    if account_really_changed(last.as_deref(), sub) {
        log::info!("[dev_servers] account changed: stopping servers");
        for l in live().values() {
            l.stop.store(true, Ordering::SeqCst);
        }
    }
    *last = sub.map(str::to_string);
}

fn account_really_changed(last: Option<&str>, now: Option<&str>) -> bool {
    last.is_some() && last != now
}

// ── Detection ────────────────────────────────────────────────────────────────

fn detect_in(dir: &Path, workdir: &str, label: &str, out: &mut Vec<DetectedServer>) {
    let prefix = if label.is_empty() { String::new() } else { format!("{label} ") };
    let mut push = |name: String, command: String, port: Option<u16>| {
        out.push(DetectedServer { name: format!("{prefix}{name}"), command, port, workdir: workdir.to_string() });
    };
    if let Some(pkg) = std::fs::read_to_string(dir.join("package.json")).ok().and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()) {
        let runner = if dir.join("pnpm-lock.yaml").exists() {
            "pnpm"
        } else if dir.join("yarn.lock").exists() {
            "yarn"
        } else if dir.join("bun.lockb").exists() || dir.join("bun.lock").exists() {
            "bun run"
        } else {
            "npm run"
        };
        if let Some(scripts) = pkg.get("scripts").and_then(|s| s.as_object()) {
            for name in ["dev", "start", "serve", "preview"] {
                if let Some(body) = scripts.get(name).and_then(|b| b.as_str()) {
                    push(name.to_string(), format!("{runner} {name}"), port_in_script(body));
                }
            }
        }
    }
    if dir.join("manage.py").exists() {
        push("django".into(), "python manage.py runserver".into(), Some(8000));
    }
    if dir.join("Cargo.toml").exists() && dir.join("src/main.rs").exists() {
        push("cargo run".into(), "cargo run".into(), None);
    }
    if dir.join("go.mod").exists() && dir.join("main.go").exists() {
        push("go run".into(), "go run .".into(), None);
    }
    for f in ["compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"] {
        if dir.join(f).exists() {
            push("compose".into(), "docker compose up".into(), None);
            break;
        }
    }
}

fn port_in_script(body: &str) -> Option<u16> {
    static RE: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"(?:--port[= ]|-p |PORT=)(\d{2,5})").expect("script port regex"));
    RE.captures(body)?.get(1)?.as_str().parse().ok()
}

/// What this folder could run, from its files: the folder itself and its direct
/// subfolders (`frontend/`, `backend/`). Local folders only; a remote one is read
/// through the agent or added by hand.
pub fn detect(project: &str) -> Vec<DetectedServer> {
    if crate::environment::parse(project).is_some() {
        return Vec::new();
    }
    let root = Path::new(project);
    let mut out = Vec::new();
    detect_in(root, project, "", &mut out);
    if let Ok(entries) = std::fs::read_dir(root) {
        let mut subs: Vec<_> = entries.flatten().filter(|e| e.path().is_dir()).collect();
        subs.sort_by_key(|e| e.file_name());
        for e in subs {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || matches!(name.as_str(), "node_modules" | "target" | "dist" | "build" | "vendor") {
                continue;
            }
            detect_in(&e.path(), &e.path().to_string_lossy(), &name, &mut out);
        }
    }
    let known: Vec<(String, String)> =
        all_defs().into_iter().map(|d| (normal(&d.workdir), d.command)).collect();
    out.retain(|d| !known.iter().any(|(w, c)| *w == normal(&d.workdir) && *c == d.command));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_port_is_read_from_common_server_output() {
        assert_eq!(port_in_line("  \u{1b}[32m➜\u{1b}[39m  Local:   http://localhost:\u{1b}[1m5173\u{1b}[22m/"), Some(5173));
        assert_eq!(port_in_line("Listening on 0.0.0.0:8080"), Some(8080));
        assert_eq!(port_in_line("Server running at http://127.0.0.1:3000/"), Some(3000));
        assert_eq!(port_in_line("listening on port 4000"), Some(4000));
        assert_eq!(port_in_line("Starting development server..."), None);
        assert_eq!(port_in_line("compiled 1200 modules in 8080ms"), None);
    }

    #[test]
    fn confirming_the_same_account_leaves_servers_running() {
        assert!(!account_really_changed(None, Some("a")), "the first sign-in of this launch");
        assert!(!account_really_changed(Some("a"), Some("a")), "a page load");
        assert!(account_really_changed(Some("a"), Some("b")), "a switch");
        assert!(account_really_changed(Some("a"), None), "a sign-out");
    }

    #[test]
    fn folders_belong_to_their_project_and_no_other() {
        assert!(belongs_to("/a/app", "/a/app/"));
        assert!(belongs_to("/a/app/web", "/a/app"));
        assert!(!belongs_to("/a/app-two", "/a/app"));
        assert!(belongs_to("wsl://Ubuntu/home/me/app", "wsl://Ubuntu/home/me"));
    }

    #[test]
    fn servers_are_suggested_from_project_files() {
        let scratch = crate::test_support::ScratchDir::new("cn_detect");
        let dir = scratch.path();
        std::fs::create_dir_all(dir.join("frontend")).unwrap();
        std::fs::create_dir_all(dir.join("node_modules/x")).unwrap();
        std::fs::write(dir.join("node_modules/x/package.json"), r#"{"scripts":{"dev":"x"}}"#).unwrap();
        std::fs::write(dir.join("frontend/package.json"), r#"{"scripts":{"dev":"vite --port 5193","test":"x"}}"#).unwrap();
        std::fs::write(dir.join("frontend/pnpm-lock.yaml"), "").unwrap();
        std::fs::write(dir.join("manage.py"), "").unwrap();
        let mut found = detect(&dir.to_string_lossy());
        found.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].name, "django");
        assert_eq!(found[1].name, "frontend dev");
        assert_eq!(found[1].command, "pnpm dev");
        assert_eq!(found[1].port, Some(5193));
    }

    /// A real process, start to stop: its log and port are seen, and stopping it
    /// really ends it. `start` needs a saved definition, so this drives the pieces
    /// under it with a server of its own.
    #[tokio::test]
    async fn a_real_server_is_tracked_and_stopped() {
        let scratch = crate::test_support::ScratchDir::new("cn_server");
        let dir = scratch.path().to_string_lossy().to_string();
        // Find a free port, then serve on it with what every dev machine here has.
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let script = format!(
            "import http.server,socketserver;print('listening on port {port}',flush=True);socketserver.TCPServer(('127.0.0.1',{port}),http.server.SimpleHTTPRequestHandler).serve_forever()"
        );
        std::fs::write(scratch.path().join("srv.py"), script).unwrap();
        let python = if cfg!(windows) { "python" } else { "python3" };
        let probe = std::process::Command::new(python).arg("--version").output();
        if !probe.is_ok_and(|o| o.status.success()) {
            eprintln!("skipped: no python here");
            return;
        }
        let crate::tools::shell_exec::ServerProcess { mut child, stdout, .. } =
            crate::tools::shell_exec::spawn_server_process(&format!("{python} srv.py"), &dir).await.unwrap();
        let logs: Arc<Mutex<VecDeque<String>>> = Arc::default();
        let seen: Arc<Mutex<Option<u16>>> = Arc::default();
        let _reader = pump(stdout, logs.clone(), seen.clone());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while tokio::time::Instant::now() < deadline && !port_answers(port) {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(port_answers(port), "the server came up");
        assert_eq!(*seen.lock().unwrap(), Some(port), "its port was read from its output");
        crate::agent_job::kill_tree(&mut child);
        let _ = child.wait().await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!port_answers(port), "stopping it freed the port");
    }
}
