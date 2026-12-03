//! `EnsureTool` — find a program wherever it is on this computer. Backed by the
//! [`toolbox`] registry.
//!
//!
//! On install failure it returns the command it tried + the docs URL so the
//! agent can fall back (different method, manual steps, or ask the user).

use super::{toolbox, Tool, ToolResult};

pub struct EnsureTool;

impl EnsureTool {
    pub fn new() -> Self {
        Self
    }
}

impl Default for EnsureTool {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(serde::Deserialize)]
struct Args {
    tool: String,
    /// Install it on this computer. The user is asked first.
    #[serde(default, deserialize_with = "super::lenient::boolean")]
    install: bool,
}

#[async_trait::async_trait]
impl Tool for EnsureTool {
    fn name(&self) -> &'static str {
        "EnsureTool"
    }

    fn description(&self) -> &'static str {
        "Find a program on this computer, wherever it is: with this app, on PATH, in \
         installed apps, or inside WSL. Pass any program name as {tool}. You get its \
         path and how to run it (programs run with ShellExec). It only looks, and never \
         installs on its own. Only if it found nothing usable and the task needs it, \
         call again with install: true: the user is asked first, then known programs \
         (nmap, ghidra, rizin, adb, scrcpy, apktool...) install through the OS package \
         manager."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"tool": "nmap", "install": false}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let (key, install) = match serde_json::from_value::<Args>(args) {
            Ok(a) => (a.tool.trim().to_lowercase(), a.install),
            Err(_) => return err("missing 'tool' arg (e.g. {\"tool\": \"nmap\"})"),
        };
        if !toolbox::valid_program_name(&key) {
            return err("'tool' must be a plain program name, like nmap");
        }
        let t = toolbox::find(&key);

        // Already here → nothing to do.
        let names: Vec<&str> = t.map(|t| t.exes.to_vec()).unwrap_or_else(|| vec![key.as_str()]);
        if let Some((path, place)) = names.iter().find_map(|n| toolbox::locate(n)) {
            return ok(serde_json::json!({
                "tool": key,
                "installed": true,
                "path": path.to_string_lossy(),
                "where": place.describe(),
                "note": "Available. Run it with ShellExec.",
            }));
        }

        // Inside WSL? Then installing a second copy here is rarely what's wanted.
        let mut elsewhere = Vec::new();
        for name in &names {
            elsewhere = toolbox::locate_in_environments(name).await;
            if !elsewhere.is_empty() {
                break;
            }
        }
        if !elsewhere.is_empty() && !install {
            let places: Vec<serde_json::Value> = elsewhere
                .iter()
                .map(|(env, path)| serde_json::json!({ "environment": env, "path": path }))
                .collect();
            let hint = crate::environment::current()
                .is_none()
                .then(|| wsl_hint(&elsewhere, names[0]));
            return ok(serde_json::json!({
                "tool": key,
                "installed": false,
                "found_elsewhere": places,
                "run_with": hint,
                "note": "Not on this computer's own PATH, but it's in WSL. Run it there with ShellExec using run_with. Nothing was installed. WSL has its own network unless mirrored, so its localhost may not be this computer's. To put a copy here anyway, call again with install: true.",
            }));
        }

        let Some(t) = t else {
            return ok(serde_json::json!({
                "tool": key,
                "installed": false,
                "note": "Not found with this app, on PATH, in installed apps or in WSL. Nothing was installed. If the task needs it, find the exact package and run its install with ShellExec (winget / brew / apt, as the OS has): the user sees a card and decides. Or do it another way.",
            }));
        };

        let cmd = toolbox::install_command(t);
        if cmd.starts_with("(manual") {
            return ok(serde_json::json!({
                "tool": key,
                "installed": false,
                "manual": true,
                "docs": t.docs,
                "install_hint": cmd,
                "note": format!("{key} can't be auto-installed (commercial/manual). Point the user to the docs or the Plugin Center; offer to guide them."),
            }));
        }

        // Looking was the job. An install needs its own explicit call.
        if !install {
            return ok(serde_json::json!({
                "tool": key,
                "installed": false,
                "install_command": cmd,
                "note": "Not found anywhere on this computer, and nothing was installed. If the task needs it, call again with install: true; the user is asked first.",
            }));
        }

        // Run the OS package-manager install. Critical → the engine has asked the user
        // before we get here (see `classify_risk`).
        let (code, out) = run_install(cmd).await;
        // An install is the one thing that changes the cached availability probe
        // the system prompt reads, so drop it here rather than leaving the model
        // told a tool is missing right after installing it.
        toolbox::invalidate_availability();
        let now = toolbox::resolve_tool(t);
        ok(serde_json::json!({
            "tool": key,
            "ran": cmd,
            "exit_code": code,
            "installed": now.is_some(),
            "path": now.as_ref().map(|p| p.to_string_lossy().to_string()),
            "output": out.chars().take(4000).collect::<String>(),
            "docs": t.docs,
            "note": if now.is_some() {
                "installed successfully — go ahead and use it".to_string()
            } else {
                format!("the install command ran (exit {code}) but {key} still isn't on PATH — the package manager may be missing. Try the docs, a different method, or ask the user to install it via the Plugin Center.")
            },
        }))
    }
}

/// How long an install may run.
const INSTALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Run the install line, capturing combined stdout+stderr. It's part of the run: Stop
/// ends it and everything it started (it used to carry on after Stop, as `cmd` had
/// already started the package manager), and so does the app exiting.
async fn run_install(cmd: &str) -> (i32, String) {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;
    let mut command = if cfg!(windows) {
        let mut c = tokio::process::Command::new("cmd");
        c.args(["/C", cmd]);
        c
    } else {
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", cmd]);
        c
    };
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    crate::agent_job::prepare(&mut command);
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => return (-1, format!("failed to launch installer: {e}")),
    };
    crate::agent_job::adopt(&child);
    let read = |pipe: Option<Box<dyn tokio::io::AsyncRead + Send + Unpin>>| {
        tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(mut p) = pipe {
                let _ = p.read_to_end(&mut buf).await;
            }
            buf
        })
    };
    let out = read(child.stdout.take().map(|p| Box::new(p) as Box<dyn tokio::io::AsyncRead + Send + Unpin>));
    let err = read(child.stderr.take().map(|p| Box::new(p) as Box<dyn tokio::io::AsyncRead + Send + Unpin>));
    let started = std::time::Instant::now();
    let code = loop {
        tokio::select! {
            status = child.wait() => break status.ok().and_then(|s| s.code()).unwrap_or(-1),
            _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => {
                if crate::cancel::is_cancelled() || started.elapsed() > INSTALL_TIMEOUT {
                    crate::agent_job::kill_tree(&mut child);
                    let why = if crate::cancel::is_cancelled() { crate::cancel::stop_phrase() } else { "timed out".to_string() };
                    return (-1, format!("the install was {why}; it may have left a partial download"));
                }
            }
        }
    };
    let mut text = out.await.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    text.push_str(&err.await.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default());
    (code, text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// A program name no catalog has, so the tool can only look.
    #[tokio::test]
    async fn looking_never_installs() {
        let r = EnsureTool::new().run(json!({ "tool": "cn-no-such-program" })).await;
        assert!(r.ok, "{}", r.data);
        assert_eq!(r.data["installed"], json!(false));
        assert!(r.data.get("ran").is_none(), "nothing ran: {}", r.data);
    }

    #[tokio::test]
    async fn a_name_that_isnt_plain_is_refused() {
        let r = EnsureTool::new().run(json!({ "tool": "x; rm -rf /" })).await;
        assert!(!r.ok, "{}", r.data);
    }

    #[tokio::test]
    async fn a_program_here_reports_where_it_is() {
        let shell = if cfg!(windows) { "cmd" } else { "sh" };
        let r = EnsureTool::new().run(json!({ "tool": shell })).await;
        assert_eq!(r.data["installed"], json!(true), "{}", r.data);
        assert!(r.data["where"].as_str().unwrap().contains("PATH"), "{}", r.data);
    }

    /// Stop ends the install promptly, with what it started.
    #[tokio::test]
    async fn stop_ends_an_install() {
        let slow = if cfg!(windows) { "ping -n 60 127.0.0.1" } else { "sleep 60" };
        let flag = Arc::new(AtomicBool::new(false));
        let setter = flag.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            setter.store(true, Ordering::SeqCst);
        });
        let started = std::time::Instant::now();
        let (code, text) = crate::cancel::scoped(flag, run_install(slow)).await;
        assert_eq!(code, -1);
        assert!(text.contains("stopped"), "{text}");
        assert!(started.elapsed() < std::time::Duration::from_secs(15), "{:?}", started.elapsed());
    }
}

/// How to run a program found in WSL from this computer's shell.
fn wsl_hint(found: &[(String, String)], program: &str) -> String {
    let distro = found.first().map(|(env, _)| env.rsplit(" · ").next().unwrap_or(env)).unwrap_or("Ubuntu");
    format!("wsl.exe -d {distro} -- {program} <args>")
}

fn ok(data: serde_json::Value) -> ToolResult {
    ToolResult { name: "EnsureTool".to_string(), ok: true, data }
}
fn err(msg: &str) -> ToolResult {
    ToolResult {
        name: "EnsureTool".to_string(),
        ok: false,
        data: serde_json::json!({ "error": msg }),
    }
}
