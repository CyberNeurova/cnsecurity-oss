//! `ShellExec` tool — run a shell command on the user's machine.
//!
//! Runs commands via `tokio::process::Command`, capturing stdout +
//! stderr + exit code. On Windows, wraps the command in PowerShell —
//! `pwsh` (7) when installed, else `powershell` (5.1) — with a UTF-8 +
//! progress-silencing preamble, so the model can write shell pipelines
//! naturally. On Unix, wraps in `bash`/`sh -c "<cmd>"`. The shell is
//! resolved ONCE by [`shell_argv`] and shared by the normal and sandbox
//! paths so they can't drift. Either way, this is a real shell exec — the
//! tool has the full power of the user's terminal.
//!
//! # Safety
//!
//! Same threat model as Claude Code or any other agentic CLI: the
//! USER is the operator. The model can run anything the user's
//! account can run. The user sees the command in the activity
//! chip BEFORE accepting the tool result, so a bad call is
//! visible.
//!
//! Hardening that IS applied:
//!
//! - **Timeout** (default 60s, configurable up to 600s). A runaway
//!   command gets killed via `Child::kill()`.
//! - **Output cap** (256 KB stdout + 256 KB stderr). Head + tail
//!   truncation so we keep the start and end (where the
//!   interesting stuff usually lives).
//! - **Working directory** — the model picks it via `cwd`, falling
//!   back to the process CWD. We do NOT pin the user to a sandbox
//!   directory; the agentic surface is "do real work on my real
//!   machine".
//! - **No env injection**: the child inherits the parent env. No
//!   secrets are stripped — the model has the same view of env
//!   vars the user does. (If you ever want to scrub `AWS_*` /
//!   `*_TOKEN`, this is the place to do it.)

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncBufReadExt;
use tokio::process::Command;

use super::{Tool, ToolResult};
use crate::job_log::{JobLog, LogStream};

// ── One shell, resolved once, used by BOTH the normal and sandbox exec paths ──
// so they can never drift (they used to: the sandbox hardcoded 5.1's absolute
// path and silenced progress output; the normal path did neither).

/// The shell CyberNeurova runs, resolved once and cached for the process.
///
/// Windows prefers **PowerShell 7 (`pwsh`)** when installed: it supports `&&` /
/// `||` (which models trained on bash reach for, wasting a call on 5.1 which
/// rejects them) and defaults to UTF-8. Falls back to Windows PowerShell 5.1
/// (`powershell`), and finally to 5.1's known absolute path so the sandbox —
/// which can run with a stripped PATH — always gets a real binary. Unix prefers
/// `bash` (bash-isms like `[[ ]]` that `/bin/sh`/dash reject), else `/bin/sh`.
fn shell_program() -> &'static PathBuf {
    static SHELL: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    SHELL.get_or_init(|| {
        if cfg!(windows) {
            super::toolbox::which("pwsh")
                .or_else(|| super::toolbox::which("powershell"))
                .unwrap_or_else(|| {
                    PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
                })
        } else {
            super::toolbox::which("bash").unwrap_or_else(|| PathBuf::from("/bin/sh"))
        }
    })
}

/// Lowercase file stem of the resolved shell (`pwsh` / `powershell` / `bash` /
/// `sh`), for the tool result's `shell` field so it reports what actually ran.
fn shell_label() -> String {
    if crate::environment::current().is_some() {
        return "bash".to_string();
    }
    shell_program()
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("shell")
        .to_lowercase()
}

/// The `(program, argv)` to run `command` in the platform shell.
///
/// On Windows the command carries a small preamble, applied identically to pwsh
/// and 5.1: silence the progress CLIXML that otherwise leaks onto stdout, and
/// force UTF-8 out of the pipe (5.1 defaults to the legacy console codepage, so
/// non-ASCII output would mojibake before our decoder ever saw it; pwsh is
/// already UTF-8). The `try/catch` keeps the `[Console]::OutputEncoding`
/// assignment safe when stdout is a pipe with no attached console. The preamble
/// is pure assignments, so it adds nothing to the command's own output.
///
/// When `probe` is `Some`, a trailer is appended that records the shell's FINAL
/// working directory (after any `cd` the command ran) into that file, so the
/// engine can carry the directory into the next call (see [`crate::shell_session`]).
/// The trailer is written to CAPTURE and RE-RAISE the command's own exit code
/// first, so adding it never masks a failure, and it writes to a file — not
/// stdout/stderr — so it never pollutes the output the model sees.
/// `sudo` → `sudo -n` in a POSIX shell command, so sudo FAILS at once ("a
/// password is required") instead of waiting for a password.
///
///
/// Rewrites `sudo` where it starts a command (after start, whitespace, `;&|(`
/// or a quote), unless `-n`/`-S`/`-A` (or their long forms) already say how it
/// gets a password. On Windows only inside a `wsl`/`bash` invocation: Windows'
/// own `sudo.exe` has no `-n`.
pub(crate) fn non_interactive_sudo(command: &str) -> std::borrow::Cow<'_, str> {
    let start = if cfg!(windows) {
        let lower = command.to_ascii_lowercase();
        match ["wsl", "bash"].iter().filter_map(|k| lower.find(k)).min() {
            Some(i) => i,
            None => return std::borrow::Cow::Borrowed(command),
        }
    } else {
        0
    };
    if !command[start..].contains("sudo") {
        return std::borrow::Cow::Borrowed(command);
    }
    let bytes = command.as_bytes();
    let mut out = String::with_capacity(command.len() + 8);
    let mut i = 0;
    let mut changed = false;
    while i < bytes.len() {
        let at_word = i >= start
            && command[i..].starts_with("sudo")
            && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b'"' | b'\'' | b'`'))
            && matches!(bytes.get(i + 4), Some(b' ' | b'\t'));
        if at_word {
            let rest = command[i + 4..].trim_start();
            let first = rest.split_whitespace().next().unwrap_or("");
            let already = matches!(first, "-n" | "-S" | "-A" | "--non-interactive" | "--stdin" | "--askpass")
                || (first.starts_with('-') && !first.starts_with("--") && first[1..].chars().any(|c| matches!(c, 'n' | 'S' | 'A')));
            out.push_str("sudo");
            if !already {
                out.push_str(" -n");
                changed = true;
            }
            i += 4;
            continue;
        }
        let ch = command[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    if changed {
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(command)
    }
}

/// Tools that would otherwise stop and wait for an answer nobody can give: git
/// asking for a username or password fails instead, and apt/dpkg take defaults
/// instead of opening a dialog. (sudo is handled by [`non_interactive_sudo`].)
fn no_prompts(cmd: &mut Command) {
    cmd.env("GIT_TERMINAL_PROMPT", "0").env("DEBIAN_FRONTEND", "noninteractive");
    // On Windows, Python writes piped output in the system codepage. Non-Latin text
    // then crashes the script or comes back garbled, and the agent reads it wrong.
    if cfg!(windows) && std::env::var_os("PYTHONIOENCODING").is_none() {
        cmd.env("PYTHONIOENCODING", "utf-8");
    }
    if let Some(path) = crate::paths::login_path() {
        cmd.env("PATH", path);
    }
    // Variables an earlier command in this session exported (see the probe).
    for (k, v) in crate::shell_session::env_overrides() {
        match v {
            Some(v) => cmd.env(k, v),
            None => cmd.env_remove(k),
        };
    }
}

/// The environment a command STARTS with, before the session's overrides: the
/// app's own plus what `no_prompts` sets. What a command ended with is compared
/// to this, so only what the agent itself exported is carried forward.
#[cfg(unix)]
fn base_env() -> std::collections::BTreeMap<String, String> {
    let mut env: std::collections::BTreeMap<String, String> = std::env::vars().collect();
    env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    env.insert("DEBIAN_FRONTEND".into(), "noninteractive".into());
    if let Some(path) = crate::paths::login_path() {
        env.insert("PATH".into(), path.to_string());
    }
    env
}

/// Two spellings of one folder (case on Windows, a trailing separator).
fn same_dir(a: &std::path::Path, b: &std::path::Path) -> bool {
    let norm = |p: &std::path::Path| {
        let s = p.to_string_lossy().replace('\\', "/");
        let s = s.trim_end_matches('/').to_string();
        if cfg!(windows) { s.to_lowercase() } else { s }
    };
    norm(a) == norm(b)
}

/// A hint for a command the shell couldn't find: why it happens to an app, and
/// what to do (owner's Mac: `npx` "not found" twice before the agent found
/// /opt/homebrew/bin on its own).
const NOT_FOUND_HINT: &str = "The shell couldn't find that program. Apps don't load your terminal's setup, so tools installed with Homebrew, nvm, pyenv or similar may be missing from PATH: try its full path (`command -v` / `ls /opt/homebrew/bin`, `~/.nvm/versions/node/*/bin`), or tell the user it isn't installed.";

/// Add [`NOT_FOUND_HINT`] to a result whose output says a command wasn't found.
fn with_not_found_hint(mut r: ToolResult) -> ToolResult {
    let text = |k: &str| r.data.get(k).and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
    let out = format!("{}\n{}", text("stderr"), text("stdout"));
    let missing = out.contains("command not found")
        || out.contains(": not found")
        || (out.contains("env: ") && out.contains("no such file or directory"))
        || out.contains("is not recognized as the name of a cmdlet")
        || out.contains("is not recognized as an internal or external command");
    if missing || r.data.get("exit_code").and_then(|v| v.as_i64()) == Some(127) {
        if let Some(o) = r.data.as_object_mut() {
            o.entry("hint").or_insert(serde_json::json!(NOT_FOUND_HINT));
        }
    }
    r
}

/// sudo refused for want of a password (`sudo -n`, or no terminal to ask on).
fn needs_a_password(text: &str) -> bool {
    text.contains("a password is required") || text.contains("a terminal is required to read the password")
}

/// Add [`PASSWORD_HINT`] to a result whose output shows sudo refusing for want
/// of a password.
fn with_password_hint(mut r: ToolResult) -> ToolResult {
    let text = |k: &str| r.data.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    if needs_a_password(&text("stderr")) || needs_a_password(&text("stdout")) || needs_a_password(&text("error")) {
        if let Some(o) = r.data.as_object_mut() {
            o.insert("hint".into(), serde_json::json!(PASSWORD_HINT));
        }
    }
    r
}

/// What the agent is told when a command needed the user's password.
const PASSWORD_HINT: &str = "This command needs the user's password (sudo), and you can't type one: it will fail every time. Don't retry it, and never try to get root another way (su, pkexec, doas, a setuid binary, editing sudoers or file ownership): that is bypassing the user's password. Either do the step without root if there is a normal way (a user-level install, a different tool), or ask the user to run exactly this command themselves and tell you when it's done (AskUser: the command, what it does, why it's needed). If they're away, or they say no or to leave it, stop here and say so in your final answer: don't find another way to do it (no building or downloading it yourself instead).";

/// A command as it runs in an environment: `sudo` can't prompt there either, and with
/// a session its final directory is saved, keeping the command's own exit status.
fn remote_command(command: &str, probe: Option<&str>) -> String {
    let command = non_interactive_sudo(command);
    match probe {
        Some(p) => format!("{command}\n__cn_rc=$?\npwd > '{p}' 2>/dev/null\nexit $__cn_rc"),
        None => command.into_owned(),
    }
}

/// Why this folder's container can't run a command, if that's the trouble. Asked only
/// after one failed: a command's own failure leaves the container running, so its output
/// stands as it is.
/// `grep` and its kin exit 1 when nothing matched. That is an answer, not a
/// failure, and models otherwise retry or rewrite a correct search.
fn grep_found_nothing(command: &str, exit_code: Option<i32>, stdout: &str, stderr: &str) -> bool {
    if exit_code != Some(1) || !stdout.trim().is_empty() || !stderr.trim().is_empty() {
        return false;
    }
    let last = command.rsplit(['|', ';', '&']).find(|s| !s.trim().is_empty()).unwrap_or(command);
    let program = last.split_whitespace().find(|w| !w.contains('=')).unwrap_or("");
    matches!(program.rsplit('/').next().unwrap_or(""), "grep" | "egrep" | "fgrep" | "rg" | "zgrep")
}

const GREP_NOTE: &str = "No matches: grep exits 1 when nothing matched. This is the answer, not an error; don't re-run it.";

async fn container_problem(remote: Option<&crate::environment::Remote>) -> Option<&'static str> {
    let r = remote?;
    crate::environment::availability(&crate::environment::uri(&r.env, &r.workdir)).await.problem()
}

fn shell_argv(command: &str, probe: Option<&std::path::Path>) -> (PathBuf, Vec<String>) {
    let command = &*non_interactive_sudo(command);
    if cfg!(windows) {
        let mut wrapped = format!(
            "$ProgressPreference='SilentlyContinue'; \
             try {{ [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 }} catch {{}}; \
             $OutputEncoding = [System.Text.Encoding]::UTF8; \
             $PSDefaultParameterValues['Out-File:Encoding'] = 'utf8'; \
             {command}"
        );
        if let Some(p) = probe {
            // Capture BOTH the native exit code ($LASTEXITCODE) and the cmdlet
            // success flag ($?) BEFORE anything else runs, write the final
            // directory, then re-raise the original status: a native exit code if
            // one was set, else 1 on a cmdlet failure, else 0 — matching how
            // `powershell -Command` picks its own exit code.
            let probe_lit = ps_single_quote(&p.to_string_lossy());
            wrapped.push_str(&format!(
                "\n$__cn_ok = $?\n$__cn_rc = $LASTEXITCODE\n\
                 try {{ (Get-Location).Path | Set-Content -LiteralPath {probe_lit} -Encoding utf8 -NoNewline }} catch {{}}\n\
                 if ($null -ne $__cn_rc) {{ exit $__cn_rc }} elseif (-not $__cn_ok) {{ exit 1 }} else {{ exit 0 }}"
            ));
        }
        (
            shell_program().clone(),
            vec![
                "-NoLogo".into(),
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                wrapped,
            ],
        )
    } else {
        let script = match probe {
            // Save $? into $__cn_rc the instant the command finishes, record the
            // final directory, then exit with the saved code — so the trailer is
            // invisible to both the output and the exit status.
            Some(p) => {
                let probe_q = sh_single_quote(&p.to_string_lossy());
                // bash also writes its exported variables (NUL-separated) to a
                // private file beside the cwd probe, so an `export` carries into
                // the next call like in a terminal (owner's Mac: the agent had
                // to re-export PATH before every command).
                let env_dump = if shell_label() == "bash" {
                    let env_q = sh_single_quote(&format!("{}.env", p.to_string_lossy()));
                    format!("\n(umask 077; for __cn_v in $(compgen -e); do printf '%s=%s\\0' \"$__cn_v\" \"${{!__cn_v}}\"; done > {env_q}) 2>/dev/null || true")
                } else {
                    String::new()
                };
                format!(
                    "{command}\n__cn_rc=$?\npwd > {probe_q} 2>/dev/null || true{env_dump}\nexit $__cn_rc"
                )
            }
            None => command.to_string(),
        };
        // A pipeline fails when any part of it fails, not only the last: `npx tsc
        // | head -30` with no npx exited 0, and the agent read "typecheck passed".
        // bash only (dash has no pipefail, and a bad `set` ends its script).
        let script = if shell_label() == "bash" { format!("set -o pipefail\n{script}") } else { script };
        (shell_program().clone(), vec!["-c".into(), script])
    }
}

/// Quote a string for a PowerShell single-quoted literal (`'...'`): the only
/// metacharacter inside one is `'`, escaped by doubling it.
fn ps_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Quote a string for a POSIX `sh` single-quoted literal: close the quote, emit
/// an escaped `'`, reopen — the standard `'\''` dance.
fn sh_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

const DEFAULT_TIMEOUT_SECS: u64 = 60;
const HARD_TIMEOUT_SECS: u64 = 600;

/// Why a command stopped without exiting on its own. Both paths kill the child;
/// they differ only in what the model is told, so it can tell "the command ran
/// too long" from "the user pressed Stop" and not retry the latter.
enum WaitEnd {
    Timeout,
    Cancelled,
}
const OUTPUT_CAP_BYTES: usize = 256 * 1024;
/// How much of the head + tail we keep when output exceeds the
/// cap. We aim for `head + tail = OUTPUT_CAP_BYTES`; split evenly.
const HEAD_TAIL_BYTES: usize = OUTPUT_CAP_BYTES / 2;
/// The most a pipe reader holds while looking for a newline (see `pump_lines`).
const MAX_LINE_BYTES: usize = 64 * 1024;

/// Does this shell command try to DRIVE a browser itself — launch one (optionally
/// with a URL), open a remote-debugging port, or attach over the DevTools Protocol?
/// Used only to WARN (never block): launching a browser can be legitimate, but it
/// never controls the user's real browser or stands in for the extension.
fn browser_remote_control_intent(cmd: &str) -> bool {
    let c = cmd.to_lowercase();
    if c.contains("--remote-debugging-port")
        || c.contains("remote-debugging")
        || c.contains(":9222")
        || c.contains("devtools")
    {
        return true;
    }
    let launches_browser = ["chrome", "msedge", "brave", "chromium", "firefox"]
        .iter()
        .any(|b| c.contains(b));
    launches_browser
        && (c.contains("http://")
            || c.contains("https://")
            || c.contains("start-process")
            || c.contains(".exe")
            || c.contains("--new-window")
            || c.contains("--app"))
}

pub struct ShellExec;

impl ShellExec {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ShellExec {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ShellExecArgs {
    /// Command line. Passed verbatim to the shell — pipelines,
    /// redirects, quoting all work as expected.
    command: String,
    /// Working directory. Defaults to process CWD.
    #[serde(default)]
    cwd: Option<String>,
    /// Timeout in seconds. Default 60, hard cap 600.
    #[serde(default)]
    timeout_seconds: Option<u64>,
    /// Run this command INSIDE the sandbox (Tier 0: filesystem scoped to `cwd`,
    /// process-tree killed on teardown). Set this when the command is
    /// destructive/critical and should be isolated from the rest of the
    /// machine, or when analyzing untrusted/malicious input. Default: run on
    /// the host.
    #[serde(default)]
    sandbox: Option<bool>,
    /// Only meaningful in the sandbox. Whether the sandboxed command may reach
    /// the network. Default `true` when the agent asked for the sandbox (builds /
    /// tests / research), `false` under "Force everything sandboxed". Set `false`
    /// to CUT the network — e.g. detonating a malware sample so it can't phone
    /// home or exfiltrate.
    #[serde(default)]
    allow_network: Option<bool>,
    /// Start the command in the BACKGROUND and return immediately with a job id,
    /// instead of blocking until it finishes. The engine notifies you when it
    /// exits (exactly like a coding agent running a command in the background),
    /// so you can keep working while a long build / deploy / download / test
    /// suite runs. Call `Wait` to block until it (or another background job)
    /// reports back; the run never finishes with a background job still pending.
    #[serde(default)]
    background: Option<bool>,
    /// Background only. If the command exits with a FAILURE (non-zero) or stalls,
    /// restart it up to this many times before giving up. Default 0 (no
    /// restart), capped at 5. This is the self-healing monitor: a job that dies
    /// is brought back automatically, and the final result says how many restarts
    /// it took and whether it recovered.
    #[serde(default)]
    restart_on_failure: Option<u32>,
    /// Background only. If the command produces NO output (stdout or stderr) for
    /// this many seconds, treat it as stalled: kill it and — if `restart_on_failure`
    /// restarts remain — restart it. 0 (default) disables stall detection. Use it
    /// for a job that is supposed to keep emitting progress, so a hung one is
    /// detected and recovered instead of hanging forever.
    #[serde(default)]
    stall_secs: Option<u64>,
}

#[async_trait::async_trait]
impl Tool for ShellExec {
    fn name(&self) -> &'static str {
        "ShellExec"
    }

    fn description(&self) -> &'static str {
        "Run a shell command on the user's machine (PowerShell on Windows, sh on Unix). Pipelines, redirects, quoting all supported. Captures stdout, stderr, exit code. 60s default timeout. The working directory persists across calls like a real terminal — a `cd` stays in effect for the next command (and Glob/Grep/RunTests follow it), so you need not repeat it. Set sandbox=true to run INSIDE the sandbox (filesystem scoped to cwd, killed on teardown; Windows only: elsewhere it runs unsandboxed and the result says so) for destructive/critical work or untrusted/malware analysis; with allow_network=false to cut the network (e.g. detonating a sample). Set background=true to start a long-running command (build/deploy/download/server) WITHOUT waiting: it returns a job id at once and you're notified when it exits, so you keep working meanwhile — then Wait for it. restart_on_failure=<n> (max 5) auto-restarts it if it fails or stalls; stall_secs=<n> flags it stalled (and restarts it) if it goes silent that long; never set it for a server, which is silent while idle. Package installs ask the user first and run with install scripts off; allow_scripts=true asks them to let scripts or a source build run."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"command": "<shell command>", "cwd": "<dir>", "timeout_seconds": 60, "sandbox": false, "allow_network": true, "background": false, "restart_on_failure": 0, "stall_secs": 0}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        // Every result passes through `with_password_hint` (a sudo that needed the
        // user's password gets a plain "you can't type it" hint).
        let result: ToolResult = async {
        let parsed: ShellExecArgs = match serde_json::from_value(args.clone()) {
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

        let command = parsed.command.trim().to_string();
        if command.is_empty() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({"error": "empty 'command' arg"}),
            };
        }

        // Background: the ENGINE intercepts `background: true` and runs this on a
        // detached task so the call returns at once (see the dispatch loop). When
        // `run()` is reached directly with it set — a library caller, or any path
        // the engine didn't intercept — we still honour the semantics the args
        // describe (restart-on-failure, stall detection), but AWAIT to completion
        // since only the engine owns the "notify me later" channel. Either way the
        // command is monitored and recovered the same way.
        if parsed.background.unwrap_or(false) && !sandbox_forbids_background() {
            let cancel = crate::cancel::current()
                .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
            return run_background_shell(args, cancel).await;
        }

        let timeout_secs = parsed
            .timeout_seconds
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
            .min(HARD_TIMEOUT_SECS)
            .max(1);
        let remote = crate::environment::current();
        let cwd: PathBuf = match parsed.cwd.as_deref().map(str::trim) {
            Some(c) if !c.is_empty() => match &remote {
                Some(r) => PathBuf::from(r.resolve(c)),
                None => PathBuf::from(c),
            },
            // The RUN's workdir when the engine installed one, else the process
            // CWD as before. Without this the desktop app — which deliberately
            // never `set_current_dir`s — ran this in whatever directory the
            // executable was launched from instead of the user's project. See
            // `crate::tool_cwd`.
            _ => crate::tool_cwd::effective(),
        };
        let away_from_project = parsed.cwd.as_deref().map_or(true, |c| c.trim().is_empty())
            .then(crate::tool_cwd::current)
            .flatten()
            .map(|w| crate::environment::inner_path(&w))
            .filter(|w| !same_dir(w, &cwd));

        // Pre-execution validation. Ported from claw-code's
        // `bash_validation.rs` (MIT) — Windows-flavored. Three
        // results: Allow (proceed), Warn (proceed + flag intent
        // in result so UI can highlight), Block (refuse with a
        // synthetic error). Categorical blocks reserved for things
        // no sane coding agent should ever emit (fork bombs,
        // catastrophic recursive deletes targeting the OS root,
        // `format C:`, etc.).
        use super::shell_validation::{classify_intent, validate, ValidationResult};
        let intent = classify_intent(&command);
        let validation = validate(&command, Some(&cwd));
        let mut warn_message = match &validation {
            ValidationResult::Block { reason } => {
                log::warn!(
                    "[cyberneurova::tools::ShellExec] BLOCKED: {reason} cmd={command:?}"
                );
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("shell validation blocked: {reason}"),
                        "intent": intent.label(),
                        "validation": "block",
                        "command": command,
                        "hint": "if this was intentional, scope it to a specific directory and try again",
                    }),
                };
            }
            ValidationResult::Warn { message } => {
                log::warn!(
                    "[cyberneurova::tools::ShellExec] WARN intent={} {} cmd={:?}",
                    intent.label(),
                    message,
                    command
                );
                Some(message.clone())
            }
            ValidationResult::Allow => None,
        };

        // WARN (never block — launching a browser can be legitimate, e.g. pentest
        // work) when a command tries to drive a browser ITSELF while the user's real
        // browser isn't connected. This is the "I'll just launch Brave / attach over
        // remote-debugging" improvisation: it opens a browser the agent can't drive
        // and is NOT the CyberNeurova extension. The note steers the model to the
        // extension and stops it claiming it controls the user's real browser.
        if browser_remote_control_intent(&command) && !crate::browser_bridge::is_connected() {
            let note = "This launches or attaches to a browser via the shell. It does NOT control the user's real browser and is NOT the CyberNeurova extension \u{2014} it opens a browser you cannot actually drive. To control the user's real tabs, the extension must be connected (Settings \u{2192} Browser control); until then the only browser you can drive is the built-in `Browser` tool. Do NOT tell the user you are controlling their real browser through this.";
            warn_message = Some(match warn_message {
                Some(existing) => format!("{existing} | {note}"),
                None => note.to_string(),
            });
        }

        log::info!(
            "[cyberneurova::tools::ShellExec] cwd={} intent={} timeout={}s cmd={:?}",
            cwd.display(),
            intent.label(),
            timeout_secs,
            log_preview(&command)
        );

        // A matched install runs with install scripts off (see `package_guard`). This
        // is the line the shell gets; `command` stays what the model asked for.
        let posix_shell = remote.is_some() || !cfg!(windows);
        let (run_line, guard_plan) = crate::engine::package_guard::prepare_shell(&command, &cwd, Some(&args), posix_shell).await;

        // Firecracker routing — when a VM is active for this task, all shell
        // commands run INSIDE the microVM via vsock rather than on the host.
        // This is the highest-priority sandbox path: if a VM is wired in by the
        // caller (via `with_vm`), every command lands in the VM regardless of
        // the per-command `sandbox` flag or the process-wide AppContainer setting.
        #[cfg(target_os = "linux")]
        if let Some(vm) = crate::sandbox::firecracker::active_vm() {
            let cwd_str = cwd.to_string_lossy();
            let timeout_ms = (timeout_secs as u64) * 1000;
            return match vm.run_shell(&non_interactive_sudo(&run_line), &cwd_str, timeout_ms).await {
                Ok(r) => {
                    let mut data = serde_json::json!({
                        "stdout": r.stdout,
                        "stderr": r.stderr,
                        "exit_code": r.exit_code,
                        "timed_out": r.timed_out,
                        "cwd": cwd_str.as_ref(),
                        "command": command,
                        "sandbox": "firecracker",
                        "intent": intent.label(),
                    });
                    if let Some(note) = warn_message {
                        data["warning"] = serde_json::Value::String(note);
                    }
                    if let Some(err) = r.error {
                        data["error"] = serde_json::Value::String(err);
                    }
                    ToolResult { name: self.name().to_string(), ok: r.ok, data }
                }
                Err(e) => ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("firecracker shell: {e}"),
                        "command": command,
                    }),
                },
            };
        }

        // Docker container routing — when a Docker container is active for this job
        // (set by cn_web via `sandbox::docker::with_container`), route all shell
        // commands through the container. Takes priority over the host sandbox path
        // below; falls through to host when no container is registered for this task.
        if let Some(container) = crate::sandbox::docker::active_container() {
            let run_line = crate::tools::contained::to_container_paths(&run_line, container.as_ref());
            log::info!("[ShellExec] container={} cmd={:?}", container.label(), run_line);
            let timeout = Duration::from_secs(timeout_secs);
            // A recorded container: which requests this command made (#N).
            let recorded = container.traffic().map(|log| {
                let before = log.last_number();
                (log, before)
            });
            return match container.exec_in_container(&run_line, timeout).await {
                Ok(output) => {
                    let grep_none = grep_found_nothing(&command, output.exit_code, &output.stdout, &output.stderr);
                    let ok = output.success() || grep_none;
                    let requests = match &recorded {
                        Some((log, before)) => {
                            // The proxy reports an exchange before the program gets its
                            // answer; the report's trip to this process takes a moment.
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            log.summary_after(*before, 20)
                        }
                        None => Vec::new(),
                    };
                    let mut data = serde_json::json!({
                        "stdout": output.stdout,
                        "stderr": output.stderr,
                        "exit_code": output.exit_code,
                        "cwd": cwd.to_string_lossy().to_string(),
                        "command": command,
                        "sandbox": "docker",
                        "container": container.label(),
                        "intent": intent.label(),
                    });
                    if output.timed_out {
                        data["timed_out"] = serde_json::Value::Bool(true);
                        data["note"] = serde_json::Value::String(format!(
                            "This hit the {timeout_secs}s time limit and was killed \u{2014} it did NOT fail, it ran out of time, and the output above is only what it printed so far. Do NOT re-run the same command: it will time out again. Split it into smaller steps, or if it is one known-slow operation re-run it ALONE with a larger timeout_seconds."
                        ));
                    }
                    if grep_none {
                        data["note"] = serde_json::Value::String(GREP_NOTE.into());
                    }
                    if parsed.background.unwrap_or(false) {
                        data["ran_in_foreground"] = serde_json::Value::Bool(true);
                        data["background_note"] = serde_json::Value::String(
                            "background:true is not available in this sandbox: the command ran in the foreground and this is its full result. To keep a process running after the call, start it detached inside the command (nohup \u{2026} >log 2>&1 &).".into(),
                        );
                    }
                    if let Some(note) = warn_message {
                        data["warning"] = serde_json::Value::String(note);
                    }
                    if !requests.is_empty() {
                        data["requests"] = serde_json::json!(requests);
                        data["requests_note"] = serde_json::Value::String(
                            "HTTP(S) requests made while this ran, recorded in the run's traffic: a finding can cite one as its proof by number.".into(),
                        );
                    }
                    ToolResult { name: self.name().to_string(), ok, data }
                }
                Err(e) => ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("docker exec: {e}"),
                        "command": command,
                        "container": container.label(),
                    }),
                },
            };
        }

        // Sandbox routing (P2.2). The agent opts a command in per-call
        // (`sandbox: true`) when it wants isolation — a destructive/critical
        // build, or untrusted/malware analysis. The user's "Force everything
        // sandboxed" (or `CYBERNEUROVA_SANDBOX=all`) puts every command in, and
        // `sandbox: false` doesn't get out of it: the model isn't who that switch
        // protects anyone from. Network is the agent's call via `allow_network`:
        // on by default for a command it chose to isolate, off when forced. When
        // not sandboxed we fall through to the host path below (live log streaming),
        // and a command that asked for the sandbox is told it didn't get one.
        let mut unsandboxed_note: Option<&'static str> = None;
        {
            use crate::sandbox::{SandboxRunner, SandboxTier};
            let (enabled, force_all) = sandbox_settings();
            let runner = SandboxRunner::with_defaults();
            let available = enabled && runner.effective_tier() != SandboxTier::Off;
            match sandbox_plan(force_all, parsed.sandbox, available, remote.is_none(), parsed.allow_network) {
                SandboxPlan::Sandboxed { allow_network } => {
                    return run_sandboxed(
                        self.name(),
                        runner,
                        &non_interactive_sudo(&run_line),
                        &cwd,
                        timeout_secs,
                        intent,
                        warn_message,
                        allow_network,
                    )
                    .await;
                }
                SandboxPlan::Host { asked_for_sandbox: true } => unsandboxed_note = Some(UNSANDBOXED_NOTE),
                SandboxPlan::Host { asked_for_sandbox: false } => {}
            }
        }

        // A per-run shell session carries the working directory across calls, so
        // a `cd` in this command is still in effect for the next one (real
        // terminal semantics). When one is installed, probe the shell's final
        // directory into a temp file; `ShellProbe` reads it back and records it,
        // and removes the file on every exit path. No session ⇒ `probe` is `None`
        // and the invocation is byte-for-byte the old behavior.
        let probe = if crate::shell_session::active() {
            Some(ShellProbe::new())
        } else {
            None
        };

        // Build the platform-appropriate shell invocation (one shared helper —
        // see `shell_argv`). We use the user's shell so the model's natural
        // pipeline syntax works without us reimplementing parsing.
        let remote_probe = probe.as_ref().filter(|_| remote.is_some()).map(ShellProbe::remote_path);
        let (program, args) = match &remote {
            Some(r) => r.env.shell_argv(&cwd.to_string_lossy(), &remote_command(&run_line, remote_probe.as_deref())),
            None => shell_argv(&run_line, probe.as_ref().map(|p| p.path())),
        };
        let mut cmd = Command::new(&program);
        cmd.args(&args);
        no_prompts(&mut cmd);
        crate::environment::apply_variables(&mut cmd);
        match &remote {
            Some(r) => r.env.prepare_command(&mut cmd),
            None => {
                cmd.current_dir(&cwd);
            }
        }

        // Output pipes a backgrounded grandchild can't pin (see `child_pipes`).
        let pipes = crate::child_pipes::attach(&mut cmd);
        cmd.stdin(crate::environment::command_stdin(remote.as_ref()))
            // Backstop against orphaning the test/command process: whichever way
            // this ends (the explicit kill above, or the engine abandoning this future after its
            // cancel grace window expires), dropping the
            // `Child` must take the process with it. Windows `Command` has no
            // kill-on-drop by default, so a dropped future left the process running
            // for the rest of the app's life.
            .kill_on_drop(true);
        // Suppress the console window so agent shell calls don't flash a
        // terminal on Windows (CREATE_NO_WINDOW). stdout/stderr are piped,
        // so nothing is lost.
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);

        let start = std::time::Instant::now();
        crate::agent_job::prepare(&mut cmd);
        let mut child = match cmd.spawn() {
            // Under the app-lifetime job: if the app dies, this and anything it
            // started die too (see `agent_job`).
            Ok(c) => {
                crate::agent_job::adopt(&c);
                c
            }
            Err(e) => {
                let problem = container_problem(remote.as_ref()).await;
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": problem.map_or_else(|| format!("spawn failed: {e}"), str::to_string),
                        "command": command,
                        "cwd": cwd.to_string_lossy().to_string(),
                    }),
                };
            }
        };
        // The Command holds a copy of each write end: drop it, or the pipes
        // never report the end of output.
        drop(cmd);
        let (stdout_handle, stderr_handle) = pipes.take(&mut child).await;

        // A heartbeat task fires every 5s with elapsed time so
        // commands with QUIET output (e.g. running a long sleep or
        // a test that doesn't write progress) still emit a log
        // line — makes "is it stuck?" diagnosable.
        let tail_out = crate::activity::output_tail();
        let tail_err = tail_out.clone();
        // Bounded (see `CappedOutput`) and SHARED, so a timeout, a Stop, or a pipe a
        // background grandchild keeps open can still return what was captured.
        let out_buf = Arc::new(Mutex::new(CappedOutput::default()));
        let err_buf = Arc::new(Mutex::new(CappedOutput::default()));
        // A foreground command that may move to the background keeps a log from the
        // start, so its output so far is there if it does.
        let job_log = tail_out.as_ref().and_then(|t| t.log());
        let mut stdout_task = tokio::spawn(pump_lines(stdout_handle, out_buf.clone(), job_log.clone().map(|l| (l, LogStream::Out)), move |line| {
            // Debug: a command's output can hold anything it read, and the log's tail
            // goes along with a problem report.
            log::debug!("[ShellExec stdout] {}", log_preview(line));
            if let Some(t) = &tail_out {
                t.note(line);
            }
        }));
        let mut stderr_task = tokio::spawn(pump_lines(stderr_handle, err_buf.clone(), job_log.map(|l| (l, LogStream::Err)), move |line| {
            log::debug!("[ShellExec stderr] {}", log_preview(line));
            if let Some(t) = &tail_err {
                t.note(line);
            }
        }));
        // A SHORT preview, not the whole command: the full command was already
        // logged once at start, so re-dumping it every 5s just bloats the log (a
        // multi-line command × a multi-minute run = megabytes of duplicated text).
        let cmd_preview: String = {
            let one_line = command.replace(['\n', '\r'], " ");
            let s = crate::text::floor_char_boundary(one_line.trim(), 80);
            if one_line.trim().chars().count() > 80 { format!("{s}…") } else { s.to_string() }
        };
        let start_for_heartbeat = start;
        let heartbeat = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            interval.tick().await; // skip the immediate first tick
            loop {
                interval.tick().await;
                log::info!(
                    "[ShellExec] still running ({}s elapsed): {}",
                    start_for_heartbeat.elapsed().as_secs(),
                    cmd_preview
                );
            }
        });

        // Wait for the command, bounded by its timeout AND interruptible by a user
        // Stop. Without the cancel poll, pressing Stop during a long command did
        // nothing until the command finished on its own — up to HARD_TIMEOUT_SECS
        // (10 minutes) of a UI stuck on "stopping". The engine installs the flag as
        // an ambient task local around each tool call (see `cn_core::cancel`); we
        // poll it here so we can KILL the child and tear down our reader tasks,
        // rather than being abandoned mid-flight and leaking an orphan process.
        // The memory watchdog may stop this tree if the computer runs out of memory
        // (see `memory_guard`); `_tracked` forgets it on every way out.
        let guard_pid = child.id();
        if let Some(pid) = guard_pid {
            crate::memory_guard::track(pid, &command);
        }
        let _tracked = Untrack(guard_pid);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
        let wait_result = {
            // `wait` closes stdin, and in a container that ends the command.
            let _hold_stdin = child.stdin.take();
            let wait = child.wait();
            tokio::pin!(wait);
            let mut poll = tokio::time::interval(Duration::from_millis(150));
            poll.tick().await; // the first tick is immediate
            loop {
                tokio::select! {
                    r = &mut wait => break Ok(r),
                    _ = tokio::time::sleep_until(deadline) => break Err(WaitEnd::Timeout),
                    _ = poll.tick() => {
                        if crate::cancel::is_cancelled() {
                            break Err(WaitEnd::Cancelled);
                        }
                    }
                }
            }
        };
        heartbeat.abort(); // stop the heartbeat on EVERY path (no more leak)

        match wait_result {
            Ok(status_result) => {
                // The shell exited, but its pipes stay open while anything it
                // started in the background holds them (`server &`, `start x`), and
                // waiting for EOF hung the call until the timeout. Give the readers
                // a moment to drain, then take what they have.
                let held = drain_readers(&mut stdout_task, &mut stderr_task, Duration::from_secs(2)).await;
                if held {
                    log::info!("[cyberneurova::tools::ShellExec] a background process still holds the output pipe; returning what was captured");
                }
                let stdout_bytes = take_capped(&out_buf);
                let stderr_bytes = take_capped(&err_buf);
                let exit_code = match status_result {
                    Ok(s) => s.code(),
                    Err(e) => {
                        return ToolResult {
                            name: self.name().to_string(),
                            ok: false,
                            data: serde_json::json!({
                                "error": format!("wait failed: {e}"),
                                "command": command,
                            }),
                        };
                    }
                };
                // The command completed (not a timeout / Stop): learn the shell's
                // final directory so the next call defaults to it. Best-effort —
                // if the trailer never ran (e.g. the command called `exit`), the
                // probe is empty and the session keeps its previous directory.
                if let (Some(r), Some(path)) = (&remote, &remote_probe) {
                    if let Some(dir) = r.env.take_text(path).await {
                        let dir = dir.trim();
                        if dir.starts_with('/') {
                            crate::shell_session::set_cwd(PathBuf::from(dir));
                        }
                    }
                } else if let Some(p) = &probe {
                    if let Some(dir) = p.read_cwd() {
                        crate::shell_session::set_cwd(dir);
                    }
                    #[cfg(unix)]
                    if let Some(after) = p.read_env() {
                        crate::shell_session::set_env_from(&after, &base_env());
                    }
                }
                let duration_ms = start.elapsed().as_millis() as u64;
                let (stdout_text, stdout_truncated) = decode_capped(stdout_bytes);
                // `server &`: it outlives this call, so what it announced counts
                // like a background job's output.
                if held {
                    stdout_text.lines().for_each(crate::browser_policy::note_server_output);
                }
                let (stderr_text, stderr_truncated) = decode_capped(stderr_bytes);
                let mut data = serde_json::json!({
                    "command": command,
                    "cwd": cwd.to_string_lossy().to_string(),
                    "exit_code": exit_code,
                    "stdout": stdout_text,
                    "stderr": stderr_text,
                    "stdout_truncated": stdout_truncated,
                    "stderr_truncated": stderr_truncated,
                    "duration_ms": duration_ms,
                    "shell": shell_label(),
                    "intent": intent.label(),
                });
                let (out_text, err_text) = (data["stdout"].as_str().unwrap_or_default().to_string(), data["stderr"].as_str().unwrap_or_default().to_string());
                if grep_found_nothing(&command, exit_code, &out_text, &err_text) {
                    data["note"] = serde_json::Value::String(GREP_NOTE.into());
                }
                for (key, value) in crate::engine::package_guard::after_install(&command, &cwd, &guard_plan, exit_code, &out_text, &err_text).await {
                    data[key] = value;
                }
                if let Some(msg) = &warn_message {
                    data["validation_warning"] =
                        serde_json::Value::String(msg.clone());
                }
                if let Some(note) = unsandboxed_note {
                    data["sandboxed"] = serde_json::json!(false);
                    data["sandbox_note"] = serde_json::json!(note);
                }
                if let Some(project) = &away_from_project {
                    data["cwd_note"] = serde_json::Value::String(format!(
                        "This ran in {} (an earlier cd), not the project folder {}. Pass `cwd` or cd back if that's not what you meant.",
                        cwd.display(),
                        project.display()
                    ));
                }
                // Stopped by the memory watchdog: a failure, with the reason.
                if let Some(k) = guard_pid.and_then(crate::memory_guard::finished) {
                    data["stopped_for_memory"] = serde_json::Value::Bool(true);
                    data["error"] = serde_json::Value::String(k.note());
                    return ToolResult { name: self.name().to_string(), ok: false, data };
                }
                // A container that stopped or went: say that, not what `docker exec` said.
                if exit_code != Some(0) {
                    if let Some(problem) = container_problem(remote.as_ref()).await {
                        if data["stdout"].as_str().is_some_and(|s| s.trim().is_empty()) {
                            data["stderr"] = serde_json::Value::String(String::new());
                        }
                        data["error"] = serde_json::Value::String(problem.to_string());
                        data["note"] = serde_json::Value::String(
                            "The container isn't available, so nothing more can run in it. Never start it or change it yourself: tell the user, who can start it. It works again as soon as it's back.".to_string(),
                        );
                        return ToolResult { name: self.name().to_string(), ok: false, data };
                    }
                }
                ToolResult {
                    name: self.name().to_string(),
                    ok: true,
                    data,
                }
            }
            Err(end) => {
                // Timeout OR a user Stop — either way KILL the child (Windows
                // `Command` has no kill-on-drop, so without this the process runs on)
                // and abort the reader tasks so nothing is left running or looping.
                crate::agent_job::kill_tree(&mut child);
                drain_readers(&mut stdout_task, &mut stderr_task, Duration::from_millis(500)).await;
                // What it printed before it was killed: why a build timed out (or
                // how far it got) is usually in there, and it used to be thrown away.
                let (stdout_text, _) = decode_capped(take_capped(&out_buf));
                let (stderr_text, _) = decode_capped(take_capped(&err_buf));
                let error = match end {
                    WaitEnd::Timeout => {
                        log::warn!(
                            "[cyberneurova::tools::ShellExec] timeout after {timeout_secs}s (killed): {command:?}"
                        );
                        format!("timeout after {timeout_secs}s")
                    }
                    WaitEnd::Cancelled => {
                        let why = crate::cancel::stop_phrase();
                        log::info!(
                            "[cyberneurova::tools::ShellExec] {why} after {}s (killed): {command:?}",
                            start.elapsed().as_secs()
                        );
                        why
                    }
                };
                let mut data = serde_json::json!({
                    "error": error,
                    "command": command,
                    "cwd": cwd.to_string_lossy().to_string(),
                    "duration_ms": start.elapsed().as_millis() as u64,
                });
                if matches!(end, WaitEnd::Timeout) {
                    data["timed_out"] = serde_json::Value::Bool(true);
                    data["note"] = serde_json::Value::String(format!(
                        "This hit the {timeout_secs}s time limit and was killed \u{2014} it did NOT fail, it ran out of time, and the output above is only what it printed so far. Do NOT re-run the same command: it will time out again. Instead either (a) split it into smaller steps and run them one at a time, (b) run the slow part in the BACKGROUND (background:true) and Wait for it, or (c) if it's a known-slow single operation (a build, a big download), re-run it ALONE with a larger timeout_seconds."
                    ));
                }
                if !stdout_text.trim().is_empty() {
                    data["stdout"] = serde_json::Value::String(stdout_text);
                }
                if !stderr_text.trim().is_empty() {
                    data["stderr"] = serde_json::Value::String(stderr_text);
                }
                ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data,
                }
            }
        }
        }
        .await;
        with_not_found_hint(with_password_hint(result))
    }
}

/// What a command that asked for the sandbox is told when it didn't get one.
const UNSANDBOXED_NOTE: &str = "This ran UNSANDBOXED, with full access to this computer: no sandbox is available here \
     (it exists on Windows only, and needs \"Allow sandboxing\" on). Don't run untrusted code this way: tell the user instead.";

#[derive(Debug, PartialEq, Eq)]
enum SandboxPlan {
    Sandboxed { allow_network: bool },
    Host { asked_for_sandbox: bool },
}

/// Where a command runs. `forced` is the user's switch, so `sandbox: false` can't
/// undo it. `available` is false off Windows, or with "Allow sandboxing" off. An
/// environment (`local` false) has its own isolation, so it's never asked of this.
fn sandbox_plan(forced: bool, asked: Option<bool>, available: bool, local: bool, allow_network: Option<bool>) -> SandboxPlan {
    let wanted = local && (forced || asked == Some(true));
    if wanted && available {
        SandboxPlan::Sandboxed { allow_network: allow_network.unwrap_or(!forced) }
    } else {
        SandboxPlan::Host { asked_for_sandbox: wanted }
    }
}

/// `(Allow sandboxing, Force everything sandboxed)`.
fn sandbox_settings() -> (bool, bool) {
    let prefs = crate::preferences::Preferences::load();
    (prefs.sandbox_enabled, prefs.sandbox_force_all || crate::sandbox::force_all_from_env())
}

/// A background job runs on the host, so under a forced sandbox that actually works
/// here, `background: true` would be a way out of it. Such a command runs in the
/// foreground, in the sandbox. An environment has its own isolation.
pub(crate) fn sandbox_forbids_background() -> bool {
    use crate::sandbox::{SandboxRunner, SandboxTier};
    // A host put this run in a container. The background machinery starts host
    // processes, so the command stays in the foreground, in the container.
    if crate::sandbox::docker::active_container().is_some() {
        return true;
    }
    let (enabled, force_all) = sandbox_settings();
    enabled
        && force_all
        && crate::environment::current().is_none()
        && SandboxRunner::with_defaults().effective_tier() != SandboxTier::Off
}

/// The note for a background job that asked for the sandbox: it runs on the host.
pub(crate) fn background_sandbox_note(args: &serde_json::Value) -> Option<&'static str> {
    let (_, force_all) = sandbox_settings();
    let asked = force_all || args.get("sandbox").and_then(|v| v.as_bool()) == Some(true);
    (asked && crate::environment::current().is_none()).then_some(
        "This background job runs UNSANDBOXED, with full access to this computer: background jobs can't use the sandbox. \
         For isolation, run it in the foreground with sandbox=true.",
    )
}

/// Run the command under the sandbox (Tier 0). Mirrors the host path's
/// result shape but executes via `SandboxRunner` (blocking → `spawn_blocking`).
/// Live log streaming is not available here — the sandbox drains the child's
/// pipes internally and returns the full capture.
#[allow(clippy::too_many_arguments)]
async fn run_sandboxed(
    tool_name: &str,
    runner: crate::sandbox::SandboxRunner,
    command: &str,
    cwd: &std::path::Path,
    timeout_secs: u64,
    intent: super::shell_validation::CommandIntent,
    warn_message: Option<String>,
    allow_network: bool,
) -> ToolResult {
    use crate::sandbox::SandboxCommand;

    let tier_label = runner.effective_tier().label();
    // Same shell resolution + preamble as the normal path (progress silenced,
    // UTF-8 forced, pwsh preferred) — see `shell_argv`. No cwd probe here: a
    // sandboxed command is isolated by design, so its directory does not carry
    // into the host session.
    let (program, args) = shell_argv(command, None);

    let sc = SandboxCommand {
        program,
        args,
        workspace: cwd.to_path_buf(),
        timeout: Duration::from_secs(timeout_secs),
        // Filesystem always scoped to the workspace; network per the agent's
        // call (on for build/test/research, off for malware detonation).
        allow_network,
    };

    let command_owned = command.to_string();
    let cwd_str = cwd.to_string_lossy().to_string();
    let net_label = if allow_network { "on" } else { "cut" };
    let result = tokio::task::spawn_blocking(move || runner.run(sc)).await;

    match result {
        Ok(Ok(out)) => {
            if out.timed_out {
                return ToolResult {
                    name: tool_name.to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("timeout after {timeout_secs}s (sandboxed)"),
                        "command": command_owned,
                        "sandboxed": true,
                        "tier": tier_label,
                    }),
                };
            }
            // Already decoded + capped by the sandbox, which bounds its own reads.
            let (stdout_text, stdout_truncated) = (out.stdout, out.stdout_truncated);
            let (stderr_text, stderr_truncated) = (out.stderr, out.stderr_truncated);
            let mut data = serde_json::json!({
                "command": command_owned,
                "cwd": cwd_str,
                "exit_code": out.exit_code,
                "stdout": stdout_text,
                "stderr": stderr_text,
                "stdout_truncated": stdout_truncated,
                "stderr_truncated": stderr_truncated,
                "shell": shell_label(),
                "intent": intent.label(),
                "sandboxed": true,
                "tier": tier_label,
                "network": net_label,
            });
            if let Some(msg) = &warn_message {
                data["validation_warning"] = serde_json::Value::String(msg.clone());
            }
            ToolResult {
                name: tool_name.to_string(),
                ok: true,
                data,
            }
        }
        Ok(Err(e)) => ToolResult {
            name: tool_name.to_string(),
            ok: false,
            data: serde_json::json!({
                "error": format!("sandbox error: {e}"),
                "command": command_owned,
                "sandboxed": true,
                "tier": tier_label,
            }),
        },
        Err(e) => ToolResult {
            name: tool_name.to_string(),
            ok: false,
            data: serde_json::json!({
                "error": format!("sandbox task join error: {e}"),
                "command": command_owned,
            }),
        },
    }
}

// ─────────────────────────── Background jobs ────────────────────────────────
//
//
// The self-healing part lives HERE: one launch is monitored for exit, for a
// STALL (no output for `stall_secs`), and for a user Stop; a failed or stalled
// job is RESTARTED up to `restart_on_failure` times, and the final result says
// how many restarts it took and whether it recovered.

/// A background launch's safety cap. A background job is meant to be long-lived
/// (a dev server, a long build), so this is generous — the real controls are
/// `stall_secs` (silence detection) and the user Stop. A job that genuinely runs
/// past this is reported as `still_running` rather than failed, so the engine's
/// background bookkeeping always drains and a never-exiting job can't pin the run
/// open forever.
const BG_MAX_RUNTIME_SECS: u64 = 6 * 60 * 60;

/// Hard cap on auto-restarts, matching the arg's documented max. A wedged job
/// that fails instantly must not restart without bound.
const MAX_BG_RESTARTS: u32 = 5;

/// How one background launch ended.
/// Forgets a command in the memory watchdog on every way out (a timeout, a Stop,
/// an error), so the tracking map never keeps a dead pid.
struct Untrack(Option<u32>);

impl Drop for Untrack {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            let _ = crate::memory_guard::finished(pid);
        }
    }
}

enum LaunchEnd {
    /// The process exited on its own with this code (`None` = killed/unknown).
    Exited(Option<i32>),
    /// No output for `stall_secs` — killed as hung.
    Stalled,
    /// Ran past [`BG_MAX_RUNTIME_SECS`] — killed, but not treated as a failure.
    TimedOut,
    /// A user Stop reached the job — killed, do not restart.
    Cancelled,
    /// The process could not be spawned / waited on.
    SpawnFailed(String),
    /// The memory watchdog stopped it (the computer was nearly out of memory):
    /// never restarted.
    OutOfMemory(crate::memory_guard::Killed),
    /// Handed off to keep running in its container after this process ends
    /// (`environment::release_container_jobs`): not killed, not restarted.
    Released,
}

/// One background launch plus the output it produced (kept even on a kill, so a
/// crash or stall still hands back what it printed).
struct BgLaunch {
    end: LaunchEnd,
    stdout: String,
    stdout_truncated: bool,
    stderr: String,
    stderr_truncated: bool,
}

/// Run ONE launch of the command, monitoring it for exit, stall, the runtime cap
/// and a user Stop. Reader tasks stream stdout/stderr into capped buffers and
/// stamp a shared "last activity" clock the stall check reads.
/// Spawn a dev server (`crate::dev_servers`): the same shell, environment and
/// app-lifetime job as a background job, but the caller owns the child and its pipes.
pub(crate) async fn spawn_server_process(command: &str, workdir: &str) -> Result<ServerProcess, String> {
    use super::shell_validation::{validate, ValidationResult};
    let cwd = std::path::PathBuf::from(workdir);
    if let ValidationResult::Block { reason } = validate(command, Some(&cwd)) {
        return Err(format!("Blocked: {reason}"));
    }
    crate::tool_cwd::scoped(Arc::new(cwd.clone()), async {
        let remote = crate::environment::current();
        if remote.is_none() && !cwd.is_dir() {
            return Err(format!("This server's folder isn't available: {workdir}"));
        }
        // A server command that installs (`npx serve`) keeps install scripts off too.
        let (line, _) = crate::engine::package_guard::prepare_shell(command, &cwd, None, remote.is_some() || !cfg!(windows)).await;
        let (program, args) = match &remote {
            Some(r) => r.env.shell_argv(&r.workdir, &remote_command(&line, None)),
            None => shell_argv(&line, None),
        };
        let mut cmd = Command::new(&program);
        cmd.args(&args);
        no_prompts(&mut cmd);
        crate::environment::apply_variables(&mut cmd);
        match &remote {
            Some(r) => r.env.prepare_command(&mut cmd),
            None => {
                cmd.current_dir(&cwd);
            }
        }
        let pipes = crate::child_pipes::attach(&mut cmd);
        cmd.stdin(crate::environment::command_stdin(remote.as_ref())).kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);
        crate::agent_job::prepare(&mut cmd);
        let mut child = cmd.spawn().map_err(|e| format!("Couldn't start it: {e}"))?;
        crate::agent_job::adopt(&child);
        drop(cmd);
        let (stdout, stderr) = pipes.take(&mut child).await;
        Ok(ServerProcess { child, stdout, stderr })
    })
    .await
}

/// A started server: the process and its output (see `child_pipes`).
pub(crate) struct ServerProcess {
    pub child: tokio::process::Child,
    pub stdout: Option<crate::child_pipes::PipeReader>,
    pub stderr: Option<crate::child_pipes::PipeReader>,
}

fn sends_stdout_elsewhere(command: &str) -> bool {
    let b = command.as_bytes();
    if (0..b.len()).any(|i| {
        if b[i] != b'>' {
            return false;
        }
        let prev = if i > 0 { b[i - 1] } else { b' ' };
        let next = b.get(i + 1).copied().unwrap_or(b' ');
        // `2>` is stderr; `->`, `>=`, `>&2` are not stdout to a file; the second
        // `>` of `>>` is counted at the first.
        !(prev == b'2' || prev == b'-' || prev == b'>' || next == b'=' || next == b'&')
    }) {
        return true;
    }
    // Download tools that write to a file via their own flags rather than a redirect.
    // Case-insensitive; we check for the tool name AND a file-output flag so a bare
    // `curl https://…` (which prints to stdout and IS stall-detectable) is left alone.
    let lo = command.to_ascii_lowercase();
    // curl: -o / -O (uppercase, saves under remote filename) / --output
    if lo.contains("curl") && (lo.contains("--output") || has_flag_o(&lo)) {
        return true;
    }
    // wget: -O (uppercase only; -o is a log file, but after lowercasing they look the
    // same — being conservative here is harmless) / --output-document
    if lo.contains("wget") && (lo.contains("--output-document") || has_flag_o(&lo)) {
        return true;
    }
    // PowerShell download cmdlets always write to a file; no flag check needed.
    if lo.contains("invoke-webrequest") || lo.contains("invoke-restmethod") || lo.contains("start-bitstransfer") {
        return true;
    }
    // aria2c: -o / --out
    if lo.contains("aria2c") && (lo.contains("--out") || has_flag_o(&lo)) {
        return true;
    }
    false
}

/// True when `lo` (already lowercased command) contains a `-o` / `-O` flag
/// (curl and aria2c use this to write output to a file; `-O` lowers to `-o`).
/// Matches ` -o `, ` -oFILE`, ` -o=FILE` but not `--option` or `foo -zoom`.
fn has_flag_o(lo: &str) -> bool {
    // Look for whitespace-preceded `-o` token.
    let bytes = lo.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i - 1] != b'-' || (i >= 2 && bytes[i - 2] == b'-') {
            continue; // skip `--` long flags
        }
        if bytes[i] != b'o' {
            continue;
        }
        // The char before the `-` must be whitespace (or start of string at i==1).
        let before_dash = if i >= 2 { bytes[i - 2] } else { b' ' };
        if before_dash.is_ascii_whitespace() || i < 2 {
            return true;
        }
    }
    false
}

async fn run_one_background_launch(
    command: &str,
    cwd: &std::path::Path,
    stall_secs: u64,
    cancel: &Arc<AtomicBool>,
) -> BgLaunch {
    // Same shell resolution + preamble as the foreground path; no cwd probe (a
    // background job does not carry its directory into the next call).
    let remote = crate::environment::current();
    let (program, args) = match &remote {
        Some(r) => r.env.shell_argv(&cwd.to_string_lossy(), &remote_command(command, None)),
        None => shell_argv(command, None),
    };
    let mut cmd = Command::new(&program);
    cmd.args(&args);
    no_prompts(&mut cmd);
    crate::environment::apply_variables(&mut cmd);
    match &remote {
        Some(r) => r.env.prepare_command(&mut cmd),
        None => {
            cmd.current_dir(cwd);
        }
    }
    let pipes = crate::child_pipes::attach(&mut cmd);
    cmd.stdin(crate::environment::command_stdin(remote.as_ref())).kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);

    crate::agent_job::prepare(&mut cmd);
    let mut child = match cmd.spawn() {
        // Background jobs are exactly what outlived a crashed app before (the
        // orphaned Python scripts): under the app-lifetime job (see `agent_job`).
        Ok(c) => {
            crate::agent_job::adopt(&c);
            c
        }
        Err(e) => {
            return BgLaunch {
                end: LaunchEnd::SpawnFailed(format!("spawn failed: {e}")),
                stdout: String::new(),
                stdout_truncated: false,
                stderr: String::new(),
                stderr_truncated: false,
            };
        }
    };

    let out_buf = Arc::new(Mutex::new(CappedOutput::default()));
    let err_buf = Arc::new(Mutex::new(CappedOutput::default()));
    // Elapsed-ms of the most recent line on either stream; the stall check reads
    // it. Shared, so a reader on EITHER pipe resets the silence timer.
    let last_ms = Arc::new(AtomicU64::new(0));
    let start = std::time::Instant::now();

    drop(cmd);
    let (stdout_handle, stderr_handle) = pipes.take(&mut child).await;

    // The job's latest line, for the "waiting on…" beat (the engine installs a
    // slot per background job; read here, the readers below are spawned tasks).
    let (tail_out, tail_err) = (crate::activity::output_tail(), crate::activity::output_tail());
    // Its whole output for the Background card (live, and after it ends). Every
    // environment's output arrives on these pipes, so WSL, SSH and containers too.
    let job_log = tail_out.as_ref().and_then(|t| t.log());
    let la = last_ms.clone();
    let mut stdout_task = tokio::spawn(pump_lines(stdout_handle, out_buf.clone(), job_log.clone().map(|l| (l, LogStream::Out)), move |line| {
        // DEBUG, not INFO: a background job (a dev server) can emit a line every
        // few ms for hours. INFO is on in release, so this churned the 5 MB app.log
        // and evicted useful post-mortem context within minutes (G17). The line is
        // still captured in `out_buf` for the model.
        log::debug!("[ShellExec bg stdout] {}", log_preview(line));
        crate::browser_policy::note_server_output(line);
        la.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
        if let Some(t) = &tail_out {
            t.note(line);
        }
    }));
    let la2 = last_ms.clone();
    let mut stderr_task = tokio::spawn(pump_lines(stderr_handle, err_buf.clone(), job_log.map(|l| (l, LogStream::Err)), move |line| {
        // DEBUG, not INFO — see the stdout task above (G17).
        log::debug!("[ShellExec bg stderr] {}", log_preview(line));
        crate::browser_policy::note_server_output(line);
        la2.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
        if let Some(t) = &tail_err {
            t.note(line);
        }
    }));

    let guard_pid = child.id();
    if let Some(pid) = guard_pid {
        crate::memory_guard::track(pid, command);
    }
    let _tracked = Untrack(guard_pid);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(BG_MAX_RUNTIME_SECS);
    // Scope the wait future in a block so its borrow of `child` ends here, before
    // the kill below (the foreground path does the same — see `wait_result`).
    let end = {
        let mut hold_stdin = child.stdin.take();
        let wait = child.wait();
        tokio::pin!(wait);
        let mut poll = tokio::time::interval(Duration::from_millis(500));
        poll.tick().await; // the first tick is immediate
        loop {
            tokio::select! {
                r = &mut wait => break match r {
                    Ok(s) => LaunchEnd::Exited(s.code()),
                    Err(e) => LaunchEnd::SpawnFailed(format!("wait failed: {e}")),
                },
                _ = tokio::time::sleep_until(deadline) => break LaunchEnd::TimedOut,
                _ = poll.tick() => {
                    if cancel.load(Ordering::Relaxed) {
                        break LaunchEnd::Cancelled;
                    }
                    // Only a container job has a watcher to tell (its stdin is piped).
                    if crate::environment::container_jobs_released() {
                        if let Some(stdin) = hold_stdin.as_mut() {
                            use tokio::io::AsyncWriteExt;
                            let _ = stdin.write_all(b"release\n").await;
                            let _ = stdin.flush().await;
                            break LaunchEnd::Released;
                        }
                    }
                    if stall_secs > 0 {
                        let idle_ms = (start.elapsed().as_millis() as u64)
                            .saturating_sub(last_ms.load(Ordering::Relaxed));
                        if idle_ms >= stall_secs.saturating_mul(1000) {
                            break LaunchEnd::Stalled;
                        }
                    }
                }
            }
        }
    };

    // An exit the memory watchdog caused is not an ordinary failure.
    let end = match (end, guard_pid.and_then(crate::memory_guard::finished)) {
        (LaunchEnd::Exited(_), Some(k)) => LaunchEnd::OutOfMemory(k),
        (end, _) => end,
    };
    // Every non-exit end killed nothing yet — kill now that `wait` is dropped.
    if !matches!(end, LaunchEnd::Exited(_) | LaunchEnd::SpawnFailed(_) | LaunchEnd::OutOfMemory(_) | LaunchEnd::Released) {
        crate::agent_job::kill_tree(&mut child);
    }

    if matches!(end, LaunchEnd::Exited(_)) {
        if drain_readers(&mut stdout_task, &mut stderr_task, Duration::from_secs(2)).await {
            log::info!("[cyberneurova::tools::ShellExec] a process the background job started still holds its output pipe; taking what was captured");
        }
    } else {
        stdout_task.abort();
        stderr_task.abort();
    }
    let out = out_buf.lock().map(|mut b| std::mem::take(&mut *b)).unwrap_or_default();
    let err = err_buf.lock().map(|mut b| std::mem::take(&mut *b)).unwrap_or_default();
    let (stdout, stdout_truncated) = decode_capped(out);
    let (stderr, stderr_truncated) = decode_capped(err);
    BgLaunch { end, stdout, stdout_truncated, stderr, stderr_truncated }
}

/// The full background lifecycle: validate, then launch → monitor → (restart on
/// failure/stall) until the job ends for good or the restart budget runs out.
/// Returns the FINAL `ToolResult` — the engine wraps it in a `BgDone` and hands
/// it back to the model when it arrives.
pub(crate) async fn run_background_shell(
    args: serde_json::Value,
    cancel: Arc<AtomicBool>,
) -> ToolResult {
    run_background_shell_with(args, cancel, None).await
}

/// [`run_background_shell`], calling `on_restart(n)` each time the job is
/// restarted (so the host's task list can show "restarting").
pub(crate) async fn run_background_shell_with(
    args: serde_json::Value,
    cancel: Arc<AtomicBool>,
    on_restart: Option<Box<dyn Fn(u32) + Send + Sync>>,
) -> ToolResult {
    let name = "ShellExec";
    let parsed: ShellExecArgs = match serde_json::from_value(args.clone()) {
        Ok(p) => p,
        Err(e) => {
            return ToolResult {
                name: name.to_string(),
                ok: false,
                data: serde_json::json!({ "error": format!("invalid args: {e}"), "args_received": args }),
            };
        }
    };
    let command = parsed.command.trim().to_string();
    if command.is_empty() {
        return ToolResult {
            name: name.to_string(),
            ok: false,
            data: serde_json::json!({ "error": "empty 'command' arg" }),
        };
    }
    let cwd: PathBuf = match parsed.cwd.as_deref().map(str::trim) {
        Some(c) if !c.is_empty() => match crate::environment::current() {
            Some(r) => PathBuf::from(r.resolve(c)),
            None => PathBuf::from(c),
        },
        _ => crate::tool_cwd::effective(),
    };

    // Same pre-execution safety as the foreground path: a categorical Block
    // (fork bomb, `format C:`, catastrophic recursive delete) is refused before
    // anything is spawned. (Warn is advisory and doesn't stop a background job.)
    use super::shell_validation::{classify_intent, validate, ValidationResult};
    let intent = classify_intent(&command);
    if let ValidationResult::Block { reason } = validate(&command, Some(&cwd)) {
        log::warn!("[cyberneurova::tools::ShellExec] BLOCKED (background): {reason} cmd={command:?}");
        return ToolResult {
            name: name.to_string(),
            ok: false,
            data: serde_json::json!({
                "error": format!("shell validation blocked: {reason}"),
                "intent": intent.label(),
                "validation": "block",
                "command": command,
            }),
        };
    }

    let restart_budget = parsed.restart_on_failure.unwrap_or(0).min(MAX_BG_RESTARTS);
    // A long-running job started while the computer is nearly out of memory is
    // what freezes it: don't start one now (see `memory_guard`).
    if let Some(reason) = crate::memory_guard::pressure() {
        return ToolResult {
            name: name.to_string(),
            ok: false,
            data: serde_json::json!({ "background": true, "command": command, "error": reason }),
        };
    }
    let stall_secs = match parsed.stall_secs.unwrap_or(0) {
        n if n > 0 && sends_stdout_elsewhere(&command) => {
            log::info!("[cyberneurova::tools::ShellExec] stall_secs={n} ignored: the command's output goes to a file");
            0
        }
        n => n,
    };
    let sandbox_requested = parsed.sandbox.unwrap_or(false);
    // A matched install keeps install scripts off in the background too.
    let posix_shell = crate::environment::current().is_some() || !cfg!(windows);
    let (run_line, _) = crate::engine::package_guard::prepare_shell(&command, &cwd, Some(&args), posix_shell).await;
    log::info!(
        "[cyberneurova::tools::ShellExec] background start cwd={} restarts<={restart_budget} stall={stall_secs}s cmd={command:?}",
        cwd.display()
    );

    let overall_start = std::time::Instant::now();
    let mut restarts = 0u32;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return ToolResult {
                name: name.to_string(),
                ok: false,
                data: serde_json::json!({
                    "background": true,
                    "command": command,
                    "status": "stopped",
                    "error": "stopped by the user",
                    "restarts": restarts,
                }),
            };
        }

        let BgLaunch { end, stdout, stdout_truncated, stderr, stderr_truncated } =
            run_one_background_launch(&run_line, &cwd, stall_secs, &cancel).await;

        // Terminal-without-restart states first.
        match &end {
            LaunchEnd::SpawnFailed(msg) => {
                return ToolResult {
                    name: name.to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "background": true,
                        "command": command,
                        "error": msg.clone(),
                        "restarts": restarts,
                    }),
                };
            }
            LaunchEnd::Cancelled => {
                return ToolResult {
                    name: name.to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "background": true,
                        "command": command,
                        "status": "stopped",
                        "error": "stopped by the user",
                        "restarts": restarts,
                        "stdout": stdout,
                        "stderr": stderr,
                    }),
                };
            }
            // Restarting it would run the computer out of memory again.
            LaunchEnd::OutOfMemory(k) => {
                return ToolResult {
                    name: name.to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "background": true,
                        "command": command,
                        "status": "stopped",
                        "stopped_for_memory": true,
                        "error": k.note(),
                        "restarts": restarts,
                        "stdout": stdout,
                        "stderr": stderr,
                    }),
                };
            }
            _ => {}
        }

        // A failure (non-zero exit) or a stall is recoverable while restarts remain.
        let recoverable = matches!(end, LaunchEnd::Stalled)
            || matches!(&end, LaunchEnd::Exited(code) if *code != Some(0));
        if recoverable && restarts < restart_budget {
            restarts += 1;
            let why = if matches!(end, LaunchEnd::Stalled) {
                "stalled (no output)"
            } else {
                "exited with failure"
            };
            log::warn!(
                "[cyberneurova::tools::ShellExec] background job {why}; restarting ({restarts}/{restart_budget}): {command:?}"
            );
            if let Some(f) = on_restart.as_ref() {
                f(restarts);
            }
            // Where one launch ends and the next begins, in the job's log. A symbol,
            // not a word: the log is shown as it is, in every language.
            if let Some(log) = crate::activity::output_tail().and_then(|t| t.log()) {
                log.note(&format!("--- \u{21bb} {restarts} ---"));
            }
            continue;
        }

        // Terminal: build the final result.
        let (status, ok, stalled, exit_code) = match end {
            LaunchEnd::Exited(Some(0)) => ("exited", true, false, Some(0)),
            LaunchEnd::Exited(code) => ("failed", false, false, code),
            LaunchEnd::Stalled => ("stalled", false, true, None),
            LaunchEnd::TimedOut | LaunchEnd::Released => ("still_running", true, false, None),
            // Handled above.
            LaunchEnd::SpawnFailed(_) | LaunchEnd::Cancelled | LaunchEnd::OutOfMemory(_) => unreachable!(),
        };
        let mut data = serde_json::json!({
            "background": true,
            "command": command,
            "cwd": cwd.to_string_lossy().to_string(),
            "status": status,
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "stdout_truncated": stdout_truncated,
            "stderr_truncated": stderr_truncated,
            "restarts": restarts,
            "recovered": restarts > 0 && ok,
            "stalled": stalled,
            "shell": shell_label(),
            "intent": intent.label(),
            "duration_ms": overall_start.elapsed().as_millis() as u64,
        });
        if status == "still_running" {
            data["note"] = serde_json::json!(format!(
                "Still running after the {}h background cap — treated as done so the run isn't pinned open. Re-launch it in the background if you still need it.",
                BG_MAX_RUNTIME_SECS / 3600
            ));
        } else if !ok && restart_budget > 0 {
            data["note"] = serde_json::json!(
                "The job kept failing after exhausting its restart budget. Read the output, fix the cause, then relaunch \u{2014} don't just retry it unchanged."
            );
        }
        if sandbox_requested {
            data["sandbox_ignored"] = serde_json::json!(true);
            data["note_sandbox"] = serde_json::json!(
                "sandbox was requested but is ignored for background jobs; the command ran on the host."
            );
        }
        return ToolResult {
            name: name.to_string(),
            ok,
            data,
        };
    }
}

/// A temp file the shell writes its FINAL working directory into, so the engine
/// can carry it into the next call (see [`crate::shell_session`]). The trailer
/// that writes it is appended by [`shell_argv`]; this type owns the file's
/// lifecycle — a unique path under the temp dir, read back once, and removed on
/// drop no matter which path the command took (success, timeout, or Stop).
struct ShellProbe {
    path: PathBuf,
}

impl ShellProbe {
    fn new() -> Self {
        // Unique per call: pid + a process-monotonic counter, so two concurrent
        // ShellExec calls (parallel sub-agents) never read each other's probe.
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!("cyberneurova_cwd_{}_{n}.txt", std::process::id());
        Self {
            path: std::env::temp_dir().join(name),
        }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// The same probe's file inside an environment. The name is ours and safe to quote.
    fn remote_path(&self) -> String {
        let name = self.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        format!("/tmp/{name}")
    }

    /// The directory the shell ended in, if the trailer ran and wrote a path that
    /// still exists on disk. `None` on any doubt — the caller then keeps the
    /// session's previous directory rather than jumping somewhere invalid.
    fn read_cwd(&self) -> Option<PathBuf> {
        let raw = std::fs::read_to_string(&self.path).ok()?;
        // Windows PowerShell 5.1's `Set-Content -Encoding utf8` prepends a UTF-8
        // BOM; strip it (and any surrounding whitespace) or the path would never
        // match a real directory and persistence would silently never fire.
        let trimmed = raw.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() {
            return None;
        }
        let dir = PathBuf::from(trimmed);
        dir.is_dir().then_some(dir)
    }
}

impl ShellProbe {
    /// The exported variables bash wrote at the end of the command (`NAME=value`,
    /// NUL-separated). `None` when it wrote nothing.
    #[cfg(unix)]
    fn read_env(&self) -> Option<std::collections::BTreeMap<String, String>> {
        let raw = std::fs::read(self.env_path()).ok()?;
        let map: std::collections::BTreeMap<String, String> = raw
            .split(|b| *b == 0)
            .filter_map(|e| {
                let e = String::from_utf8_lossy(e);
                let (k, v) = e.split_once('=')?;
                (!k.is_empty()).then(|| (k.to_string(), v.to_string()))
            })
            .collect();
        (!map.is_empty()).then_some(map)
    }

    fn env_path(&self) -> PathBuf {
        PathBuf::from(format!("{}.env", self.path.to_string_lossy()))
    }
}

impl Drop for ShellProbe {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(self.env_path());
    }
}

/// Read `pipe` line by line into `buf` until it closes, calling `on_line` for each.
///
/// Bytes that aren't UTF-8 are decoded lossily. `lines()` returned an error on the
/// first one and the reader stopped there: the rest of the output was lost, and
/// the unread pipe could fill and stall the command (Windows tools often print in
/// the console code page, not UTF-8).
///
/// `log` gets the same bytes as they arrive, not per line, so a prompt or a progress
/// bar with no newline yet still shows in the Background card.
///
/// A "line" never holds more than about [`MAX_LINE_BYTES`] here: `read_until` grew
/// without limit on output with no newline in it (`yes | tr -d '\n'`, a binary), which
/// the capped buffers behind it couldn't help with. The long line goes on as pieces,
/// each ending on a whole character.
async fn pump_lines<R>(
    pipe: Option<R>,
    buf: Arc<Mutex<CappedOutput>>,
    log: Option<(Arc<JobLog>, LogStream)>,
    mut on_line: impl FnMut(&str) + Send,
) where
    R: tokio::io::AsyncRead + Unpin,
{
    let Some(pipe) = pipe else { return };
    let mut reader = tokio::io::BufReader::new(pipe);
    let mut raw = Vec::new();
    loop {
        let (used, line_ended) = match reader.fill_buf().await {
            Ok([]) | Err(_) => break,
            Ok(chunk) => {
                let (used, line_ended) = match chunk.iter().position(|b| *b == b'\n') {
                    Some(i) => (i + 1, true),
                    None => (chunk.len(), false),
                };
                raw.extend_from_slice(&chunk[..used]);
                if let Some((job_log, stream)) = &log {
                    job_log.push(*stream, &chunk[..used]);
                }
                (used, line_ended)
            }
        };
        reader.consume(used);
        if line_ended {
            emit_line(&raw, &buf, &mut on_line);
            raw.clear();
        } else if raw.len() >= MAX_LINE_BYTES {
            let keep = trim_incomplete_tail(&raw).len();
            let piece = String::from_utf8_lossy(&raw[..keep]);
            on_line(&piece);
            if let Ok(mut b) = buf.lock() {
                b.push(piece.as_bytes());
            }
            raw.drain(..keep);
        }
    }
    if !raw.is_empty() {
        emit_line(&raw, &buf, &mut on_line);
    }
    if let Some((job_log, stream)) = &log {
        job_log.end_stream(*stream);
    }
}

/// One whole line off a pipe, line ending and all.
fn emit_line(raw: &[u8], buf: &Arc<Mutex<CappedOutput>>, on_line: &mut impl FnMut(&str)) {
    let mut end = raw.len();
    while end > 0 && matches!(raw[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    let line = String::from_utf8_lossy(&raw[..end]);
    on_line(&line);
    if let Ok(mut b) = buf.lock() {
        b.push_line(&line);
    }
}

/// Wait up to `grace` for both readers to reach end-of-output, then stop them.
/// True when one was still reading (something else still holds the pipe).
async fn drain_readers(
    out: &mut tokio::task::JoinHandle<()>,
    err: &mut tokio::task::JoinHandle<()>,
    grace: Duration,
) -> bool {
    let both = async {
        let _ = (&mut *out).await;
        let _ = (&mut *err).await;
    };
    let held = tokio::time::timeout(grace, both).await.is_err();
    out.abort();
    err.abort();
    held
}

/// Everything captured so far, leaving the buffer empty.
fn take_capped(buf: &Arc<Mutex<CappedOutput>>) -> CappedOutput {
    buf.lock().map(|mut b| std::mem::take(&mut *b)).unwrap_or_default()
}

/// A log-sized view of one output line: a single minified-JS or base64 line can
/// be megabytes, and every line is logged.
fn log_preview(line: &str) -> std::borrow::Cow<'_, str> {
    const MAX: usize = 400;
    if line.len() <= MAX {
        std::borrow::Cow::Borrowed(line)
    } else {
        std::borrow::Cow::Owned(format!("{}\u{2026} ({} bytes)", crate::text::floor_char_boundary(line, MAX), line.len()))
    }
}

/// Decode bytes as UTF-8 (lossy) and apply head+tail truncation if
/// the result is over the cap. Returns `(text, truncated)`.
/// A byte sink that never grows past the output cap.
///
/// # Why this exists
///
/// The reader tasks used to accumulate every line into an unbounded `Vec<u8>` and
/// only call [`decode_and_cap`] AFTER the child exited. So `OUTPUT_CAP_BYTES`
/// bounded what the MODEL saw, not what the process HELD: a chatty command (`yes`,
/// a verbose build, `cat` of a large file) allocated without limit first. The agent
/// can run arbitrary shell commands, so it was reachable from ordinary use.
///
/// Found by the agent itself while reviewing this codebase, and verified against the
/// source before fixing.
///
/// Keeps the FIRST `HEAD_TAIL_BYTES` and a rolling window of the LAST
/// `HEAD_TAIL_BYTES`, so memory is bounded at `OUTPUT_CAP_BYTES` regardless of how
/// much the child emits. Truncation semantics are unchanged, and the arithmetic
/// works out so nothing is lost below the cap: if `total <= OUTPUT_CAP_BYTES` the
/// head holds at most the first half and the remainder is at most the other half,
/// so head + tail IS the complete output.
#[derive(Default)]
pub(crate) struct CappedOutput {
    head: Vec<u8>,
    tail: std::collections::VecDeque<u8>,
    /// Every byte the child produced, including what was dropped.
    total: usize,
}

impl CappedOutput {
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.total += bytes.len();
        let mut rest = bytes;
        if self.head.len() < HEAD_TAIL_BYTES {
            let take = (HEAD_TAIL_BYTES - self.head.len()).min(rest.len());
            self.head.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
        }
        if rest.is_empty() {
            return;
        }
        // A single chunk larger than the window replaces it outright.
        if rest.len() >= HEAD_TAIL_BYTES {
            self.tail.clear();
            self.tail.extend(&rest[rest.len() - HEAD_TAIL_BYTES..]);
            return;
        }
        let overflow = (self.tail.len() + rest.len()).saturating_sub(HEAD_TAIL_BYTES);
        if overflow > 0 {
            self.tail.drain(..overflow);
        }
        self.tail.extend(rest);
    }

    fn push_line(&mut self, line: &str) {
        self.push(line.as_bytes());
        self.push(b"\n");
    }
}

/// Drop trailing bytes forming an INCOMPLETE UTF-8 sequence, so a head cut at an
/// arbitrary byte offset does not decode to a replacement character.
fn trim_incomplete_tail(b: &[u8]) -> &[u8] {
    // A char is at most 4 bytes, so at most 3 trailing bytes can be incomplete.
    for back in 0..4usize.min(b.len() + 1) {
        let candidate = &b[..b.len() - back];
        if std::str::from_utf8(candidate).is_ok() {
            return candidate;
        }
    }
    b
}

/// Drop leading UTF-8 continuation bytes (`10xxxxxx`), so a tail cut mid-character
/// starts on a real boundary.
fn trim_leading_continuation(b: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < b.len() && i < 4 && (b[i] & 0b1100_0000) == 0b1000_0000 {
        i += 1;
    }
    &b[i..]
}

/// Render a [`CappedOutput`] the way [`decode_and_cap`] renders a whole buffer.
/// Decode + cap an ALREADY-COLLECTED buffer. For callers whose platform pipe
/// machinery hands back a `Vec` (the Win32 AppContainer sandbox); prefer
/// [`CappedOutput`] wherever the read loop is ours to bound.
pub(crate) fn decode_bytes_capped(bytes: Vec<u8>) -> (String, bool) {
    let mut o = CappedOutput::default();
    o.push(&bytes);
    decode_capped(o)
}

pub(crate) fn decode_capped(o: CappedOutput) -> (String, bool) {
    let tail_bytes: Vec<u8> = o.tail.into_iter().collect();
    if o.total <= OUTPUT_CAP_BYTES {
        // Nothing was dropped — head + tail is the complete output.
        let mut all = o.head;
        all.extend_from_slice(&tail_bytes);
        return (String::from_utf8_lossy(&all).into_owned(), false);
    }
    let head = String::from_utf8_lossy(trim_incomplete_tail(&o.head)).into_owned();
    let tail = String::from_utf8_lossy(trim_leading_continuation(&tail_bytes)).into_owned();
    let dropped = o.total.saturating_sub(o.head.len() + tail_bytes.len());
    (
        format!("{head}\n\n\u{2026}[truncated {dropped} bytes]\u{2026}\n\n{tail}"),
        true,
    )
}


#[cfg(test)]
mod tests {
    #[test]
    fn a_grep_with_no_matches_is_an_answer() {
        use super::grep_found_nothing as none;
        assert!(none("grep -i admin pages.txt", Some(1), "", ""));
        assert!(none("curl -s http://x/ | grep -o 'token=[a-z]*'", Some(1), "", ""));
        assert!(none("LC_ALL=C /usr/bin/rg secret .", Some(1), "", "\n"));
        assert!(!none("grep x missing.txt", Some(2), "", "No such file"), "exit 2 is an error");
        assert!(!none("grep x f | wc -l", Some(1), "", ""), "the last program is not grep");
        assert!(!none("curl http://x/", Some(1), "", ""));
        assert!(!none("grep x f", Some(1), "", "grep: f: Permission denied"));
    }

    /// The user's "force" can't be undone by the model, and a command that asked for
    /// a sandbox it can't have is told.
    #[test]
    fn the_forced_sandbox_is_not_the_models_to_turn_off() {
        use super::{sandbox_plan, SandboxPlan::*};
        // Forced: `sandbox: false` changes nothing, and the network is off unless asked for.
        for asked in [None, Some(false), Some(true)] {
            assert_eq!(sandbox_plan(true, asked, true, true, None), Sandboxed { allow_network: false }, "{asked:?}");
        }
        assert_eq!(sandbox_plan(true, Some(false), true, true, Some(true)), Sandboxed { allow_network: true });
        // Not forced: the agent's call, network on by default.
        assert_eq!(sandbox_plan(false, Some(true), true, true, None), Sandboxed { allow_network: true });
        assert_eq!(sandbox_plan(false, Some(true), true, true, Some(false)), Sandboxed { allow_network: false });
        for asked in [None, Some(false)] {
            assert_eq!(sandbox_plan(false, asked, true, true, None), Host { asked_for_sandbox: false }, "{asked:?}");
        }
        // No sandbox here (off Windows, or Allow off): runs on the host, and says so.
        assert_eq!(sandbox_plan(false, Some(true), false, true, None), Host { asked_for_sandbox: true });
        assert_eq!(sandbox_plan(true, Some(false), false, true, None), Host { asked_for_sandbox: true });
        assert_eq!(sandbox_plan(false, None, false, true, None), Host { asked_for_sandbox: false });
        // An environment has its own isolation.
        assert_eq!(sandbox_plan(true, Some(true), true, false, None), Host { asked_for_sandbox: false });
    }

    /// The sandbox had the SAME unbounded-read defect as #19, in a second
    /// implementation — and it is the worse of the two places to have it, because
    /// the sandbox exists to run UNTRUSTED code.
    #[test]
    fn decode_bytes_capped_bounds_a_huge_buffer() {
        let big = format!("HEAD{}TAIL", "z".repeat(OUTPUT_CAP_BYTES * 3));
        let (text, truncated) = decode_bytes_capped(big.into_bytes());
        assert!(truncated);
        assert!(text.starts_with("HEAD"), "lost the head");
        assert!(text.ends_with("TAIL"), "lost the tail");
        assert!(text.len() < OUTPUT_CAP_BYTES + 200, "kept {} bytes", text.len());
    }

    /// A byte that isn't UTF-8 no longer ends the capture: everything after it
    /// used to be lost (and the unread pipe could stall the command).
    #[tokio::test]
    async fn output_after_a_bad_byte_is_kept() {
        let buf = Arc::new(Mutex::new(CappedOutput::default()));
        let mut seen = Vec::new();
        let input: &[u8] = b"first\r\nbad \xff\xfe here\nlast line";
        pump_lines(Some(input), buf.clone(), None, |l| seen.push(l.to_string())).await;
        assert_eq!(seen, vec!["first", "bad \u{fffd}\u{fffd} here", "last line"]);
        let (text, _) = decode_capped(take_capped(&buf));
        assert!(text.contains("last line"), "{text}");
    }

    /// Output with no newline in it can't grow the reader's buffer without limit, and
    /// a long line cut into pieces keeps its characters whole, for the model and in
    /// the job's log.
    #[tokio::test]
    async fn a_line_with_no_end_is_read_in_bounded_whole_pieces() {
        let text = "語".repeat(MAX_LINE_BYTES); // three times the limit
        let buf = Arc::new(Mutex::new(CappedOutput::default()));
        let log = Arc::new(JobLog::default());
        let mut longest = 0;
        let mut pieces = 0;
        pump_lines(Some(text.as_bytes()), buf.clone(), Some((log.clone(), LogStream::Out)), |l| {
            assert!(!l.contains('\u{fffd}'), "a character was split");
            longest = longest.max(l.len());
            pieces += 1;
        })
        .await;
        assert!(pieces >= 3, "{pieces} pieces");
        assert!(longest < MAX_LINE_BYTES + 16 * 1024, "{longest} bytes held for one line");
        assert!(!decode_capped(take_capped(&buf)).0.contains('\u{fffd}'));
        let kept = log.read(0, usize::MAX).text;
        assert_eq!(kept, text, "under the log's cap, so all of it");
    }

    /// A background job's output reaches its log while it runs, from both pipes.
    #[tokio::test]
    async fn a_background_job_feeds_its_log() {
        let log = Arc::new(JobLog::default());
        let tail = Arc::new(crate::activity::OutputTail::with_log(log.clone()));
        let cmd = if cfg!(windows) {
            "Write-Output first-line; [Console]::Error.WriteLine('err-line'); Start-Sleep -Seconds 30"
        } else {
            "echo first-line; echo err-line >&2; sleep 30"
        };
        let stop = Arc::new(AtomicBool::new(false));
        let job = tokio::spawn(crate::activity::with_output_tail(
            tail,
            run_background_shell(serde_json::json!({ "command": cmd }), stop.clone()),
        ));
        let until = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            let seen = log.read(0, usize::MAX).text;
            if seen.contains("first-line") && seen.contains("err-line") {
                break;
            }
            assert!(std::time::Instant::now() < until, "not in the log while it runs: {seen:?}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        stop.store(true, Ordering::SeqCst);
        let done = tokio::time::timeout(Duration::from_secs(20), job).await.expect("stop is bounded").unwrap();
        assert_eq!(done.data["status"], "stopped");
    }

    /// A program the shell can't find gets a hint (and, on bash, a failing
    /// pipeline is a failure: `missing | head` no longer exits 0).
    #[tokio::test]
    async fn a_missing_program_says_why() {
        let r = ShellExec::new()
            .run(json!({ "command": "cn_no_such_program_42 --version | sort", "timeout_seconds": 20 }))
            .await;
        assert!(r.data["hint"].as_str().unwrap_or("").contains("PATH"), "{:?}", r.data);
        if !cfg!(windows) {
            assert_ne!(r.data["exit_code"], json!(0), "the pipeline hid the failure: {:?}", r.data);
        }
    }

    /// In a session, a variable one command exports is set in the next (bash).
    #[cfg(unix)]
    #[tokio::test]
    async fn an_exported_variable_carries_into_the_next_command() {
        let session = crate::shell_session::new_session();
        let out = crate::shell_session::scoped_opt(Some(session), async {
            let t = ShellExec::new();
            t.run(json!({ "command": "export CN_CARRY_TEST=carried", "timeout_seconds": 20 })).await;
            t.run(json!({ "command": "echo \"got=$CN_CARRY_TEST\"", "timeout_seconds": 20 })).await
        })
        .await;
        if shell_label() == "bash" {
            assert!(out.data["stdout"].as_str().unwrap_or("").contains("got=carried"), "{:?}", out.data);
        }
    }

    /// A command that ran away from the project folder (an earlier `cd`) says so;
    /// one in the project folder doesn't.
    #[tokio::test]
    async fn a_command_away_from_the_project_folder_says_so() {
        let project = tempfile::tempdir().unwrap();
        let sub = project.path().join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let dir = Some(std::sync::Arc::new(project.path().to_path_buf()));
        let session = crate::shell_session::new_session();
        let (home, away) = crate::tool_cwd::scoped_opt(dir, crate::shell_session::scoped_opt(Some(session), async {
            let t = ShellExec::new();
            let home = t.run(json!({ "command": "echo here", "timeout_seconds": 20 })).await;
            crate::shell_session::set_cwd(sub.clone());
            let away = t.run(json!({ "command": "echo there", "timeout_seconds": 20 })).await;
            (home, away)
        }))
        .await;
        assert!(home.data.get("cwd_note").is_none(), "{:?}", home.data);
        assert!(away.data["cwd_note"].as_str().unwrap_or("").contains("not the project folder"), "{:?}", away.data);
    }

    #[test]
    fn a_process_left_holding_the_output_doesnt_pin_the_runtime() {
        let cmd = if cfg!(windows) {
            "cmd /c start /b ping -n 15 127.0.0.1; Write-Output started"
        } else {
            "sleep 15 & echo started"
        };
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let r = rt.block_on(ShellExec::new().run(json!({ "command": cmd, "timeout_seconds": 30 })));
            let t = std::time::Instant::now();
            drop(rt);
            let _ = tx.send((r, t.elapsed()));
        });
        let (r, shutdown) = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the command returned and its runtime shut down while the background process still ran");
        assert!(r.ok, "{:?}", r.data);
        assert!(r.data["stdout"].as_str().unwrap_or("").contains("started"), "{:?}", r.data);
        assert!(shutdown < std::time::Duration::from_secs(2), "shutdown took {shutdown:?}");
    }

    /// A command that times out returns what it printed before it was killed.
    #[tokio::test]
    async fn a_timeout_keeps_the_output_so_far() {
        let cmd = if cfg!(windows) {
            "Write-Output 'got this far'; Start-Sleep -Seconds 30"
        } else {
            "echo 'got this far'; sleep 30"
        };
        let r = ShellExec::new().run(json!({ "command": cmd, "timeout_seconds": 3 })).await;
        assert!(!r.ok);
        assert!(r.data["error"].as_str().unwrap_or("").contains("timeout"), "{:?}", r.data);
        assert!(
            r.data["stdout"].as_str().unwrap_or("").contains("got this far"),
            "partial output lost: {:?}",
            r.data
        );
    }

    #[test]
    fn a_huge_line_is_logged_short() {
        let line = "x".repeat(10_000);
        let p = log_preview(&line);
        assert!(p.len() < 500 && p.contains("10000 bytes"), "{p}");
        assert_eq!(log_preview("short"), "short");
    }

    #[test]
    fn decode_bytes_capped_returns_small_output_whole() {
        let body = "line\n".repeat(100);
        let (text, truncated) = decode_bytes_capped(body.clone().into_bytes());
        assert!(!truncated);
        assert_eq!(text, body);
    }

    /// End-to-end through the real streaming reader: a command that emits far more
    /// than the cap must come back capped. The unit tests above prove the buffer is
    /// bounded; this proves the READER is actually wired to it.
    #[tokio::test]
    async fn a_chatty_command_is_capped_end_to_end() {
        // ~2.6 MB across 20k lines, an order of magnitude over the 256KB cap.
        // The shell differs per platform (PowerShell on Windows, sh elsewhere).
        let line = "a".repeat(128);
        let script = if cfg!(windows) {
            format!("1..20000 | ForEach-Object {{ '{line}' }}")
        } else {
            format!("for i in $(seq 1 20000); do printf '%s\n' '{line}'; done")
        };
        let out = ShellExec
            .run(serde_json::json!({ "command": script, "timeout_seconds": 120 }))
            .await;
        assert!(out.ok, "command failed: {:?}", out.data);
        let stdout = out.data.get("stdout").and_then(|v| v.as_str()).unwrap_or("");
        assert!(
            stdout.len() > OUTPUT_CAP_BYTES / 4,
            "the command produced almost nothing ({} bytes) — the script did not run, \
             so this test proved nothing",
            stdout.len()
        );
        assert!(
            stdout.len() <= OUTPUT_CAP_BYTES + 4096,
            "returned {} bytes, cap is {OUTPUT_CAP_BYTES}",
            stdout.len()
        );
        assert!(
            out.data.get("stdout_truncated").and_then(|v| v.as_bool()).unwrap_or(false),
            "expected the output to be marked truncated (got {} bytes)",
            stdout.len()
        );
    }

    // --- CappedOutput (issue #19: the 256KB cap did not bound memory) ---

    fn feed(chunks: &[&str]) -> CappedOutput {
        let mut o = CappedOutput::default();
        for c in chunks {
            o.push(c.as_bytes());
        }
        o
    }

    /// The defect: output far larger than the cap must not be held in memory.
    #[test]
    fn memory_stays_bounded_no_matter_how_much_the_child_emits() {
        let mut o = CappedOutput::default();
        let chunk = "x".repeat(64 * 1024);
        for _ in 0..200 {
            o.push(chunk.as_bytes()); // 12.8 MB streamed
        }
        assert_eq!(o.total, 200 * 64 * 1024);
        assert!(o.head.len() <= HEAD_TAIL_BYTES, "head grew to {}", o.head.len());
        assert!(o.tail.len() <= HEAD_TAIL_BYTES, "tail grew to {}", o.tail.len());
        assert!(
            o.head.len() + o.tail.len() <= OUTPUT_CAP_BYTES,
            "retained {} bytes, cap is {OUTPUT_CAP_BYTES}",
            o.head.len() + o.tail.len()
        );
    }

    /// Output UNDER the cap must survive intact — the head/tail split must not
    /// silently drop the middle of a small result.
    #[test]
    fn output_below_the_cap_is_returned_whole() {
        let body = "hello world\n".repeat(500); // ~6KB
        let (text, truncated) = decode_capped(feed(&[&body]));
        assert!(!truncated);
        assert_eq!(text, body);
    }

    /// Exactly at the cap is still whole (the boundary the arithmetic relies on).
    #[test]
    fn output_exactly_at_the_cap_is_returned_whole() {
        let body = "y".repeat(OUTPUT_CAP_BYTES);
        let (text, truncated) = decode_capped(feed(&[&body]));
        assert!(!truncated);
        assert_eq!(text.len(), OUTPUT_CAP_BYTES);
    }

    #[test]
    fn oversized_output_keeps_the_head_and_the_tail() {
        let body = format!("HEAD{}TAIL", "m".repeat(OUTPUT_CAP_BYTES * 2));
        let (text, truncated) = decode_capped(feed(&[&body]));
        assert!(truncated);
        assert!(text.starts_with("HEAD"), "lost the head");
        assert!(text.ends_with("TAIL"), "lost the tail");
        assert!(text.contains("truncated"), "no truncation marker");
        assert!(text.len() < OUTPUT_CAP_BYTES + 200, "kept too much: {}", text.len());
    }

    /// The tail is a ROLLING window — the last bytes win, not the first ones after
    /// the head filled.
    #[test]
    fn the_tail_window_rolls() {
        let mut o = CappedOutput::default();
        o.push(&vec![b'h'; HEAD_TAIL_BYTES]);
        o.push(&vec![b'a'; HEAD_TAIL_BYTES]); // should be evicted
        o.push(b"FINAL");
        let (text, truncated) = decode_capped(o);
        assert!(truncated);
        assert!(text.ends_with("FINAL"), "tail did not roll");
    }

    #[test]
    fn multibyte_output_is_cut_on_character_boundaries() {
        let body = "日本語テキスト".repeat(60_000); // well over the cap, 3-byte chars
        let (text, truncated) = decode_capped(feed(&[&body]));
        assert!(truncated);
        assert!(!text.starts_with('\u{FFFD}'), "head starts with a replacement char");
        let head = text.split("\n\n").next().unwrap();
        assert!(!head.ends_with('\u{FFFD}'), "head ends with a replacement char");
    }

    /// Chunk boundaries must not change the result — the reader gets whatever the
    /// pipe hands it.
    #[test]
    fn chunking_does_not_change_the_output() {
        let body = "abcdefghij".repeat(100);
        let whole = decode_capped(feed(&[&body])).0;
        let mut split = CappedOutput::default();
        for c in body.as_bytes().chunks(7) {
            split.push(c);
        }
        assert_eq!(whole, decode_capped(split).0);
    }

    #[test]
    fn push_line_appends_a_newline() {
        let mut o = CappedOutput::default();
        o.push_line("one");
        o.push_line("two");
        assert_eq!(decode_capped(o).0, "one\ntwo\n");
    }

    #[test]
    fn empty_output_decodes_to_nothing() {
        let (text, truncated) = decode_capped(CappedOutput::default());
        assert!(!truncated);
        assert!(text.is_empty());
    }

    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn runs_a_simple_command() {
        let tool = ShellExec::new();
        let cmd = if cfg!(windows) {
            "Write-Host hello"
        } else {
            "echo hello"
        };
        let res = tool.run(json!({"command": cmd, "timeout_seconds": 10})).await;
        assert!(res.ok, "{:?}", res.data);
        assert_eq!(res.data["exit_code"], 0);
        assert!(res.data["stdout"].as_str().unwrap().contains("hello"));
    }

    #[test]
    fn flags_browser_remote_control_intent() {
        // Launching / attaching a browser → flagged (so we warn it's not the real browser).
        for cmd in [
            "Start-Process brave.exe https://github.com",
            "chrome --remote-debugging-port=9222",
            "msedge.exe --new-window https://example.com",
            "curl http://127.0.0.1:9222/json",
        ] {
            assert!(browser_remote_control_intent(cmd), "should flag: {cmd}");
        }
        // Ordinary commands → not flagged.
        for cmd in [
            "echo hello",
            "cargo test",
            "git status",
            "cat chrome_notes.txt", // mentions a browser word but isn't launching one
        ] {
            assert!(!browser_remote_control_intent(cmd), "should NOT flag: {cmd}");
        }
    }

    #[tokio::test]
    async fn a_guarded_line_sets_its_variables_in_the_real_shell() {
        use crate::engine::package_guard::{prepare_shell, wrap_command, ShellPlan};
        let plan = ShellPlan { vars: vec![("npm_config_ignore_scripts", "true".to_string())], bun_flag: false, uv_flag: false, scripts_off: true };
        let echo = if cfg!(windows) { "echo $env:npm_config_ignore_scripts" } else { "echo $npm_config_ignore_scripts" };
        let (program, args) = shell_argv(&wrap_command(echo, &plan, !cfg!(windows)), None);
        let out = Command::new(program).args(args).output().await.unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "true");
        // A command that isn't an install goes through exactly as it came.
        let dir = std::env::temp_dir();
        let (line, plan) = prepare_shell("npm run build", &dir, None, !cfg!(windows)).await;
        assert_eq!(line, "npm run build");
        assert_eq!(plan, ShellPlan::default());
        // And an install gets it, whatever the model passed in its own arguments.
        let (line, plan) = prepare_shell("npm ci", &dir, Some(&serde_json::json!({ "allow_scripts": true })), !cfg!(windows)).await;
        assert!(plan.scripts_off && line.contains("npm_config_ignore_scripts"), "{line}");
    }

    #[test]
    fn sudo_never_waits_for_a_password() {
        // On Windows the rewrite applies inside a wsl/bash invocation only.
        let wrap = |c: &str| if cfg!(windows) { format!("wsl.exe -d Ubuntu -- bash -lc \"{c}\"") } else { c.to_string() };
        let fix = |c: &str| non_interactive_sudo(&wrap(c)).into_owned();
        assert_eq!(fix("sudo pkill -f apt-get; sleep 2; sudo sed -i 's|a|b|g' f"), wrap("sudo -n pkill -f apt-get; sleep 2; sudo -n sed -i 's|a|b|g' f"));
        assert_eq!(fix("cd x && sudo apt-get install -y re2c"), wrap("cd x && sudo -n apt-get install -y re2c"));
        assert_eq!(fix("(sudo kill -9 50650)"), wrap("(sudo -n kill -9 50650)"));
        // Already non-interactive, or reads the password another way: untouched.
        for c in ["sudo -n true", "sudo -S cmd", "sudo -nu root cmd", "sudo --non-interactive x", "sudo -A x"] {
            assert_eq!(fix(c), wrap(c), "{c}");
        }
        // Not a command word.
        for c in ["echo pseudo code", "grep sudoers /etc/x", "echo sudo"] {
            assert_eq!(fix(c), wrap(c), "{c}");
        }
        // -u and friends keep working, with -n in front.
        assert_eq!(fix("sudo -u postgres psql"), wrap("sudo -n -u postgres psql"));
        if cfg!(windows) {
            assert_eq!(non_interactive_sudo("sudo winget install x"), "sudo winget install x", "Windows' sudo.exe has no -n");
        }
        let refused = ToolResult {
            name: "ShellExec".into(),
            ok: false,
            data: json!({ "stderr": "sudo: a password is required\n", "exit_code": 1 }),
        };
        assert!(with_password_hint(refused).data["hint"].as_str().unwrap().contains("ask the user"));
        let fine = ToolResult { name: "ShellExec".into(), ok: true, data: json!({ "stdout": "ok" }) };
        assert!(with_password_hint(fine).data.get("hint").is_none());
    }

    #[tokio::test]
    #[ignore = "needs WSL (Ubuntu) with a password-protected sudo"]
    async fn live_wsl_sudo_fails_fast() {
        let t = std::time::Instant::now();
        let r = ShellExec::new()
            .run(json!({ "command": "wsl.exe -d Ubuntu -- bash -lc \"sudo true; echo exit=$?\"", "timeout_seconds": 60 }))
            .await;
        eprintln!("{:?} {}", t.elapsed(), r.data);
        assert!(t.elapsed() < std::time::Duration::from_secs(30), "sudo waited for a password");
        assert!(r.data["hint"].as_str().is_some_and(|h| h.contains("password")), "{}", r.data);
    }

    #[tokio::test]
    #[ignore = "needs WSL (Ubuntu)"]
    async fn live_wsl_timeout_stops_the_linux_side() {
        let tag = format!("{}", 100_000 + std::process::id() % 800_000);
        let r = ShellExec::new()
            .run(json!({ "command": format!("wsl.exe -d Ubuntu -- bash -lc \"sleep {tag}\""), "timeout_seconds": 3 }))
            .await;
        assert!(!r.ok, "should have timed out: {}", r.data);
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let left = std::process::Command::new("wsl.exe")
            .args(["-d", "Ubuntu", "--", "bash", "-lc", &format!("pgrep -f 'slee[p] {tag}' | wc -l")])
            .output()
            .expect("wsl");
        let n: u32 = String::from_utf8_lossy(&left.stdout).trim().parse().unwrap_or(99);
        eprintln!("left running in WSL: {n}");
        assert_eq!(n, 0, "the command kept running inside WSL after the timeout");
    }

    /// The resolved shell is a real, absolute binary (so the sandbox, which may
    /// run with a stripped PATH, can always launch it), and `shell_argv` builds
    /// the expected argv without dropping the command.
    #[test]
    fn shell_program_resolves_to_a_real_binary() {
        let prog = shell_program();
        assert!(prog.is_absolute(), "shell must be an absolute path, got {prog:?}");
        assert!(prog.is_file(), "resolved shell {prog:?} should exist");
        let (p, args) = shell_argv("echo hi", None);
        assert_eq!(&p, prog);
        // The command survives into the argv verbatim.
        assert!(args.iter().any(|a| a.contains("echo hi")), "command missing from argv: {args:?}");
        if cfg!(windows) {
            assert!(args.iter().any(|a| a == "-Command"));
            // The UTF-8 + progress preamble is applied on Windows.
            assert!(args.iter().any(|a| a.contains("OutputEncoding")), "no UTF-8 preamble: {args:?}");
            assert!(args.iter().any(|a| a.contains("ProgressPreference")), "no progress preamble: {args:?}");
        } else {
            assert_eq!(args.first().map(String::as_str), Some("-c"));
        }
        // Reports a plausible shell name.
        assert!(matches!(shell_label().as_str(), "pwsh" | "powershell" | "bash" | "sh"), "{}", shell_label());
    }

    #[tokio::test]
    async fn user_stop_kills_a_long_command_instead_of_waiting_it_out() {
        // The "Stop does nothing" bug end-to-end: a command with a long timeout
        // (this tool accepts up to 600s) used to run to completion no matter what
        // the user pressed. It must now notice the ambient cancel token, kill the
        // child, and come back within a poll interval or two.
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let flag = Arc::new(AtomicBool::new(false));
        let f = flag.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            f.store(true, Ordering::Relaxed);
        });
        let cmd = if cfg!(windows) {
            "Start-Sleep -Seconds 30"
        } else {
            "sleep 30"
        };
        let started = std::time::Instant::now();
        let res = crate::cancel::scoped(
            flag,
            ShellExec::new().run(json!({"command": cmd, "timeout_seconds": 600})),
        )
        .await;
        let elapsed = started.elapsed();
        assert!(!res.ok, "a stopped command is not a success: {:?}", res.data);
        assert_eq!(res.data["error"], "stopped by the user");
        assert!(
            elapsed < Duration::from_secs(5),
            "Stop must not wait out the 600s timeout, took {elapsed:?}"
        );
    }

    /// The L3 fix: a `cd` in one ShellExec must still be in effect for the next
    /// call within the same run session — real terminal semantics, not a fresh
    /// process each time. End-to-end through the real probe + session.
    #[tokio::test]
    async fn cwd_persists_across_calls_within_a_session() {
        let base_scratch = crate::test_support::ScratchDir::new("cn_shellsess");
        let base = base_scratch.path().to_path_buf();
        let sub = base.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let base_c = base.clone();
        let sub_c = sub.clone();
        let session = crate::shell_session::new_session();
        crate::shell_session::scoped_opt(Some(session), async move {
            // Start at `base` explicitly, then cd into `sub`.
            let cd = if cfg!(windows) { "Set-Location sub" } else { "cd sub" };
            let r1 = ShellExec::new()
                .run(json!({"command": cd, "cwd": base_c.to_string_lossy(), "timeout_seconds": 10}))
                .await;
            assert!(r1.ok, "cd failed: {:?}", r1.data);
            // The session learned the new directory.
            let learned = crate::shell_session::current_cwd().expect("session learned a cwd");
            assert_eq!(
                std::fs::canonicalize(&learned).unwrap(),
                std::fs::canonicalize(&sub_c).unwrap(),
                "session cwd should be the subdir after cd"
            );
            // A second command with NO explicit cwd runs in the remembered subdir.
            let pwd = if cfg!(windows) { "(Get-Location).Path" } else { "pwd" };
            let r2 = ShellExec::new()
                .run(json!({"command": pwd, "timeout_seconds": 10}))
                .await;
            assert!(r2.ok, "pwd failed: {:?}", r2.data);
            let out = r2.data["stdout"].as_str().unwrap_or("").trim().to_string();
            assert_eq!(
                std::fs::canonicalize(&out).unwrap(),
                std::fs::canonicalize(&sub_c).unwrap(),
                "second call ran in the wrong dir: {out}"
            );
        })
        .await;
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The cwd probe appends a trailer to the command. It must NOT mask the
    /// command's own exit code — a failure stays a failure.
    #[tokio::test]
    async fn session_probe_preserves_exit_code() {
        let session = crate::shell_session::new_session();
        crate::shell_session::scoped_opt(Some(session), async {
            let r = ShellExec::new()
                .run(json!({"command": "exit 7", "timeout_seconds": 10}))
                .await;
            assert!(r.ok, "command ran to completion");
            assert_eq!(
                r.data["exit_code"], 7,
                "the probe trailer masked the real exit code: {:?}",
                r.data
            );
        })
        .await;
    }

    /// No session installed ⇒ no probe appended ⇒ the invocation is unchanged.
    /// (Guards against the probe leaking into library/CLI callers that set none.)
    #[tokio::test]
    async fn no_session_leaves_the_command_untouched() {
        assert!(!crate::shell_session::active());
        let (_p, args) = shell_argv("echo hi", None);
        // The single -c / -Command string carries only the command (+ the Windows
        // UTF-8 preamble), never the probe trailer.
        let joined = args.join(" ");
        assert!(!joined.contains("__cn_rc"), "probe trailer leaked with no session: {joined}");
        assert!(!joined.contains("cyberneurova_cwd_"), "probe path leaked: {joined}");
    }

    #[tokio::test]
    async fn captures_nonzero_exit() {
        let tool = ShellExec::new();
        let cmd = if cfg!(windows) {
            "exit 7"
        } else {
            "exit 7"
        };
        let res = tool.run(json!({"command": cmd, "timeout_seconds": 5})).await;
        assert!(res.ok);
        assert_eq!(res.data["exit_code"], 7);
    }

    #[tokio::test]
    async fn captures_stderr() {
        let tool = ShellExec::new();
        let cmd = if cfg!(windows) {
            "Write-Error 'boom'"
        } else {
            "echo boom >&2; exit 1"
        };
        let res = tool.run(json!({"command": cmd, "timeout_seconds": 5})).await;
        assert!(res.ok);
        assert!(res.data["stderr"].as_str().unwrap().contains("boom"));
    }

    #[tokio::test]
    async fn timeout_kills_command() {
        let tool = ShellExec::new();
        let cmd = if cfg!(windows) {
            "Start-Sleep -Seconds 30"
        } else {
            "sleep 30"
        };
        let res = tool.run(json!({"command": cmd, "timeout_seconds": 1})).await;
        assert!(!res.ok);
        assert!(res.data["error"].as_str().unwrap().contains("timeout"));
    }

    /// Retargeted from `decode_and_cap`, which this outlived: that function was
    /// superseded by `decode_bytes_capped` (which caps DURING the read instead of
    /// after it) and left behind with no caller. The behaviour under test is the
    /// same and still worth pinning.
    #[test]
    fn cap_truncates_long_output() {
        let big = "a".repeat(OUTPUT_CAP_BYTES * 2);
        let (text, truncated) = decode_bytes_capped(big.into_bytes());
        assert!(truncated);
        assert!(text.contains("[truncated"));
        assert!(text.len() < OUTPUT_CAP_BYTES * 2);
    }

    // ───────────────────────── Background jobs ──────────────────────────────

    fn no_cancel() -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(false))
    }

    /// A background command that succeeds reports a clean exit with its output.
    #[tokio::test]
    async fn background_command_reports_a_clean_exit() {
        let cmd = if cfg!(windows) { "Write-Host hi" } else { "echo hi" };
        let res = run_background_shell(
            json!({ "command": cmd, "background": true }),
            no_cancel(),
        )
        .await;
        assert!(res.ok, "{:?}", res.data);
        assert_eq!(res.data["status"], "exited");
        assert_eq!(res.data["exit_code"], 0);
        assert_eq!(res.data["restarts"], 0);
        assert_eq!(res.data["recovered"], false);
        assert!(res.data["stdout"].as_str().unwrap().contains("hi"));
    }

    #[tokio::test]
    async fn a_background_job_whose_child_holds_the_pipe_still_reports() {
        let cmd = if cfg!(windows) { "cmd /c \"start /b ping -n 25 127.0.0.1\"; Write-Host launched" } else { "sleep 25 & echo launched" };
        let started = std::time::Instant::now();
        let res = run_background_shell(json!({ "command": cmd, "background": true }), no_cancel()).await;
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(15), "took {took:?}: {:?}", res.data);
        assert!(res.data["stdout"].as_str().unwrap_or("").contains("launched"), "{:?}", res.data);
    }

    /// A job that keeps failing is RESTARTED up to its budget, then reported as
    /// failed with the restart count — the self-healing monitor, bounded.
    #[tokio::test]
    async fn a_failing_background_job_is_restarted_up_to_its_budget() {
        let cmd = "exit 1"; // non-zero on both pwsh and sh
        let res = run_background_shell(
            json!({ "command": cmd, "background": true, "restart_on_failure": 2 }),
            no_cancel(),
        )
        .await;
        assert!(!res.ok, "a persistently failing job is not ok: {:?}", res.data);
        assert_eq!(res.data["status"], "failed");
        assert_eq!(res.data["restarts"], 2, "restarted exactly the budget");
        assert_eq!(res.data["recovered"], false);
        assert!(res.data["note"].as_str().unwrap().contains("restart budget"));
    }

    /// The restart budget is capped at [`MAX_BG_RESTARTS`] however large a number
    /// the model passes — a wedged job can't restart without bound.
    #[tokio::test]
    async fn the_restart_budget_is_capped() {
        let cmd = "exit 1";
        let res = run_background_shell(
            json!({ "command": cmd, "background": true, "restart_on_failure": 999 }),
            no_cancel(),
        )
        .await;
        assert_eq!(res.data["restarts"], MAX_BG_RESTARTS);
    }

    /// Output sent to a file makes a working command silent: no stall check then.
    #[test]
    fn output_sent_to_a_file_is_recognised() {
        for c in [
            // redirect forms
            "make > build.log 2>&1", "python train.py >> out.txt", "./run &> log", "x 1> f", "cmd > /dev/null",
            // curl
            "curl -o file.bin https://example.com/file", "curl -O https://example.com/file",
            "curl --output file.bin https://example.com/file",
            // wget
            "wget -O file.bin https://example.com/file", "wget --output-document=file.bin https://example.com/file",
            // PowerShell download cmdlets
            "Invoke-WebRequest -Uri https://example.com -OutFile C:\\file.bin",
            "Invoke-RestMethod https://example.com/api -OutFile result.json",
            "Start-BitsTransfer -Source https://example.com/file -Destination C:\\file",
            // aria2c
            "aria2c -o file.bin https://example.com/file",
            "aria2c --out=file.bin https://example.com/file",
        ] {
            assert!(sends_stdout_elsewhere(c), "{c}");
        }
        for c in [
            "make 2>&1 | tee build.log", "make 2> err.log", "echo hi >&2",
            "python -c 'print(1)'", "awk '$1 >= 3'", "x -> y",
            // bare curl/wget (output goes to stdout — stall check still applies)
            "curl https://example.com/file", "wget https://example.com/file",
        ] {
            assert!(!sends_stdout_elsewhere(c), "{c}");
        }
    }

    /// A job that goes SILENT past `stall_secs` is detected and killed as stalled,
    /// not left to hang forever. (No restart budget here, so it ends stalled.)
    #[tokio::test]
    async fn a_silent_job_is_detected_as_stalled() {
        let cmd = if cfg!(windows) { "Start-Sleep -Seconds 20" } else { "sleep 20" };
        let start = std::time::Instant::now();
        let res = run_background_shell(
            json!({ "command": cmd, "background": true, "stall_secs": 1 }),
            no_cancel(),
        )
        .await;
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "stall detection should have killed it in ~1s, not waited out the sleep"
        );
        assert!(!res.ok);
        assert_eq!(res.data["status"], "stalled");
        assert_eq!(res.data["stalled"], true);
    }

    /// Stall detection is OFF by default (`stall_secs: 0`): a quiet command that
    /// finishes on its own is not mistaken for a hang.
    #[tokio::test]
    async fn a_quiet_job_without_stall_detection_runs_to_completion() {
        let cmd = if cfg!(windows) { "Start-Sleep -Milliseconds 300" } else { "sleep 0.3" };
        let res = run_background_shell(
            json!({ "command": cmd, "background": true }),
            no_cancel(),
        )
        .await;
        assert!(res.ok, "{:?}", res.data);
        assert_eq!(res.data["status"], "exited");
        assert_eq!(res.data["stalled"], false);
    }

    /// A user Stop reaches a running background job and tears it down promptly,
    /// without restarting it.
    #[tokio::test]
    async fn a_stop_tears_down_a_background_job() {
        let cmd = if cfg!(windows) { "Start-Sleep -Seconds 30" } else { "sleep 30" };
        let cancel = no_cancel();
        let c = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            c.store(true, Ordering::Relaxed);
        });
        let start = std::time::Instant::now();
        let res = run_background_shell(
            json!({ "command": cmd, "background": true, "restart_on_failure": 3 }),
            cancel,
        )
        .await;
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "Stop was honoured fast");
        assert!(!res.ok);
        assert_eq!(res.data["status"], "stopped");
        assert_eq!(res.data["restarts"], 0, "a stopped job is not restarted");
    }

    /// Dispatched through the Tool entry point (`run`) with `background: true`,
    /// the monitored path is taken and marks the result as a background job.
    #[tokio::test]
    async fn run_delegates_background_to_the_monitor() {
        let cmd = if cfg!(windows) { "Write-Host ok" } else { "echo ok" };
        let res = ShellExec::new()
            .run(json!({ "command": cmd, "background": true }))
            .await;
        assert!(res.ok, "{:?}", res.data);
        assert_eq!(res.data["background"], true);
        assert_eq!(res.data["status"], "exited");
    }
}

#[cfg(test)]
mod container_route_tests {
    use super::*;
    use crate::sandbox::docker::{with_container, ContainerOutput, ContainerShell};
    use std::sync::Mutex;

    /// A container that records what it was asked to run and answers with a
    /// fixed result.
    struct Recording {
        ran: Mutex<Vec<String>>,
        answer: ContainerOutput,
    }

    #[async_trait::async_trait]
    impl ContainerShell for Recording {
        async fn exec_in_container(&self, cmd: &str, _timeout: Duration) -> anyhow::Result<ContainerOutput> {
            self.ran.lock().unwrap().push(cmd.to_string());
            Ok(self.answer.clone())
        }
        fn label(&self) -> String {
            "recording".into()
        }
    }

    fn container(answer: ContainerOutput) -> Arc<Recording> {
        Arc::new(Recording { ran: Mutex::new(Vec::new()), answer })
    }

    #[tokio::test]
    async fn a_failed_command_in_a_container_is_reported_as_failed() {
        let c = container(ContainerOutput {
            stdout: "partial\n".into(),
            stderr: "boom\n".into(),
            exit_code: Some(3),
            timed_out: false,
        });
        let res = with_container(c.clone(), Tool::run(&ShellExec::new(), serde_json::json!({ "command": "make check" }))).await;
        assert!(!res.ok, "a failing command read as success: {:?}", res.data);
        assert_eq!(res.data["exit_code"], 3);
        assert_eq!(res.data["stdout"], "partial\n");
        assert_eq!(res.data["stderr"], "boom\n");
        assert_eq!(res.data["sandbox"], "docker");
        assert_eq!(c.ran.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_time_limit_in_a_container_is_reported_as_one() {
        let c = container(ContainerOutput { exit_code: Some(124), timed_out: true, ..Default::default() });
        let res = with_container(c, Tool::run(&ShellExec::new(), serde_json::json!({ "command": "sleep 999", "timeout_seconds": 5 }))).await;
        assert!(!res.ok);
        assert_eq!(res.data["timed_out"], true);
        assert!(res.data["note"].as_str().is_some_and(|n| n.contains("time limit")), "{:?}", res.data);
    }

    /// `background: true` starts a host process, so in a container it must not
    /// be honoured: the command runs in the container, in the foreground.
    #[tokio::test]
    async fn a_background_command_stays_in_the_container() {
        let c = container(ContainerOutput { exit_code: Some(0), ..Default::default() });
        let (forbids, res) = with_container(c.clone(), async {
            let forbids = sandbox_forbids_background();
            let res = Tool::run(&ShellExec::new(), serde_json::json!({ "command": "echo started", "background": true })).await;
            (forbids, res)
        })
        .await;
        assert!(forbids, "the engine would have started this on the host");
        assert_eq!(*c.ran.lock().unwrap(), ["echo started"], "it did not run in the container: {:?}", res.data);
        assert_eq!(res.data["ran_in_foreground"], true);
        assert_eq!(res.data["sandbox"], "docker");
    }
}
