//! `AdbShell` tool — run an `adb` (Android Debug Bridge) subcommand.
//!
//! Slice 68i — first cyber-research-specific tool in the catalog.
//! The model uses this to inspect Android devices, push/pull files,
//! install APKs, dump logcat, etc. Args are the adb subcommand
//! verbatim (e.g. `devices`, `shell ls /sdcard/Download`,
//! `install -r app.apk`). We prepend `adb` and shell out.
//!
//! # Threat model
//!
//! Same as ShellExec — the model has the same `adb` capabilities
//! the user has. If the user has a device connected and authorized,
//! the model can install/uninstall packages, read storage, dump
//! memory. The activity chip shows the command before the result
//! lands, so the user sees what's about to happen.
//!
//! # Prereq
//!
//! `adb` must be on PATH. We don't bundle it. On Windows users
//! typically get it via Android SDK platform-tools; we surface a
//! friendly error if `adb` isn't found.

use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use super::{resolve_bundled_binary, Tool, ToolResult};

const DEFAULT_TIMEOUT_SECS: u64 = 30;
const HARD_TIMEOUT_SECS: u64 = 300;
const OUTPUT_CAP_BYTES: usize = 128 * 1024;

pub struct AdbShell;

impl AdbShell {
    pub fn new() -> Self {
        Self
    }
}

impl Default for AdbShell {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdbShellArgs {
    /// adb subcommand. Examples:
    ///   "devices"
    ///   "shell ls /sdcard/Download"
    ///   "logcat -d -t 200"
    ///   "install -r myapp.apk"
    command: String,
    /// Optional device serial (`-s <serial>` prepended). When None,
    /// adb picks the default device.
    #[serde(default)]
    serial: Option<String>,
    /// Timeout in seconds. Default 30, hard cap 300.
    #[serde(default)]
    timeout_seconds: Option<u64>,
}

#[async_trait::async_trait]
impl Tool for AdbShell {
    fn name(&self) -> &'static str {
        "AdbShell"
    }

    fn description(&self) -> &'static str {
        "Run an `adb` subcommand against a connected Android device. Args are passed verbatim after `adb` (e.g. `devices`, `shell ls /sdcard/Download`, `install app.apk`)."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"command": "<adb subcommand>", "serial": "<optional device id>", "timeout_seconds": 30}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: AdbShellArgs = match serde_json::from_value(args.clone()) {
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

        let subcommand = parsed.command.trim().to_string();
        if subcommand.is_empty() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({"error": "empty 'command' arg"}),
            };
        }
        let timeout_secs = parsed
            .timeout_seconds
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
            .min(HARD_TIMEOUT_SECS)
            .max(1);

        // Split the subcommand into argv. Naive whitespace split is
        // fine for ~95% of adb invocations; the model rarely needs
        // shell pipelines through adb itself. If it does, it can
        // call ShellExec with the full `adb ... | ...` line.
        let mut argv: Vec<String> = Vec::new();
        if let Some(serial) = parsed.serial.as_deref().map(str::trim) {
            if !serial.is_empty() {
                argv.push("-s".to_string());
                argv.push(serial.to_string());
            }
        }
        argv.extend(subcommand.split_whitespace().map(|s| s.to_string()));

        let binary = resolve_bundled_binary("adb");
        log::info!(
            "[cyberneurova::tools::AdbShell] binary={} argv={:?} timeout={}s",
            binary.display(), argv, timeout_secs
        );

        let mut cmd = Command::new(&binary);
        cmd.args(&argv)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Don't flash an adb console window on Windows (CREATE_NO_WINDOW).
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);

        let start = std::time::Instant::now();
        // In the app's job, and killed if the wait is dropped (a timeout).
        cmd.kill_on_drop(true);
        crate::agent_job::prepare(&mut cmd);
        let mut child = match cmd.spawn() {
            Ok(c) => {
                crate::agent_job::adopt(&c);
                c
            }
            Err(e) => {
                // Friendly hint when adb isn't installed — the most
                // common failure mode on a fresh machine.
                let hint = if matches!(e.kind(), std::io::ErrorKind::NotFound) {
                    " (adb isn't installed. Install it from the Tools Center in Research \u{2014} or add Android SDK platform-tools to your PATH.)"
                } else {
                    ""
                };
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("adb spawn failed: {e}{hint}"),
                        "argv": argv,
                    }),
                };
            }
        };

        let stdout_handle = child.stdout.take();
        let stderr_handle = child.stderr.take();

        let exec = async {
            // A read ERROR is kept, not discarded. Swallowing it made a failed
            // read indistinguishable from a command that produced no output —
            // the agent then reasons about empty stdout as if that were the
            // result. Whatever was read is still returned; the error rides
            // alongside it so the caller can say which happened. Same theme as
            // #13 (a failing tool carried no reason).
            let stdout_task = tokio::spawn(async move {
                if let Some(mut h) = stdout_handle {
                    let mut buf = Vec::new();
                    let err = h.read_to_end(&mut buf).await.err().map(|e| e.to_string());
                    (buf, err)
                } else {
                    (Vec::new(), None)
                }
            });
            let stderr_task = tokio::spawn(async move {
                if let Some(mut h) = stderr_handle {
                    let mut buf = Vec::new();
                    let err = h.read_to_end(&mut buf).await.err().map(|e| e.to_string());
                    (buf, err)
                } else {
                    (Vec::new(), None)
                }
            });
            let status = child.wait().await;
            let stdout = stdout_task.await.unwrap_or_default();
            let stderr = stderr_task.await.unwrap_or_default();
            (status, stdout, stderr)
        };

        let outcome = tokio::time::timeout(Duration::from_secs(timeout_secs), exec).await;
        let elapsed_ms = start.elapsed().as_millis() as u64;

        match outcome {
            Ok((Ok(status), (stdout_bytes, out_err), (stderr_bytes, err_err))) => {
                let stdout = truncate_for_display(&stdout_bytes);
                let stderr = truncate_for_display(&stderr_bytes);
                let code = status.code();
                let ok = status.success();
                // Surface a stream-read failure instead of letting partial output
                // pass as the whole answer. `None` stays absent from the payload.
                let read_error = match (out_err, err_err) {
                    (None, None) => None,
                    (a, b) => Some(
                        [a.map(|e| format!("stdout: {e}")), b.map(|e| format!("stderr: {e}"))]
                            .into_iter()
                            .flatten()
                            .collect::<Vec<_>>()
                            .join("; "),
                    ),
                };
                ToolResult {
                    name: self.name().to_string(),
                    ok,
                    data: serde_json::json!({
                        "argv": argv,
                        "exit_code": code,
                        "stdout": stdout,
                        "stderr": stderr,
                        "elapsed_ms": elapsed_ms,
                        "read_error": read_error,
                        "output_complete": read_error.is_none(),
                    }),
                }
            }
            Ok((Err(e), _, _)) => ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("wait failed: {e}"),
                    "argv": argv,
                }),
            },
            Err(_) => ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("timed out after {timeout_secs}s"),
                    "argv": argv,
                }),
            },
        }
    }
}

fn truncate_for_display(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    if s.len() <= OUTPUT_CAP_BYTES {
        return s.into_owned();
    }
    // UTF-8-safe: a raw byte slice here panics when the cut lands inside a
    // multibyte char, and a panic on this thread freezes the UI (see `crate::text`).
    let head = crate::text::floor_char_boundary(&s, OUTPUT_CAP_BYTES / 2);
    let tail = crate::text::ceil_char_boundary(&s, s.len() - OUTPUT_CAP_BYTES / 2);
    format!("{head}\n\n…[adb output truncated]…\n\n{tail}")
}
