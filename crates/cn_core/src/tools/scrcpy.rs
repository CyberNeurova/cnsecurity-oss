//! `Scrcpy` tool — launch `scrcpy` for live Android screen mirror.
//!
//! v0.0.7 (Capabilities phase 1, Mobile surface) — the model uses
//! this when the user wants to see what's happening on the attached
//! Android device. Unlike most tools, scrcpy is a long-running GUI
//! process: we spawn it detached and return immediately with the
//! pid so the model can `kill` it later if needed. Stdout/stderr
//! are NOT captured — scrcpy's interesting output is the window
//! itself (preview-pane wiring lands in a later phase; for v0.0.7
//! the user just sees scrcpy's own OS-level window).
//!
//! # Threat model
//!
//! Same as ShellExec / AdbShell — scrcpy reads the device screen,
//! captures input forwarded by the user. The agent can't itself
//! type into the device through this tool; it just launches the
//! mirror. Stopping is via `taskkill /PID <pid>` (Windows) or
//! `kill <pid>` (Linux), which the model can dispatch via
//! ShellExec.
//!
//! # Prereq
//!
//! `scrcpy` must be on PATH. Windows: `winget install Genymobile.scrcpy`.
//! Linux: `apt install scrcpy` (Ubuntu 20.10+) or download release.
//! We surface a friendly error if missing.

use std::process::Stdio;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use super::{resolve_bundled_binary, Tool, ToolResult};

pub struct Scrcpy;

impl Scrcpy {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Scrcpy {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ScrcpyArgs {
    /// Optional device serial (`-s <serial>`). When None, scrcpy
    /// picks the default device (errors if multiple connected).
    #[serde(default)]
    serial: Option<String>,
    /// Cap the mirrored display's longest side in px. Smaller =
    /// less bandwidth + smoother. Default 1280.
    #[serde(default)]
    max_size: Option<u32>,
    /// Cap framerate. Default 60. Lower (15-30) saves CPU on the
    /// host.
    #[serde(default)]
    max_fps: Option<u32>,
    /// Bitrate in Mbps. Default 8. Drop to 2-4 over slow USB / WiFi.
    #[serde(default)]
    bit_rate_mbps: Option<u32>,
    /// Run scrcpy with `--no-control` so user input on host doesn't
    /// reach the device (read-only mirror). Default false.
    #[serde(default)]
    read_only: bool,
}

#[async_trait::async_trait]
impl Tool for Scrcpy {
    fn name(&self) -> &'static str {
        "Scrcpy"
    }

    fn description(&self) -> &'static str {
        "Launch `scrcpy` for live Android screen mirroring of a connected device. Spawns detached — returns the pid immediately. The mirror appears in scrcpy's own window. Useful for observing on-device behavior during dynamic analysis or pentest work."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"serial": "<optional device id>", "max_size": 1280, "max_fps": 60, "bit_rate_mbps": 8, "read_only": false}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: ScrcpyArgs = match serde_json::from_value(args.clone()) {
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

        // v0.0.7 Phase B — embed scrcpy as a child window inside the
        // cyberneurova preview pane. Give the scrcpy window a unique,
        // findable title so we can locate its HWND via FindWindowW
        // after spawn; spawn it borderless so the title bar doesn't
        // intrude inside the embedded area.
        let unique_title = format!("cyberneurova-mirror-{}", uuid::Uuid::new_v4().simple());
        let mut argv: Vec<String> = Vec::new();
        argv.push("--window-borderless".to_string());
        argv.push("--window-title".to_string());
        argv.push(unique_title.clone());
        if let Some(serial) = parsed.serial.as_deref().map(str::trim) {
            if !serial.is_empty() {
                argv.push("-s".to_string());
                argv.push(serial.to_string());
            }
        }
        if let Some(sz) = parsed.max_size {
            argv.push("--max-size".to_string());
            argv.push(sz.to_string());
        }
        if let Some(fps) = parsed.max_fps {
            argv.push("--max-fps".to_string());
            argv.push(fps.to_string());
        }
        if let Some(mbps) = parsed.bit_rate_mbps {
            argv.push("--bit-rate".to_string());
            argv.push(format!("{mbps}M"));
        }
        if parsed.read_only {
            argv.push("--no-control".to_string());
        }

        let binary = resolve_bundled_binary("scrcpy");
        log::info!(
            "[cyberneurova::tools::Scrcpy] binary={} argv={:?}",
            binary.display(), argv
        );

        let mut cmd = Command::new(&binary);
        // v0.0.7 deploy-hardening: capture stderr so we can surface
        // scrcpy's "no device connected" / "ERROR: Could not find any
        // ADB device" messages back to the agent. Without this, an
        // early-exit scrcpy returns ok=true with hwnd=0 and the agent
        // thinks the mirror is running when it actually isn't.
        cmd.args(&argv)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // Suppress the launcher console window (scrcpy opens its own
        // mirror window; this only hides the transient cmd shell).
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

        // Detach: spawn + return immediately. We DON'T wait for it.
        // The mirror window closes with the app (it is the app's, not the user's).
        crate::agent_job::prepare(&mut cmd);
        match cmd.spawn() {
            Ok(mut child) => {
                crate::agent_job::adopt(&child);
                // tokio's Child::id() returns Option<u32> (the child may
                // already have exited). Reduce to 0 for logging — we
                // only use it as a tag.
                let pid: u32 = child.id().unwrap_or(0);

                // v0.0.7 deploy-hardening: probe for early exit. scrcpy
                // dies fast when there's no device — we wait up to
                // 700ms for the process to settle, then check. If it
                // already exited (non-zero), drain stderr and surface
                // it as ok=false so the agent gets a real error
                // instead of a phantom-success result. If still
                // running, hand off the stderr handle to a detached
                // task that just drains-and-discards (otherwise the
                // pipe fills and scrcpy stalls).
                tokio::time::sleep(std::time::Duration::from_millis(700)).await;
                if let Ok(Some(status)) = child.try_wait() {
                    let stderr_bytes = if let Some(mut h) = child.stderr.take() {
                        let mut buf = Vec::new();
                        let _ = h.read_to_end(&mut buf).await;
                        buf
                    } else {
                        Vec::new()
                    };
                    let stderr_str = String::from_utf8_lossy(&stderr_bytes).into_owned();
                    return ToolResult {
                        name: self.name().to_string(),
                        ok: false,
                        data: serde_json::json!({
                            "error": "scrcpy exited immediately — likely no device connected or scrcpy-server transfer failed. Run `AdbShell {command: \"devices\"}` to confirm a device is attached.",
                            "exit_code": status.code(),
                            "stderr": stderr_str,
                            "argv": argv,
                        }),
                    };
                }
                // Still running. Drain stderr in the background so the
                // pipe doesn't backpressure scrcpy. We log lines that
                // look like errors but don't block the response.
                if let Some(mut h) = child.stderr.take() {
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let _ = h.read_to_end(&mut buf).await;
                        if !buf.is_empty() {
                            log::debug!(
                                "[cyberneurova::tools::Scrcpy] stderr from pid={}: {}",
                                pid,
                                String::from_utf8_lossy(&buf)
                            );
                        }
                    });
                }

                // v0.0.7 Phase B — poll briefly for the scrcpy window to
                // appear so we can return its HWND. The preview-pane
                // embed needs the HWND to reparent + position. Polls
                // every 100ms up to 5s; if not found in time, returns
                // ok with a `null` hwnd and the agent / preview pane
                // logic falls back to the standalone-window behavior.
                let hwnd_u64: u64 = find_window_by_title_with_timeout(
                    &unique_title,
                    std::time::Duration::from_secs(5),
                )
                .await;
                let label = parsed
                    .serial
                    .as_deref()
                    .map(|s| format!("Android device ({s})"))
                    .unwrap_or_else(|| "Android device".to_string());

                ToolResult {
                    name: self.name().to_string(),
                    ok: true,
                    data: serde_json::json!({
                        "argv": argv,
                        "pid": pid,
                        "native_hwnd": hwnd_u64,
                        "window_title": unique_title,
                        "label": label,
                        "note": if hwnd_u64 != 0 {
                            "scrcpy launched + window located. The shell will reparent it into the preview pane on the right."
                        } else {
                            "scrcpy launched but its window couldn't be located in 5s — it will appear as a standalone window."
                        },
                    }),
                }
            }
            Err(e) => {
                let hint = if matches!(e.kind(), std::io::ErrorKind::NotFound) {
                    " (scrcpy isn't installed. Install it from the Tools Center in Research \u{2014} or put `scrcpy` on your PATH: Windows `winget install Genymobile.scrcpy`, Linux `apt install scrcpy`.)"
                } else {
                    ""
                };
                ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("scrcpy spawn failed: {e}{hint}"),
                        "argv": argv,
                    }),
                }
            }
        }
    }
}

/// v0.0.7 Phase B — poll up to `timeout` for a top-level window whose
/// title matches `title`. Returns the HWND as a u64, or 0 if not
/// found in time. Polls every 100ms.
///
/// Windows-only: on Linux this is a no-op returning 0 (the embed
/// path is Win32-specific; Linux scrcpy stays as a standalone
/// window for now — X11 reparenting via XReparentWindow is a
/// future-phase port).
#[cfg(windows)]
async fn find_window_by_title_with_timeout(
    title: &str,
    timeout: std::time::Duration,
) -> u64 {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    extern "system" {
        fn FindWindowW(class_name: *const u16, window_name: *const u16) -> *mut std::ffi::c_void;
    }

    let title_w: Vec<u16> = OsStr::new(title)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let deadline = std::time::Instant::now() + timeout;
    loop {
        // SAFETY: FindWindowW reads two NUL-terminated wide strings;
        // class_name is null (any class) and window_name is our
        // unique title above. Returns a HWND or NULL.
        let hwnd = unsafe { FindWindowW(std::ptr::null(), title_w.as_ptr()) };
        if !hwnd.is_null() {
            return hwnd as u64;
        }
        if std::time::Instant::now() >= deadline {
            return 0;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[cfg(not(windows))]
async fn find_window_by_title_with_timeout(
    _title: &str,
    _timeout: std::time::Duration,
) -> u64 {
    // Linux/macOS embed lands in a future phase. For now scrcpy
    // stays standalone — the tool still reports ok=true with
    // hwnd=0 and the chat surface shows the standalone-window note.
    0
}
