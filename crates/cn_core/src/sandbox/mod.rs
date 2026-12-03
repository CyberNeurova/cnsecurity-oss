//! Sandbox — isolate host-touching tool execution.
//!
//! **Tier 0 (AppContainer)** is the hot path: every agent shell/file command
//! runs in a low-privilege Windows AppContainer (default-deny network +
//! filesystem) wrapped in a Job Object (process-tree kill on teardown). The
//! agent gets read/write on exactly ONE directory — the per-task `workspace` —
//! and nothing else: a prompt-injected or malicious command can't read the
//! user's tokens / `~/.ssh` and can't reach the network.
//!
//! Validated end-to-end on Win11 before this landed — see
//!, §7 (file-deny + net-deny +
//! scoped-workspace-write all confirmed).
//!
//! [`SandboxRunner::run`] is **blocking** (Win32 APIs + child wait); call it
//! from async via `tokio::task::spawn_blocking`. Wiring `shell_exec` (and the
//! adb/apk/file tools) through it is P2.2 — until then this module compiles and
//! is unit-callable but isn't on any tool path yet.

// WIP: consumed by the tool layer in P2.2.
#![allow(dead_code)]

use std::path::PathBuf;
use std::time::Duration;

#[cfg(windows)]
mod appcontainer;
pub mod browser;
pub mod browser_box;
pub mod capabilities;
pub mod docker;
pub mod egress;
pub mod image;
pub mod recording;
pub mod user;
#[cfg(target_os = "linux")]
pub mod firecracker;
pub mod firecracker_protocol;

/// Isolation strength for a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SandboxTier {
    /// No isolation — runs directly on the host. The "dangerous bypass":
    /// only reached when the sandbox is disabled or explicitly overridden.
    #[default]
    Off,
    /// Tier 0 — AppContainer (low integrity, no network capability) + Job
    /// Object. Works on Windows Home (no Hyper-V needed).
    AppContainer,
    /// Tier 3 — Firecracker microVM (Linux host + KVM required).
    /// Full VM isolation; tools can be installed; network controllable per-run.
    /// Requires `/dev/kvm`, the `firecracker` binary, a kernel image, and a
    /// rootfs containing the cn_guest_agent binary.
    Firecracker,
}

impl SandboxTier {
    pub fn label(self) -> &'static str {
        match self {
            SandboxTier::Off => "off",
            SandboxTier::AppContainer => "appcontainer",
            SandboxTier::Firecracker => "firecracker",
        }
    }
}

/// Runtime policy. Mirrors the `[sandbox]` block in `settings.toml`
///; settings wiring is P2.3.
#[derive(Debug, Clone)]
pub struct SandboxConfig {
    /// Master switch. When false, every run is [`SandboxTier::Off`].
    pub enabled: bool,
    /// Tier to use when enabled (subject to platform support).
    pub tier: SandboxTier,
    /// Whether a per-call `dangerouslyDisableSandbox` is honored. Off by
    /// default — a security product should make bypass deliberate.
    pub allow_unsandboxed: bool,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        // Default-ON Tier 0: the stronger stance for a security product.
        Self {
            enabled: true,
            tier: SandboxTier::AppContainer,
            allow_unsandboxed: false,
        }
    }
}

/// One command to run under the sandbox.
#[derive(Debug, Clone)]
pub struct SandboxCommand {
    /// Program to launch (absolute path preferred; a bare name is resolved
    /// against the host PATH by the OS).
    pub program: PathBuf,
    /// Arguments, already split (not a shell string).
    pub args: Vec<String>,
    /// The ONLY writable location, and the child's working directory. For a
    /// Code/Research task this is the project workdir; the agent reads/writes
    /// here and nowhere else.
    pub workspace: PathBuf,
    /// Wall-clock cap. On expiry the process tree is killed.
    pub timeout: Duration,
    /// Grant the `internetClient` capability so outbound network works
    /// (filesystem stays scoped regardless). `true` for trusted agent work
    /// that needs to fetch deps / reach APIs; `false` for untrusted-input
    /// analysis where exfiltration must be impossible.
    pub allow_network: bool,
}

/// Drain a pipe into a bounded sink. Chunked rather than `read_to_end`, so the
/// process never holds more than the cap however much the child writes.
fn read_capped<R: std::io::Read>(r: &mut R, out: &mut crate::tools::shell_exec::CappedOutput) {
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => out.push(&chunk[..n]),
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

/// Captured result of a sandboxed run.
#[derive(Debug, Default)]
pub struct SandboxOutput {
    /// Already decoded and capped: the cap is applied WHILE READING (see
    /// `read_capped`), so there is no unbounded buffer for a caller to cap after.
    pub stdout: String,
    pub stderr: String,
    /// Whether output was dropped to stay under the cap.
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    /// `None` if the process was killed (e.g. timeout) before exiting.
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    /// The tier that actually ran the command (may differ from requested if
    /// degraded). `Off` means it ran un-sandboxed.
    pub tier_used: SandboxTier,
}

/// Why a run could not be set up or executed.
#[derive(Debug)]
pub enum SandboxError {
    /// The requested tier isn't available on this platform/edition.
    Unsupported(String),
    /// Provisioning failed (profile, ACL grant, attribute list, …).
    Setup(String),
    /// The child process could not be spawned.
    Spawn(String),
    /// Generic filesystem / handle error.
    Io(String),
}

impl std::fmt::Display for SandboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SandboxError::Unsupported(e) => write!(f, "sandbox unsupported: {e}"),
            SandboxError::Setup(e) => write!(f, "sandbox setup failed: {e}"),
            SandboxError::Spawn(e) => write!(f, "sandbox spawn failed: {e}"),
            SandboxError::Io(e) => write!(f, "sandbox io error: {e}"),
        }
    }
}

impl std::error::Error for SandboxError {}

/// Whether to force EVERY shell command into the sandbox.
///
/// The sandbox is normally **agent-chosen per command** (the model sets
/// `sandbox: true` on `ShellExec` when a task warrants isolation — a
/// destructive/critical build, or untrusted/malware analysis). This is the
/// power-user / testing override: `CYBERNEUROVA_SANDBOX=all` runs *every*
/// command sandboxed. P2.3 surfaces a real setting.
pub fn force_all_from_env() -> bool {
    matches!(std::env::var("CYBERNEUROVA_SANDBOX").ok().as_deref(), Some("all"))
}

/// Runs commands under a configured isolation policy.
pub struct SandboxRunner {
    config: SandboxConfig,
}

impl SandboxRunner {
    pub fn new(config: SandboxConfig) -> Self {
        Self { config }
    }

    pub fn with_defaults() -> Self {
        Self::new(SandboxConfig::default())
    }

    pub fn config(&self) -> &SandboxConfig {
        &self.config
    }

    /// The tier this runner will actually use, accounting for config +
    /// platform support. (`Off` when disabled or unsupported.)
    pub fn effective_tier(&self) -> SandboxTier {
        if !self.config.enabled {
            return SandboxTier::Off;
        }
        match self.config.tier {
            SandboxTier::Off => SandboxTier::Off,
            SandboxTier::AppContainer => {
                if cfg!(windows) {
                    SandboxTier::AppContainer
                } else {
                    // No AppContainer off-Windows; degrade (don't pretend).
                    SandboxTier::Off
                }
            }
            SandboxTier::Firecracker => {
                // Firecracker requires Linux + /dev/kvm. On other platforms
                // degrade to Off — the tool layer checks active_vm() separately.
                #[cfg(target_os = "linux")]
                if std::path::Path::new("/dev/kvm").exists() {
                    return SandboxTier::Firecracker;
                }
                SandboxTier::Off
            }
        }
    }

    /// Run `cmd` under the effective tier. **Blocking** — call via
    /// `spawn_blocking` from async code.
    pub fn run(&self, cmd: SandboxCommand) -> Result<SandboxOutput, SandboxError> {
        match self.effective_tier() {
            SandboxTier::AppContainer => {
                #[cfg(windows)]
                {
                    appcontainer::run(&cmd)
                }
                #[cfg(not(windows))]
                {
                    run_unsandboxed(&cmd)
                }
            }
            // Firecracker is an async tier — it cannot be driven from this
            // blocking path. The tool layer routes to it BEFORE reaching here
            // (via `firecracker::active_vm()`), so this branch is only reached
            // if someone calls `SandboxRunner::run` directly with Firecracker
            // configured but no active VM task-local set. Degrade gracefully.
            SandboxTier::Firecracker => run_unsandboxed(&cmd),
            SandboxTier::Off => run_unsandboxed(&cmd),
        }
    }
}

/// Fallback executor: run directly on the host with no isolation. Used for
/// `SandboxTier::Off` and non-Windows dev builds. Drains stdout/stderr on
/// separate threads (deadlock-safe) and enforces the timeout by killing the
/// child.
fn run_unsandboxed(cmd: &SandboxCommand) -> Result<SandboxOutput, SandboxError> {
    use std::process::{Command, Stdio};

    let mut command = Command::new(&cmd.program);
    command
        .args(&cmd.args)
        .current_dir(&cmd.workspace)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Don't flash a console window on Windows (CREATE_NO_WINDOW).
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let mut child = command
        .spawn()
        .map_err(|e| SandboxError::Spawn(e.to_string()))?;

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    // BOUNDED reads. `read_to_end` into a plain `Vec` is unbounded: the 256KB cap
    // was applied by the caller only AFTER the child exited, so a chatty sandboxed
    // command allocated without limit first. Same defect as issue #19 in the
    // non-sandboxed reader, in a second implementation — and the worse of the two
    // places to have it, since the sandbox exists to run UNTRUSTED code.
    // `CappedOutput` keeps a head plus a rolling tail, bounded regardless of volume.
    let out_thread = std::thread::spawn(move || {
        let mut b = crate::tools::shell_exec::CappedOutput::default();
        if let Some(p) = out_pipe.as_mut() {
            read_capped(p, &mut b);
        }
        crate::tools::shell_exec::decode_capped(b)
    });
    let err_thread = std::thread::spawn(move || {
        let mut b = crate::tools::shell_exec::CappedOutput::default();
        if let Some(p) = err_pipe.as_mut() {
            read_capped(p, &mut b);
        }
        crate::tools::shell_exec::decode_capped(b)
    });

    let deadline = std::time::Instant::now() + cmd.timeout;
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(SandboxError::Io(e.to_string())),
        }
    };

    let (stdout, stdout_truncated) = out_thread.join().unwrap_or_default();
    let (stderr, stderr_truncated) = err_thread.join().unwrap_or_default();
    Ok(SandboxOutput {
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        exit_code,
        timed_out,
        tier_used: SandboxTier::Off,
    })
}
