//! Shared helpers for recon adapters.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cn_core::sandbox::docker::active_container;

static SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{secs}")
}

pub(crate) fn obs_id() -> String {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("obs-{}-{n}", now())
}

pub(crate) fn excerpt(s: &str) -> String {
    const MAX: usize = 8_000;
    let mut out: String = s.chars().take(MAX).collect();
    if s.chars().count() > MAX {
        out.push_str("\n… [truncated]");
    }
    out
}

/// Run a shell command in the active sandbox when one is installed, otherwise
/// on the host. Capabilities are not allowed to silently bypass the sandbox:
/// callers that need isolation are run inside `with_container`.
pub(crate) async fn run(cmd: &str, timeout: Duration) -> Result<String, String> {
    if let Some(container) = active_container() {
        let output = container
            .exec_in_container(cmd, timeout)
            .await
            .map_err(|e| e.to_string())?;
        if output.timed_out {
            return Err(format!("command timed out after {}s", timeout.as_secs()));
        }
        let mut out = output.combined();
        if !output.success() {
            out.push_str(&format!("\n[exit {:?}]", output.exit_code));
        }
        return Ok(out);
    }
    let future = tokio::process::Command::new("sh")
        .arg("-c")
        .arg(cmd)
        // A timed-out scan must not keep running unsupervised.
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(timeout, future)
        .await
        .map_err(|_| format!("command timed out after {}s", timeout.as_secs()))?
        .map_err(|e| e.to_string())?;
    let mut out = String::from_utf8_lossy(&output.stdout).to_string();
    out.push_str(&String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        out.push_str(&format!("\n[exit {:?}]", output.status.code()));
    }
    Ok(out)
}

pub(crate) fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub(crate) fn strip_scheme(target: &str) -> String {
    let t = target.trim();
    let t = t
        .strip_prefix("https://")
        .or_else(|| t.strip_prefix("http://"))
        .unwrap_or(t);
    t.split('/').next().unwrap_or(t).to_string()
}

pub(crate) fn is_ip(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}
