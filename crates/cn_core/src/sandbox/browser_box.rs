//! The run's browser in a small container of its own, beside the run's sandbox.
//!
//! The sandbox image carries the whole toolbox (gigabytes) and a run gets
//! 512 MB, tight for a browser. When the browser image ([`image`], built from
//! `browser/Dockerfile`: Chromium's headless-only build, fonts and `socat`) is
//! there, the run's browser starts in its own container instead:
//!
//! - **Beside the sandbox:** on the sandbox's own Docker network (so the same
//!   isolation and firewall apply) and with its labels (so the same sweeps
//!   remove it). Named `<sandbox>-browser`; removed when the browser closes and
//!   when the run's sandbox is killed.
//! - **Locked down:** no mounts at all, read-only root, a private `/tmp`, every
//!   capability dropped, no-new-privileges, its own memory and process limits.
//! - **Reached the same way:** `docker exec … socat` on the container's
//!   loopback; no port is published.
//!
//! Without the image (a local install that didn't pull it) the browser runs in
//! the sandbox, as before. `CN_BROWSER_IMAGE=none` turns the box off.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::process::Command;

use super::docker::{ContainerOutput, ContainerShell};

/// The browser image.
pub const DEFAULT_IMAGE: &str = "cn-browser:v1";
/// Memory for the browser's container: enough for heavy single-page apps.
pub const MEMORY: &str = "1g";

/// The image to use: `CN_BROWSER_IMAGE`, else [`DEFAULT_IMAGE`]; `None` when
/// set to `none`/`off`.
pub fn image() -> Option<String> {
    match std::env::var("CN_BROWSER_IMAGE").map(|v| v.trim().to_string()) {
        Ok(v) if v.eq_ignore_ascii_case("none") || v.eq_ignore_ascii_case("off") => None,
        Ok(v) if !v.is_empty() => Some(v),
        _ => Some(DEFAULT_IMAGE.to_string()),
    }
}

/// The box's name for a sandbox container.
pub fn name_for(sandbox: &str) -> String {
    format!("{sandbox}-browser")
}

/// The `docker run` arguments for the box (everything but the labels and the
/// network, which come from the sandbox). Kept apart so a test can check them.
pub fn run_args(name: &str, image: &str) -> Vec<String> {
    [
        "run", "--detach", "--rm", "--init", "--name", name,
        "--read-only", "--tmpfs", "/tmp:rw,nosuid,size=768m", "--tmpfs", "/home/browser:rw,nosuid,size=512m",
        "--memory", MEMORY, "--cpus", "1.0", "--pids-limit", "256",
        "--security-opt", "no-new-privileges", "--cap-drop", "ALL",
        "--shm-size", "256m",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain(std::iter::once(image.to_string()))
    .collect()
}

/// Extra Chromium flags for this container, one per line (its gateway's proxy).
pub const FLAGS_FILE: &str = "/tmp/cn-browser-flags";

/// A running browser container. Removed when dropped.
pub struct BrowserBox {
    name: String,
}

impl BrowserBox {
    /// Start the box beside `sandbox` (a Docker container's name). `Ok(None)`
    /// when there is no browser image: the caller runs the browser in the
    /// sandbox instead.
    pub async fn start(sandbox: &str) -> Result<Option<Arc<Self>>> {
        let Some(image) = image() else { return Ok(None) };
        let has_image = Command::new("docker").args(["image", "inspect", "--format", "{{.Id}}", &image]).output().await;
        if !has_image.is_ok_and(|o| o.status.success()) {
            return Ok(None);
        }
        let inspect = Command::new("docker")
            .args([
                "inspect",
                "--format",
                "{{json .Config.Labels}}\t{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}",
                sandbox,
            ])
            .output()
            .await
            .context("docker inspect")?;
        anyhow::ensure!(inspect.status.success(), "the run's sandbox {sandbox} isn't running");
        let text = String::from_utf8_lossy(&inspect.stdout).to_string();
        let (labels, networks) = text.trim().split_once('\t').unwrap_or((text.trim(), ""));
        let labels: std::collections::BTreeMap<String, String> = serde_json::from_str(labels).unwrap_or_default();
        let network = networks.split_whitespace().next().unwrap_or("").to_string();
        // Never the host's network: the browser's loopback must be its own.
        anyhow::ensure!(!network.eq_ignore_ascii_case("host"), "the sandbox is on the host's network");

        // Behind an egress gateway the sandbox has no network ("none"): the
        // browser gets its own cable to the gateway (`egress::attach_browser`).
        let gated = super::egress::gateway_ip(sandbox).await.is_some();
        let network = if gated { "none".to_string() } else { network };
        let name = name_for(sandbox);
        let _ = Command::new("docker").args(["rm", "-f", &name]).output().await;
        let mut args = run_args(&name, &image);
        let image_arg = args.pop().expect("the image is last");
        for (k, v) in &labels {
            args.push("--label".into());
            args.push(format!("{k}={v}"));
        }
        if !network.is_empty() {
            args.push("--network".into());
            args.push(network);
        }
        args.push(image_arg);
        let out = Command::new("docker").args(&args).output().await.context("docker run")?;
        anyhow::ensure!(out.status.success(), "couldn't start the browser container: {}", String::from_utf8_lossy(&out.stderr).trim());
        if gated {
            let flags = match super::egress::attach_browser(&name, sandbox).await {
                Ok(Some(flags)) => flags,
                Ok(None) => anyhow::bail!("the sandbox's gateway stopped"),
                Err(e) => {
                    let _ = Command::new("docker").args(["rm", "-f", &name]).output().await;
                    return Err(e.context("couldn't join the browser to the sandbox's gateway"));
                }
            };
            // Read by the start script (`browser::start_script`).
            let write = format!("printf '%s\\n' {} > {FLAGS_FILE}", flags.iter().map(|f| format!("'{f}'")).collect::<Vec<_>>().join(" "));
            let out = Command::new("docker").args(["exec", "-u", "0", &name, "sh", "-c", &write]).output().await.context("docker exec")?;
            anyhow::ensure!(out.status.success(), "couldn't set the browser's proxy: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        log::info!("[browser] started container {name} beside {sandbox}");
        Ok(Some(Arc::new(Self { name })))
    }
}

#[async_trait::async_trait]
impl ContainerShell for BrowserBox {
    async fn exec_in_container(&self, cmd: &str, timeout: Duration) -> Result<ContainerOutput> {
        super::docker::exec_in(&self.name, cmd, timeout).await
    }

    fn label(&self) -> String {
        self.name.clone()
    }

    fn docker_name(&self) -> Option<String> {
        Some(self.name.clone())
    }
}

impl Drop for BrowserBox {
    fn drop(&mut self) {
        // `docker rm -f` from a plain thread: drop can happen outside a runtime.
        let name = self.name.clone();
        std::thread::spawn(move || {
            let _ = std::process::Command::new("docker").args(["rm", "-f", &name]).output();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Live: a browser container beside a sandbox that has an egress gateway
    /// (`CN_LIVE_SANDBOX=<sandbox container>`, its gateway's policy applied).
    /// It loads an allowed page and, read-only, a page outside the policy.
    #[tokio::test]
    #[ignore]
    async fn live_browser_box_goes_through_the_gateway() {
        let sandbox = std::env::var("CN_LIVE_SANDBOX").expect("CN_LIVE_SANDBOX");
        let b = BrowserBox::start(&sandbox).await.unwrap().expect("a browser image");
        let dump = |url: &str| {
            format!("B=$(command -v chromium-headless-shell || command -v chromium); $B --no-sandbox --headless $(tr '\\n' ' ' < {FLAGS_FILE}) --dump-dom {url} 2>/dev/null | head -c 300")
        };
        let inside = b.exec_in_container(&dump("http://host.docker.internal:3000/"), Duration::from_secs(60)).await.unwrap();
        assert!(inside.stdout.to_lowercase().contains("<html"), "in scope: {inside:?}");
        let outside = b.exec_in_container(&dump("https://example.com/"), Duration::from_secs(60)).await.unwrap();
        assert!(outside.stdout.contains("Example Domain"), "a page outside loads read-only: {outside:?}");
        let flags = b.exec_in_container(&format!("cat {FLAGS_FILE}"), Duration::from_secs(10)).await.unwrap();
        assert!(flags.stdout.contains("--proxy-server=http://10.250.2.1:8899") && flags.stdout.contains("spki-list="), "{flags:?}");
    }

    #[test]
    fn the_box_has_no_mounts_no_capabilities_and_its_own_limits() {
        let args = run_args("cnsec-abc-browser", "cn-browser:v1");
        let joined = args.join(" ");
        for banned in ["--volume", "-v ", "--mount", "--privileged", "--cap-add", "--network host", "--publish", "-p ", "docker.sock"] {
            assert!(!joined.contains(banned), "{banned} in {joined}");
        }
        for needed in ["--read-only", "--cap-drop ALL", "no-new-privileges", "--memory 1g", "--pids-limit 256", "--rm", "--init"] {
            assert!(joined.contains(needed), "{needed} missing from {joined}");
        }
        assert_eq!(args.last().map(String::as_str), Some("cn-browser:v1"));
        assert_eq!(name_for("cnsec-abc"), "cnsec-abc-browser");
    }
}
