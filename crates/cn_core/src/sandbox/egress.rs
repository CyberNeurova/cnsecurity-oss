//! The egress gateway: the only way out of a sandbox container.
//!
//! A sandbox's commands run as root inside it, with raw-socket rights for
//! scans, so a rule inside the sandbox could be undone by a command it runs,
//! and a hand-made packet sent to any router on its network would get past a
//! proxy. So the sandbox has no network of its own (`--network none`):
//!
//! - a gateway container (`<sandbox>-gw`, image `sandbox/egress/`) sits on the
//!   outside network. It answers DNS for allowed names only, forwards packets
//!   only to allowed addresses, and runs the recording proxy, which lets
//!   through allowed hosts and GET/HEAD to read-only hosts;
//! - a short-lived privileged helper, run by the engine, joins the sandbox to
//!   the gateway with a private cable (a veth pair, `link.sh`). Everything the
//!   sandbox sends arrives at the gateway; its route and DNS point there;
//! - the sandbox has no network-admin rights, so it can change none of it.
//!
//! The host sets an [`EgressPolicy`] per run with [`apply`]. Until one is
//! applied, nothing goes out. Without the gateway image, a sandbox runs on its
//! old network, as before, and [`ensure_gateway`] says so.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::process::Command;

/// What was set up, by container name → the container's start time. A
/// sandbox checks itself before every command; the gateway's firewall and the
/// sandbox's route are set once per container start, not per command.
fn done() -> &'static Mutex<HashMap<String, String>> {
    static D: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    D.get_or_init(Default::default)
}

fn is_done(key: &str, started: &str) -> bool {
    done().lock().unwrap_or_else(|p| p.into_inner()).get(key).is_some_and(|s| s == started)
}

fn mark_done(key: &str, started: &str) {
    done().lock().unwrap_or_else(|p| p.into_inner()).insert(key.to_string(), started.to_string());
}

/// A running container's start time, or `None` when it isn't running.
async fn started_at(container: &str) -> Option<String> {
    let out = docker(&["inspect", "--format", "{{.State.Running}} {{.State.StartedAt}}", container], 15).await.ok()?;
    let t = text(&out);
    t.strip_prefix("true ").map(str::to_string).filter(|_| ok(&out))
}

/// The gateway image (`docker build -t cn-egress:v1 -f sandbox/egress/Dockerfile sandbox`).
pub const DEFAULT_IMAGE: &str = "cn-egress:v1";

/// What a sandbox may reach.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct EgressPolicy {
    /// Names (each covers its subdomains), IPs and IPv4 ranges: any method
    /// through the proxy, and forwarded on any port.
    pub allow: Vec<String>,
    /// Names reachable through the proxy with GET and HEAD only.
    pub read_only: Vec<String>,
    /// Refused even when `allow` covers them.
    pub deny: Vec<String>,
}

pub fn image() -> String {
    crate::identity::identity().env("EGRESS_IMAGE").filter(|s| !s.trim().is_empty()).unwrap_or_else(|| DEFAULT_IMAGE.to_string())
}

pub fn gateway_name(sandbox: &str) -> String {
    format!("{sandbox}-gw")
}

/// The cable a sandbox gets (its browser will get another).
const SANDBOX_LINK: u8 = 1;

/// The gateway's address on cable `n`; the container's is `.2`.
pub fn link_ip(n: u8) -> String {
    format!("10.250.{n}.1")
}

async fn docker(args: &[&str], secs: u64) -> Result<std::process::Output> {
    let mut cmd = Command::new("docker");
    cmd.args(args).stdin(std::process::Stdio::null()).kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(secs), cmd.output())
        .await
        .with_context(|| format!("docker {} timed out", args.first().unwrap_or(&"")))?
        .with_context(|| format!("docker {}", args.first().unwrap_or(&"")))
}

fn ok(out: &std::process::Output) -> bool {
    out.status.success()
}

fn text(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn off_slot() -> &'static Mutex<Option<String>> {
    static OFF: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    OFF.get_or_init(Default::default)
}

/// Stop using the gateway for the rest of this process (a host whose
/// self-test found it broken): new sandboxes start on their old network, as
/// without the image. Sandboxes already behind a gateway keep it.
pub fn turn_off(reason: &str) {
    *off_slot().lock().unwrap_or_else(|p| p.into_inner()) = Some(reason.to_string());
}

/// Why the gateway was turned off, when it was.
pub fn off_reason() -> Option<String> {
    off_slot().lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Whether the gateway image is here (once found, for the life of the process)
/// and the gateway hasn't been turned off ([`turn_off`]).
pub async fn available() -> bool {
    if off_reason().is_some() {
        return false;
    }
    static FOUND: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if FOUND.load(std::sync::atomic::Ordering::Relaxed) {
        return true;
    }
    let found = docker(&["image", "inspect", "--format", "{{.Id}}", &image()], 20).await.is_ok_and(|o| ok(&o));
    FOUND.store(found, std::sync::atomic::Ordering::Relaxed);
    found
}

/// The gateway's address for `sandbox` (on its cable), when the gateway runs.
pub async fn gateway_ip(sandbox: &str) -> Option<String> {
    started_at(&gateway_name(sandbox)).await.map(|_| link_ip(SANDBOX_LINK))
}

/// Start `sandbox`'s gateway on `outside`, its firewall set (nothing allowed
/// yet). `Some(address)` the sandbox reaches it at; `None` when the gateway
/// image isn't here: the sandbox then runs as before, on `outside`.
pub async fn ensure_gateway(sandbox: &str, outside: &str, labels: &[(String, String)]) -> Result<Option<String>> {
    if let Some(why) = off_reason() {
        log::warn!("[egress] the gateway is off ({why}): {sandbox} reaches the network without one");
        return Ok(None);
    }
    if !available().await {
        log::warn!(
            "[egress] no gateway image ({}): {sandbox} reaches the network without one (build it: docker build -t {} -f sandbox/egress/Dockerfile sandbox)",
            image(),
            DEFAULT_IMAGE
        );
        return Ok(None);
    }
    let gw = gateway_name(sandbox);
    if started_at(&gw).await.is_none() {
        let _ = docker(&["rm", "-f", &gw], 30).await;
        let mut args: Vec<String> = ["run", "--detach", "--init", "--name", &gw, "--network", outside, "--cap-drop", "ALL"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        // NET_ADMIN and NET_RAW for its firewall; nothing from the sandbox runs in here.
        for cap in ["NET_ADMIN", "NET_RAW", "NET_BIND_SERVICE", "SETUID", "SETGID", "KILL"] {
            args.extend(["--cap-add".to_string(), cap.to_string()]);
        }
        args.extend(["--sysctl".to_string(), "net.ipv4.ip_forward=1".to_string(), "--security-opt".to_string(), "no-new-privileges".to_string()]);
        args.extend(["--memory".to_string(), "512m".to_string(), "--pids-limit".to_string(), "256".to_string()]);
        for (k, v) in labels {
            args.extend(["--label".to_string(), format!("{k}={v}")]);
        }
        args.extend([image(), "sleep".to_string(), "infinity".to_string()]);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = docker(&refs, 60).await?;
        anyhow::ensure!(ok(&out), "could not start gateway {gw}: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    // Its firewall lives in its network namespace: set again after it restarts
    // (the script also re-applies the last policy it was given).
    let started = started_at(&gw).await.unwrap_or_default();
    if !is_done(&gw, &started) {
        let out = docker(&["exec", &gw, "/opt/cnsec/egress-init.sh"], 60).await?;
        anyhow::ensure!(ok(&out), "gateway firewall: {}", String::from_utf8_lossy(&out.stderr).trim());
        mark_done(&gw, &started);
        log::info!("[egress] gateway {gw} on {outside}");
    }
    Ok(Some(link_ip(SANDBOX_LINK)))
}

/// A running container's process id (on the Docker host).
async fn pid_of(container: &str) -> Option<String> {
    let out = docker(&["inspect", "--format", "{{.State.Pid}}", container], 15).await.ok()?;
    let pid = text(&out);
    (ok(&out) && pid.chars().all(|c| c.is_ascii_digit()) && pid != "0").then_some(pid)
}

/// Join `container` (started with `--network none`) to `gateway` with cable
/// `n`: its route and DNS point at the gateway. Done again whenever either
/// was restarted (a restart takes the cable away).
async fn link(container: &str, gateway: &str, n: u8) -> Result<()> {
    let (c_started, g_started) = (
        started_at(container).await.context("the container isn't running")?,
        started_at(gateway).await.context("the gateway isn't running")?,
    );
    let key = format!("{container}@{gateway}#{n}");
    let stamp = format!("{c_started}|{g_started}");
    if is_done(&key, &stamp) {
        return Ok(());
    }
    let (cpid, gpid) = (pid_of(container).await.context("no pid for the container")?, pid_of(gateway).await.context("no pid for the gateway")?);
    let out = docker(
        &["run", "--rm", "--privileged", "--pid", "host", "--network", "none", "--entrypoint", "/opt/cnsec/link.sh", &image(), &cpid, &gpid, &n.to_string()],
        60,
    )
    .await?;
    anyhow::ensure!(ok(&out), "could not link {container} to {gateway}: {}", String::from_utf8_lossy(&out.stderr).trim());
    let resolv = format!("printf 'nameserver {}\\noptions ndots:0\\n' > /etc/resolv.conf", link_ip(n));
    let out = docker(&["exec", "-u", "0", container, "sh", "-c", &resolv], 15).await?;
    // A browser container's root is read-only; its Chromium asks the proxy for
    // every name, so it needs no DNS of its own. A sandbox's tools do.
    if !ok(&out) {
        let why = String::from_utf8_lossy(&out.stderr).trim().to_string();
        anyhow::ensure!(n != SANDBOX_LINK, "could not set {container}'s DNS: {why}");
        log::info!("[egress] {container} keeps its DNS ({why}): it reaches names through the proxy");
    }
    mark_done(&key, &stamp);
    log::info!("[egress] {container} linked to {gateway} ({})", link_ip(n));
    Ok(())
}

/// The cable a sandbox's browser container gets.
const BROWSER_LINK: u8 = 2;

/// Join `browser` (started with `--network none` beside `sandbox`) to the
/// sandbox's gateway, and the flags its Chromium needs: browse through the
/// gateway's proxy, which lets a browser load anything (GET and HEAD) and send
/// only to allowed hosts, and accept only the certificates the gateway makes
/// (their key is its CA's), not every certificate. `None` without a gateway.
pub async fn attach_browser(browser: &str, sandbox: &str) -> Result<Option<Vec<String>>> {
    let gw = gateway_name(sandbox);
    if started_at(&gw).await.is_none() {
        return Ok(None);
    }
    link(browser, &gw, BROWSER_LINK).await?;
    let spki = "from cryptography import x509; from cryptography.hazmat.primitives import serialization, hashes; \
import base64; c = x509.load_pem_x509_certificate(open('/tmp/cn-proxy-ca/ca.pem','rb').read()); \
d = c.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo); \
h = hashes.Hash(hashes.SHA256()); h.update(d); print(base64.b64encode(h.finalize()).decode())";
    let out = docker(&["exec", &gw, "python3", "-c", spki], 30).await?;
    anyhow::ensure!(ok(&out), "the gateway's proxy isn't running yet (no CA): {}", String::from_utf8_lossy(&out.stderr).trim());
    let proxy = format!("http://{}:8899", link_ip(BROWSER_LINK));
    Ok(Some(vec![
        format!("--proxy-server={proxy}"),
        format!("--ignore-certificate-errors-spki-list={}", text(&out)),
    ]))
}

/// Join a running sandbox to its gateway (after every start: see [`link`]).
pub async fn attach_sandbox(sandbox: &str, _gateway_ip: &str) -> Result<()> {
    link(sandbox, &gateway_name(sandbox), SANDBOX_LINK).await
}

/// Set what `sandbox` may reach, for the run starting now. Also re-points it
/// at the gateway, in case either was restarted.
pub async fn apply(sandbox: &str, policy: &EgressPolicy) -> Result<()> {
    let gw = gateway_ip(sandbox).await.context("no gateway for this sandbox")?;
    attach_sandbox(sandbox, &gw).await?;
    let json = serde_json::to_string(policy)?;
    let mut cmd = Command::new("docker");
    cmd.args(["exec", "-i", &gateway_name(sandbox), "python3", "/opt/cnsec/egress_policy.py"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().context("docker exec egress_policy")?;
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        stdin.write_all(json.as_bytes()).await?;
    }
    let out = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output()).await.context("egress policy timed out")??;
    anyhow::ensure!(ok(&out), "egress policy: {}", String::from_utf8_lossy(&out.stderr).trim());
    log::info!("[egress] {sandbox}: {}", text(&out));
    Ok(())
}

/// Until the next [`apply`], let `sandbox` reach only what `policy` allows, not
/// its read-only hosts. Fails unless the gateway is the sandbox's only network
/// and checks where a request really goes, not just its Host header.
pub async fn lock(sandbox: &str, policy: &EgressPolicy) -> Result<()> {
    let out = docker(&["inspect", "--format", "{{.HostConfig.NetworkMode}} {{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}", sandbox], 15).await?;
    anyhow::ensure!(ok(&out) && text(&out) == "none none", "the sandbox has a network of its own");
    let out = docker(&["exec", &gateway_name(sandbox), "grep", "-q", "def _flow_refusal", "/opt/cnsec/cn_record.py"], 15).await?;
    anyhow::ensure!(ok(&out), "the gateway image is too old: rebuild it");
    apply(sandbox, &EgressPolicy { read_only: Vec::new(), ..policy.clone() }).await
}

/// Remove `sandbox`'s gateway (with the sandbox).
pub async fn remove(sandbox: &str) {
    let _ = docker(&["rm", "-f", &gateway_name(sandbox)], 30).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_sandbox() {
        assert_eq!(gateway_name("app-user-1a2b"), "app-user-1a2b-gw");
        assert_eq!(link_ip(1), "10.250.1.1");
        let p = EgressPolicy { allow: vec!["shop.test".into()], read_only: vec!["pypi.org".into()], deny: vec![] };
        assert_eq!(serde_json::to_value(&p).unwrap()["read_only"][0], "pypi.org");
    }

    #[tokio::test]
    async fn a_gateway_turned_off_is_not_used() {
        turn_off("the self-test failed");
        assert!(!available().await);
        assert_eq!(ensure_gateway("t-off", "bridge", &[]).await.unwrap(), None);
        assert_eq!(off_reason().as_deref(), Some("the self-test failed"));
    }
}
