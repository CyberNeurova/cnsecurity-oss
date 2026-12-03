//! The sandbox's recording proxy: every program's HTTP(S) traffic, numbered in
//! the run's request log and paced per host.
//!
//! The sandbox image carries mitmproxy and `sandbox/cn_record.py`. The engine
//! starts one proxy per container, as its own user (65534, so the commands it
//! serves can't change what it reports) and listening on the container's own
//! loopback. The addon prints one line per exchange; this module reads them
//! from the `docker exec` stream and adds each to the log of the run named in
//! its proxy credentials. Closing that stream stops the proxy.
//!
//! [`RecordingShell`] wraps a run's container: every command it runs gets
//! `HTTP(S)_PROXY` (credentials: the run's id and its rate) and a CA bundle
//! that trusts the proxy. The run's browser keeps its own recording (DevTools)
//! and the same log, and doesn't go through the proxy.
//!
//! Limits: a program that ignores the proxy settings (raw sockets: nmap,
//! masscan; or one told not to use a proxy) is neither recorded nor paced.
//! The proxy accepts any certificate from the servers it talks to, so programs
//! behind it see a valid certificate where the server's isn't.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::AsyncBufReadExt;

use super::docker::{ContainerOutput, ContainerShell};
use crate::browser_net::{NetLog, Recorded};

/// Where the proxy listens, inside the container.
pub const PORT: u16 = 8899;
/// The addon's place in the sandbox image.
pub const ADDON: &str = "/opt/cnsec/cn_record.py";
/// The bundle of the system's roots and the proxy's CA (written by the addon).
pub const CA_BUNDLE: &str = "/tmp/cn-proxy-ca/bundle.pem";
pub const CA_CERT: &str = "/tmp/cn-proxy-ca/ca.pem";
/// The user the proxy runs as.
const PROXY_USER: &str = "65534:65534";
const MARK: &str = "CNREC ";

type Runs = Mutex<HashMap<String, Weak<NetLog>>>;

/// One container's proxy. Held by each run that uses it; it stops when the
/// last one lets go.
pub struct RecordingProxy {
    container: String,
    /// Where commands reach it: the container's loopback, or its egress
    /// gateway's address (`super::egress`).
    host: String,
    /// The gateway enforces its policy: nothing bypasses the proxy.
    gateway: bool,
    runs: Arc<Runs>,
    _child: Mutex<tokio::process::Child>,
}

fn proxies() -> &'static Mutex<HashMap<String, Weak<RecordingProxy>>> {
    static P: OnceLock<Mutex<HashMap<String, Weak<RecordingProxy>>>> = OnceLock::new();
    P.get_or_init(Default::default)
}

/// Starting one container's proxy at a time.
fn start_lock() -> &'static tokio::sync::Mutex<()> {
    static L: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    L.get_or_init(Default::default)
}

/// A run id fit for a proxy user name.
pub fn safe_run_id(run: &str) -> String {
    run.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(80).collect()
}

async fn docker_quiet(args: &[&str], secs: u64) -> Option<std::process::Output> {
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args(args).stdin(std::process::Stdio::null()).kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(secs), cmd.output()).await.ok()?.ok()
}

impl RecordingProxy {
    /// The proxy of `container` (a Docker name), started if needed. `None`
    /// when the image has no proxy (an older image) or it didn't start: the
    /// run then works as before, without this recording.
    pub async fn for_container(container: &str, default_rps: f64) -> Option<Arc<Self>> {
        let _g = start_lock().lock().await;
        if let Some(p) = proxies().lock().unwrap_or_else(|p| p.into_inner()).get(container).and_then(Weak::upgrade) {
            return Some(p);
        }
        // Behind an egress gateway the proxy runs there, enforcing the run's
        // policy; otherwise in the container, on its loopback.
        let gateway_ip = super::egress::gateway_ip(container).await;
        let (runs_in, host, listen, egress) = match &gateway_ip {
            Some(ip) => (super::egress::gateway_name(container), ip.clone(), "0.0.0.0".to_string(), "true"),
            None => (container.to_string(), "127.0.0.1".to_string(), "127.0.0.1".to_string(), "false"),
        };
        let check = format!("command -v mitmdump >/dev/null && test -r {ADDON}");
        let has = docker_quiet(&["exec", &runs_in, "sh", "-c", &check], 15).await;
        if !has.is_some_and(|o| o.status.success()) {
            log::info!("[recording] {runs_in} has no recording proxy (rebuild the sandbox image): tool traffic isn't recorded");
            return None;
        }
        // A proxy left behind by an earlier engine process holds the port.
        let _ = docker_quiet(&["exec", "-u", PROXY_USER, &runs_in, "sh", "-c", "pkill -f '[m]itmdump .*cn_record' ; true"], 10).await;
        let rps = if default_rps.is_finite() && default_rps >= 0.0 { default_rps } else { 10.0 };
        let script = format!(
            "umask 077; exec mitmdump -q --listen-host {listen} --listen-port {PORT} -s {ADDON} \
             --set confdir=/tmp/cn-proxy/conf --set ssl_insecure=true --set stream_large_bodies=5m \
             --set cn_rps={rps} --set cn_egress={egress}"
        );
        let mut cmd = tokio::process::Command::new("docker");
        cmd.args(["exec", "-i", "-u", PROXY_USER, &runs_in, "sh", "-c", &script])
            .stdin(std::process::Stdio::piped())
            .kill_on_drop(true);
        let pending = crate::child_pipes::attach(&mut cmd);
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                log::warn!("[recording] couldn't start the proxy in {container}: {e}");
                return None;
            }
        };
        drop(cmd);
        let (out, err) = pending.take(&mut child).await;
        let out = out?;
        let runs: Arc<Runs> = Arc::default();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(read_lines(tokio::io::BufReader::new(out), runs.clone(), container.to_string(), ready_tx));
        if let Some(err) = err {
            let name = container.to_string();
            tokio::spawn(async move {
                let mut lines = tokio::io::BufReader::new(err).lines();
                while let Ok(Some(l)) = lines.next_line().await {
                    log::debug!("[recording] {name}: {l}");
                }
            });
        }
        if tokio::time::timeout(Duration::from_secs(20), ready_rx).await.ok().and_then(|r| r.ok()).is_none() {
            log::warn!("[recording] the proxy in {runs_in} didn't start: tool traffic isn't recorded");
            return None;
        }
        if gateway_ip.is_some() {
            // The sandbox trusts the gateway's CA: its programs and its system roots.
            if let Err(e) = install_ca(&runs_in, container).await {
                log::warn!("[recording] couldn't give {container} the gateway's CA: {e}");
            }
        }
        log::info!("[recording] proxy ready in {runs_in} for {container} at {host}:{PORT} ({rps} requests/s per host)");
        let p = Arc::new(Self { container: container.to_string(), host, gateway: gateway_ip.is_some(), runs, _child: Mutex::new(child) });
        proxies().lock().unwrap_or_else(|p| p.into_inner()).insert(container.to_string(), Arc::downgrade(&p));
        Some(p)
    }

    /// Send `run`'s exchanges to `log` (until the log is dropped).
    pub fn attach(&self, run: &str, log: &Arc<NetLog>) {
        let mut runs = self.runs.lock().unwrap_or_else(|p| p.into_inner());
        runs.retain(|_, l| l.strong_count() > 0);
        runs.insert(safe_run_id(run), Arc::downgrade(log));
    }

    pub fn container(&self) -> &str {
        &self.container
    }
}

/// Package registries: installs don't go through the proxy (not targets, and
/// not worth recording or slowing). Behind an egress gateway they do (as
/// read-only hosts): there is no other way out.
const DIRECT: &str = "localhost,127.0.0.1,::1,pypi.org,files.pythonhosted.org,deb.debian.org,security.debian.org,\
proxy.golang.org,sum.golang.org,registry.npmjs.org,rubygems.org,index.rubygems.org";
const DIRECT_GATEWAY: &str = "localhost,127.0.0.1,::1";

/// Shell lines that send a command's traffic through the proxy at `host` as
/// `run`, at `rps` requests per second per host (`None`: the proxy's default).
/// Only when the proxy is listening: a stopped proxy must not break the command.
pub fn env_lines(run: &str, rps: Option<f64>, host: &str, gateway: bool) -> String {
    let rate = rps.filter(|r| r.is_finite() && *r >= 0.0).map_or_else(|| "d".to_string(), |r| format!("{r}"));
    let url = format!("http://{}:{rate}@{host}:{PORT}", safe_run_id(run));
    let direct = if gateway { DIRECT_GATEWAY } else { DIRECT };
    format!(
        "if nc -z {host} {PORT} 2>/dev/null; then \
         export HTTP_PROXY='{url}' HTTPS_PROXY='{url}' http_proxy='{url}' https_proxy='{url}' \
         NO_PROXY='{direct}' no_proxy='{direct}'; \
         if [ -r {CA_BUNDLE} ]; then export SSL_CERT_FILE={CA_BUNDLE} CURL_CA_BUNDLE={CA_BUNDLE} \
         REQUESTS_CA_BUNDLE={CA_BUNDLE} NODE_EXTRA_CA_CERTS={CA_CERT}; fi; fi\n"
    )
}

/// Copy the gateway's CA bundle into the sandbox (where commands look for it)
/// and add its CA to the sandbox's system roots, so programs that ignore the
/// bundle variables (apt, Go) trust it too.
async fn install_ca(gateway: &str, sandbox: &str) -> Result<()> {
    for (from, to) in [(CA_BUNDLE, CA_BUNDLE), (CA_CERT, CA_CERT)] {
        let out = docker_quiet(&["exec", gateway, "cat", from], 15).await.context("read the gateway's CA")?;
        anyhow::ensure!(out.status.success(), "the gateway has no {from}");
        let mut cmd = tokio::process::Command::new("docker");
        let dir = std::path::Path::new(to).parent().map(|p| p.display().to_string()).unwrap_or_default();
        cmd.args(["exec", "-i", "-u", "0", sandbox, "sh", "-c", &format!("mkdir -p {dir} && cat > {to} && chmod 644 {to}")])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            stdin.write_all(&out.stdout).await?;
        }
        child.wait().await?;
    }
    let trust = format!(
        "if command -v update-ca-certificates >/dev/null; then cp {CA_CERT} /usr/local/share/ca-certificates/cn-egress.crt \
         && update-ca-certificates >/dev/null 2>&1; fi; true"
    );
    let _ = docker_quiet(&["exec", "-u", "0", sandbox, "sh", "-c", &trust], 60).await;
    Ok(())
}

async fn read_lines<R: tokio::io::AsyncBufRead + Unpin>(
    reader: R,
    runs: Arc<Runs>,
    container: String,
    ready: tokio::sync::oneshot::Sender<()>,
) {
    let mut ready = Some(ready);
    let mut lines = reader.lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let Some(json) = line.strip_prefix(MARK) else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else { continue };
        match v.get("event").and_then(|e| e.as_str()) {
            Some("ready") => {
                if let Some(r) = ready.take() {
                    let _ = r.send(());
                }
            }
            Some(other) => log::warn!("[recording] {container}: {other}: {}", v.get("error").and_then(|e| e.as_str()).unwrap_or("")),
            None => {
                let run = v.get("run").and_then(|r| r.as_str()).unwrap_or_default();
                let log = runs.lock().unwrap_or_else(|p| p.into_inner()).get(run).and_then(Weak::upgrade);
                if let Some(log) = log {
                    log.push_recorded(parse_exchange(&v));
                }
            }
        }
    }
    log::info!("[recording] the proxy in {container} stopped");
}

/// One addon line as a recorded exchange.
pub fn parse_exchange(v: &serde_json::Value) -> Recorded {
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let pairs = |k: &str| -> Vec<(String, String)> {
        v.get(k)
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|p| Some((p.get(0)?.as_str()?.to_string(), p.get(1)?.as_str()?.to_string())))
                    .collect()
            })
            .unwrap_or_default()
    };
    let opt = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    Recorded {
        method: s("method"),
        url: s("url"),
        request_headers: pairs("req_headers"),
        request_body: opt("req_body"),
        kind: Some(s("client")).filter(|c| !c.is_empty()).unwrap_or_else(|| "tool".into()),
        started: v.get("started").and_then(|x| x.as_f64()).unwrap_or_default(),
        status: v.get("status").and_then(|x| x.as_i64()),
        status_text: s("reason"),
        response_headers: pairs("resp_headers"),
        response_body: opt("resp_body"),
        mime: s("mime"),
        remote: opt("remote"),
        size: v.get("size").and_then(|x| x.as_f64()),
        failed: opt("error"),
        ms: v.get("ms").and_then(|x| x.as_f64()),
    }
}

/// A run's container whose commands go through the recording proxy. It also
/// tells each command's output which requests it made (`#N`), so a finding can
/// cite them.
pub struct RecordingShell {
    inner: Arc<dyn ContainerShell>,
    proxy: Arc<RecordingProxy>,
    log: Arc<NetLog>,
    env: String,
}

impl RecordingShell {
    pub fn new(inner: Arc<dyn ContainerShell>, proxy: Arc<RecordingProxy>, run: &str, rps: Option<f64>, log: Arc<NetLog>) -> Self {
        proxy.attach(run, &log);
        let env = env_lines(run, rps, &proxy.host, proxy.gateway);
        Self { inner, proxy, log, env }
    }

    pub fn proxy(&self) -> &Arc<RecordingProxy> {
        &self.proxy
    }
}

#[async_trait::async_trait]
impl ContainerShell for RecordingShell {
    async fn exec_in_container(&self, cmd: &str, timeout: Duration) -> Result<ContainerOutput> {
        self.inner.exec_in_container(&format!("{}{cmd}", self.env), timeout).await
    }

    fn label(&self) -> String {
        self.inner.label()
    }

    fn mount(&self) -> Option<(std::path::PathBuf, String)> {
        self.inner.mount()
    }

    fn docker_name(&self) -> Option<String> {
        self.inner.docker_name()
    }

    fn traffic(&self) -> Option<Arc<NetLog>> {
        Some(self.log.clone())
    }

    fn unrecorded(&self) -> Option<Arc<dyn ContainerShell>> {
        Some(self.inner.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_lines_name_the_run_and_its_rate() {
        let e = env_lines("job-1;rm -rf /", Some(2.5), "127.0.0.1", false);
        assert!(e.contains("HTTPS_PROXY='http://job-1rm-rf:2.5@127.0.0.1:8899'"), "{e}");
        assert!(env_lines("r", None, "127.0.0.1", false).contains("http://r:d@"));
        assert!(e.contains(CA_BUNDLE) && e.contains("pypi.org"));
        // Behind a gateway: its address, and package hosts go through it too.
        let g = env_lines("r", None, "172.30.0.2", true);
        assert!(g.contains("@172.30.0.2:8899") && g.contains("nc -z 172.30.0.2") && !g.contains("pypi.org"), "{g}");
    }

    #[test]
    fn addon_lines_become_numbered_exchanges() {
        let log = NetLog::new();
        let line = serde_json::json!({
            "run": "r1", "client": "curl", "method": "GET", "url": "https://shop.test/a?id=1'",
            "req_headers": [["Host", "shop.test"], ["Cookie", "a=1"]], "req_body": null,
            "started": 1700000000.5, "ms": 42, "status": 500, "reason": "Internal Server Error",
            "resp_headers": [["Set-Cookie", "x=1"], ["Set-Cookie", "y=2"], ["Content-Type", "text/html"]],
            "resp_body": "You have an error in your SQL syntax", "mime": "text/html", "size": 36
        });
        let n = log.push_recorded(parse_exchange(&line));
        assert_eq!(n, 1);
        let e = log.get(1).unwrap();
        assert_eq!(e.kind, "curl");
        assert_eq!(e.status, Some(500));
        assert_eq!(e.response_headers.as_ref().unwrap()["Set-Cookie"], "x=1\ny=2");
        assert!(e.response_body.as_deref().unwrap().contains("SQL syntax"));
        assert_eq!(log.summary_after(0, 5), vec!["#1 GET https://shop.test/a?id=1' → 500".to_string()]);
        assert!(log.summary_after(1, 5).is_empty());
        let failed = serde_json::json!({ "run": "r1", "method": "GET", "url": "https://down.test/", "error": "connection refused" });
        log.push_recorded(parse_exchange(&failed));
        assert!(log.summary_after(1, 5)[0].contains("failed: connection refused"));
    }
}
