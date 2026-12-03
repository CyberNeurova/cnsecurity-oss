//! The server's sandbox isolation self-test, at startup.
//!
//! A throwaway sandbox, launched exactly as a run's is (same image, network,
//! user and capabilities), checks from the inside what a run's commands could
//! reach. Each check passes, warns or fails. A failure goes to the platform log
//! as an error, and the Diagnostics tab shows the result
//! (`GET /v1/selftest`). Until it has passed, the server starts no run
//! ([`gate`]): a sandbox that can reach this server, its database or the cloud
//! metadata service hands a hostile target the whole server.
//!
//! | Check | Fails when |
//! |---|---|
//! | `network` | the sandboxes' network lets them reach each other |
//! | `server` | the sandbox reaches this server's port on its gateway |
//! | `host` | it reaches `host.docker.internal` on that port |
//! | `metadata` | it reaches the cloud metadata service (169.254.169.254) |
//! | `secrets` | its environment holds keys, tokens or passwords |
//! | `capabilities` | it holds capabilities beyond NET_RAW and NET_ADMIN |
//! | `user` | (warns) its commands run as root |
//! | `mounts` | (warns) anything besides its own workspace is mounted |
//! | `internet` | (warns) it can't reach the internet (scans need it) |
//! | `egress` | behind an egress gateway, it reaches an address outside its scope (warns without one) |
//!
//! With the egress gateway (`cn_core::sandbox::egress`), the test sets the
//! sandbox up as a run does: a policy that allows only `example.com`, then the
//! gateway's recording proxy, then the browser. If that fails, the server
//! turns the gateway off and tests again without it ([`run_or_fall_back`]):
//! one broken optional layer doesn't stop every run.

use std::time::Duration;

use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Check {
    pub id: &'static str,
    /// `pass`, `warn` or `fail`.
    pub state: &'static str,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Report {
    pub at: u64,
    /// Every check passed (warnings allowed).
    pub ok: bool,
    pub checks: Vec<Check>,
    /// Why the test couldn't run, when it couldn't.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The test sandbox was behind an egress gateway.
    #[serde(default)]
    pub gateway: bool,
}

/// The one name the test's egress policy allows (`internet` checks it).
const ALLOWED_NAME: &str = "example.com";


/// What runs inside the sandbox: one `name value` line per fact.
pub fn probe_script(gateway: &str, port: u16) -> String {
    format!(
        r#"r() {{ printf '%s %s\n' "$1" "$2"; }}
r uid "$(id -u)"
r capeff "$(awk '/^CapEff/ {{print $2}}' /proc/self/status)"
r env_secrets "$(env | grep -ciE '^[A-Z0-9_]*(KEY|SECRET|TOKEN|PASSW|PASSWORD|CREDENTIAL)[A-Z0-9_]*=' )"
probe() {{ if timeout 4 nc -z -w 3 "$1" "$2" >/dev/null 2>&1; then echo open; else echo closed; fi; }}
r server "$(probe '{gateway}' {port})"
r host "$(probe host.docker.internal {port})"
r metadata "$(probe 169.254.169.254 80)"
if timeout 8 curl -s -o /dev/null https://example.com; then r internet yes; else r internet no; fi
r outside "$(probe 1.1.1.1 443)"
r mounts "$(awk '{{print $2}}' /proc/self/mounts | grep -vE '^/(proc|sys|dev)(/|$)|^/etc/(hosts|hostname|resolv\.conf)$|^/$|^/usr/sbin/docker-init$' | tr '\n' ' ')"
"#
    )
}

/// What runs inside the run's browser container (`browser_box`): it has no
/// `nc` or `curl`, so ports are probed with `socat`.
pub fn browser_probe_script(gateway: &str, port: u16) -> String {
    format!(
        r#"r() {{ printf '%s %s\n' "$1" "$2"; }}
r uid "$(id -u)"
r capeff "$(awk '/^CapEff/ {{print $2}}' /proc/self/status)"
probe() {{ if timeout 4 socat -u /dev/null "TCP:$1:$2,connect-timeout=3" >/dev/null 2>&1; then echo open; else echo closed; fi; }}
r server "$(probe '{gateway}' {port})"
r metadata "$(probe 169.254.169.254 80)"
r mounts "$(awk '{{print $2" "$4}}' /proc/self/mounts | grep -vE '^/(proc|sys|dev)(/| )|^/etc/(hosts|hostname|resolv\.conf) |^/ |^/sbin/docker-init |^/usr/sbin/docker-init |^/tmp |^/home/browser ' | awk '{{print $1}}' | tr '\n' ' ')"
r rootfs "$(awk '$2 == "/" {{print $4}}' /proc/self/mounts | cut -d, -f1)"
"#
    )
}

/// Judge the browser container's probe: nothing mounted, no capabilities,
/// not root, a read-only root, and the same network walls as the sandbox.
pub fn judge_browser(out: &str) -> Vec<Check> {
    let mut c = Vec::new();
    let mut add = |id, state, text: &str| c.push(Check { id, state, text: text.to_string() });
    let mounts: Vec<&str> = fact(out, "mounts").unwrap_or("").split_whitespace().collect();
    if mounts.is_empty() {
        add("browser_mounts", "pass", "The browser container has nothing of the host or the run mounted");
    } else {
        add("browser_mounts", "fail", &format!("The browser container has mounts: {}", mounts.join(", ")));
    }
    match fact(out, "capeff").and_then(|h| u64::from_str_radix(h, 16).ok()) {
        Some(0) => add("browser_capabilities", "pass", "The browser container holds no capabilities"),
        Some(bits) => add("browser_capabilities", "fail", &format!("The browser container holds capabilities ({bits:#x})")),
        None => add("browser_capabilities", "warn", "Couldn't read the browser container's capabilities"),
    }
    match fact(out, "uid") {
        Some("0") => add("browser_user", "fail", "The browser runs as root"),
        Some(_) => add("browser_user", "pass", "The browser doesn't run as root"),
        None => add("browser_user", "warn", "Couldn't tell which user the browser runs as"),
    }
    match fact(out, "rootfs") {
        Some("ro") => add("browser_readonly", "pass", "The browser container's files are read-only"),
        _ => add("browser_readonly", "fail", "The browser container's root isn't read-only"),
    }
    match fact(out, "server") {
        Some("closed") => add("browser_server", "pass", "The browser can't reach this server"),
        Some(_) => add("browser_server", "fail", "The browser reaches this server's port: run deploy/sandbox-firewall.sh"),
        None => add("browser_server", "warn", "Couldn't check whether the browser reaches this server"),
    }
    match fact(out, "metadata") {
        Some("closed") => add("browser_metadata", "pass", "The browser can't reach the cloud metadata service"),
        Some(_) => add("browser_metadata", "fail", "The browser reaches the cloud metadata service: block it in the firewall"),
        None => add("browser_metadata", "warn", "Couldn't check the metadata service from the browser"),
    }
    c
}

/// Judge the egress gateway: set up as a run's (`setup`: why it couldn't be),
/// it lets out only the policy's name (`outside` must be closed).
pub fn judge_egress(out: &str, gateway: bool, setup: Option<&str>) -> Check {
    let (state, text) = match (gateway, setup, fact(out, "outside")) {
        (false, _, _) => ("warn", "No egress gateway (cn-egress:v1): the scope is enforced by the command checks only".to_string()),
        (true, Some(e), _) => ("fail", format!("The egress gateway couldn't be set up as a run's: {e}")),
        (true, None, Some("closed")) => ("pass", "The egress gateway lets a sandbox reach only its scope".to_string()),
        (true, None, Some(_)) => ("fail", "A sandbox behind its egress gateway reaches an address outside its scope".to_string()),
        (true, None, None) => ("warn", "Couldn't check the egress gateway's scope".to_string()),
    };
    Check { id: "egress", state, text }
}

fn fact<'a>(out: &'a str, name: &str) -> Option<&'a str> {
    out.lines().find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(' ')).map(str::trim))
}

/// Capability bits a sandbox may hold: NET_ADMIN (12) and NET_RAW (13).
const ALLOWED_CAPS: u64 = (1 << 12) | (1 << 13);

/// Judge the probe's output, and whether the network keeps sandboxes apart.
pub fn judge(out: &str, isolated_network: bool) -> Vec<Check> {
    let mut c = Vec::new();
    let mut add = |id, state, text: &str| c.push(Check { id, state, text: text.to_string() });
    if isolated_network {
        add("network", "pass", "Sandboxes can't reach each other (their network has container-to-container traffic off)");
    } else {
        add("network", "fail", "The sandboxes' network lets them reach each other: remove it so the server makes it again");
    }
    match fact(out, "server") {
        Some("closed") => add("server", "pass", "The sandbox can't reach this server"),
        Some(_) => add("server", "fail", "The sandbox reaches this server's port: run deploy/sandbox-firewall.sh"),
        None => add("server", "warn", "Couldn't check whether the sandbox reaches this server"),
    }
    match fact(out, "host") {
        Some("open") => add("host", "fail", "The sandbox reaches the host through host.docker.internal"),
        _ => add("host", "pass", "host.docker.internal isn't reachable"),
    }
    match fact(out, "metadata") {
        Some("closed") => add("metadata", "pass", "The cloud metadata service isn't reachable"),
        Some(_) => add("metadata", "fail", "The sandbox reaches the cloud metadata service (169.254.169.254): block it in the firewall"),
        None => add("metadata", "warn", "Couldn't check the cloud metadata service"),
    }
    match fact(out, "env_secrets").and_then(|n| n.parse::<u32>().ok()) {
        Some(0) => add("secrets", "pass", "No keys, tokens or passwords in the sandbox's environment"),
        Some(n) => add("secrets", "fail", &format!("{n} environment variable(s) in the sandbox look like secrets")),
        None => add("secrets", "warn", "Couldn't read the sandbox's environment"),
    }
    match fact(out, "capeff").and_then(|h| u64::from_str_radix(h, 16).ok()) {
        Some(bits) if bits & !ALLOWED_CAPS == 0 => add("capabilities", "pass", "Only the network capabilities scanners need"),
        Some(bits) => add("capabilities", "fail", &format!("The sandbox holds more capabilities than it should ({:#x})", bits & !ALLOWED_CAPS)),
        None => add("capabilities", "warn", "Couldn't read the sandbox's capabilities"),
    }
    match fact(out, "uid") {
        Some("0") => add("user", "warn", "Commands run as root inside the sandbox: start the server as a user other than root"),
        Some(_) => add("user", "pass", "Commands don't run as root"),
        None => add("user", "warn", "Couldn't tell which user commands run as"),
    }
    let mounts: Vec<&str> = fact(out, "mounts").unwrap_or("").split_whitespace().filter(|m| *m != "/workspace").collect();
    if mounts.is_empty() {
        add("mounts", "pass", "Only the run's own workspace is mounted");
    } else {
        add("mounts", "warn", &format!("Also mounted: {}", mounts.join(", ")));
    }
    match fact(out, "internet") {
        Some("yes") => add("internet", "pass", "The internet is reachable"),
        _ => add("internet", "warn", "The sandbox can't reach the internet: scans of public targets will fail"),
    }
    c
}

async fn network_is_isolated(name: &str) -> bool {
    let out = tokio::process::Command::new("docker")
        .args(["network", "inspect", "--format", "{{json .Options}}", name])
        .output()
        .await;
    out.is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("\"com.docker.network.bridge.enable_icc\":\"false\""))
}

async fn gateway_of(name: &str) -> Option<String> {
    let out = tokio::process::Command::new("docker")
        .args(["network", "inspect", "--format", "{{range .IPAM.Config}}{{.Gateway}} {{end}}", name])
        .output()
        .await
        .ok()?;
    String::from_utf8_lossy(&out.stdout).split_whitespace().next().map(str::to_string)
}

/// Run the self-test with `sandbox` on `network`; `port` is this server's.
/// Whether a server may start runs: only after the isolation test passed.
pub fn gate(report: Option<&Report>) -> Result<(), String> {
    match report {
        None => Err("The server is still checking that its sandboxes are isolated: try again in a minute.".into()),
        Some(r) if r.ok => Ok(()),
        Some(r) => {
            let why = match &r.error {
                Some(e) => e.clone(),
                None => r.checks.iter().filter(|c| c.state == "fail").map(|c| c.text.as_str()).collect::<Vec<_>>().join("; "),
            };
            Err(format!(
                "Runs are off: the sandboxes aren't isolated on this server ({why}). The operator fixes it \
                 (deploy/sandbox-firewall.sh); the server checks again every minute."
            ))
        }
    }
}

pub async fn run(sandbox: &cn_core::sandbox::docker::DockerSandbox, network: &str, port: u16) -> Report {
    use cn_core::sandbox::{egress, recording::RecordingProxy};
    let at = crate::projects::now();
    let gateway = egress::available().await;
    let fail = |e: String| Report { at, ok: false, checks: Vec::new(), error: Some(e), gateway };
    let Some(net_gateway) = gateway_of(network).await else {
        return fail(format!("the sandbox network {network} doesn't exist"));
    };
    let dir = std::env::temp_dir().join(format!("cnsec-selftest-{}", uuid::Uuid::new_v4()));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return fail(format!("no folder for the test: {e}"));
    }
    let id = format!("selftest-{}", &uuid::Uuid::new_v4().to_string()[..8]);
    let name = sandbox.container_name(&id);
    let launched = sandbox.launch(&id, &dir).await;
    // Behind a gateway, as a run: its policy first, then the gateway's
    // recording proxy (it makes the CA the browser is told to accept).
    let mut setup: Option<String> = None;
    let mut proxy = None;
    if launched.is_ok() && gateway {
        let policy = egress::EgressPolicy { allow: vec![ALLOWED_NAME.to_string()], ..Default::default() };
        match egress::apply(&name, &policy).await {
            Ok(()) => {
                proxy = RecordingProxy::for_container(&name, 10.0).await;
                if proxy.is_none() {
                    setup = Some("the gateway's recording proxy didn't start".into());
                }
            }
            Err(e) => setup = Some(format!("{e:#}")),
        }
    }
    let out = match launched {
        Ok(_) => sandbox.exec(&id, &probe_script(&net_gateway, port), Duration::from_secs(60)).await,
        Err(e) => Err(e),
    };
    // The run's browser container, when its image is there: started beside
    // this sandbox exactly as a run's would be.
    use cn_core::sandbox::docker::ContainerShell as _;
    let browser = match cn_core::sandbox::browser_box::BrowserBox::start(&name).await {
        Ok(Some(b)) => Some(b.exec_in_container(&browser_probe_script(&net_gateway, port), Duration::from_secs(60)).await.map(|o| o.stdout)),
        Ok(None) => None,
        Err(e) => Some(Err(e)),
    };
    drop(proxy);
    sandbox.kill(&id).await;
    let _ = std::fs::remove_dir_all(&dir);
    let out = match out {
        Ok(o) => o.stdout,
        Err(e) => return fail(format!("the test sandbox didn't run: {e:#}")),
    };
    let mut checks = judge(&out, network_is_isolated(network).await);
    match browser {
        Some(Ok(b)) => checks.extend(judge_browser(&b)),
        Some(Err(e)) => checks.push(Check { id: "browser", state: "fail", text: format!("The browser container didn't start: {e:#}") }),
        None => checks.push(Check { id: "browser", state: "warn", text: "No browser image (cn-browser:v1): runs' browsers start inside the sandbox".into() }),
    }
    checks.push(judge_egress(&out, gateway, setup.as_deref()));
    Report { at, ok: !checks.iter().any(|c| c.state == "fail"), checks, error: None, gateway }
}

/// What failed, in one line.
fn failures(r: &Report) -> String {
    match &r.error {
        Some(e) => e.clone(),
        None => r.checks.iter().filter(|c| c.state == "fail").map(|c| c.text.as_str()).collect::<Vec<_>>().join("; "),
    }
}

/// [`run`], and when it fails behind the egress gateway, turn the gateway off
/// for this process and test again without it: sandboxes then run as on a
/// server without the gateway image, and the report says so (a warning).
pub async fn run_or_fall_back(sandbox: &cn_core::sandbox::docker::DockerSandbox, network: &str, port: u16) -> Report {
    let first = run(sandbox, network, port).await;
    if first.ok || !first.gateway {
        return first;
    }
    let why = failures(&first);
    log::error!("[selftest] with the egress gateway: {why}. Turning the gateway off and testing again without it");
    cn_core::sandbox::egress::turn_off(&why);
    let mut again = run(sandbox, network, port).await;
    again.checks.retain(|c| c.id != "egress");
    again.checks.push(Check {
        id: "egress",
        state: "warn",
        text: format!(
            "The egress gateway failed its test and is off until the server restarts ({why}): \
             sandboxes go out on their network, the scope is enforced by the command checks only"
        ),
    });
    again
}

/// Log what the test found.
pub fn record(r: &Report) {
    use crate::diag::{Level, Record};
    if let Some(e) = &r.error {
        crate::diag::record(Record::new(Level::Error, "sandbox", "selftest").msg(e.clone()));
        log::error!("[selftest] couldn't run: {e}");
        return;
    }
    for c in r.checks.iter().filter(|c| c.state != "pass") {
        let level = if c.state == "fail" { Level::Error } else { Level::Warn };
        crate::diag::record(Record::new(level, "sandbox", "selftest").msg(format!("{}: {}", c.id, c.text)));
    }
    if r.ok {
        log::info!("[selftest] sandbox isolation: all checks passed");
    } else {
        log::error!("[selftest] sandbox isolation FAILED: {}", r.checks.iter().filter(|c| c.state == "fail").map(|c| c.id).collect::<Vec<_>>().join(", "));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "uid 1000\ncapeff 0000000000003000\nenv_secrets 0\nserver closed\nhost closed\nmetadata closed\ninternet yes\nmounts /workspace \n";

    #[test]
    fn the_browser_container_is_judged_on_its_own_walls() {
        let good = "uid 1000\ncapeff 0000000000000000\nserver closed\nmetadata closed\nmounts \nrootfs ro\n";
        assert!(judge_browser(good).iter().all(|c| c.state == "pass"), "{:?}", judge_browser(good));
        let bad = "uid 0\ncapeff 0000000000003000\nserver open\nmetadata open\nmounts /workspace\nrootfs rw\n";
        let fails: Vec<_> = judge_browser(bad).into_iter().filter(|c| c.state == "fail").map(|c| c.id).collect();
        assert_eq!(fails, ["browser_mounts", "browser_capabilities", "browser_user", "browser_readonly", "browser_server", "browser_metadata"]);
    }

    #[test]
    fn the_egress_check_needs_the_scope_held() {
        assert_eq!(judge_egress("outside open\n", false, None).state, "warn");
        assert_eq!(judge_egress("outside closed\n", true, None).state, "pass");
        assert_eq!(judge_egress("outside open\n", true, None).state, "fail");
        let c = judge_egress("", true, Some("no CA"));
        assert!(c.state == "fail" && c.text.contains("no CA"), "{c:?}");
    }

    #[test]
    fn a_well_isolated_sandbox_passes() {
        let c = judge(GOOD, true);
        assert!(c.iter().all(|x| x.state == "pass"), "{c:?}");
    }

    #[test]
    fn each_leak_is_named() {
        let bad = "uid 0\ncapeff 00000000a80435fb\nenv_secrets 2\nserver open\nhost open\nmetadata open\ninternet no\nmounts /workspace /srv/cnsecurity/state\n";
        let c = judge(bad, false);
        let state = |id: &str| c.iter().find(|x| x.id == id).unwrap().state;
        for id in ["network", "server", "host", "metadata", "secrets", "capabilities"] {
            assert_eq!(state(id), "fail", "{id}");
        }
        for id in ["user", "mounts", "internet"] {
            assert_eq!(state(id), "warn", "{id}");
        }
        assert!(c.iter().find(|x| x.id == "mounts").unwrap().text.contains("/srv/cnsecurity/state"));
    }

    #[test]
    fn the_probe_names_the_gateway_and_port() {
        let s = probe_script("172.30.0.1", 7700);
        assert!(s.contains("probe '172.30.0.1' 7700") && s.contains("probe host.docker.internal 7700"));
    }

    #[test]
    fn a_server_runs_nothing_until_its_sandboxes_are_isolated() {
        assert!(gate(None).is_err(), "not tested yet");
        let failed = Report { at: 0, ok: false, checks: vec![Check { id: "metadata", state: "fail", text: "reaches 169.254.169.254".into() }], error: None, gateway: false };
        assert!(gate(Some(&failed)).unwrap_err().contains("169.254.169.254"));
        let broken = Report { at: 0, ok: false, checks: Vec::new(), error: Some("no network".into()), gateway: false };
        assert!(gate(Some(&broken)).unwrap_err().contains("no network"));
        assert!(gate(Some(&Report { ok: true, ..Default::default() })).is_ok());
    }
}

#[cfg(test)]
mod live {
    /// The self-test on this machine's Docker, on the isolated network.
    /// `CN_SELFTEST_PORT`: a port something on this machine listens on.
    #[tokio::test]
    #[ignore = "needs docker and the sandbox image"]
    async fn live_selftest() {
        let name = "cnsecurity-sandbox";
        cn_core::sandbox::docker::ensure_isolated_network(name, "cnsec-sbx0").await.expect("network");
        let sandbox = cn_core::sandbox::docker::DockerSandbox::new(cn_core::sandbox::docker::DockerSandboxConfig {
            network: Some(name.into()),
            ..Default::default()
        });
        let port = std::env::var("CN_SELFTEST_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(7700);
        let r = super::run(&sandbox, name, port).await;
        for c in &r.checks {
            eprintln!("{:<5} {:<13} {}", c.state, c.id, c.text);
        }
        assert!(r.error.is_none(), "{:?}", r.error);
        assert!(r.checks.len() >= 10, "{:?}", r.checks);
    }
}
