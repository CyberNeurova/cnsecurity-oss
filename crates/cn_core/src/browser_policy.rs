//! Where the agent's built-in `Browser` may go.
//!
//! `WebFetch` refuses `file:` and private addresses (`check_url_safety`), but the
//! `Browser` tool drove a real Chromium with no such check, so text in a page could
//! send it to `file:///C:/Users/me/.ssh/id_rsa` or the router's admin page and read
//! the result back. The rules here:
//!
//!  - http and https only (and `about:blank`);
//!  - no intranet addresses: private, link-local (cloud metadata), reserved;
//!  - this computer only on a port this app started a server on (the `DevServer`
//!    tool, the Servers menu, a background command that announced its port), so
//!    "build it, then look at it" keeps working and whatever else is listening on
//!    localhost stays out of reach;
//!  - anything the user opened themselves in the Web panel stays open to the agent:
//!    that's the user pointing at it.
//!
//! Only the AGENT's path goes through here ([`crate::browser_cdp::cdp_browser_handler`]).
//! The Web panel's own `browserAct` doesn't: what the user types is theirs.
//!
//! What this can't stop: a page's own script calling an intranet address, and a
//! name that resolves differently by the time the browser asks. Those would need
//! request interception in CDP.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};

use url::Url;

/// `host:port`s (and `file:` paths) the user opened themselves in the Web panel.
static USER_OPENED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);
/// Ports a command this app started said it's listening on.
static ANNOUNCED_PORTS: LazyLock<Mutex<HashSet<u16>>> = LazyLock::new(Default::default);

fn user_key(u: &Url) -> Option<String> {
    match u.scheme() {
        "file" => Some(format!("file:{}", u.path().to_lowercase())),
        "http" | "https" => Some(format!("{}:{}", u.host_str()?.to_lowercase(), u.port_or_known_default()?)),
        _ => None,
    }
}

/// A URL as a browser's address bar would take it: `localhost:3000` has no scheme,
/// even though it parses as scheme "localhost".
fn parse(raw: &str) -> Option<Url> {
    let raw = raw.trim();
    match Url::parse(raw) {
        Ok(u) if matches!(u.scheme(), "http" | "https" | "file" | "about" | "data" | "javascript" | "blob" | "ftp" | "view-source" | "chrome" | "edge" | "brave" | "chrome-extension" | "devtools" | "mailto") => Some(u),
        _ if !raw.contains("://") => Url::parse(&format!("http://{raw}")).ok(),
        Ok(u) => Some(u),
        Err(_) => None,
    }
}

/// The user opened this in the Web panel. Call only from the panel's own path.
pub fn note_user_opened(raw: &str) {
    if let Some(key) = parse(raw).as_ref().and_then(user_key) {
        USER_OPENED.lock().unwrap_or_else(|p| p.into_inner()).insert(key);
    }
}

/// A background command this app started printed this line.
pub(crate) fn note_server_output(line: &str) {
    if let Some(port) = crate::dev_servers::port_in_line(line) {
        ANNOUNCED_PORTS.lock().unwrap_or_else(|p| p.into_inner()).insert(port);
    }
}

fn app_started_port(port: u16) -> bool {
    ANNOUNCED_PORTS.lock().unwrap_or_else(|p| p.into_inner()).contains(&port) || crate::dev_servers::is_live_port(port)
}

fn is_loopback(ip: IpAddr) -> bool {
    let unmapped = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    unmapped.is_loopback() || unmapped.is_unspecified()
}

fn resolve_host(host: &str, port: u16) -> Vec<IpAddr> {
    std::net::ToSocketAddrs::to_socket_addrs(&(host, port)).map(|a| a.map(|s| s.ip()).collect()).unwrap_or_default()
}

const LOCAL_HINT: &str = "Only servers this run started can be opened: start it with ShellExec background=true so its port shows in its output (or with DevServer, where that tool is offered). If it's already running, ask the user to open it in the Web panel. Don't try to get round this another way.";
const FILE_HINT: &str = "To look at a page you built, serve its folder and open that: DevServer, or ShellExec background=true with `python -m http.server`. To read a file, use FileRead.";
const INTRANET_HINT: &str = "Addresses on the user's own network are off limits to this browser unless they open the page themselves in the Web panel. Tell them, rather than trying another way.";

/// Whether the agent's browser may go to `raw`.
pub fn check(raw: &str) -> Result<(), String> {
    check_with(raw, &resolve_host, &app_started_port)
}

/// Whether a browser inside a run's sandbox container may go to `raw`. There
/// the loopback address is the container's own (the sandbox runs on a bridge
/// network, never the host's: `sandbox::docker` refuses that), so a server the
/// run started in its sandbox can be opened. Every other rule stands: private
/// addresses, including this computer seen from the container (the bridge
/// gateway) and the cloud metadata address, stay refused.
///
/// `targets`: the private addresses the person named as what to test, exactly
/// ([`target_keys`]; empty on a server, whose network isn't theirs). The run's
/// scope and its egress gateway still apply.
pub fn check_in_sandbox(raw: &str, targets: &[String]) -> Result<(), String> {
    if is_target(raw, targets) {
        return Ok(());
    }
    check_with(raw, &resolve_host, &|_| true)
}

/// The `host:port`s of the web addresses in a target text.
pub fn target_keys(target: &str) -> Vec<String> {
    target
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|t| t.starts_with("http://") || t.starts_with("https://"))
        .filter_map(|t| Url::parse(t).ok().as_ref().and_then(user_key))
        .collect()
}

/// Never a link-local address (cloud metadata), named or resolved.
fn is_target(raw: &str, targets: &[String]) -> bool {
    let Some(url) = parse(raw).filter(|u| matches!(u.scheme(), "http" | "https")) else { return false };
    let (Some(key), Some(host)) = (user_key(&url), url.host_str()) else { return false };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let ips = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => resolve_host(host, url.port_or_known_default().unwrap_or(80)),
    };
    targets.contains(&key)
        && !ips.iter().any(|ip| match ip {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80 || v6.to_ipv4_mapped().is_some_and(|v| v.is_link_local()),
        })
}

fn check_with(raw: &str, resolver: &dyn Fn(&str, u16) -> Vec<IpAddr>, app_port: &dyn Fn(u16) -> bool) -> Result<(), String> {
    let shown: String = raw.trim().chars().take(120).collect();
    if raw.trim().is_empty() || raw.trim().eq_ignore_ascii_case("about:blank") {
        return Ok(());
    }
    let Some(url) = parse(raw) else {
        return Err(format!("refused: {shown:?} isn't a URL this browser can open"));
    };
    let user_opened = |u: &Url| {
        user_key(u).is_some_and(|k| USER_OPENED.lock().unwrap_or_else(|p| p.into_inner()).contains(&k))
    };
    match url.scheme() {
        "http" | "https" => {}
        "file" if user_opened(&url) => return Ok(()),
        "file" => return Err(format!("refused: this browser doesn't open local files ({shown}). {FILE_HINT}")),
        other => return Err(format!("refused: this browser only opens http and https pages, not {other}: ({shown})")),
    }
    if user_opened(&url) {
        return Ok(());
    }
    let Some(host) = url.host_str().map(|h| h.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_lowercase()) else {
        return Err(format!("refused: {shown:?} has no host"));
    };
    let port = url.port_or_known_default().unwrap_or(80);
    // Named locally without asking DNS, since a resolver may not know it.
    let by_name = host == "localhost" || host.ends_with(".localhost");
    let ips: Vec<IpAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) if by_name => vec![IpAddr::from([127, 0, 0, 1])],
        Err(_) => resolver(&host, port),
    };
    // Nothing resolved: the browser will fail on it too, and say why.
    if ips.iter().any(|ip| is_loopback(*ip)) {
        return if app_port(port) {
            Ok(())
        } else {
            Err(format!("refused: nothing this app started is on port {port} of this computer ({shown}). {LOCAL_HINT}"))
        };
    }
    if ips.iter().any(|ip| !crate::tools::web_fetch::is_public_ip(*ip)) {
        return Err(format!("refused: {host} is an address on a private network ({shown}). {INTRANET_HINT}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public(_: &str, _: u16) -> Vec<IpAddr> {
        vec![IpAddr::from([93, 184, 216, 34])]
    }

    fn check_it(url: &str) -> Result<(), String> {
        let resolver = |h: &str, p: u16| match h {
            "router.lan" => vec![IpAddr::from([192, 168, 1, 1])],
            "rebind.test" => vec![IpAddr::from([127, 0, 0, 1])],
            "gone.test" => Vec::new(),
            _ => public(h, p),
        };
        check_with(url, &resolver, &|p| p == 5173)
    }

    #[test]
    fn in_the_sandbox_only_its_own_loopback_is_allowed() {
        let sandboxed = |u: &str| {
            let resolver = |h: &str, p: u16| if h == "router.lan" { vec![IpAddr::from([192, 168, 1, 1])] } else { public(h, p) };
            check_with(u, &resolver, &|_| true)
        };
        assert!(sandboxed("http://127.0.0.1:8099/login").is_ok());
        assert!(sandboxed("http://localhost:3000/").is_ok());
        for u in ["http://172.17.0.1:7711/", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.5/", "http://router.lan/", "file:///etc/passwd"] {
            assert!(sandboxed(u).is_err(), "{u}");
        }
    }

    /// The person's own test site on their computer or network.
    #[test]
    fn a_named_private_target_opens_and_nothing_beside_it() {
        let t = target_keys("http://10.0.0.5:8766, https://192.168.1.9/app and notes http://169.254.169.254");
        assert!(check_in_sandbox("http://10.0.0.5:8766/login?x=1", &t).is_ok());
        assert!(check_in_sandbox("https://192.168.1.9/other", &t).is_ok());
        for u in ["http://10.0.0.5/", "http://10.0.0.5:7700/", "http://10.0.0.6:8766/", "http://169.254.169.254/latest", "file:///etc/passwd", "http://10.0.0.5:8766@10.0.0.6/"] {
            assert!(check_in_sandbox(u, &t).is_err(), "{u}");
        }
        assert!(check_in_sandbox("http://10.0.0.5:8766/", &[]).is_err(), "on a server");
    }

    #[test]
    fn local_files_and_other_schemes_are_refused() {
        for u in [
            "file:///C:/Users/me/.ssh/id_rsa",
            "FILE:///etc/passwd",
            "file://localhost/etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<h1>x</h1>",
            "chrome://settings",
            "edge://settings/passwords",
            "view-source:https://a.example",
            "ftp://a.example",
        ] {
            assert!(check_it(u).is_err(), "should refuse {u}");
        }
    }

    #[test]
    fn intranet_addresses_are_refused() {
        for u in [
            "http://192.168.1.1/",
            "http://10.0.0.5:8080/admin",
            "http://172.16.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fe80::1]/",
            "http://router.lan/",
            "192.168.1.1",
            "http://0xC0A80101/",
            "http://3232235777/",
        ] {
            assert!(check_it(u).is_err(), "should refuse {u}");
        }
    }

    #[test]
    fn this_computer_only_on_a_port_the_app_started() {
        for u in ["http://localhost:5173/", "localhost:5173", "http://127.0.0.1:5173/app", "http://app.localhost:5173/", "http://[::1]:5173/"] {
            assert!(check_it(u).is_ok(), "should allow {u}: {:?}", check_it(u));
        }
        for u in [
            "http://localhost:8080/",
            "localhost:8080",
            "http://127.0.0.1:631/",
            "http://0.0.0.0:8080/",
            "http://[::1]:8080/",
            "http://2130706433:8080/",
            "http://rebind.test:8080/",
            "http://localhost./",
        ] {
            assert!(check_it(u).is_err(), "should refuse {u}");
        }
    }

    #[test]
    fn the_web_keeps_working() {
        for u in ["https://example.com/", "http://example.com", "example.com", "about:blank", "ABOUT:BLANK", "", "https://gone.test/"] {
            assert!(check_it(u).is_ok(), "should allow {u}: {:?}", check_it(u));
        }
    }

    #[test]
    fn what_the_user_opened_themselves_stays_open() {
        assert!(check_it("http://localhost:41999/").is_err());
        assert!(check_it("http://192.168.41.99/").is_err());
        assert!(check_it("file:///c:/site41999/index.html").is_err());
        note_user_opened("localhost:41999/settings");
        note_user_opened("http://192.168.41.99/");
        note_user_opened("file:///C:/site41999/index.html");
        assert!(check_it("http://localhost:41999/other").is_ok());
        assert!(check_it("http://192.168.41.99/x").is_ok());
        assert!(check_it("file:///c:/site41999/index.html").is_ok());
        assert!(check_it("http://localhost:41998/").is_err(), "another port isn't covered");
        assert!(check_it("file:///c:/site41999/secret.txt").is_err(), "another file isn't covered");
    }

    #[test]
    fn a_background_command_announcing_a_port_opens_it() {
        assert!(check_with("http://localhost:41777/", &public, &app_started_port).is_err());
        note_server_output("  VITE ready: Local: http://localhost:41777/");
        assert!(check_with("http://localhost:41777/", &public, &app_started_port).is_ok());
    }

    #[test]
    fn a_long_non_ascii_url_never_panics() {
        let long = format!("file:///{}", "日本語".repeat(200));
        assert!(check_it(&long).is_err());
    }
}
