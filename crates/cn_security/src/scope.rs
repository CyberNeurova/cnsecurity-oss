//! Engagement scope enforcement (L2).
//!
//! Scope is a security-policy concern. L1 capabilities do not know whether a
//! target is authorized; this guard sits in front of every tool call and checks
//! the target the tool is about to touch.

use std::net::IpAddr;
use std::sync::Arc;

use cn_core::mission::MissionSpec;
use cn_core::tools::ToolGuard;
use url::Url;

#[derive(Debug, Clone)]
enum Matcher {
    Domain(String),
    Ip(IpAddr),
    Cidr(IpAddr, u8),
}

#[derive(Debug, Clone)]
pub struct ScopeGuard {
    matchers: Vec<Matcher>,
    /// Out of scope: refused even when an in-scope pattern covers them.
    denied: Vec<Matcher>,
    allow_active: bool,
    label: String,
}

impl ScopeGuard {
    /// `scope` is free text, or sections under headings (see [`sections`]):
    /// "In scope:" lines are allowed, "Out of scope:" lines are refused, and
    /// lines under "Instructions:", "Program:", "Rules:" and the like are
    /// read by the model but never become targets.
    pub fn new(target: &str, scope: &str) -> Self {
        let mut matchers = Vec::new();
        let mut denied = Vec::new();
        add_target(&mut matchers, target);
        let parts = sections(scope);
        let headed = parts.iter().any(|(s, _)| *s == Section::In);
        for (section, line) in parts {
            let into = match section {
                Section::In => &mut matchers,
                Section::Plain if !headed => &mut matchers,
                Section::Out => &mut denied,
                _ => continue,
            };
            for token in line.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']')) {
                add_target(into, token);
            }
        }
        let lower = scope.to_ascii_lowercase();
        let allow_active = !(lower.contains("passive only") || lower.contains("passive-only"));
        Self {
            matchers,
            denied,
            allow_active,
            label: format!("target={target}; scope={scope}"),
        }
    }

    pub fn from_spec(spec: &MissionSpec) -> Self {
        let target = spec
            .inputs
            .iter()
            .find_map(|s| s.strip_prefix("target="))
            .or_else(|| spec.inputs.first().map(String::as_str))
            .unwrap_or("");
        let scope = spec
            .inputs
            .iter()
            .find_map(|s| s.strip_prefix("scope="))
            .or_else(|| spec.inputs.get(1).map(String::as_str))
            .unwrap_or("");
        Self::new(target, scope)
    }

    /// What a sandbox's network may reach under this scope, for its egress
    /// gateway: in-scope names (with their subdomains), IPs and ranges, and
    /// the out-of-scope ones refused even inside them.
    pub fn egress_lists(&self) -> (Vec<String>, Vec<String>) {
        let show = |m: &Matcher| match m {
            Matcher::Domain(d) => d.clone(),
            Matcher::Ip(ip) => ip.to_string(),
            Matcher::Cidr(base, prefix) => format!("{base}/{prefix}"),
        };
        let mut allow: Vec<String> = self.matchers.iter().map(show).collect();
        let mut deny: Vec<String> = self.denied.iter().map(show).collect();
        allow.sort();
        allow.dedup();
        deny.sort();
        deny.dedup();
        (allow, deny)
    }

    /// The scope says not to test it.
    pub fn excluded(&self, host: &str) -> bool {
        Self::matches(&self.denied, host)
    }

    /// The names in scope.
    pub fn domains(&self) -> impl Iterator<Item = &str> {
        self.matchers.iter().filter_map(|m| match m {
            Matcher::Domain(d) => Some(d.as_str()),
            _ => None,
        })
    }

    pub fn allowed(&self, host: &str) -> bool {
        !Self::matches(&self.denied, host) && Self::matches(&self.matchers, host)
    }

    fn matches(list: &[Matcher], host: &str) -> bool {
        let host = host.trim().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
        let host = host.split(':').next().unwrap_or(&host).to_string();
        let ip = host.parse::<IpAddr>().ok();
        for matcher in list {
            match matcher {
                Matcher::Domain(d) => {
                    if host == *d || host.ends_with(&format!(".{d}")) {
                        return true;
                    }
                }
                Matcher::Ip(m) => {
                    if ip == Some(*m) {
                        return true;
                    }
                }
                Matcher::Cidr(base, prefix) => {
                    if let (Some(IpAddr::V4(ip)), IpAddr::V4(base)) = (ip, base) {
                        let mask = if *prefix == 0 {
                            0
                        } else {
                            u32::MAX << (32 - prefix)
                        };
                        if (u32::from(ip) & mask) == (u32::from(*base) & mask) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    /// Check one target. A URL's host is always checked, whatever its path or
    /// query holds (`$`, `{`) and whether or not it has a dot (`localhost`,
    /// `intranet`). Only a bare word that names no host (a file, a flag value,
    /// a shell variable) is let through.
    fn check_target(&self, target: &str) -> Result<(), String> {
        let t = target.trim();
        if t.is_empty() {
            return Ok(());
        }
        let host = match url_host(t) {
            Some(Ok(host)) => host,
            Some(Err(())) => return Err(format!(
                "target `{target}` builds its host from a variable or isn't a valid address; \
                 write the host out so the scope can be checked. A variable may follow the host \
                 after a `/` (`http://host:port/${{p#/}}`), never inside it: before the first `/` \
                 it could add `@other-host` and send the request elsewhere"
            )),
            // A local file (file:///…) or an address with no host (data:, about:).
            None if t.contains("://") || t.starts_with("data:") || t.starts_with("about:") => return Ok(()),
            None => {
                // A bare word. With a shell variable in it, check the part
                // before the variable when that part already names a host.
                let fixed = t.find(['$', '{']).map_or(t, |i| &t[..i]);
                let name = fixed.split('/').next().unwrap_or(fixed).split(':').next().unwrap_or(fixed).trim_start_matches("*.");
                let complete = fixed.len() == t.len() || fixed.contains('/') || fixed.contains(':');
                if !complete && name.contains('.') && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-')) {
                    return Err(format!(
                        "target `{target}` builds its host from a variable; write the host out so the scope can be checked"
                    ));
                }
                if !looks_like_host(name) && name.parse::<IpAddr>().is_err() {
                    // A file name, a flag value or a placeholder.
                    return Ok(());
                }
                name.to_string()
            }
        };
        if self.allowed(&host) {
            Ok(())
        } else {
            Err(format!(
                "target `{target}` is outside the engagement scope ({}); \
                 update the authorized scope before probing it",
                self.label
            ))
        }
    }
}

/// The host of a URL-shaped target: `Some(Ok(host))`; `Some(Err)` when the
/// host itself is a variable or the address can't be read; `None` when the
/// target has no network host (a bare word, `file:///…`, `data:`).
fn url_host(t: &str) -> Option<Result<String, ()>> {
    // The URL may start after an assignment (`URL=https://…`).
    let start = t.find("://").map(|i| {
        t[..i].rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))).map_or(0, |j| j + 1)
    })?;
    let u = &t[start..];
    let rest = &u[u.find("://")? + 3..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let scheme = u[..u.find("://")?].to_ascii_lowercase();
    if scheme == "file" && (authority.is_empty() || authority.eq_ignore_ascii_case("localhost")) {
        return None;
    }
    if authority.contains(['$', '{', '}', '`']) {
        return Some(Err(()));
    }
    match Url::parse(u).ok().and_then(|p| p.host_str().map(str::to_string)) {
        Some(h) if !h.is_empty() => Some(Ok(h)),
        _ if authority.is_empty() => None,
        _ => Some(Err(())),
    }
}

/// A host only this machine or its containers can reach: loopback, private
/// and link-local addresses, `localhost`, and internal names
/// (`host.docker.internal`, `*.local`, `*.internal`, `*.lan`, a bare name).
pub(crate) fn is_local_host(host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
        };
    }
    h == "localhost"
        || !h.contains('.')
        || [".localhost", ".local", ".internal", ".lan", ".home.arpa"].iter().any(|s| h.ends_with(s))
}

/// Hosts a sandbox may download tools and packages from, read-only (GET and
/// HEAD through the egress gateway), whatever the scope: they are never
/// targets, and nothing can be sent to them.
pub const PACKAGE_HOSTS: &[&str] = &[
    "pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "deb.debian.org", "security.debian.org",
    "archive.ubuntu.com", "security.ubuntu.com", "proxy.golang.org", "sum.golang.org", "storage.googleapis.com",
    "rubygems.org", "index.rubygems.org", "crates.io", "static.crates.io", "index.crates.io",
    "github.com", "codeload.github.com", "objects.githubusercontent.com", "raw.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// The egress policy for a run's sandbox: its scope, and package hosts read-only.
pub fn egress_policy(target: &str, scope: &str) -> cn_core::sandbox::egress::EgressPolicy {
    let (allow, deny) = ScopeGuard::new(target, scope).egress_lists();
    cn_core::sandbox::egress::EgressPolicy { allow, read_only: PACKAGE_HOSTS.iter().map(|h| h.to_string()).collect(), deny }
}

pub const REFERENCE_SITES: &[&str] = &[
    // Vulnerability databases and advisories.
    "nvd.nist.gov", "cve.org", "cve.mitre.org", "cwe.mitre.org", "capec.mitre.org", "attack.mitre.org",
    "osv.dev", "github.com", "raw.githubusercontent.com", "cisa.gov", "first.org", "vulncheck.com",
    "exploit-db.com", "cvedetails.com", "security.snyk.io",
    // Disclosure lists.
    "seclists.org", "openwall.com",
    // Methods and standards.
    "owasp.org", "portswigger.net", "developer.mozilla.org", "rfc-editor.org", "datatracker.ietf.org",
    "iana.org", "w3.org",
    // Vendor security pages.
    "msrc.microsoft.com", "access.redhat.com", "security-tracker.debian.org", "ubuntu.com",
    "nodejs.org", "python.org", "php.net", "wordpress.org", "oracle.com", "cisco.com", "fortiguard.com",
    // Research labs the CVE triage chain names.
    "volexity.com", "watchtowr.com", "horizon3.ai", "assetnote.io", "unit42.paloaltonetworks.com",
    "rapid7.com", "crowdstrike.com",
    // Passive OSINT about a target: archived copies, registration, certificates, DNS.
    "web.archive.org", "rdap.org", "rdap.verisign.com", "rdap.arin.net", "rdap.db.ripe.net", "crt.sh",
    "api.certspotter.com", "dns.google", "cloudflare-dns.com",
    // Already-indexed scan data, read only. Not third-party scanners that probe
    // the target on request (hackertarget's API, for one): those would carry an
    // active test past a passive-only scope.
    "internetdb.shodan.io", "www.shodan.io",
    // Bug bounty programs' public pages, where a program's scope and rules live.
    "bugcrowd.com", "hackerone.com", "intigriti.com", "yeswehack.com", "immunefi.com",
];

/// Whether `url` is on [`REFERENCE_SITES`]: https only, a name (not an
/// address), and the site or one of its subdomains.
pub(crate) fn is_reference(url: &str) -> bool {
    let Ok(u) = Url::parse(url.trim()) else { return false };
    if u.scheme() != "https" {
        return false;
    }
    let Some(url::Host::Domain(host)) = u.host() else { return false };
    let host = host.to_ascii_lowercase();
    REFERENCE_SITES.iter().any(|site| host == *site || host.ends_with(&format!(".{site}")))
}

impl ToolGuard for ScopeGuard {
    fn check(&self, tool: &str, args: &serde_json::Value) -> Result<(), String> {
        // Reading a public reference is research, not testing: allowed in any
        // scope, passive-only included.
        // What the scope puts out of bounds stays out, reference or not.
        if tool == "WebFetch" {
            if let Some(u) = string_arg(args, "url") {
                // WebFetch never reaches local or private addresses (its SSRF guard), so an
                // in-scope target like `host.docker.internal` or `10.0.0.5` would only fail
                // its DNS or address check, step after step.
                if let Some(host) = Url::parse(&u).ok().and_then(|p| p.host_str().map(str::to_ascii_lowercase)) {
                    if is_local_host(&host) && self.check_target(&u).is_ok() {
                        return Err(format!(
                            "`{host}` is in scope, but WebFetch only reaches public internet addresses. \
                             Reach it with ShellExec (curl), which runs in the sandbox where it resolves, \
                             or with the Browser."
                        ));
                    }
                }
                if is_reference(&u) {
                    let host = Url::parse(&u).ok().and_then(|p| p.host_str().map(str::to_string)).unwrap_or_default();
                    if !Self::matches(&self.denied, &host) {
                        return Ok(());
                    }
                } else if let Some(rest) = u.trim().strip_prefix("http://") {
                    let https = format!("https://{rest}");
                    if is_reference(&https) {
                        return Err(format!("WebFetch reads public references over https only; fetch `{https}` instead"));
                    }
                }
            }
        }
        let active = match tool {
            "NetworkRecon" => {
                let mode = args
                    .get("mode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("all");
                mode != "passive"
            }
            "WebRecon" | "TlsRecon" | "WebFetch" => true,
            "Browser" => true,
            "ShellExec" => true,
            _ => false,
        };
        if active && !self.allow_active {
            return Err(format!(
                "scope is passive-only; `{tool}` is an active capability"
            ));
        }

        let targets: Vec<String> = match tool {
            "NetworkRecon" => string_arg(args, "target").into_iter().collect(),
            "WebRecon" => string_arg(args, "url").into_iter().collect(),
            "TlsRecon" => string_arg(args, "host").into_iter().collect(),
            "WebFetch" => string_arg(args, "url").into_iter().collect(),
            "Browser" => {
                let mut v = Vec::new();
                for key in ["url", "target", "href"] {
                    if let Some(s) = string_arg(args, key) {
                        v.push(s);
                    }
                }
                v
            }
            "ShellExec" => args
                .get("command")
                .and_then(|v| v.as_str())
                .map(command_targets)
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        for target in targets {
            self.check_target(&target).map_err(|e| {
                match tool {
                    "WebFetch" => format!(
                        "{e}. For research, WebFetch can read public references outside the scope \
                         (NVD, MITRE, GitHub, OSV, OWASP, PortSwigger, MDN, RFCs, CISA, vendor \
                         security pages, web.archive.org, crt.sh, RDAP, internetdb.shodan.io), \
                         and WebSearch can find them. Third-party scanners that probe the target \
                         for you are not references. Don't retry this URL."
                    ),
                    "ShellExec" | "Browser" => format!(
                        "{e}. Only WebFetch may read public references outside the scope; \
                         don't retry this through curl or the browser."
                    ),
                    _ => e,
                }
            })?;
        }
        Ok(())
    }
}

/// What a part of a scope text is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    /// Text before any heading.
    Plain,
    In,
    Out,
    /// Instructions, rules, notes, the program's name: for the model, never targets.
    Info,
}

/// The section a heading line starts, and the rest of the line after its colon.
fn heading(line: &str) -> Option<(Section, &str)> {
    let l = line.trim().trim_start_matches('#').trim();
    let (head, rest) = l.split_once(':')?;
    let h = head.trim().trim_matches('*').trim().to_ascii_lowercase();
    let section = match h.as_str() {
        "in scope" | "in-scope" | "scope" | "targets" | "in scope targets" | "allowed" => Section::In,
        "out of scope" | "out-of-scope" | "not in scope" | "excluded" | "exclusions" | "do not test" | "don't test"
        | "never test" | "off limits" | "off-limits" => Section::Out,
        "instructions" | "notes" | "rules" | "program" | "context" | "goal" | "credentials" | "accounts" | "focus"
        | "avoid" | "reporting" | "other assets" | "other assets in scope" => Section::Info,
        _ => return None,
    };
    Some((section, rest))
}

/// A scope text as (section, line) pairs. A heading such as "Out of scope:"
/// applies to the lines after it until the next heading; text after its
/// colon belongs to it too.
pub fn sections(scope: &str) -> Vec<(Section, &str)> {
    let mut out = Vec::new();
    let mut current = Section::Plain;
    for line in scope.lines() {
        match heading(line) {
            Some((s, rest)) => {
                current = s;
                if !rest.trim().is_empty() {
                    out.push((s, rest));
                }
            }
            None => out.push((current, line)),
        }
    }
    out
}

/// Build a shared guard for a target/scope pair. Used by the web worker path.
pub fn scope_guard(target: &str, scope: &str) -> Arc<dyn ToolGuard> {
    Arc::new(ScopeGuard::new(target, scope))
}

fn string_arg(args: &serde_json::Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn add_target(matchers: &mut Vec<Matcher>, raw: &str) {
    let token = raw
        .trim()
        .trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>' | '`'
            )
        })
        .trim_end_matches('/');
    if token.is_empty() {
        return;
    }
    // CIDR must be handled before the host/path split below.
    if let Some((ip, prefix)) = token.split_once('/') {
        if let (Ok(ip), Ok(prefix)) = (ip.parse::<IpAddr>(), prefix.parse::<u8>()) {
            matchers.push(Matcher::Cidr(ip, prefix));
            return;
        }
    }
    let host = if let Ok(url) = Url::parse(token) {
        url.host_str().map(str::to_string)
    } else if let Some((_, rest)) = token.split_once('=') {
        // --url=https://example.com
        Url::parse(rest)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .or_else(|| Some(rest.to_string()))
    } else {
        Some(
            token
                .split('/')
                .next()
                .unwrap_or(token)
                .split(':')
                .next()
                .unwrap_or(token)
                .trim_start_matches("*.")
                .to_string(),
        )
    };
    let Some(host) = host else { return };
    let host = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if host.is_empty() {
        return;
    }
    if let Some((ip, prefix)) = host.split_once('/') {
        if let (Ok(ip), Ok(prefix)) = (ip.parse::<IpAddr>(), prefix.parse::<u8>()) {
            matchers.push(Matcher::Cidr(ip, prefix));
            return;
        }
    }
    let from_url = token.contains("://");
    if let Ok(ip) = host.parse::<IpAddr>() {
        matchers.push(Matcher::Ip(ip));
    } else if looks_like_host(&host)
        || host == "localhost"
        // A URL's host is a host even with no dot (`http://juice-shop:3000`).
        || (from_url && !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
    {
        matchers.push(Matcher::Domain(host));
    }
}

/// Names reserved for private and test networks: hosts, though no public suffix list has them.
const PRIVATE_SUFFIXES: &[&str] = &[
    "test", "example", "invalid", "localhost", "local", "internal", "lan", "home", "corp", "intranet", "private",
];

/// A bare word is a host only when it ends in a real suffix (`.com`, `.co.uk`)
/// or a private one (`.test`, `.local`): `methods.list`, `wp-config.php.bak`
/// and `.git` are files. A URL's host is checked whatever its suffix.
fn looks_like_host(s: &str) -> bool {
    if s.is_empty() || s.starts_with('-') || s.contains('/') || s.contains('=') {
        return false;
    }
    let s = s.trim_end_matches('.').to_ascii_lowercase();
    let Some((_, tld)) = s.rsplit_once('.') else {
        return false;
    };
    if s.split('.').any(str::is_empty) || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return false;
    }
    PRIVATE_SUFFIXES.contains(&tld) || psl::suffix(s.as_bytes()).is_some_and(|x| x.is_known())
}

/// Every host named in a target or scope text (URLs, names, `*.` patterns),
/// for checks made before a run starts.
pub fn hosts_in(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in text.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']')) {
        let token = token.trim().trim_end_matches(['.', ':']).trim_start_matches("*.");
        if token.is_empty() {
            continue;
        }
        let host = Url::parse(token).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_else(|| {
            token.split('/').next().unwrap_or(token).split(':').next().unwrap_or(token).to_string()
        });
        let host = host.to_ascii_lowercase();
        if looks_like_host(&host) && !out.contains(&host) {
            out.push(host);
        }
    }
    out
}

/// Pull host-like targets out of a shell command, a URL as its host. This is
/// deliberately conservative: it refuses anything it can identify as a host,
/// and lets a command with no identifiable target (e.g. `id`, `ls`) through.
pub(crate) fn extract_targets(command: &str) -> Vec<String> {
    command_targets(command)
        .into_iter()
        .map(|t| match url_host(&t) {
            Some(Ok(host)) if !t.contains(['$', '{']) => host,
            _ => t,
        })
        .collect()
}

/// The targets in a shell command, a URL whole, so the scope checks its host
/// as a URL's whatever its suffix.
fn command_targets(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in command.split_whitespace() {
        let token = raw.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>' | '`' | '|' | '&'
            )
        });
        if token.is_empty() || token.starts_with('-') {
            continue;
        }
        // `app.run()` in code being written is a call: no host is followed by `(`.
        let after = raw.find(token).map_or("", |i| &raw[i + token.len()..]);
        if after.starts_with('(') && !token.contains(['$', '{', '/', ':', '=']) {
            continue;
        }
        // A token with a shell variable goes to the check whole: a URL's host
        // is still checked, and a host built from a variable is refused.
        if token.contains(['$', '{']) {
            out.push(token.to_string());
            continue;
        }
        // The URL itself, so its host is checked as a URL's (any suffix).
        if let Ok(url) = Url::parse(token) {
            if url.host_str().is_some() {
                out.push(token.to_string());
            }
            continue;
        }
        // For bare VAR=value assignments (no leading dash), only use the RHS
        // when it's URL-shaped; otherwise it's a filename or config value.
        let candidate = if let Some((lhs, rhs)) = token.split_once('=') {
            if !lhs.starts_with('-') && Url::parse(rhs).is_err() {
                continue;
            }
            rhs
        } else {
            token
        };
        let candidate = candidate
            .split('/')
            .next()
            .unwrap_or(token)
            .split(':')
            .next()
            .unwrap_or(token)
            .trim_start_matches("*.");
        if looks_like_host(candidate) {
            // Skip filenames that happen to look like hosts.
            let lower = candidate.to_ascii_lowercase();
            if [
                ".jsonl", ".json", ".md", ".txt", ".log", ".toml", ".rs", ".py", ".js",
                ".ts", ".sh", ".yml", ".yaml", ".html", ".htm", ".css", ".pem", ".key", ".crt",
                ".bin", ".so", ".dll", ".exe", ".png", ".jpg", ".jpeg", ".gif", ".webp",
                ".svg", ".ico", ".pdf", ".har", ".map", ".xml", ".csv", ".zip", ".gz",
                ".tar", ".tgz", ".out", ".wasm", ".apk", ".jar", ".db", ".sqlite",
                ".env", ".cfg", ".conf",
            ]
            .iter()
            .any(|ext| lower.ends_with(ext))
            {
                continue;
            }
            out.push(candidate.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn out_of_scope_and_notes_never_become_targets() {
        let scope = "Program: Shop on Bugcrowd (https://bugcrowd.com/engagements/shop)\n\
                     In scope:\n- *.shop.test (Wildcard domain)\n- 198.51.100.0/24\n\
                     Out of scope:\n- blog.shop.test (Website)\n- *.legacy.shop.test\n\
                     Instructions: don't touch admin.partner.test; use header X-Bug: me\n\
                     Rules: the program page governs.";
        let g = ScopeGuard::new("https://www.shop.test", scope);
        assert!(g.allowed("api.shop.test"));
        assert!(g.allowed("198.51.100.7"));
        assert!(!g.allowed("blog.shop.test"), "out of scope wins over *.shop.test");
        assert!(!g.allowed("a.legacy.shop.test"));
        assert!(!g.allowed("bugcrowd.com"), "the program's page is not a target");
        assert!(!g.allowed("admin.partner.test"), "a host in the instructions is not a target");

        // Free text with no headings still works as before.
        let g = ScopeGuard::new("https://a.test", "a.test and api.a.test, staging.a.test");
        assert!(g.allowed("staging.a.test") && g.allowed("api.a.test"));
        // ...and an "Out of scope" heading in free text still refuses.
        let g = ScopeGuard::new("https://a.test", "*.a.test\nOut of scope: pay.a.test");
        assert!(g.allowed("x.a.test") && !g.allowed("pay.a.test"));
    }

    use super::*;

    #[test]
    fn scope_allows_target_and_subdomains_only() {
        let g = ScopeGuard::new("https://example.com", "Only example.com and *.example.com");
        assert!(g.check_target("example.com").is_ok());
        assert!(g.check_target("https://example.com/path").is_ok());
        assert!(g.check_target("api.example.com").is_ok());
        assert!(g.check_target("evil.com").is_err());
        assert!(g.check_target("https://evil.com/x").is_err());
    }

    #[test]
    fn shell_commands_are_checked() {
        let g = ScopeGuard::new("example.com", "Only example.com");
        assert!(g.check("ShellExec", &serde_json::json!({"command":"curl https://api.example.com/x"})).is_ok());
        assert!(g.check("ShellExec", &serde_json::json!({"command":"nmap -p 80 evil.com"})).is_err());
        assert!(g.check("ShellExec", &serde_json::json!({"command":"id; ls"})).is_ok());
    }

    #[test]
    fn the_egress_policy_is_the_scope_and_read_only_packages() {
        let p = egress_policy(
            "http://host.docker.internal:3000",
            "In scope:\n- shop.example.com\n- 10.1.0.0/24\nOut of scope:\n- admin.shop.example.com\nInstructions: don't touch evil.example",
        );
        assert!(p.allow.contains(&"host.docker.internal".to_string()), "{:?}", p.allow);
        assert!(p.allow.contains(&"shop.example.com".to_string()) && p.allow.contains(&"10.1.0.0/24".to_string()), "{:?}", p.allow);
        assert!(!p.allow.iter().any(|a| a.contains("evil")), "instructions never become targets: {:?}", p.allow);
        assert_eq!(p.deny, vec!["admin.shop.example.com".to_string()]);
        assert!(p.read_only.contains(&"pypi.org".to_string()) && !p.allow.contains(&"pypi.org".to_string()));
    }

    #[test]
    fn webfetch_to_a_local_target_points_to_the_shell() {
        let g = ScopeGuard::new("http://host.docker.internal:3000", "In scope: http://host.docker.internal:3000");
        let fetch = |url: &str| g.check("WebFetch", &serde_json::json!({ "url": url }));
        let e = fetch("http://host.docker.internal:3000/robots.txt").unwrap_err();
        assert!(e.contains("ShellExec") && e.contains("in scope"), "{e}");
        let other = fetch("http://127.0.0.1:3000/").unwrap_err();
        assert!(other.contains("outside the engagement scope"), "out of scope stays a scope refusal: {other}");
        assert!(fetch("https://nvd.nist.gov/vuln/detail/CVE-2024-3094").is_ok());
        assert!(g.check("ShellExec", &serde_json::json!({"command": "curl -s http://host.docker.internal:3000/"})).is_ok());
        let lan = ScopeGuard::new("http://10.0.0.5", "10.0.0.0/24");
        assert!(lan.check("WebFetch", &serde_json::json!({"url": "http://10.0.0.5/"})).unwrap_err().contains("ShellExec"));
        assert!(is_local_host("localhost") && is_local_host("intranet") && is_local_host("[::1]") && !is_local_host("example.com"));
    }

    #[test]
    fn webfetch_may_read_public_references_and_nothing_else_leaves_the_scope() {
        let g = ScopeGuard::new("https://shop.example.com", "Only shop.example.com");
        let fetch = |url: &str| g.check("WebFetch", &serde_json::json!({ "url": url }));
        for url in [
            "https://nvd.nist.gov/vuln/detail/CVE-2024-3094",
            "https://github.com/advisories/GHSA-xxxx",
            "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
            "https://www.rfc-editor.org/rfc/rfc6749",
            "https://portswigger.net/web-security/jwt",
        ] {
            assert!(fetch(url).is_ok(), "{url}");
        }
        for url in [
            "https://evil.com/",
            "http://nvd.nist.gov/",            // https only
            "https://nvd.nist.gov.evil.com/",  // not a subdomain of the site
            "https://notgithub.com/",
            "https://93.184.215.14/",          // an address, not a name
        ] {
            assert!(fetch(url).is_err(), "{url}");
        }
        assert!(fetch("https://evil.com/").unwrap_err().contains("public references"));
        // Only WebFetch: the shell and the browser stay inside the scope.
        assert!(g.check("ShellExec", &serde_json::json!({"command": "curl https://nvd.nist.gov/x"})).is_err());
        assert!(g.check("Browser", &serde_json::json!({"action": "navigate", "url": "https://github.com/"})).is_err());
        // Passive-only scopes can still do research.
        let passive = ScopeGuard::new("example.com", "passive only");
        assert!(passive.check("WebFetch", &serde_json::json!({"url": "https://osv.dev/list"})).is_ok());
        assert!(passive.check("WebFetch", &serde_json::json!({"url": "https://example.com/"})).is_err());
    }

    #[test]
    fn a_browser_replay_is_checked_where_it_sends() {
        let g = ScopeGuard::new("example.com", "example.com and its API");
        let replay = |url: &str| g.check("Browser", &serde_json::json!({ "action": "replay", "index": 3, "url": url }));
        assert!(replay("https://example.com/api/orders/2").is_ok());
        // Recorded traffic includes other sites (analytics, CDNs): sending to one is refused.
        assert!(replay("https://analytics.vendor.test/collect").is_err());
        assert!(ScopeGuard::new("example.com", "passive only").check("Browser", &serde_json::json!({ "action": "replay", "index": 1, "url": "https://example.com/" })).is_err());
    }

    /// A file named after the target is not a host (a run was refused saving
    /// `example-com-screenshot.png`).
    #[test]
    fn files_named_after_the_target_are_not_hosts() {
        let g = ScopeGuard::new("https://example.com", "Only example.com");
        for cmd in [
            "ls -la example-com-screenshot.png",
            "python3 decode.py > shop.example-test.har",
            "cp main.abc123.js.map out/app.bundle.map",
            "file report-2026.pdf",
        ] {
            assert!(g.check("ShellExec", &serde_json::json!({ "command": cmd })).is_ok(), "{cmd}");
        }
        assert!(g.check("ShellExec", &serde_json::json!({"command":"curl https://evil.com/x.png"})).is_err());
    }

    /// Flask's `app.run()` was read as a host (`.run` is a real suffix).
    #[test]
    fn a_function_call_is_not_a_host() {
        let g = ScopeGuard::new("http://127.0.0.1:8765", "Only http://127.0.0.1:8765");
        let check = |cmd: &str| g.check("ShellExec", &serde_json::json!({ "command": cmd }));
        assert!(check("echo 'app.run()' >> a.py").is_ok());
        assert!(check("python3 -c \"import app; app.run()\"").is_ok());
        for cmd in ["curl evil.run", "x=$(curl evil.run)", "curl 'evil.run'", "(curl evil.run)", "curl http://evil.run()", "diff <(curl evil.run) a"] {
            assert!(check(cmd).is_err(), "{cmd}");
        }
    }

    #[test]
    fn passive_scope_rejects_active_tools() {
        let g = ScopeGuard::new("example.com", "passive only");
        assert!(g.check("NetworkRecon", &serde_json::json!({"target":"example.com","mode":"passive"})).is_ok());
        assert!(g.check("NetworkRecon", &serde_json::json!({"target":"example.com","mode":"all"})).is_err());
    }

    #[test]
    fn cidr_is_supported() {
        let g = ScopeGuard::new("10.0.0.0/24", "10.0.0.0/24");
        assert!(g.check_target("10.0.0.7").is_ok());
        assert!(g.check_target("10.0.1.7").is_err());
    }

    /// False-positive scope refusals seen in a live scan run (8bc450dd).
    #[test]
    fn a_variable_or_a_dotless_host_never_slips_past_the_scope() {
        use cn_core::tools::ToolGuard as _;
        let g = ScopeGuard::new("https://shop.test", "shop.test");
        let refused = |tool: &str, args: serde_json::Value| assert!(g.check(tool, &args).is_err(), "{tool} {args}");
        refused("WebFetch", serde_json::json!({"url": "https://evil.test/?x=${a}"}));
        refused("Browser", serde_json::json!({"url": "https://evil.test/{x}"}));
        refused("ShellExec", serde_json::json!({"command": "curl https://evil.test/${HOME}"}));
        refused("ShellExec", serde_json::json!({"command": "curl 'https://evil.test/a{b}'"}));
        refused("ShellExec", serde_json::json!({"command": "curl evil.test/${x}"}));
        refused("ShellExec", serde_json::json!({"command": "curl https://${HOST}/x"}));
        refused("ShellExec", serde_json::json!({"command": "curl api.$DOMAIN"}));
        refused("ShellExec", serde_json::json!({"command": "URL=https://evil.test/${x}; curl $URL"}));
        refused("Browser", serde_json::json!({"url": "http://localhost:8080/admin"}));
        refused("Browser", serde_json::json!({"url": "http://intranet/"}));
        refused("WebFetch", serde_json::json!({"url": "file://evil.test/share"}));
        let ok = |tool: &str, args: serde_json::Value| assert!(g.check(tool, &args).is_ok(), "{tool} {args}");
        ok("ShellExec", serde_json::json!({"command": "curl https://shop.test/api?id=${i}"}));
        ok("ShellExec", serde_json::json!({"command": "for i in $(seq 1 5); do echo ${i}; done"}));
        ok("ShellExec", serde_json::json!({"command": "cat file_$i.txt > out-${n}.log"}));
        ok("WebFetch", serde_json::json!({"url": "file:///workspace/x/report.md"}));
        // A local target with no dot can be in scope.
        let local = ScopeGuard::new("http://localhost:3000", "http://localhost:3000 and http://juice-shop:3000");
        assert!(local.check("Browser", &serde_json::json!({"url": "http://localhost:3000/#/login"})).is_ok());
        assert!(local.check("ShellExec", &serde_json::json!({"command": "curl http://juice-shop:3000/rest/products"})).is_ok());
        assert!(local.check("Browser", &serde_json::json!({"url": "http://intranet/"})).is_err());
    }

    #[test]
    fn files_are_not_hosts_and_research_may_read_programs_and_osint() {
        let g = ScopeGuard::new("https://shop.example.com", "Only shop.example.com
Out of scope: hackerone.com");
        for cmd in ["cat methods.list", "cp wp-config.php.bak /tmp/", "ls .git", "grep x abc.def.ghi"] {
            assert!(g.check("ShellExec", &serde_json::json!({ "command": cmd })).is_ok(), "{cmd}");
        }
        for cmd in ["curl evil.com", "nmap evil.co.uk", "curl db.corp", "dig api.evil.io", "curl https://x.unknowntld/"] {
            assert!(g.check("ShellExec", &serde_json::json!({ "command": cmd })).is_err(), "{cmd}");
        }
        let fetch = |url: &str| g.check("WebFetch", &serde_json::json!({ "url": url }));
        assert!(fetch("https://bugcrowd.com/engagements/opensea").is_ok());
        assert!(fetch("https://web.archive.org/web/2025/https://shop.example.com/").is_ok());
        assert!(fetch("https://rdap.verisign.com/com/v1/domain/example.com").is_ok());
        assert!(fetch("https://api.github.com/repos/x/y").is_ok());
        assert!(fetch("https://hackerone.com/x").is_err(), "the scope's out-of-scope list wins");
        assert!(g.check("Browser", &serde_json::json!({"url": "https://bugcrowd.com/"})).is_err());
    }

    #[test]
    fn vulnbank_osint_reads_are_references_and_scanners_are_not() {
        let g = ScopeGuard::new("vulnbank.org", "vulnbank.org and all subdomains");
        let fetch = |url: &str| g.check("WebFetch", &serde_json::json!({ "url": url }));
        let http = fetch("http://web.archive.org/cdx/search/cdx?url=vulnbank.org/*&output=json").unwrap_err();
        assert!(http.contains("`https://web.archive.org/cdx/search/cdx?url=vulnbank.org/*&output=json`"), "{http}");
        assert!(fetch("https://web.archive.org/cdx/search/cdx?url=vulnbank.org/*&output=json").is_ok());
        assert!(fetch("https://internetdb.shodan.io/1.2.3.4").is_ok());
        assert!(fetch("https://www.shodan.io/host/1.2.3.4").is_ok());
        assert!(fetch("ftp://web.archive.org/x").is_err());
        let scanner = fetch("https://api.hackertarget.com/nmap/?q=vulnbank.org").unwrap_err();
        assert!(scanner.contains("not references") && scanner.contains("Don't retry"), "{scanner}");
        let curl = g
            .check("ShellExec", &serde_json::json!({"command": "curl -s https://internetdb.shodan.io/1.2.3.4"}))
            .unwrap_err();
        assert!(curl.contains("Only WebFetch"), "{curl}");
    }

    #[test]
    fn scan_run_false_positives_are_not_refused() {
        let g = ScopeGuard::new("vulnbank.org", "vulnbank.org and all subdomains");
        // Shell variable expansions contain '$' and are not real targets.
        assert!(g.check("ShellExec", &serde_json::json!({"command": "curl http://vulnbank.org/$a"})).is_ok(), "vulnbank.org$a");
        assert!(g.check("ShellExec", &serde_json::json!({"command": "curl http://vulnbank.org/$u"})).is_ok(), "vulnbank.org$u");
        // Bare filename as a shell argument.
        assert!(g.check("ShellExec", &serde_json::json!({"command": "cat creds.env"})).is_ok(), "creds.env");
        // The engine reading its own project file via file:// must never be refused.
        assert!(g.check_target("file:///opt/cnsecurity/runs/abc/test-plan.md").is_ok(), "file:// own project file");
    }
}

