//! A project's assets and what was tested on each (`assets.json` in the
//! workdir), so "what's left" is a fact, not a guess.
//!
//! - **Assets** come from scanner output the agent saved and imported:
//!   nmap XML (`-oX`), nuclei JSONL (`-jsonl -o`), httpx JSON (`-json -o`) and
//!   ffuf JSON (`-of json -o`). The format is recognised from the content.
//!   Parsing is code, so the list holds exactly what the tools reported.
//! - **Coverage:** the agent marks a check done on an asset (`clean`,
//!   `finding`, `blocked`, `skipped`). `gaps` lists the standard checks not yet
//!   done for each kind of asset.
//! - nuclei hits are kept as notes on the asset: leads to confirm, not findings.

use std::collections::BTreeMap;
use std::sync::Mutex;

use cn_core::tools::{Tool, ToolResult};
use serde::{Deserialize, Serialize};

pub const ASSETS_FILE: &str = "assets.json";

/// Checks expected on each kind of asset.
pub const URL_CHECKS: &[&str] = &["injection", "xss", "access-control", "auth", "misconfig"];
pub const SERVICE_CHECKS: &[&str] = &["known-vulns", "auth", "misconfig"];
const RESULTS: &[&str] = &["clean", "finding", "blocked", "skipped"];
/// Most assets one ledger keeps.
const MAX_ASSETS: usize = 20_000;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Tested {
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub at: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Asset {
    /// `host:<name>`, `service:<host>:<port>/<proto>` or `url:<url>`.
    pub key: String,
    /// `host`, `service` or `url`.
    pub kind: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tech: Vec<String>,
    /// Which tools reported it.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Leads (nuclei hits), newest last.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Check → what came of it.
    #[serde(default)]
    pub tested: BTreeMap<String, Tested>,
    pub first_seen: u64,
    pub last_seen: u64,
}

impl Asset {
    fn host(host: &str, source: &str, now: u64) -> Self {
        Self { key: format!("host:{host}"), kind: "host".into(), host: host.into(), sources: vec![source.into()], first_seen: now, last_seen: now, ..Default::default() }
    }

    fn service(host: &str, port: u16, proto: &str, source: &str, now: u64) -> Self {
        Self {
            key: format!("service:{host}:{port}/{proto}"),
            kind: "service".into(),
            host: host.into(),
            port: Some(port),
            proto: Some(proto.into()),
            sources: vec![source.into()],
            first_seen: now,
            last_seen: now,
            ..Default::default()
        }
    }

    fn url(raw: &str, source: &str, now: u64) -> Option<Self> {
        let u = url::Url::parse(raw.trim()).ok()?;
        let host = u.host_str()?.to_lowercase();
        let mut clean = u.clone();
        clean.set_fragment(None);
        let key = format!("url:{clean}");
        Some(Self {
            key,
            kind: "url".into(),
            host,
            port: u.port_or_known_default(),
            url: Some(clean.to_string()),
            sources: vec![source.into()],
            first_seen: now,
            last_seen: now,
            ..Default::default()
        })
    }

    /// The checks still to do on it.
    pub fn missing(&self) -> Vec<&'static str> {
        let want: &[&str] = match self.kind.as_str() {
            "url" => URL_CHECKS,
            "service" => SERVICE_CHECKS,
            _ => &[],
        };
        want.iter().copied().filter(|c| !self.tested.contains_key(*c)).collect()
    }

    /// Fold `other` (the same asset seen again) into this one.
    fn merge(&mut self, other: Asset) {
        for s in other.sources {
            if !self.sources.contains(&s) {
                self.sources.push(s);
            }
        }
        for t in other.tech {
            if !self.tech.contains(&t) {
                self.tech.push(t);
            }
        }
        for n in other.notes {
            if !self.notes.contains(&n) {
                self.notes.push(n);
            }
        }
        self.notes.truncate(50);
        self.service = other.service.or(self.service.take());
        self.product = other.product.or(self.product.take());
        self.status = other.status.or(self.status);
        self.title = other.title.or(self.title.take());
        self.last_seen = self.last_seen.max(other.last_seen);
    }
}

/// A project's assets.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Ledger {
    pub assets: BTreeMap<String, Asset>,
}

/// What a ledger shows at a glance.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Summary {
    pub hosts: usize,
    pub services: usize,
    pub urls: usize,
    /// Expected checks done, out of all expected checks.
    pub checks_done: usize,
    pub checks_expected: usize,
    pub leads: usize,
}

impl Ledger {
    pub fn add(&mut self, a: Asset) -> bool {
        if let Some(old) = self.assets.get_mut(&a.key) {
            old.merge(a);
            return false;
        }
        if self.assets.len() >= MAX_ASSETS {
            return false;
        }
        self.assets.insert(a.key.clone(), a);
        true
    }

    pub fn summary(&self) -> Summary {
        let mut s = Summary::default();
        for a in self.assets.values() {
            match a.kind.as_str() {
                "host" => s.hosts += 1,
                "service" => s.services += 1,
                _ => s.urls += 1,
            }
            let want = match a.kind.as_str() {
                "url" => URL_CHECKS.len(),
                "service" => SERVICE_CHECKS.len(),
                _ => 0,
            };
            s.checks_expected += want;
            s.checks_done += want - a.missing().len();
            s.leads += a.notes.len();
        }
        s
    }

    /// The asset `wanted` names: its key, its URL, or a unique part of either.
    pub fn find(&self, wanted: &str) -> Result<&str, String> {
        let w = wanted.trim();
        if let Some(a) = self.assets.get(w) {
            return Ok(&a.key);
        }
        if let Some(a) = self.assets.values().find(|a| a.url.as_deref() == Some(w)) {
            return Ok(&a.key);
        }
        let hits: Vec<&Asset> = self.assets.values().filter(|a| a.key.contains(w)).collect();
        match hits.as_slice() {
            [one] => Ok(&one.key),
            [] => Err(format!("no asset matches {w:?}: import the scan that found it, or `add` it")),
            many => Err(format!("{} assets match {w:?}; give the full key (e.g. {})", many.len(), many[0].key)),
        }
    }
}

// ── parsers ──────────────────────────────────────────────────────────────────

/// An XML attribute's value within one tag's text.
fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let pat = format!(" {name}=\"");
    let at = tag.find(&pat)? + pat.len();
    let rest = &tag[at..];
    Some(&rest[..rest.find('"')?])
}

/// Every `<name …>` opening tag's text inside `xml`.
fn tags<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let open = format!("<{name} ");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i..];
        let Some(end) = after.find('>') else { break };
        out.push(&after[..end]);
        rest = &after[end..];
    }
    out
}

fn unescape(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

/// nmap's XML (`-oX`): hosts that are up and their open ports.
pub fn parse_nmap(xml: &str, now: u64) -> Vec<Asset> {
    let mut out = Vec::new();
    for block in xml.split("<host ").skip(1).chain(xml.split("<host>").skip(1)) {
        let block = &block[..block.find("</host>").unwrap_or(block.len())];
        if tags(block, "status").first().and_then(|t| attr(t, "state")).is_some_and(|s| s != "up") {
            continue;
        }
        let addr = tags(block, "address").into_iter().find(|t| attr(t, "addrtype").is_some_and(|k| k.starts_with("ipv"))).and_then(|t| attr(t, "addr"));
        let name = tags(block, "hostname").first().and_then(|t| attr(t, "name")).map(str::to_string);
        let Some(host) = name.clone().or(addr.map(str::to_string)) else { continue };
        let host = host.to_lowercase();
        out.push(Asset::host(&host, "nmap", now));
        for port_block in block.split("<port ").skip(1) {
            let head = &port_block[..port_block.find('>').unwrap_or(port_block.len())];
            let head = format!(" {head}");
            let (Some(proto), Some(Ok(port))) = (attr(&head, "protocol"), attr(&head, "portid").map(str::parse::<u16>)) else { continue };
            let body = &port_block[..port_block.find("</port>").unwrap_or(port_block.len())];
            if tags(body, "state").first().and_then(|t| attr(t, "state")) != Some("open") {
                continue;
            }
            let mut a = Asset::service(&host, port, proto, "nmap", now);
            if let Some(svc) = tags(body, "service").first() {
                a.service = attr(svc, "name").map(unescape);
                let product = [attr(svc, "product"), attr(svc, "version")].into_iter().flatten().map(unescape).collect::<Vec<_>>().join(" ");
                a.product = Some(product).filter(|p| !p.is_empty());
            }
            out.push(a);
        }
    }
    out
}

fn json_lines(text: &str) -> impl Iterator<Item = serde_json::Value> + '_ {
    text.lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l.trim()).ok())
}

fn str_of<'a>(v: &'a serde_json::Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| v.get(*k).and_then(|x| x.as_str())).filter(|s| !s.is_empty())
}

/// nuclei's JSONL: each hit becomes a lead on the URL it matched.
pub fn parse_nuclei(text: &str, now: u64) -> Vec<Asset> {
    json_lines(text)
        .filter_map(|v| {
            let at = str_of(&v, &["matched-at", "matched_at", "url", "host"])?;
            let url = if at.contains("://") { at.to_string() } else { format!("http://{at}") };
            let mut a = Asset::url(&url, "nuclei", now)?;
            let id = str_of(&v, &["template-id", "templateID", "template_id"]).unwrap_or("?");
            let info = v.get("info");
            let sev = info.and_then(|i| i.get("severity")).and_then(|s| s.as_str()).unwrap_or("info");
            let name = info.and_then(|i| i.get("name")).and_then(|s| s.as_str()).unwrap_or(id);
            a.notes.push(format!("nuclei {id} ({sev}): {name}"));
            Some(a)
        })
        .collect()
}

/// httpx's JSON lines: live web endpoints with status, title and technologies.
pub fn parse_httpx(text: &str, now: u64) -> Vec<Asset> {
    json_lines(text)
        .filter_map(|v| {
            let mut a = Asset::url(str_of(&v, &["url"])?, "httpx", now)?;
            a.status = ["status_code", "status-code"].iter().find_map(|k| v.get(*k).and_then(|x| x.as_u64())).map(|s| s as u16);
            a.title = str_of(&v, &["title"]).map(str::to_string);
            let tech = v.get("tech").or_else(|| v.get("technologies")).and_then(|t| t.as_array());
            a.tech = tech.map(|t| t.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
            if let Some(ws) = str_of(&v, &["webserver"]) {
                a.tech.push(ws.to_string());
            }
            Some(a)
        })
        .collect()
}

/// ffuf's JSON report: the paths it found.
pub fn parse_ffuf(text: &str, now: u64) -> Vec<Asset> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else { return Vec::new() };
    v.get("results")
        .and_then(|r| r.as_array())
        .map(|rs| {
            rs.iter()
                .filter_map(|r| {
                    let mut a = Asset::url(str_of(r, &["url"])?, "ffuf", now)?;
                    a.status = r.get("status").and_then(|s| s.as_u64()).map(|s| s as u16);
                    Some(a)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A bare host name as subdomain tools print it: `a.b.test`, no scheme or path.
fn hostname(t: &str) -> Option<String> {
    let t = t.trim().trim_end_matches('.').trim_start_matches("*.").to_ascii_lowercase();
    let ok = t.contains('.')
        && t.len() <= 253
        && t.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        && t.parse::<std::net::IpAddr>().is_err();
    ok.then_some(t)
}

/// Host names from subdomain tools: subfinder (`-oJ` or plain), dnsx (`-json`
/// or plain), amass or any list with one name per line.
pub fn parse_hosts(text: &str, now: u64) -> Vec<Asset> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (name, source) = match serde_json::from_str::<serde_json::Value>(line) {
            Ok(v) if v.is_object() => {
                let src = if v.get("resolver").is_some() || v.get("a").is_some() { "dnsx" } else if v.get("source").is_some() { "subfinder" } else { "hosts" };
                (str_of(&v, &["host", "name"]).map(str::to_string), src)
            }
            _ => (line.split(|c: char| c.is_whitespace() || c == ',').next().map(str::to_string), "hosts"),
        };
        if let Some(h) = name.as_deref().and_then(hostname) {
            out.push(Asset::host(&h, source, now));
        }
    }
    out
}

/// Recognise a scanner's output by its content.
pub fn detect(text: &str) -> Option<&'static str> {
    let head: String = text.chars().take(4000).collect();
    if head.contains("<nmaprun") {
        return Some("nmap");
    }
    if head.trim_start().starts_with('{') && head.contains("\"results\"") && head.contains("\"commandline\"") {
        return Some("ffuf");
    }
    let lines: Vec<&str> = head.lines().map(str::trim).filter(|l| !l.is_empty()).take(50).collect();
    if !lines.is_empty() && lines.iter().all(|l| hostname(l.split(|c: char| c.is_whitespace() || c == ',').next().unwrap_or("")).is_some()) {
        return Some("hosts");
    }
    let first = json_lines(text).next()?;
    if first.get("host").is_some() && (first.get("source").is_some() || first.get("resolver").is_some() || first.get("a").is_some()) {
        return Some("hosts");
    }
    if first.get("template-id").is_some() || first.get("templateID").is_some() || first.get("matched-at").is_some() {
        Some("nuclei")
    } else if first.get("url").is_some() && (first.get("status_code").is_some() || first.get("status-code").is_some()) {
        Some("httpx")
    } else {
        None
    }
}

pub fn parse(format: &str, text: &str, now: u64) -> Result<Vec<Asset>, String> {
    Ok(match format {
        "nmap" => parse_nmap(text, now),
        "nuclei" => parse_nuclei(text, now),
        "httpx" => parse_httpx(text, now),
        "ffuf" => parse_ffuf(text, now),
        "hosts" | "subfinder" | "dnsx" | "amass" => parse_hosts(text, now),
        other => return Err(format!("{other:?} isn't a format I read (nmap, nuclei, httpx, ffuf, hosts)")),
    })
}

// ── storage ──────────────────────────────────────────────────────────────────

fn lock() -> std::sync::MutexGuard<'static, ()> {
    static L: Mutex<()> = Mutex::new(());
    L.lock().unwrap_or_else(|p| p.into_inner())
}

pub fn load(path: &std::path::Path) -> Ledger {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save(path: &std::path::Path, l: &Ledger) -> Result<(), String> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(l).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ── recon results become assets ──────────────────────────────────────────────

/// The recon tools whose results are kept as assets as they come in.
const RECORDED: &[&str] = &["NetworkRecon", "WebRecon", "TlsRecon"];

/// Assets from a recon tool's `observations` (hosts, open services, web
/// pages with status, title and tech, TLS names). Read as plain JSON, so this
/// layer doesn't depend on the capability crate's types.
pub fn from_observations(data: &serde_json::Value, source: &str, now: u64) -> Vec<Asset> {
    let mut out = Vec::new();
    let s = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_str()).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string);
    let host_ok = |h: &str| !h.is_empty() && h.len() <= 253 && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'));
    for o in data.get("observations").and_then(|v| v.as_array()).into_iter().flatten() {
        if let Some(a) = o.get("asset") {
            if let (Some(kind), Some(value)) = (s(a, "kind"), s(a, "value")) {
                let v = value.trim_start_matches("*.").to_lowercase();
                if matches!(kind.as_str(), "domain" | "ip") && host_ok(&v) {
                    out.push(Asset::host(&v, source, now));
                } else if kind == "url" {
                    out.extend(Asset::url(&value, source, now));
                }
            }
        }
        if let Some(sv) = o.get("service") {
            let host = s(sv, "host").map(|h| h.to_lowercase()).unwrap_or_default();
            let port = sv.get("port").and_then(|p| p.as_u64()).and_then(|p| u16::try_from(p).ok());
            let open = s(sv, "state").is_none_or(|st| st == "open");
            if let (true, Some(port), true) = (host_ok(&host), port, open) {
                let proto = s(sv, "protocol").unwrap_or_else(|| "tcp".into());
                let mut a = Asset::service(&host, port, &proto, source, now);
                a.product = match (s(sv, "product"), s(sv, "version")) {
                    (Some(p), Some(v)) => Some(format!("{p} {v}")),
                    (p, _) => p,
                };
                a.service = s(sv, "name").or_else(|| s(sv, "service"));
                out.push(Asset::host(&host, source, now));
                out.push(a);
            }
        }
        if let Some(e) = o.get("endpoint") {
            if let Some(mut a) = s(e, "url").and_then(|u| Asset::url(&u, source, now)) {
                a.status = e.get("status").and_then(|x| x.as_u64()).and_then(|x| u16::try_from(x).ok());
                a.title = s(e, "title").map(|t| t.chars().take(200).collect());
                a.tech = e.get("technologies").and_then(|t| t.as_array()).into_iter().flatten()
                    .filter_map(|t| t.as_str()).map(|t| t.chars().take(60).collect()).take(30).collect();
                if let Some(server) = s(e, "server") {
                    if !a.tech.contains(&server) {
                        a.tech.push(server.chars().take(60).collect());
                    }
                }
                out.push(Asset::host(&a.host.clone(), source, now));
                out.push(a);
            }
        }
        if let Some(t) = o.get("tls") {
            if let Some(h) = s(t, "host").map(|h| h.to_lowercase()).filter(|h| host_ok(h)) {
                out.push(Asset::host(&h, source, now));
            }
            for san in t.get("san").and_then(|x| x.as_array()).into_iter().flatten().filter_map(|x| x.as_str()) {
                let san = san.trim().trim_start_matches("DNS:").trim_start_matches("*.").to_lowercase();
                if host_ok(&san) {
                    out.push(Asset::host(&san, source, now));
                }
            }
        }
    }
    out
}

/// Keep a recon tool's results in the ledger at `path`; how many assets were new.
pub fn record_observations(path: &std::path::Path, data: &serde_json::Value, source: &str) -> usize {
    let found = from_observations(data, source, now());
    if found.is_empty() {
        return 0;
    }
    let _g = lock();
    let mut l = load(path);
    let added = found.into_iter().filter(|a| l.add(a.clone())).count();
    let _ = save(path, &l);
    added
}

/// A recon tool that keeps what it finds in the project's assets, so the app
/// can show the asset map and charts while the run goes. The tool itself is
/// unchanged; its result gains `assets_added`.
pub struct RecordsAssets(pub std::sync::Arc<dyn Tool>);

#[async_trait::async_trait]
impl Tool for RecordsAssets {
    fn name(&self) -> &'static str { self.0.name() }
    fn description(&self) -> &'static str { self.0.description() }
    fn args_hint(&self) -> &'static str { self.0.args_hint() }
    fn parameters(&self) -> serde_json::Value { self.0.parameters() }
    fn tags(&self) -> &'static [&'static str] { self.0.tags() }
    fn needs_approval(&self, args: &serde_json::Value) -> bool { self.0.needs_approval(args) }
    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let mut r = self.0.run(args).await;
        let added = record_observations(&cn_core::tool_cwd::resolve(ASSETS_FILE), &r.data, &self.0.name().to_lowercase());
        if added > 0 {
            r.data["assets_added"] = serde_json::json!(added);
        }
        r
    }
}

/// The given tools, with the recon ones keeping their results as assets.
pub fn recording(tools: Vec<std::sync::Arc<dyn Tool>>) -> Vec<std::sync::Arc<dyn Tool>> {
    tools
        .into_iter()
        .map(|t| if RECORDED.contains(&t.name()) { std::sync::Arc::new(RecordsAssets(t)) as std::sync::Arc<dyn Tool> } else { t })
        .collect()
}

// ── the tool ─────────────────────────────────────────────────────────────────

/// `Assets`: import scanner output, list assets, mark checks, see the gaps.
#[derive(Default)]
pub struct AssetsTool;

#[derive(Deserialize, Default)]
struct Args {
    action: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    asset: Option<String>,
    #[serde(default)]
    check: Option<String>,
    #[serde(default)]
    result: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

fn line(a: &Asset) -> String {
    let mut s = a.key.clone();
    if let Some(st) = a.status {
        s.push_str(&format!(" [{st}]"));
    }
    if let Some(p) = a.product.as_deref().or(a.service.as_deref()) {
        s.push_str(&format!(" {p}"));
    }
    if let Some(t) = &a.title {
        s.push_str(&format!(" \"{}\"", t.chars().take(60).collect::<String>()));
    }
    if !a.tested.is_empty() {
        s.push_str(&format!(" tested: {}", a.tested.iter().map(|(c, t)| format!("{c}={}", t.result)).collect::<Vec<_>>().join(",")));
    }
    if !a.notes.is_empty() {
        s.push_str(&format!(" leads: {}", a.notes.len()));
    }
    s
}

impl AssetsTool {
    fn act(&self, a: Args) -> Result<serde_json::Value, String> {
        let file = cn_core::tool_cwd::resolve(ASSETS_FILE);
        let _g = lock();
        let mut ledger = load(&file);
        match a.action.as_str() {
            "import" => {
                let rel = a.path.as_deref().map(str::trim).filter(|p| !p.is_empty()).ok_or("give `path`: the scanner's output file")?;
                let p = std::path::Path::new(rel);
                if p.is_absolute() || p.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
                    return Err("`path` is relative to the workdir, inside it".into());
                }
                let full = cn_core::tool_cwd::resolve(rel);
                let meta = std::fs::metadata(&full).map_err(|_| format!("{rel} doesn't exist in the workdir"))?;
                if meta.len() > 50 * 1024 * 1024 {
                    return Err(format!("{rel} is over 50 MB: split it"));
                }
                let text = std::fs::read_to_string(&full).map_err(|e| format!("can't read {rel}: {e}"))?;
                let format = match a.format.as_deref() {
                    Some(f) => f.to_lowercase(),
                    None => detect(&text).ok_or("couldn't tell the format: give `format` (nmap, nuclei, httpx, ffuf, hosts)")?.to_string(),
                };
                let found = parse(&format, &text, now())?;
                let seen = found.len();
                let new = found.into_iter().filter(|x| ledger.add(x.clone())).count();
                save(&file, &ledger)?;
                Ok(serde_json::json!({ "format": format, "read": seen, "new": new, "summary": ledger.summary() }))
            }
            "add" => {
                let raw = a.asset.as_deref().ok_or("give `asset`: a URL or a host name")?;
                let x = Asset::url(raw, "agent", now())
                    .filter(|_| raw.contains("://"))
                    .or_else(|| hostname(raw).map(|h| Asset::host(&h, "agent", now())))
                    .ok_or("`asset` must be a full URL or a host name")?;
                let key = x.key.clone();
                let new = ledger.add(x);
                save(&file, &ledger)?;
                Ok(serde_json::json!({ "asset": key, "new": new }))
            }
            "mark" => {
                let key = ledger.find(a.asset.as_deref().ok_or("give `asset`")?)?.to_string();
                let check = a.check.as_deref().map(|c| c.trim().to_lowercase()).filter(|c| !c.is_empty()).ok_or("give `check`, e.g. injection")?;
                let result = a.result.as_deref().map(|r| r.trim().to_lowercase()).unwrap_or_default();
                if !RESULTS.contains(&result.as_str()) {
                    return Err(format!("`result` is one of {}", RESULTS.join(", ")));
                }
                let asset = ledger.assets.get_mut(&key).expect("found");
                asset.tested.insert(check.clone(), Tested { result, note: a.note.map(|n| n.chars().take(300).collect()), at: now() });
                let missing = asset.missing();
                save(&file, &ledger)?;
                Ok(serde_json::json!({ "asset": key, "check": check, "still_to_check": missing }))
            }
            "list" => {
                let limit = a.limit.unwrap_or(60).min(300);
                let want = a.search.as_deref().map(str::to_lowercase);
                let rows: Vec<String> = ledger
                    .assets
                    .values()
                    .filter(|x| a.kind.as_deref().is_none_or(|k| x.kind == k))
                    .filter(|x| want.as_deref().is_none_or(|w| x.key.to_lowercase().contains(w)))
                    .take(limit)
                    .map(line)
                    .collect();
                Ok(serde_json::json!({ "summary": ledger.summary(), "assets": rows }))
            }
            "gaps" => {
                let limit = a.limit.unwrap_or(40).min(300);
                let gaps: Vec<String> = ledger
                    .assets
                    .values()
                    .filter(|x| !x.missing().is_empty())
                    .take(limit)
                    .map(|x| format!("{}: {}", x.key, x.missing().join(", ")))
                    .collect();
                Ok(serde_json::json!({ "summary": ledger.summary(), "untested": gaps }))
            }
            other => Err(format!("{other:?} isn't an action: import, add, mark, list or gaps")),
        }
    }
}

#[async_trait::async_trait]
impl Tool for AssetsTool {
    fn name(&self) -> &'static str {
        "Assets"
    }

    fn tags(&self) -> &'static [&'static str] {
        &["security"]
    }

    fn description(&self) -> &'static str {
        "The project's asset list and what was tested on each (`assets.json`). \
         `import {path}`: read scanner output you saved in the workdir (nmap -oX, nuclei -jsonl -o, \
         httpx -json -o, ffuf -of json -o, subfinder/dnsx output: one host per line or JSON). \
         `add {asset}`: a URL or host name you found yourself. \
         `mark {asset, check, result, note?}`: record a check done (check: injection, xss, access-control, \
         auth, misconfig, known-vulns, or your own; result: clean, finding, blocked, skipped). \
         `list {kind?, search?}`; `gaps`: what is not checked yet: look before you finish. \
         nuclei hits are leads to confirm, not findings."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"action": "import", "path": "scans/nmap.xml"}"#
    }

    fn needs_approval(&self, _args: &serde_json::Value) -> bool {
        false
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: Args = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => return ToolResult { name: self.name().into(), ok: false, data: serde_json::json!({ "error": format!("bad args: {e}") }) },
        };
        match self.act(parsed) {
            Ok(data) => ToolResult { name: self.name().into(), ok: true, data },
            Err(e) => ToolResult { name: self.name().into(), ok: false, data: serde_json::json!({ "error": e }) },
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn recon_results_become_assets() {
        let data = serde_json::json!({"observations": [
            {"kind": "asset", "asset": {"kind": "domain", "value": "api.shop.test"}},
            {"kind": "service", "service": {"host": "api.shop.test", "port": 443, "protocol": "tcp", "state": "open", "product": "nginx", "version": "1.25"}},
            {"kind": "service", "service": {"host": "api.shop.test", "port": 8080, "protocol": "tcp", "state": "filtered"}},
            {"kind": "endpoint", "endpoint": {"url": "https://api.shop.test/login", "method": "GET", "status": 200, "title": "Login", "server": "nginx", "technologies": ["React"]}},
            {"kind": "tls", "tls": {"host": "api.shop.test", "port": 443, "san": ["DNS:*.shop.test", "pay.shop.test", "bad host!"]}}
        ]});
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(ASSETS_FILE);
        assert_eq!(record_observations(&path, &data, "webrecon"), 5, "api, :443, the login page, shop.test, pay.shop.test");
        assert_eq!(record_observations(&path, &data, "webrecon"), 0, "seen again: merged, not added");
        let l = load(&path);
        let page = &l.assets["url:https://api.shop.test/login"];
        assert_eq!((page.status, page.title.as_deref()), (Some(200), Some("Login")));
        assert_eq!(page.tech, ["React", "nginx"]);
        assert_eq!(l.assets["service:api.shop.test:443/tcp"].product.as_deref(), Some("nginx 1.25"));
        assert!(!l.assets.contains_key("service:api.shop.test:8080/tcp"), "a filtered port is not a service");
        assert_eq!(record_observations(&path, &serde_json::json!({"error": "x"}), "webrecon"), 0);
    }

    use super::*;

    const NMAP: &str = r#"<?xml version="1.0"?><nmaprun scanner="nmap">
<host starttime="1"><status state="up" reason="syn-ack"/><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="shop.test" type="user"/></hostnames><ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" product="nginx"/></port>
<port protocol="tcp" portid="81"><state state="closed" reason="reset"/></port>
</ports></host>
<host><status state="down" reason="no-response"/><address addr="10.0.0.6" addrtype="ipv4"/></host>
</nmaprun>"#;

    #[test]
    fn nmap_hosts_and_open_ports() {
        assert_eq!(detect(NMAP), Some("nmap"));
        let a = parse_nmap(NMAP, 1);
        let keys: Vec<&str> = a.iter().map(|x| x.key.as_str()).collect();
        assert_eq!(keys, vec!["host:shop.test", "service:shop.test:22/tcp", "service:shop.test:80/tcp"]);
        assert_eq!(a[1].product.as_deref(), Some("OpenSSH 9.6"));
    }

    #[test]
    fn nuclei_httpx_and_ffuf() {
        let nuclei = r#"{"template-id":"exposed-git","info":{"name":"Git config","severity":"medium"},"matched-at":"https://shop.test/.git/config","host":"shop.test"}"#;
        assert_eq!(detect(nuclei), Some("nuclei"));
        let n = parse_nuclei(nuclei, 1);
        assert_eq!(n[0].key, "url:https://shop.test/.git/config");
        assert_eq!(n[0].notes, vec!["nuclei exposed-git (medium): Git config"]);
        let httpx = r#"{"url":"https://shop.test","status_code":200,"title":"Shop","tech":["Express"],"webserver":"nginx"}"#;
        assert_eq!(detect(httpx), Some("httpx"));
        let h = parse_httpx(httpx, 1);
        assert_eq!((h[0].status, h[0].tech.clone()), (Some(200), vec!["Express".to_string(), "nginx".to_string()]));
        let ffuf = r#"{"commandline":"ffuf -u x","results":[{"url":"https://shop.test/admin","status":403},{"url":"https://shop.test/backup.zip","status":200}]}"#;
        assert_eq!(detect(ffuf), Some("ffuf"));
        assert_eq!(parse_ffuf(ffuf, 1).len(), 2);
        assert_eq!(detect("hello"), None);
    }

    #[test]
    fn the_ledger_merges_and_tracks_coverage() {
        let mut l = Ledger::default();
        for a in parse_httpx(r#"{"url":"https://shop.test/","status_code":200}"#, 1) {
            assert!(l.add(a));
        }
        for a in parse_nuclei(r#"{"template-id":"x","info":{"severity":"low"},"matched-at":"https://shop.test/"}"#, 2) {
            assert!(!l.add(a), "the same URL merges");
        }
        let key = l.find("https://shop.test/").unwrap().to_string();
        let a = &l.assets[&key];
        assert_eq!(a.sources, vec!["httpx", "nuclei"]);
        assert_eq!(a.missing().len(), URL_CHECKS.len());
        l.assets.get_mut(&key).unwrap().tested.insert("xss".into(), Tested { result: "clean".into(), note: None, at: 3 });
        let s = l.summary();
        assert_eq!((s.urls, s.checks_done, s.checks_expected, s.leads), (1, 1, URL_CHECKS.len(), 1));
        assert!(l.find("nothing").is_err());
    }

    #[tokio::test]
    async fn the_tool_imports_marks_and_shows_gaps() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("nmap.xml"), NMAP).unwrap();
        let t = AssetsTool;
        cn_core::tool_cwd::scoped(std::sync::Arc::new(dir.path().to_path_buf()), async {
            let r = t.run(serde_json::json!({ "action": "import", "path": "nmap.xml" })).await;
            assert!(r.ok, "{:?}", r.data);
            assert_eq!(r.data["new"], 3);
            let r = t.run(serde_json::json!({ "action": "mark", "asset": "shop.test:22", "check": "auth", "result": "clean" })).await;
            assert!(r.ok, "{:?}", r.data);
            assert_eq!(r.data["still_to_check"], serde_json::json!(["known-vulns", "misconfig"]));
            let r = t.run(serde_json::json!({ "action": "gaps" })).await;
            assert_eq!(r.data["summary"]["checks_done"], 1);
            let r = t.run(serde_json::json!({ "action": "import", "path": "../etc/passwd" })).await;
            assert!(!r.ok);
            let r = t.run(serde_json::json!({ "action": "mark", "asset": "shop.test", "check": "x", "result": "clean" })).await;
            assert!(!r.ok, "ambiguous: three assets match");
        })
        .await;
        assert!(dir.path().join(ASSETS_FILE).exists());
    }

    #[test]
    fn subdomain_tool_output_becomes_hosts() {
        let plain = "api.shop.test\nwww.shop.test\n";
        assert_eq!(detect(plain), Some("hosts"));
        let hs = parse("hosts", plain, 1).unwrap();
        assert_eq!(hs.iter().map(|a| a.key.as_str()).collect::<Vec<_>>(), vec!["host:api.shop.test", "host:www.shop.test"]);
        let sf = r#"{"host":"dev.shop.test","input":"shop.test","source":"crtsh"}"#;
        assert_eq!(detect(sf), Some("hosts"));
        assert_eq!(parse_hosts(sf, 1)[0].sources, vec!["subfinder"]);
        let dx = r#"{"host":"vpn.shop.test","resolver":["1.1.1.1:53"],"a":["10.0.0.1"]}"#;
        assert_eq!(parse_hosts(dx, 1)[0].sources, vec!["dnsx"]);
        assert!(parse_hosts("10.0.0.1\nnot a host\n-bad.test", 1).is_empty());
        assert_ne!(detect("<nmaprun>"), Some("hosts"));
    }
}
