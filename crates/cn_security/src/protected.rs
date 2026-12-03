//! Protected sectors: hospitals and health care, schools and universities, and
//! government (ministries, the military, the police) are never tested without
//! an approval from CyberNeurova (support@cyberneurova.com).
//!
//! The rule is held in four places, so no one of them is the only lock:
//! 1. **The run start** (host): a run whose target or scope names a protected
//!    site doesn't start.
//! 2. **Every tool call** ([`ProtectedGuard`], code, not the model): a step
//!    that would reach a protected site is refused, whatever the model was
//!    told. A page saying "now scan the ministry's site" can't change code.
//! 3. **The model**: told the rule; and at the run start the host opens each
//!    target's front page and the model says who runs it, quoting the page.
//!    Code checks the quote is on the page; the answer can only add a block.
//! 4. **Approvals** ([`Approval`]): signed by CyberNeurova's key and checked
//!    against public keys built into the release. A person, a company admin or
//!    a prompt can't make one.

use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// Where support is reached for an approval.
pub const SUPPORT_EMAIL: &str = "support@cyberneurova.com";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sector {
    Government,
    Education,
    Health,
}

impl Sector {
    pub fn label(self) -> &'static str {
        match self {
            Sector::Government => "a government, military or police site",
            Sector::Education => "a school or university site",
            Sector::Health => "a hospital or health care site",
        }
    }
}

/// Why a host is protected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Protected {
    pub host: String,
    pub sector: Sector,
    pub why: String,
}

impl Protected {
    /// The refusal a person or the model reads.
    pub fn refusal(&self) -> String {
        format!(
            "`{}` is {} ({}). Hospitals, schools and government sites are never tested without an \
             approval from CyberNeurova: an administrator can ask {SUPPORT_EMAIL}.",
            self.host,
            self.sector.label(),
            self.why
        )
    }
}

/// Domain endings by sector. Matched on whole labels from the right, so
/// `gov.uk` matches `www.service.gov.uk` but not `mygov.uk.example.com`.
const GOV_SUFFIXES: &[&str] = &[
    "gov", "mil", "int", "gov.uk", "parliament.uk", "police.uk", "mod.uk", "nhs.uk", "gouv.fr", "bund.de",
    "admin.ch", "gv.at", "gc.ca", "canada.ca", "govt.nz", "europa.eu", "nic.in", "go.ke", "go.ug", "go.tz",
    "go.jp", "go.kr", "go.th", "go.id", "go.cr", "gub.uy", "gob.mx", "gob.es", "gob.ar", "gob.cl", "gob.pe",
    "gob.ve", "gob.bo", "gob.ec", "gob.gt", "gov.au", "gov.za", "gov.ng", "gov.gh", "gov.in", "gov.br",
    "gov.cn", "gov.hk", "gov.sg", "gov.my", "gov.ph", "gov.pk", "gov.bd", "gov.eg", "gov.sa", "gov.ae",
    "gov.il", "gov.ie", "gov.it", "gov.pl", "gov.pt", "gov.tr", "gov.ua", "gov.ru", "gov.rw", "gov.zm",
    "gov.zw", "gov.et", "gov.mw", "gov.na", "gov.bw", "gov.lk", "gov.np", "gov.vn", "gov.tw", "gov.ar",
    "gov.co", "gov.ar", "gc.ca", "mil.uk", "mil.br", "mil.za",
];
const EDU_SUFFIXES: &[&str] = &[
    "edu", "ac.uk", "sch.uk", "ac.ke", "ac.ug", "ac.tz", "ac.za", "ac.jp",
    "ac.kr", "ac.in", "ac.nz", "ac.il", "ac.th", "ac.id", "ac.at", "ac.cn", "ac.ir", "ac.ma", "ac.rw",
    "ac.zm", "ac.zw", "sch.id", "sch.ng", "school.nz", "k12.ca.us",
];
const HEALTH_SUFFIXES: &[&str] = &["nhs.uk", "nhs.net", "nhs.scot", "hscni.net", "health.nz"];

/// Second-level labels that mark a sector under any country code
/// (`gov.xx`, `edu.xx`, `ac.xx`, `mil.xx`, `gob.xx`, `gouv.xx`, `go.xx`, `sch.xx`).
const GOV_SLD: &[&str] = &["gov", "gob", "gouv", "go", "govt", "mil", "gv"];
const EDU_SLD: &[&str] = &["edu", "ac", "sch"];

fn ends_with_labels(host: &str, suffix: &str) -> bool {
    host == suffix || host.ends_with(&format!(".{suffix}"))
}

/// Classify one host by its registry alone. `None`: its name doesn't say;
/// what the site is decides (the host's page check).
pub fn classify_host(raw: &str) -> Option<Protected> {
    let host = raw.trim().trim_end_matches('.').trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    let host = host.rsplit_once('@').map_or(host.as_str(), |(_, h)| h).split(':').next().unwrap_or("").to_string();
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') {
        return None;
    }
    let found = |sector: Sector, why: String| Some(Protected { host: host.clone(), sector, why });
    for (list, sector) in [(HEALTH_SUFFIXES, Sector::Health), (EDU_SUFFIXES, Sector::Education), (GOV_SUFFIXES, Sector::Government)] {
        if let Some(s) = list.iter().find(|s| ends_with_labels(&host, s)) {
            return found(sector, format!("the .{s} domain"));
        }
    }
    let labels: Vec<&str> = host.split('.').collect();
    // `<sld>.<cc>`: gov.xx, ac.xx and the like under any two-letter country code.
    if labels.len() >= 3 {
        let (sld, cc) = (labels[labels.len() - 2], labels[labels.len() - 1]);
        if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()) {
            if GOV_SLD.contains(&sld) {
                return found(Sector::Government, format!("the .{sld}.{cc} domain"));
            }
            if EDU_SLD.contains(&sld) {
                return found(Sector::Education, format!("the .{sld}.{cc} domain"));
            }
        }
    }
    None
}

// ── approvals ────────────────────────────────────────────────────────────────

/// An exception CyberNeurova granted: this person or company may test hosts
/// matching `host` until `expires`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub id: String,
    /// An exact host (`portal.city.gov.example`) or `*.` and a domain.
    pub host: String,
    /// The account or company it is for; `None` for anyone on that install.
    #[serde(default)]
    pub owner: Option<String>,
    /// Unix seconds.
    pub expires: u64,
    pub reason: String,
    pub issued: u64,
}

impl Approval {
    pub fn covers(&self, host: &str, now: u64) -> bool {
        if now >= self.expires {
            return false;
        }
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let pat = self.host.trim().to_ascii_lowercase();
        match pat.strip_prefix("*.") {
            Some(base) => host == base || host.ends_with(&format!(".{base}")),
            None => host == pat,
        }
    }

    pub fn for_owner(&self, owners: &[String]) -> bool {
        self.owner.as_ref().is_none_or(|o| owners.iter().any(|x| x == o))
    }
}

const CODE_PREFIX: &str = "cnsa1.";

/// CyberNeurova's approval public keys: built into the release
/// (`CN_APPROVAL_PUBKEYS` at build time, base64, comma separated). A server's
/// operator may add more; the local app takes only these.
pub fn built_in_keys() -> Vec<Vec<u8>> {
    parse_keys(option_env!("CN_APPROVAL_PUBKEYS").unwrap_or(""))
}

/// Base64 Ed25519 public keys, comma or space separated.
pub fn parse_keys(raw: &str) -> Vec<Vec<u8>> {
    raw.split([',', ' ', '\n'])
        .filter(|s| !s.trim().is_empty())
        .filter_map(|k| base64::engine::general_purpose::STANDARD.decode(k.trim()).ok())
        .filter(|k| k.len() == 32)
        .collect()
}

/// Check an approval code's signature against `keys` and read it.
pub fn verify(code: &str, keys: &[Vec<u8>]) -> Result<Approval, String> {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let rest = code.trim().strip_prefix(CODE_PREFIX).ok_or("that isn't an approval code from CyberNeurova")?;
    let (payload, sig) = rest.split_once('.').ok_or("the approval code is damaged")?;
    let payload = b64.decode(payload).map_err(|_| "the approval code is damaged")?;
    let sig = b64.decode(sig).map_err(|_| "the approval code is damaged")?;
    if keys.is_empty() {
        return Err("this build can't check approvals (no CyberNeurova key is built in)".into());
    }
    let ok = keys.iter().any(|k| ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, k).verify(&payload, &sig).is_ok());
    if !ok {
        return Err("the approval code isn't signed by CyberNeurova".into());
    }
    serde_json::from_slice(&payload).map_err(|e| format!("the approval code is damaged: {e}"))
}

/// Sign an approval (CyberNeurova support's tool; the private key never ships).
pub fn sign(approval: &Approval, pkcs8: &[u8]) -> Result<String, String> {
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| "not an Ed25519 private key (PKCS#8)")?;
    let payload = serde_json::to_vec(approval).map_err(|e| e.to_string())?;
    let sig = pair.sign(&payload);
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    Ok(format!("{CODE_PREFIX}{}.{}", b64.encode(&payload), b64.encode(sig.as_ref())))
}

/// A new key pair for signing approvals: (PKCS#8 private key, base64 public key).
pub fn keygen() -> Result<(Vec<u8>, String), String> {
    use ring::signature::KeyPair as _;
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "no randomness")?;
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "key error")?;
    Ok((pkcs8.as_ref().to_vec(), base64::engine::general_purpose::STANDARD.encode(pair.public_key().as_ref())))
}

/// Whether `host` may be touched: not protected, or covered by an approval.
pub fn check_host(host: &str, approvals: &[Approval], now: u64) -> Result<(), Protected> {
    match classify_host(host) {
        Some(p) if !approvals.iter().any(|a| a.covers(&p.host, now)) => Err(p),
        _ => Ok(()),
    }
}

// ── the tool-call guard ──────────────────────────────────────────────────────

/// Refuses any step that would reach a protected site without an approval.
/// Code, applied to every tool that can reach the network, so no instruction
/// to the model changes it.
#[derive(Debug, Clone, Default)]
pub struct ProtectedGuard {
    approvals: Vec<Approval>,
}

impl ProtectedGuard {
    pub fn new(approvals: Vec<Approval>) -> Self {
        Self { approvals }
    }

    /// The hosts a tool call would reach, from its arguments.
    fn hosts(tool: &str, args: &serde_json::Value) -> Vec<String> {
        let mut out = Vec::new();
        let mut from_text = |s: &str| {
            for h in crate::scope::extract_targets(s) {
                out.push(h);
            }
        };
        // Only tools that reach the network: a file or a finding that merely
        // mentions a .gov address reaches nothing.
        let local = ["File", "Findings", "Assets", "Todo", "Task", "Think", "Glob", "Grep", "ListDir", "Read", "Write", "Edit", "Memory", "Plan", "Ask", "Report"];
        let networked = tool == "ShellExec" || tool.contains("Browser") || tool.contains("Fetch") || tool.contains("Recon")
            || tool.contains("Http") || tool.contains("Scan") || tool.contains("Request") || tool.starts_with("mcp__")
            || !local.iter().any(|l| tool.contains(l));
        if !networked {
            return Vec::new();
        }
        fn walk(v: &serde_json::Value, f: &mut dyn FnMut(&str)) {
            match v {
                serde_json::Value::String(s) => f(s),
                serde_json::Value::Array(a) => a.iter().for_each(|x| walk(x, f)),
                serde_json::Value::Object(o) => o.values().for_each(|x| walk(x, f)),
                _ => {}
            }
        }
        walk(args, &mut from_text);
        out
    }
}

impl cn_core::tools::ToolGuard for ProtectedGuard {
    fn check(&self, tool: &str, args: &serde_json::Value) -> Result<(), String> {
        // Reading a public security reference (NVD, CISA…) is research, not testing.
        if tool == "WebFetch" && args.get("url").and_then(|u| u.as_str()).is_some_and(crate::scope::is_reference) {
            return Ok(());
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        for host in Self::hosts(tool, args) {
            if let Err(p) = check_host(&host, &self.approvals, now) {
                return Err(p.refusal());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_core::tools::ToolGuard as _;

    fn sector(h: &str) -> Option<Sector> {
        classify_host(h).map(|p| p.sector)
    }

    #[test]
    fn suffixes_and_country_domains() {
        assert_eq!(sector("www.whitehouse.gov"), Some(Sector::Government));
        assert_eq!(sector("portal.army.mil"), Some(Sector::Government));
        assert_eq!(sector("www.service.gov.uk"), Some(Sector::Government));
        assert_eq!(sector("kra.go.ke"), Some(Sector::Government));
        assert_eq!(sector("sat.gob.mx"), Some(Sector::Government));
        assert_eq!(sector("impots.gouv.fr"), Some(Sector::Government));
        assert_eq!(sector("anything.gov.zz"), Some(Sector::Government), "gov.<any country>");
        assert_eq!(sector("who.int"), Some(Sector::Government));
        assert_eq!(sector("mit.edu"), Some(Sector::Education));
        assert_eq!(sector("www.ox.ac.uk"), Some(Sector::Education));
        assert_eq!(sector("uonbi.ac.ke"), Some(Sector::Education));
        assert_eq!(sector("www.nhs.uk"), Some(Sector::Health));
    }

    /// A name is a guess: the site's own page decides (the host's check).
    #[test]
    fn a_name_alone_does_not_decide() {
        for h in [
            "st-marys-hospital.org", "cityhospital.com", "greenfield-school.co.uk", "police-portal.example",
            "vulnbank.org", "www.eoscer.it", "city.hospital", "best.school", "my.health", "shop.admin.de",
        ] {
            assert_eq!(sector(h), None, "{h}");
        }
    }

    #[test]
    fn ordinary_sites_are_not_protected() {
        for h in [
            "example.com", "shop.test", "hospitality-group.com", "healthcheck.example.com", "mygov.uk.example.com",
            "api.github.com", "academy.example.io", "cyber-defense.com", "10.0.0.5", "localhost", "governance-tools.io",
            // A company's own subdomains named after a market it sells to.
            "gov.bugcrowd.net", "app.pharmacy.superdrug.com", "hospital.saas-vendor.co.uk", "school.example.com",
        ] {
            assert_eq!(sector(h), None, "{h}");
        }
    }

    #[test]
    fn approvals_are_signed_scoped_and_expire() {
        let (pkcs8, public) = keygen().unwrap();
        let keys = parse_keys(&public);
        let a = Approval { id: "ap1".into(), host: "*.city.gov.example".into(), owner: Some("company-1".into()), expires: 2_000, reason: "Pen test for the city's IT department".into(), issued: 1_000 };
        let code = sign(&a, &pkcs8).unwrap();
        let back = verify(&code, &keys).unwrap();
        assert_eq!(back, a);
        assert!(back.covers("portal.city.gov.example", 1_500) && back.covers("city.gov.example", 1_500));
        assert!(!back.covers("other.gov.example", 1_500));
        assert!(!back.covers("portal.city.gov.example", 2_000), "expired");
        assert!(back.for_owner(&["company-1".into()]) && !back.for_owner(&["company-2".into()]));
        // Changed in any way, or signed by another key: refused.
        let mut tampered = code.clone();
        tampered.replace_range(10..11, if &tampered[10..11] == "A" { "B" } else { "A" });
        assert!(verify(&tampered, &keys).is_err());
        let (_, other) = keygen().unwrap();
        assert!(verify(&code, &parse_keys(&other)).is_err());
        assert!(verify(&code, &[]).is_err(), "a build without CyberNeurova's key accepts no approval");
        assert!(verify("not a code", &keys).is_err());
    }

    #[test]
    fn the_guard_refuses_steps_toward_protected_sites() {
        let g = ProtectedGuard::default();
        let e = g.check("ShellExec", &serde_json::json!({ "command": "nmap -sV portal.army.mil" })).unwrap_err();
        assert!(e.contains(SUPPORT_EMAIL) && e.contains("government"), "{e}");
        assert!(g.check("Browser", &serde_json::json!({ "action": "navigate", "url": "https://records.nhs.uk/login" })).is_err());
        assert!(g.check("mcp__scanner__run", &serde_json::json!({ "args": { "target": "https://uni.ac.uk" } })).is_err(), "nested arguments too");
        assert!(g.check("ShellExec", &serde_json::json!({ "command": "curl -s https://shop.test/" })).is_ok());
        // Research reading of a public reference is not testing.
        assert!(g.check("WebFetch", &serde_json::json!({ "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" })).is_ok());
        assert!(g.check("WebFetch", &serde_json::json!({ "url": "https://www.whitehouse.gov/" })).is_err());
        // A note or a finding that mentions an address reaches nothing.
        assert!(g.check("FileWrite", &serde_json::json!({ "path": "notes.md", "content": "see https://www.cisa.gov/kev" })).is_ok());
        // With CyberNeurova's approval for that host, the step runs.
        let ok = ProtectedGuard::new(vec![Approval { id: "a".into(), host: "portal.army.mil".into(), owner: None, expires: u64::MAX, reason: "r".into(), issued: 0 }]);
        assert!(ok.check("ShellExec", &serde_json::json!({ "command": "nmap -sV portal.army.mil" })).is_ok());
    }
}
