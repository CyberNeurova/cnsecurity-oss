//! `FindingsWrite` / `FindingsRead` — structured security findings store.
//!
//! Security runs involve many parallel workers, each of which may discover issues
//! that outlive its own context window. These two tools give every agent a shared,
//! append-only log of findings in the workdir (`findings.jsonl`, one JSON object
//! per line), plus a read path for a reporter agent to summarise them all.
//!
//! The format is intentionally simple — one JSONL file — so it works without a
//! database, survives a process crash (every write is atomic append + fsync), and
//! is readable by shell scripts and by the model itself via FileRead.
//!
//! Each finding carries:
//!   - `id`              — 8-hex-char identifier (derived from timestamp + content)
//!   - `ts`              — RFC 3339 timestamp
//!   - `severity`        — "critical" | "high" | "medium" | "low" | "info"
//!   - `category`        — free-form tag (e.g. "sqli", "xss", "rce", "misconfig")
//!   - `title`           — one-line summary
//!   - `target`          — the URL / host / file this applies to (optional)
//!   - `description`     — full detail (optional)
//!   - `poc`             — the proof-of-concept: exact payload/request/command that
//!                         reproduces the finding (required for medium/high/critical).
//!   - `evidence`        — observed output proving the finding: the actual response,
//!                         shell output, or screenshot reference. Required for
//!                         medium/high/critical when no `poc` is provided.
//!   - `business_impact` — how this affects the business or its customers (optional
//!                         but strongly recommended for high/critical).
//!   - `remediation`     — suggested fix (optional)
//!   - `agent`           — label of the worker that wrote this (optional)
//!   - `proof_quote`     — text copied exactly from what a tool returned in this
//!                         run. Required for every severity but info: a host
//!                         with a [`crate::proof::RunProof`] refuses a finding
//!                         whose quote isn't there, and keeps where it was
//!                         (`proof_source`).

use std::io::Write as _;

use serde::{Deserialize, Serialize};

use cn_core::tools::{Tool, ToolResult};

// ── shared store path ────────────────────────────────────────────────────────

fn findings_path() -> std::path::PathBuf {
    cn_core::tool_cwd::resolve(&crate::output::findings_rel())
}

/// The program's public reports, when the host saved them in the project's
/// app folder (a session started from a program). Empty otherwise.
fn known_reports() -> Vec<crate::programs::Disclosed> {
    let rel = format!("{}/{}", cn_core::identity::identity().project_dir, crate::programs::DISCLOSED_FILE);
    std::fs::read(cn_core::tool_cwd::resolve(&rel)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

// ── data types ───────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Finding {
    pub id: String,
    pub ts: String,
    pub severity: String,
    pub category: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Proof-of-concept: the exact payload, request, or command that reproduces
    /// this finding. Required for medium/high/critical severities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// How this finding affects the business or its customers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub business_impact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// The run that recorded it (set by the host), whose traffic holds the proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    /// The number of the captured request whose response proves it (the `#`
    /// in the run's traffic list).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_request: Option<u64>,
    /// Text copied exactly from that response that shows the issue. A host
    /// marks the finding verified only when it really is in the response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_quote: Option<String>,
    /// Where the host found `proof_quote` when the finding was recorded ("in
    /// the output of ShellExec: nmap -sV …"). Set only by `FindingsWrite`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_source: Option<String>,
    /// The CVSS 3.1 base vector its severity comes from (low and above).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_score: Option<f64>,
    /// The same issue recorded by another session of the project (its id):
    /// this one is this engagement's record of it, for retests and its report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seen_before: Option<String>,
    /// For code: how the issue flows through it, from where outside data
    /// comes in (`source`) through the code it passes (`step`) to where it
    /// does harm (`sink`). Each a file and line the person can open.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<PathStep>,
}

/// One place on a finding's path through the code.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct PathStep {
    /// `source`, `step` or `sink`.
    pub role: String,
    /// Relative to the project (as the agent read it).
    pub file: String,
    pub line: u32,
    /// What is there: the variable or call ("raw", "pickle.loads").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// A code target as file and line range: "app.py:13-15", "./app.py:24".
fn spot(target: Option<&str>) -> Option<(String, u32, u32)> {
    let t = target?.trim();
    let (file, lines) = t.rsplit_once(':')?;
    let (a, b) = lines.split_once('-').unwrap_or((lines, lines));
    let (a, b) = (a.trim().parse::<u32>().ok()?, b.trim().parse::<u32>().ok()?);
    let file = file.trim().strip_prefix("./").unwrap_or(file.trim());
    (!file.is_empty() && !file.contains("://")).then(|| (file.to_string(), a.min(b), a.max(b)))
}

/// Two records of one issue: the same file, overlapping lines, and related
/// categories ("injection" and "command-injection").
fn same_issue(cat_a: &str, target_a: Option<&str>, cat_b: &str, target_b: Option<&str>) -> bool {
    let (Some((fa, a1, a2)), Some((fb, b1, b2))) = (spot(target_a), spot(target_b)) else { return false };
    let norm = |c: &str| c.trim().to_ascii_lowercase().replace(['_', ' '], "-");
    let (ca, cb) = (norm(cat_a), norm(cat_b));
    fa == fb && a1 <= b2 && b1 <= a2 && !ca.is_empty() && (ca == cb || ca.contains(&cb) || cb.contains(&ca))
}

/// Where a web finding is: host and path, without the query, with ids folded
/// (`/basket/1`, `/basket/2` and `/basket/{id}` are one place).
fn endpoint(target: Option<&str>) -> Option<String> {
    // A target listing several places ("http://h/a, /b") is about its first.
    let first = target?.split([',', ';', ' ']).map(str::trim).find(|t| t.contains("://"))?;
    let u = url::Url::parse(first).ok()?;
    let host = u.host_str()?.to_ascii_lowercase();
    let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
    let fold = |seg: &str| {
        let lower = seg.to_ascii_lowercase();
        let id = seg.chars().all(|c| c.is_ascii_digit())
            || seg.starts_with('{') || lower.starts_with("%7b") || seg.starts_with(':')
            || (seg.len() >= 16 && seg.chars().all(|c| c.is_ascii_hexdigit() || c == '-'));
        if id { "{id}".to_string() } else { lower }
    };
    let path: Vec<String> = u.path_segments().map(|s| s.filter(|x| !x.is_empty()).map(fold).collect()).unwrap_or_default();
    Some(format!("{host}{port}/{}", path.join("/")))
}

/// The kind of flaw a finding names, from its title and category, so the same
/// issue written two ways ("credential" and "auth" for a default password) is one.
fn issue_class(category: &str, title: &str) -> String {
    const CLASSES: &[(&str, &[&str])] = &[
        ("sqli", &["sql injection", "sqli"]),
        ("default-credentials", &["default credential", "default password", "default creds", "documented password"]),
        ("jwt-forgery", &["alg none", "alg=none", "alg \"none\"", "alg: none", "unsigned jwt", "token forgery", "jwt forgery", "signature is not verified", "signature not verified"]),
        ("idor", &["idor", "bola", "insecure direct object", "broken object level", "other users", "another user"]),
        ("xss", &["xss", "cross site scripting", "cross-site scripting"]),
        ("ssrf", &["ssrf", "server-side request forgery", "server side request forgery"]),
        ("rce", &["remote code execution", "command injection", "rce"]),
        ("traversal", &["path traversal", "directory traversal", "local file inclusion"]),
        ("redirect", &["open redirect"]),
        ("csrf", &["csrf", "cross-site request forgery"]),
        ("enumeration", &["enumeration", "enumerate"]),
    ];
    let text = format!(" {} {} ", title.to_lowercase(), category.to_lowercase().replace(['-', '_'], " "));
    CLASSES
        .iter()
        .find(|(_, words)| words.iter().any(|w| text.contains(w)))
        .map(|(c, _)| (*c).to_string())
        .unwrap_or_else(|| category.trim().to_ascii_lowercase().replace(['_', ' '], "-"))
}

/// Whether a new finding records an issue already recorded in the project: the
/// same code lines, or the same endpoint with the same kind of flaw or a title
/// that says much the same. An info lead doesn't stop its confirmation.
fn repeats(old: &Finding, severity: &str, category: &str, title: &str, target: Option<&str>) -> bool {
    if old.severity == "info" && severity != "info" {
        return false;
    }
    if same_issue(&old.category, old.target.as_deref(), category, target) {
        return true;
    }
    let (Some(a), Some(b)) = (endpoint(old.target.as_deref()), endpoint(target)) else { return false };
    if a != b {
        return false;
    }
    let (wa, wb) = (crate::programs::title_words(&old.title), crate::programs::title_words(title));
    let shared = wa.iter().filter(|w| wb.contains(w)).count();
    let small = wa.len().min(wb.len()).max(1);
    let (ca, cb) = (issue_class(&old.category, &old.title), issue_class(category, title));
    match (ca == cb, known_class(&ca)) {
        // A named kind of flaw at the same place is the same issue.
        (true, true) => true,
        // Only the category in common ("auth"): the titles must say much the same too.
        (true, false) => shared * 10 >= small * 3,
        (false, _) => small >= 3 && shared * 5 >= small * 3,
    }
}

/// Whether `issue_class` named a kind of flaw, rather than falling back on the category.
fn known_class(class: &str) -> bool {
    ["sqli", "default-credentials", "jwt-forgery", "idor", "xss", "ssrf", "rce", "traversal", "redirect", "csrf", "enumeration"].contains(&class)
}

/// A finding as models actually send it: the vector under another name
/// (`cvss_vector`, `cvssVector`) or inside an object (`{"vector": …}`), no
/// severity when the vector gives it, a text field as an object. Each was a
/// refused call in a live run; what the finding must prove is unchanged.
fn normalized_args(mut v: serde_json::Value) -> serde_json::Value {
    let Some(obj) = v.as_object_mut() else { return v };
    let vector_of = |x: &serde_json::Value| -> Option<String> {
        match x {
            serde_json::Value::String(s) if s.trim().to_ascii_uppercase().starts_with("CVSS:3") => Some(s.trim().to_string()),
            serde_json::Value::Object(o) => ["vector", "vectorString", "vector_string", "value", "cvss"]
                .iter()
                .find_map(|k| o.get(*k).and_then(|s| s.as_str()).map(str::trim).filter(|s| s.to_ascii_uppercase().starts_with("CVSS:3")).map(str::to_string)),
            _ => None,
        }
    };
    let has_vector = obj.get("cvss").and_then(|c| c.as_str()).is_some_and(|c| !c.trim().is_empty());
    if !has_vector {
        let found = obj.get("cvss").and_then(vector_of).or_else(|| {
            obj.iter().filter(|(k, _)| k.as_str() != "cvss" && k.to_ascii_lowercase().contains("cvss")).find_map(|(_, x)| vector_of(x))
        });
        match found {
            Some(vector) => {
                obj.insert("cvss".into(), serde_json::Value::String(vector));
            }
            // A score or an object without a vector: the vector is still asked for, by name.
            None if obj.get("cvss").is_some_and(|c| !c.is_string() && !c.is_null()) => {
                obj.remove("cvss");
            }
            None => {}
        }
    }
    if obj.get("severity").is_none_or(|s| s.is_null()) && obj.get("cvss").and_then(|c| c.as_str()).is_some() {
        // Set from the vector's score below.
        obj.insert("severity".into(), serde_json::Value::String("low".into()));
    }
    for key in ["title", "category", "target", "description", "poc", "evidence", "business_impact", "remediation", "agent", "proof_quote"] {
        if let Some(x) = obj.get_mut(key) {
            if x.is_object() || x.is_array() {
                *x = serde_json::Value::String(serde_json::to_string_pretty(x).unwrap_or_default());
            } else if x.is_number() || x.is_boolean() {
                *x = serde_json::Value::String(x.to_string());
            }
        }
    }
    v
}

/// A person's calls on findings that take them out of the work: marked a
/// duplicate or a false positive in the app (`<project>/<app folder>/finding-status.json`,
/// written by the host). Id → status.
fn set_aside_by_person(project: &std::path::Path) -> std::collections::HashMap<String, String> {
    let file = project.join(cn_core::identity::identity().project_dir).join("finding-status.json");
    let Some(map) = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&b).ok()) else {
        return Default::default();
    };
    map.into_iter()
        .filter_map(|(id, t)| {
            let status = t.get("status")?.as_str()?.to_string();
            matches!(status.as_str(), "duplicate" | "false_positive").then_some((id, status))
        })
        .collect()
}

/// The project a findings file belongs to (`<project>/agent-output/findings.jsonl`).
fn project_of(findings: &std::path::Path) -> std::path::PathBuf {
    findings.parent().and_then(std::path::Path::parent).map(std::path::Path::to_path_buf).unwrap_or_default()
}

/// What the project has recorded, for the start of a step: the issues found so
/// far (worst first), so a new or resumed run tests what isn't covered instead
/// of proving the same ones again. `None` when nothing is recorded.
pub(crate) fn recorded_summary(path: &std::path::Path, runs: &[String]) -> Option<String> {
    const SHOWN: usize = 25;
    let (mut all, _) = read_all_at(path);
    let aside = set_aside_by_person(&project_of(path));
    all.retain(|f| !aside.contains_key(&f.id));
    if !runs.is_empty() {
        all.retain(|f| f.run.as_ref().is_some_and(|r| runs.contains(r)));
    }
    if all.is_empty() {
        return None;
    }
    let rank = |s: &str| match s { "critical" => 0, "high" => 1, "medium" => 2, "low" => 3, _ => 4 };
    let mut issues: Vec<&Finding> = all.iter().filter(|f| f.severity != "info").collect();
    issues.sort_by_key(|f| rank(&f.severity));
    let notes = all.len() - issues.len();
    let mut out = String::from(
        "Already recorded in this engagement (this session's runs). FindingsWrite won't take the same issue \
         again (same endpoint, same kind of flaw): build on these and spend the step on what isn't covered yet.",
    );
    for f in issues.iter().take(SHOWN) {
        let at = endpoint(f.target.as_deref()).map(|e| e.split_once('/').map_or(e.clone(), |(_, p)| format!("/{p}"))).or_else(|| f.target.clone()).unwrap_or_default();
        let title: String = f.title.chars().take(90).collect();
        out.push_str(&format!("\n- {} · {} · {} ({})", f.severity, title, at, f.id));
    }
    if issues.len() > SHOWN {
        out.push_str(&format!("\n- and {} more (FindingsRead lists them)", issues.len() - SHOWN));
    }
    if notes > 0 {
        out.push_str(&format!("\n- plus {notes} info notes (FindingsRead with severity \"info\")"));
    }
    Some(out)
}

/// The most steps a path keeps: a path longer than this is a story, not a path.
const MAX_PATH_STEPS: usize = 12;

/// A path as given, cleaned: roles known (else `step`), files trimmed and
/// relative ("./a.py" → "a.py"), lines from 1, labels short. Steps without a
/// file or line are dropped. Pitfall #1: labels are cut by characters.
fn clean_path(raw: Option<&serde_json::Value>) -> Vec<PathStep> {
    // Some models send a nested list as a JSON string.
    let parsed = raw.and_then(|v| v.as_str()).and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
    let Some(items) = parsed.as_ref().or(raw).and_then(|v| v.as_array()) else { return Vec::new() };
    items
        .iter()
        .filter_map(|it| {
            let file = it.get("file").and_then(|f| f.as_str())?.trim();
            let file = file.strip_prefix("./").unwrap_or(file).trim();
            let line = it.get("line").and_then(|l| l.as_u64().or_else(|| l.as_str()?.trim().parse().ok()))?;
            if file.is_empty() || line == 0 || file.chars().count() > 300 {
                return None;
            }
            let role = it.get("role").and_then(|r| r.as_str()).map(|r| r.trim().to_ascii_lowercase()).unwrap_or_default();
            let role = if matches!(role.as_str(), "source" | "sink") { role } else { "step".to_string() };
            let label = it.get("label").and_then(|l| l.as_str()).map(|l| l.trim().chars().take(80).collect::<String>()).filter(|l| !l.is_empty());
            Some(PathStep { role, file: file.to_string(), line: line.min(u32::MAX as u64) as u32, label })
        })
        .take(MAX_PATH_STEPS)
        .collect()
}

/// The shortest quote that can prove anything: a few characters match by chance.
pub const MIN_QUOTE_CHARS: usize = 8;

pub(crate) fn now_rfc3339() -> String {
    // chrono not necessarily available; use std time + manual formatting.
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Minimal RFC 3339 in UTC: YYYY-MM-DDTHH:MM:SSZ
    let (y, mo, d, h, mi, s) = epoch_to_parts(secs);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

fn epoch_to_parts(secs: u64) -> (u64, u64, u64, u64, u64, u64) {
    let s = secs % 60;
    let mi = (secs / 60) % 60;
    let h = (secs / 3600) % 24;
    let days = secs / 86400;
    // Gregorian calendar from day 0 = 1970-01-01
    let (y, mo, d) = days_to_ymd(days);
    (y, mo, d, h, mi, s)
}

fn days_to_ymd(mut days: u64) -> (u64, u64, u64) {
    let mut year = 1970u64;
    loop {
        let leap = is_leap(year);
        let dy = if leap { 366 } else { 365 };
        if days < dy { break; }
        days -= dy;
        year += 1;
    }
    let months = [31u64, if is_leap(year) { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut month = 1u64;
    for dm in months {
        if days < dm { break; }
        days -= dm;
        month += 1;
    }
    (year, month, days + 1)
}

fn is_leap(y: u64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

pub(crate) fn short_id(ts: &str, title: &str) -> String {
    // FNV-1a 32-bit over ts+title → 8 hex chars
    let mut hash: u32 = 2166136261;
    for b in ts.bytes().chain(title.bytes()) {
        hash ^= b as u32;
        hash = hash.wrapping_mul(16777619);
    }
    format!("{hash:08x}")
}

/// A title that reports a check finding nothing ("No SQL injection found",
/// "Not vulnerable to XSS", "Pentest summary"). A real gap named with "no"
/// ("No rate limiting on /login") is not one.
fn is_negative_result(title: &str) -> bool {
    let t = title.trim().to_lowercase();
    const SAYS_NOTHING: &[&str] = &["not vulnerable", "not exploitable", "no vulnerabilit", "no issues", "nothing found", "no findings", "no finding "];
    let found_nothing = t.starts_with("no ") && [" found", " detected", " identified", " observed", " present"].iter().any(|w| t.contains(w) || t.ends_with(w.trim()));
    let summary = ["pentest summary", "assessment summary", "test summary", "summary of the"].iter().any(|w| t.contains(w));
    SAYS_NOTHING.iter().any(|w| t.contains(w)) || found_nothing || summary
}

/// An info note saying a defence held ("claim tampering rejected: RS256
/// enforced", "no claim-trust weakness"): a test case that came out clean.
/// Only for info: a real finding may say what held beside what didn't.
fn says_it_held(title: &str) -> bool {
    let t = format!(" {} ", title.trim().to_lowercase());
    const HELD: &[&str] = &[" is rejected", " are rejected", " rejected:", " rejected (", " is enforced", " are enforced",
        " correctly rejects", " properly validated", " is not accepted", " not affected", " held up", " resists "];
    HELD.iter().any(|w| t.contains(w)) || (t.contains(" no ") && t.contains("weakness"))
}

/// The file every finding lives in. Only `FindingsWrite` may write it.
pub const FINDINGS_FILE: &str = "findings.jsonl";

/// Files an agent writes about its own work: notes, evidence, logs, reports.
const OWN_WORK_EXT: &[&str] = &["md", "txt", "log", "har", "png", "jpg", "jpeg", "json", "jsonl", "csv", "pdf"];
/// Words that report a step done rather than something found.
const OWN_WORK_WORDS: &[&str] = &[
    "written", "wrote", "saved", "created", "recorded", "generated", "updated", "completed", "captured",
    "exported", "stored", "logged", "verified",
];

/// A low or info "finding" that only reports the agent's own work: its target
/// is a notes or evidence file in the workdir, and its title says it was
/// written, saved, captured… ("page-notes.md written and verified"). Facts
/// about a workspace file under review ("Debug logging enabled in config.json")
/// still pass.
fn is_own_work(severity: &str, title: &str, target: Option<&str>, workdir: &std::path::Path) -> bool {
    if !matches!(severity, "info" | "low") {
        return false;
    }
    let Some(target) = target.map(str::trim).filter(|t| !t.is_empty() && !t.contains("://")) else {
        return false;
    };
    let path = std::path::Path::new(target);
    let ext = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
    if !ext.is_some_and(|e| OWN_WORK_EXT.contains(&e.as_str())) {
        return false;
    }
    let full = if path.is_absolute() { path.to_path_buf() } else { workdir.join(path) };
    let inside = match (full.canonicalize(), workdir.canonicalize()) {
        (Ok(f), Ok(w)) => f.starts_with(w),
        _ => false,
    };
    if !inside {
        return false;
    }
    let title = title.to_lowercase();
    title
        .split(|c: char| !c.is_alphanumeric())
        .any(|w| OWN_WORK_WORDS.contains(&w))
}

/// Severities that may only be recorded with proof.
pub fn requires_proof(severity: &str) -> bool {
    matches!(severity.trim().to_ascii_lowercase().as_str(), "critical" | "high" | "medium")
}

fn filled(s: Option<&str>) -> bool {
    s.is_some_and(|s| !s.trim().is_empty())
}

/// Whether a stored finding line carries the proof its severity needs.
/// A medium+ line without it did not come through `FindingsWrite`.
pub fn has_required_proof(v: &serde_json::Value) -> bool {
    let severity = v.get("severity").and_then(|s| s.as_str()).unwrap_or("");
    !requires_proof(severity)
        || filled(v.get("poc").and_then(|s| s.as_str()))
        || filled(v.get("evidence").and_then(|s| s.as_str()))
}

/// Every proven finding, and how many lines were set aside for lacking proof.
pub(crate) fn read_all() -> (Vec<Finding>, usize) {
    read_all_at(&findings_path())
}

/// [`read_all`] from a given findings file (a step's prompt, before any tool runs).
pub(crate) fn read_all_at(path: &std::path::Path) -> (Vec<Finding>, usize) {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return (vec![], 0),
    };
    let mut set_aside = 0;
    let findings = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| {
            let ok = has_required_proof(v);
            if !ok {
                set_aside += 1;
            }
            ok
        })
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect();
    (findings, set_aside)
}

// ── FindingsWrite ─────────────────────────────────────────────────────────────

pub struct FindingsWrite {
    run: Option<String>,
    /// A code review: findings of medium and above must give their `path`.
    need_path: bool,
    /// What the run observed: a finding's quote must be in it.
    proof: Option<std::sync::Arc<crate::proof::RunProof>>,
    /// Low and above need a CVSS vector; the severity comes from its score.
    need_cvss: bool,
    /// Earlier runs of the same engagement (the session's): their findings count
    /// as already recorded.
    related: Vec<String>,
}

impl FindingsWrite {
    pub fn new() -> Self { Self { run: None, need_path: false, proof: None, need_cvss: false, related: Vec::new() } }
    /// Findings this tool records name `run`.
    pub fn for_run(run: Option<String>) -> Self { Self { run, need_path: false, proof: None, need_cvss: false, related: Vec::new() } }
    /// The engagement's earlier runs: an issue one of them recorded isn't recorded again.
    pub fn with_related_runs(mut self, runs: Vec<String>) -> Self {
        self.related = runs;
        self
    }
    /// Whether a recorded finding belongs to this engagement: this run or a
    /// related one. With no run at all (a folder of its own), every finding.
    fn same_engagement(&self, f: &Finding) -> bool {
        match (&self.run, &f.run) {
            (None, _) => true,
            (Some(mine), Some(theirs)) => mine == theirs || self.related.contains(theirs),
            (Some(_), None) => false,
        }
    }
    /// Require a CVSS 3.1 vector on every finding above info.
    pub fn requiring_cvss(mut self, need: bool) -> Self {
        self.need_cvss = need;
        self
    }
    /// In a code review, a finding of medium or above is refused without its
    /// `path` (the owner's triage shows it as code, source to sink). Asking in
    /// the prompt alone wasn't enough: live runs left the field out.
    pub fn requiring_path(mut self, need: bool) -> Self {
        self.need_path = need;
        self
    }
    /// Check each finding's quote against what the run observed.
    pub fn with_proof(mut self, proof: Option<std::sync::Arc<crate::proof::RunProof>>) -> Self {
        self.proof = proof;
        self
    }
}
impl Default for FindingsWrite {
    fn default() -> Self { Self::new() }
}

#[derive(Debug, Deserialize)]
struct WriteArgs {
    severity: String,
    category: String,
    title: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    poc: Option<String>,
    #[serde(default)]
    evidence: Option<String>,
    #[serde(default)]
    business_impact: Option<String>,
    #[serde(default)]
    remediation: Option<String>,
    #[serde(default)]
    agent: Option<String>,
    /// A number, or text like "#7" / "request 7".
    #[serde(default)]
    proof_request: Option<serde_json::Value>,
    #[serde(default)]
    proof_quote: Option<String>,
    /// `[{"role": "source", "file": "app.py", "line": 320, "label": "raw"}, …]`.
    #[serde(default)]
    path: Option<serde_json::Value>,
    /// `CVSS:3.1/AV:…/AC:…/PR:…/UI:…/S:…/C:…/I:…/A:…`.
    #[serde(default)]
    cvss: Option<String>,
}

/// A request number from a number or from text such as "#7" or "request 7".
fn request_number(v: &serde_json::Value) -> Option<u64> {
    v.as_u64().or_else(|| {
        let digits: String = v.as_str()?.chars().filter(|c| c.is_ascii_digit()).collect();
        digits.parse().ok()
    })
}

/// Append one record to a JSON-lines file as a SINGLE write.
///
/// Parallel agents append to the same file. In append mode each `write` lands
/// whole at the end of the file, but only if the record and its newline go in
/// one call: `writeln!` on a `File` issues two, so two writers could interleave
/// (`{A}{B}\n\n`) and the reader would drop both records.
pub(crate) fn append_line(path: &std::path::Path, line: &str) -> std::io::Result<()> {
    let mut record = String::with_capacity(line.len() + 1);
    record.push_str(line);
    record.push('\n');
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(record.as_bytes())
}

#[async_trait::async_trait]
impl Tool for FindingsWrite {
    fn name(&self) -> &'static str { "FindingsWrite" }

    fn tags(&self) -> &'static [&'static str] { &["security"] }

    fn description(&self) -> &'static str {
        "Append a structured security finding to `agent-output/findings.jsonl`. \
         Every agent in a security run should use this to record issues it discovers — \
         it is the shared log that the reporter and other agents read. The file is \
         append-only and survives process restarts.\n\
         \n\
         **A finding is a fact about the target**, never about your own work: files \
         you wrote, notes, evidence you saved or steps you finished are not findings; \
         say those in your reply.\n\
         \n\
         **PROOF IS REQUIRED.** Only record findings you have directly confirmed through \
         testing. Do NOT report a vulnerability based on code review alone unless you \
         have run the actual exploit or probe and seen the result. Every finding except \
         `info` needs `proof_quote`: 8+ characters copied EXACTLY from something a tool \
         returned in this run (a command's output, a captured response, a file you read, \
         a recon result). The tool looks for it there and refuses the finding when it \
         isn't: a version banner you didn't see, an error you expect, text from your own \
         notes or an `echo` is not proof. Can't quote it? It isn't proven: test it, or \
         record it as `info` (a lead). For medium/high/critical \
         severity you MUST also supply at least one of:\n\
         - `poc`: the exact payload, request, or command sequence that reproduces the \
           issue (e.g. `curl -s 'https://target/api?id=1 OR 1=1--'`).\n\
         - `evidence`: the actual tool output, response body, or observed behaviour \
           that proves the issue (e.g. the SQL error or the leaked data).\n\
         Without one of these the tool will reject the finding.\n\
         \n\
         Fields:\n\
         `severity`: one of \"critical\", \"high\", \"medium\", \"low\", \"info\".\n\
         `category`: a short tag like \"sqli\", \"xss\", \"rce\", \"lfi\", \"ssrf\", \
         \"misconfig\", \"credential\", \"business-logic\", \"info-disclosure\".\n\
         `title`: one-line summary.\n\
         `target`: the URL, host, or file (optional but recommended).\n\
         `description`: detailed explanation of the finding (optional).\n\
         `poc`: proof-of-concept payload/request/command (required for medium+).\n\
         `evidence`: observed output or response proving the issue (required for medium+ \
         when no `poc` is given; strongly recommended alongside `poc`).\n\
         `business_impact`: how this affects the business or its customers — e.g. \
         \"an attacker can read all user passwords\" (recommended for high/critical).\n\
         `remediation`: suggested fix (optional).\n\
         `agent`: label of the worker writing this, e.g. \"sql-tester\" (optional).\n\
         `proof_quote` (required except for info): text copied exactly from a tool's output \
         in this run that shows the issue (the SQL error, the leaked value, the banner).\n\
         `proof_request`: when the quote is in a recorded request's response (the browser's, \
         or a sandbox command's: ShellExec lists those as `requests`), that request's number \
         in the run's traffic list.\n\
         `path` (code findings): how it flows, as you read it in the files: \
         [{\"role\": \"source\"|\"step\"|\"sink\", \"file\": \"app.py\", \"line\": 320, \"label\": \"raw\"}]."
    }

    /// Every field the tool reads. Without this the engine derives the schema
    /// from `args_hint`'s one example, closed to any other key: `proof_quote`,
    /// `proof_request` and `path` were then unsendable under constrained
    /// decoding (found live: a code review's paths never arrived).
    fn parameters(&self) -> serde_json::Value {
        let text = |d: &str| serde_json::json!({ "type": "string", "description": d });
        serde_json::json!({
            "type": "object",
            "properties": {
                "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                "cvss": text("the CVSS 3.1 base vector, e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H; needed for anything above info"),
                "category": text("a short tag: sqli, xss, rce, misconfig, credential, bug, performance…"),
                "title": text("one-line summary"),
                "target": text("the URL, host, or file:line"),
                "description": text("what it is and why it matters"),
                "poc": text("the exact payload, request, command or code path that reproduces it"),
                "evidence": text("observed output or code proving it"),
                "business_impact": text("how it affects the business or its users"),
                "remediation": text("the fix"),
                "agent": text("label of the worker writing it"),
                "proof_quote": text("8+ characters copied exactly from a tool's output in this run"),
                "proof_request": { "type": ["integer", "string"], "description": "the captured request's number whose response holds the quote" },
                "path": {
                    "type": "array",
                    "description": "code findings: source → steps → sink, each where you read it",
                    "items": {
                        "type": "object",
                        "properties": {
                            "role": { "type": "string", "enum": ["source", "step", "sink"] },
                            "file": { "type": "string" },
                            "line": { "type": "integer" },
                            "label": { "type": "string" }
                        },
                        "required": ["role", "file", "line"]
                    }
                }
            },
            "required": ["severity", "category", "title"]
        })
    }

    fn args_hint(&self) -> &'static str {
        r#"{"severity": "high", "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "category": "sqli", "title": "SQL injection in /api/users", "target": "https://target.example.com/api/users?id=1", "description": "The id parameter is passed directly to the SQL query without sanitisation.", "poc": "curl -s 'https://target.example.com/api/users?id=1%27+OR+1=1--' -H 'Authorization: Bearer ...' | jq .", "evidence": "HTTP 200 with all 4,312 user rows returned in JSON", "business_impact": "Any unauthenticated attacker can read the full user database including email addresses and password hashes.", "remediation": "Use parameterised queries or a prepared statement ORM layer", "agent": "sql-tester"}"#
    }

    /// Records a finding in the workdir; touches nothing else.
    fn needs_approval(&self, _args: &serde_json::Value) -> bool {
        false
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: WriteArgs = match serde_json::from_value(normalized_args(args)) {
            Ok(a) => a,
            Err(e) => return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({ "error": format!("bad args: {e}") }),
            },
        };

        let valid_severities = ["critical", "high", "medium", "low", "info"];
        let mut severity = parsed.severity.to_lowercase();
        if !valid_severities.contains(&severity.as_str()) {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("severity must be one of: {:?}; got {:?}", valid_severities, severity)
                }),
            };
        }
        let early = |error: String| ToolResult { name: "FindingsWrite".to_string(), ok: false, data: serde_json::json!({ "error": error }) };
        // A check that found nothing is coverage, not a finding.
        if is_negative_result(&parsed.title) || (severity == "info" && says_it_held(&parsed.title)) {
            return early(
                "Not recorded: this says a check found nothing. That is coverage, not a finding: mark the test \
                 case with Coverage (result `clean`, with a note of what you tried)."
                    .into(),
            );
        }
        // The severity comes from the CVSS vector when there is one.
        let mut cvss = None;
        match parsed.cvss.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
            Some(v) => match crate::cvss::score(v) {
                Ok(scored) => {
                    severity = scored.severity.to_string();
                    cvss = Some(scored);
                }
                Err(e) => return early(format!("Not recorded: the CVSS vector is wrong ({e}).")),
            },
            None if self.need_cvss && severity != "info" => {
                return early(
                    "Not recorded: a finding above info needs `cvss`, its CVSS 3.1 base vector as text (not a score) \
                     (e.g. CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N for another user's data read \
                     by a signed-in user). The severity is set from its score."
                        .into(),
                )
            }
            None => {}
        }

        let blank_to_none = |s: Option<String>| s.filter(|s| !s.trim().is_empty());
        let mut parsed = parsed;
        parsed.poc = blank_to_none(parsed.poc);
        parsed.evidence = blank_to_none(parsed.evidence);

        if requires_proof(&severity) && parsed.poc.is_none() && parsed.evidence.is_none() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": "A finding of medium severity or higher requires proof. \
                              Supply `poc` (the exact payload, request, or command that \
                              reproduces the issue) and/or `evidence` (the actual tool \
                              output or response you observed). Do not report a \
                              finding you have not directly confirmed through testing."
                }),
            };
        }

        let proof_request = parsed.proof_request.as_ref().and_then(request_number);
        let proof_quote = blank_to_none(parsed.proof_quote.take()).map(|q| q.trim().to_string());
        if parsed.proof_request.as_ref().is_some_and(|v| !v.is_null()) && proof_request.is_none() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({ "error": "`proof_request` is the request's number in the run's traffic list, e.g. 7" }),
            };
        }
        let refuse = |error: String| ToolResult { name: "FindingsWrite".to_string(), ok: false, data: serde_json::json!({ "error": error }) };
        if self.need_path && requires_proof(&severity) && clean_path(parsed.path.as_ref()).is_empty() {
            return refuse(
                "Not recorded: in a code review, findings of medium and above need `path`: where outside data \
                 comes in (\"source\"), each function it passes (\"step\"), and where it does harm (\"sink\"), \
                 each with the `file` and `line` you read it at and a short `label`. An issue that doesn't flow \
                 needs one step: [{\"role\": \"sink\", \"file\": \"app.py\", \"line\": 15, \"label\": \"pickle.loads\"}]."
                    .into(),
            );
        }
        if proof_request.is_some() && proof_quote.is_none() {
            return refuse("give `proof_quote` with `proof_request`: text copied exactly from that request's response".into());
        }
        // Every finding but info needs a quote of what the run observed.
        if severity != "info" {
            match &proof_quote {
                None => {
                    return refuse(
                        "Not recorded: every finding except info needs `proof_quote`, text copied exactly from \
                         something a tool returned in this run (command output, a captured response, a file you \
                         read) that shows the issue. If you haven't seen it, it isn't proven: test it first, or \
                         record it as info (a lead to check)."
                            .into(),
                    )
                }
                Some(q) if q.chars().count() < MIN_QUOTE_CHARS => {
                    return refuse(format!("`proof_quote` must be at least {MIN_QUOTE_CHARS} characters copied exactly from a tool's output"));
                }
                _ => {}
            }
        }
        let mut proof_request = proof_request;
        let mut proof_source = None;
        if let (Some(proof), Some(q)) = (&self.proof, &proof_quote) {
            let at = proof.locate(q, proof_request);
            if !at.verified && severity != "info" {
                return refuse(format!(
                    "Not recorded: {}. Copy the exact text from the output that shows the issue, or, if you \
                     haven't seen it happen, it isn't proven: test it first, or record it as info (a lead).",
                    at.reason
                ));
            }
            if at.verified {
                proof_request = at.request;
                proof_source = Some(at.reason);
            } else {
                proof_request = None;
            }
        }

        let path = findings_path();
        // The project, not the output folder the findings file is in.
        let workdir = path.parent().and_then(std::path::Path::parent).map(std::path::Path::to_path_buf).unwrap_or_default();
        if is_own_work(&severity, &parsed.title, parsed.target.as_deref(), &workdir) {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": "Not recorded: this reports your own work (a file you wrote or saved), \
                              not something about the target. Findings are facts about the target; \
                              mention your notes and evidence files in your reply or the report."
                }),
            };
        }

        // The same issue again, in this run or an earlier one (a resumed goal, a
        // report step re-recording with a new title): the first record stands,
        // so the findings, chains and counts don't double. Not a failure.
        if let Some(first) = read_all().0.iter().find(|f| self.same_engagement(f) && repeats(f, &severity, &parsed.category, &parsed.title, parsed.target.as_deref())) {
            if set_aside_by_person(&project_of(&findings_path())).get(&first.id).is_some_and(|s| s == "false_positive") {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: true,
                    data: serde_json::json!({
                        "id": first.id,
                        "recorded": false,
                        "note": format!(
                            "A person marked this issue a false positive ({}: \u{201c}{}\u{201d}). It isn't recorded again; \
                             don't report it unless you have new proof that it's real, and then say why in your reply.",
                            first.id, first.title
                        ),
                    }),
                };
            }
            let when = if first.run.is_some() && first.run == self.run { "earlier in this run" } else { "by an earlier run" };
            return ToolResult {
                name: self.name().to_string(),
                ok: true,
                data: serde_json::json!({
                    "id": first.id,
                    "recorded": false,
                    "note": format!(
                        "Already recorded {when} as {} ({}): \u{201c}{}\u{201d}. It's the same issue, so it isn't recorded again. \
                         Use that id, and spend the step on something not covered yet; FindingsRead lists what is.",
                        first.id, first.severity, first.title
                    ),
                }),
            };
        }

        // Found before by another session: recorded again for this one (its
        // retest and its report), saying which it repeats.
        let earlier = read_all().0.into_iter().find(|f| {
            !self.same_engagement(f) && repeats(f, &severity, &parsed.category, &parsed.title, parsed.target.as_deref())
        });
        let ts = now_rfc3339();
        let id = short_id(&ts, &parsed.title);
        let finding = Finding {
            id: id.clone(),
            ts,
            severity,
            category: parsed.category,
            title: parsed.title,
            target: parsed.target,
            description: parsed.description,
            poc: parsed.poc,
            evidence: parsed.evidence,
            business_impact: parsed.business_impact,
            remediation: parsed.remediation,
            agent: parsed.agent,
            run: self.run.clone(),
            proof_request,
            proof_quote,
            proof_source,
            path: clean_path(parsed.path.as_ref()),
            cvss: cvss.as_ref().map(|c| c.vector.clone()),
            cvss_score: cvss.as_ref().map(|c| c.score),
            seen_before: earlier.as_ref().map(|f| f.id.clone()),
        };

        let line = match serde_json::to_string(&finding) {
            Ok(l) => l,
            Err(e) => return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({ "error": format!("serialize: {e}") }),
            },
        };

        let result = append_line(&path, &line);

        match result {
            Ok(()) => {
                let mut data = serde_json::json!({ "id": id, "path": path.display().to_string() });
                if let Some(f) = &earlier {
                    data["seen_before"] = serde_json::json!(f.id);
                    data["note"] = serde_json::json!(format!(
                        "Recorded. Another session of this project found it before as {} (\u{201c}{}\u{201d}): \
                         say in your report that it was already known and is still present.",
                        f.id, f.title
                    ));
                }
                // Checked only here, when a finding is recorded: the program's
                // public reports never become work of their own.
                let dups = known_reports();
                let close = crate::programs::likely_duplicates(&finding.title, finding.target.as_deref(), &dups);
                if !close.is_empty() {
                    data["possible_duplicates"] = serde_json::json!(close.iter().map(|d| serde_json::json!({
                        "title": d.title, "url": d.url, "disclosed": d.disclosed, "asset": d.asset,
                    })).collect::<Vec<_>>());
                    data["note"] = serde_json::json!(
                        "Recorded. It may duplicate a report this program already made public. Programs close duplicates: \
                         keep it only if yours differs (another endpoint or parameter, a bypass of the fix, or a bigger impact), \
                         and say how in the finding. Don't research the public report; carry on with your step."
                    );
                }
                ToolResult { name: self.name().to_string(), ok: true, data }
            }
            Err(e) => ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({ "error": format!("write {}: {e}", path.display()) }),
            },
        }
    }
}

// ── FindingsRead ──────────────────────────────────────────────────────────────

pub struct FindingsRead;

impl FindingsRead {
    pub fn new() -> Self { Self }
}
impl Default for FindingsRead {
    fn default() -> Self { Self::new() }
}

#[derive(Debug, Deserialize, Default)]
struct ReadArgs {
    /// Filter to this severity (exact match, case-insensitive). Omit for all.
    #[serde(default)]
    severity: Option<String>,
    /// Filter to this category (substring match, case-insensitive). Omit for all.
    #[serde(default)]
    category: Option<String>,
    /// Filter to findings whose title or description contains this string
    /// (case-insensitive). Omit for all.
    #[serde(default)]
    search: Option<String>,
    /// Return at most this many findings (newest last). Default: all.
    #[serde(default)]
    limit: Option<usize>,
    /// Count only — return just the total count, not the full records.
    #[serde(default)]
    count_only: bool,
}

#[async_trait::async_trait]
impl Tool for FindingsRead {
    fn name(&self) -> &'static str { "FindingsRead" }

    fn tags(&self) -> &'static [&'static str] { &["security"] }

    fn description(&self) -> &'static str {
        "Read security findings from `agent-output/findings.jsonl`. Use this to \
         summarise, filter, or report on what agents have discovered. All fields are \
         optional — omitting them returns every finding. \
         `severity`: filter to exactly this severity (\"critical\", \"high\", etc.). \
         `category`: filter to findings whose category contains this string. \
         `search`: filter to findings whose title or description contains this string. \
         `limit`: return at most this many (newest last). \
         `count_only`: if true, return just the count instead of the full records."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"severity": "high", "category": "sqli", "search": "injection", "limit": 50, "count_only": false}"#
    }

    /// Reads the findings file.
    fn needs_approval(&self, _args: &serde_json::Value) -> bool {
        false
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: ReadArgs = serde_json::from_value(args).unwrap_or_default();
        let path = findings_path();
        let (mut findings, set_aside) = read_all_at(&path);
        // What a person marked a duplicate or a false positive isn't reported.
        let aside = set_aside_by_person(&project_of(&path));
        let before = findings.len();
        findings.retain(|f| !aside.contains_key(&f.id));
        let by_person = before - findings.len();

        if let Some(sev) = &parsed.severity {
            let sev = sev.to_lowercase();
            findings.retain(|f| f.severity == sev);
        }
        if let Some(cat) = &parsed.category {
            let cat = cat.to_lowercase();
            findings.retain(|f| f.category.to_lowercase().contains(&cat));
        }
        if let Some(q) = &parsed.search {
            let q = q.to_lowercase();
            findings.retain(|f| {
                f.title.to_lowercase().contains(&q)
                    || f.description.as_deref().unwrap_or("").to_lowercase().contains(&q)
            });
        }
        if let Some(lim) = parsed.limit {
            if findings.len() > lim {
                findings = findings[findings.len() - lim..].to_vec();
            }
        }

        if parsed.count_only {
            return ToolResult {
                name: self.name().to_string(),
                ok: true,
                data: serde_json::json!({ "count": findings.len() }),
            };
        }

        let summary = {
            let mut counts = std::collections::BTreeMap::<&str, usize>::new();
            for f in &findings {
                *counts.entry(f.severity.as_str()).or_default() += 1;
            }
            counts
        };

        let mut data = serde_json::json!({
            "total": findings.len(),
            "severity_counts": summary,
            "findings": findings,
        });
        if by_person > 0 {
            data["set_aside_by_person"] = serde_json::json!(by_person);
            data["person_note"] = serde_json::json!(
                "A person marked these duplicates or false positives in the app; they're left out. \
                 Report each issue once, from the findings listed here."
            );
        }
        if set_aside > 0 {
            data["set_aside_without_proof"] = serde_json::json!(set_aside);
            data["note"] = serde_json::json!(
                "Lines of medium severity or higher without a poc or evidence were left out. \
                 They are not confirmed findings and must not be reported."
            );
        }
        ToolResult { name: self.name().to_string(), ok: true, data }
    }
}

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(severity: &str, category: &str, title: &str, target: &str) -> Finding {
        serde_json::from_value(serde_json::json!({
            "id": "x", "ts": "t", "severity": severity, "category": category, "title": title, "target": target,
        }))
        .unwrap()
    }

    #[test]
    fn the_same_issue_is_recorded_once_across_runs() {
        let b = "http://host.docker.internal:3000";
        let same = [
            (rec("critical", "sqli", "Authentication bypass via SQL injection in login email field", &format!("{b}/rest/user/login")),
             ("critical", "sqli", "SQL injection in login endpoint bypasses authentication (returns admin JWT)", format!("{b}/rest/user/login"))),
            (rec("high", "sqli", "SQL injection in product search (q) — UNION reads arbitrary tables", &format!("{b}/rest/products/search?q=")),
             ("high", "sqli", "UNION SQL injection in /rest/products/search dumps the entire Users table", format!("{b}/rest/products/search"))),
            (rec("critical", "credential", "Admin account uses default credentials admin@juice-sh.op / admin123", &format!("{b}/rest/user/login")),
             ("critical", "auth", "Seeded admin account logs in with default password admin123, granting admin", format!("{b}/rest/user/login"))),
            (rec("critical", "credential", "Admin account uses default credentials admin@juice-sh.op / admin123", &format!("{b}/rest/user/login")),
             ("info", "auth", "Seeded admin account logs in with documented default password admin123", format!("{b}/rest/user/login"))),
            (rec("medium", "access-control", "IDOR on /rest/basket/{id} exposes other users' baskets", &format!("{b}/rest/basket/1")),
             ("medium", "access-control", "BOLA on /rest/basket/{id}: any authenticated user reads other users' baskets", format!("{b}/rest/basket/2"))),
            (rec("medium", "access-control", "Missing function-level access control: /api/Users readable by a plain customer", &format!("{b}/api/Users")),
             ("medium", "access-control", "/api/Users readable by a low-privileged customer token (missing role check)", format!("{b}/api/Users"))),
            (rec("critical", "auth", "JWT accepted with alg \"none\" and empty signature — full token forgery", &format!("{b}/api/Users")),
             ("critical", "auth", "JWT accepted with alg=none — signature is not verified", format!("{b}/api/Users"))),
        ];
        for (old, (sev, cat, title, target)) in &same {
            assert!(repeats(old, sev, cat, title, Some(target)), "should repeat: {} / {title}", old.title);
        }
        let login_sqli = rec("critical", "sqli", "Authentication bypass via SQL injection in login email field", &format!("{b}/rest/user/login"));
        let users_list = rec("medium", "access-control", "Missing function-level access control: /api/Users readable by a plain customer", &format!("{b}/api/Users"));
        let lead = rec("info", "sqli", "Unauthenticated SQLi candidates: /rest/user/login email and /rest/products/search q", &format!("{b}/rest/user/login"));
        let different = [
            (&login_sqli, ("critical", "credential", "Admin account uses default credentials admin@juice-sh.op / admin123", format!("{b}/rest/user/login"))),
            (&login_sqli, ("medium", "info-disclosure", "JWT payload discloses the user's unsalted MD5 password hash", format!("{b}/rest/user/login"))),
            (&users_list, ("critical", "auth", "JWT accepted with alg=none — signature is not verified", format!("{b}/api/Users"))),
            (&users_list, ("medium", "access-control", "IDOR: any authenticated user can read any user record via /api/Users/:id", format!("{b}/api/Users/2"))),
            (&lead, ("critical", "sqli", "Authentication bypass via SQL injection in login email field", format!("{b}/rest/user/login"))),
            (&rec("info", "auth", "Auth is JWT bearer, not a session cookie; login returns 401 plain text", &format!("{b}/rest/user/login")),
             ("info", "auth", "JWT claim tampering rejected: RS256 signature enforced, no alg confusion", format!("{b}/rest/user/login"))),
        ];
        for (old, (sev, cat, title, target)) in &different {
            assert!(!repeats(old, sev, cat, title, Some(target)), "should stay apart: {} / {title}", old.title);
        }
    }

    #[test]
    fn a_defence_that_held_is_coverage_not_a_finding() {
        for t in ["JWT claim tampering rejected: RS256 signature enforced, no alg confusion",
                  "JWT claim tampering (role escalation) is rejected — RS256 signature enforced, no claim-trust weakness"] {
            assert!(says_it_held(t), "{t}");
        }
        for t in ["Admin application-configuration exposed without authentication", "Tech profile: Angular SPA on Express"] {
            assert!(!says_it_held(t), "{t}");
        }
        let b = "http://host.docker.internal:3000";
        assert_eq!(endpoint(Some(&format!("{b}/rest/user/login, /api/Users"))), endpoint(Some(&format!("{b}/rest/user/login"))));
    }

    #[test]
    fn a_finding_is_read_the_way_models_send_it() {
        let v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N";
        for args in [
            serde_json::json!({"severity": "high", "cvss_vector": v}),
            serde_json::json!({"severity": "high", "cvssVector": v}),
            serde_json::json!({"severity": "high", "cvss": {"vector": v, "score": 9.1}}),
            serde_json::json!({"cvss": v}),
        ] {
            let n = normalized_args(args.clone());
            assert_eq!(n["cvss"], v, "{args}");
            assert!(n["severity"].is_string(), "{args}");
        }
        let score_only = normalized_args(serde_json::json!({"severity": "high", "cvss": 9.1}));
        assert!(score_only.get("cvss").is_none(), "a score alone is still asked for as a vector");
        let objects = normalized_args(serde_json::json!({"severity": "info", "evidence": {"status": 200}, "poc": ["curl a", "curl b"]}));
        assert!(objects["evidence"].as_str().unwrap().contains("200") && objects["poc"].is_string());
    }

    #[test]
    fn a_step_is_told_what_is_already_recorded() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("findings.jsonl");
        assert!(recorded_summary(&path, &[]).is_none());
        let lines = [
            serde_json::json!({"id":"a1","ts":"t","severity":"info","category":"recon","title":"Tech profile","target":"http://h/","run":"r1"}),
            serde_json::json!({"id":"b2","ts":"t","severity":"high","category":"sqli","title":"SQL injection in search","target":"http://h/rest/products/search?q=","evidence":"SQLITE_ERROR near","run":"r1"}),
            serde_json::json!({"id":"c3","ts":"t","severity":"critical","category":"sqli","title":"Login bypass","target":"http://h/rest/user/login","evidence":"authentication token","run":"r2"}),
            serde_json::json!({"id":"d4","ts":"t","severity":"high","category":"xss","title":"Another session's XSS","target":"http://h/search","evidence":"<script>","run":"other"}),
        ];
        std::fs::write(&path, lines.iter().map(|l| l.to_string() + "\n").collect::<String>()).unwrap();
        let s = recorded_summary(&path, &["r2".into(), "r1".into()]).unwrap();
        let (crit, high) = (s.find("Login bypass").unwrap(), s.find("SQL injection in search").unwrap());
        assert!(crit < high, "worst first: {s}");
        assert!(s.contains("/rest/products/search (b2)") && s.contains("1 info notes"), "{s}");
        assert!(!s.contains("Another session"), "another session's findings are its own: {s}");
        assert!(recorded_summary(&path, &[]).unwrap().contains("Another session"), "no runs: the whole folder");
        // A person's duplicate or false positive is left out.
        let meta = d.path().join(cn_core::identity::identity().project_dir);
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("finding-status.json"), r#"{"b2":{"status":"duplicate","at":1},"c3":{"status":"confirmed","at":1}}"#).unwrap();
        let out = d.path().join("agent-output");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::copy(&path, out.join("findings.jsonl")).unwrap();
        let s = recorded_summary(&out.join("findings.jsonl"), &[]).unwrap();
        assert!(!s.contains("SQL injection in search") && s.contains("Login bypass"), "{s}");
    }

    /// Parallel agents share one findings file: every record must land whole.
    #[tokio::test]
    async fn severity_comes_from_the_cvss_vector_and_nothing_found_is_not_a_finding() {
        let dir = tempfile::tempdir().unwrap();
        cn_core::tool_cwd::scoped(std::sync::Arc::new(dir.path().to_path_buf()), async {
            let w = FindingsWrite::new().requiring_cvss(true);
            let base = |sev: &str, title: &str| serde_json::json!({"severity": sev, "category": "idor", "title": title, "target": "https://x.test/api/orders/2", "evidence": "200 with another user's order", "proof_quote": "\"owner\":\"bob\",\"total\":129.99"});
            let r = w.run(base("high", "IDOR on /api/orders/{id}")).await;
            assert!(!r.ok && r.data["error"].as_str().unwrap().contains("cvss"), "{:?}", r.data);
            let mut a = base("critical", "IDOR on /api/orders/{id}");
            a["cvss"] = serde_json::json!("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N");
            let r = w.run(a).await;
            assert!(r.ok, "{:?}", r.data);
            let line = std::fs::read_to_string(crate::output::findings_in(dir.path())).unwrap();
            let v: serde_json::Value = serde_json::from_str(line.lines().last().unwrap()).unwrap();
            assert_eq!((v["severity"].as_str(), v["cvss_score"].as_f64()), (Some("medium"), Some(6.5)), "the score decides, not the claim");
            let mut bad = base("low", "Verbose error");
            bad["cvss"] = serde_json::json!("AV:N");
            assert!(!w.run(bad).await.ok);
            assert!(w.run(serde_json::json!({"severity": "info", "category": "note", "title": "Stack: nginx 1.25"})).await.ok, "info needs no vector");
            for title in ["No reflected XSS found", "Not vulnerable to SQL injection", "Pentest summary", "No issues"] {
                let r = w.run(serde_json::json!({"severity": "info", "category": "note", "title": title})).await;
                assert!(!r.ok && r.data["error"].as_str().unwrap().contains("Coverage"), "{title}");
            }
        }).await;
    }

    #[test]
    fn a_gap_named_with_no_is_still_a_finding() {
        for title in ["No rate limiting on /login", "No CSRF token on /transfer", "Missing HSTS header"] {
            assert!(!is_negative_result(title), "{title}");
        }
    }

    #[test]
    fn parallel_appends_never_interleave() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::output::findings_in(dir.path());
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for i in 0..200 {
                        let line = serde_json::json!({ "writer": t, "n": i, "pad": "x".repeat(600) }).to_string();
                        append_line(&path, &line).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1600);
        for line in lines {
            serde_json::from_str::<serde_json::Value>(line)
                .unwrap_or_else(|e| panic!("a record was torn ({e}): {}", &line[..line.len().min(80)]));
        }
    }

    #[test]
    fn id_is_deterministic() {
        let a = short_id("2026-11-15T12:00:00Z", "SQL injection");
        let b = short_id("2026-11-15T12:00:00Z", "SQL injection");
        assert_eq!(a, b);
    }

    #[test]
    fn id_varies_with_input() {
        let a = short_id("2026-11-15T12:00:00Z", "SQL injection");
        let b = short_id("2026-11-15T12:00:00Z", "XSS in search");
        assert_ne!(a, b);
    }

    #[test]
    fn rfc3339_format() {
        let ts = now_rfc3339();
        // minimal check: 20 chars, contains T and Z
        assert!(ts.len() >= 20, "ts={ts}");
        assert!(ts.contains('T'), "ts={ts}");
        assert!(ts.ends_with('Z'), "ts={ts}");
    }

    #[tokio::test]
    async fn proof_request_and_quote_go_together_and_name_the_run() {
        let dir = std::env::temp_dir().join(format!("cn_findings_proof_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let tool = FindingsWrite::for_run(Some("run-7".into()));
        let base = serde_json::json!({"severity": "high", "category": "sqli", "title": "SQLi in /search", "evidence": "SQL error"});
        let with = |extra: serde_json::Value| {
            let mut a = base.clone();
            a.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            a
        };
        cn_core::tool_cwd::scoped(std::sync::Arc::new(dir.clone()), async {
            let r = tool.run(with(serde_json::json!({"proof_request": 7}))).await;
            assert!(!r.ok, "a request without a quote");
            let r = tool.run(with(serde_json::json!({"proof_request": "#7", "proof_quote": "short"}))).await;
            assert!(!r.ok, "a quote too short to prove anything");
            let r = tool.run(with(serde_json::json!({"proof_request": "request #7", "proof_quote": "You have an error in your SQL syntax"}))).await;
            assert!(r.ok, "{:?}", r.data);
        })
        .await;
        let line = std::fs::read_to_string(crate::output::findings_in(&dir)).unwrap();
        let v: serde_json::Value = serde_json::from_str(line.lines().last().unwrap()).unwrap();
        assert_eq!((v["run"].as_str(), v["proof_request"].as_u64()), (Some("run-7"), Some(7)));
        assert_eq!(v["proof_quote"], "You have an error in your SQL syntax");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_finding_like_a_public_report_gets_a_note_and_is_still_recorded() {
        let dir = std::env::temp_dir().join(format!("cn_findings_dup_{}", std::process::id()));
        let meta = dir.join(cn_core::identity::identity().project_dir);
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join(crate::programs::DISCLOSED_FILE), serde_json::to_vec(&serde_json::json!([
            {"title": "Stored XSS in the profile bio", "url": "https://hackerone.com/reports/1", "disclosed": "2025-07-23"}
        ])).unwrap()).unwrap();
        let tool = FindingsWrite::for_run(None);
        cn_core::tool_cwd::scoped(std::sync::Arc::new(dir.clone()), async {
            let r = tool.run(serde_json::json!({"severity": "medium", "category": "xss", "title": "Stored cross-site scripting in profile bio",
                                               "evidence": "<script> ran", "proof_quote": "<script>alert(1)</script> ran"})).await;
            assert!(r.ok, "{:?}", r.data);
            assert_eq!(r.data["possible_duplicates"][0]["url"], "https://hackerone.com/reports/1");
            let r = tool.run(serde_json::json!({"severity": "high", "category": "sqli", "title": "SQL injection in /search", "evidence": "SQL error", "proof_quote": "error in your SQL syntax"})).await;
            assert!(r.ok && r.data.get("possible_duplicates").is_none(), "{:?}", r.data);
        })
        .await;
        assert_eq!(std::fs::read_to_string(crate::output::findings_in(&dir)).unwrap().lines().count(), 2, "both are recorded");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_path_is_cleaned_and_bounded() {
        let raw = serde_json::json!([
            {"role": "Source", "file": "./app.py", "line": 320, "label": "raw"},
            {"role": "whatever", "file": "lib/db.py", "line": "41"},
            {"role": "sink", "file": "app.py", "line": 0},
            {"role": "sink", "file": "", "line": 3},
            {"role": "sink", "file": "app.py", "line": 327, "label": "x".repeat(200)}
        ]);
        let p = clean_path(Some(&raw));
        assert_eq!(p.len(), 3, "steps without a file or a line are dropped");
        assert_eq!((p[0].role.as_str(), p[0].file.as_str(), p[0].line), ("source", "app.py", 320));
        assert_eq!(p[1].role, "step", "unknown roles are steps");
        assert_eq!(p[1].line, 41, "a line given as text is read");
        assert_eq!(p[2].label.as_ref().unwrap().chars().count(), 80);
        let many = serde_json::Value::Array((1..40).map(|i| serde_json::json!({"file": "a.py", "line": i})).collect());
        assert_eq!(clean_path(Some(&many)).len(), MAX_PATH_STEPS);
        assert!(clean_path(None).is_empty() && clean_path(Some(&serde_json::json!("app.py:3"))).is_empty());
    }

    #[test]
    fn finding_roundtrips_json() {
        let f = Finding {
            id: "aabbccdd".into(),
            ts: "2026-11-15T00:00:00Z".into(),
            severity: "high".into(),
            category: "sqli".into(),
            title: "SQL injection in /search".into(),
            target: Some("https://example.com/search".into()),
            description: None,
            poc: Some("curl -s 'https://example.com/search?q=%27+OR+1=1--'".into()),
            evidence: Some("' OR 1=1--".into()),
            business_impact: None,
            remediation: None,
            agent: None,
            run: None,
            proof_request: None,
            proof_quote: None,
            proof_source: None,
            path: vec![PathStep { role: "sink".into(), file: "app.py".into(), line: 327, label: Some("pickle.loads".into()) }],
            cvss: None,
            cvss_score: None,
            seen_before: None,
        };
        let json = serde_json::to_string(&f).unwrap();
        let back: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(back.id, f.id);
        assert_eq!(back.severity, f.severity);
        assert!(back.description.is_none());
    }

    #[tokio::test]
    async fn write_rejects_high_without_proof() {
        let dir = tempfile::tempdir().unwrap();
        cn_core::tool_cwd::scoped(std::sync::Arc::new(dir.path().to_path_buf()), async {
            let w = FindingsWrite::new();
            for sev in ["high", "medium", "critical"] {
                let r = w.run(serde_json::json!({
                    "severity": sev,
                    "category": "xss",
                    "title": "test finding"
                })).await;
                assert!(!r.ok, "expected rejection for {sev} without proof; got ok");
                assert!(r.data["error"].as_str().unwrap().contains("proof"), "error for {sev}: {:?}", r.data);
            }
            // Low needs a quote too; only info (a lead, a fact) goes in without one.
            let r = w.run(serde_json::json!({"severity": "low", "category": "misconfig", "title": "observation"})).await;
            assert!(!r.ok && r.data["error"].as_str().unwrap().contains("proof_quote"), "{:?}", r.data);
            let r = w.run(serde_json::json!({"severity": "low", "category": "misconfig", "title": "observation", "proof_quote": "X-Powered-By: PHP/5.6"})).await;
            assert!(r.ok, "{:?}", r.data);
            let r = w.run(serde_json::json!({"severity": "info", "category": "note", "title": "observation"})).await;
            assert!(r.ok, "info needs no proof: {:?}", r.data);
            let r = w.run(serde_json::json!({"severity": "high", "category": "xss", "title": "quote too short", "evidence": "x", "proof_quote": "alert"})).await;
            assert!(!r.ok, "a 5-character quote proves nothing: {:?}", r.data);
            let r = w.run(serde_json::json!({
                "severity": "high", "category": "xss", "title": "blank proof",
                "poc": "   ", "evidence": ""
            })).await;
            assert!(!r.ok, "blank poc/evidence is not proof: {:?}", r.data);
            assert_eq!(read_all().0.len(), 2);
        }).await;
    }

    /// A line that skipped `FindingsWrite` (a shell append, an old run) is not
    /// handed to the reporter when it lacks the proof its severity needs.
    #[tokio::test]
    async fn read_sets_aside_unproven_lines_written_around_the_tool() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::output::findings_in(dir.path());
        for line in [
            r#"{"id":"a","ts":"t","severity":"high","category":"sqli","title":"no proof"}"#,
            r#"{"id":"b","ts":"t","severity":"high","category":"sqli","title":"proven","poc":"curl -s 'https://x.test/?id=1%27'"}"#,
            r#"{"id":"c","ts":"t","severity":"info","category":"note","title":"stack"}"#,
        ] {
            append_line(&path, line).unwrap();
        }
        cn_core::tool_cwd::scoped(std::sync::Arc::new(dir.path().to_path_buf()), async {
            let r = FindingsRead::new().run(serde_json::json!({})).await;
            assert!(r.ok);
            assert_eq!(r.data["total"], 2, "{:?}", r.data);
            assert_eq!(r.data["set_aside_without_proof"], 1, "{:?}", r.data);
            let titles: Vec<&str> = r.data["findings"].as_array().unwrap()
                .iter().map(|f| f["title"].as_str().unwrap()).collect();
            assert!(!titles.contains(&"no proof"), "{titles:?}");
        }).await;
    }

    #[tokio::test]
    async fn write_rejects_bad_severity() {
        // Rejected before any write, so it needs no temp dir.
        let w = FindingsWrite::new();
        let r = w.run(serde_json::json!({
            "severity": "ultra",
            "category": "xss",
            "title": "test"
        })).await;
        assert!(!r.ok);
        assert!(r.data["error"].as_str().unwrap().contains("severity"));
    }

    #[tokio::test]
    async fn write_and_read_roundtrip() {
        use std::sync::Arc;
        // Use an isolated temp dir so parallel tests don't interfere.
        let dir = tempfile::tempdir().unwrap();
        let path = Arc::new(dir.path().to_path_buf());
        cn_core::tool_cwd::scoped(path, async {
            let w = FindingsWrite::new();
            let r = w.run(serde_json::json!({
                "severity": "high",
                "category": "sqli",
                "title": "SQL injection in /api/users",
                "target": "https://example.com/api/users",
                "evidence": "' OR 1=1-- returned 200",
                "proof_quote": "\"rows\": 4312",
            })).await;
            assert!(r.ok, "write failed: {:?}", r.data);

            let rd = FindingsRead::new();
            let r2 = rd.run(serde_json::json!({})).await;
            assert!(r2.ok);
            assert_eq!(r2.data["total"], 1);
            assert_eq!(r2.data["findings"][0]["category"], "sqli");
        }).await;
    }

    #[tokio::test]
    async fn the_agents_own_work_is_not_a_finding() {
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("page-notes.md"), "notes").unwrap();
        std::fs::write(dir.path().join("config.json"), "{\"debug\":true}").unwrap();
        let abs = dir.path().join("page-notes.md").display().to_string();
        let path = Arc::new(dir.path().to_path_buf());
        cn_core::tool_cwd::scoped(path, async move {
            let w = FindingsWrite::new();
            for target in ["page-notes.md", abs.as_str()] {
                let r = w.run(serde_json::json!({
                    "severity": "info", "category": "note", "title": "page-notes.md written and verified", "target": target,
                })).await;
                assert!(!r.ok, "own work was recorded for {target}");
                assert!(r.data["error"].as_str().unwrap().contains("your own work"));
            }
            // A fact about a workspace file, a URL, or a higher severity still goes in.
            for (sev, title, target) in [
                ("info", "Debug logging enabled in config.json", "config.json"),
                ("info", "example.com rendered page captured", "https://example.com"),
                ("info", "Notes saved", "missing-file.md"),
            ] {
                let r = w.run(serde_json::json!({ "severity": sev, "category": "misconfig", "title": title, "target": target })).await;
                assert!(r.ok, "{title}: {:?}", r.data);
            }
        }).await;
    }

    #[tokio::test]
    async fn count_only() {
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let path = Arc::new(dir.path().to_path_buf());
        cn_core::tool_cwd::scoped(path, async {
            let w = FindingsWrite::new();
            // "high" needs proof; "low" and "info" do not.
            w.run(serde_json::json!({
                "severity": "high",
                "category": "test",
                "title": "Finding high",
                "poc": "curl -s http://example.com/?x=1",
                "proof_quote": "x=1 reflected here",
            })).await;
            w.run(serde_json::json!({"severity": "low", "category": "test", "title": "Finding low", "proof_quote": "Server: nginx/1.10"})).await;
            w.run(serde_json::json!({"severity": "info", "category": "test", "title": "Finding info"})).await;
            let rd = FindingsRead::new();
            let r = rd.run(serde_json::json!({ "count_only": true })).await;
            assert_eq!(r.data["count"], 3);
        }).await;
    }

    #[test]
    fn the_same_issue_is_recognised_by_file_lines_and_category() {
        assert!(same_issue("command-injection", Some("app.py:23-24"), "injection", Some("./app.py:24")));
        assert!(same_issue("info-disclosure", Some("app.py:13-15"), "info_disclosure", Some("app.py:14")));
        assert!(!same_issue("sqli", Some("app.py:24"), "xss", Some("app.py:24")), "another kind at the same line");
        assert!(!same_issue("injection", Some("app.py:10"), "injection", Some("app.py:24")), "another line");
        assert!(!same_issue("injection", Some("https://shop.test:443"), "injection", Some("https://shop.test:443")), "not code");
    }

    #[tokio::test]
    async fn a_repeat_in_the_same_run_returns_the_first_id() {
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let path = Arc::new(dir.path().to_path_buf());
        cn_core::tool_cwd::scoped(path, async {
            let w = FindingsWrite::for_run(Some("r1".into()));
            let first = w.run(serde_json::json!({"severity": "critical", "category": "command-injection", "title": "Injection in /ping",
                                                 "target": "app.py:23-24", "evidence": "shell=True", "proof_quote": "subprocess.run(\"ping -c 1 \" + host"})).await;
            let again = w.run(serde_json::json!({"severity": "critical", "category": "injection", "title": "OS command injection via /ping",
                                                 "target": "app.py:24", "evidence": "shell=True", "proof_quote": "subprocess.run(\"ping -c 1 \" + host"})).await;
            assert!(again.ok);
            assert_eq!(again.data["id"], first.data["id"]);
            // Another run's record of it is its own (retests track it across runs).
            let other = FindingsWrite::for_run(Some("r2".into())).run(serde_json::json!({"severity": "critical", "category": "injection", "title": "x",
                "target": "app.py:24", "evidence": "shell=True", "proof_quote": "subprocess.run(\"ping -c 1 \" + host"})).await;
            assert_ne!(other.data["id"], first.data["id"]);
            assert_eq!(other.data["seen_before"], first.data["id"], "another session is told it was found before");
            // A resumed run of the same session is the same engagement: not again.
            let resumed = FindingsWrite::for_run(Some("r3".into())).with_related_runs(vec!["r1".into()]).run(serde_json::json!({"severity": "critical",
                "category": "injection", "title": "Command injection in ping", "target": "app.py:24", "evidence": "shell=True",
                "proof_quote": "subprocess.run(\"ping -c 1 \" + host"})).await;
            assert!(resumed.ok && resumed.data["recorded"] == false, "{:?}", resumed.data);
            assert_eq!(resumed.data["id"], first.data["id"]);
        }).await;
    }

    #[test]
    fn every_field_the_tool_reads_can_be_sent() {
        let schema = FindingsWrite::new().parameters();
        for key in ["severity", "category", "title", "target", "description", "poc", "evidence", "business_impact",
                    "remediation", "agent", "proof_request", "proof_quote", "path"] {
            assert!(schema["properties"].get(key).is_some(), "`{key}` is read but can't be sent");
        }
        for key in ["role", "file", "line", "label"] {
            assert!(schema["properties"]["path"]["items"]["properties"].get(key).is_some(), "path[].{key}");
        }
        let as_text = serde_json::json!("[{\"role\":\"sink\",\"file\":\"app.py\",\"line\":15}]");
        assert_eq!(clean_path(Some(&as_text)).len(), 1, "a path sent as a JSON string is read");
    }

    #[tokio::test]
    async fn a_code_review_wants_the_path() {
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let path = Arc::new(dir.path().to_path_buf());
        cn_core::tool_cwd::scoped(path, async {
            let w = FindingsWrite::new().requiring_path(true);
            let base = serde_json::json!({"severity": "critical", "category": "deserialization", "title": "pickle.loads on the body",
                                          "target": "app.py:15", "evidence": "obj = pickle.loads(payload)", "proof_quote": "obj = pickle.loads(payload)"});
            let r = w.run(base.clone()).await;
            assert!(!r.ok && r.data["error"].as_str().unwrap().contains("`path`"), "{:?}", r.data);
            let mut with = base.clone();
            with["path"] = serde_json::json!([{"role": "source", "file": "app.py", "line": 9, "label": "raw"}, {"role": "sink", "file": "app.py", "line": 15}]);
            assert!(w.run(with).await.ok);
            // A low finding, or a run that isn't a code review, needs none.
            assert!(w.run(serde_json::json!({"severity": "low", "category": "bug", "title": "no end_headers", "proof_quote": "self.send_response(200)"})).await.ok);
            assert!(FindingsWrite::new().run(base).await.ok);
            let written = std::fs::read_to_string(crate::output::findings_in(dir.path())).unwrap();
            assert!(written.contains("\"path\":[{\"role\":\"source\",\"file\":\"app.py\",\"line\":9,\"label\":\"raw\"}"), "{written}");
        }).await;
    }

    #[tokio::test]
    async fn severity_filter() {
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let path = Arc::new(dir.path().to_path_buf());
        cn_core::tool_cwd::scoped(path, async {
            let w = FindingsWrite::new();
            w.run(serde_json::json!({"severity": "high", "category": "xss", "title": "A", "evidence": "alert(1) executed", "proof_quote": "<svg onload=alert(1)>"})).await;
            w.run(serde_json::json!({"severity": "low", "category": "info", "title": "B", "proof_quote": "Server: nginx/1.10"})).await;
            let rd = FindingsRead::new();
            let r = rd.run(serde_json::json!({ "severity": "high" })).await;
            assert_eq!(r.data["total"], 1);
            assert_eq!(r.data["findings"][0]["title"], "A");
        }).await;
    }

    #[tokio::test]
    async fn with_a_host_check_only_quotes_of_real_output_go_in() {
        use cn_core::engine::ToolDetail;
        let dir = tempfile::tempdir().unwrap();
        let proof = crate::proof::RunProof::new();
        proof.record("ShellExec", Some(&ToolDetail::Output {
            command: "curl -si https://shop.test/search?q=%27".into(), exit_code: Some(0),
            stdout: "HTTP/1.1 500\nYou have an error in your SQL syntax; check the manual".into(), stderr: String::new(),
        }));
        let w = FindingsWrite::for_run(Some("run-1".into())).with_proof(Some(proof));
        cn_core::tool_cwd::scoped(std::sync::Arc::new(dir.path().to_path_buf()), async {
            let r = w.run(serde_json::json!({"severity": "high", "category": "sqli", "title": "SQLi in search", "evidence": "SQL error",
                                             "proof_quote": "error in your SQL   syntax"})).await;
            assert!(r.ok, "{:?}", r.data);
            let r = w.run(serde_json::json!({"severity": "critical", "category": "rce", "title": "RCE via upload", "evidence": "shell",
                                             "proof_quote": "uid=0(root) gid=0(root)"})).await;
            assert!(!r.ok && r.data["error"].as_str().unwrap().contains("isn't in anything"), "a made-up quote is refused: {:?}", r.data);
            let r = w.run(serde_json::json!({"severity": "info", "category": "note", "title": "Maybe an upload RCE", "proof_quote": "uid=0(root) gid=0(root)"})).await;
            assert!(r.ok, "info goes in as a lead: {:?}", r.data);
        }).await;
        let text = std::fs::read_to_string(crate::output::findings_in(dir.path())).unwrap();
        let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert!(first["proof_source"].as_str().unwrap().contains("curl -si"), "{first}");
        assert_eq!(text.lines().count(), 2);
    }
}
