//! What an engagement tested, against a standard list of test cases for its
//! domain (OWASP WSTG for web, NIST SP 800-115 / PTES for networks, CWE Top 25
//! for code, a binary and mobile list for reverse engineering). The agent marks
//! each case; the report gets the table, including what was not tested and why,
//! so coverage is something a client can see, not a claim.
//!
//! Kept in `agent-output/coverage.json`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cn_core::tools::{Tool, ToolResult};
use serde::{Deserialize, Serialize};

pub const COVERAGE_FILE: &str = "coverage.json";
const RESULTS: &[&str] = &["clean", "finding", "not_applicable", "not_tested"];

/// One standard test case.
#[derive(Debug, Clone, Copy)]
pub struct Case {
    pub id: &'static str,
    pub area: &'static str,
    pub title: &'static str,
}

const fn c(id: &'static str, area: &'static str, title: &'static str) -> Case {
    Case { id, area, title }
}

/// OWASP Web Security Testing Guide (v4.2) cases an engagement is expected to cover.
pub const WEB: &[Case] = &[
    c("WSTG-INFO-02", "Information gathering", "Fingerprint the web server"),
    c("WSTG-INFO-05", "Information gathering", "Page content leaks (comments, source maps, metadata)"),
    c("WSTG-INFO-08", "Information gathering", "Fingerprint the framework"),
    c("WSTG-INFO-10", "Information gathering", "Map the application architecture and entry points"),
    c("WSTG-CONF-02", "Configuration", "Platform configuration (debug pages, default files)"),
    c("WSTG-CONF-04", "Configuration", "Old, backup and unreferenced files"),
    c("WSTG-CONF-05", "Configuration", "Admin interfaces"),
    c("WSTG-CONF-06", "Configuration", "HTTP methods"),
    c("WSTG-CONF-07", "Configuration", "HTTP Strict Transport Security"),
    c("WSTG-CONF-12", "Configuration", "Content Security Policy"),
    c("WSTG-IDNT-01", "Identity", "Role definitions"),
    c("WSTG-IDNT-04", "Identity", "Account enumeration"),
    c("WSTG-ATHN-02", "Authentication", "Default credentials (documented only)"),
    c("WSTG-ATHN-03", "Authentication", "Lockout and rate limiting"),
    c("WSTG-ATHN-04", "Authentication", "Bypassing authentication"),
    c("WSTG-ATHN-07", "Authentication", "Password policy"),
    c("WSTG-ATHN-09", "Authentication", "Password reset"),
    c("WSTG-ATHZ-01", "Authorization", "Path traversal and file include"),
    c("WSTG-ATHZ-02", "Authorization", "Bypassing authorization"),
    c("WSTG-ATHZ-03", "Authorization", "Privilege escalation"),
    c("WSTG-ATHZ-04", "Authorization", "Insecure direct object references"),
    c("WSTG-SESS-02", "Session", "Cookie attributes"),
    c("WSTG-SESS-03", "Session", "Session fixation"),
    c("WSTG-SESS-05", "Session", "Cross-site request forgery"),
    c("WSTG-SESS-06", "Session", "Logout"),
    c("WSTG-SESS-10", "Session", "JSON Web Tokens"),
    c("WSTG-INPV-01", "Input validation", "Reflected XSS"),
    c("WSTG-INPV-02", "Input validation", "Stored XSS"),
    c("WSTG-INPV-05", "Input validation", "SQL injection"),
    c("WSTG-INPV-11", "Input validation", "Code injection"),
    c("WSTG-INPV-12", "Input validation", "Command injection"),
    c("WSTG-INPV-17", "Input validation", "Host header injection"),
    c("WSTG-INPV-18", "Input validation", "Server-side template injection"),
    c("WSTG-INPV-19", "Input validation", "Server-side request forgery"),
    c("WSTG-ERRH-01", "Error handling", "Error messages and stack traces"),
    c("WSTG-CRYP-01", "Cryptography", "TLS configuration"),
    c("WSTG-BUSL-01", "Business logic", "Business data validation"),
    c("WSTG-BUSL-05", "Business logic", "Limits on how often a function can be used"),
    c("WSTG-BUSL-09", "Business logic", "File upload"),
    c("WSTG-CLNT-07", "Client side", "Cross-origin resource sharing"),
    c("WSTG-CLNT-09", "Client side", "Clickjacking"),
    c("WSTG-APIT-01", "API", "GraphQL"),
];

/// Network assessment (NIST SP 800-115, PTES).
pub const NETWORK: &[Case] = &[
    c("NET-01", "Discovery", "Live hosts in scope"),
    c("NET-02", "Discovery", "TCP ports"),
    c("NET-03", "Discovery", "UDP ports (top ports)"),
    c("NET-04", "Services", "Service and version identification"),
    c("NET-05", "Vulnerabilities", "Known vulnerabilities of confirmed versions"),
    c("NET-06", "Services", "TLS configuration"),
    c("NET-07", "Services", "SSH configuration"),
    c("NET-08", "Services", "Remote desktop and VNC exposure"),
    c("NET-09", "Services", "SMB and file shares"),
    c("NET-10", "Services", "SNMP"),
    c("NET-11", "Services", "DNS (zone transfer, open resolver)"),
    c("NET-12", "Services", "Mail (open relay, STARTTLS)"),
    c("NET-13", "Authentication", "Default credentials (documented only, when allowed)"),
    c("NET-14", "Exposure", "Management interfaces"),
    c("NET-15", "Exposure", "Databases reachable from outside"),
    c("NET-16", "Exposure", "Cleartext protocols"),
];

/// Source code review (CWE Top 25, OWASP Code Review Guide).
pub const CODE: &[Case] = &[
    c("CWE-79", "Injection", "Cross-site scripting"),
    c("CWE-89", "Injection", "SQL injection"),
    c("CWE-78", "Injection", "OS command injection"),
    c("CWE-94", "Injection", "Code injection"),
    c("CWE-22", "Files", "Path traversal"),
    c("CWE-434", "Files", "Unrestricted file upload"),
    c("CWE-918", "Requests", "Server-side request forgery"),
    c("CWE-352", "Requests", "Cross-site request forgery"),
    c("CWE-502", "Data", "Deserialization of untrusted data"),
    c("CWE-611", "Data", "XML external entities"),
    c("CWE-20", "Data", "Input validation"),
    c("CWE-287", "Access", "Improper authentication"),
    c("CWE-306", "Access", "Missing authentication for a critical function"),
    c("CWE-862", "Access", "Missing authorization"),
    c("CWE-863", "Access", "Incorrect authorization"),
    c("CWE-798", "Secrets", "Hard-coded credentials"),
    c("CWE-532", "Secrets", "Secrets in logs"),
    c("CWE-327", "Cryptography", "Broken or risky cryptography"),
    c("CWE-787", "Memory", "Out-of-bounds write (native code)"),
    c("CWE-125", "Memory", "Out-of-bounds read (native code)"),
    c("CWE-190", "Memory", "Integer overflow"),
    c("CWE-476", "Memory", "NULL pointer dereference"),
    c("CWE-1104", "Dependencies", "Vulnerable third-party components"),
];

/// Reverse engineering of binaries and apps (OWASP MASTG for mobile).
pub const BINARY: &[Case] = &[
    c("RE-01", "Triage", "File type, architecture, packer"),
    c("RE-02", "Triage", "Exploit mitigations (PIE, NX, RELRO, canary, signing)"),
    c("RE-03", "Secrets", "Hard-coded secrets and keys"),
    c("RE-04", "Cryptography", "Use of cryptography"),
    c("RE-05", "Network", "Endpoints and protocols"),
    c("RE-06", "Code", "Dangerous functions"),
    c("RE-07", "Code", "Input parsing paths"),
    c("RE-08", "Code", "Authentication and licence checks"),
    c("RE-09", "Code", "Anti-debugging and anti-tamper"),
    c("RE-10", "Components", "Third-party libraries and versions"),
    c("RE-11", "Mobile", "Local data storage"),
    c("RE-12", "Mobile", "Permissions and entitlements"),
];

/// The checklist for a pack.
pub fn checklist(mode: crate::Mode, domain: crate::Domain) -> &'static [Case] {
    use crate::{Domain, Mode};
    match (mode, domain) {
        (_, Domain::Web) => WEB,
        (_, Domain::Network) => NETWORK,
        (Mode::Offensive, Domain::Code) | (_, Domain::Os) => BINARY,
        (_, Domain::Code) => CODE,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Mark {
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// A case the agent added (business logic of this app, say).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ledger {
    /// The checklist it is kept against (`web`, `network`, `code`, `binary`).
    pub list: String,
    pub cases: BTreeMap<String, Mark>,
}

fn list_name(list: &[Case]) -> &'static str {
    match list.first().map(|c| c.id) {
        Some(id) if id.starts_with("WSTG") => "web",
        Some(id) if id.starts_with("NET") => "network",
        Some(id) if id.starts_with("CWE") => "code",
        _ => "binary",
    }
}

fn list_by_name(name: &str) -> &'static [Case] {
    match name {
        "web" => WEB,
        "network" => NETWORK,
        "code" => CODE,
        _ => BINARY,
    }
}

pub fn file_in(project: &Path) -> PathBuf {
    crate::output::output_dir(project).join(COVERAGE_FILE)
}

pub fn load(path: &Path) -> Option<Ledger> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The coverage table for a report: counts by result, then every case.
pub fn table(ledger: &Ledger) -> String {
    let list = list_by_name(&ledger.list);
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    let mut rows = Vec::new();
    for case in list {
        let mark = ledger.cases.get(case.id);
        let result = mark.map(|m| m.result.as_str()).unwrap_or("not_tested");
        *count.entry(result).or_default() += 1;
        let note = mark.and_then(|m| m.note.as_deref()).unwrap_or(if mark.is_none() { "not reached" } else { "" });
        rows.push(format!("| {} | {} | {} | {} | {} |", case.id, case.area, case.title, label(result), cell(note)));
    }
    for (id, mark) in ledger.cases.iter().filter(|(id, _)| !list.iter().any(|c| c.id == id.as_str())) {
        *count.entry(mark.result.as_str()).or_default() += 1;
        rows.push(format!("| {id} | Added | {} | {} | {} |", cell(mark.title.as_deref().unwrap_or("")), label(&mark.result), cell(mark.note.as_deref().unwrap_or(""))));
    }
    let total: usize = count.values().sum();
    let tested = count.get("clean").unwrap_or(&0) + count.get("finding").unwrap_or(&0);
    format!(
        "## Coverage\n\n{tested} of {total} test cases were tested ({} with findings, {} clean); {} not applicable; {} not tested.\n\n\
         | Case | Area | Test | Result | Note |\n|---|---|---|---|---|\n{}\n",
        count.get("finding").unwrap_or(&0),
        count.get("clean").unwrap_or(&0),
        count.get("not_applicable").unwrap_or(&0),
        count.get("not_tested").unwrap_or(&0),
        rows.join("\n")
    )
}

fn label(result: &str) -> &'static str {
    match result {
        "clean" => "Tested, nothing found",
        "finding" => "Finding",
        "not_applicable" => "Not applicable",
        _ => "Not tested",
    }
}

fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// Add the coverage table to a finished report that lacks one.
pub fn append_to_report(report: &Path, project: &Path) {
    let Some(ledger) = load(&file_in(project)) else { return };
    let Ok(text) = std::fs::read_to_string(report) else { return };
    if text.contains("## Coverage") {
        return;
    }
    let _ = std::fs::write(report, format!("{}\n\n{}", text.trim_end(), table(&ledger)));
}

/// `Coverage`: the engagement's test cases and what came of each.
pub struct CoverageTool {
    list: &'static [Case],
}

impl CoverageTool {
    pub fn new(list: &'static [Case]) -> Self {
        Self { list }
    }

    fn path() -> PathBuf {
        cn_core::tool_cwd::resolve(&format!("{}/{COVERAGE_FILE}", crate::output::OUTPUT_DIR))
    }

    fn act(&self, args: &serde_json::Value) -> Result<serde_json::Value, String> {
        let path = Self::path();
        let mut ledger = load(&path).unwrap_or_else(|| Ledger { list: list_name(self.list).into(), cases: BTreeMap::new() });
        let s = |k: &str| args.get(k).and_then(|v| v.as_str()).map(str::trim).filter(|v| !v.is_empty());
        match s("action").unwrap_or("list") {
            "list" => {
                let rows: Vec<String> = self
                    .list
                    .iter()
                    .map(|c| format!("{} [{}] {} — {}", c.id, c.area, c.title, ledger.cases.get(c.id).map(|m| m.result.as_str()).unwrap_or("open")))
                    .collect();
                let open = self.list.iter().filter(|c| !ledger.cases.contains_key(c.id)).count();
                Ok(serde_json::json!({ "checklist": ledger.list, "open": open, "cases": rows }))
            }
            "mark" => {
                // Several cases with one result: marking 40 one by one wore a small model out.
                let many: Vec<String> = args
                    .get("ids")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).map(|x| x.trim().to_uppercase()).filter(|x| !x.is_empty()).collect())
                    .unwrap_or_default();
                if !many.is_empty() {
                    let unknown: Vec<&str> = many.iter().filter(|id| !self.list.iter().any(|c| c.id == id.as_str())).map(String::as_str).collect();
                    if !unknown.is_empty() {
                        return Err(format!("not on this checklist: {}", unknown.join(", ")));
                    }
                }
                let id = many.first().cloned().or_else(|| s("id").map(str::to_uppercase)).ok_or("give `id`: a case from `list` (e.g. WSTG-ATHZ-04), or a new id with `title`")?;
                let result = s("result").map(str::to_lowercase).unwrap_or_default();
                if !RESULTS.contains(&result.as_str()) {
                    return Err(format!("`result` is one of {}", RESULTS.join(", ")));
                }
                let note = s("note").map(|n| n.chars().take(400).collect::<String>());
                if result == "not_tested" && note.is_none() {
                    return Err("a case not tested needs `note`: why (out of scope, no account for that role, out of time…)".into());
                }
                let known = self.list.iter().any(|c| c.id == id);
                let title = s("title").map(|t| t.chars().take(120).collect::<String>());
                if !known && title.is_none() {
                    return Err(format!("{id} isn't on this checklist: give `title` to add it as a case of its own"));
                }
                let ids = if many.is_empty() { vec![id] } else { many };
                for id in &ids {
                    let title = if known { None } else { title.clone() };
                    ledger.cases.insert(id.clone(), Mark { result: result.clone(), note: note.clone(), title, at: now() });
                }
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
                }
                std::fs::write(&path, serde_json::to_vec_pretty(&ledger).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
                let open = self.list.iter().filter(|c| !ledger.cases.contains_key(c.id)).count();
                Ok(serde_json::json!({ "marked": ids.join(", "), "still_open": open }))
            }
            other => Err(format!("{other:?} isn't an action: list or mark")),
        }
    }
}

#[async_trait::async_trait]
impl Tool for CoverageTool {
    fn name(&self) -> &'static str {
        "Coverage"
    }

    fn tags(&self) -> &'static [&'static str] {
        &["security"]
    }

    fn description(&self) -> &'static str {
        "The engagement's standard test cases (OWASP WSTG for web, NIST SP 800-115 for networks, CWE Top 25 for \
         code, a binary list for reverse engineering) and what came of each. `list`: every case and its status. \
         `mark {id, result, note?}`: result is `clean` (tested, nothing found), `finding` (recorded with \
         FindingsWrite), `not_applicable`, or `not_tested` (with the reason in `note`). Cases with the same \
         result and note go in one call: `ids` instead of `id`. A case of this app's own \
         (a business rule) is added with a new `id` and a `title`. The report shows the whole table, so mark \
         what you test and say why for what you don't."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"action": "mark", "id": "WSTG-ATHZ-04", "result": "clean", "note": "orders/{id} and invoices/{id} checked with two accounts"}"#
    }

    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "mark"]},
                "id": {"type": "string"},
                "ids": {"type": "array", "items": {"type": "string"}, "description": "several cases with this same result and note"},
                "result": {"type": "string", "enum": RESULTS},
                "note": {"type": "string"},
                "title": {"type": "string"}
            },
            "required": ["action"]
        })
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        match self.act(&args) {
            Ok(data) => ToolResult { name: self.name().into(), ok: true, data },
            Err(e) => ToolResult { name: self.name().into(), ok: false, data: serde_json::json!({ "error": e }) },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cases_are_marked_and_the_report_gets_the_whole_table() {
        let dir = tempfile::tempdir().unwrap();
        cn_core::tool_cwd::scoped(std::sync::Arc::new(dir.path().to_path_buf()), async {
            let t = CoverageTool::new(WEB);
            let mark = |v: serde_json::Value| t.run(v);
            assert!(mark(serde_json::json!({"action": "mark", "id": "wstg-athz-04", "result": "clean", "note": "two accounts"})).await.ok);
            assert!(mark(serde_json::json!({"action": "mark", "id": "WSTG-INPV-05", "result": "finding"})).await.ok);
            let r = mark(serde_json::json!({"action": "mark", "id": "WSTG-ATHN-09", "result": "not_tested"})).await;
            assert!(!r.ok && r.data["error"].as_str().unwrap().contains("why"), "not tested needs its reason");
            assert!(mark(serde_json::json!({"action": "mark", "id": "WSTG-ATHN-09", "result": "not_tested", "note": "no reset email inbox"})).await.ok);
            assert!(!mark(serde_json::json!({"action": "mark", "id": "BIZ-1", "result": "clean"})).await.ok, "a new case needs a title");
            assert!(mark(serde_json::json!({"action": "mark", "id": "BIZ-1", "result": "clean", "title": "Coupon reuse"})).await.ok);
            assert!(!mark(serde_json::json!({"action": "mark", "id": "WSTG-INPV-01", "result": "maybe"})).await.ok);
            let many = |ids: serde_json::Value| mark(serde_json::json!({"action": "mark", "ids": ids, "result": "not_applicable"}));
            assert!(!many(serde_json::json!(["WSTG-INFO-02", "NOPE-1"])).await.ok, "all of them or none");
            let list = mark(serde_json::json!({"action": "list"})).await;
            assert_eq!(list.data["open"].as_u64(), Some(WEB.len() as u64 - 3));
            let other = tempfile::tempdir().unwrap();
            cn_core::tool_cwd::scoped(std::sync::Arc::new(other.path().to_path_buf()), async {
                let r = many(serde_json::json!(["wstg-info-02", "WSTG-INFO-05"])).await;
                assert_eq!(r.data["still_open"].as_u64(), Some(WEB.len() as u64 - 2), "{:?}", r.data);
            }).await;
        }).await;
        let report = dir.path().join("report.md");
        std::fs::write(&report, "# Report\n\nFindings…").unwrap();
        append_to_report(&report, dir.path());
        let text = std::fs::read_to_string(&report).unwrap();
        assert!(text.contains("## Coverage") && text.contains("3 of 43 test cases were tested (1 with findings, 2 clean)"), "{text}");
        assert!(text.contains("| WSTG-ATHN-09 | Authentication | Password reset | Not tested | no reset email inbox |"));
        assert!(text.contains("| WSTG-INPV-02 | Input validation | Stored XSS | Not tested | not reached |"));
        assert!(text.contains("| BIZ-1 | Added | Coupon reuse | Tested, nothing found |"));
        append_to_report(&report, dir.path());
        assert_eq!(std::fs::read_to_string(&report).unwrap().matches("## Coverage").count(), 1, "added once");
    }

    #[test]
    fn each_pack_gets_its_standard_list() {
        use crate::{Domain, Mode};
        assert_eq!(checklist(Mode::Offensive, Domain::Web)[0].id, "WSTG-INFO-02");
        assert_eq!(checklist(Mode::Offensive, Domain::Network)[0].id, "NET-01");
        assert_eq!(checklist(Mode::Research, Domain::Code)[0].id, "CWE-79");
        assert_eq!(checklist(Mode::Offensive, Domain::Code)[0].id, "RE-01");
        for list in [WEB, NETWORK, CODE, BINARY] {
            let mut ids: Vec<_> = list.iter().map(|c| c.id).collect();
            ids.sort();
            ids.dedup();
            assert_eq!(ids.len(), list.len(), "ids are unique");
        }
    }
}
