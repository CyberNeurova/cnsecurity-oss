//! Findings a person can trust and act on.
//!
//! - **Verified by evidence.** A finding that names a captured request
//!   (`proof_request`) and quotes its response (`proof_quote`) is checked
//!   against that run's traffic. It is *verified* only when the quote really is
//!   in the response (body or headers, whitespace aside); otherwise it says why
//!   not. A finding proven only in words stays *unverified*. Checks of finished
//!   runs are kept, so they cost nothing the next time.
//! - **Triaged.** Each finding has a status a person sets: new, confirmed,
//!   false positive, duplicate, fixed or accepted risk (kept beside the
//!   append-only `findings.jsonl`). A later finding that repeats an earlier one
//!   (same category, title and host) says so.
//! - **Exported** as JSON, CSV, or a zip with each finding's write-up and, when
//!   it is bound to one, the raw request and response that prove it. False
//!   positives and duplicates are left out unless asked for.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{projects, App};

pub const STATUSES: [&str; 6] = ["new", "confirmed", "false_positive", "duplicate", "fixed", "accepted_risk"];

/// A person's call on one finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Triage {
    pub status: String,
    #[serde(default)]
    pub note: Option<String>,
    pub at: u64,
    /// Who made the call (their name or email), on a server where people
    /// share a workspace. Absent on the local app and in older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

fn status_file(dir: &Path) -> PathBuf {
    projects::meta(dir).join("finding-status.json")
}

fn checks_file(dir: &Path) -> PathBuf {
    projects::meta(dir).join("finding-checks.json")
}

fn read_map<T: serde::de::DeserializeOwned>(path: &Path) -> BTreeMap<String, T> {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn write_map<T: Serialize>(path: &Path, map: &BTreeMap<String, T>) -> Result<(), String> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(map).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

/// Set a finding's status. One writer at a time per process.
pub fn set_status(dir: &Path, id: &str, status: &str, note: Option<String>, by: Option<String>) -> Result<Triage, String> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    if !STATUSES.contains(&status) {
        return Err(format!("status must be one of {}", STATUSES.join(", ")));
    }
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut map: BTreeMap<String, Triage> = read_map(&status_file(dir));
    let t = Triage {
        status: status.into(),
        note: note.map(|n| n.trim().chars().take(2000).collect::<String>()).filter(|n| !n.is_empty()),
        at: projects::now(),
        by: by.map(|b| b.trim().chars().take(120).collect::<String>()).filter(|b| !b.is_empty()),
    };
    map.insert(id.to_string(), t.clone());
    write_map(&status_file(dir), &map)?;
    Ok(t)
}

// ── checking the proof ──────────────────────────────────────────────────────

/// Whitespace runs become one space; the ends are trimmed.
fn squash(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The response as text to look in: its headers and body. A body kept as
/// base64 is decoded first.
fn response_text(exchange: &Value) -> String {
    let mut out = String::new();
    for h in exchange["responseHeaders"].as_array().into_iter().flatten() {
        out.push_str(h["name"].as_str().unwrap_or(""));
        out.push_str(": ");
        out.push_str(h["value"].as_str().unwrap_or(""));
        out.push('\n');
    }
    if let Some(obj) = exchange["responseHeaders"].as_object() {
        for (k, v) in obj {
            out.push_str(&format!("{k}: {}\n", v.as_str().unwrap_or("")));
        }
    }
    if let Some(body) = exchange["responseBody"].as_str() {
        out.push_str(body);
        use base64::Engine as _;
        let looks_b64 = body.len() >= 12 && body.chars().all(|c| c.is_ascii_alphanumeric() || "+/=\n\r".contains(c));
        if looks_b64 {
            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(body.replace(['\n', '\r'], "")) {
                if let Ok(text) = String::from_utf8(bytes) {
                    out.push('\n');
                    out.push_str(&text);
                }
            }
        }
    }
    out
}

/// A run's browser traffic, for checking a finding's quote when it is
/// recorded (`cn_security::proof`).
pub(crate) struct NetTraffic(pub std::sync::Arc<cn_core::browser_net::NetLog>);

impl cn_security::proof::TrafficLookup for NetTraffic {
    fn response(&self, n: u64) -> Option<String> {
        self.0.exchange(n).map(|e| response_text(&e))
    }
    fn responses(&self) -> Vec<(u64, String)> {
        self.0
            .rows()
            .iter()
            .filter_map(|r| r["n"].as_u64())
            .filter_map(|n| self.0.exchange(n).map(|e| (n, response_text(&e))))
            .collect()
    }
}

/// What a check found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Check {
    /// `verified` | `not_found` | `no_request` | `no_traffic` | `unbound`
    pub state: String,
    pub reason: String,
}

fn check(state: &str, reason: impl Into<String>) -> Check {
    Check { state: state.into(), reason: reason.into() }
}

/// Is `quote` in this exchange's response?
pub fn check_quote(exchange: Option<&Value>, quote: &str, n: u64) -> Check {
    let Some(ex) = exchange else {
        return check("no_request", format!("request #{n} isn't in this run's traffic"));
    };
    let q = squash(quote);
    if q.chars().count() < cn_security::findings::MIN_QUOTE_CHARS {
        return check("not_found", "the quote is too short to prove anything");
    }
    if squash(&response_text(ex)).contains(&q) {
        check("verified", format!("the quoted text is in the response to request #{n}"))
    } else {
        check("not_found", format!("the quoted text isn't in the response to request #{n}"))
    }
}

/// One run's traffic, live or saved, and whether it can still change.
enum RunTraffic {
    Live(std::sync::Arc<cn_core::browser_net::NetLog>),
    Saved(Value),
    None,
}

fn traffic_for(app: Option<&App>, dir: &Path, run: &str) -> RunTraffic {
    if let Some(app) = app {
        let s = app.store.lock().unwrap();
        if let Some(st) = s.get(run) {
            if st.project_dir.as_deref() == Some(dir) {
                if let Some(view) = st.browser_view.lock().unwrap().as_ref() {
                    return RunTraffic::Live(view.traffic().clone());
                }
            }
        }
    }
    let Some(log) = projects::run_log(dir, run) else { return RunTraffic::None };
    match std::fs::read(crate::traffic_file(&log)).ok().and_then(|b| serde_json::from_slice(&b).ok()) {
        Some(har) => RunTraffic::Saved(har),
        None => RunTraffic::None,
    }
}

fn exchange_in(t: &RunTraffic, n: u64) -> Option<Value> {
    match t {
        RunTraffic::Live(net) => net.exchange(n),
        RunTraffic::Saved(har) => har["log"]["entries"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|e| e["_n"].as_u64() == Some(n))
            .map(|e| crate::project_api::exchange_of_har(e)),
        RunTraffic::None => None,
    }
}

/// Words that make two findings the same: category, title and host.
fn same_key(f: &Value) -> String {
    let words = |s: &str| s.to_lowercase().chars().map(|c| if c.is_alphanumeric() { c } else { ' ' }).collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ");
    let host = f["target"].as_str().and_then(|t| url::Url::parse(t).ok()).and_then(|u| u.host_str().map(str::to_string)).unwrap_or_else(|| f["target"].as_str().unwrap_or("").to_string());
    format!("{}|{}|{}", words(f["category"].as_str().unwrap_or("")), words(f["title"].as_str().unwrap_or("")), host.to_lowercase())
}

/// Add each finding's status, proof check and duplicate hint. Blocking (reads
/// files): call off the async threads.
pub fn annotate(app: Option<&App>, dir: &Path, findings: &mut [Value]) {
    let statuses: BTreeMap<String, Triage> = read_map(&status_file(dir));
    let mut checks: BTreeMap<String, Check> = read_map(&checks_file(dir));
    let mut traffic: HashMap<String, RunTraffic> = HashMap::new();
    let mut first_of: HashMap<String, String> = HashMap::new();
    let mut new_checks = false;
    for f in findings.iter_mut() {
        let id = f["id"].as_str().unwrap_or("").to_string();
        // Triage.
        match statuses.get(&id) {
            Some(t) => {
                f["status"] = Value::String(t.status.clone());
                f["status_note"] = t.note.clone().map_or(Value::Null, Value::String);
                f["status_at"] = Value::from(t.at);
                f["status_by"] = t.by.clone().map_or(Value::Null, Value::String);
            }
            None => f["status"] = Value::String("new".into()),
        }
        // A repeat of an earlier finding.
        let key = same_key(f);
        match first_of.get(&key) {
            Some(first) => f["duplicate_of"] = Value::String(first.clone()),
            None => {
                first_of.insert(key, id.clone());
            }
        }
        // The proof: a captured request's response, checked here; else a quote
        // the host found in the run's tool output when the finding was recorded.
        let (Some(run), Some(n), Some(quote)) = (f["run"].as_str().map(str::to_string), f["proof_request"].as_u64(), f["proof_quote"].as_str().map(str::to_string)) else {
            let c = match f["proof_source"].as_str() {
                Some(src) if f["proof_quote"].as_str().is_some() => check("verified", format!("the quoted text is {src}, checked when it was recorded")),
                _ => check("unbound", "no proof from the run's own output or traffic"),
            };
            f["proof"] = serde_json::to_value(c).unwrap_or_default();
            continue;
        };
        if let Some(c) = checks.get(&id) {
            f["proof"] = serde_json::to_value(c).unwrap_or_default();
            continue;
        }
        let t = traffic.entry(run.clone()).or_insert_with(|| traffic_for(app, dir, &run));
        let c = match t {
            RunTraffic::None => check("no_traffic", "this run's traffic wasn't kept"),
            _ => check_quote(exchange_in(t, n).as_ref(), &quote, n),
        };
        // A finished run's traffic doesn't change: keep the answer.
        if matches!(t, RunTraffic::Saved(_)) {
            checks.insert(id.clone(), c.clone());
            new_checks = true;
        }
        f["proof"] = serde_json::to_value(&c).unwrap_or_default();
    }
    if new_checks {
        let _ = write_map(&checks_file(dir), &checks);
    }
}

// ── exports ──────────────────────────────────────────────────────────────────

fn csv_cell(s: &str) -> String {
    // Spreadsheets run cells that start like a formula: neutralise them.
    let s = if s.starts_with(['=', '+', '-', '@']) { format!("'{s}") } else { s.to_string() };
    format!("\"{}\"", s.replace('"', "\"\""))
}

pub fn to_csv(findings: &[Value]) -> String {
    let cols = ["id", "severity", "status", "category", "title", "target", "proof", "description", "poc", "evidence", "business_impact", "remediation", "ts"];
    let mut out = cols.join(",");
    out.push('\n');
    for f in findings {
        let row: Vec<String> = cols
            .iter()
            .map(|c| match *c {
                "proof" => csv_cell(f["proof"]["state"].as_str().unwrap_or("")),
                c => csv_cell(f[c].as_str().unwrap_or("")),
            })
            .collect();
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

fn http_request(ex: &Value) -> String {
    let mut s = format!("{} {} HTTP/1.1\n", ex["method"].as_str().unwrap_or("GET"), ex["url"].as_str().unwrap_or(""));
    for h in ex["requestHeaders"].as_array().into_iter().flatten() {
        s.push_str(&format!("{}: {}\n", h["name"].as_str().unwrap_or(""), h["value"].as_str().unwrap_or("")));
    }
    s.push('\n');
    s.push_str(ex["requestBody"].as_str().unwrap_or(""));
    s
}

fn http_response(ex: &Value) -> String {
    let mut s = format!("HTTP/1.1 {} {}\n", ex["status"].as_i64().unwrap_or(0), ex["statusText"].as_str().unwrap_or(""));
    for h in ex["responseHeaders"].as_array().into_iter().flatten() {
        s.push_str(&format!("{}: {}\n", h["name"].as_str().unwrap_or(""), h["value"].as_str().unwrap_or("")));
    }
    s.push('\n');
    s.push_str(ex["responseBody"].as_str().unwrap_or(""));
    s
}

fn markdown(f: &Value) -> String {
    let s = |k: &str| f[k].as_str().unwrap_or("").trim().to_string();
    let mut md = format!("# {}\n\n", s("title"));
    md.push_str(&format!("- **Severity:** {}\n- **Category:** {}\n- **Status:** {}\n", s("severity"), s("category"), s("status")));
    if !s("target").is_empty() {
        md.push_str(&format!("- **Target:** {}\n", s("target")));
    }
    md.push_str(&format!("- **Proof:** {} ({})\n", f["proof"]["state"].as_str().unwrap_or(""), f["proof"]["reason"].as_str().unwrap_or("")));
    for (k, h) in [("description", "Description"), ("poc", "Proof of concept"), ("evidence", "Evidence"), ("proof_quote", "Quoted from the response"), ("business_impact", "Impact"), ("remediation", "Remediation")] {
        if !s(k).is_empty() {
            let fence = if k == "poc" || k == "evidence" || k == "proof_quote" { "```" } else { "" };
            md.push_str(&format!("\n## {h}\n\n{fence}\n{}\n{fence}\n", s(k)));
        }
    }
    md
}

fn slug(s: &str) -> String {
    let t: String = s.to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    t.split('-').filter(|p| !p.is_empty()).take(8).collect::<Vec<_>>().join("-")
}

/// A zip: `findings.json`, `findings.csv`, and a folder per finding with its
/// write-up and, when bound, the raw request and response that prove it.
pub fn to_zip(app: Option<&App>, dir: &Path, findings: &[Value]) -> Result<Vec<u8>, String> {
    use std::io::Write as _;
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        z.start_file("findings.json", opts).map_err(|e| e.to_string())?;
        z.write_all(&serde_json::to_vec_pretty(findings).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        z.start_file("findings.csv", opts).map_err(|e| e.to_string())?;
        z.write_all(to_csv(findings).as_bytes()).map_err(|e| e.to_string())?;
        let mut traffic: HashMap<String, RunTraffic> = HashMap::new();
        for (i, f) in findings.iter().enumerate() {
            let folder = format!("{:02}-{}-{}", i + 1, f["severity"].as_str().unwrap_or("info"), slug(f["title"].as_str().unwrap_or("finding")));
            z.start_file(format!("{folder}/finding.md"), opts).map_err(|e| e.to_string())?;
            z.write_all(markdown(f).as_bytes()).map_err(|e| e.to_string())?;
            if let (Some(run), Some(n)) = (f["run"].as_str(), f["proof_request"].as_u64()) {
                let t = traffic.entry(run.to_string()).or_insert_with(|| traffic_for(app, dir, run));
                if let Some(ex) = exchange_in(t, n) {
                    z.start_file(format!("{folder}/request.http"), opts).map_err(|e| e.to_string())?;
                    z.write_all(http_request(&ex).as_bytes()).map_err(|e| e.to_string())?;
                    z.start_file(format!("{folder}/response.http"), opts).map_err(|e| e.to_string())?;
                    z.write_all(http_response(&ex).as_bytes()).map_err(|e| e.to_string())?;
                }
            }
        }
        z.finish().map_err(|e| e.to_string())?;
    }
    Ok(buf.into_inner())
}

// ── handlers ─────────────────────────────────────────────────────────────────

use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

type Fail = (StatusCode, Json<crate::ErrorResp>);

#[derive(Deserialize)]
pub struct StatusReq {
    status: String,
    #[serde(default)]
    note: Option<String>,
}

/// PATCH /v1/projects/:name/findings/:id: a person's call on a finding.
pub async fn update(
    State(app): State<App>,
    UrlPath((name, id)): UrlPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<StatusReq>,
) -> Result<Json<Value>, Fail> {
    let (user, dir) = crate::project_api::project(&app, &headers, None, &name).await?;
    let known = crate::project_api::read_findings(&dir).iter().any(|f| f["id"].as_str() == Some(id.as_str()));
    if !known {
        return Err(crate::err(StatusCode::NOT_FOUND, "no such finding in this project"));
    }
    let by = if app.local { None } else { user.name.clone().or_else(|| user.email.clone()) };
    let t = set_status(&dir, &id, req.status.trim(), req.note, by).map_err(|e| crate::err(StatusCode::BAD_REQUEST, e))?;
    crate::diag::record(
        crate::diag::Record::new(crate::diag::Level::Info, "findings", "status")
            .user(Some(user.user_id.to_string()))
            .msg(format!("{id}: {}", t.status)),
    );
    Ok(Json(serde_json::json!(t)))
}

#[derive(Deserialize)]
pub struct ReviewReq {
    platform: String,
    handle: String,
}

/// POST /v1/projects/:name/findings/:id/review: check a finding against a
/// bug bounty program's rules before sending it (`programs::review`).
pub async fn review(
    State(app): State<App>,
    UrlPath((name, id)): UrlPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<ReviewReq>,
) -> Result<Json<Value>, Fail> {
    let (user, dir) = crate::project_api::project(&app, &headers, None, &name).await?;
    let program = crate::programs_api::find(&app, &user, req.platform.trim(), req.handle.trim()).await?;
    // Its public reports, for the duplicate check (none when they can't be fetched).
    let known = if program.private { None } else { app.programs.disclosed(&program.platform, &program.handle).await.ok() };
    let app2 = app.clone();
    let f = tokio::task::spawn_blocking(move || {
        let mut all = crate::project_api::read_findings(&dir);
        annotate(Some(&app2), &dir, &mut all);
        all.into_iter().find(|f| f["id"].as_str() == Some(id.as_str()))
    })
    .await
    .map_err(|_| crate::err(StatusCode::INTERNAL_SERVER_ERROR, "the review failed"))?
    .ok_or_else(|| crate::err(StatusCode::NOT_FOUND, "no such finding in this project"))?;
    let s = |k: &str| f[k].as_str().unwrap_or("");
    let present = |k: &str| f[k].as_str().is_some_and(|v| !v.trim().is_empty());
    let text = ["description", "poc", "evidence"].iter().map(|k| s(k)).collect::<Vec<_>>().join("\n");
    let reviewed = cn_security::programs::Reviewed {
        severity: s("severity"),
        title: s("title"),
        category: s("category"),
        target: f["target"].as_str(),
        text,
        has_poc: present("poc") || present("evidence"),
        has_impact: present("business_impact"),
        has_fix: present("remediation"),
        proof: f["proof"]["state"].as_str(),
        known: known.as_deref().map(Vec::as_slice).unwrap_or(&[]),
    };
    let (verdict, checks) = cn_security::programs::review(&program, &reviewed);
    Ok(Json(serde_json::json!({
        "program": { "name": program.name, "url": program.url, "platform": program.platform, "handle": program.handle },
        "verdict": verdict,
        "checks": checks,
    })))
}

#[derive(Deserialize)]
pub struct ExportQuery {
    /// `json` | `csv` | `zip`
    #[serde(default)]
    format: Option<String>,
    /// Include false positives and duplicates.
    #[serde(default)]
    all: bool,
    #[serde(default)]
    token: Option<String>,
}

/// GET /v1/projects/:name/findings/export?format=json|csv|zip
pub async fn export(
    State(app): State<App>,
    UrlPath(name): UrlPath<String>,
    Query(q): Query<ExportQuery>,
    headers: HeaderMap,
) -> Result<Response, Fail> {
    let (_, dir) = crate::project_api::project(&app, &headers, q.token.as_deref(), &name).await?;
    let format = q.format.unwrap_or_else(|| "json".into());
    let all = q.all;
    let app2 = app.clone();
    let name2 = name.clone();
    let out = tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, &'static str, String), String> {
        let mut f = crate::project_api::read_findings(&dir);
        annotate(Some(&app2), &dir, &mut f);
        if !all {
            f.retain(|x| !matches!(x["status"].as_str(), Some("false_positive" | "duplicate")));
        }
        let base = format!("{}-findings", slug(&name2));
        Ok(match format.as_str() {
            "csv" => (to_csv(&f).into_bytes(), "text/csv; charset=utf-8", format!("{base}.csv")),
            "zip" => (to_zip(Some(&app2), &dir, &f)?, "application/zip", format!("{base}.zip")),
            _ => (serde_json::to_vec_pretty(&f).map_err(|e| e.to_string())?, "application/json", format!("{base}.json")),
        })
    })
    .await
    .map_err(|_| crate::err(StatusCode::INTERNAL_SERVER_ERROR, "the export failed"))?
    .map_err(|e| crate::err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (bytes, mime, file) = out;
    Ok((
        [
            (header::CONTENT_TYPE, mime.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{file}\"")),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        bytes,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ex() -> Value {
        json!({
            "method": "GET", "url": "https://shop.test/search?q='", "status": 500, "statusText": "Internal Server Error",
            "requestHeaders": [{"name": "Accept", "value": "*/*"}],
            "responseHeaders": [{"name": "X-Debug", "value": "db=mysql-8"}],
            "responseBody": "<h1>Error</h1>\n  <p>You have an error in your SQL syntax;\n check the manual</p>",
        })
    }

    #[test]
    fn a_quote_must_really_be_in_the_response() {
        assert_eq!(check_quote(Some(&ex()), "You have an error in your SQL syntax; check the manual", 3).state, "verified", "whitespace aside");
        assert_eq!(check_quote(Some(&ex()), "db=mysql-8", 3).state, "verified", "headers count");
        assert_eq!(check_quote(Some(&ex()), "ORA-00933: SQL command not properly ended", 3).state, "not_found");
        assert_eq!(check_quote(Some(&ex()), "Error", 3).state, "not_found", "too short to prove anything");
        assert_eq!(check_quote(None, "You have an error", 9).state, "no_request");
        use base64::Engine as _;
        let mut b = ex();
        b["responseBody"] = json!(base64::engine::general_purpose::STANDARD.encode("{\"password\":\"hunter2-secret\"}"));
        assert_eq!(check_quote(Some(&b), "\"password\":\"hunter2-secret\"", 4).state, "verified", "a base64 body is decoded");
    }

    #[test]
    fn a_finished_runs_findings_are_checked_against_its_saved_traffic() {
        let dir = std::env::temp_dir().join(format!("cn_findings_run_{}", uuid::Uuid::new_v4()));
        let run = "11111111-2222-4333-8444-555555555555";
        let log = projects::run_log(&dir, run).unwrap();
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        let har = json!({"log": {"entries": [{
            "_n": 2, "startedDateTime": "2026-11-23T00:00:00Z", "time": 12,
            "request": {"method": "GET", "url": "https://shop.test/search?q='", "headers": [{"name": "Accept", "value": "*/*"}]},
            "response": {"status": 500, "statusText": "Error", "headers": [], "content": {"mimeType": "text/html", "text": "<p>You have an error in your SQL syntax near ''</p>"}, "bodySize": 50}
        }]}});
        std::fs::write(crate::traffic_file(&log), serde_json::to_vec(&har).unwrap()).unwrap();
        let mut found = vec![
            json!({"id": "f1", "severity": "high", "category": "sqli", "title": "SQLi in search", "target": "https://shop.test/search", "run": run, "proof_request": 2, "proof_quote": "You have an error in your SQL syntax"}),
            json!({"id": "f2", "severity": "high", "category": "sqli", "title": "SQLi in search", "target": "https://shop.test/search?x", "run": run, "proof_request": 2, "proof_quote": "ORA-00933 not in the page"}),
            json!({"id": "f3", "severity": "low", "category": "info", "title": "Server banner", "evidence": "nginx"}),
            json!({"id": "f4", "severity": "high", "category": "xss", "title": "XSS", "run": run, "proof_request": 99, "proof_quote": "<script>alert(1)</script>"}),
        ];
        annotate(None, &dir, &mut found);
        assert_eq!(found[0]["proof"]["state"], "verified");
        assert_eq!(found[1]["proof"]["state"], "not_found");
        assert_eq!(found[1]["duplicate_of"], "f1", "same category, title and host");
        assert_eq!(found[2]["proof"]["state"], "unbound");
        assert_eq!(found[3]["proof"]["state"], "no_request");
        assert_eq!(found[0]["status"], "new");
        assert!(checks_file(&dir).exists(), "a finished run's checks are kept");
        let zip = to_zip(None, &dir, &found).unwrap();
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(zip)).unwrap();
        let names: Vec<String> = (0..z.len()).map(|i| z.by_index(i).unwrap().name().to_string()).collect();
        assert!(names.iter().any(|n| n.ends_with("/request.http")) && names.iter().any(|n| n.ends_with("/response.http")), "{names:?}");
        assert!(names.contains(&"findings.csv".to_string()) && names.contains(&"findings.json".to_string()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn statuses_duplicates_and_csv() {
        let dir = std::env::temp_dir().join(format!("cn_findings_api_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(set_status(&dir, "a1", "nonsense", None, None).is_err());
        let t = set_status(&dir, "a1", "false_positive", Some("  test data  ".into()), Some(" Ada ".into())).unwrap();
        assert_eq!((t.status.as_str(), t.note.as_deref(), t.by.as_deref()), ("false_positive", Some("test data"), Some("Ada")));
        let a = json!({"id": "a1", "category": "XSS", "title": "Reflected XSS in /search", "target": "https://shop.test/search?q=1"});
        let b = json!({"id": "b2", "category": "xss", "title": "Reflected  XSS in /search!", "target": "https://shop.test/other"});
        assert_eq!(same_key(&a), same_key(&b), "same category, title and host");
        let csv = to_csv(&[json!({"id": "x", "title": "=cmd|' /C calc'!A0", "severity": "high"})]);
        assert!(csv.contains("\"'=cmd"), "a formula-looking cell is neutralised: {csv}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
