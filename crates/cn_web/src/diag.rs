//! How the platform behaves, kept so a failure can be explained afterwards.
//!
//! One structured record per notable thing (a run starting or ending, a tool
//! failing or being refused, a model call, a slow or failed API request, an
//! error in someone's page, a panic) is written as a JSON line to
//! `<logs>/<YYYY-MM-DD>.jsonl`. Files rotate by day and are kept for
//! [`KEEP_DAYS`]; a day's file stops taking `info` records past [`DAY_CAP`] so
//! warnings and errors always fit. Secrets are removed before anything is
//! written ([`redact`]).
//!
//! Records are read back for the Diagnostics page ([`Diag::query`],
//! [`Diag::summary`]) and to explain one run ([`why`]).

use std::collections::{BTreeMap, VecDeque};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};

/// Days of log files kept.
pub const KEEP_DAYS: u64 = 14;
/// Bytes a day's file may grow to before `info` records are dropped.
const DAY_CAP: u64 = 100 * 1024 * 1024;
/// The most of any one text field kept in a record.
const FIELD_MAX: usize = 2000;
/// Recent records kept in memory, for queries that don't need the files.
const RECENT: usize = 5000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    Warn,
    Error,
}

/// One thing that happened.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Record {
    /// Seconds since the epoch.
    pub ts: f64,
    pub level: Level,
    /// The part of the platform: run, model, tool, scope, approval, browser,
    /// sandbox, api, ui, server.
    pub area: String,
    /// A short name for what happened ("tool_failed", "call", "panic"…).
    pub event: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub msg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// How long it took, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl Record {
    pub fn new(level: Level, area: &str, event: &str) -> Self {
        Self {
            ts: now(),
            level,
            area: area.into(),
            event: event.into(),
            msg: String::new(),
            run: None,
            session: None,
            project: None,
            user: None,
            ms: None,
            data: None,
        }
    }
    pub fn msg(mut self, msg: impl Into<String>) -> Self {
        self.msg = msg.into();
        self
    }
    pub fn ms(mut self, ms: u64) -> Self {
        self.ms = Some(ms);
        self
    }
    pub fn data(mut self, data: serde_json::Value) -> Self {
        self.data = Some(data);
        self
    }
    /// The run, session, project and user this happened in.
    pub fn ctx(mut self, ctx: &RunCtx) -> Self {
        self.run = Some(ctx.run.clone());
        self.session = ctx.session.clone();
        self.project = ctx.project.clone();
        self.user = ctx.user.clone();
        self
    }
    pub fn user(mut self, user: Option<String>) -> Self {
        self.user = user;
        self
    }
}

/// Where a run's records belong.
#[derive(Debug, Clone, Default)]
pub struct RunCtx {
    pub run: String,
    pub session: Option<String>,
    pub project: Option<String>,
    pub user: Option<String>,
}

pub fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// `YYYY-MM-DD` (UTC) for seconds since the epoch.
fn day_of(secs: f64) -> String {
    let days = (secs / 86_400.0).floor() as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}")
}

// ── redaction ────────────────────────────────────────────────────────────────

fn patterns() -> &'static [(regex::Regex, &'static str)] {
    static P: OnceLock<Vec<(regex::Regex, &'static str)>> = OnceLock::new();
    P.get_or_init(|| {
        [
            // `Authorization: Bearer …`, `password=…`, `"api_key": "…"`, `Cookie: …`.
            (r#"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|secret|password|passwd|pwd|token)("?\s*[:=]\s*"?)(bearer\s+|basic\s+)?[^\s",;&}]+"#, "${1}${2}${3}[redacted]"),
            (r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{8,}=*", "Bearer [redacted]"),
            (r"\bsk-[A-Za-z0-9_\-]{8,}", "sk-[redacted]"),
            (r"\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}", "[redacted jwt]"),
            (r"(?i)\b(gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16})", "[redacted key]"),
            // user:password@ in a URL.
            (r"(?i)(://[^/\s:@]+:)[^@\s/]+@", "${1}[redacted]@"),
        ]
        .into_iter()
        .map(|(re, with)| (regex::Regex::new(re).expect("redaction pattern"), with))
        .collect()
    })
}

/// `text` without secrets, cut to [`FIELD_MAX`] on a character boundary.
pub fn redact(text: &str) -> String {
    let mut out = text.to_string();
    for (re, with) in patterns() {
        if re.is_match(&out) {
            out = re.replace_all(&out, *with).into_owned();
        }
    }
    if out.len() > FIELD_MAX {
        let end = out.floor_char_boundary(FIELD_MAX);
        out = format!("{}… ({} more bytes)", &out[..end], out.len() - end);
    }
    out
}

fn redact_value(v: &mut serde_json::Value) {
    use serde_json::Value;
    match v {
        Value::String(s) => *s = redact(s),
        Value::Array(items) => items.iter_mut().for_each(redact_value),
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                // `X-Api-Key`, `api_key`, `apiKey` all read as `xapikey`, `apikey`…
                let key: String = k.to_ascii_lowercase().chars().filter(|c| c.is_ascii_alphanumeric()).collect();
                if ["password", "passwd", "secret", "token", "authorization", "cookie", "apikey", "privatekey"].iter().any(|s| key.contains(s)) {
                    *val = Value::String("[redacted]".into());
                } else {
                    redact_value(val);
                }
            }
        }
        _ => {}
    }
}

// ── the store ────────────────────────────────────────────────────────────────

struct Open {
    day: String,
    file: std::fs::File,
    size: u64,
}

/// The platform's log: files in `dir`, plus the most recent records in memory.
pub struct Diag {
    dir: PathBuf,
    open: Mutex<Option<Open>>,
    recent: Mutex<VecDeque<Record>>,
}

static GLOBAL: OnceLock<Arc<Diag>> = OnceLock::new();

/// Start the platform log in `dir` (created if missing). Once per process;
/// later calls keep the first.
pub fn init(dir: PathBuf) -> Arc<Diag> {
    GLOBAL.get_or_init(|| Arc::new(Diag::new(dir))).clone()
}

pub fn get() -> Option<&'static Arc<Diag>> {
    GLOBAL.get()
}

/// Write `rec` to the platform log, if it was started.
pub fn record(rec: Record) {
    if let Some(d) = get() {
        d.write(rec);
    }
}

impl Diag {
    pub fn new(dir: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(&dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        let d = Self { dir, open: Mutex::new(None), recent: Mutex::new(VecDeque::new()) };
        d.prune(now());
        d
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Keep `rec`: redacted, in memory and in today's file.
    pub fn write(&self, mut rec: Record) {
        rec.msg = redact(&rec.msg);
        if let Some(d) = rec.data.as_mut() {
            redact_value(d);
        }
        if rec.level >= Level::Warn {
            log::log!(
                if rec.level == Level::Error { log::Level::Error } else { log::Level::Warn },
                "[diag] {}/{} {}{}",
                rec.area,
                rec.event,
                rec.msg,
                rec.run.as_deref().map(|r| format!(" (run {r})")).unwrap_or_default()
            );
        }
        {
            let mut recent = self.recent.lock().unwrap_or_else(|p| p.into_inner());
            recent.push_back(rec.clone());
            while recent.len() > RECENT {
                recent.pop_front();
            }
        }
        let Ok(mut line) = serde_json::to_string(&rec) else { return };
        line.push('\n');
        let day = day_of(rec.ts);
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        if open.as_ref().is_none_or(|o| o.day != day) {
            let path = self.dir.join(format!("{day}.jsonl"));
            let file = std::fs::OpenOptions::new().create(true).append(true).open(&path);
            match file {
                Ok(file) => {
                    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
                    *open = Some(Open { day, file, size });
                    self.prune(rec.ts);
                }
                Err(e) => {
                    log::warn!("[diag] can't write {}: {e}", path.display());
                    return;
                }
            }
        }
        let Some(o) = open.as_mut() else { return };
        if o.size > DAY_CAP && rec.level == Level::Info {
            return;
        }
        // One write per record, so parallel writers never interleave a line.
        if o.file.write_all(line.as_bytes()).is_ok() {
            o.size += line.len() as u64;
        }
    }

    /// Remove day files older than [`KEEP_DAYS`].
    fn prune(&self, now: f64) {
        let oldest = day_of(now - (KEEP_DAYS as f64) * 86_400.0);
        let Ok(entries) = std::fs::read_dir(&self.dir) else { return };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(day) = name.strip_suffix(".jsonl") {
                if day.len() == 10 && day < oldest.as_str() {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }

    /// Records from the last `days` days that match `f`, newest first, at most `limit`.
    pub fn query(&self, f: &Filter, limit: usize) -> Vec<Record> {
        let since = now() - f.days.max(1) as f64 * 86_400.0;
        let mut days: Vec<PathBuf> = std::fs::read_dir(&self.dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
                    .filter(|p| p.file_stem().is_some_and(|s| s.to_string_lossy().as_ref() >= day_of(since).as_str()))
                    .collect()
            })
            .unwrap_or_default();
        days.sort();
        let mut out = Vec::new();
        for path in days.iter().rev() {
            let Ok(text) = std::fs::read_to_string(path) else { continue };
            for line in text.lines().rev() {
                let Ok(rec) = serde_json::from_str::<Record>(line) else { continue };
                if rec.ts < since {
                    continue;
                }
                if f.matches(&rec) {
                    out.push(rec);
                    if out.len() >= limit {
                        return out;
                    }
                }
            }
        }
        out
    }

    /// What the last `days` days look like, from the records `f` lets through.
    pub fn summary(&self, f: &Filter) -> serde_json::Value {
        summarize(&self.query(f, usize::MAX))
    }
}

/// Which records a reader asks for (and is allowed to see).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Filter {
    #[serde(default = "seven")]
    pub days: u64,
    #[serde(default)]
    pub level: Option<Level>,
    #[serde(default)]
    pub area: Option<String>,
    #[serde(default)]
    pub run: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    /// Only this user's records (set by the server, never by the reader).
    #[serde(skip)]
    pub user: Option<String>,
}

fn seven() -> u64 {
    7
}

impl Filter {
    fn matches(&self, r: &Record) -> bool {
        if let Some(l) = self.level {
            if r.level < l {
                return false;
            }
        }
        if self.area.as_deref().is_some_and(|a| !a.is_empty() && a != r.area) {
            return false;
        }
        if self.run.as_deref().is_some_and(|run| r.run.as_deref() != Some(run)) {
            return false;
        }
        if let Some(u) = &self.user {
            if r.user.as_deref() != Some(u.as_str()) {
                return false;
            }
        }
        if let Some(q) = self.q.as_deref().map(str::to_lowercase).filter(|q| !q.trim().is_empty()) {
            let hay = format!("{} {} {} {}", r.area, r.event, r.msg, r.data.as_ref().map(|d| d.to_string()).unwrap_or_default());
            if !hay.to_lowercase().contains(&q) {
                return false;
            }
        }
        true
    }
}

fn percentile(sorted: &[u64], p: f64) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    Some(sorted[i.min(sorted.len() - 1)])
}

/// Counts and timings over `records`: runs and how they ended, model calls,
/// tool failures by tool, refusals, API and page errors, and the latest problems.
pub fn summarize(records: &[Record]) -> serde_json::Value {
    let mut outcomes: BTreeMap<String, u64> = BTreeMap::new();
    let mut model_ms: Vec<u64> = Vec::new();
    let (mut model_calls, mut model_errors, mut model_slow) = (0u64, 0u64, 0u64);
    let mut tool_fail: BTreeMap<String, u64> = BTreeMap::new();
    let mut tool_calls = 0u64;
    let mut refusals: BTreeMap<String, u64> = BTreeMap::new();
    let (mut api_errors, mut ui_errors, mut panics) = (0u64, 0u64, 0u64);
    let mut run_ms: Vec<u64> = Vec::new();
    for r in records {
        match (r.area.as_str(), r.event.as_str()) {
            ("run", "end") => {
                let outcome = r.data.as_ref().and_then(|d| d["outcome"].as_str()).unwrap_or("unknown").to_string();
                *outcomes.entry(outcome).or_default() += 1;
                if let Some(ms) = r.ms {
                    run_ms.push(ms);
                }
            }
            ("model", "call") => {
                model_calls += 1;
                if r.level == Level::Error {
                    model_errors += 1;
                } else if let Some(ms) = r.ms {
                    model_ms.push(ms);
                }
            }
            ("model", _) if r.level >= Level::Warn => model_slow += 1,
            ("tool", ev) => {
                tool_calls += 1;
                if ev == "failed" {
                    let name = r.data.as_ref().and_then(|d| d["tool"].as_str()).unwrap_or("?").to_string();
                    *tool_fail.entry(name).or_default() += 1;
                }
            }
            ("scope" | "approval" | "policy", "refused") => *refusals.entry(r.area.clone()).or_default() += 1,
            ("api", _) if r.level == Level::Error => api_errors += 1,
            ("ui", _) => ui_errors += 1,
            ("server", "panic") => panics += 1,
            _ => {}
        }
    }
    model_ms.sort_unstable();
    run_ms.sort_unstable();
    let ended: u64 = outcomes.values().sum();
    let done = outcomes.get("done").copied().unwrap_or(0);
    let mut tools: Vec<(String, u64)> = tool_fail.into_iter().collect();
    tools.sort_by(|a, b| b.1.cmp(&a.1));
    let problems: Vec<&Record> = records.iter().filter(|r| r.level >= Level::Warn).take(30).collect();
    serde_json::json!({
        "runs": { "ended": ended, "outcomes": outcomes, "success_rate": if ended > 0 { Some(done as f64 / ended as f64) } else { None },
                  "median_ms": percentile(&run_ms, 0.5) },
        "model": { "calls": model_calls, "errors": model_errors, "slow_or_retried": model_slow,
                   "median_ms": percentile(&model_ms, 0.5), "p95_ms": percentile(&model_ms, 0.95) },
        "tools": { "calls": tool_calls, "failures": tools.iter().map(|(t, n)| serde_json::json!({ "tool": t, "count": n })).collect::<Vec<_>>() },
        "refusals": refusals,
        "api_errors": api_errors,
        "page_errors": ui_errors,
        "panics": panics,
        "problems": problems,
    })
}

/// A plain account of why run `run` ended as it did, from its records (newest
/// first, as [`Diag::query`] returns them).
pub fn why(records: &[Record]) -> serde_json::Value {
    let mut chrono: Vec<&Record> = records.iter().collect();
    chrono.sort_by(|a, b| a.ts.total_cmp(&b.ts));
    let end = chrono.iter().rev().find(|r| r.area == "run" && r.event == "end");
    let outcome = end.and_then(|r| r.data.as_ref()).and_then(|d| d["outcome"].as_str()).unwrap_or("unknown");
    let mut reasons: Vec<String> = Vec::new();
    let model_errors: Vec<&&Record> = chrono.iter().filter(|r| r.area == "model" && r.level == Level::Error).collect();
    let model_warns = chrono.iter().filter(|r| r.area == "model" && r.level == Level::Warn).count();
    let tool_fails: Vec<&&Record> = chrono.iter().filter(|r| r.area == "tool" && r.event == "failed").collect();
    let refused: Vec<&&Record> = chrono.iter().filter(|r| r.event == "refused").collect();
    let errors: Vec<&&Record> = chrono.iter().filter(|r| r.area == "run" && r.level == Level::Error).collect();
    if let Some(e) = errors.last() {
        reasons.push(format!("The run stopped on an error: {}", e.msg));
    }
    if end.and_then(|r| r.data.as_ref()).and_then(|d| d["budget"].as_bool()) == Some(true) || outcome == "paused" {
        if let Some(r) = end {
            reasons.push(format!("It reached its limit ({}) and paused where it was.", r.msg));
        }
    }
    if !model_errors.is_empty() {
        reasons.push(format!(
            "The model service failed {} time{} (last: {}).",
            model_errors.len(),
            if model_errors.len() == 1 { "" } else { "s" },
            model_errors.last().map(|r| r.msg.as_str()).unwrap_or("")
        ));
    }
    if model_warns > 0 {
        reasons.push(format!("The model service was slow or retried {model_warns} time{}.", if model_warns == 1 { "" } else { "s" }));
    }
    if !tool_fails.is_empty() {
        let mut by: BTreeMap<String, usize> = BTreeMap::new();
        for r in &tool_fails {
            *by.entry(r.data.as_ref().and_then(|d| d["tool"].as_str()).unwrap_or("?").to_string()).or_default() += 1;
        }
        let list: Vec<String> = by.iter().map(|(t, n)| format!("{t} ×{n}")).collect();
        reasons.push(format!("{} step{} failed: {}.", tool_fails.len(), if tool_fails.len() == 1 { "" } else { "s" }, list.join(", ")));
    }
    if !refused.is_empty() {
        reasons.push(format!(
            "{} step{} {} refused (scope, approval or policy); the last: {}",
            refused.len(),
            if refused.len() == 1 { "" } else { "s" },
            if refused.len() == 1 { "was" } else { "were" },
            refused.last().map(|r| r.msg.as_str()).unwrap_or("")
        ));
    }
    if reasons.is_empty() {
        reasons.push(match outcome {
            "done" => "It finished: nothing went wrong that was recorded.".into(),
            "unknown" => "No records were kept for this run.".into(),
            _ => "Nothing recorded explains it.".into(),
        });
    }
    let timeline: Vec<&&Record> = chrono.iter().filter(|r| r.level >= Level::Warn).rev().take(12).collect();
    serde_json::json!({ "outcome": outcome, "reasons": reasons, "problems": timeline })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_never_reach_the_log() {
        for (raw, gone) in [
            ("Authorization: Bearer abcdef1234567890", "abcdef1234567890"),
            ("curl -H 'Cookie: sid=s3cr3t' https://x.test", "s3cr3t"),
            ("{\"password\": \"hunter22\"}", "hunter22"),
            ("key sk-cnor-ABCDEFGH12345678 used", "ABCDEFGH12345678"),
            ("token=eyJhbGciOiJI.eyJzdWIiOiIx.c2lnbmF0dXJl", "c2lnbmF0dXJl"),
            ("https://admin:pa55w0rd@shop.test/", "pa55w0rd"),
        ] {
            let out = redact(raw);
            assert!(!out.contains(gone), "{raw} → {out}");
        }
        // A token-shaped value, built here so no token-like literal sits in the source.
        let fake_token = format!("{}_{}", "ghp", "abcdefghijklmnopqrstuvwxyz0123");
        assert!(!redact(&fake_token).contains(&fake_token));
        assert_eq!(redact("GET /api/orders/7 → 403"), "GET /api/orders/7 → 403", "ordinary text is untouched");
        let mut v = serde_json::json!({ "headers": { "X-Api-Key": "k1", "Accept": "*/*" }, "note": "password=abc" });
        redact_value(&mut v);
        assert_eq!(v["headers"]["X-Api-Key"], "[redacted]");
        assert_eq!(v["headers"]["Accept"], "*/*");
        assert!(!v["note"].as_str().unwrap().contains("abc"));
        assert!(redact(&"é".repeat(FIELD_MAX)).contains("more bytes"), "long text is cut on a character boundary");
    }

    #[test]
    fn records_go_to_a_file_per_day_and_read_back_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let d = Diag::new(dir.path().to_path_buf());
        let ctx = RunCtx { run: "r1".into(), user: Some("u1".into()), ..Default::default() };
        d.write(Record::new(Level::Info, "run", "start").ctx(&ctx));
        d.write(Record::new(Level::Warn, "model", "slow").msg("still waiting").ctx(&ctx));
        d.write(Record::new(Level::Error, "tool", "failed").msg("password=x").ctx(&ctx).data(serde_json::json!({ "tool": "Browser" })));
        d.write(Record::new(Level::Info, "api", "request").user(Some("u2".into())));
        let today = dir.path().join(format!("{}.jsonl", day_of(now())));
        let text = std::fs::read_to_string(&today).unwrap();
        assert_eq!(text.lines().count(), 4);
        assert!(!text.contains("password=x"), "redacted on the way in");
        let all = d.query(&Filter { days: 1, ..Default::default() }, 100);
        assert_eq!(all[0].event, "request", "newest first");
        let warn = d.query(&Filter { days: 1, level: Some(Level::Warn), ..Default::default() }, 100);
        assert_eq!(warn.len(), 2);
        let mine = d.query(&Filter { days: 1, user: Some("u1".into()), ..Default::default() }, 100);
        assert_eq!(mine.len(), 3, "a reader sees only their own records");
        let q = d.query(&Filter { days: 1, q: Some("browser".into()), ..Default::default() }, 100);
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn old_days_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join(format!("{}.jsonl", day_of(now() - 40.0 * 86_400.0)));
        let recent = dir.path().join(format!("{}.jsonl", day_of(now() - 2.0 * 86_400.0)));
        std::fs::write(&old, "{}\n").unwrap();
        std::fs::write(&recent, "{}\n").unwrap();
        let _ = Diag::new(dir.path().to_path_buf());
        assert!(!old.exists() && recent.exists());
    }

    #[test]
    fn a_summary_and_a_why_say_what_happened() {
        let ctx = RunCtx { run: "r1".into(), ..Default::default() };
        let mut recs = vec![
            Record::new(Level::Info, "run", "start").ctx(&ctx),
            Record::new(Level::Info, "model", "call").ctx(&ctx).ms(1200),
            Record::new(Level::Error, "model", "call").ctx(&ctx).msg("timed out"),
            Record::new(Level::Warn, "model", "slow").ctx(&ctx).msg("still waiting (60s)"),
            Record::new(Level::Warn, "tool", "failed").ctx(&ctx).data(serde_json::json!({ "tool": "WebFetch" })),
            Record::new(Level::Info, "tool", "ok").ctx(&ctx).data(serde_json::json!({ "tool": "Browser" })),
            Record::new(Level::Warn, "scope", "refused").ctx(&ctx).msg("evil.test is outside the scope"),
            Record::new(Level::Warn, "run", "end").ctx(&ctx).msg("30 minutes").ms(1_800_000).data(serde_json::json!({ "outcome": "paused" })),
        ];
        for (i, r) in recs.iter_mut().enumerate() {
            r.ts = 1000.0 + i as f64;
        }
        let s = summarize(&recs);
        assert_eq!(s["runs"]["outcomes"]["paused"], 1);
        assert_eq!(s["model"]["calls"], 2);
        assert_eq!(s["model"]["errors"], 1);
        assert_eq!(s["model"]["median_ms"], 1200);
        assert_eq!(s["tools"]["failures"][0]["tool"], "WebFetch");
        assert_eq!(s["refusals"]["scope"], 1);
        let w = why(&recs);
        assert_eq!(w["outcome"], "paused");
        let reasons = w["reasons"].to_string();
        assert!(reasons.contains("limit (30 minutes)"), "{reasons}");
        assert!(reasons.contains("failed 1 time (last: timed out)"), "{reasons}");
        assert!(reasons.contains("WebFetch ×1"), "{reasons}");
        assert!(reasons.contains("outside the scope"), "{reasons}");
        assert_eq!(why(&[])["reasons"][0], "No records were kept for this run.");
    }
}

// ── model calls ──────────────────────────────────────────────────────────────

use cn_core::auth::inference::{ChatMessage, InferenceError, StreamSidechannel, Tool as ApiTool};
use cn_core::tools::completer::CompletionOutput;
use cn_core::tools::Completer;

/// A run's model client that also records each call: how long it took, and
/// how it failed if it did.
pub struct TimedCompleter {
    inner: Arc<dyn Completer>,
    ctx: RunCtx,
}

impl TimedCompleter {
    pub fn new(inner: Arc<dyn Completer>, ctx: RunCtx) -> Self {
        Self { inner, ctx }
    }

    fn done<T>(&self, started: std::time::Instant, messages: usize, out: &Result<T, InferenceError>) {
        let ms = started.elapsed().as_millis() as u64;
        let rec = match out {
            Ok(_) => Record::new(Level::Info, "model", "call"),
            Err(e) => Record::new(Level::Error, "model", "call").msg(e.to_string()),
        };
        record(rec.ctx(&self.ctx).ms(ms).data(serde_json::json!({ "messages": messages })));
    }
}

#[async_trait::async_trait]
impl Completer for TimedCompleter {
    async fn complete(&self, messages: &[ChatMessage]) -> Result<String, InferenceError> {
        let t = std::time::Instant::now();
        let out = self.inner.complete(messages).await;
        self.done(t, messages.len(), &out);
        out
    }

    async fn complete_streaming(
        &self,
        messages: &[ChatMessage],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
    ) -> Result<String, InferenceError> {
        let t = std::time::Instant::now();
        let out = self.inner.complete_streaming(messages, on_token).await;
        self.done(t, messages.len(), &out);
        out
    }

    async fn complete_native(&self, messages: &[ChatMessage], tools: &[ApiTool]) -> Result<CompletionOutput, InferenceError> {
        let t = std::time::Instant::now();
        let out = self.inner.complete_native(messages, tools).await;
        self.done(t, messages.len(), &out);
        out
    }

    async fn complete_streaming_tools(
        &self,
        messages: &[ChatMessage],
        tools: &[ApiTool],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
        side: StreamSidechannel,
    ) -> Result<String, InferenceError> {
        let t = std::time::Instant::now();
        let out = self.inner.complete_streaming_tools(messages, tools, on_token, side).await;
        self.done(t, messages.len(), &out);
        out
    }

    fn require_tool_next(&self) {
        self.inner.require_tool_next();
    }
}
