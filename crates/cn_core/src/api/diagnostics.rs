//! Desktop diagnostics sink — crashes, run failures, and user-submitted issues
//! → the cloud, so the team can see what's breaking in the wild and improve the
//! app. This is the client half; the backend endpoint spec is queued for the
//! server.
//!
//! `POST https://cyberneurova.ai/api/oauth/v1/diagnostics`
//! `Authorization: Bearer cnat_…`  ·  `X-Client-Type: desktop`
//!
//! PRIVACY: reports carry the ERROR + environment metadata (app version, OS,
//! arch, the surface/model in play) and — only for a user-submitted issue — the
//! text the user chose to write. They do NOT auto-attach the user's prompts,
//! chat content, or file contents. Auto crash/error reports are gated on the
//! `diagnostics_enabled` preference (opt-out; a Settings toggle turns it off).

use std::time::Duration;

const DIAGNOSTICS_URL: &str = "https://cyberneurova.ai/api/oauth/v1/diagnostics";

/// One diagnostic report. `kind` is `"crash"` (a panic), `"error"` (a handled
/// run/inference failure), or `"issue"` (user pressed "Report a problem").
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DiagnosticReport {
    pub kind: String,
    /// The panic/error message, or the user's problem description.
    pub message: String,
    pub app_version: String,
    /// `"windows"` / `"macos"` / `"linux"`.
    pub os: String,
    pub arch: String,
    /// The surface in play when it happened (`chat`/`code`/`research`), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface: Option<String>,
    /// The active model id, if known (helps correlate model-specific failures).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Structured technical context — panic location, error kind, a short
    /// backtrace snippet. NOT user prompts/content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    /// Only set for `kind == "issue"` — the free-text the user typed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_note: Option<String>,
    /// Optional contact email the user left, so the team can follow up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
    /// Client-generated UTC timestamp (`%Y-%m-%dT%H:%M:%SZ`), so a crash captured
    /// offline and sent on the next launch keeps its real time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurred_at: Option<String>,
}

impl DiagnosticReport {
    /// Fill the environment fields (version/os/arch) for a report of `kind` with
    /// `message`. Callers add surface/model/context/user_note as available.
    pub fn new(kind: &str, message: impl Into<String>) -> Self {
        DiagnosticReport {
            kind: kind.to_string(),
            message: message.into(),
            // The APP's version (0.1.15…), not cn_core's crate version (0.1.0).
            app_version: super::app_version(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            surface: None,
            model: None,
            context: None,
            user_note: None,
            contact: None,
            occurred_at: None,
        }
    }
}

/// What a report may carry once it leaves this computer. An automatic one (`crash`,
/// `error`) goes through [`crate::scrub::for_report`] whole: the user didn't write it
/// and hasn't read it. An `issue` keeps the words they typed, and its log tail (the
/// form tells them it's attached) has secrets removed.
fn scrubbed(report: &DiagnosticReport) -> DiagnosticReport {
    let mut r = report.clone();
    if r.kind == "issue" {
        r.context = r.context.as_deref().map(crate::scrub::for_log_tail);
    } else {
        r.message = crate::scrub::for_report(&r.message);
        r.context = r.context.as_deref().map(crate::scrub::for_report);
    }
    r
}

/// Submit a diagnostic report. Blocking (keyring token + refresh) — call from
/// `tokio::task::spawn_blocking`. Best-effort: a failure just returns `Err` for
/// the caller to log; diagnostics must never disrupt the app.
pub fn submit_diagnostic_blocking(report: &DiagnosticReport) -> Result<(), String> {
    let report = &scrubbed(report);
    let (_user_id, token) = crate::auth::get_fresh_access_token_blocking()
        .map_err(|e| format!("auth: {e:?}"))?;
    let client = reqwest::blocking::Client::builder()
        .user_agent(crate::api::user_agent())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(DIAGNOSTICS_URL)
        .bearer_auth(&token)
        .header("X-Client-Type", "desktop")
        .json(report)
        .send()
        .map_err(|e| e.to_string())?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("diagnostics HTTP {}", resp.status()))
    }
}

/// Where crash records are staged on disk until they can be sent. A crash can't
/// reliably do network I/O from the panic hook (the runtime may be unwinding), so
/// we WRITE it here and submit on the NEXT launch.
fn crashes_dir() -> std::path::PathBuf {
    crate::paths::data_dir().join("crashes")
}

/// Called from the panic hook — persist a crash record to disk. Best-effort and
/// panic-free (a panic in the panic hook would abort the process). Submitted +
/// cleared on the next launch by [`flush_pending_crashes`].
pub fn record_crash(message: &str, context: Option<String>) {
    let dir = crashes_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let mut report = DiagnosticReport::new("crash", message);
    // Mark that this was captured in a prior session (submitted on next launch).
    report.context = Some(match context {
        Some(c) => format!("{c}\n(captured during a previous session)"),
        None => "(captured during a previous session)".to_string(),
    });
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = dir.join(format!("crash-{stamp}.json"));
    // Scrubbed on disk too: a panic message quotes the text it choked on.
    if let Ok(json) = serde_json::to_string(&scrubbed(&report)) {
        let _ = std::fs::write(path, json);
    }
}

/// On startup: submit any staged crash reports, deleting each one that sends.
/// Gated by the caller on the diagnostics consent pref. Blocking (network +
/// keyring) — call from `tokio::task::spawn_blocking`. Never panics.
pub fn flush_pending_crashes() {
    let dir = crashes_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().map_or(false, |x| x == "json") {
            if let Ok(txt) = std::fs::read_to_string(&p) {
                if let Ok(report) = serde_json::from_str::<DiagnosticReport>(&txt) {
                    // Only delete on a successful send, so a transient failure
                    // (offline / not-signed-in) retries next launch.
                    if submit_diagnostic_blocking(&report).is_ok() {
                        let _ = std::fs::remove_file(&p);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_new_fills_environment() {
        let r = DiagnosticReport::new("crash", "boom");
        assert_eq!(r.kind, "crash");
        assert_eq!(r.message, "boom");
        assert!(!r.app_version.is_empty());
        assert!(matches!(r.os.as_str(), "windows" | "macos" | "linux"));
    }

    #[test]
    fn an_automatic_report_is_scrubbed_and_an_issue_keeps_the_users_words() {
        let mut crash = DiagnosticReport::new("crash", r#"parse failed on "my secret text" in /home/ann/notes/x.md"#);
        crash.context = Some(r"at C:\Users\ann\work\a.txt cnat_abc123".into());
        let out = scrubbed(&crash);
        assert!(!out.message.contains("my secret text") && !out.message.contains("/home/ann"), "{}", out.message);
        let ctx = out.context.unwrap();
        assert!(!ctx.contains("ann") && !ctx.contains("cnat_"), "{ctx}");

        let mut issue = DiagnosticReport::new("issue", r#"it broke on "C:\my file.txt""#);
        issue.context = Some("[INFO] x: cnat_abc123 at /tmp/keep/this".into());
        let out = scrubbed(&issue);
        assert_eq!(out.message, r#"it broke on "C:\my file.txt""#);
        assert_eq!(out.context.unwrap(), "[INFO] x: [redacted] at /tmp/keep/this");
    }

    #[test]
    fn serializes_without_none_fields() {
        let r = DiagnosticReport::new("error", "x");
        let j = serde_json::to_string(&r).unwrap();
        // Optional None fields are omitted (clean payload).
        assert!(!j.contains("user_note"));
        assert!(!j.contains("surface"));
        assert!(j.contains("\"kind\":\"error\""));
    }
}
