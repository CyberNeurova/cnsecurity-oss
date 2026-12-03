//! Updating the server without losing anyone's run.
//!
//! `POST /v1/ops/maintenance` pauses every run (each mission saves where it
//! is), refuses new ones, and shows people a notice (`GET /v1/notice`). The
//! runs to carry on are written down, each with its person's sign-in sealed
//! by the saved-logins key, so they survive the restart. `DELETE` ends it, and
//! so does the next start of the server: the new build resumes every run
//! that was paused.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{auth, plan, project_api, projects, App, ErrorResp, ScanEvent, ScanStatus};

type Fail = (StatusCode, Json<ErrorResp>);

/// What people see while the server is being updated, when the operator gives no text.
pub(crate) const DEFAULT_MESSAGE: &str =
    "CN Security is being updated. Running scans are paused and carry on by themselves in a few minutes.";

/// What a paused run is told in its own feed.
const RUN_NOTICE: &str = "Paused for a CN Security update. This run carries on by itself when the update is done.";

/// How long a new server waits after starting before it resumes the runs.
const RESUME_AFTER: Duration = Duration::from_secs(20);

/// The longest it then waits for its sandbox self-test to pass. Past that the
/// runs are tried anyway (and fail with the self-test's reason, as before).
const SELFTEST_WAIT: Duration = Duration::from_secs(15 * 60);

/// Whether paused runs may carry on: on a local install (no self-test), or
/// once the self-test has passed (after its no-gateway retest, if it fell back).
fn may_resume(local: bool, report: Option<&crate::selftest::Report>) -> bool {
    local || report.is_some_and(|r| r.ok)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct Notice {
    pub message: String,
    /// Unix seconds.
    pub since: u64,
}

/// A run to carry on after the update.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Held {
    user: Uuid,
    dir: PathBuf,
    session: String,
    run: String,
    /// The person's sign-in, sealed with their key: `s:<cookie>` or `b:<token>`.
    plan: Vec<u8>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Saved {
    notice: Option<Notice>,
    held: Vec<Held>,
}

pub(crate) struct Maintenance {
    path: PathBuf,
    state: Mutex<Saved>,
}

impl Maintenance {
    /// The state a previous server left, if any.
    pub(crate) fn load(path: PathBuf) -> Self {
        let state = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Self { path, state: Mutex::new(state) }
    }

    pub(crate) fn notice(&self) -> Option<Notice> {
        self.state.lock().unwrap().notice.clone()
    }

    fn save(&self, s: &Saved) {
        let text = serde_json::to_string(s).unwrap_or_default();
        let tmp = self.path.with_extension("tmp");
        let written = std::fs::write(&tmp, text).and_then(|_| std::fs::rename(&tmp, &self.path));
        if let Err(e) = written {
            log::error!("[maintenance] not saved at {}: {e}", self.path.display());
        }
    }

    fn begin(&self, message: String) -> Notice {
        let mut s = self.state.lock().unwrap();
        let notice = s.notice.get_or_insert_with(|| Notice { message: message.clone(), since: projects::now() });
        notice.message = message;
        let out = notice.clone();
        self.save(&s);
        out
    }

    fn hold(&self, h: Held) {
        let mut s = self.state.lock().unwrap();
        if !s.held.iter().any(|x| x.run == h.run) {
            s.held.push(h);
        }
        self.save(&s);
    }

    /// End it: the runs to carry on, and no notice any more.
    fn finish(&self) -> Vec<Held> {
        let mut s = self.state.lock().unwrap();
        let held = std::mem::take(&mut s.held);
        s.notice = None;
        let _ = std::fs::remove_file(&self.path);
        held
    }
}

fn seal(app: &App, user: Uuid, auth: &plan::PlanAuth) -> Option<Vec<u8>> {
    let plain = match auth {
        plan::PlanAuth::Session(c) => format!("s:{c}"),
        plan::PlanAuth::Bearer(t) => format!("b:{t}"),
        // The local app has no server to update around.
        plan::PlanAuth::Local => return None,
    };
    app.vault.as_ref()?.seal_for(&user.to_string(), "maintenance-resume", plain.as_bytes()).ok()
}

/// The person a held run belongs to, signed in as they were.
async fn person(app: &App, h: &Held) -> Result<auth::AuthUser, String> {
    let vault = app.vault.as_ref().ok_or("no saved-logins key")?;
    let signin = app.signin.as_ref().ok_or("sign-in is off")?;
    let plain = vault.open_for(&h.user.to_string(), "maintenance-resume", &h.plan)?;
    let plain = String::from_utf8(plain).map_err(|_| "unreadable sign-in")?;
    let (auth, account) = match plain.split_once(':') {
        Some(("s", c)) => (plan::PlanAuth::Session(c.to_string()), signin.account(c)),
        Some(("b", t)) => (plan::PlanAuth::Bearer(t.to_string()), signin.bearer(t).await),
        _ => return Err("unreadable sign-in".into()),
    };
    let a = account.ok_or("signed out since")?;
    if a.user != h.user {
        return Err("the sign-in belongs to someone else".into());
    }
    Ok(auth::AuthUser { user_id: a.user, plan: Some(auth), tier: a.tier, email: a.email, name: a.name })
}

/// End maintenance and carry on every run it paused. Returns (resumed, failed).
pub(crate) async fn finish_and_resume(app: &App) -> (usize, Vec<String>) {
    let held = app.maintenance.finish();
    let (mut resumed, mut failed) = (0, Vec::new());
    for h in held {
        let outcome = match person(app, &h).await {
            Ok(user) => project_api::resume_in(app, &user, h.dir.clone(), &h.session, Default::default(), None)
                .await
                .map(|_| ())
                .map_err(|(_, Json(e))| e.error),
            Err(e) => Err(e),
        };
        match outcome {
            Ok(()) => resumed += 1,
            Err(e) => {
                log::warn!("[maintenance] run {} not resumed: {e}", h.run);
                failed.push(format!("{}: {e}", h.run));
            }
        }
    }
    log::info!("[maintenance] ended: {resumed} run(s) resumed, {} not", failed.len());
    (resumed, failed)
}

/// A new server that finds maintenance on: the update is in, so carry on.
pub(crate) fn resume_after_start(app: App) {
    if app.maintenance.notice().is_none() {
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(RESUME_AFTER).await;
        // Not before the self-test is done: until then every run is refused,
        // and a refused resume loses the run (it took longer than 20 s once
        // the egress gateway was in it).
        let since = std::time::Instant::now();
        while !may_resume(app.local, app.selftest.lock().unwrap_or_else(|p| p.into_inner()).as_ref()) {
            if since.elapsed() >= SELFTEST_WAIT {
                log::warn!("[maintenance] the sandbox self-test hasn't passed after {} min: resuming anyway", SELFTEST_WAIT.as_secs() / 60);
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        finish_and_resume(&app).await;
    });
}

/// The refusal a new run gets during maintenance.
pub(crate) fn refusal(app: &App) -> Option<Fail> {
    app.maintenance.notice().map(|n| crate::err(StatusCode::SERVICE_UNAVAILABLE, n.message))
}

#[derive(Deserialize, Default)]
pub(crate) struct BeginReq {
    #[serde(default)]
    message: Option<String>,
    /// How long to wait for the runs to stop (default 120 s, at most 600 s).
    #[serde(default)]
    wait_secs: Option<u64>,
}

/// `POST /v1/ops/maintenance`: pause every run and show the notice.
#[cfg(feature = "cloud")]
pub(crate) async fn begin(
    State(app): State<App>,
    headers: HeaderMap,
    body: Option<Json<BeginReq>>,
) -> Result<Json<serde_json::Value>, Fail> {
    crate::ops_api::guard(&app, &headers)?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let message = req.message.filter(|m| !m.trim().is_empty()).unwrap_or_else(|| DEFAULT_MESSAGE.into());
    let notice = app.maintenance.begin(message);

    let mut stopping = Vec::new();
    let mut not_held = 0;
    {
        let store = app.store.lock().unwrap();
        for (id, st) in store.iter() {
            if !matches!(st.status, ScanStatus::Pending | ScanStatus::Running) {
                continue;
            }
            st.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
            st.log.send(ScanEvent::Notice { message: RUN_NOTICE.into() });
            stopping.push(id.clone());
            let sealed = st.plan.as_ref().and_then(|p| seal(&app, st.user_id, p));
            match (&st.project_dir, &st.session, sealed) {
                (Some(dir), Some(session), Some(plan)) => app.maintenance.hold(Held {
                    user: st.user_id,
                    dir: dir.clone(),
                    session: session.clone(),
                    run: id.clone(),
                    plan,
                }),
                _ => not_held += 1,
            }
        }
    }

    let wait = Duration::from_secs(req.wait_secs.unwrap_or(120).min(600));
    let started = std::time::Instant::now();
    let still = loop {
        let still = {
            let store = app.store.lock().unwrap();
            stopping
                .iter()
                .filter(|id| store.get(*id).is_some_and(|st| matches!(st.status, ScanStatus::Pending | ScanStatus::Running)))
                .count()
        };
        if still == 0 || started.elapsed() >= wait {
            break still;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    log::info!("[maintenance] on: {} run(s) paused, {still} still stopping, {not_held} can't resume by themselves", stopping.len());
    Ok(Json(serde_json::json!({
        "notice": notice,
        "paused": stopping.len() - still,
        "still_running": still,
        "will_resume": stopping.len() - not_held,
        "not_resumable": not_held,
    })))
}

/// `DELETE /v1/ops/maintenance`: end it now and carry on the paused runs
/// (when the update was called off, or to end it before a restart's own resume).
#[cfg(feature = "cloud")]
pub(crate) async fn end(State(app): State<App>, headers: HeaderMap) -> Result<Json<serde_json::Value>, Fail> {
    crate::ops_api::guard(&app, &headers)?;
    let (resumed, failed) = finish_and_resume(&app).await;
    Ok(Json(serde_json::json!({ "resumed": resumed, "failed": failed })))
}

/// `GET /v1/ops/maintenance`.
#[cfg(feature = "cloud")]
pub(crate) async fn status(State(app): State<App>, headers: HeaderMap) -> Result<Json<serde_json::Value>, Fail> {
    crate::ops_api::guard(&app, &headers)?;
    let s = app.maintenance.state.lock().unwrap();
    Ok(Json(serde_json::json!({ "notice": s.notice, "held": s.held.len() })))
}

/// `GET /v1/notice`, for every page: the update notice, when there is one.
pub(crate) async fn public(State(app): State<App>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "maintenance": app.maintenance.notice() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paused_runs_wait_for_a_passing_self_test() {
        use crate::selftest::Report;
        assert!(!may_resume(false, None), "still testing");
        assert!(!may_resume(false, Some(&Report { ok: false, ..Default::default() })), "failed: retesting");
        assert!(may_resume(false, Some(&Report { ok: true, ..Default::default() })));
        assert!(may_resume(true, None), "a local install has no self-test");
    }

    #[test]
    fn maintenance_survives_a_restart_and_ends_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("maintenance.json");
        let m = Maintenance::load(path.clone());
        assert!(m.notice().is_none());
        let n = m.begin("updating".into());
        m.hold(Held { user: Uuid::nil(), dir: dir.path().into(), session: "s1".into(), run: "r1".into(), plan: vec![1] });
        m.hold(Held { user: Uuid::nil(), dir: dir.path().into(), session: "s1".into(), run: "r1".into(), plan: vec![1] });

        let again = Maintenance::load(path.clone());
        assert_eq!(again.notice(), Some(n));
        let held = again.finish();
        assert_eq!(held.len(), 1, "a run is held once");
        assert!(again.notice().is_none() && !path.exists());
        assert!(Maintenance::load(path).finish().is_empty());
    }
}
