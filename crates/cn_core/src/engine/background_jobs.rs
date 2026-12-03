//! A run's background SHELL jobs, shared with the host: the desktop rail and the
//! phone's "N running tasks" sheet list them, and the user can stop ONE.
//!
//! The engine registers a job when it starts (`ShellExec {background: true}`),
//! updates it on a restart, and finishes it when its result comes back. Each job
//! has its own stop flag; a run Stop sets every job's flag too (see
//! [`super::run_headless`]). A job the USER stopped is reported to the model as
//! such, so it doesn't restart or re-run it.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::job_log::{JobLog, JobLogRead};

/// One background job, as the host renders it.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundJobInfo {
    /// Per-run job number (the `background_job` the model sees).
    pub job: u64,
    /// The command (first line, at most 200 chars).
    pub label: String,
    /// `running` | `restarting` | `completed` | `failed` | `stalled` | `stopped`.
    pub state: &'static str,
    pub started_at_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    pub restarts: u32,
}

struct Entry {
    info: BackgroundJobInfo,
    stop: Arc<AtomicBool>,
    user_stopped: bool,
    /// What it printed. `None` once it has ended and newer ended jobs took its place.
    log: Option<Arc<JobLog>>,
}

/// Ended jobs per run whose output is kept: a run that churns through hundreds of
/// short commands can't hold hundreds of logs. Running jobs always keep theirs.
const ENDED_LOGS_KEPT: usize = 8;

fn is_live(info: &BackgroundJobInfo) -> bool {
    matches!(info.state, "running" | "restarting")
}

/// The run's job table. Cheap to clone (shared); hand one to the run with
/// [`super::HeadlessConfig::with_background_jobs`] and keep a clone to list/stop.
#[derive(Clone, Default)]
pub struct BackgroundJobs {
    inner: Arc<Mutex<BTreeMap<u64, Entry>>>,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl BackgroundJobs {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, Entry>> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Every job of the run, oldest first.
    pub fn list(&self) -> Vec<BackgroundJobInfo> {
        self.lock().values().map(|e| e.info.clone()).collect()
    }

    /// The user stops one job. `true` if it was running and is now stopping;
    /// `false` if there's no such job or it already ended.
    pub fn cancel(&self, job: u64) -> bool {
        let mut g = self.lock();
        match g.get_mut(&job) {
            Some(e) if matches!(e.info.state, "running" | "restarting") => {
                e.user_stopped = true;
                e.stop.store(true, Ordering::SeqCst);
                true
            }
            _ => false,
        }
    }

    /// What one job has printed after `since`, at most the last `max` bytes of it.
    /// `None` for an unknown job, or one too old to still have its output.
    pub fn read_log(&self, job: u64, since: u64, max: usize) -> Option<JobLogRead> {
        let log = self.lock().get(&job)?.log.clone()?;
        Some(log.read(since, max))
    }

    /// The log a job's output goes to.
    pub(crate) fn log(&self, job: u64) -> Option<Arc<JobLog>> {
        self.lock().get(&job)?.log.clone()
    }

    /// Register a started job; returns its stop flag and what to emit.
    pub fn start(&self, job: u64, label: String) -> (Arc<AtomicBool>, BackgroundJobInfo) {
        self.start_with_log(job, label, Arc::new(JobLog::default()))
    }

    /// [`Self::start`] for a command already running, whose log has its output so far.
    pub(crate) fn start_with_log(&self, job: u64, label: String, log: Arc<JobLog>) -> (Arc<AtomicBool>, BackgroundJobInfo) {
        let stop = Arc::new(AtomicBool::new(false));
        let info = BackgroundJobInfo {
            job,
            label,
            state: "running",
            started_at_ms: now_ms(),
            ended_at_ms: None,
            exit_code: None,
            restarts: 0,
        };
        self.lock().insert(job, Entry { info: info.clone(), stop: stop.clone(), user_stopped: false, log: Some(log) });
        (stop, info)
    }

    /// A restart (after a failure or a stall).
    pub(crate) fn restarted(&self, job: u64, restarts: u32) -> Option<BackgroundJobInfo> {
        let mut g = self.lock();
        let e = g.get_mut(&job)?;
        e.info.state = "restarting";
        e.info.restarts = restarts;
        Some(e.info.clone())
    }

    /// The job's result came back. Sets the final state and, when the USER
    /// stopped it, says so in the result the model reads.
    pub fn finish(&self, job: u64, result: &mut crate::tools::ToolResult) -> Option<BackgroundJobInfo> {
        let mut g = self.lock();
        let e = g.get_mut(&job)?;
        let status = result.data.get("status").and_then(|v| v.as_str()).unwrap_or("");
        e.info.state = if e.user_stopped {
            "stopped"
        } else {
            match status {
                "exited" => "completed",
                "stalled" => "stalled",
                "stopped" => "stopped",
                // Returned while the process keeps running (a server).
                "still_running" => "running",
                _ if result.ok => "completed",
                _ => "failed",
            }
        };
        if e.info.state != "running" {
            e.info.ended_at_ms = Some(now_ms());
        }
        e.info.exit_code = result.data.get("exit_code").and_then(|v| v.as_i64());
        if let Some(r) = result.data.get("restarts").and_then(|v| v.as_u64()) {
            e.info.restarts = r as u32;
        }
        if e.user_stopped {
            if let Some(obj) = result.data.as_object_mut() {
                obj.insert("stopped_by".into(), "user".into());
                obj.insert(
                    "note".into(),
                    "The USER stopped this job. Don't restart or re-run it unless they ask; carry on without it.".into(),
                );
            }
        }
        if let Some(log) = &e.log {
            log.close();
            // Nothing came through the pipes (it couldn't start, or the sandbox ran
            // it and handed everything back at the end): the result has what there is.
            if log.is_empty() {
                for key in ["stdout", "stderr", "error"] {
                    if let Some(text) = result.data.get(key).and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                        log.note(text.trim_end());
                    }
                }
            }
        }
        let info = e.info.clone();
        // The oldest ended jobs give their output up; newest job numbers stay.
        let ended: Vec<u64> = g.iter().filter(|(_, e)| !is_live(&e.info) && e.log.is_some()).map(|(job, _)| *job).collect();
        for old in &ended[..ended.len().saturating_sub(ENDED_LOGS_KEPT)] {
            if let Some(e) = g.get_mut(old) {
                e.log = None;
            }
        }
        Some(info)
    }

    /// One job's current state.
    pub(crate) fn get(&self, job: u64) -> Option<BackgroundJobInfo> {
        self.lock().get(&job).map(|e| e.info.clone())
    }
}

/// What a background command is shown as: its first line, at most 200 chars.
pub(crate) fn job_label(args: &serde_json::Value) -> String {
    let cmd = args.get("command").and_then(|v| v.as_str()).unwrap_or("").trim();
    let first = cmd.lines().next().unwrap_or("");
    let mut label: String = first.chars().take(200).collect();
    if first.chars().count() > 200 || cmd.lines().count() > 1 {
        label.push('\u{2026}');
    }
    label
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job_log::LogStream;

    fn result(status: &str, ok: bool) -> crate::tools::ToolResult {
        crate::tools::ToolResult {
            name: "ShellExec".into(),
            ok,
            data: serde_json::json!({ "status": status, "exit_code": if ok { 0 } else { 1 }, "restarts": 0 }),
        }
    }

    #[test]
    fn a_job_runs_restarts_and_finishes() {
        let jobs = BackgroundJobs::new();
        let (_stop, info) = jobs.start(1, "npm run dev".into());
        assert_eq!(info.state, "running");
        assert_eq!(jobs.restarted(1, 1).unwrap().state, "restarting");
        let mut r = result("exited", true);
        let done = jobs.finish(1, &mut r).unwrap();
        assert_eq!(done.state, "completed");
        assert!(done.ended_at_ms.is_some());
        assert_eq!(jobs.list().len(), 1);
    }

    #[test]
    fn the_user_stops_one_job_and_the_model_is_told() {
        let jobs = BackgroundJobs::new();
        let (stop_a, _) = jobs.start(1, "server".into());
        let (stop_b, _) = jobs.start(2, "watcher".into());
        assert!(jobs.cancel(1));
        assert!(stop_a.load(Ordering::SeqCst) && !stop_b.load(Ordering::SeqCst), "only that one");
        let mut r = result("stopped", false);
        let done = jobs.finish(1, &mut r).unwrap();
        assert_eq!(done.state, "stopped");
        assert_eq!(r.data["stopped_by"], "user");
        assert!(r.data["note"].as_str().unwrap().contains("Don't restart"));
        assert!(!jobs.cancel(1), "already ended");
        assert!(!jobs.cancel(9), "no such job");
    }

    /// Its output is there while it runs and after it ends, by cursor.
    #[test]
    fn a_job_log_reads_live_and_after_the_end() {
        let jobs = BackgroundJobs::new();
        jobs.start(1, "build".into());
        let log = jobs.log(1).unwrap();
        log.push(LogStream::Out, "compiling 語\n".as_bytes());
        let first = jobs.read_log(1, 0, 1024).unwrap();
        assert_eq!(first.text, "compiling 語\n");
        log.push(LogStream::Err, b"warning\n");
        assert_eq!(jobs.read_log(1, first.next, 1024).unwrap().text, "warning\n");
        let mut r = result("exited", true);
        jobs.finish(1, &mut r).unwrap();
        assert_eq!(jobs.read_log(1, 0, 1024).unwrap().text, "compiling 語\nwarning\n", "still readable");
        assert!(jobs.read_log(9, 0, 1024).is_none(), "no such job");
    }

    /// A job that printed nothing but failed still says why in its log.
    #[test]
    fn a_job_that_could_not_start_has_its_error_in_the_log() {
        let jobs = BackgroundJobs::new();
        jobs.start(1, "x".into());
        let mut r = crate::tools::ToolResult {
            name: "ShellExec".into(),
            ok: false,
            data: serde_json::json!({ "error": "spawn failed: no such shell" }),
        };
        jobs.finish(1, &mut r).unwrap();
        assert_eq!(jobs.read_log(1, 0, 1024).unwrap().text, "spawn failed: no such shell\n");
    }

    /// A run of many short commands keeps the newest logs and every running one.
    #[test]
    fn only_the_newest_ended_logs_are_kept() {
        let jobs = BackgroundJobs::new();
        jobs.start(1, "server".into());
        let total = ENDED_LOGS_KEPT as u64 + 3;
        for job in 2..2 + total {
            jobs.start(job, "short".into());
            jobs.finish(job, &mut result("exited", true)).unwrap();
        }
        assert!(jobs.read_log(1, 0, 16).is_some(), "still running");
        assert!(jobs.read_log(2, 0, 16).is_none(), "the oldest ended one gave it up");
        assert!(jobs.read_log(1 + total, 0, 16).is_some(), "the newest kept it");
        let kept = (2..2 + total).filter(|j| jobs.read_log(*j, 0, 16).is_some()).count();
        assert_eq!(kept, ENDED_LOGS_KEPT);
        assert_eq!(jobs.list().len() as u64, total + 1, "the rows stay");
    }

    #[test]
    fn a_failed_job_is_failed_and_labels_are_bounded() {
        let jobs = BackgroundJobs::new();
        jobs.start(1, "x".into());
        let mut r = result("failed", false);
        assert_eq!(jobs.finish(1, &mut r).unwrap().state, "failed");
        let long = "é".repeat(300);
        let l = job_label(&serde_json::json!({ "command": format!("{long}\nsecond line") }));
        assert_eq!(l.chars().count(), 201, "200 chars + ellipsis, char-safe");
    }
}
