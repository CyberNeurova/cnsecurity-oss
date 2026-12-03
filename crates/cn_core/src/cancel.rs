//! Ambient cancellation for the duration of one tool call.
//!
//! The engine polls [`HeadlessConfig::cancel`](crate::engine::HeadlessConfig)
//! every 150ms while it waits on the model, and again *between* queued tool
//! calls — but it had no way to reach *inside* a tool that was already running.
//! That was the "Stop does nothing" bug users hit hardest: `ShellExec` accepts
//! `timeout_seconds` up to 600 and `RunTests` up to 900, so pressing Stop while
//! `npm install` or a test suite was running left the UI showing "stopping" for
//! up to fifteen minutes while the run ground on.
//!
//! Plumbing a `cancel` argument through [`Tool::run`](crate::tools::Tool) would
//! touch all 33 tools for the benefit of the two or three that block for
//! minutes. Instead the engine SCOPES the flag around each tool call as a task
//! local, and a long-running tool polls [`is_cancelled`] in its own wait loop —
//! so it can tear down properly (kill the child process, abort its reader
//! tasks) instead of being abandoned mid-flight and leaking an orphan.
//!
//! Two important limits:
//!
//! - Task locals do NOT propagate into `tokio::spawn`. A tool that moves its
//!   work onto a spawned task must read the flag before spawning and carry the
//!   `Arc` in explicitly.
//! - This is cooperative. A tool that never polls is still abandoned by the
//!   engine's own race; the task local only lets a tool exit *cleanly*.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

tokio::task_local! {
    /// The cancel flag for the tool call running in this task, if any.
    static TOOL_CANCEL: Arc<AtomicBool>;
}

/// Run `fut` with `flag` installed as the ambient cancel token, so anything it
/// calls can observe a user Stop via [`is_cancelled`].
pub async fn scoped<F>(flag: Arc<AtomicBool>, fut: F) -> F::Output
where
    F: std::future::Future,
{
    TOOL_CANCEL.scope(flag, fut).await
}

/// Whether the current task is running under a cancel token that has been
/// tripped. `false` when no token is installed (a library caller, a test, a
/// non-cancellable run) — so an unscoped tool behaves exactly as before.
pub fn is_cancelled() -> bool {
    TOOL_CANCEL
        .try_with(|c| c.load(Ordering::Relaxed))
        .unwrap_or(false)
}

/// A clone of the ambient cancel token, for a tool that needs to hand it to a
/// spawned task (task locals don't cross a `tokio::spawn` boundary).
pub fn current() -> Option<Arc<AtomicBool>> {
    TOOL_CANCEL.try_with(Arc::clone).ok()
}

/// Why the app (not the person) tripped a run's flag: quitting, updating, signing
/// out. A tool's "stopped" message read "stopped by the user" whatever the cause,
/// so the model told the person they had stopped work they never touched.
static REASONS: std::sync::Mutex<Vec<(std::sync::Weak<AtomicBool>, &'static str)>> = std::sync::Mutex::new(Vec::new());

/// Trip `flag` because of `why` (a short clause: "the app was updating"). The first
/// reason given for a flag stays; a flag the person already stopped keeps no reason.
pub fn stop_because(flag: &Arc<AtomicBool>, why: &'static str) {
    let mut reasons = REASONS.lock().unwrap_or_else(|p| p.into_inner());
    reasons.retain(|(w, _)| w.strong_count() > 0);
    let known = reasons.iter().any(|(w, _)| w.upgrade().is_some_and(|f| Arc::ptr_eq(&f, flag)));
    if !flag.load(Ordering::SeqCst) && !known {
        reasons.push((Arc::downgrade(flag), why));
    }
    flag.store(true, Ordering::SeqCst);
}

/// The reason the app gave for tripping `flag`, if it did.
pub fn reason_of(flag: &Arc<AtomicBool>) -> Option<&'static str> {
    REASONS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .find(|(w, _)| w.upgrade().is_some_and(|f| Arc::ptr_eq(&f, flag)))
        .map(|(_, why)| *why)
}

/// How a stopped tool says it stopped: "stopped by the user", or "stopped by the
/// app (the app was updating)" when the app did it. Both start with "stopped by the".
pub fn stop_phrase_for(flag: Option<&Arc<AtomicBool>>) -> String {
    match flag.and_then(reason_of) {
        Some(why) => format!("stopped by the app ({why})"),
        None => "stopped by the user".to_string(),
    }
}

/// [`stop_phrase_for`] the tool call running in this task.
pub fn stop_phrase() -> String {
    stop_phrase_for(current().as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_stop_says_who_did_it() {
        let user = Arc::new(AtomicBool::new(false));
        user.store(true, Ordering::SeqCst);
        assert_eq!(stop_phrase_for(Some(&user)), "stopped by the user");

        let app = Arc::new(AtomicBool::new(false));
        stop_because(&app, "the app was updating");
        stop_because(&app, "the app was closing");
        assert!(app.load(Ordering::SeqCst));
        assert_eq!(stop_phrase_for(Some(&app)), "stopped by the app (the app was updating)");
        let seen = scoped(app.clone(), async { stop_phrase() }).await;
        assert_eq!(seen, "stopped by the app (the app was updating)");

        // Already stopped by the person: the app's later stop doesn't relabel it.
        stop_because(&user, "the app was closing");
        assert_eq!(stop_phrase_for(Some(&user)), "stopped by the user");
    }

    #[tokio::test]
    async fn unscoped_is_never_cancelled() {
        // A tool called outside a run must not think it was stopped.
        assert!(!is_cancelled());
        assert!(current().is_none());
    }

    #[tokio::test]
    async fn scoped_observes_the_flag() {
        let flag = Arc::new(AtomicBool::new(false));
        let f = flag.clone();
        scoped(flag.clone(), async move {
            assert!(!is_cancelled(), "not stopped yet");
            f.store(true, Ordering::Relaxed);
            assert!(is_cancelled(), "Stop is visible to the running tool");
        })
        .await;
        // The scope ends with the call — it never leaks to the next tool.
        assert!(!is_cancelled());
    }

    #[tokio::test]
    async fn current_hands_the_token_to_a_spawned_task() {
        let flag = Arc::new(AtomicBool::new(true));
        let seen = scoped(flag, async {
            let carried = current().expect("token is visible in scope");
            tokio::spawn(async move { carried.load(Ordering::Relaxed) })
                .await
                .unwrap()
        })
        .await;
        assert!(seen, "an explicitly carried token crosses the spawn boundary");
    }
}
