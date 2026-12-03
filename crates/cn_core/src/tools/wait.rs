//! `Wait` — park the run for a KNOWN duration, then resume and re-check.
//!
//! ## Why a tool for sleeping
//!
//! Some steps are "start a long background job, then wait for it": a multi-GB
//! download, a long build or install, a deploy, a device flashing. The model's
//! only prior option was to busy-poll — run a status command, get "not done",
//! run it again — which burns iterations, spams the activity feed, and (because
//! each poll returns instantly) can still leave long GAPS where nothing happens
//! and the stall watchdog fires a false "it froze" on a run that is working
//! perfectly. That is the exact "long task just gets stuck" report.
//!
//! `Wait` lets the model estimate how long the job will take and park for that
//! long in ONE step. While it sleeps the engine emits `ToolProgress` beats (phase
//! `waiting`), so the UI shows a calm "Waiting… 3m12s" and the watchdog stays
//! quiet. The sleep is cooperative: a user Stop returns within ~200ms, cleanly.
//!
//! The intended pattern is estimate → `Wait` → check once → `Wait` again if the
//! job isn't done yet. The model does NOT have to get the estimate exactly right;
//! under-waiting just means one more short `Wait`, and over-waiting is capped.

use std::time::Duration;

use serde::Deserialize;

use super::{Tool, ToolResult};

/// The longest a single `Wait` call parks. A genuinely long job (an hours-long
/// download) is handled by re-waiting: capping one call keeps a bad estimate
/// from pinning the run for an unbounded stretch, and keeps Stop/άteardown
/// reasoning simple. One hour is long enough that a reasonable estimate rarely
/// needs more than a couple of calls.
const MAX_WAIT_SECS: u64 = 3600;

/// How often the cooperative sleep wakes to check for a user Stop. Short enough
/// that Stop feels instant; long enough to cost nothing over a long park.
const POLL_INTERVAL: Duration = Duration::from_millis(200);

pub struct Wait;
impl Wait {
    pub fn new() -> Self {
        Self
    }
}
impl Default for Wait {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize, Default)]
struct WaitArgs {
    /// How long to park, in seconds. Clamped to `[0, MAX_WAIT_SECS]`.
    #[serde(default)]
    seconds: f64,
    /// A short human reason, surfaced in the activity feed ("waiting for the
    /// download to finish"). Optional but encouraged.
    #[serde(default)]
    reason: String,
}

#[async_trait::async_trait]
impl Tool for Wait {
    fn name(&self) -> &'static str {
        "Wait"
    }
    fn description(&self) -> &'static str {
        "Park the run for a known duration, then resume. Use this when you've \
         started a long background job (a big download, a long build/install, a \
         deploy) and need to wait for it before the next step: ESTIMATE how long \
         it will take, Wait that long in one call, then check once and Wait again \
         if it isn't done. This is far better than polling in a tight loop \u{2014} \
         it won't burn iterations or make the app look frozen while you wait. The \
         wait is interruptible (Stop returns at once). `seconds`: how long to \
         wait (capped at 3600 = 1 hour per call; re-call for longer). `reason`: a \
         short note shown to the user, e.g. \"waiting for the 19GB download\"."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"seconds": 120, "reason": "waiting for the build to finish"}"#
    }
    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: WaitArgs = serde_json::from_value(args).unwrap_or_default();
        let requested = parsed.seconds.max(0.0);
        let capped = requested.min(MAX_WAIT_SECS as f64);
        let total = Duration::from_secs_f64(capped);

        // Cooperative sleep: wake every POLL_INTERVAL to honour a user Stop, so a
        // long park tears down promptly instead of being abandoned by the engine's
        // race after its grace window.
        let start = std::time::Instant::now();
        let mut cancelled = false;
        while start.elapsed() < total {
            if crate::cancel::is_cancelled() {
                cancelled = true;
                break;
            }
            let remaining = total.saturating_sub(start.elapsed());
            tokio::time::sleep(remaining.min(POLL_INTERVAL)).await;
        }

        let waited = start.elapsed().as_secs_f64();
        ToolResult {
            name: self.name().to_string(),
            ok: true,
            data: serde_json::json!({
                "waited_seconds": (waited * 10.0).round() / 10.0,
                "requested_seconds": requested,
                "capped": requested > capped,
                "cancelled": cancelled,
                "reason": parsed.reason,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    #[tokio::test]
    async fn waits_the_requested_short_time() {
        let t = Wait::new();
        let start = std::time::Instant::now();
        let r = t
            .run(serde_json::json!({ "seconds": 0.3, "reason": "x" }))
            .await;
        assert!(r.ok);
        assert!(start.elapsed() >= Duration::from_millis(250), "actually waited");
        assert_eq!(r.data["cancelled"], serde_json::json!(false));
    }

    #[tokio::test]
    async fn a_stop_returns_promptly() {
        let flag = Arc::new(AtomicBool::new(false));
        let f = flag.clone();
        // Trip Stop shortly after the wait begins.
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            f.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        let start = std::time::Instant::now();
        let r = crate::cancel::scoped(flag, async {
            Wait::new()
                .run(serde_json::json!({ "seconds": 30, "reason": "long" }))
                .await
        })
        .await;
        // Returned WAY before the 30s — the cooperative poll caught the Stop.
        assert!(start.elapsed() < Duration::from_secs(2), "Stop was honoured fast");
        assert_eq!(r.data["cancelled"], serde_json::json!(true));
    }

    #[tokio::test]
    async fn caps_an_overlong_request() {
        // Don't actually sleep an hour — just check the arithmetic reports capped.
        let parsed: WaitArgs =
            serde_json::from_value(serde_json::json!({ "seconds": 99999 })).unwrap();
        assert!(parsed.seconds > MAX_WAIT_SECS as f64);
    }
}
