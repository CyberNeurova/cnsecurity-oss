//! Waiting out a lost network, for a turn run from another device.
//!
//! The owner is away and nobody can press Continue, so a run that used up its
//! retries ([`super::HeadlessConfig::wait_for_network`]) doesn't end while the server
//! can't be reached at all: it waits here, then carries on with the same turn. A
//! server that answers but keeps failing the request isn't a lost network, and ends
//! the run as it always did. Stop works throughout, and a beat keeps the run's
//! watchers from calling it stuck.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::time::Instant;

/// The most one run spends waiting, all outages together.
pub(crate) const MAX_WAIT: Duration = Duration::from_secs(4 * 60 * 60);

pub(crate) const WAITING_NOTE: &str = "The network is down. Waiting for it to come back\u{2026}";
pub(crate) const BACK_NOTE: &str = "The network is back. Carrying on\u{2026}";

/// How a wait ended.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum WaitEnd {
    /// The server answered at the first look: the network isn't what's wrong.
    NotLost,
    /// It was down, and now it answers.
    Back,
    Cancelled,
    OutOfTime,
}

#[derive(Clone, Copy)]
pub(crate) struct Pace {
    pub probe_every: Duration,
    pub beat_every: Duration,
    pub poll: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            probe_every: Duration::from_secs(20),
            // Well inside the page's 3-minute stall check.
            beat_every: Duration::from_secs(30),
            poll: Duration::from_millis(150),
        }
    }
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

/// One look, abandoned at once on a Stop (`None`).
async fn look<Fut: Future<Output = bool>>(probe: Fut, cancel: Option<&AtomicBool>, poll: Duration) -> Option<bool> {
    tokio::pin!(probe);
    loop {
        tokio::select! {
            up = &mut probe => return Some(up),
            _ = tokio::time::sleep(poll) => {
                if is_cancelled(cancel) {
                    return None;
                }
            }
        }
    }
}

/// Wait until `probe` says the server answers. `waited` is what this run has spent
/// so far, against `cap`.
pub(crate) async fn wait_until_back<P, Fut>(
    cancel: Option<&AtomicBool>,
    waited: &mut Duration,
    cap: Duration,
    pace: Pace,
    mut probe: P,
    mut beat: impl FnMut(),
) -> WaitEnd
where
    P: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    match look(probe(), cancel, pace.poll).await {
        Some(true) => return WaitEnd::NotLost,
        None => return WaitEnd::Cancelled,
        Some(false) => {}
    }
    let before = *waited;
    let started = Instant::now();
    let mut next_beat = started;
    let mut next_probe = started + pace.probe_every;
    loop {
        if is_cancelled(cancel) {
            return WaitEnd::Cancelled;
        }
        let now = Instant::now();
        *waited = before + (now - started);
        if *waited >= cap {
            return WaitEnd::OutOfTime;
        }
        if now >= next_beat {
            beat();
            next_beat = now + pace.beat_every;
        }
        if now >= next_probe {
            match look(probe(), cancel, pace.poll).await {
                Some(true) => return WaitEnd::Back,
                None => return WaitEnd::Cancelled,
                Some(false) => {}
            }
            next_probe = Instant::now() + pace.probe_every;
        }
        tokio::time::sleep(pace.poll).await;
    }
}

/// Whether the server answers at all. A 5xx is the server's edge saying the server
/// is out of reach, so it counts as down too.
pub(crate) async fn server_reachable() -> bool {
    #[cfg(debug_assertions)]
    if crate::auth::inference::fault_offline() {
        return false;
    }
    static CLIENT: std::sync::OnceLock<Option<reqwest::Client>> = std::sync::OnceLock::new();
    let client = CLIENT.get_or_init(|| reqwest::Client::builder().timeout(Duration::from_secs(10)).build().ok());
    let Some(client) = client else { return false };
    match client.head(crate::auth::config::AUTH_BASE_URL).send().await {
        Ok(r) => !r.status().is_server_error(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    const FAST: Pace = Pace {
        probe_every: Duration::from_millis(20),
        beat_every: Duration::from_millis(10),
        poll: Duration::from_millis(2),
    };
    const HOUR: Duration = Duration::from_secs(3600);

    /// Down for `down` looks, then up.
    fn server(down: usize) -> impl FnMut() -> std::future::Ready<bool> {
        let looks = Arc::new(AtomicUsize::new(0));
        move || std::future::ready(looks.fetch_add(1, Ordering::SeqCst) >= down)
    }

    #[tokio::test]
    async fn a_server_that_answers_is_not_a_lost_network() {
        let mut waited = Duration::ZERO;
        let mut beats = 0;
        let end = wait_until_back(None, &mut waited, HOUR, FAST, server(0), || beats += 1).await;
        assert_eq!(end, WaitEnd::NotLost);
        assert_eq!(beats, 0, "nothing was waited for");
        assert_eq!(waited, Duration::ZERO);
    }

    #[tokio::test]
    async fn it_waits_while_down_with_beats_then_says_back() {
        let mut waited = Duration::ZERO;
        let mut beats = 0;
        let end = wait_until_back(None, &mut waited, HOUR, FAST, server(3), || beats += 1).await;
        assert_eq!(end, WaitEnd::Back);
        assert!(beats >= 2, "the watchers heard it was alive: {beats}");
        assert!(waited >= FAST.probe_every, "the wait was counted: {waited:?}");
    }

    #[tokio::test]
    async fn stop_ends_it_at_once() {
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            flag.store(true, Ordering::SeqCst);
        });
        let mut waited = Duration::ZERO;
        let t = std::time::Instant::now();
        let end = wait_until_back(Some(&cancel), &mut waited, HOUR, FAST, || std::future::ready(false), || {}).await;
        assert_eq!(end, WaitEnd::Cancelled);
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    /// A look that hangs (a dead connection, up to its timeout) must not hold up a Stop.
    #[tokio::test]
    async fn stop_gets_through_a_look_that_hangs() {
        let cancel = AtomicBool::new(true);
        let mut waited = Duration::ZERO;
        let end = wait_until_back(Some(&cancel), &mut waited, HOUR, FAST, std::future::pending::<bool>, || {}).await;
        assert_eq!(end, WaitEnd::Cancelled);
    }

    #[tokio::test]
    async fn the_cap_ends_it_and_counts_every_outage() {
        let mut waited = Duration::from_millis(5);
        let cap = Duration::from_millis(30);
        let end = wait_until_back(None, &mut waited, cap, FAST, || std::future::ready(false), || {}).await;
        assert_eq!(end, WaitEnd::OutOfTime);
        // Already used up: the next outage ends at its first check.
        let t = std::time::Instant::now();
        let end = wait_until_back(None, &mut waited, cap, FAST, || std::future::ready(false), || {}).await;
        assert_eq!(end, WaitEnd::OutOfTime);
        assert!(t.elapsed() < Duration::from_secs(1));
    }
}
