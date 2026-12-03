//! Opt-in usage analytics — AGGREGATE product-usage events (which surfaces /
//! models are used, run outcomes, feature clicks) so the team can see how the
//! app is actually used and where to invest. Separate from `diagnostics.rs`
//! (crashes/errors); this is the "usage data" stream.
//!
//! `POST https://cyberneurova.ai/api/oauth/v1/usage-events`  (a JSON array)
//! `Authorization: Bearer cnat_…`  ·  `X-Client-Type: desktop`
//!
//! PRIVACY: events carry an event NAME + a few low-cardinality props (surface,
//! model id, a coarse duration bucket, success bool) + app version/os. They do
//! NOT carry prompts, chat text, file paths/contents, or free text. Gated on the
//! opt-out `usage_analytics_enabled` pref — off means nothing is recorded or sent.
//!
//! Batching: events accumulate in memory and flush when the buffer reaches
//! `FLUSH_AT` or on an explicit `flush()` (e.g. app close). A single failed flush
//! keeps the events for the next attempt (bounded — see `MAX_BUFFER`).

use std::sync::Mutex;
use std::time::Duration;

const USAGE_URL: &str = "https://cyberneurova.ai/api/oauth/v1/usage-events";
const FLUSH_AT: usize = 12;
/// Hard cap so a long offline stretch can't grow the buffer unbounded — oldest
/// events are dropped past this (usage data is fire-and-forget, not critical).
const MAX_BUFFER: usize = 200;

/// One usage event. `props` holds a few string key/values (low-cardinality only).
#[derive(Debug, Clone, serde::Serialize)]
pub struct UsageEvent {
    /// e.g. `"app_open"`, `"chat_send"`, `"run_completed"`, `"feature_used"`.
    pub name: String,
    pub app_version: String,
    pub os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Small map of extra low-cardinality props (`{"success":"true",
    /// "duration_bucket":"4-19s","feature":"delete_chat"}`). No free text.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub props: std::collections::BTreeMap<String, String>,
}

static BUFFER: Mutex<Vec<UsageEvent>> = Mutex::new(Vec::new());

/// Whether analytics is on. Read from prefs each call so a toggle takes effect
/// immediately without a restart.
fn enabled() -> bool {
    crate::preferences::Preferences::load().usage_analytics_enabled
}

/// Record a usage event. No-op if the user opted out. Auto-flushes (in the
/// background) once the buffer fills. Never blocks the caller.
pub fn record(
    name: &str,
    surface: Option<&str>,
    model: Option<&str>,
    props: &[(&str, &str)],
) {
    if !enabled() {
        return;
    }
    let ev = UsageEvent {
        name: name.to_string(),
        // The APP's version (0.1.15…), not cn_core's crate version (0.1.0).
        app_version: super::app_version(),
        os: std::env::consts::OS.to_string(),
        surface: surface.map(str::to_string),
        model: model.map(str::to_string),
        props: props
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    };
    let should_flush = {
        let Ok(mut buf) = BUFFER.lock() else {
            return;
        };
        buf.push(ev);
        if buf.len() > MAX_BUFFER {
            let overflow = buf.len() - MAX_BUFFER;
            buf.drain(0..overflow); // drop oldest
        }
        buf.len() >= FLUSH_AT
    };
    if should_flush {
        std::thread::spawn(|| flush());
    }
}

/// Send whatever's buffered (a JSON array). On failure the events are put back
/// for the next attempt. Blocking (network + keyring) — call off the UI thread.
/// Safe to call when empty or opted-out (no-op).
pub fn flush() {
    if !enabled() {
        // Opted out mid-session — drop anything buffered, don't send.
        if let Ok(mut buf) = BUFFER.lock() {
            buf.clear();
        }
        return;
    }
    let batch: Vec<UsageEvent> = {
        let Ok(mut buf) = BUFFER.lock() else {
            return;
        };
        if buf.is_empty() {
            return;
        }
        std::mem::take(&mut *buf)
    };
    if send_batch(&batch).is_err() {
        // Put them back (front) so ordering is roughly preserved; bounded on the
        // next record().
        if let Ok(mut buf) = BUFFER.lock() {
            let mut restored = batch;
            restored.append(&mut buf);
            *buf = restored;
        }
    }
}

fn send_batch(batch: &[UsageEvent]) -> Result<(), String> {
    let (_user_id, token) = crate::auth::get_fresh_access_token_blocking()
        .map_err(|e| format!("auth: {e:?}"))?;
    let client = reqwest::blocking::Client::builder()
        .user_agent(crate::api::user_agent())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(USAGE_URL)
        .bearer_auth(&token)
        .header("X-Client-Type", "desktop")
        .json(batch)
        .send()
        .map_err(|e| e.to_string())?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("usage-events HTTP {}", resp.status()))
    }
}

/// Coarse, low-cardinality duration bucket for a run (keeps analytics aggregate).
pub fn duration_bucket(ms: u128) -> &'static str {
    match ms {
        0..=1_999 => "0-2s",
        2_000..=4_999 => "2-5s",
        5_000..=19_999 => "5-20s",
        20_000..=59_999 => "20-60s",
        _ => "60s+",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_buckets_are_coarse() {
        assert_eq!(duration_bucket(500), "0-2s");
        assert_eq!(duration_bucket(3_000), "2-5s");
        assert_eq!(duration_bucket(12_000), "5-20s");
        assert_eq!(duration_bucket(90_000), "60s+");
    }

    #[test]
    fn event_omits_empty_optionals() {
        let ev = UsageEvent {
            name: "app_open".into(),
            app_version: "0.1.14".into(),
            os: "windows".into(),
            surface: None,
            model: None,
            props: Default::default(),
        };
        let j = serde_json::to_string(&ev).unwrap();
        assert!(j.contains("\"name\":\"app_open\""));
        assert!(!j.contains("surface"));
        assert!(!j.contains("props"));
    }
}
