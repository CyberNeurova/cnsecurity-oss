//! Per-message thumbs up/down → cloud feedback sink.
//!
//! The chat action bar's Good / Bad buttons record locally (so the toast is
//! instant and works offline), then fire this fire-and-forget POST to persist
//! the vote server-side. The endpoint upserts by `(user, turn_id)` — re-voting
//! flips polarity in place — so re-sending is safe and there's no client-side
//! dedup to do. Failures just log; feedback is non-critical telemetry.
//!
//! `POST https://cyberneurova.ai/api/oauth/v1/feedback`
//! `Authorization: Bearer cnat_…`  ·  `X-Client-Type: desktop`
//!
//! Part of the `cn_core::api` REST client layer; the Tauri host calls
//! `submit_feedback_blocking` directly.

use std::time::Duration;

const FEEDBACK_URL: &str = "https://cyberneurova.ai/api/oauth/v1/feedback";

/// Submit a feedback vote. Blocking (uses `reqwest::blocking` + the keyring
/// token refresh) — call from `tokio::task::spawn_blocking`. `polarity` is
/// `"up"` or `"down"`.
pub fn submit_feedback_blocking(
    chat_id: &str,
    turn_id: &str,
    polarity: &str,
    model: &str,
) -> Result<(), String> {
    let (_user_id, token) = crate::auth::get_fresh_access_token_blocking()
        .map_err(|e| format!("auth: {e:?}"))?;
    let client = reqwest::blocking::Client::builder()
        .user_agent(crate::api::user_agent())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let body = serde_json::json!({
        "turn_id": turn_id,
        "chat_id": chat_id,
        "polarity": polarity,
        "model": model,
    });
    let resp = client
        .post(FEEDBACK_URL)
        .bearer_auth(token)
        .header("X-Client-Type", "desktop")
        .json(&body)
        .send()
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    if status.is_success() {
        Ok(())
    } else {
        Err(format!("HTTP {status}"))
    }
}
