//! Voice-input transcription REST client.
//!
//!
//! `POST https://cyberneurova.ai/api/oauth/v1/transcribe`
//! `Authorization: Bearer cnat_…`  ·  `Content-Type: application/json`
//! Body: `{ "wav_base64": "<base64 of a 16-bit PCM WAV>", "language": <opt> }`
//!
//!
//! ## Tier gating
//! Voice input is a **paid feature** — a free-tier user gets a `402 Payment
//! Required`. That status is mapped to a dedicated [`TranscribeError::PaidOnly`]
//! variant so the Tauri layer / UI can show an upgrade hint instead of a generic
//! "server error 402" string.
//!
//! UI-framework-free, like the rest of `cn_core::api`. Reuses the shared
//! [`crate::auth`] token plumbing (single-flight refresh + refresh-on-401 is not
//! wired here — transcription is a one-shot best-effort call; a 401 surfaces as
//! `AuthExpired` and the caller can retry after a fresh login).

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::auth::config;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Failure modes for [`transcribe`]. `PaidOnly` is split out from the generic
/// server-error bucket so the UI can show an "upgrade to use voice input" hint
/// rather than a raw 402.
#[derive(Debug)]
pub enum TranscribeError {
    /// Session/token is dead — the user must sign in again (HTTP 401).
    AuthExpired,
    /// The endpoint returned `402 Payment Required` — voice input is a paid
    /// feature and this user's tier doesn't include it.
    PaidOnly,
    /// HTTP 429: wait this long, then send the same clip again.
    RateLimited { retry_after_secs: u64 },
    /// Transport-level failure (DNS, TLS, timeout, connection reset).
    Network(String),
    /// Any other non-2xx response (4xx/5xx that isn't 401/402).
    Server { status: u16, body: String },
    /// The 2xx body couldn't be parsed, or carried no transcript field.
    Decode(String),
}

impl TranscribeError {
    /// A friendly, user-facing message. The 402 case is the load-bearing one —
    /// it's the upgrade hint the composer shows under the mic button.
    pub fn to_user_string(&self) -> String {
        match self {
            TranscribeError::AuthExpired => {
                "Your session expired. Please sign in again.".into()
            }
            TranscribeError::PaidOnly => {
                "Voice input is a paid feature — upgrade to use it.".into()
            }
            TranscribeError::RateLimited { retry_after_secs } => {
                format!("Too many voice requests just now. Try again in {retry_after_secs} s.")
            }
            TranscribeError::Network(msg) => format!("Network error: {msg}"),
            TranscribeError::Server { status, body } => {
                if body.is_empty() {
                    format!("Transcription failed (server returned {status}).")
                } else {
                    let trimmed: String = body.chars().take(160).collect();
                    format!("Transcription failed ({status}): {trimmed}")
                }
            }
            TranscribeError::Decode(msg) => {
                format!("Could not read the transcription response: {msg}")
            }
        }
    }
}

impl From<reqwest::Error> for TranscribeError {
    fn from(err: reqwest::Error) -> Self {
        TranscribeError::Network(err.to_string())
    }
}

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

/// Request body for the JSON `{wav_base64, language}` path. `language` is an
/// optional ISO hint (e.g. `"en"`); omitted entirely when `None` so the server
/// can auto-detect.
#[derive(Serialize)]
struct TranscribeRequest<'a> {
    wav_base64: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    language: Option<&'a str>,
}

/// Response shape. The contract field is `text`; `transcript` is tolerated as a
/// fallback in case the server uses that key. Both optional so a body with
/// neither decodes cleanly (and is then reported as an empty-transcript decode
/// error rather than a hard parse failure).
#[derive(Deserialize)]
struct TranscribeResponse {
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    transcript: Option<String>,
}

impl TranscribeResponse {
    /// The transcript text from whichever field the server populated, trimmed.
    /// `None` when neither field carried a non-empty string.
    fn transcript_text(self) -> Option<String> {
        self.text
            .or(self.transcript)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

// ---------------------------------------------------------------------------
// Endpoint
// ---------------------------------------------------------------------------

/// Transcribe a base64-encoded 16-bit PCM WAV via the OAuth-protected
/// transcription endpoint, returning the transcript text.
///
/// `wav_base64` is the standard-alphabet base64 of a complete WAV file (RIFF
/// header + 16-bit PCM samples). `language` is an optional ISO hint; pass `None`
/// to let the server auto-detect.
///
/// Errors map to [`TranscribeError`]: `402 → PaidOnly` (the upgrade-hint case),
/// `401 → AuthExpired`, transport failures → `Network`, other non-2xx →
/// `Server`, and an unparseable / empty-transcript 2xx → `Decode`.
pub async fn transcribe(
    wav_base64: &str,
    language: Option<&str>,
) -> Result<String, TranscribeError> {
    // Acquire a fresh-enough access token (single-flight refresh shared with the
    // rest of cn_core). Runs the blocking keyring/refresh on a blocking thread.
    let (_user_id, access) = tokio::task::spawn_blocking(
        crate::auth::get_fresh_access_token_blocking,
    )
    .await
    .map_err(|e| TranscribeError::Network(format!("refresh task join: {e}")))?
    .map_err(|e| match e {
        crate::auth::TokenError::AuthExpired => TranscribeError::AuthExpired,
        crate::auth::TokenError::Network(s) => TranscribeError::Network(s),
    })?;

    let client = reqwest::Client::builder()
        .user_agent(crate::api::user_agent())
        // A short voice clip transcribes quickly, but the model warm-up can add a
        // few seconds — give it a generous window so a cold start doesn't time
        // out the user's first dictation.
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| TranscribeError::Network(e.to_string()))?;

    let url = format!("{}/api/oauth/v1/transcribe", config::AUTH_BASE_URL);
    let body = TranscribeRequest {
        wav_base64,
        language,
    };

    let resp = client
        .post(&url)
        .bearer_auth(access)
        .json(&body)
        .send()
        .await?;

    let status = resp.status();
    if !status.is_success() {
        let code = status.as_u16();
        // 402 is the tier gate — split it out so the UI can show an upgrade hint.
        if code == 402 {
            return Err(TranscribeError::PaidOnly);
        }
        if code == 401 {
            return Err(TranscribeError::AuthExpired);
        }
        if code == 429 {
            return Err(TranscribeError::RateLimited {
                retry_after_secs: super::tts::parse_retry_after(
                    resp.headers().get(reqwest::header::RETRY_AFTER).and_then(|v| v.to_str().ok()),
                ),
            });
        }
        let text = resp.text().await.unwrap_or_default();
        return Err(TranscribeError::Server {
            status: code,
            body: text,
        });
    }

    let parsed: TranscribeResponse = resp
        .json()
        .await
        .map_err(|e| TranscribeError::Decode(e.to_string()))?;

    parsed
        .transcript_text()
        .ok_or_else(|| TranscribeError::Decode("empty transcript".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_text_field() {
        let r: TranscribeResponse =
            serde_json::from_str(r#"{"text":"  hello world  "}"#).unwrap();
        assert_eq!(r.transcript_text().as_deref(), Some("hello world"));
    }

    #[test]
    fn falls_back_to_transcript_field() {
        let r: TranscribeResponse =
            serde_json::from_str(r#"{"transcript":"second shape"}"#).unwrap();
        assert_eq!(r.transcript_text().as_deref(), Some("second shape"));
    }

    #[test]
    fn prefers_text_over_transcript() {
        let r: TranscribeResponse =
            serde_json::from_str(r#"{"text":"primary","transcript":"ignored"}"#).unwrap();
        assert_eq!(r.transcript_text().as_deref(), Some("primary"));
    }

    #[test]
    fn empty_or_missing_transcript_is_none() {
        let empty: TranscribeResponse = serde_json::from_str(r#"{"text":"   "}"#).unwrap();
        assert_eq!(empty.transcript_text(), None);
        let missing: TranscribeResponse = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!(missing.transcript_text(), None);
    }

    #[test]
    fn request_omits_language_when_none() {
        let body = TranscribeRequest {
            wav_base64: "QUJD",
            language: None,
        };
        let v = serde_json::to_value(&body).unwrap();
        assert_eq!(v, serde_json::json!({ "wav_base64": "QUJD" }));
    }

    #[test]
    fn request_includes_language_when_some() {
        let body = TranscribeRequest {
            wav_base64: "QUJD",
            language: Some("en"),
        };
        let v = serde_json::to_value(&body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({ "wav_base64": "QUJD", "language": "en" })
        );
    }

    #[test]
    fn paid_only_user_string_is_the_upgrade_hint() {
        let msg = TranscribeError::PaidOnly.to_user_string();
        assert!(msg.contains("paid feature"));
        assert!(msg.to_lowercase().contains("upgrade"));
    }
}
