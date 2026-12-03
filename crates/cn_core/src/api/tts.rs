//! Text-to-speech REST client, for voice conversation.
//!
//! The frontend sends one sentence or short paragraph at a time and the Tauri
//! `tts_speak` command forwards it here, so the auth token never reaches the page.
//!
//! `POST https://cyberneurova.ai/api/oauth/v1/tts`
//! `Authorization: Bearer cnat_…`  ·  `Content-Type: application/json`
//! Body: `{ "text", "speaker": 0-7, "max_audio_length_ms": 500-300000 }`
//! Reply: `audio/wav` (24 kHz, mono, 16-bit per the server's note).
//!
//! Nobody had called this route with a real token when this was written, so the
//! reply is read loosely: any `audio/*` or octet-stream body, or a body that starts
//! like a known audio file, or JSON carrying base64 audio. The page decodes whatever
//! comes back with the browser's own decoder, so it doesn't have to be a WAV.
//!
//! Limits, from the same note: 4,000 characters of text, 90 s per request (a 502
//! past that), and a per-minute rate per plan. A 429 carries `Retry-After`.
//!
//! UI-framework-free, like the rest of `cn_core::api`.

use std::time::Duration;

use base64::Engine as _;
use serde::Serialize;

use crate::auth::config;

/// The server's cap on `text`. Its check is JavaScript's `.length`: UTF-16 units.
pub const MAX_TEXT_UNITS: usize = 4000;
pub const MIN_AUDIO_MS: u32 = 500;
pub const MAX_AUDIO_MS: u32 = 300_000;
pub const MAX_SPEAKER: u8 = 7;
/// A bit over the server's own 90 s limit, so its 502 arrives before our timeout.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(95);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Five minutes of 24 kHz 16-bit mono is 14.4 MB. Anything far past that is wrong.
const MAX_AUDIO_BYTES: usize = 32 * 1024 * 1024;

/// Failure modes for [`speak`]. No message here reaches a user as it stands: the UI
/// has its own translated line per kind, and a server body can name internal things.
#[derive(Debug, PartialEq, Eq)]
pub enum TtsError {
    /// The session is dead (HTTP 401): the user must sign in again.
    AuthExpired,
    /// HTTP 402: speech is a paid feature and this plan doesn't include it.
    PaidOnly,
    /// HTTP 429: wait this long, then send the same text again.
    RateLimited { retry_after_secs: u64 },
    /// DNS, TLS, connection reset.
    Network(String),
    /// No reply in [`REQUEST_TIMEOUT`].
    Timeout,
    /// Any other non-2xx reply.
    Server { status: u16, body: String },
    /// A 2xx reply with no audio we could find in it.
    Decode(String),
    /// Refused before sending (empty or over-long text).
    Invalid(String),
}

impl From<reqwest::Error> for TtsError {
    fn from(err: reqwest::Error) -> Self {
        if err.is_timeout() {
            TtsError::Timeout
        } else {
            TtsError::Network(err.to_string())
        }
    }
}

/// Audio bytes and the type the server said they were.
#[derive(Debug, PartialEq, Eq)]
pub struct TtsAudio {
    pub bytes: Vec<u8>,
    pub content_type: String,
}

#[derive(Serialize)]
struct TtsRequest<'a> {
    text: &'a str,
    speaker: u8,
    max_audio_length_ms: u32,
}

/// `Retry-After` in whole seconds, clamped so a wild value can't park the queue
/// forever. A missing or date-form header means the route's own default: a minute.
pub(crate) fn parse_retry_after(value: Option<&str>) -> u64 {
    value
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(60)
        .clamp(1, 120)
}

/// Does this start like an audio file, whatever the header says?
fn looks_like_audio(body: &[u8]) -> bool {
    body.starts_with(b"RIFF")
        || body.starts_with(b"ID3")
        || body.starts_with(b"OggS")
        || body.starts_with(b"fLaC")
        || (body.len() > 1 && body[0] == 0xFF && body[1] & 0xE0 == 0xE0)
}

/// Find the audio in a 2xx reply. Tolerant on purpose: see the module note.
fn audio_from_body(content_type: &str, body: Vec<u8>) -> Result<TtsAudio, TtsError> {
    if body.is_empty() {
        return Err(TtsError::Decode("empty reply".into()));
    }
    if body.len() > MAX_AUDIO_BYTES {
        return Err(TtsError::Decode(format!("reply too large ({} bytes)", body.len())));
    }
    let lower = content_type.to_ascii_lowercase();
    if lower.starts_with("audio/") || looks_like_audio(&body) {
        let content_type = if lower.starts_with("audio/") { lower } else { "audio/wav".to_string() };
        return Ok(TtsAudio { bytes: body, content_type });
    }
    if lower.contains("json") || body.first() == Some(&b'{') {
        let parsed: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| TtsError::Decode(format!("unreadable JSON reply: {e}")))?;
        for key in ["audio_base64", "wav_base64", "audio", "data"] {
            let Some(encoded) = parsed.get(key).and_then(|v| v.as_str()) else { continue };
            let encoded = encoded.rsplit(',').next().unwrap_or(encoded);
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded.trim())
                .map_err(|e| TtsError::Decode(format!("bad base64 in '{key}': {e}")))?;
            if bytes.is_empty() {
                return Err(TtsError::Decode(format!("empty '{key}'")));
            }
            return Ok(TtsAudio { bytes, content_type: "audio/wav".to_string() });
        }
        return Err(TtsError::Decode("JSON reply with no audio field".into()));
    }
    if lower.starts_with("application/octet-stream") {
        return Ok(TtsAudio { bytes: body, content_type: "audio/wav".to_string() });
    }
    Err(TtsError::Decode(format!("unexpected reply type '{content_type}'")))
}

/// One POST, separate from the token lookup so a test can point it at a local socket.
async fn post_tts(base_url: &str, access: &str, text: &str, speaker: u8, max_audio_ms: u32) -> Result<TtsAudio, TtsError> {
    let client = reqwest::Client::builder()
        .user_agent(crate::api::user_agent())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|e| TtsError::Network(e.to_string()))?;
    let resp = client
        .post(format!("{base_url}/api/oauth/v1/tts"))
        .bearer_auth(access)
        .json(&TtsRequest { text, speaker, max_audio_length_ms: max_audio_ms })
        .send()
        .await?;

    let status = resp.status();
    if !status.is_success() {
        let code = status.as_u16();
        return Err(match code {
            401 => TtsError::AuthExpired,
            402 => TtsError::PaidOnly,
            429 => TtsError::RateLimited {
                retry_after_secs: parse_retry_after(resp.headers().get(reqwest::header::RETRY_AFTER).and_then(|v| v.to_str().ok())),
            },
            _ => TtsError::Server { status: code, body: resp.text().await.unwrap_or_default().chars().take(300).collect() },
        });
    }
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if resp.content_length().is_some_and(|n| n > MAX_AUDIO_BYTES as u64) {
        return Err(TtsError::Decode("reply too large".into()));
    }
    audio_from_body(&content_type, resp.bytes().await?.to_vec())
}

/// Speak `text` with voice `speaker`. A speaker out of range is sent as 0 and the
/// audio cap is held to the server's range, matching what the route would do anyway.
pub async fn speak(text: &str, speaker: u8, max_audio_ms: u32) -> Result<TtsAudio, TtsError> {
    let text = text.trim();
    if text.is_empty() {
        return Err(TtsError::Invalid("no text to speak".into()));
    }
    if text.encode_utf16().count() > MAX_TEXT_UNITS {
        return Err(TtsError::Invalid("text over the 4,000 character limit".into()));
    }
    let (_user_id, access) = tokio::task::spawn_blocking(crate::auth::get_fresh_access_token_blocking)
        .await
        .map_err(|e| TtsError::Network(format!("refresh task join: {e}")))?
        .map_err(|e| match e {
            crate::auth::TokenError::AuthExpired => TtsError::AuthExpired,
            crate::auth::TokenError::Network(s) => TtsError::Network(s),
        })?;
    let speaker = if speaker > MAX_SPEAKER { 0 } else { speaker };
    post_tts(config::AUTH_BASE_URL, &access, text, speaker, max_audio_ms.clamp(MIN_AUDIO_MS, MAX_AUDIO_MS)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const RIFF: &[u8] = b"RIFF\x24\0\0\0WAVEfmt ";

    #[test]
    fn retry_after_is_seconds_clamped_and_defaults_to_a_minute() {
        assert_eq!(parse_retry_after(Some("12")), 12);
        assert_eq!(parse_retry_after(Some(" 7 ")), 7);
        assert_eq!(parse_retry_after(Some("0")), 1);
        assert_eq!(parse_retry_after(Some("99999")), 120);
        assert_eq!(parse_retry_after(Some("Wed, 21 Oct 2026 07:28:00 GMT")), 60);
        assert_eq!(parse_retry_after(None), 60);
    }

    #[test]
    fn the_documented_reply_is_read_as_audio() {
        let a = audio_from_body("audio/wav", RIFF.to_vec()).unwrap();
        assert_eq!(a.content_type, "audio/wav");
        assert_eq!(a.bytes, RIFF);
    }

    #[test]
    fn other_audio_types_and_a_missing_header_are_tolerated() {
        assert_eq!(audio_from_body("audio/mpeg", b"\xff\xfb\x90".to_vec()).unwrap().content_type, "audio/mpeg");
        assert_eq!(audio_from_body("", RIFF.to_vec()).unwrap().content_type, "audio/wav");
        assert_eq!(audio_from_body("application/octet-stream", b"xx".to_vec()).unwrap().bytes, b"xx");
    }

    #[test]
    fn json_with_base64_audio_is_tolerated() {
        let body = br#"{"audio_base64":"UklGRg=="}"#.to_vec();
        assert_eq!(audio_from_body("application/json", body).unwrap().bytes, b"RIFF");
        let data_url = br#"{"audio":"data:audio/wav;base64,UklGRg=="}"#.to_vec();
        assert_eq!(audio_from_body("application/json", data_url).unwrap().bytes, b"RIFF");
    }

    #[test]
    fn a_reply_with_no_audio_is_a_decode_error() {
        assert!(matches!(audio_from_body("audio/wav", vec![]), Err(TtsError::Decode(_))));
        assert!(matches!(audio_from_body("application/json", br#"{"ok":true}"#.to_vec()), Err(TtsError::Decode(_))));
        assert!(matches!(audio_from_body("text/html", b"<html>".to_vec()), Err(TtsError::Decode(_))));
    }

    /// Answer one request on a local socket with `response`, returning what was sent.
    async fn serve_once(response: Vec<u8>) -> (String, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                seen.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&seen);
                if let Some(at) = text.find("\r\n\r\n") {
                    let length = text.lines().find_map(|l| {
                        let (name, value) = l.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().ok()).flatten()
                    });
                    if seen.len() >= at + 4 + length.unwrap_or(0) {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            sock.write_all(&response).await.unwrap();
            sock.shutdown().await.ok();
            String::from_utf8_lossy(&seen).to_string()
        });
        (base, handle)
    }

    #[tokio::test]
    async fn sends_the_documented_request_and_reads_the_wav() {
        crate::test_support::ensure_crypto_provider();
        let mut response = format!("HTTP/1.1 200 OK\r\nContent-Type: audio/wav\r\nContent-Length: {}\r\n\r\n", RIFF.len()).into_bytes();
        response.extend_from_slice(RIFF);
        let (base, seen) = serve_once(response).await;
        let audio = post_tts(&base, "cnat_test", "Habari yako", 3, 60_000).await.unwrap();
        assert_eq!(audio.bytes, RIFF);
        let request = seen.await.unwrap();
        assert!(request.starts_with("POST /api/oauth/v1/tts "), "{request}");
        assert!(request.to_ascii_lowercase().contains("authorization: bearer cnat_test"), "{request}");
        let body = request.split("\r\n\r\n").nth(1).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body).unwrap(),
            serde_json::json!({ "text": "Habari yako", "speaker": 3, "max_audio_length_ms": 60000 })
        );
    }

    #[tokio::test]
    async fn a_429_carries_how_long_to_wait() {
        crate::test_support::ensure_crypto_provider();
        let (base, _seen) = serve_once(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 42\r\nContent-Length: 2\r\n\r\n{}".to_vec()).await;
        assert_eq!(post_tts(&base, "t", "x", 0, 1000).await, Err(TtsError::RateLimited { retry_after_secs: 42 }));
    }

    #[tokio::test]
    async fn plan_session_and_server_failures_are_told_apart() {
        crate::test_support::ensure_crypto_provider();
        for (head, want_paid, want_auth) in [("402 Payment Required", true, false), ("401 Unauthorized", false, true)] {
            let (base, _seen) = serve_once(format!("HTTP/1.1 {head}\r\nContent-Length: 0\r\n\r\n").into_bytes()).await;
            let err = post_tts(&base, "t", "x", 0, 1000).await.unwrap_err();
            assert_eq!(err == TtsError::PaidOnly, want_paid);
            assert_eq!(err == TtsError::AuthExpired, want_auth);
        }
        let (base, _seen) = serve_once(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 4\r\n\r\noops".to_vec()).await;
        assert_eq!(post_tts(&base, "t", "x", 0, 1000).await, Err(TtsError::Server { status: 502, body: "oops".into() }));
    }

    #[tokio::test]
    async fn empty_or_over_long_text_never_reaches_the_network() {
        assert!(matches!(speak("   ", 0, 1000).await, Err(TtsError::Invalid(_))));
        // Counted the way the server counts: this is 2,001 × 2 UTF-16 units.
        let long = "\u{1F600}".repeat(2001);
        assert!(matches!(speak(&long, 0, 1000).await, Err(TtsError::Invalid(_))));
    }
}
