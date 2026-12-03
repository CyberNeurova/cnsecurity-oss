//! Shared types for the CyberNeurova OAuth client.
//!
//! See `CYBERNEUROVA_INTEGRATION.md` for the broader spec, and
//! the server's API docs for the
//! authoritative reference on token shapes and lifecycle.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;

/// CyberNeurova OAuth access token. Opaque string with `cnat_` prefix
/// (legacy `wgat_` also accepted server-side via exact-match lookup).
/// 1-hour TTL by default.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccessToken(String);

impl AccessToken {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// Returns the raw token string. Use sparingly — never log this.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Wraps the token in `Bearer …` for use as an `Authorization` header.
    pub fn bearer_header(&self) -> String {
        format!("Bearer {}", self.0)
    }
}

// Hide the actual token value from Debug output to prevent accidental log leaks.
impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Show prefix + first/last few chars so it's identifiable but not
        // copy-pasteable from logs.
        let masked = mask_token(&self.0);
        f.debug_tuple("AccessToken").field(&masked).finish()
    }
}

/// CyberNeurova OAuth refresh token. Opaque string with `cnrt_` prefix
/// (legacy `wgrt_` accepted server-side). 30-day TTL.
#[derive(Clone, Serialize, Deserialize)]
pub struct RefreshToken(String);

impl RefreshToken {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RefreshToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let masked = mask_token(&self.0);
        f.debug_tuple("RefreshToken").field(&masked).finish()
    }
}

/// A token pair issued by `POST /api/oauth/token`. Stored together in the
/// keyring as a single JSON blob keyed by user id.
#[derive(Clone, Serialize, Deserialize)]
pub struct TokenPair {
    pub access: AccessToken,
    pub refresh: RefreshToken,
    /// Wall-clock time the access token expires. Refresh ~5 min before this.
    pub expires_at: DateTime<Utc>,
    /// Granted scopes (may be a subset of requested).
    pub scopes: Vec<String>,
}

impl fmt::Debug for TokenPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenPair")
            .field("access", &self.access)
            .field("refresh", &self.refresh)
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .finish()
    }
}

/// Errors from any CyberNeurova OAuth operation.
#[derive(Debug, thiserror::Error)]
pub enum OAuthError {
    #[error("network error: {0}")]
    Network(#[from] reqwest::Error),

    #[error("keyring error: {0}")]
    Keyring(#[from] keyring::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("loopback listener error: {0}")]
    Loopback(String),

    #[error("OAuth server returned error: {error} ({error_description})")]
    Server {
        error: String,
        error_description: String,
    },

    #[error("state mismatch in OAuth callback (possible CSRF): expected {expected}, got {got}")]
    StateMismatch { expected: String, got: String },

    #[error("missing required field in OAuth response: {0}")]
    MissingField(&'static str),

    #[error("invalid PKCE: {0}")]
    Pkce(&'static str),

    #[error("OAuth flow timed out")]
    Timeout,

    #[error("user cancelled the OAuth flow")]
    Cancelled,

    /// The session couldn't be persisted (Linux private-file fallback).
    #[error("couldn't save the session: {0}")]
    Storage(String),
}

impl OAuthError {
    /// Returns `true` when the server rejected our grant with
    /// `invalid_grant` — e.g. a refresh token that is expired, revoked,
    /// or otherwise no longer valid (RFC 6749 §5.2). This is a *terminal*
    /// auth failure: retrying won't help, the user must re-authenticate.
    /// Callers should map this to a "session expired → sign in again"
    /// state rather than treating it as a transient network error.
    pub fn is_invalid_grant(&self) -> bool {
        matches!(self, OAuthError::Server { error, .. } if error == "invalid_grant")
    }

    /// Returns `true` when the failure is a *transport / connectivity* problem —
    /// the server was unreachable (connection refused, DNS failure, timeout, a
    /// request that never got a response) or answered with a retryable status
    /// (5xx / 429) — rather than rejecting our credentials. On such a failure the
    /// stored auth state should be **preserved** and the operation retried;
    /// callers must NOT treat it as "signed out". A response carrying a 4xx status
    /// (e.g. a 401 on a genuinely-bad token) is deliberately *not* transient.
    ///
    /// This is the counterpart to [`is_invalid_grant`](Self::is_invalid_grant):
    /// together they let the restore path distinguish "the outage nuked our
    /// network" (retry, stay signed in) from "our credentials are dead" (sign in
    /// again). Getting this wrong is exactly the bug where a momentary outage
    /// during token-refresh forces a spurious full re-login.
    pub fn is_transient(&self) -> bool {
        match self {
            OAuthError::Timeout => true,
            OAuthError::Network(e) => match e.status() {
                // No HTTP status → we never reached a response (connect/DNS/timeout
                // / send failure). Purely a connectivity problem.
                None => true,
                // The server answered: 5xx / 429 are retryable, 4xx are terminal.
                Some(status) => status.is_server_error() || status.as_u16() == 429,
            },
            // A non-JSON HTTP failure is encoded as `Server { error: "http_<code>" }`
            // (see [`http_status`](Self::http_status)) — e.g. `fetch_userinfo` on an
            // nginx 503 or Cloudflare 502/524. A 5xx/429 there is a reachable-but-
            // erroring server → transient; a *structured* OAuth error
            // (`invalid_grant` / `invalid_token`) or a 4xx stays terminal. Without
            // this arm a 5xx from `/userinfo` on startup would force a spurious
            // sign-out — the exact bug `is_transient` exists to prevent.
            OAuthError::Server { .. } => matches!(
                self.synthetic_http_status(),
                Some(code) if (500..600).contains(&code) || code == 429
            ),
            _ => false,
        }
    }

    /// Recover the HTTP status from a synthetic `http_<code>` error produced by
    /// [`http_status`](Self::http_status). `None` for structured OAuth errors.
    fn synthetic_http_status(&self) -> Option<u16> {
        match self {
            OAuthError::Server { error, .. } => {
                error.strip_prefix("http_").and_then(|s| s.parse::<u16>().ok())
            }
            _ => None,
        }
    }

    /// Build the synthetic error used when an HTTP call returns a non-2xx status
    /// whose body isn't a structured OAuth error (an nginx/Cloudflare HTML page,
    /// say). Encoded as `Server { error: "http_<status>" }` so
    /// [`is_transient`](Self::is_transient) can recover the code and classify
    /// 5xx/429 as retryable. Keeping the format here keeps producer + classifier
    /// in one place.
    pub(crate) fn http_status(status: u16, body: String) -> Self {
        OAuthError::Server {
            error: format!("http_{status}"),
            error_description: body,
        }
    }
}

/// Mask a token for safe debug output. Shows the prefix + a `…` + last 4 chars.
/// Never use this for any purpose other than debug — collisions are possible.
pub(crate) fn mask_token(token: &str) -> String {
    if token.len() <= 8 {
        return "***".to_string();
    }
    // Find the prefix (everything up to and including the first `_`).
    let prefix_end = token.find('_').map(|i| i + 1).unwrap_or(0);
    let prefix = &token[..prefix_end];
    let tail = &token[token.len().saturating_sub(4)..];
    format!("{prefix}…{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_token_with_prefix() {
        assert_eq!(mask_token("cnat_abcdef1234567890wxyz"), "cnat_…wxyz");
        assert_eq!(mask_token("cnrt_abcdefghij"), "cnrt_…ghij");
    }

    #[test]
    fn mask_token_short() {
        assert_eq!(mask_token("short"), "***");
        assert_eq!(mask_token(""), "***");
    }

    #[test]
    fn invalid_grant_is_terminal_not_transient() {
        let e = OAuthError::Server {
            error: "invalid_grant".into(),
            error_description: "refresh token expired".into(),
        };
        assert!(e.is_invalid_grant());
        assert!(
            !e.is_transient(),
            "a dead refresh token is terminal — retrying can't fix it, sign in again"
        );
    }

    #[test]
    fn timeout_is_transient_not_terminal() {
        assert!(OAuthError::Timeout.is_transient());
        assert!(!OAuthError::Timeout.is_invalid_grant());
    }

    #[test]
    fn http_5xx_and_429_from_userinfo_are_transient() {
        // A reachable-but-erroring server (nginx 503, Cloudflare 502/524, rate
        // limit 429) on /userinfo must be retried, NOT treated as signed-out.
        for code in [500u16, 502, 503, 504, 524, 429] {
            let e = OAuthError::http_status(code, "<html>error</html>".into());
            assert!(e.is_transient(), "http_{code} should be transient");
            assert!(!e.is_invalid_grant());
        }
    }

    #[test]
    fn http_4xx_and_structured_oauth_errors_are_terminal() {
        // A 401 (bad access token) is terminal — the token really is rejected.
        assert!(!OAuthError::http_status(401, String::new()).is_transient());
        assert!(!OAuthError::http_status(400, String::new()).is_transient());
        assert!(!OAuthError::http_status(403, String::new()).is_transient());
        // A structured OAuth error is never transient, even from a 4xx body.
        let e = OAuthError::Server {
            error: "invalid_token".into(),
            error_description: String::new(),
        };
        assert!(!e.is_transient());
    }

    #[test]
    fn non_invalid_grant_server_error_is_neither() {
        let e = OAuthError::Server {
            error: "invalid_client".into(),
            error_description: String::new(),
        };
        assert!(!e.is_invalid_grant());
        // Not flagged transient here; the restore path handles ambiguous server
        // errors conservatively (preserve the session) on its own.
        assert!(!e.is_transient());
    }

    #[test]
    fn mask_token_no_prefix() {
        assert_eq!(mask_token("randomtoken12345"), "…2345");
    }

    #[test]
    fn debug_does_not_leak_token() {
        let tok = AccessToken::new("cnat_supersecretvaluedontleakthis");
        let dbg = format!("{tok:?}");
        assert!(!dbg.contains("supersecret"), "debug leaked secret");
        assert!(dbg.contains("cnat_"), "debug should keep prefix for ID");
    }
}
