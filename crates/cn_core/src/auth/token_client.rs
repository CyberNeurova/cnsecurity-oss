//! HTTP client wrappers around CyberNeurova's OAuth endpoints.
//!
//! Wraps `reqwest` and maps responses to our `TokenPair` / `UserInfo` types.
//! All functions are blocking (`reqwest::blocking::Client`) — the OAuth flow
//! is itself blocking from the user's POV (open browser → wait → exchange),
//! so an async runtime would add complexity for no real win here.

use chrono::{Duration, Utc};
use serde::Deserialize;

use super::config;
use super::types::{AccessToken, OAuthError, RefreshToken, TokenPair};

/// User identity returned by `GET /api/oauth/userinfo`, consumed directly by
/// the Tauri host and frontend.
#[derive(Debug, Clone, Deserialize)]
pub struct UserInfo {
    pub sub: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: Option<bool>,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub subscription_status: Option<String>,
    #[serde(default)]
    pub entitlements: Vec<String>,
}

// Internal: shape of the `POST /api/oauth/token` success response.
#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: String,
    /// Seconds until access token expiry (server says 3600 = 1h).
    expires_in: i64,
    /// Granted scopes (space-separated, may be subset of requested).
    #[serde(default)]
    scope: String,
    #[serde(default)]
    #[allow(dead_code)]
    token_type: Option<String>,
}

// Internal: OAuth 2.0 / RFC 6749 §5.2 error envelope.
#[derive(Deserialize)]
struct OAuthErrorResponse {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

fn http_client() -> Result<reqwest::blocking::Client, OAuthError> {
    reqwest::blocking::Client::builder()
        .user_agent(crate::api::user_agent())
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(OAuthError::Network)
}

fn url(path: &str) -> String {
    format!("{}{}", config::AUTH_BASE_URL, path)
}

fn parse_token_response(resp: reqwest::blocking::Response) -> Result<TokenPair, OAuthError> {
    let status = resp.status();
    if status.as_u16() == 429 {
        let wait = resp.headers().get(reqwest::header::RETRY_AFTER).and_then(|v| v.to_str().ok());
        let secs = super::retry_after_secs(wait);
        super::note_rate_limited(secs);
        return Err(OAuthError::http_status(429, format!("rate limited; waiting {secs} s")));
    }
    let text = resp.text().map_err(OAuthError::Network)?;

    if !status.is_success() {
        // Try to parse the standard OAuth error envelope.
        if let Ok(err) = serde_json::from_str::<OAuthErrorResponse>(&text) {
            return Err(OAuthError::Server {
                error: err.error,
                error_description: err.error_description.unwrap_or_default(),
            });
        }
        // Otherwise return an opaque server error.
        return Err(OAuthError::http_status(status.as_u16(), text));
    }

    let parsed: TokenResponse = serde_json::from_str(&text)?;
    Ok(TokenPair {
        access: AccessToken::new(parsed.access_token),
        refresh: RefreshToken::new(parsed.refresh_token),
        expires_at: Utc::now() + Duration::seconds(parsed.expires_in),
        scopes: parsed.scope.split_whitespace().map(String::from).collect(),
    })
}

/// Exchange a one-time authorization code (from the loopback callback) for an
/// access + refresh token pair. Sends `grant_type=authorization_code` per
/// RFC 6749 § 4.1.3 with PKCE (`code_verifier`).
pub fn exchange_code(
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
) -> Result<TokenPair, OAuthError> {
    let client = http_client()?;
    let resp = client
        .post(url(config::TOKEN_PATH))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", code_verifier),
            ("redirect_uri", redirect_uri),
            ("client_id", config::client_id()),
        ])
        .send()
        .map_err(OAuthError::Network)?;
    parse_token_response(resp)
}

/// Exchange a refresh token for a fresh access + refresh pair. The OAuth
/// server rotates refresh tokens (per OAUTH.md § Step 7) — replace the old
/// one with the new one in storage.
pub fn refresh(refresh_token: &str) -> Result<TokenPair, OAuthError> {
    let client = http_client()?;
    let resp = client
        .post(url(config::TOKEN_PATH))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", config::client_id()),
        ])
        .send()
        .map_err(OAuthError::Network)?;
    parse_token_response(resp)
}

/// Revoke a single token (RFC 7009). Always returns 200 server-side regardless
/// of whether the token existed — same here.
///
/// Per OAUTH.md § "What we don't (yet)": revocation does NOT cascade. To fully
/// sign out, call this for BOTH the access AND refresh tokens.
pub fn revoke(token: &str) -> Result<(), OAuthError> {
    let client = http_client()?;
    let resp = client
        .post(url(config::REVOKE_PATH))
        .form(&[("token", token), ("client_id", config::client_id())])
        .send()
        .map_err(OAuthError::Network)?;

    // RFC 7009 says always-200; tolerate non-2xx with a logged warning.
    if !resp.status().is_success() {
        log::warn!(
            target: "cyberneurova::oauth",
            "revoke endpoint returned {}; treating as best-effort",
            resp.status()
        );
    }
    Ok(())
}

/// Fetch the current user's identity. Authenticated via Bearer access token.
pub fn fetch_userinfo(access_token: &AccessToken) -> Result<UserInfo, OAuthError> {
    let client = http_client()?;
    let resp = client
        .get(url(config::USERINFO_PATH))
        .header("Authorization", access_token.bearer_header())
        .send()
        .map_err(OAuthError::Network)?;

    let status = resp.status();
    let text = resp.text().map_err(OAuthError::Network)?;

    if !status.is_success() {
        if let Ok(err) = serde_json::from_str::<OAuthErrorResponse>(&text) {
            return Err(OAuthError::Server {
                error: err.error,
                error_description: err.error_description.unwrap_or_default(),
            });
        }
        return Err(OAuthError::http_status(status.as_u16(), text));
    }

    serde_json::from_str(&text).map_err(OAuthError::Json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_userinfo_minimal() {
        let json = r#"{"sub": "user_123"}"#;
        let parsed: UserInfo = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.sub, "user_123");
        assert!(parsed.name.is_none());
        assert!(parsed.email.is_none());
        assert!(parsed.tier.is_none());
    }

    #[test]
    fn parses_userinfo_full() {
        let json = r#"{
            "sub": "user_456",
            "name": "Alice",
            "email": "alice@example.com",
            "email_verified": true,
            "tier": "premium",
            "subscription_status": "active"
        }"#;
        let parsed: UserInfo = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.sub, "user_456");
        assert_eq!(parsed.name.as_deref(), Some("Alice"));
        assert_eq!(parsed.email.as_deref(), Some("alice@example.com"));
        assert_eq!(parsed.email_verified, Some(true));
        assert_eq!(parsed.tier.as_deref(), Some("premium"));
        assert_eq!(parsed.subscription_status.as_deref(), Some("active"));
    }

    #[test]
    fn parses_token_response() {
        let json = r#"{
            "access_token": "cnat_aaaa1111bbbb2222cccc3333dddd4444",
            "refresh_token": "cnrt_xxxx9999yyyy8888zzzz7777wwww6666",
            "expires_in": 3600,
            "token_type": "Bearer",
            "scope": "profile email read:chats write:chats"
        }"#;
        let parsed: TokenResponse = serde_json::from_str(json).unwrap();
        assert!(parsed.access_token.starts_with("cnat_"));
        assert!(parsed.refresh_token.starts_with("cnrt_"));
        assert_eq!(parsed.expires_in, 3600);
        assert_eq!(parsed.scope, "profile email read:chats write:chats");
    }

    #[test]
    fn parses_error_response() {
        let json = r#"{"error": "invalid_grant", "error_description": "Code expired"}"#;
        let parsed: OAuthErrorResponse = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.error, "invalid_grant");
        assert_eq!(parsed.error_description.as_deref(), Some("Code expired"));
    }
}
