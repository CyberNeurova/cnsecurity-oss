//! Browser-bridge session — the account-brokered credential for seamless
//! extension pairing (Proposal A, the server's contract).
//!
//! When the desktop starts its local bridge host it registers the port with the
//! account; the server returns a short-lived, bridge-scoped `secret`. The
//! extension (signed into the SAME account) fetches that secret + port and dials,
//! so there is NO manual pairing token to copy. The host HMACs the extension's
//! nonce with this secret to prove itself (see `browser_bridge`).
//!
//! The endpoint (`/api/oauth/v1/bridge/session`) is being added by chat/core
//! Until it's live this returns an error and the caller
//! falls back to the manual pairing token — so this ships dormant and lights up
//! the moment the server does.

use serde::{Deserialize, Serialize};

use super::chats::{do_authenticated, endpoint, handle_error_status, ApiError};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeSession {
    /// Opaque, bridge-scoped secret (the HMAC key + a valid subprotocol token).
    #[serde(default)]
    pub secret: String,
    /// The port the host should be reached on (lets the extension auto-discover).
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default, alias = "expires_at")]
    pub expires_at: Option<i64>,
}

/// Register (or refresh) this device's bridge session for the account, returning
/// the secret the extension will use. Call on host start + periodically while it
/// runs (the server TTL is short). `Err` (incl. a 404 while the endpoint isn't
/// live) means: fall back to the manual pairing token.
pub async fn register_session(port: u16) -> Result<BridgeSession, ApiError> {
    let body = serde_json::json!({ "port": port });
    do_authenticated(move |client, access| {
        let body = body.clone();
        async move {
            let resp = client
                .post(endpoint("/api/oauth/v1/bridge/session"))
                .bearer_auth(access)
                .json(&body)
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            let session = resp
                .json::<BridgeSession>()
                .await
                .map_err(|e| ApiError::Decode(e.to_string()))?;
            // Make this failure mode VISIBLE next time (extension's ask) — never
            // log the secret itself.
            log::info!(
                "[bridge] register_session ok: port={:?}, secret_present={}",
                session.port,
                !session.secret.is_empty()
            );
            Ok(session)
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_the_session_shape() {
        // The LIVE server sends `expiresAt` as epoch milliseconds (a NUMBER) — the
        // shape that broke us when the field was typed String. Assert the real wire.
        let s: BridgeSession = serde_json::from_str(
            r#"{"secret":"abc123def456","port":8787,"expiresAt":1760000000000}"#,
        )
        .unwrap();
        assert_eq!(s.secret, "abc123def456");
        assert_eq!(s.port, Some(8787));
        assert_eq!(s.expires_at, Some(1760000000000));
    }

    #[test]
    fn tolerates_a_missing_expiresat() {
        let s: BridgeSession = serde_json::from_str(r#"{"secret":"s","port":8787}"#).unwrap();
        assert_eq!(s.expires_at, None);
    }
}
