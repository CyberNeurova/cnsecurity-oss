//! Account state + public client config.
//!
//! - `GET /api/oauth/v1/me` — the authoritative plan/entitlement view for this
//!   account: `active_tier` (a lapsed paid plan reads `free`), `entitlements`
//!   (`code` is present from Starter up — the coding-agent gate), `subscription`
//!   (status / end / auto_renew), and the real `name` / `image`.
//! - `GET /api/config/client` — public, unauthenticated: the `links` the app uses
//!   instead of hard-coded URLs (pricing, billing, support…).
//!
//! `fetch_me` goes through the shared cached-token path (`chats::do_authenticated`
//! → `get_fresh_access_token_blocking`), so polling it on window focus does NOT
//! re-read the OS keyring.

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::chats::{do_authenticated, endpoint, handle_error_status, ApiError};

/// Plan ladder, lowest → highest: free < starter < premium < pro < pro_max.
/// Legacy names map onto it (`basic` → starter, `max` → pro_max). Unknown tiers
/// rank as free — fail closed for gating.
pub fn tier_rank(tier: &str) -> u8 {
    match tier.trim().to_ascii_lowercase().replace([' ', '-'], "_").as_str() {
        "starter" | "basic" => 1,
        "premium" => 2,
        "pro" => 3,
        "pro_max" | "promax" | "max" => 4,
        _ => 0,
    }
}

/// Minimum plan for the coding agent (Code / Cowork) and browser control.
pub const AGENT_MIN_TIER: &str = "starter";

/// The entitlement the server grants from Starter up for the coding agent.
pub const CODE_ENTITLEMENT: &str = "code";

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Subscription {
    #[serde(default)]
    pub tier: Option<String>,
    /// `active` | `grace` | `cancelled` | `expired` …
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub start: Option<String>,
    /// ISO-8601 end of the paid period.
    #[serde(default)]
    pub end: Option<String>,
    #[serde(default)]
    pub auto_renew: Option<bool>,
    #[serde(default, alias = "yearly")]
    pub is_yearly: Option<bool>,
}

/// `GET /api/oauth/v1/me`. Every field optional/defaulted: an older server that
/// omits a field must still deserialize.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Account {
    /// The account's stable id. Aliased because the server may name it `userId`,
    /// `id`, or `sub`. Used for the browser-bridge same-account proof (Option B).
    #[serde(default, alias = "userId", alias = "id", alias = "sub")]
    pub user_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
    /// The tier actually in force now (a lapsed paid plan reads `free`).
    #[serde(default)]
    pub active_tier: Option<String>,
    #[serde(default)]
    pub entitlements: Vec<String>,
    #[serde(default)]
    pub subscription: Option<Subscription>,
}

impl Account {
    /// The tier in force: `active_tier`, else `tier`, else `free`.
    pub fn effective_tier(&self) -> String {
        self.active_tier
            .as_deref()
            .or(self.tier.as_deref())
            .filter(|t| !t.trim().is_empty())
            .unwrap_or("free")
            .to_ascii_lowercase()
    }

    /// May this account run the coding agent? The `code` entitlement is the
    /// server's answer; the tier rank is a fallback for an older server that
    /// doesn't send entitlements yet.
    pub fn can_use_agent(&self) -> bool {
        if self.entitlements.iter().any(|e| e == CODE_ENTITLEMENT) {
            return true;
        }
        self.entitlements.is_empty()
            && tier_rank(&self.effective_tier()) >= tier_rank(AGENT_MIN_TIER)
    }
}

pub async fn fetch_me() -> Result<Account, ApiError> {
    do_authenticated(|client, access| async move {
        let resp = client
            .get(endpoint("/api/oauth/v1/me"))
            .bearer_auth(access)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(handle_error_status(resp).await);
        }
        resp.json::<Account>()
            .await
            .map_err(|e| ApiError::Decode(e.to_string()))
    })
    .await
}

/// `GET /api/oauth/v1/me` with an EXPLICIT bearer token (not the host's own). Used
/// by the browser bridge to verify a peer's `cnat_` token resolves to the SAME
/// account (Option B account-token proof) — no refresh/retry, one shot.
pub async fn fetch_me_with_token(token: &str) -> Result<Account, ApiError> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| ApiError::Network(e.to_string()))?;
    let resp = client
        .get(endpoint("/api/oauth/v1/me"))
        .bearer_auth(token)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(handle_error_status(resp).await);
    }
    resp.json::<Account>()
        .await
        .map_err(|e| ApiError::Decode(e.to_string()))
}

/// `GET /api/config/client` — only the parts the app consumes.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ClientConfig {
    /// Named links (`pricing`, `billing`, `support`, …) → absolute URLs.
    #[serde(default)]
    pub links: HashMap<String, String>,
}

pub async fn fetch_client_config() -> Result<ClientConfig, ApiError> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| ApiError::Network(e.to_string()))?;
    let resp = client.get(endpoint("/api/config/client")).send().await?;
    if !resp.status().is_success() {
        return Err(handle_error_status(resp).await);
    }
    resp.json::<ClientConfig>()
        .await
        .map_err(|e| ApiError::Decode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_ladder_orders_pro_above_premium() {
        assert!(tier_rank("free") < tier_rank("starter"));
        assert!(tier_rank("starter") < tier_rank("premium"));
        assert!(tier_rank("premium") < tier_rank("pro"));
        assert!(tier_rank("pro") < tier_rank("pro_max"));
        assert_eq!(tier_rank("Pro Max"), tier_rank("pro_max"));
        assert_eq!(tier_rank("basic"), tier_rank("starter"));
        assert_eq!(tier_rank("something-new"), 0);
    }

    #[test]
    fn agent_gate_prefers_entitlements_then_tier() {
        let mut a: Account = serde_json::from_str(
            r#"{"tier":"pro","active_tier":"free","entitlements":["chat"]}"#,
        )
        .unwrap();
        assert_eq!(a.effective_tier(), "free");
        assert!(!a.can_use_agent(), "lapsed plan without `code` must be gated");

        a.entitlements.push("code".into());
        assert!(a.can_use_agent());

        let old_server: Account = serde_json::from_str(r#"{"tier":"starter"}"#).unwrap();
        assert!(old_server.can_use_agent(), "no entitlements → tier fallback");

        let free: Account = serde_json::from_str("{}").unwrap();
        assert!(!free.can_use_agent());
    }
}

#[cfg(test)]
mod live_identity_tests {
    /// The browser extension will compare the desktop's `identity.userId` with
    /// its own `/me` id (the server's contract). This pins that the OAuth
    /// `sub` the desktop holds IS the `/me` `user_id`.
    ///   cargo test -p cn_core --lib live_me_user_id_is_the_oauth_sub -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "live: /me vs keyring sub (network + keyring)"]
    async fn live_me_user_id_is_the_oauth_sub() {
        crate::test_support::ensure_crypto_provider();
        let sub = crate::auth::load_active_user_id().ok().flatten().expect("signed in");
        let me = super::fetch_me().await.expect("/me");
        eprintln!("sub={sub} me.user_id={:?} me.email_present={}", me.user_id, me.email.is_some());
        assert_eq!(me.user_id.as_deref(), Some(sub.as_str()), "/me user_id differs from the OAuth sub");
    }
}
