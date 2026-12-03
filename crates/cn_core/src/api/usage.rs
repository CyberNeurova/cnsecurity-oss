//! Plan-usage REST client + wire/data types for `GET /api/oauth/v1/usage`.
//!
//! The REST client layer for the Tauri host. UI-framework-free async HTTP +
//! wire/data types + `fetch_usage`; any UI-coupled state belongs in the host.
//!
//!
//! Actual response shape:

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::config;

// ---------------------------------------------------------------------------
// Public data types (consumed by the UI store)
// ---------------------------------------------------------------------------

/// One usage bucket — e.g. "5-hour limit", "Weekly · all models",
/// "Weekly · premium models". Shape mirrors the documented endpoint:
/// `{used, limit, resetsAt}`. Optional `window_hours` is set for the
/// session bucket only.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageBucket {
    /// Stable window key: `session` | `weekly` | `weekly_premium`. The UI keys
    /// translations, warnings and dismissals on this, never on `label`.
    pub kind: String,
    pub label: String,
    pub used: u64,
    pub limit: u64,
    /// When the bucket resets (UTC). Used to render "resets in Xh"
    /// relative timestamps in the panel.
    pub resets_at: Option<DateTime<Utc>>,
    /// The server's whole-number percentage (its meter definition: a plan
    /// counts only while paid up). Preferred over recomputing from used/limit.
    pub server_pct: Option<u8>,
}

impl UsageBucket {
    /// Percentage used, clamped to 0..=100 so a server bug returning
    /// `used > limit` doesn't break layout. The server's own `pct` wins.
    pub fn percent(&self) -> u8 {
        if let Some(p) = self.server_pct {
            return p.min(100);
        }
        if self.limit == 0 {
            return 0;
        }
        let pct = (self.used as f64 / self.limit as f64) * 100.0;
        pct.round().clamp(0.0, 100.0) as u8
    }

    /// Human-readable "resets in 2h 14m" / "resets tomorrow". `None`
    /// if `resets_at` is unset. Picks the largest unit so it reads
    /// naturally — minutes-precision for under-an-hour deltas, hours
    /// for under-a-day, days otherwise.
    pub fn resets_in_label(&self, now: DateTime<Utc>) -> Option<String> {
        let resets_at = self.resets_at?;
        let delta = resets_at.signed_duration_since(now);
        if delta.num_seconds() <= 0 {
            return Some("resetting…".to_string());
        }
        let total_minutes = delta.num_minutes();
        if total_minutes < 60 {
            return Some(format!("resets in {total_minutes}m"));
        }
        let total_hours = delta.num_hours();
        if total_hours < 24 {
            return Some(format!("resets in {total_hours}h"));
        }
        let total_days = delta.num_days();
        Some(format!("resets in {total_days}d"))
    }
}

/// Snapshot of one usage fetch. Mirrors the documented shape:
/// `{tier, session, weekly, weekly_premium, extra}`. We carry tier
/// as a freeform string so a new tier name doesn't blow up parsing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageSnapshot {
    pub tier: String,
    /// Buckets in display order: session (5-hour), weekly-all,
    /// weekly-premium. The labels are populated server-side; if a
    /// bucket isn't returned we just don't render it.
    pub buckets: Vec<UsageBucket>,
    /// "Extra units" / pay-as-you-go remaining (optional — only set
    /// on tiers that have it).
    pub extra_remaining: Option<u64>,
    /// When this snapshot was fetched (used for "updated 2m ago"
    /// label in the panel).
    pub fetched_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Error + wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, thiserror::Error)]
pub enum UsageApiError {
    #[error("authentication expired")]
    AuthExpired,
    #[error("network error: {0}")]
    Network(String),
    #[error("server error ({status}): {body}")]
    Server { status: u16, body: String },
    #[error("malformed response: {0}")]
    Decode(String),
}

impl From<reqwest::Error> for UsageApiError {
    fn from(err: reqwest::Error) -> Self {
        UsageApiError::Network(err.to_string())
    }
}

/// Subscription metadata. Optional — free tier omits it.
#[derive(Debug, Deserialize)]
struct SubscriptionWire {
    #[allow(dead_code)]
    status: Option<String>,
    /// Server emits `end` (not `ends_at` per the stale docs).
    #[allow(dead_code)]
    end: Option<DateTime<Utc>>,
    #[allow(dead_code)]
    auto_renew: Option<bool>,
}

/// Legacy token pool — period-scoped (typically monthly). Kept on the
/// wire for backwards compatibility; the richer `usage_windows` block
/// is what newer UIs should prefer.
#[derive(Debug, Deserialize)]
struct TokensWire {
    #[allow(dead_code)]
    used: u64,
    #[allow(dead_code)]
    limit: u64,
    #[allow(dead_code)]
    remaining: Option<u64>,
    #[allow(dead_code)]
    reset_at: Option<DateTime<Utc>>,
    #[allow(dead_code)]
    percent_used: Option<f32>,
}

/// One unit-based window (session / weekly / weekly_premium). Same
/// shape across all three — the optional `window_hours` and
/// `reset_at` flag the session vs the longer-period buckets.
#[derive(Debug, Deserialize)]
struct UnitsWindowWire {
    units_used: u64,
    units_limit: u64,
    #[allow(dead_code)]
    units_remaining: Option<u64>,
    #[serde(default)]
    #[allow(dead_code)]
    window_hours: Option<u64>,
    #[serde(default)]
    reset_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pct: Option<f64>,
}

impl UnitsWindowWire {
    fn into_bucket(self, kind: &str, label: String) -> Option<UsageBucket> {
        (self.units_limit > 0).then(|| UsageBucket {
            kind: kind.to_string(),
            label,
            used: self.units_used,
            limit: self.units_limit,
            resets_at: self.reset_at,
            server_pct: self.pct.map(|p| p.round().clamp(0.0, 100.0) as u8),
        })
    }
}

/// Pay-as-you-go pool ("Extra units"). Different shape from the
/// limit-bound windows — only `remaining` matters for display.
#[derive(Debug, Deserialize)]
struct ExtraUnitsWire {
    remaining: u64,
    #[allow(dead_code)]
    spent_usd: Option<f32>,
    #[allow(dead_code)]
    auto_reload: Option<bool>,
}

/// Container for the three unit-based windows + the extra pool.
#[derive(Debug, Deserialize)]
struct UsageWindowsWire {
    #[serde(default)]
    session: Option<UnitsWindowWire>,
    #[serde(default)]
    weekly: Option<UnitsWindowWire>,
    #[serde(default)]
    weekly_premium: Option<UnitsWindowWire>,
    #[serde(default)]
    extra_units: Option<ExtraUnitsWire>,
}

#[derive(Debug, Deserialize)]
struct UsageResponseWire {
    #[allow(dead_code)]
    user_id: Option<String>,
    tier: String,
    #[serde(default)]
    #[allow(dead_code)]
    subscription: Option<SubscriptionWire>,
    #[serde(default)]
    #[allow(dead_code)]
    tokens: Option<TokensWire>,
    #[serde(default)]
    #[allow(dead_code)]
    fallback_tokens: Option<TokensWire>,
    #[serde(default)]
    usage_windows: Option<UsageWindowsWire>,
}

// ---------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------

/// Map a shared [`TokenError`](crate::auth::TokenError) to `UsageApiError`.
fn map_token_err(e: crate::auth::TokenError) -> UsageApiError {
    match e {
        crate::auth::TokenError::AuthExpired => UsageApiError::AuthExpired,
        crate::auth::TokenError::Network(s) => UsageApiError::Network(s),
    }
}

fn http_client() -> Result<reqwest::Client, UsageApiError> {
    let user_agent = crate::api::user_agent();
    reqwest::Client::builder()
        .user_agent(user_agent)
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| UsageApiError::Network(e.to_string()))
}

async fn current_token() -> Result<(String, String), UsageApiError> {
    tokio::task::spawn_blocking(crate::auth::get_fresh_access_token_blocking)
        .await
        .map_err(|e| UsageApiError::Network(format!("refresh task join: {e}")))?
        .map_err(map_token_err)
}

fn endpoint(path: &str) -> String {
    format!("{}{}", config::AUTH_BASE_URL, path)
}

pub async fn fetch_usage() -> Result<UsageSnapshot, UsageApiError> {
    let client = http_client()?;
    let (user_id, access) = current_token().await?;

    let url = endpoint("/api/oauth/v1/usage");
    let resp = client
        .get(&url)
        .bearer_auth(&access)
        .send()
        .await
        .map_err(|e| UsageApiError::Network(e.to_string()))?;

    let status = resp.status();

    // 401 → coordinated force-refresh + retry (reuses a peer's rotated
    // token if one beat us to it).
    if status.as_u16() == 401 {
        let uid = user_id.clone();
        let stale = access.clone();
        let new_access = tokio::task::spawn_blocking(move || {
            crate::auth::force_refresh_after_401_blocking(&uid, &stale)
        })
        .await
        .map_err(|e| UsageApiError::Network(format!("refresh task join: {e}")))?
        .map_err(map_token_err)?;
        let retry = client
            .get(&url)
            .bearer_auth(&new_access)
            .send()
            .await
            .map_err(|e| UsageApiError::Network(e.to_string()))?;
        return parse_response(retry).await;
    }

    parse_response(resp).await
}

async fn parse_response(resp: reqwest::Response) -> Result<UsageSnapshot, UsageApiError> {
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(UsageApiError::Server {
            status: status.as_u16(),
            body,
        });
    }
    let parsed: UsageResponseWire = resp
        .json()
        .await
        .map_err(|e| UsageApiError::Decode(format!("usage: {e}")))?;

    // Build display buckets from `usage_windows` (the live server's
    // unit-based shape). Three buckets, in display order: session
    // (5-hour-ish), weekly (all models), weekly premium. Each bucket
    // is lifted into the renderer's bucket-agnostic shape (label,
    // used, limit, resets_at). Buckets with `units_limit == 0` are
    // omitted so empty tiers don't show stub rows.
    let mut buckets = Vec::new();
    let mut extra_remaining = None;
    if let Some(windows) = parsed.usage_windows {
        // English labels are a fallback only — the UI translates by `kind`.
        if let Some(s) = windows.session {
            let hrs = s.window_hours.unwrap_or(5);
            buckets.extend(s.into_bucket("session", format!("{hrs}-hour session")));
        }
        if let Some(w) = windows.weekly {
            buckets.extend(w.into_bucket("weekly", "This week \u{00B7} all models".to_string()));
        }
        if let Some(wp) = windows.weekly_premium {
            buckets.extend(wp.into_bucket("weekly_premium", "Flagship models this week".to_string()));
        }
        extra_remaining = windows.extra_units.map(|e| e.remaining);
    }

    Ok(UsageSnapshot {
        tier: parsed.tier,
        buckets,
        extra_remaining,
        fetched_at: Utc::now(),
    })
}
