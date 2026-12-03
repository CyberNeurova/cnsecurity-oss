//! Auth helpers for cn_web.
//!
//! Token validation and scope checking are plain async functions — handlers
//! call them directly rather than going through an Axum extractor layer.
//! This avoids a circular-import between `main` (which owns `App`) and this
//! module while keeping the logic in one place.
//!
//! When `pool` is `None` (DATABASE_URL not set) both checks are bypassed so
//! the server works in local dev without a database.

use std::sync::Arc;

use axum::http::StatusCode;
use axum::Json;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Authenticated user (returned by `extract`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct AuthUser {
    pub user_id: Uuid,
    /// How to reach this person's own CyberNeurova plan (sign-in session or
    /// their `cnat_` token), for a server that runs models on it (`plan.rs`).
    pub plan: Option<crate::plan::PlanAuth>,
    /// The CyberNeurova plan (`free` | `starter` | `premium` | `pro` |
    /// `pro_max`) from sign-in; `None` without sign-in (`slots.rs`).
    pub tier: Option<String>,
    /// The account's email and name from sign-in (`org.rs`).
    pub email: Option<String>,
    pub name: Option<String>,
}

// ---------------------------------------------------------------------------
// Token extraction
// ---------------------------------------------------------------------------

/// Extract and validate the Bearer token from request headers.
///
/// Returns `Ok(AuthUser)` on success, or a ready Axum response on failure.
/// When `pool` is `None` (dev mode), returns a placeholder user and skips DB.
pub async fn extract(
    headers: &axum::http::HeaderMap,
    pool: &Option<Arc<PgPool>>,
) -> Result<AuthUser, (StatusCode, Json<serde_json::Value>)> {
    extract_with_token(headers, pool, None).await
}

/// Like [`extract`], but also accepts a token from a query parameter. SSE
/// clients (`EventSource`) cannot set headers; the caller may pass `?token=`.
pub async fn extract_with_token(
    headers: &axum::http::HeaderMap,
    pool: &Option<Arc<PgPool>>,
    query_token: Option<&str>,
) -> Result<AuthUser, (StatusCode, Json<serde_json::Value>)> {
    let Some(pool) = pool else {
        return Ok(AuthUser { user_id: Uuid::nil(), plan: None, tier: None, email: None, name: None });
    };

    let token = query_token
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .or_else(|| extract_bearer(headers))
        .ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Missing Authorization: Bearer <token> header"})),
        )
    })?;

    match crate::db::validate_token(pool, &token).await {
        Ok(Some(user_id)) => Ok(AuthUser { user_id, plan: None, tier: None, email: None, name: None }),
        Ok(None) => Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Invalid or expired token"})),
        )),
        Err(e) => {
            log::error!("[auth] token validation error: {e}");
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "auth check failed"})),
            ))
        }
    }
}

fn extract_bearer(headers: &axum::http::HeaderMap) -> Option<String> {
    let value = headers.get(axum::http::header::AUTHORIZATION)?.to_str().ok()?;
    value.strip_prefix("Bearer ").map(|s| s.trim().to_owned())
}

// ---------------------------------------------------------------------------
// Scope guard
// ---------------------------------------------------------------------------

/// Return `Err(403)` when the user's companies do not have `target` in their
/// `cnsecurity.allowed_targets` list.  Skipped when `pool` is `None`.
pub async fn check_scope(
    pool: &Option<Arc<PgPool>>,
    user: &AuthUser,
    target: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    // No database is the local single-user host (or the explicit insecure dev
    // server). With a database EVERY user is checked: an account whose id
    // happens to be the nil UUID (the dev seed) gets no pass.
    let Some(pool) = pool else { return Ok(()); };

    match crate::db::is_target_allowed(pool, user.user_id, target).await {
        Ok(true) => Ok(()),
        Ok(false) => Err((
            StatusCode::FORBIDDEN,
            Json(json!({"error": "this target isn't one of your targets: set it in Targets"})),
        )),
        Err(e) => {
            log::error!("[auth] scope check error: {e}");
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "scope check failed"})),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_mode_needs_no_token() {
        let headers = axum::http::HeaderMap::new();
        let user = extract(&headers, &None).await.expect("local extract");
        assert_eq!(user.user_id, Uuid::nil());
        let user = extract_with_token(&headers, &None, Some("ignored"))
            .await
            .expect("local query token ignored");
        assert_eq!(user.user_id, Uuid::nil());
    }
}
