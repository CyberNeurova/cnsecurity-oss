//! `/v1/model-keys` and `/v1/models`: people's own model-provider keys
//! (`model_keys.rs`) and the models a person can run on.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use uuid::Uuid;

use crate::model_keys::{KeyChange, KeyError, Keys, NewKey, Who};
use crate::{auth, err, App, ErrorResp};

type Fail = (StatusCode, Json<ErrorResp>);

fn fail(e: KeyError) -> Fail {
    err(StatusCode::from_u16(e.0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), e.1)
}

fn keys(app: &App) -> Result<&Keys, Fail> {
    if !app.cfg.own_model_keys {
        return Err(err(StatusCode::FORBIDDEN, "models are set by this server: there are no own keys to add here"));
    }
    app.keys.as_deref().ok_or_else(|| {
        err(StatusCode::SERVICE_UNAVAILABLE, "own model keys are off on this server: it needs CN_KEYS_KEY")
    })
}

/// The person asking, with their company and whether they administer it.
/// The local single-user app has no company.
pub(crate) async fn who(app: &App, user: &auth::AuthUser) -> Who {
    let (company, admin) = match &app.pool {
        Some(pool) => match crate::db::membership(pool, user.user_id).await {
            Ok(Some((company, role))) => (Some(company), role == "owner" || role == "admin"),
            Ok(None) => (None, false),
            Err(e) => {
                log::warn!("[keys] company lookup failed: {e}");
                (None, false)
            }
        },
        None => (None, false),
    };
    Who { user: user.user_id, company, admin }
}

/// The provider catalog, for the page's "add a key" form.
fn catalog(local: bool) -> serde_json::Value {
    use cn_core::providers::{Kind, Wire};
    let list: Vec<_> = cn_core::providers::PROVIDERS
        .iter()
        .filter(|p| local || p.kind != Kind::Local)
        .map(|p| {
            serde_json::json!({
                "id": p.id,
                "name": p.name,
                "keys_url": p.keys_url,
                "base_url": p.base_url,
                "needs_base_url": p.base_url.is_empty(),
                "kind": p.kind,
                "keyless": p.kind.keyless(),
                "anthropic_style": p.wire == Wire::Anthropic,
            })
        })
        .collect();
    serde_json::Value::Array(list)
}

/// The person's keys (never the keys themselves), their company's, and its policy.
pub async fn list_keys(State(app): State<App>, headers: HeaderMap) -> Result<Json<serde_json::Value>, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let Some(k) = app.keys.as_deref() else {
        return Ok(Json(serde_json::json!({ "enabled": false, "local": app.local, "providers": catalog(app.local), "keys": [] })));
    };
    let who = who(&app, &user).await;
    let list = k.list(&who).await.map_err(fail)?;
    let policy = k.policy(&who).await.map_err(fail)?;
    Ok(Json(serde_json::json!({
        "enabled": true,
        "local": app.local,
        "providers": catalog(app.local),
        "keys": list,
        "company": who.company.map(|id| serde_json::json!({ "id": id, "admin": who.admin })),
        "policy": policy,
    })))
}

/// Add a key. It is checked with the provider first and saved only if accepted.
pub async fn add_key(State(app): State<App>, headers: HeaderMap, Json(input): Json<NewKey>) -> Result<Json<serde_json::Value>, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let who = who(&app, &user).await;
    let view = keys(&app)?.add(&who, input).await.map_err(fail)?;
    crate::funding::forget(user.user_id);
    Ok(Json(serde_json::json!(view)))
}

pub async fn update_key(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(change): Json<KeyChange>,
) -> Result<Json<serde_json::Value>, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let who = who(&app, &user).await;
    let view = keys(&app)?.update(&who, id, change).await.map_err(fail)?;
    crate::funding::forget(user.user_id);
    Ok(Json(serde_json::json!(view)))
}

pub async fn delete_key(State(app): State<App>, Path(id): Path<Uuid>, headers: HeaderMap) -> Result<StatusCode, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let who = who(&app, &user).await;
    keys(&app)?.remove(&who, id).await.map_err(fail)?;
    crate::funding::forget(user.user_id);
    Ok(StatusCode::NO_CONTENT)
}

/// Check a key again with its provider and refresh its models.
pub async fn test_key(State(app): State<App>, Path(id): Path<Uuid>, headers: HeaderMap) -> Result<Json<serde_json::Value>, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let who = who(&app, &user).await;
    let view = keys(&app)?.test(&who, id).await.map_err(fail)?;
    Ok(Json(serde_json::json!(view)))
}

#[derive(Deserialize)]
pub struct PolicyReq {
    /// The providers the company's members may run on; `null` = any.
    allowed: Option<Vec<String>>,
}

pub async fn set_policy(State(app): State<App>, headers: HeaderMap, Json(req): Json<PolicyReq>) -> Result<StatusCode, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let who = who(&app, &user).await;
    keys(&app)?.set_policy(&who, req.allowed).await.map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) fn our_model_name(cfg: &crate::config::Config, id: &str) -> String {
    if let Some(n) = cfg.model_names.get(id).map(|n| n.trim()).filter(|n| !n.is_empty()) {
        return n.to_string();
    }
    if id == cfg.model { "CyberNeurova".into() } else { "CyberNeurova (alternative)".into() }
}

/// Every model this person can run on: CyberNeurova's (the default) first,
/// then each of their keys' models, within their company's policy.
pub async fn list_models(State(app): State<App>, headers: HeaderMap) -> Result<Json<serde_json::Value>, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let mut ours: Vec<String> = vec![app.cfg.model.clone(), app.cfg.plan_model.clone()];
    ours.extend(app.cfg.model_windows.keys().cloned());
    let mut seen = std::collections::HashSet::new();
    ours.retain(|m| seen.insert(m.clone()));
    let ours: Vec<_> = ours
        .iter()
        .map(|id| {
            serde_json::json!({
                "id": id,
                "name": our_model_name(&app.cfg, id),
                "context_tokens": cn_core::models::context_tokens_for(id),
            })
        })
        .collect();
    let mut ours = ours;
    let mut own = Vec::new();
    let mut cn_key = false;
    if let Some(k) = app.keys.as_deref() {
        let who = who(&app, &user).await;
        let policy = k.policy(&who).await.map_err(fail)?;
        for v in k.list(&who).await.map_err(fail)? {
            if policy.as_ref().is_some_and(|p| !p.contains(&v.provider)) {
                continue;
            }
            // A CyberNeurova key runs the CyberNeurova models (by their plain
            // ids): its models join that group, under the names customers see.
            if v.provider == cn_core::providers::CYBERNEUROVA {
                cn_key = true;
                for m in &v.models {
                    if !ours.iter().any(|o| o["id"] == m.id.as_str()) {
                        ours.push(serde_json::json!({
                            "id": m.id,
                            "name": our_model_name(&app.cfg, &m.id),
                            "context_tokens": m.context_tokens,
                        }));
                    }
                }
                continue;
            }
            own.push(serde_json::json!({
                "key_id": v.id,
                "provider": v.provider,
                "provider_name": v.provider_name,
                "label": v.label,
                "owner": v.owner,
                "models": v.models,
            }));
        }
    }
    // Signed in on a CyberNeurova plan (and no key of their own for it): the
    // plan's models, with the windows they're really served with.
    let plan = if cn_key { None } else { crate::funding::plan_models(&app, &user).await };
    let (default, source) = match &plan {
        Some(p) if !p.models.is_empty() => {
            ours = p.models.iter().map(|m| serde_json::json!(m)).collect();
            let d = if p.models.iter().any(|m| m.id == app.cfg.model) { app.cfg.model.clone() } else { p.default.clone().unwrap_or_default() };
            (d, "plan")
        }
        _ if cn_key => (app.cfg.model.clone(), "key"),
        _ if !app.cfg.api_key.is_empty() => (app.cfg.model.clone(), "server"),
        _ => (app.cfg.model.clone(), "none"),
    };
    let default_model = ours.iter().find(|m| m["id"] == default.as_str()).cloned();
    Ok(Json(serde_json::json!({
        "default": default,
        // What the default runs on: `plan` (the person's CyberNeurova plan),
        // `key` (their CyberNeurova API key), `server` or `none`.
        "source": source,
        "default_name": default_model.as_ref().map(|m| m["name"].clone()),
        "default_context": default_model.as_ref().map(|m| m["context_tokens"].clone()),
        "cyberneurova": ours,
        "providers": own,
        // Whether a run on CyberNeurova's models can start: the server has a
        // key, this person added their own, or their plan runs them.
        "default_ready": source != "none",
    })))
}

/// Local app: save one of this person's keys to their CyberNeurova account on
/// the cloud app, as them (their signed-in session). The key is sent once,
/// over https, to their own account, where it is sealed again; the local copy
/// stays. A person chooses this per key.
pub async fn sync_key(State(app): State<App>, Path(id): Path<Uuid>, headers: HeaderMap) -> Result<Json<serde_json::Value>, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    if !app.local {
        return Err(err(StatusCode::BAD_REQUEST, "keys are saved to an account from the local app"));
    }
    let s = app.signin.as_deref().ok_or_else(|| err(StatusCode::BAD_REQUEST, "sign-in isn't set up on this app"))?;
    // Signed in through any browser: the desktop window has no cookie of its own.
    let access = s.local_access().await.map_err(|e| err(StatusCode::UNAUTHORIZED, e))?;
    let who = who(&app, &user).await;
    let k = keys(&app)?;
    let key = k.for_sync(&who, id).await.map_err(fail)?;
    let cloud = s.config().cloud.clone();
    if !cloud.starts_with("https://") && !cloud.starts_with("http://127.0.0.1") {
        return Err(err(StatusCode::BAD_REQUEST, "the cloud app's address must be https"));
    }
    let http = reqwest::Client::builder()
        .user_agent(cn_core::api::user_agent())
        .timeout(std::time::Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let resp = http
        .post(format!("{cloud}/v1/model-keys"))
        .bearer_auth(&access)
        .json(&serde_json::json!({
            "provider": key.provider,
            "label": key.label,
            "api_key": key.api_key,
            "base_url": key.base_url,
        }))
        .send()
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("couldn't reach your account: {e}")))?;
    let status = resp.status();
    if !status.is_success() {
        let reason = resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
            .unwrap_or_else(|| format!("HTTP {status}"));
        return Err(err(StatusCode::BAD_GATEWAY, format!("your account didn't take the key: {reason}")));
    }
    let view = k.mark_synced(&who, id).await.map_err(fail)?;
    Ok(Json(serde_json::json!(view)))
}
