//! Skills and methods: how a person likes work done, kept for them and used by
//! every run of theirs (`cn_core::methods`).
//!
//! - **Methods** are the person's own: their procedures, preferences and past
//!   solutions, in categories. They add, import, edit and delete them here.
//!   An agent may save one too; it isn't used until the person approves it.
//! - **Skills** are the app's built-in procedures, listed so people know what
//!   the agents already know how to do.
//!
//! Each person has their own library (`<state dir>/methods/<person>`); a run
//! gets it through `HeadlessConfig::methods_dir`, so one person's methods never
//! reach another's runs.

use std::path::PathBuf;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use cn_core::methods;
use serde::Deserialize;

use crate::project_api::Fail;
use crate::{err, require_user, App};

/// The person's library.
pub(crate) fn dir_for(app: &App, user: uuid::Uuid) -> PathBuf {
    let who = if user.is_nil() { "local".to_string() } else { user.simple().to_string() };
    app.cfg.state_dir.join("methods").join(who)
}

async fn in_library<T: Send + 'static>(app: &App, headers: &HeaderMap, f: impl FnOnce() -> T + Send + 'static) -> Result<T, Fail> {
    let user = require_user(app, headers, None).await?;
    let dir = dir_for(app, user.user_id);
    tokio::task::spawn_blocking(move || methods::scoped_sync(dir, f))
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "the methods library failed"))
}

/// GET /v1/methods: the person's methods, the categories, and the built-in skills.
pub async fn list(State(app): State<App>, headers: HeaderMap) -> Result<Json<serde_json::Value>, Fail> {
    let all = in_library(&app, &headers, methods::list).await?;
    let pending: Vec<_> = all.iter().filter(|m| methods::needs_approval(m)).map(|m| format!("{}/{}", m.category, m.slug)).collect();
    let mut categories: Vec<String> = methods::DEFAULT_CATEGORIES.iter().map(|c| c.to_string()).collect();
    for m in &all {
        if !categories.contains(&m.category) {
            categories.push(m.category.clone());
        }
    }
    let skills: Vec<_> = cn_core::tools::skills::builtin_skills()
        .iter()
        .map(|s| serde_json::json!({ "key": s.key, "when": s.when, "body": s.body }))
        .collect();
    Ok(Json(serde_json::json!({ "methods": all, "pending": pending, "categories": categories, "skills": skills })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveReq {
    category: String,
    title: String,
    #[serde(default)]
    when: String,
    #[serde(default)]
    tags: Vec<String>,
    body: String,
    #[serde(default)]
    previous_category: Option<String>,
    #[serde(default)]
    previous_slug: Option<String>,
}

/// POST /v1/methods: add or edit one of the person's methods.
pub async fn save(State(app): State<App>, headers: HeaderMap, Json(req): Json<SaveReq>) -> Result<Json<methods::Method>, Fail> {
    if req.title.trim().is_empty() || req.body.trim().is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "a method needs a title and its steps"));
    }
    let input = methods::MethodInput {
        category: req.category,
        title: req.title,
        when: req.when,
        tags: req.tags,
        source: "user".into(),
        body: req.body,
        previous_category: req.previous_category,
        previous_slug: req.previous_slug,
        ..Default::default()
    };
    in_library(&app, &headers, move || methods::save(input))
        .await?
        .map(Json)
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReq {
    file_name: String,
    text: String,
    #[serde(default)]
    category: String,
}

/// POST /v1/methods/import: a .md or .txt file the person picked.
pub async fn import(State(app): State<App>, headers: HeaderMap, Json(req): Json<ImportReq>) -> Result<Json<methods::Method>, Fail> {
    let category = if req.category.trim().is_empty() { "solutions".to_string() } else { req.category };
    in_library(&app, &headers, move || methods::import(&req.file_name, &req.text, &category))
        .await?
        .map(Json)
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))
}

/// DELETE /v1/methods/:category/:slug
pub async fn remove(State(app): State<App>, Path((category, slug)): Path<(String, String)>, headers: HeaderMap) -> Result<Json<serde_json::Value>, Fail> {
    let gone = in_library(&app, &headers, move || methods::delete(&category, &slug))
        .await?
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::json!({ "deleted": gone })))
}

/// POST /v1/methods/:category/:slug/approve: an agent's method becomes the person's.
pub async fn approve(State(app): State<App>, Path((category, slug)): Path<(String, String)>, headers: HeaderMap) -> Result<Json<methods::Method>, Fail> {
    in_library(&app, &headers, move || methods::approve(&category, &slug))
        .await?
        .map(Json)
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))
}

/// POST /v1/methods/:category/:slug/discard: an agent's method is dropped (or
/// the person's own text comes back, if the agent had rewritten it).
pub async fn discard(State(app): State<App>, Path((category, slug)): Path<(String, String)>, headers: HeaderMap) -> Result<Json<serde_json::Value>, Fail> {
    let done = in_library(&app, &headers, move || methods::discard(&category, &slug))
        .await?
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::json!({ "discarded": done })))
}
