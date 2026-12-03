//! The account's methods store — one per account, shared by desktop, CLI, mobile
//! and web (the extension has its own). `GET/POST /api/oauth/v1/me/methods`,
//! `PATCH/DELETE /api/oauth/v1/me/methods/{id}`; spec: the server's API.
//!
//! Every write is "newest `updated_at` wins": a write the server already has a
//! newer version of comes back `applied: false` with that version, and the
//! caller takes it. The local library ([`crate::methods`]) stays the source of
//! truth; [`crate::methods_sync`] mirrors it through these calls.

use serde::Deserialize;

use super::chats::{do_authenticated, endpoint, ApiError};

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct RemoteMethod {
    pub id: String,
    pub category: String,
    pub slug: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub when: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct Tombstone {
    pub id: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub deleted_at: String,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Page {
    #[serde(default)]
    pub methods: Vec<RemoteMethod>,
    #[serde(default)]
    pub deleted: Vec<Tombstone>,
    #[serde(default)]
    pub server_time: String,
    /// The `updated_after` was older than the tombstone window: this is the whole
    /// list, and anything missing from it is gone.
    #[serde(default)]
    pub full: bool,
    #[serde(default = "yes")]
    pub ai_memory_enabled: bool,
}

/// What became of a create or an edit.
#[derive(Debug, Clone, PartialEq)]
pub enum Pushed {
    /// Stored as sent (the server's normalized copy).
    Stored(RemoteMethod),
    /// The server has a NEWER version: take it.
    Newer(RemoteMethod),
    /// A NEWER delete is stored: delete it here.
    DeletedNewer,
    /// No live method with that id (PATCH only): create it instead.
    NotFound,
}

/// What became of a delete.
#[derive(Debug, Clone, PartialEq)]
pub enum Removed {
    Deleted,
    /// An edit newer than the delete is stored: restore it here.
    EditWins(RemoteMethod),
    NotFound,
}

/// The fields a push sends. Never category/slug on an edit (a rename is a new
/// method plus a delete), so a PATCH can't land on another method's pair.
#[derive(Debug, Clone, PartialEq)]
pub struct Outgoing {
    pub category: String,
    pub slug: String,
    pub title: String,
    pub when: String,
    pub tags: Vec<String>,
    pub source: String,
    pub body: String,
    /// When it was edited on this device (ISO 8601), never "now" for a queued edit.
    pub updated_at: String,
}

/// One request; returns the status and JSON body (non-2xx included, since 404
/// and "not applied" are answers, not failures). 401 refreshes and retries.
async fn call(method: reqwest::Method, path: String, body: Option<serde_json::Value>) -> Result<(u16, serde_json::Value), ApiError> {
    do_authenticated(move |client, access| {
        let (method, path, body) = (method.clone(), path.clone(), body.clone());
        async move {
            let mut rb = client.request(method, endpoint(&path)).bearer_auth(access);
            if let Some(b) = body {
                rb = rb.json(&b);
            }
            let resp = rb.send().await?;
            let status = resp.status().as_u16();
            if status == 401 {
                return Err(ApiError::AuthExpired);
            }
            let text = resp.text().await.unwrap_or_default();
            let json = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
            if status >= 500 || (status >= 400 && !matches!(status, 404 | 409)) {
                return Err(ApiError::Server { status, body: text });
            }
            Ok((status, json))
        }
    })
    .await
}

fn method_of(v: &serde_json::Value) -> Option<RemoteMethod> {
    serde_json::from_value(v.get("method")?.clone()).ok()
}

/// What a 2xx write answered.
fn pushed(status: u16, v: &serde_json::Value) -> Result<Pushed, ApiError> {
    if status == 404 {
        return Ok(Pushed::NotFound);
    }
    let applied = v.get("applied").and_then(|a| a.as_bool()).unwrap_or(true);
    match (method_of(v), applied) {
        (Some(m), true) => Ok(Pushed::Stored(m)),
        (Some(m), false) => Ok(Pushed::Newer(m)),
        (None, _) if v.get("deleted").is_some() => Ok(Pushed::DeletedNewer),
        _ => Err(ApiError::Decode(format!("unexpected methods answer ({status}): {v}"))),
    }
}

/// Everything (no `after`), or what changed since a previous `server_time`.
pub async fn pull(after: Option<&str>) -> Result<Page, ApiError> {
    let path = match after {
        Some(a) => format!("/api/oauth/v1/me/methods?updated_after={}", super::botsection::url_encode_query(a)),
        None => "/api/oauth/v1/me/methods".to_string(),
    };
    let (status, v) = call(reqwest::Method::GET, path, None).await?;
    if status != 200 {
        return Err(ApiError::Server { status, body: v.to_string() });
    }
    serde_json::from_value(v).map_err(|e| ApiError::Decode(e.to_string()))
}

pub async fn create(m: &Outgoing) -> Result<Pushed, ApiError> {
    let body = serde_json::json!({
        "category": m.category, "slug": m.slug, "title": m.title, "when": m.when,
        "tags": m.tags, "source": m.source, "body": m.body, "updated_at": m.updated_at,
    });
    let (status, v) = call(reqwest::Method::POST, "/api/oauth/v1/me/methods".into(), Some(body)).await?;
    pushed(status, &v)
}

pub async fn edit(id: &str, m: &Outgoing) -> Result<Pushed, ApiError> {
    let body = serde_json::json!({
        "title": m.title, "when": m.when, "tags": m.tags, "source": m.source, "body": m.body, "updated_at": m.updated_at,
    });
    let (status, v) = call(reqwest::Method::PATCH, format!("/api/oauth/v1/me/methods/{id}"), Some(body)).await?;
    pushed(status, &v)
}

pub async fn remove(id: &str, at: &str) -> Result<Removed, ApiError> {
    let path = format!("/api/oauth/v1/me/methods/{id}?updated_at={}", super::botsection::url_encode_query(at));
    let (status, v) = call(reqwest::Method::DELETE, path, None).await?;
    if status == 404 {
        return Ok(Removed::NotFound);
    }
    match (v.get("deleted").and_then(|d| d.as_bool()), method_of(&v)) {
        (Some(false), Some(m)) => Ok(Removed::EditWins(m)),
        _ => Ok(Removed::Deleted),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The four answers a write can get, as the server sends them.
    #[test]
    fn write_answers_are_read_right() {
        let m = json!({ "id": "a", "category": "workflow", "slug": "deploy", "title": "T", "updated_at": "2026-10-31T00:00:00Z" });
        assert!(matches!(pushed(201, &json!({ "method": m, "applied": true })), Ok(Pushed::Stored(r)) if r.id == "a"));
        assert!(matches!(pushed(200, &json!({ "method": m, "applied": false })), Ok(Pushed::Newer(_))));
        assert_eq!(pushed(200, &json!({ "method": null, "deleted": { "id": "a" }, "applied": false })).unwrap(), Pushed::DeletedNewer);
        assert_eq!(pushed(404, &json!({ "error": "not_found" })).unwrap(), Pushed::NotFound);
    }

    #[test]
    fn a_page_decodes_with_defaults() {
        let p: Page = serde_json::from_value(json!({
            "methods": [{ "id": "a", "category": "c", "slug": "s", "title": "T", "updated_at": "x" }],
            "deleted": [{ "id": "b", "category": "c", "slug": "t", "deleted_at": "y" }],
            "server_time": "z"
        }))
        .unwrap();
        assert!(p.ai_memory_enabled && !p.full);
        assert_eq!((p.methods[0].slug.as_str(), p.deleted[0].id.as_str(), p.server_time.as_str()), ("s", "b", "z"));
    }
}
