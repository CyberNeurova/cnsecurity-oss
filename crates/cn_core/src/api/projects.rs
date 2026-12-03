//! CyberNeurova Projects REST client + wire/data types.
//!
//! The REST client layer for the Tauri host. UI-framework-free async HTTP +
//! wire/data types + the endpoint helpers; any UI-coupled state belongs in the
//! host, not here.
//!
//! Mirrors the `chats` client plumbing (refresh-on-401, typed errors, shared
//! user-agent + timeout). Endpoints:
//! `GET/POST /api/oauth/v1/projects`, `PATCH/DELETE /api/oauth/v1/projects/{id}`,
//! `GET/POST /api/oauth/v1/projects/{id}/chats`.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::config;

// ---------------------------------------------------------------------------
// Public data types (consumed by the UI store)
// ---------------------------------------------------------------------------

/// One project as the sidebar renders it. Maps 1:1 to the wire's
/// project entries; deserialized via [`From<ProjectWire>`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// One chat inside a project, as returned by
/// `GET /api/oauth/v1/projects/{id}/chats`. Lighter than
/// `ChatSummary` (no `messageCount`, no `lastMessage` snippet) — the
/// project-detail page renders this as a clickable row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectChat {
    pub id: String,
    pub title: String,
    pub updated_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Error + wire types
// ---------------------------------------------------------------------------

/// Typed error mirroring `chats::ApiError` so log + retry paths stay
/// consistent across clients.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ProjectsApiError {
    #[error("authentication expired")]
    AuthExpired,
    #[error("network error: {0}")]
    Network(String),
    #[error("server error ({status}): {body}")]
    Server { status: u16, body: String },
    #[error("malformed response: {0}")]
    Decode(String),
}

impl ProjectsApiError {
    /// Friendly, leak-free message for the UI. Mirrors
    /// [`ApiError::to_user_string`](crate::api::chats::ApiError::to_user_string):
    /// auth → re-sign-in, network → "couldn't reach the server", server/decode →
    /// a generic message rather than the raw `server error (400): {json}` body
    /// (which leaks the wire shape to end users). Returns a plain `String` so
    /// cn_core stays UI-free.
    pub fn to_user_string(&self) -> String {
        match self {
            ProjectsApiError::AuthExpired => {
                "Your session expired. Please sign in again.".into()
            }
            ProjectsApiError::Network(_) => {
                "Couldn't reach the server. Check your connection and try again.".into()
            }
            ProjectsApiError::Server { status, .. } => {
                format!("Something went wrong on the server ({status}). Please try again.")
            }
            ProjectsApiError::Decode(_) => {
                "Couldn't reach the server. Please try again.".into()
            }
        }
    }
}

impl From<reqwest::Error> for ProjectsApiError {
    fn from(err: reqwest::Error) -> Self {
        ProjectsApiError::Network(err.to_string())
    }
}

#[derive(Debug, Deserialize)]
struct ProjectsListWire {
    projects: Vec<ProjectWire>,
}

#[derive(Debug, Deserialize)]
struct ProjectWire {
    id: String,
    name: String,
    #[serde(rename = "createdAt", alias = "created_at")]
    created_at: DateTime<Utc>,
    #[serde(rename = "updatedAt", alias = "updated_at", default)]
    updated_at: Option<DateTime<Utc>>,
}

impl From<ProjectWire> for Project {
    fn from(w: ProjectWire) -> Self {
        Self {
            id: w.id,
            name: w.name,
            updated_at: w.updated_at.unwrap_or(w.created_at),
            created_at: w.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
struct CreateProjectRequestWire<'a> {
    name: &'a str,
}

#[derive(Debug, Deserialize)]
struct CreateProjectResponseWire {
    project: ProjectWire,
}

/// `PATCH /api/oauth/v1/projects/{id}` body. All fields optional —
/// rename = just `name`, future fields land here too.
#[derive(Debug, Serialize, Default)]
struct UpdateProjectRequestWire<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct ProjectChatsWire {
    chats: Vec<ProjectChatSummaryWire>,
}

/// Response shape for `GET /api/oauth/v1/projects/{id}`. Used as a
/// workaround for the missing chat-list GET route — we fetch the
/// project detail and read `project.chatIds` from it.
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ProjectDetailWire {
    project: ProjectDetailInnerWire,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ProjectDetailInnerWire {
    #[serde(default, rename = "chatIds")]
    chat_ids: Vec<String>,
    #[serde(rename = "updatedAt", alias = "updated_at", default)]
    updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct ProjectChatSummaryWire {
    id: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(rename = "updatedAt", alias = "updated_at", default)]
    updated_at: Option<DateTime<Utc>>,
    #[serde(rename = "createdAt", alias = "created_at", default)]
    created_at: Option<DateTime<Utc>>,
}

// ---------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------

/// Map a shared [`TokenError`](crate::auth::TokenError) to `ProjectsApiError`.
fn map_token_err(e: crate::auth::TokenError) -> ProjectsApiError {
    match e {
        crate::auth::TokenError::AuthExpired => ProjectsApiError::AuthExpired,
        crate::auth::TokenError::Network(s) => ProjectsApiError::Network(s),
    }
}

fn http_client() -> Result<reqwest::Client, ProjectsApiError> {
    let user_agent = crate::api::user_agent();
    // Slice 38 bug fix: force HTTP/1.1. POSTs to
    // `https://cyberneurova.ai/api/oauth/v1/projects` were hanging for
    // the full 20s timeout. The GET at the same URL returned in
    // ~1s; `curl` POST returned 401 immediately. The desktop was the
    // only client failing. reqwest's default is to negotiate HTTP/2
    // via ALPN, and the Cloudflare-fronted Next.js route appears to
    // hang on HTTP/2 POSTs with JSON bodies under our specific
    // combination of `rustls` + `Expect: 100-continue`-style upload
    // behavior. Forcing HTTP/1.1 sidesteps the entire issue and
    // matches what `curl` does by default. Cost: marginal — one fewer
    // connection-reuse benefit, irrelevant for low-frequency CRUD
    // calls like project create/rename/delete.
    reqwest::Client::builder()
        .user_agent(user_agent)
        .timeout(Duration::from_secs(20))
        .http1_only()
        .build()
        .map_err(|e| ProjectsApiError::Network(e.to_string()))
}

async fn current_token() -> Result<(String, String), ProjectsApiError> {
    tokio::task::spawn_blocking(crate::auth::get_fresh_access_token_blocking)
        .await
        .map_err(|e| ProjectsApiError::Network(format!("refresh task join: {e}")))?
        .map_err(map_token_err)
}

async fn do_authenticated<T, F, Fut>(builder: F) -> Result<T, ProjectsApiError>
where
    F: Fn(reqwest::Client, String) -> Fut,
    Fut: std::future::Future<Output = Result<T, ProjectsApiError>>,
{
    let client = http_client()?;
    let (user_id, access) = current_token().await?;
    let access_used = access.clone();

    match builder(client.clone(), access).await {
        Ok(value) => Ok(value),
        Err(ProjectsApiError::AuthExpired) => {
            // Coordinated force-refresh: reuse a peer's rotated token if one
            // beat us to it, else refresh once under the shared lock.
            let uid = user_id.clone();
            let new_access = tokio::task::spawn_blocking(move || {
                crate::auth::force_refresh_after_401_blocking(&uid, &access_used)
            })
            .await
            .map_err(|e| ProjectsApiError::Network(format!("refresh task join: {e}")))?
            .map_err(map_token_err)?;
            builder(client, new_access).await
        }
        Err(other) => Err(other),
    }
}

fn endpoint(path: &str) -> String {
    format!("{}{}", config::AUTH_BASE_URL, path)
}

async fn handle_error_status(response: reqwest::Response) -> ProjectsApiError {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if status.as_u16() == 401 {
        ProjectsApiError::AuthExpired
    } else {
        ProjectsApiError::Server {
            status: status.as_u16(),
            body,
        }
    }
}

pub async fn fetch_project_list() -> Result<Vec<Project>, ProjectsApiError> {
    do_authenticated(|client, access| async move {
        let url = endpoint("/api/oauth/v1/projects");
        let resp = client.get(&url).bearer_auth(access).send().await?;
        if !resp.status().is_success() {
            return Err(handle_error_status(resp).await);
        }
        let parsed: ProjectsListWire = resp
            .json()
            .await
            .map_err(|e| ProjectsApiError::Decode(format!("projects list: {e}")))?;
        Ok(parsed.projects.into_iter().map(Project::from).collect())
    })
    .await
}

/// Create a new project. `POST /api/oauth/v1/projects {name}` →
/// `{ "project": {...} }`. Server is the source of truth for `id`,
/// `createdAt`, `updatedAt`.
pub async fn create_project(name: String) -> Result<Project, ProjectsApiError> {
    let name = std::sync::Arc::new(name);
    do_authenticated(|client, access| {
        let name = name.clone();
        async move {
            let url = endpoint("/api/oauth/v1/projects");
            log::info!("[projects] POST {url} name={name:?}");
            let body = CreateProjectRequestWire { name: &name };
            let resp = client
                .post(&url)
                .bearer_auth(access)
                .json(&body)
                .send()
                .await?;
            let status = resp.status();
            log::info!("[projects] POST response status={}", status.as_u16());
            if !status.is_success() {
                return Err(handle_error_status(resp).await);
            }
            let parsed: CreateProjectResponseWire = resp
                .json()
                .await
                .map_err(|e| ProjectsApiError::Decode(format!("create project: {e}")))?;
            log::info!(
                "[projects] created project id={} name={:?}",
                parsed.project.id, parsed.project.name
            );
            Ok(Project::from(parsed.project))
        }
    })
    .await
}

/// Rename a project. `PATCH /api/oauth/v1/projects/{id} {name}` →
/// returns the updated project. Server-side validation: name length
/// + uniqueness + ownership.
pub async fn rename_project(
    project_id: String,
    new_name: String,
) -> Result<Project, ProjectsApiError> {
    let id = std::sync::Arc::new(project_id);
    let name = std::sync::Arc::new(new_name);
    do_authenticated(|client, access| {
        let id = id.clone();
        let name = name.clone();
        async move {
            let url = endpoint(&format!("/api/oauth/v1/projects/{id}"));
            let body = UpdateProjectRequestWire {
                name: Some(&name),
            };
            let resp = client
                .patch(&url)
                .bearer_auth(access)
                .json(&body)
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            let parsed: CreateProjectResponseWire = resp
                .json()
                .await
                .map_err(|e| ProjectsApiError::Decode(format!("rename project: {e}")))?;
            Ok(Project::from(parsed.project))
        }
    })
    .await
}

/// Delete a project. `DELETE /api/oauth/v1/projects/{id}` →
/// success on 200/204. Server cascade-detaches any chats that were
/// assigned to this project (sets their `projectId` to null per the
/// doc); the chats themselves survive.
pub async fn delete_project(project_id: String) -> Result<(), ProjectsApiError> {
    let id = std::sync::Arc::new(project_id);
    do_authenticated(|client, access| {
        let id = id.clone();
        async move {
            let url = endpoint(&format!("/api/oauth/v1/projects/{id}"));
            let resp = client.delete(&url).bearer_auth(access).send().await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            Ok(())
        }
    })
    .await
}

/// Associate an existing chat with a project. `POST
/// /api/oauth/v1/projects/{id}/chats { chatId }`. Server-side route
/// enforces that both project AND chat belong to the requesting user
/// — returns 404 if either is missing or not owned (covers both
/// cases without leaking which).
///
/// Idempotent on the server side: re-adding the same chat to the same
/// project is a no-op (200), so client retries are safe.
pub async fn add_chat_to_project(
    project_id: String,
    chat_id: String,
) -> Result<(), ProjectsApiError> {
    #[derive(Serialize)]
    struct AddChatWire<'a> {
        #[serde(rename = "chatId")]
        chat_id: &'a str,
    }
    let pid = std::sync::Arc::new(project_id);
    let cid = std::sync::Arc::new(chat_id);
    do_authenticated(|client, access| {
        let pid = pid.clone();
        let cid = cid.clone();
        async move {
            let url = endpoint(&format!("/api/oauth/v1/projects/{pid}/chats"));
            log::info!("[projects] POST {url} chat_id={cid}");
            let body = AddChatWire { chat_id: &cid };
            let resp = client
                .post(&url)
                .bearer_auth(access)
                .json(&body)
                .send()
                .await?;
            let status = resp.status();
            log::info!("[projects] add_chat response status={}", status.as_u16());
            if !status.is_success() {
                return Err(handle_error_status(resp).await);
            }
            Ok(())
        }
    })
    .await
}

pub async fn fetch_project_chats(
    project_id: String,
) -> Result<Vec<ProjectChat>, ProjectsApiError> {
    let id = std::sync::Arc::new(project_id);
    do_authenticated(|client, access| {
        let id = id.clone();
        async move {
            let url = endpoint(&format!("/api/oauth/v1/projects/{id}/chats"));
            let resp = client.get(&url).bearer_auth(access).send().await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            let parsed: ProjectChatsWire = resp
                .json()
                .await
                .map_err(|e| ProjectsApiError::Decode(format!("project chats: {e}")))?;
            let now = chrono::Utc::now();
            Ok(parsed
                .chats
                .into_iter()
                .map(|c| ProjectChat {
                    id: c.id,
                    title: c
                        .title
                        .filter(|t| !t.is_empty())
                        .unwrap_or_else(|| "Untitled chat".into()),
                    updated_at: c.updated_at.or(c.created_at).unwrap_or(now),
                })
                .collect())
        }
    })
    .await
}
