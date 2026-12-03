//! Account memory — one store shared across web / desktop / CLI.
//!
//! `GET/POST/PATCH/DELETE /api/oauth/v1/memories`. Sections are
//! `chat | code | cowork | research`; ids are unique PER SECTION, so edits and
//! deletes carry `?section=`. Content is one line, ≤500 chars. A near-duplicate
//! POST updates the existing memory (`merged: true`); `409 memory_off` when the
//! account turned memory off.

use serde::{Deserialize, Serialize};

use super::chats::{do_authenticated, endpoint, handle_error_status, ApiError};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Memory {
    #[serde(default, deserialize_with = "super::lenient::string_or_number")]
    pub id: String,
    #[serde(default)]
    pub section: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub importance: Option<i64>,
    #[serde(default, alias = "created_at")]
    pub created_at: Option<String>,
    #[serde(default, alias = "updated_at")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryList {
    #[serde(default)]
    pub memories: Vec<Memory>,
    #[serde(default, alias = "ai_memory_enabled")]
    pub ai_memory_enabled: bool,
    #[serde(default)]
    pub total: u64,
}

/// `sections` is a comma-joined list (`chat,code`) or `all`.
pub async fn list(sections: &str, query: Option<&str>, limit: u32, offset: u32) -> Result<MemoryList, ApiError> {
    let mut path = format!("/api/oauth/v1/memories?sections={sections}&limit={limit}&offset={offset}");
    if let Some(q) = query.filter(|q| !q.trim().is_empty()) {
        path.push_str(&format!("&q={}", urlencode(q)));
    }
    get_json(&path).await
}

pub async fn create(content: &str, section: &str, category: Option<&str>, importance: Option<i64>) -> Result<Memory, ApiError> {
    let mut body = serde_json::json!({ "content": content, "section": section });
    if let Some(c) = category {
        body["category"] = c.into();
    }
    if let Some(i) = importance {
        body["importance"] = i.into();
    }
    // POST returns `{memory, merged}`.
    #[derive(Deserialize)]
    struct Created {
        memory: Memory,
    }
    post_json::<Created>("/api/oauth/v1/memories", &body).await.map(|c| c.memory)
}

pub async fn update(id: &str, section: &str, content: Option<&str>, category: Option<&str>, importance: Option<i64>) -> Result<Memory, ApiError> {
    let mut body = serde_json::Map::new();
    if let Some(c) = content {
        body.insert("content".into(), c.into());
    }
    if let Some(c) = category {
        body.insert("category".into(), c.into());
    }
    if let Some(i) = importance {
        body.insert("importance".into(), i.into());
    }
    let path = format!("/api/oauth/v1/memories/{id}?section={section}");
    #[derive(Deserialize)]
    struct Updated {
        memory: Memory,
    }
    patch_json::<Updated>(&path, serde_json::Value::Object(body)).await.map(|u| u.memory)
}

pub async fn delete(id: &str, section: &str) -> Result<(), ApiError> {
    let path = format!("/api/oauth/v1/memories/{id}?section={section}");
    delete_ok(&path).await
}

#[derive(Serialize, Clone)]
pub struct ImportItem {
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub importance: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    #[serde(default)]
    pub created: u64,
    #[serde(default)]
    pub merged: u64,
    #[serde(default)]
    pub skipped: u64,
    #[serde(default)]
    pub rejected: u64,
}

/// Import up to 100 memories into a section (idempotent — safe to retry).
pub async fn import(section: &str, items: Vec<ImportItem>) -> Result<ImportResult, ApiError> {
    let body = serde_json::json!({ "section": section, "memories": items });
    post_json("/api/oauth/v1/memories/import", &body).await
}

fn urlencode(s: &str) -> String {
    // Minimal query-value escaping (space + &/=/?/# + non-ASCII). Enough for a
    // search box; the endpoint also accepts a plain string for most queries.
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

async fn get_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, ApiError> {
    let path = path.to_string();
    do_authenticated(move |client, access| {
        let path = path.clone();
        async move {
            let resp = client.get(endpoint(&path)).bearer_auth(access).send().await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            resp.json::<T>().await.map_err(|e| ApiError::Decode(e.to_string()))
        }
    })
    .await
}

async fn post_json<T: serde::de::DeserializeOwned>(path: &str, body: &serde_json::Value) -> Result<T, ApiError> {
    let path = path.to_string();
    let body = body.clone();
    do_authenticated(move |client, access| {
        let path = path.clone();
        let body = body.clone();
        async move {
            let resp = client.post(endpoint(&path)).bearer_auth(access).json(&body).send().await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            resp.json::<T>().await.map_err(|e| ApiError::Decode(e.to_string()))
        }
    })
    .await
}

async fn patch_json<T: serde::de::DeserializeOwned>(path: &str, body: serde_json::Value) -> Result<T, ApiError> {
    let path = path.to_string();
    do_authenticated(move |client, access| {
        let path = path.clone();
        let body = body.clone();
        async move {
            let resp = client.patch(endpoint(&path)).bearer_auth(access).json(&body).send().await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            resp.json::<T>().await.map_err(|e| ApiError::Decode(e.to_string()))
        }
    })
    .await
}

async fn delete_ok(path: &str) -> Result<(), ApiError> {
    let path = path.to_string();
    do_authenticated(move |client, access| {
        let path = path.clone();
        async move {
            let resp = client.delete(endpoint(&path)).bearer_auth(access).send().await?;
            if resp.status().is_success() {
                Ok(())
            } else {
                Err(handle_error_status(resp).await)
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_list_decodes_snake_case() {
        let l: MemoryList = serde_json::from_str(
            r#"{"memories":[{"id":"m1","section":"code","content":"Uses pnpm","importance":3,
                "created_at":"2026-01-01T00:00:00Z"}],"ai_memory_enabled":true,"total":1}"#,
        )
        .unwrap();
        assert!(l.ai_memory_enabled && l.total == 1);
        assert_eq!(l.memories[0].section, "code");
        assert_eq!(l.memories[0].importance, Some(3));
    }

    #[test]
    fn query_is_escaped() {
        assert_eq!(urlencode("a b&c"), "a%20b%26c");
    }
}
