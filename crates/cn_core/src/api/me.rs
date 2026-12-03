//! Account settings that follow the user across apps (web ↔ desktop).
//!
//! - `GET/PATCH /api/oauth/v1/me/preferences` — look-and-feel that follows the
//!   account (theme incl. "system", chatFont, textSize, motion, sendKey, codeWrap,
//!   language). Device-only things (sidebar widths, notifications, sandbox,
//!   permission mode) stay in the local `preferences.rs` store, NOT here.
//! - `GET/PATCH /api/oauth/v1/me/settings` — personalization the model uses on
//!   every reply (default_model, custom_instructions, the saved-prompt selection,
//!   default_search_enabled, ai_memory_enabled).
//! - `GET/POST/PATCH/DELETE /api/oauth/v1/me/prompts` — saved prompts; every write
//!   returns the full list.
//!
//! Preferences are kept as a free-form JSON object: the server owns the value
//! vocabulary (and may add keys), so the desktop passes values through rather than
//! hard-coding enums it would have to chase.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::chats::{do_authenticated, endpoint, handle_error_status, ApiError};

// ---------------------------------------------------------------------------
// Preferences (free-form, server-owned vocabulary)
// ---------------------------------------------------------------------------

pub async fn fetch_preferences() -> Result<Value, ApiError> {
    get_value("/api/oauth/v1/me/preferences").await
}

/// PATCH one or more preference keys; returns the updated object.
pub async fn patch_preferences(patch: Value) -> Result<Value, ApiError> {
    patch_value("/api/oauth/v1/me/preferences", patch).await
}

// ---------------------------------------------------------------------------
// Settings (personalization the model uses)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Prompt {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub content: String,
    #[serde(default, alias = "is_default")]
    pub is_default: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MeSettings {
    #[serde(default, alias = "default_model")]
    pub default_model: Option<String>,
    #[serde(default, alias = "custom_instructions")]
    pub custom_instructions: Option<String>,
    #[serde(default, alias = "custom_prompts")]
    pub custom_prompts: Vec<Prompt>,
    #[serde(default, alias = "active_prompt_id")]
    pub active_prompt_id: Option<String>,
    #[serde(default, alias = "default_search_enabled")]
    pub default_search_enabled: Option<bool>,
    #[serde(default, alias = "ai_memory_enabled")]
    pub ai_memory_enabled: Option<bool>,
}

pub async fn fetch_settings() -> Result<MeSettings, ApiError> {
    get_json("/api/oauth/v1/me/settings").await
}

/// PATCH any of `default_model` / `custom_instructions` (≤2000) /
/// `default_search_enabled` / `ai_memory_enabled` / `active_prompt_id`.
pub async fn patch_settings(patch: Value) -> Result<MeSettings, ApiError> {
    patch_json("/api/oauth/v1/me/settings", patch).await
}

// ---------------------------------------------------------------------------
// Saved prompts (each write returns the full list)
// ---------------------------------------------------------------------------

/// Both `{prompts:[…]}` and a bare `[…]` are accepted off the wire.
#[derive(Deserialize)]
#[serde(untagged)]
enum PromptList {
    Wrapped { prompts: Vec<Prompt> },
    Bare(Vec<Prompt>),
}
impl PromptList {
    fn into_vec(self) -> Vec<Prompt> {
        match self {
            PromptList::Wrapped { prompts } => prompts,
            PromptList::Bare(v) => v,
        }
    }
}

pub async fn list_prompts() -> Result<Vec<Prompt>, ApiError> {
    get_json::<PromptList>("/api/oauth/v1/me/prompts").await.map(PromptList::into_vec)
}

pub async fn create_prompt(name: &str, content: &str, is_default: bool) -> Result<Vec<Prompt>, ApiError> {
    let body = serde_json::json!({ "name": name, "content": content, "is_default": is_default });
    post_json::<PromptList>("/api/oauth/v1/me/prompts", &body).await.map(PromptList::into_vec)
}

pub async fn update_prompt(id: &str, patch: Value) -> Result<Vec<Prompt>, ApiError> {
    let path = format!("/api/oauth/v1/me/prompts/{id}");
    patch_json::<PromptList>(&path, patch).await.map(PromptList::into_vec)
}

pub async fn delete_prompt(id: &str) -> Result<Vec<Prompt>, ApiError> {
    let path = format!("/api/oauth/v1/me/prompts/{id}");
    delete_json::<PromptList>(&path).await.map(PromptList::into_vec)
}

// ---------------------------------------------------------------------------
// HTTP helpers (shared cached-token path — no extra keyring reads)
// ---------------------------------------------------------------------------

async fn get_value(path: &str) -> Result<Value, ApiError> {
    get_json(path).await
}
async fn patch_value(path: &str, body: Value) -> Result<Value, ApiError> {
    patch_json(path, body).await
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

async fn post_json<T: serde::de::DeserializeOwned>(path: &str, body: &Value) -> Result<T, ApiError> {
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

async fn patch_json<T: serde::de::DeserializeOwned>(path: &str, body: Value) -> Result<T, ApiError> {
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

async fn delete_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, ApiError> {
    let path = path.to_string();
    do_authenticated(move |client, access| {
        let path = path.clone();
        async move {
            let resp = client.delete(endpoint(&path)).bearer_auth(access).send().await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            resp.json::<T>().await.map_err(|e| ApiError::Decode(e.to_string()))
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_decode_snake_case() {
        let s: MeSettings = serde_json::from_str(
            r#"{"default_model":"cyberneurova-qwen","custom_instructions":"Be terse.",
                "custom_prompts":[{"id":"p1","name":"Review","content":"Review this","is_default":true}],
                "active_prompt_id":"p1","default_search_enabled":true,"ai_memory_enabled":false}"#,
        )
        .unwrap();
        assert_eq!(s.default_model.as_deref(), Some("cyberneurova-qwen"));
        assert_eq!(s.custom_prompts.len(), 1);
        assert!(s.custom_prompts[0].is_default);
        assert_eq!(s.ai_memory_enabled, Some(false));
    }

    #[test]
    fn prompt_list_accepts_wrapped_and_bare() {
        let wrapped: PromptList =
            serde_json::from_str(r#"{"prompts":[{"id":"a","name":"n","content":"c"}]}"#).unwrap();
        assert_eq!(wrapped.into_vec().len(), 1);
        let bare: PromptList = serde_json::from_str(r#"[{"id":"a","name":"n","content":"c"}]"#).unwrap();
        assert_eq!(bare.into_vec()[0].id, "a");
    }
}
