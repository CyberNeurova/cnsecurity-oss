//! `cn_core::api` — REST clients for the cyberneurova.ai backend.
//!
//! UI-framework-free async HTTP clients (built on `reqwest` + the shared
//! [`crate::auth`] token plumbing) for the OAuth-protected REST surface:
//! chats, projects, usage, and per-message feedback. Each domain module owns
//! its endpoint helpers, its serde wire types, and the small public data types
//! the callers consume.
//!
//! Any UI-coupled state (stateful stores, singleton handles, UI events, toasts)
//! belongs in the `src-tauri` host — this module stays a pure client layer.
//!
//! ## Invariant
//! Like the rest of `cn_core`, this module must never depend on a UI-framework
//! crate; it must stay drivable from a plain async runtime.

pub mod account;
pub mod analytics;
pub mod billing;
pub mod botsection;
pub mod bridge;
pub mod chats;
pub mod diagnostics;
pub mod feedback;
pub mod fork;
pub mod me;
pub mod memories;
pub mod methods;
pub mod projects;
pub mod transcribe;
pub mod tts;
pub mod update_key;
pub mod updates;
pub mod usage;

use std::sync::OnceLock;

/// The REAL host-app version (the Tauri app's `"0.1.15"`), set once at startup by
/// the app via [`set_app_version`].
///
/// **Why this exists:** cn_core's own `env!("CARGO_PKG_VERSION")` is the CRATE
/// version (`"0.1.0"`), NOT the app version — the two are independent. So every
/// diagnostics / usage-event report built inside cn_core was tagged `0.1.0`
/// regardless of the actual build, making it impossible to tell which release a
/// crash came from. Outbound reports must carry the app's version.
static APP_VERSION: OnceLock<String> = OnceLock::new();

/// Record the host application's version (e.g. `env!("CARGO_PKG_VERSION")` from the
/// `cyberneurova-tauri` crate = the app's real version). Call once at startup,
/// before any diagnostics/usage-events fire. Idempotent — later calls are ignored.
pub fn set_app_version(version: impl Into<String>) {
    let _ = APP_VERSION.set(version.into());
}

pub fn app_version() -> String {
    APP_VERSION
        .get()
        .cloned()
        .unwrap_or_else(|| concat!(env!("CARGO_PKG_VERSION"), "-engine").to_string())
}

pub fn user_agent() -> String {
    format!(
        "{}/{}",
        crate::identity::identity().user_agent_prefix,
        app_version()
    )
}

pub(crate) mod lenient {
    use serde::{Deserialize, Deserializer};
    use serde_json::Value;

    fn as_text(v: Value) -> Option<String> {
        match v {
            Value::Null => None,
            Value::String(s) => Some(s),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    /// `null` read as the type's default (an empty list, `false`), so one row with a
    /// null field doesn't fail the whole response.
    pub fn null_as_default<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(d: D) -> Result<T, D::Error> {
        Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
    }

    /// A string, or a number rendered as one (`602950` → `"602950"`).
    pub fn string_or_number<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        Ok(as_text(Value::deserialize(d)?).unwrap_or_default())
    }

    /// `Option` of the above (null / missing → `None`).
    pub fn opt_string_or_number<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
        Ok(as_text(Value::deserialize(d)?))
    }

    /// A plan key given as a string, or as an object carrying `tier` / `key`.
    pub fn opt_plan_key<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
        Ok(match Value::deserialize(d)? {
            Value::Object(o) => o
                .get("tier")
                .or_else(|| o.get("key"))
                .and_then(|v| v.as_str())
                .map(String::from),
            other => as_text(other),
        })
    }
}

