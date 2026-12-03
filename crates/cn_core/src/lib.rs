//! # cn_core — CyberNeurova pure-logic core
//!
//! This crate holds the **UI-framework-free** logic shared by every CyberNeurova
//! desktop frontend:
//!
//! - [`auth`] — OAuth PKCE flow, keyring token storage/refresh, `/userinfo`, and
//!   the streaming inference client (SSE).
//! - [`api`] — REST clients for chats / projects / usage / feedback.
//! - [`models`] — the model lineup data + context-window / token-estimate helpers.
//! - [`tools`] — the local agent tools (file/shell/web/binary/android/...).
//! - [`agent`] — the UI-agnostic agent loop (`AgentEngine` + `AgentSink`).
//! - [`chat::types`] — the serde wire/data types shared across the above.
//!
//! ## Invariant
//! `cn_core` MUST NOT depend on any UI-framework crate. It is driven by the
//! `src-tauri` host (and headless test/bench harnesses), so every type here
//! must be usable from a plain async runtime.
//!
//! Modules are introduced incrementally during the P0 migration (see
//! / the migration plan). Declarations are added here as each
//! module is moved in from the `app` crate behind a re-export shim.

// Migration P0: modules are uncommented as they are moved in from `app`.
pub mod auth;
pub mod api;
pub mod memory;
pub mod remote_image;
pub mod memory_sync;
pub mod agent_protocol;
pub mod memory_guard;
pub mod methods;
pub mod methods_sync;
pub mod models;
/// Model providers reached with the user's own key (Claude, OpenAI, Gemini, …).
pub mod providers;
pub mod chat;
/// Engine infrastructure (UI-free) the agent tools build on.
pub mod instruction_files;
pub mod neurova_dir;
pub mod paths;
/// Host-set local namespaces (data dirs, keyring service, bridge port).
pub mod identity;
pub mod project;
pub mod scrub;
pub mod seal;
pub mod folder_trust;
pub mod preferences;
pub mod sandbox;
pub mod resources;
pub mod binary_store;
pub mod cancel;
pub mod activity;
pub mod job_log;
pub mod child_pipes;
pub mod tasklist;
pub mod environment;
pub mod tool_cwd;
pub(crate) mod sensitive_paths;
pub mod browser_policy;
pub mod dev_servers;
#[cfg(test)]
mod eval_unseen;
pub mod shell_session;
pub mod agent_job;
pub mod eval;
pub mod rewind;
pub mod transcript;
pub mod user_edits;
mod text;
pub mod system;
pub mod browser_cdp;
pub mod browser_net;
pub mod browser_logins;
pub mod browser_cookies;
pub mod browser_bridge;
pub mod browser_bridge_tools;
pub mod tools;
pub mod plugins;
/// MCP (Model Context Protocol) connectors — connect to external tool servers
/// over stdio and expose their tools to the agent loop.
pub mod mcp;
/// The UI-free headless agent loop (`run_headless` + `orchestrate` +
/// `run_spawn_agents`), driven by the Tauri host.
pub mod engine;
/// Durable mission harness: plan → execute → verify → report, resumable.
pub mod mission;
// pub mod agent;
// pub mod stores;

/// Test-only helpers (e.g. installing the rustls crypto provider before a test
/// builds a reqwest client). Compiled only under `cfg(test)`, so it never
/// affects the production build.
#[cfg(test)]
mod test_support;

/// The cn_core version, mirrors the app package version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
