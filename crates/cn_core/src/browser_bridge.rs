//! Browser-control bridge HOST — a WebSocket server the browser EXTENSION dials
//! into, so the agent can drive the user's REAL Chrome (their logged-in tabs).
//!
//! This is the desktop half of the contract in
//! the extension's test vectors. It is DISTINCT from
//! [`crate::browser_cdp`], which drives our OWN isolated embedded browser; this
//! bridge drives the user's actual browser via their installed extension.
//!
//! Topology (the extension is always the CLIENT — an MV3 service worker can only
//! dial out): the desktop BINDS `ws://127.0.0.1:8787/extension` and listens; the
//! extension connects. First host to bind owns the browser — a second bind fails
//! with [`BridgeError::PortInUse`] (the caller shows "another CyberNeurova app
//! holds the browser", never a random port, since the extension dials a fixed URL).
//!
//! Handshake (see `conformance-vectors.json`): the extension sends `hello`; we
//! gate on the **`protocol`** field (reading `protocol ?? version` — a host that
//! checks only `version` makes the guard silently never fire), reply `hello-ack`
//! then `auth`, and on a major mismatch send an `error{protocol_mismatch}` frame
//! and close with WS code **4426**. Commands we send carry an `id` echoed back on
//! the matching `result` (`ok:false` + `error` is a refusal, not a separate frame).
//!
//! ## Who may connect
//!
//! Any process on this machine can reach this port and forge an `Origin`, so the
//! origin only stops other extensions and web pages. The proof is knowing a secret:
//! - `token.<v>` in the subprotocol: the pairing code, or the `/bridge/session` secret.
//! - Or, without sending the secret at all, the two-way HMAC ([`client_proof`] then
//!   [`host_proof`]). The client proves itself first, so the port answers nothing
//!   useful to a stranger: no identity, no HMAC to replay.
//!
//! **No account token ever crosses this socket.** The old "Option B" sent the host's
//! `cnat_` token to whoever connected, before they had proved anything, and then
//! "verified" the client by the token it echoed back. No released extension used it:
//! every build from 1.0.0 to 1.2.3 reaches this port only with a pasted pairing code.
//!
//! This is the MINIMAL host: handshake + auth + the baseline commands
//! (navigate / extract / screenshot / tabs). The advanced instrumentation toolset
//! is gated elsewhere (risk classes) and not wired here yet.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

/// The longest `hello.nonce` taken into an HMAC.
const MAX_NONCE_LEN: usize = 256;
/// How long a connection with no pairing code has to answer the challenge. An
/// answer is computed, not a human decision.
const PROOF_TIMEOUT_SECS: u64 = 30;
/// The protocol major version this host speaks. The handshake rejects any other.
pub const PROTOCOL_VERSION: u32 = 1;
/// The fixed bind host + default port (overridable for dev via the env var).
pub const BRIDGE_HOST: &str = "127.0.0.1";
pub const BRIDGE_PORT: u16 = 8787;
pub const BRIDGE_PATH: &str = "/extension";
pub const PORT_ENV_OVERRIDE: &str = "CYBERNEUROVA_BRIDGE_PORT";
/// The subprotocol the host selects + echoes in the upgrade response.
pub const SUBPROTOCOL: &str = "cyberneurova.bridge.v1";
/// The extension as published on the Chrome Web Store (also what Brave, Opera, Edge
/// and Vivaldi users install). Published builds carry no manifest `key`, so this is
/// the only id they run under.
pub const STORE_EXTENSION_ID: &str = "iihibnlinmkkhinmjjjbfblfmogpfjlg";
/// An unpacked dev build: `key` in `manifest.config.ts` pins it. Only for debug
/// builds of this app: that key is a public value, and anyone who can load an
/// unpacked extension could claim this id.
pub const DEV_EXTENSION_ID: &str = "ajcgcihjhhdcbbhahakjnbbfklcipmcp";

static ACCEPT_DEV_EXTENSION: AtomicBool = AtomicBool::new(false);

/// Apply the setting. `true` when it changed, so the caller rewrites the native
/// host manifest's `allowed_origins`.
pub fn set_accept_dev_extension(on: bool) -> bool {
    DEV_EXTENSION_SETTING.store(true, Ordering::SeqCst);
    ACCEPT_DEV_EXTENSION.swap(on, Ordering::SeqCst) != on
}

/// Set once a host applies the setting: only then does it have a switch for it,
/// so only then may the prompt send people to that switch (pitfall #10; CN
/// Security has none).
static DEV_EXTENSION_SETTING: AtomicBool = AtomicBool::new(false);

/// Does this host offer the "Accept the developer build" setting?
pub fn offers_dev_extension_setting() -> bool {
    DEV_EXTENSION_SETTING.load(Ordering::SeqCst)
}

fn ids_for(accept_dev: bool) -> &'static [&'static str] {
    if accept_dev {
        &[DEV_EXTENSION_ID, STORE_EXTENSION_ID]
    } else {
        &[STORE_EXTENSION_ID]
    }
}

/// The extension ids this build talks to: the WebSocket's origin pin and the native
/// host manifest's `allowed_origins`. Add the Edge Add-ons id once it's created.
pub fn extension_ids() -> &'static [&'static str] {
    ids_for(cfg!(debug_assertions) || ACCEPT_DEV_EXTENSION.load(Ordering::SeqCst))
}

/// Is this `Origin` header one of `ids`, exactly? (A forged `chrome-extension://…`
/// from a local process still gets through this: see the module docs.)
fn origin_allowed(origin: &str, ids: &[&str]) -> bool {
    origin
        .strip_prefix("chrome-extension://")
        .map(|rest| rest.strip_suffix('/').unwrap_or(rest))
        .is_some_and(|id| ids.contains(&id))
}
/// Native-messaging browser hosts. Each browser that has the extension launches
/// its OWN host process (our exe in host mode, see src-tauri `native_host.rs`)
/// when the browser starts. That host LISTENS on a per-process endpoint and the
/// app DIALS IN whenever it wants. Same model as Claude in Chrome: the browser
/// side is always up, the app attaches on demand, and nothing has to retry.
///
/// Windows: a named pipe `\\.\pipe\cyberneurova-browser-<pid>`.
/// mac/Linux: a unix socket `~/.cyberneurova/browsers/<pid>.sock` (dir 0700).
pub const HOST_PIPE_PREFIX: &str = "cyberneurova-browser-";

/// Directory holding the unix-socket endpoints of running browser hosts.
pub fn host_socket_dir() -> Option<std::path::PathBuf> {
    Some(
        dirs::home_dir()?
            .join(crate::identity::identity().home_dir_name)
            .join("browsers"),
    )
}

/// The endpoint a browser host with process id `pid` listens on.
pub fn host_endpoint(pid: u32) -> Option<String> {
    #[cfg(windows)]
    {
        Some(format!(r"\\.\pipe\{}{pid}", crate::identity::identity().native_host_prefix))
    }
    #[cfg(not(windows))]
    {
        Some(host_socket_dir()?.join(format!("{pid}.sock")).to_string_lossy().into_owned())
    }
}

/// WS close code for a protocol major-version mismatch.
pub const CLOSE_PROTOCOL_MISMATCH: u16 = 4426;
/// WS close code when a connection with no `token.<v>` fails the two-way HMAC.
pub const CLOSE_AUTH_FAILED: u16 = 4403;

/// Resolve the port: the env override (dev/testing) else the fixed default.
pub fn resolve_port() -> u16 {
    let id = crate::identity::identity();
    id.env("BRIDGE_PORT")
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(id.bridge_port)
}

// ---------------------------------------------------------------------------
// Wire frames — EXACTLY the shapes in conformance-vectors.json
// ---------------------------------------------------------------------------

/// Who is signed in, sent in the `auth` frame right after `hello-ack`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Identity {
    pub entitled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
}

/// A command we send to the extension (`command.id` is echoed on the result).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Command {
    pub id: String,
    pub kind: String,
    pub payload: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// The tab a PAGE action runs on. Omitted → the browser's active tab, which
    /// changes whenever the user clicks another tab mid-task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<i64>,
}

/// The extension's answer. `ok:false` + `error` is a refusal (same shape).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandResult {
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<i64>,
}

/// A free-text task typed in the extension's side panel, handed up to the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Task {
    pub id: String,
    pub text: String,
}

/// The tagged frame union. Variant name → the `type` tag (kebab-case, so
/// `HelloAck` → `"hello-ack"`); fields are camelCase to match the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", rename_all_fields = "camelCase")]
pub enum Frame {
    Hello {
        #[serde(default)]
        version: Option<u32>,
        #[serde(default)]
        protocol: Option<u32>,
        #[serde(default)]
        user_id: Option<String>,
        #[serde(default)]
        session_id: Option<String>,
        /// A random value from the extension, for the host's proof in `auth.hmac`.
        /// Required on a connection with no `token.<v>`; optional with a pairing code.
        #[serde(default)]
        nonce: Option<String>,
        /// Which browser / OS / profile this extension is running in. Absent from
        /// older extension builds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client: Option<ClientInfo>,
        /// The extension's feature switches (newer builds; absent before 1.1.x).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capabilities: Option<Capabilities>,
    },
    HelloAck {
        version: u32,
        protocol: u32,
        bridge_version: String,
    },
    Auth {
        identity: Identity,
        /// The host's proof that it holds the secret, as lowercase hex, so a port
        /// squatter can't impersonate us. Only sent to a peer that has shown it holds
        /// the secret too: [`host_proof`] after the two-way exchange, or
        /// `HMAC-SHA256(secret, nonce)` when it presented `token.<secret>`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hmac: Option<String>,
        /// A random value the client must answer in `auth-response`, on a connection
        /// with no `token.<v>`. While this is set, the rest of the frame says nothing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        challenge: Option<String>,
    },
    /// The client's proof: [`client_proof`], as lowercase hex.
    AuthResponse {
        hmac: String,
    },
    Command {
        command: Command,
    },
    Result {
        result: CommandResult,
    },
    Error {
        code: String,
        message: String,
    },
    Heartbeat {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<u64>,
    },
    Task {
        task: Task,
    },
    Event {
        name: String,
        payload: Value,
    },
}

impl Frame {
    /// The `protocol` the peer announced, falling back to the legacy `version`.
    /// Reading only `version` is the bug the conformance note warns about.
    fn hello_protocol(&self) -> Option<u32> {
        match self {
            Frame::Hello { version, protocol, .. } => protocol.or(*version),
            _ => None,
        }
    }
    /// The challenge nonce the extension sent (Proposal A), if any.
    fn hello_nonce(&self) -> Option<String> {
        match self {
            Frame::Hello { nonce, .. } => nonce.clone(),
            _ => None,
        }
    }
    /// What the extension said about its browser / OS / profile, if anything.
    fn hello_client(&self) -> ClientInfo {
        match self {
            Frame::Hello { client: Some(c), .. } => c.clone(),
            _ => ClientInfo::default(),
        }
    }
    fn hello_capabilities(&self) -> Option<Capabilities> {
        match self {
            Frame::Hello { capabilities, .. } => capabilities.clone(),
            _ => None,
        }
    }
}

/// The extension's feature switches, from `hello.capabilities` and refreshed by
/// the `capabilities` event whenever one changes (by an agent's `settings.set` or
/// by the user in Settings). The per-kind list it also sends isn't kept: the
/// extension refuses what it can't do, with a reason.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    /// Settings → Advanced tools: network / console / WebSocket capture,
    /// interception, cookies, storage, page source, header injection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advanced_tools_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_evaluate: Option<bool>,
}

pub const REFS_MIN_VERSION: (u32, u32, u32) = (1, 1, 3);

pub const BATCH_MIN_VERSION: (u32, u32, u32) = (1, 1, 4);

/// `"1.1.3"` / `"1.2"` / `"1.1.3.0"` → (major, minor, patch); `None` if unreadable.
pub fn parse_version(v: &str) -> Option<(u32, u32, u32)> {
    let mut parts = v.trim().trim_start_matches('v').split('.').map(|p| p.parse::<u32>());
    let major = parts.next()?.ok()?;
    let minor = parts.next().unwrap_or(Ok(0)).ok()?;
    let patch = parts.next().unwrap_or(Ok(0)).ok()?;
    Some((major, minor, patch))
}

/// What an extension reports about itself in `hello`. All optional: older
/// extension builds send none of it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientInfo {
    /// "chrome" | "edge" | "brave" | "opera" | "vivaldi" | "chromium"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_version: Option<String>,
    /// chrome.runtime.getPlatformInfo().os: "win" | "mac" | "linux" | "cros" …
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_version: Option<String>,
    /// Random per-profile id, so two profiles of one browser are distinct.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
}

/// One connected browser, as shown in the app and used to target commands.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserInfo {
    pub session_id: u64,
    /// "native" (browser host) or "websocket" (legacy :8787).
    pub transport: &'static str,
    pub endpoint: String,
    pub client: ClientInfo,
    pub connected_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Capabilities>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Errors + config + public handle
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    #[error("port {0} is already in use — another CyberNeurova app holds the browser")]
    PortInUse(u16),
    #[error("failed to bind the bridge: {0}")]
    Bind(String),
    #[error("the browser extension isn't connected")]
    NotConnected,
    #[error("no connected browser matches {0:?}")]
    NoSuchBrowser(String),
    #[error("the browser didn't answer in time")]
    Timeout,
    #[error("the extension refused: {0}")]
    Refused(String),
    #[error("bridge protocol error: {0}")]
    Protocol(String),
}

#[derive(Debug, Clone)]
pub struct BridgeConfig {
    pub port: u16,
    /// The legacy manual PAIRING token (the code shown in Settings). Always a valid
    /// `token.<value>` subprotocol entry — kept as the transition fallback.
    pub token: String,
    /// The account-brokered bridge-session secret (`/bridge/session`, Proposal A),
    /// when the server has issued one. Also a valid `token.<value>` entry, and the
    /// key the host HMACs the extension's `nonce` with. `None` until the endpoint
    /// is live / the host registered a session — then we fall back to `token`.
    pub session_secret: Option<String>,
    pub identity: Identity,
}

/// `HMAC-SHA256(key, msg)` as lowercase hex. Hand-rolled on `sha2` (already a dep)
/// to keep cn_core's dependency list lean — the standard HMAC construction.
pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    const BLOCK: usize = 64;
    // Key -> block-sized: hash if too long, then zero-pad.
    let mut k = if key.len() > BLOCK {
        Sha256::digest(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(BLOCK, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner = {
        let mut h = Sha256::new();
        h.update(&ipad);
        h.update(msg);
        h.finalize()
    };
    let outer = {
        let mut h = Sha256::new();
        h.update(&opad);
        h.update(inner);
        h.finalize()
    };
    outer.iter().map(|b| format!("{b:02x}")).collect()
}

/// What a client proves: it holds `secret`, for this host's `challenge` on this
/// connection (its own `nonce` included). The labels keep the two directions apart,
/// so neither side can be made to answer the other's question.
pub fn client_proof(secret: &str, challenge: &str, nonce: &str) -> String {
    hmac_sha256_hex(secret.as_bytes(), format!("cn-bridge-client|{challenge}|{nonce}").as_bytes())
}

/// What the host proves back, once the client has: it holds `secret` too.
pub fn host_proof(secret: &str, nonce: &str, challenge: &str) -> String {
    hmac_sha256_hex(secret.as_bytes(), format!("cn-bridge-host|{nonce}|{challenge}").as_bytes())
}

/// Compare two proofs without leaking where they differ.
fn proofs_match(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub async fn current_identity() -> Identity {
    let user_id = tokio::task::spawn_blocking(crate::auth::get_fresh_access_token_blocking)
        .await
        .ok()
        .and_then(|r| r.ok())
        .map(|(uid, _)| uid);
    let email = if user_id.is_some() {
        tokio::time::timeout(std::time::Duration::from_secs(5), crate::api::account::fetch_me())
            .await
            .ok()
            .and_then(|r| r.ok())
            .and_then(|m| m.email)
    } else {
        None
    };
    Identity { entitled: true, user_id, email, tier: None }
}

struct Shared {
    /// The extension has DIALED in (WS upgrade accepted) — set before the handshake
    /// finishes. Drives the "Extension detected" state until it's authorized.
    detected: AtomicBool,
    cmd_seq: AtomicU64,
    session_seq: AtomicU64,
    /// Every connected browser, oldest first. Commands go to the most recent one
    /// unless the caller targets a specific browser. Each session removes only
    /// itself on exit, so one browser leaving never disconnects another.
    sessions: std::sync::Mutex<Vec<Session>>,
    /// In-flight commands awaiting their matching result, tagged with the session
    /// they were sent to so that session's exit fails them fast.
    pending: std::sync::Mutex<HashMap<String, (u64, oneshot::Sender<CommandResult>)>>,
}

struct Session {
    info: BrowserInfo,
    out: mpsc::UnboundedSender<String>,
}

/// Lock a std mutex, recovering from poisoning (a panicked holder can't leave the
/// bridge permanently wedged).
fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Shared {
    fn new() -> Arc<Shared> {
        Arc::new(Shared {
            detected: AtomicBool::new(false),
            cmd_seq: AtomicU64::new(0),
            session_seq: AtomicU64::new(0),
            sessions: std::sync::Mutex::new(Vec::new()),
            pending: std::sync::Mutex::new(HashMap::new()),
        })
    }

    fn is_connected(&self) -> bool {
        !lock(&self.sessions).is_empty()
    }

    fn browsers(&self) -> Vec<BrowserInfo> {
        lock(&self.sessions).iter().map(|s| s.info.clone()).collect()
    }

    /// Add a session; returns its id and the receiver its writer drains.
    fn register(
        &self,
        transport: &'static str,
        endpoint: String,
        client: ClientInfo,
        capabilities: Option<Capabilities>,
    ) -> (u64, mpsc::UnboundedReceiver<String>) {
        let id = self.session_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = mpsc::unbounded_channel();
        let info = BrowserInfo { session_id: id, transport, endpoint, client, connected_at_ms: now_ms(), capabilities };
        lock(&self.sessions).push(Session { info, out: tx });
        (id, rx)
    }

    /// A `capabilities` event: the extension's switches changed on this session.
    fn update_capabilities(&self, id: u64, payload: &Value) {
        let Ok(caps) = serde_json::from_value::<Capabilities>(payload.clone()) else { return };
        if let Some(s) = lock(&self.sessions).iter_mut().find(|s| s.info.session_id == id) {
            log::info!("[bridge] capabilities changed on session {id}: {caps:?}");
            s.info.capabilities = Some(caps);
        }
    }

    /// Remove ONE session and fail only its in-flight commands.
    fn unregister(&self, id: u64) {
        lock(&self.sessions).retain(|s| s.info.session_id != id);
        lock(&self.pending).retain(|_, (sid, _)| *sid != id);
    }

    fn route_result(&self, result: CommandResult) {
        let waiter = lock(&self.pending).remove(&result.id);
        if let Some((_, tx)) = waiter {
            let _ = tx.send(result);
        }
    }

    /// Send a command to one browser and await its result. `target` picks a
    /// browser by session id, browser name ("brave", "edge"…) or profile id; None
    /// means the most recently connected one.
    async fn send_to(&self, target: Option<&str>, kind: &str, payload: Value, timeout: Duration) -> Result<CommandResult, BridgeError> {
        let id = format!("cmd_{:04}", self.cmd_seq.fetch_add(1, Ordering::Relaxed) + 1);
        // A `tabId` in a page action's payload targets that tab (the extension
        // reads it at the command level). Tab commands keep it: it IS their payload.
        let mut payload = payload;
        let tab_id = if kind.starts_with("tabs.") {
            None
        } else {
            payload.as_object_mut().and_then(|o| o.remove("tabId")).and_then(|v| v.as_i64())
        };
        let frame = Frame::Command {
            command: Command { id: id.clone(), kind: kind.to_string(), payload, timeout_ms: Some(timeout.as_millis() as u64), tab_id },
        };
        let text = serde_json::to_string(&frame).map_err(|e| BridgeError::Protocol(e.to_string()))?;

        let (tx, rx) = oneshot::channel();
        {
            let sessions = lock(&self.sessions);
            let chosen = match target.map(str::trim).filter(|t| !t.is_empty()) {
                // The newest browser that says what it is, so the tools offered
                // (gated on those, see `all_at_least`) match where they run.
                None => sessions.iter().rev().find(|s| s.info.client.extension_version.is_some()).or(sessions.last()),
                Some(t) => sessions.iter().rev().find(|s| {
                    let c = &s.info.client;
                    s.info.session_id.to_string() == t
                        || c.browser.as_deref().is_some_and(|b| b.eq_ignore_ascii_case(t))
                        || c.profile_id.as_deref() == Some(t)
                }),
            };
            let Some(session) = chosen else {
                return Err(match target {
                    Some(t) if !sessions.is_empty() => BridgeError::NoSuchBrowser(t.to_string()),
                    _ => BridgeError::NotConnected,
                });
            };
            lock(&self.pending).insert(id.clone(), (session.info.session_id, tx));
            if session.out.send(text).is_err() {
                lock(&self.pending).remove(&id);
                return Err(BridgeError::NotConnected);
            }
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(result)) if result.ok => Ok(result),
            Ok(Ok(result)) => Err(BridgeError::Refused(result.error.unwrap_or_else(|| "refused".into()))),
            Ok(Err(_)) => Err(BridgeError::NotConnected), // that browser went away mid-command
            Err(_) => {
                lock(&self.pending).remove(&id);
                Err(BridgeError::Timeout)
            }
        }
    }
}

/// The process-wide registry every transport feeds (native hosts + the WS host).
fn global() -> &'static Arc<Shared> {
    static GLOBAL: std::sync::OnceLock<Arc<Shared>> = std::sync::OnceLock::new();
    GLOBAL.get_or_init(Shared::new)
}

/// Clears `detected` on ANY exit from a session — including a failed-handshake
/// early return — so a dropped/refused connection never leaves the UI stuck on
/// "Extension detected — click Allow".
struct DetectedGuard(Arc<Shared>);
impl Drop for DetectedGuard {
    fn drop(&mut self) {
        self.0.detected.store(false, Ordering::Relaxed);
    }
}

/// A running bridge host. Cheap to clone-share; drop/`shutdown` stops it.
#[derive(Clone)]
pub struct BridgeHost {
    shared: Arc<Shared>,
    token: String,
    shutdown: Arc<tokio::sync::Notify>,
}

// ── Process-wide active host ─────────────────────────────────────────────────
// One host per process. Held here (not in the Tauri layer) so cn_core — the MCP
// connector and the native browser-control tools — can see whether the native
// host owns the browser and route to it. The Tauri commands are thin wrappers.
static ACTIVE: std::sync::RwLock<Option<BridgeHost>> = std::sync::RwLock::new(None);

/// Is the native bridge host running (bound + accepting the extension)? When true,
/// the legacy Node MCP bridge must NOT be spawned — they'd fight over `:8787`.
/// The account-brokered session secrets the host accepts: the CURRENT one and
/// the one before it (a reconnect racing a refresh still matches). Refreshed
/// while the host runs — the server's TTL is ~5 min, and a secret fixed at host
/// start stopped matching after that.
static SESSION_SECRETS: std::sync::RwLock<(Option<String>, Option<String>)> =
    std::sync::RwLock::new((None, None));

/// Rotate in a fresh session secret (keeps the previous one valid).
pub fn set_session_secret(secret: String) {
    if let Ok(mut g) = SESSION_SECRETS.write() {
        if g.0.as_deref() != Some(secret.as_str()) {
            g.1 = g.0.take();
            g.0 = Some(secret);
        }
    }
}

fn session_secrets(cfg_secret: &Option<String>) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if let Ok(g) = SESSION_SECRETS.read() {
        v.extend(g.0.iter().cloned());
        v.extend(g.1.iter().cloned());
    }
    if let Some(s) = cfg_secret {
        if !v.contains(s) {
            v.push(s.clone());
        }
    }
    v
}

pub fn is_active() -> bool {
    ACTIVE.read().map(|g| g.is_some()).unwrap_or(false)
}

/// Is at least one browser connected right now (native host or WS)?
pub fn is_connected() -> bool {
    let c = global().is_connected();
    if c {
        clear_peer_error();
    }
    c
}

/// The extension's last refusal (`code`, `message`), e.g. `account_mismatch`
/// ("This browser is signed in as <A>; the desktop app is signed in as a
/// different account."). Shown in Settings → Browser control instead of a silent
/// "waiting". Cleared once a browser connects.
static PEER_ERROR: std::sync::Mutex<Option<(String, String)>> = std::sync::Mutex::new(None);

fn note_peer_error(code: &str, message: &str) {
    log::warn!("[bridge] extension refused: {code}: {message}");
    *PEER_ERROR.lock().unwrap_or_else(|p| p.into_inner()) = Some((code.to_string(), message.to_string()));
}

fn clear_peer_error() {
    *PEER_ERROR.lock().unwrap_or_else(|p| p.into_inner()) = None;
}

pub fn last_peer_error() -> Option<(String, String)> {
    PEER_ERROR.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Has an extension DIALED in but not yet finished authorizing (the "detected —
/// click Allow" window)? Distinct from `is_connected`.
pub fn is_detected() -> bool {
    global().detected.load(Ordering::Relaxed) && !global().is_connected()
}

/// Every connected browser (which browser, OS, profile, transport).
pub fn browsers() -> Vec<BrowserInfo> {
    global().browsers()
}

/// Do EVERY connected extension take element refs (>= 1.1.3)? All of them, since
/// a command may go to any; an unknown version counts as no. False when none is
/// connected.
pub fn extension_supports_refs() -> bool {
    supports_refs(&browsers())
}

/// Do EVERY connected extension take `batch`, report a click's `effect` and cap
/// a screenshot's width (>= 1.1.4)? Same rule as [`extension_supports_refs`].
pub fn extension_supports_batch() -> bool {
    all_at_least(&browsers(), BATCH_MIN_VERSION)
}

fn supports_refs(browsers: &[BrowserInfo]) -> bool {
    all_at_least(browsers, REFS_MIN_VERSION)
}

fn all_at_least(browsers: &[BrowserInfo], min: (u32, u32, u32)) -> bool {
    let identified: Vec<&BrowserInfo> = browsers.iter().filter(|b| b.client.extension_version.is_some()).collect();
    !identified.is_empty()
        && identified
            .iter()
            .all(|b| b.client.extension_version.as_deref().and_then(parse_version).is_some_and(|v| v >= min))
}

/// Send a command to the most recently connected browser.
pub async fn send(kind: &str, payload: Value, timeout: Duration) -> Result<CommandResult, BridgeError> {
    global().send_to(None, kind, payload, timeout).await
}

/// Send a command to a specific browser (session id, browser name or profile id).
pub async fn send_to(target: Option<&str>, kind: &str, payload: Value, timeout: Duration) -> Result<CommandResult, BridgeError> {
    global().send_to(target, kind, payload, timeout).await
}

/// The running legacy WS host on :8787, if started.
pub fn active() -> Option<BridgeHost> {
    ACTIVE.read().ok().and_then(|g| g.clone())
}

/// Start the host and register it as the process's active one (idempotent —
/// returns the already-running host if there is one). Its sessions feed the same
/// global registry as the native browser hosts.
pub async fn start_global(config: BridgeConfig) -> Result<BridgeHost, BridgeError> {
    if let Some(h) = active() {
        return Ok(h);
    }
    let host = BridgeHost::start_with(config, global().clone()).await?;
    if let Ok(mut g) = ACTIVE.write() {
        *g = Some(host.clone());
    }
    Ok(host)
}

/// Stop the active host and clear it.
pub fn stop_global() {
    let host = ACTIVE.write().ok().and_then(|mut g| g.take());
    if let Some(h) = host {
        h.shutdown();
    }
}

impl BridgeHost {
    /// Bind the port and start accepting the extension. Returns immediately; the
    /// accept + session loop runs in the background. `AddrInUse` → `PortInUse`.
    pub async fn start(config: BridgeConfig) -> Result<BridgeHost, BridgeError> {
        Self::start_with(config, Shared::new()).await
    }

    /// Like [`start`](Self::start), feeding the given session registry.
    async fn start_with(config: BridgeConfig, shared: Arc<Shared>) -> Result<BridgeHost, BridgeError> {
        let addr = format!("{BRIDGE_HOST}:{}", config.port);
        let listener = match tokio::net::TcpListener::bind(&addr).await {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                return Err(BridgeError::PortInUse(config.port));
            }
            Err(e) => return Err(BridgeError::Bind(e.to_string())),
        };
        crate::system::keep_socket_private(&listener);
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let host = BridgeHost { shared: shared.clone(), token: config.token.clone(), shutdown: shutdown.clone() };

        let cfg = config.clone();
        tokio::spawn(async move {
            log::info!("[bridge] listening on ws://{addr}{BRIDGE_PATH}");
            loop {
                tokio::select! {
                    _ = shutdown.notified() => {
                        log::info!("[bridge] shutting down");
                        break;
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, peer)) = accepted else { continue };
                        // Each connection is its own session in the registry.
                        let shared = shared.clone();
                        let cfg = cfg.clone();
                        tokio::spawn(async move {
                            if let Err(e) = run_session(stream, cfg, shared).await {
                                log::warn!("[bridge] session with {peer} ended: {e}");
                            }
                        });
                    }
                }
            }
        });
        Ok(host)
    }

    pub fn is_connected(&self) -> bool {
        self.shared.is_connected()
    }

    /// Extension dialed in but not yet authorized (pre-`auth-proof` / pre-consent).
    pub fn is_detected(&self) -> bool {
        self.shared.detected.load(Ordering::Relaxed) && !self.shared.is_connected()
    }

    pub fn shutdown(&self) {
        self.shutdown.notify_waiters();
    }

    /// The pairing token the extension must present (for the caller to surface in
    /// the pairing UI).
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Send a command and await its result (or time out). `ok:false` becomes
    /// [`BridgeError::Refused`].
    pub async fn send(&self, kind: &str, payload: Value, timeout: Duration) -> Result<CommandResult, BridgeError> {
        self.shared.send_to(None, kind, payload, timeout).await
    }

    // ── Minimal baseline commands ────────────────────────────────────────────
    pub async fn navigate(&self, url: &str) -> Result<CommandResult, BridgeError> {
        self.send("navigate", serde_json::json!({ "url": url, "waitFor": "networkidle" }), Duration::from_secs(20)).await
    }
    pub async fn extract(&self) -> Result<CommandResult, BridgeError> {
        self.send("extract", serde_json::json!({ "mode": "accessibility_tree" }), Duration::from_secs(15)).await
    }
    pub async fn screenshot(&self) -> Result<CommandResult, BridgeError> {
        self.send("screenshot", serde_json::json!({}), Duration::from_secs(20)).await
    }
    pub async fn list_tabs(&self) -> Result<CommandResult, BridgeError> {
        self.send("tabs.list", serde_json::json!({}), Duration::from_secs(10)).await
    }
}

// ---------------------------------------------------------------------------
// Session: validate the upgrade, handshake, then pump frames
// ---------------------------------------------------------------------------

async fn run_session(
    stream: tokio::net::TcpStream,
    cfg: BridgeConfig,
    shared: Arc<Shared>,
) -> Result<(), BridgeError> {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
    use tokio_tungstenite::tungstenite::http::{header, StatusCode};
    use tokio_tungstenite::tungstenite::Message;

    let want_token = cfg.token.clone();
    // Current + previous rotated secret (and the one the host started with).
    let want_sessions = session_secrets(&cfg.session_secret);
    // Which secret the client actually presented — the key we HMAC its nonce with.
    // Captured in the upgrade callback, read after the handshake.
    let matched_secret: Arc<std::sync::Mutex<Option<String>>> =
        Arc::new(std::sync::Mutex::new(None));
    let matched_for_cb = matched_secret.clone();
    // A tokenless upgrade: subprotocol only, no `token.<v>`. Allowed through the
    // upgrade, but it must pass the two-way HMAC before it's authorized or told
    // anything.
    let tokenless: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));
    let tokenless_cb = tokenless.clone();
    // A token that matches nothing. Refused at the upgrade, the browser hid the
    // reason (a bare close, 1006) and the extension retried it for ever: 500+ times
    // a session in a user's log. Accepted instead, then told `auth_failed` (which
    // the extension treats as final) and closed. Nothing is read or sent between.
    let bad_token: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));
    let bad_token_cb = bad_token.clone();
    // Validate Origin + path + the pairing token (2nd subprotocol entry) DURING
    // the WS upgrade, and echo the selected subprotocol so the browser accepts.
    let callback = move |req: &Request, mut resp: Response| -> Result<Response, ErrorResponse> {
        let reject = |msg: &str| -> ErrorResponse {
            let mut r = ErrorResponse::new(Some(msg.to_string()));
            *r.status_mut() = StatusCode::FORBIDDEN;
            r
        };
        if req.uri().path() != BRIDGE_PATH {
            return Err(reject("wrong path"));
        }
        let origin = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()).unwrap_or("");
        // Only our own extension. A web page or another extension can't forge this
        // (the browser sets it); a local process can, which is what the secret below
        // is for.
        if !origin_allowed(origin, extension_ids()) {
            log::warn!("[bridge] rejected origin {origin:?}");
            return Err(reject("origin not allowed"));
        }
        // Sec-WebSocket-Protocol: comma-separated. Must offer the bridge
        // subprotocol AND the matching token entry.
        let protos: Vec<String> = req
            .headers()
            .get(header::SEC_WEBSOCKET_PROTOCOL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .split(',')
            .map(|s| s.trim().to_string())
            .collect();
        if !protos.iter().any(|p| p == SUBPROTOCOL) {
            return Err(reject("missing bridge subprotocol"));
        }
        // Token entries (`token.<v>`) in the subprotocol, if any.
        let token_entries: Vec<&str> = protos.iter().filter_map(|p| p.strip_prefix("token.")).collect();
        if token_entries.is_empty() {
            // NO token up front: defer to the two-way HMAC after `hello`.
            tokenless_cb.store(true, Ordering::Relaxed);
        } else {
            // A token WAS presented → it must match the manual pairing code or the
            // account bridge-session secret (both valid during the transition).
            // Capture which one matched — it's the key for the nonce HMAC below.
            let matched = token_entries
                .iter()
                .copied()
                .find(|t| *t == want_token || want_sessions.iter().any(|s| s == t));
            match matched {
                Some(m) => {
                    if let Ok(mut g) = matched_for_cb.lock() {
                        *g = Some(m.to_string());
                    }
                }
                None => bad_token_cb.store(true, Ordering::Relaxed),
            }
        }
        // Echo the chosen subprotocol — required or the browser aborts the upgrade.
        resp.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            header::HeaderValue::from_static(SUBPROTOCOL),
        );
        Ok(resp)
    };

    let ws = tokio_tungstenite::accept_hdr_async(stream, callback)
        .await
        .map_err(|e| BridgeError::Protocol(format!("ws upgrade: {e}")))?;
    if bad_token.load(Ordering::Relaxed) {
        let (mut write, _) = ws.split();
        let err = Frame::Error {
            code: "auth_failed".into(),
            message: "The CyberNeurova desktop app didn't accept this pairing code. The desktop connects to the extension on its own; to use your own agent instead, close the desktop app.".into(),
        };
        let _ = write.send(Message::Text(serde_json::to_string(&err).unwrap_or_default())).await;
        let _ = write
            .send(Message::Close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: CLOSE_AUTH_FAILED.into(),
                reason: "auth failed".into(),
            })))
            .await;
        log::warn!("[bridge] a connection with a pairing code this app doesn't know: told auth_failed, closed 4403");
        return Err(BridgeError::Refused("bad pairing token".into()));
    }
    // The extension has DIALED in (upgrade accepted). Mark DETECTED now, through the
    // pre-auth window. The guard clears it on every exit path (incl. a failed
    // handshake), so it never sticks.
    shared.detected.store(true, Ordering::Relaxed);
    let _detected_guard = DetectedGuard(shared.clone());
    let (mut write, mut read) = ws.split();

    // First frame must be `hello`; gate on `protocol`.
    let first = match tokio::time::timeout(Duration::from_secs(10), read.next()).await {
        Ok(Some(Ok(Message::Text(t)))) => t,
        _ => return Err(BridgeError::Protocol("no hello".into())),
    };
    let hello: Frame = serde_json::from_str(&first).map_err(|e| BridgeError::Protocol(format!("bad hello: {e}")))?;
    let peer_proto = hello.hello_protocol();
    if peer_proto != Some(PROTOCOL_VERSION) {
        // Mismatch: send the out-of-band error, then close with 4426.
        let err = Frame::Error {
            code: "protocol_mismatch".into(),
            message: format!("bridge protocol v{PROTOCOL_VERSION}, extension v{}", peer_proto.map(|p| p.to_string()).unwrap_or_else(|| "?".into())),
        };
        let _ = write.send(Message::Text(serde_json::to_string(&err).unwrap_or_default())).await;
        let _ = write
            .send(Message::Close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: CLOSE_PROTOCOL_MISMATCH.into(),
                reason: "protocol mismatch".into(),
            })))
            .await;
        return Err(BridgeError::Protocol(format!("protocol mismatch: peer {peer_proto:?}")));
    }

    // Handshake OK → hello-ack then auth.
    let ack = Frame::HelloAck { version: PROTOCOL_VERSION, protocol: PROTOCOL_VERSION, bridge_version: env!("CARGO_PKG_VERSION").to_string() };
    write.send(Message::Text(serde_json::to_string(&ack).unwrap())).await.map_err(|e| BridgeError::Protocol(e.to_string()))?;

    if tokenless.load(Ordering::Relaxed) {
        // Two-way HMAC. The client goes first: until it has shown it holds a secret
        // it gets a challenge and nothing else, no identity and no proof of ours.
        let nonce = hello.hello_nonce().filter(|n| !n.is_empty() && n.len() <= MAX_NONCE_LEN);
        let proved = match nonce {
            None => None,
            Some(nonce) => {
                let challenge = uuid::Uuid::new_v4().simple().to_string();
                let ask = Frame::Auth { identity: Identity::default(), hmac: None, challenge: Some(challenge.clone()) };
                write.send(Message::Text(serde_json::to_string(&ask).unwrap())).await.map_err(|e| BridgeError::Protocol(e.to_string()))?;
                let deadline = tokio::time::Instant::now() + Duration::from_secs(PROOF_TIMEOUT_SECS);
                loop {
                    match tokio::time::timeout_at(deadline, read.next()).await {
                        Ok(Some(Ok(Message::Text(t)))) => match serde_json::from_str::<Frame>(&t) {
                            Ok(Frame::AuthResponse { hmac }) => {
                                // Current, previous and started-with session secrets, and
                                // the pairing code, as for a `token.<v>` connection.
                                let mut secrets = session_secrets(&cfg.session_secret);
                                secrets.push(cfg.token.clone());
                                break secrets
                                    .into_iter()
                                    .find(|s| !s.is_empty() && proofs_match(&client_proof(s, &challenge, &nonce), &hmac))
                                    .map(|secret| host_proof(&secret, &nonce, &challenge));
                            }
                            _ => continue, // heartbeat / other frame: not a proof
                        },
                        Ok(Some(Ok(_))) => continue,
                        _ => break None, // closed, errored, or out of time
                    }
                }
            }
        };
        let Some(our_proof) = proved else {
            let err = Frame::Error { code: "auth_failed".into(), message: "proof failed".into() };
            let _ = write.send(Message::Text(serde_json::to_string(&err).unwrap_or_default())).await;
            let _ = write
                .send(Message::Close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                    code: CLOSE_AUTH_FAILED.into(),
                    reason: "auth failed".into(),
                })))
                .await;
            log::warn!("[bridge] a connection with no pairing code failed the proof: closed 4403");
            return Err(BridgeError::Refused("proof failed".into()));
        };
        let auth = Frame::Auth { identity: cfg.identity.clone(), hmac: Some(our_proof), challenge: None };
        write.send(Message::Text(serde_json::to_string(&auth).unwrap())).await.map_err(|e| BridgeError::Protocol(e.to_string()))?;
        log::info!("[bridge] a connection passed the two-way proof");
    } else {
        // It presented a pairing code or session secret. If it also sent a nonce,
        // prove we hold that same secret: HMAC(secret, nonce).
        let matched = matched_secret.lock().ok().and_then(|g| g.clone());
        let hmac = hello.hello_nonce().zip(matched).map(|(nonce, secret)| hmac_sha256_hex(secret.as_bytes(), nonce.as_bytes()));
        let auth = Frame::Auth { identity: cfg.identity.clone(), hmac, challenge: None };
        write.send(Message::Text(serde_json::to_string(&auth).unwrap())).await.map_err(|e| BridgeError::Protocol(e.to_string()))?;
    }

    // Register this browser. A writer task drains its outbound channel to the
    // socket and sends a heartbeat every 15s: the extension's watchdog closes a
    // link that never sends one, which used to drop every idle session at ~45s.
    let endpoint = format!("ws://{BRIDGE_HOST}:{}{BRIDGE_PATH}", cfg.port);
    let (session_id, mut out_rx) = shared.register("websocket", endpoint, hello.hello_client(), hello.hello_capabilities());
    log::info!("[bridge] extension connected (protocol v{PROTOCOL_VERSION})");

    let writer = tokio::spawn(async move {
        let mut beat = tokio::time::interval(Duration::from_secs(15));
        beat.tick().await; // the first tick fires immediately
        loop {
            let text = tokio::select! {
                msg = out_rx.recv() => match msg {
                    Some(text) => text,
                    None => break,
                },
                _ = beat.tick() => serde_json::to_string(&Frame::Heartbeat { at: Some(now_ms()) }).unwrap_or_default(),
            };
            if write.send(Message::Text(text)).await.is_err() {
                break;
            }
        }
        // Best-effort close when the outbound side ends.
        let _ = write.send(Message::Close(None)).await;
    });

    // Read loop: route results to their waiters; drop task/event for now (the
    // minimal host doesn't surface the side-panel channel yet).
    let read_result: Result<(), BridgeError> = loop {
        match tokio::time::timeout(Duration::from_secs(45), read.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => {
                match serde_json::from_str::<Frame>(&t) {
                    Ok(Frame::Result { result }) => shared.route_result(result),
                    Ok(Frame::Error { code, message }) => note_peer_error(&code, &message),
                    Ok(Frame::Heartbeat { .. }) => { /* liveness only */ }
                    Ok(Frame::Event { name, payload }) if name == "capabilities" => shared.update_capabilities(session_id, &payload),
                    Ok(Frame::Task { .. }) | Ok(Frame::Event { .. }) => { /* not surfaced yet */ }
                    Ok(_) => { /* ignore unexpected server-role frames echoed back */ }
                    Err(e) => log::warn!("[bridge] undecodable frame: {e}"),
                }
            }
            Ok(Some(Ok(Message::Ping(p)))) => {
                // tungstenite auto-pongs, but surface nothing.
                let _ = p;
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) => break Ok(()),
            Ok(Some(Ok(_))) => { /* binary/pong — ignore */ }
            Ok(Some(Err(e))) => break Err(BridgeError::Protocol(e.to_string())),
            Err(_) => break Err(BridgeError::Protocol("read timeout (no heartbeat)".into())),
        }
    };

    // Teardown: remove only THIS session and fail only its in-flight commands
    // (the DetectedGuard clears `detected`).
    shared.unregister(session_id);
    writer.abort();
    log::info!("[bridge] extension disconnected");
    read_result
}

// ── Native-messaging browser hosts (all platforms) ───────────────────────────
// Every browser with the extension runs its own host process (launched by the
// browser at startup, see src-tauri `native_host.rs`) listening on a
// per-process endpoint. We discover those endpoints and DIAL IN, so the app
// connects whenever it runs, to every browser at once, with no port, token,
// consent click, or the extension having to retry. The host verifies we are
// the desktop app's own exe; the browser only launches a host registered for
// our extension id. Same frame protocol as the WS path, newline-delimited.

/// Watch for browser hosts and attach to each one. Runs for the life of the app;
/// calling it again is a no-op. Start it once at app launch.
pub async fn run_discovery() {
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    log::info!("[bridge] watching for browser hosts");
    let attached: Arc<std::sync::Mutex<std::collections::HashSet<String>>> = Arc::default();
    loop {
        for endpoint in list_host_endpoints() {
            if !lock(&attached).insert(endpoint.clone()) {
                continue; // already attached (or backing off after a failure)
            }
            let attached = attached.clone();
            tokio::spawn(async move {
                match attach_host(&endpoint).await {
                    Ok(()) => {}
                    // Unreachable: a host that just exited, or one already serving
                    // another app instance. Retry soon, quietly.
                    Err(BridgeError::NotConnected) => tokio::time::sleep(Duration::from_secs(2)).await,
                    Err(e) => {
                        log::warn!("[bridge] browser host {endpoint}: {e}");
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                }
                lock(&attached).remove(&endpoint);
            });
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Endpoints of the browser hosts currently running for this user.
fn list_host_endpoints() -> Vec<String> {
    #[cfg(windows)]
    {
        let Ok(dir) = std::fs::read_dir(r"\\.\pipe\") else { return Vec::new() };
        dir.filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.starts_with(crate::identity::identity().native_host_prefix).then(|| format!(r"\\.\pipe\{name}"))
            })
            .collect()
    }
    #[cfg(not(windows))]
    {
        let Some(dir) = host_socket_dir() else { return Vec::new() };
        let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
        entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "sock"))
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    }
}

async fn attach_host(endpoint: &str) -> Result<(), BridgeError> {
    #[cfg(windows)]
    let stream = tokio::net::windows::named_pipe::ClientOptions::new()
        .open(endpoint)
        .map_err(|_| BridgeError::NotConnected)?;
    #[cfg(not(windows))]
    let stream = match tokio::net::UnixStream::connect(endpoint).await {
        Ok(s) => s,
        Err(e) => {
            // A socket file left behind by a host that crashed: clean it up.
            if e.kind() == std::io::ErrorKind::ConnectionRefused {
                let _ = std::fs::remove_file(endpoint);
            }
            return Err(BridgeError::NotConnected);
        }
    };
    run_host_session(stream, endpoint, global().clone()).await
}

async fn run_host_session<S>(stream: S, endpoint: &str, shared: Arc<Shared>) -> Result<(), BridgeError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
{
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    // The host replays the extension's `hello` as soon as we attach (or forwards
    // it the moment the extension sends one). Skip anything else until then.
    let hello = loop {
        line.clear();
        match tokio::time::timeout(Duration::from_secs(120), reader.read_line(&mut line)).await {
            Ok(Ok(0)) => return Err(BridgeError::NotConnected),
            Ok(Ok(_)) => {
                if let Ok(frame @ Frame::Hello { .. }) = serde_json::from_str::<Frame>(line.trim()) {
                    break frame;
                }
            }
            Ok(Err(e)) => return Err(BridgeError::Protocol(e.to_string())),
            Err(_) => return Err(BridgeError::Protocol("the browser never sent hello".into())),
        }
    };
    let write_line = |text: String| format!("{text}\n").into_bytes();
    let peer_proto = hello.hello_protocol();
    if peer_proto != Some(PROTOCOL_VERSION) {
        let err = Frame::Error {
            code: "protocol_mismatch".into(),
            message: format!("bridge protocol v{PROTOCOL_VERSION}, extension v{}", peer_proto.map(|p| p.to_string()).unwrap_or_else(|| "?".into())),
        };
        let _ = write_half.write_all(&write_line(serde_json::to_string(&err).unwrap_or_default())).await;
        return Err(BridgeError::Protocol(format!("protocol mismatch: peer {peer_proto:?}")));
    }

    // No proof/HMAC on this path: the browser only launched a host registered
    // for our extension id, and that host only accepts this app's own exe.
    let ack = Frame::HelloAck { version: PROTOCOL_VERSION, protocol: PROTOCOL_VERSION, bridge_version: env!("CARGO_PKG_VERSION").to_string() };
    let auth = Frame::Auth { identity: current_identity().await, hmac: None, challenge: None };
    for frame in [serde_json::to_string(&ack).unwrap_or_default(), serde_json::to_string(&auth).unwrap_or_default()] {
        write_half.write_all(&write_line(frame)).await.map_err(|e| BridgeError::Protocol(e.to_string()))?;
    }
    let _ = write_half.flush().await;

    let client = hello.hello_client();
    let (session_id, mut out_rx) = shared.register("native", endpoint.to_string(), client.clone(), hello.hello_capabilities());
    log::info!(
        "[bridge] browser attached: {} {} on {} (session {session_id}, {endpoint})",
        client.browser.as_deref().unwrap_or("unknown"),
        client.browser_version.as_deref().unwrap_or(""),
        client.os.as_deref().unwrap_or("?"),
    );

    let writer = tokio::spawn(async move {
        while let Some(text) = out_rx.recv().await {
            if write_half.write_all(&write_line(text)).await.is_err() {
                break;
            }
            let _ = write_half.flush().await;
        }
    });

    // Read loop: route results; EOF means the browser (or its host) went away.
    let result = loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) => break Ok(()),
            Ok(_) => {
                match serde_json::from_str::<Frame>(line.trim()) {
                    Ok(Frame::Result { result }) => shared.route_result(result),
                    // e.g. `account_mismatch`: the browser is signed into a different
                    // account than this desktop — surfaced in Settings.
                    Ok(Frame::Error { code, message }) => note_peer_error(&code, &message),
                    // The extension's switches changed (an agent's settings.set, or
                    // the user in Settings): pushed on the open link, no reconnect.
                    Ok(Frame::Event { name, payload }) if name == "capabilities" => shared.update_capabilities(session_id, &payload),
                    _ => {}
                }
                // Other task/event frames aren't surfaced to the app yet (same as WS).
            }
            Err(e) => break Err(BridgeError::Protocol(e.to_string())),
        }
    };

    shared.unregister(session_id);
    writer.abort();
    log::info!("[bridge] browser detached (session {session_id})");
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Start a host on a free port. Picking one (bind 0, read it, drop it) and then
    /// binding it again is a race the parallel test suite does lose sometimes:
    /// another test takes the port in between and `start` fails. Retry on a fresh port.
    async fn start_on_free_port(config: impl Fn(u16) -> BridgeConfig) -> (BridgeHost, u16) {
        let mut last = None;
        for _ in 0..10 {
            let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = probe.local_addr().unwrap().port();
            drop(probe);
            match BridgeHost::start(config(port)).await {
                Ok(host) => return (host, port),
                Err(e) => last = Some(e),
            }
        }
        panic!("no free port for the bridge host: {last:?}");
    }

    // The canonical frames, copied byte-for-byte from
    // the extension's test vectors. If that file changes,
    // re-sync these — a drift here is a drift on the wire.
    #[test]
    fn frames_match_the_conformance_vector() {
        // hello (client→server): we DECODE it and must gate on `protocol`.
        let hello: Frame = serde_json::from_str(
            r#"{"type":"hello","version":1,"protocol":1,"userId":"local","sessionId":"b3c1f2a0-0000-4000-8000-000000000001"}"#,
        )
        .unwrap();
        assert_eq!(hello.hello_protocol(), Some(1));
        // A hello carrying only `version` must still resolve via the fallback.
        let legacy: Frame = serde_json::from_str(r#"{"type":"hello","version":1}"#).unwrap();
        assert_eq!(legacy.hello_protocol(), Some(1));

        // hello-ack (server→client): we ENCODE it — assert the exact JSON value.
        let ack = Frame::HelloAck { version: 1, protocol: 1, bridge_version: "1.0".into() };
        assert_eq!(
            serde_json::to_value(&ack).unwrap(),
            serde_json::json!({ "type": "hello-ack", "version": 1, "protocol": 1, "bridgeVersion": "1.0" })
        );

        // auth (server→client).
        let auth = Frame::Auth { identity: Identity { entitled: true, user_id: Some("user_123".into()), email: Some("you@example.com".into()), tier: Some("starter".into()) }, hmac: None, challenge: None };
        assert_eq!(
            serde_json::to_value(&auth).unwrap(),
            serde_json::json!({ "type": "auth", "identity": { "entitled": true, "userId": "user_123", "email": "you@example.com", "tier": "starter" } })
        );

        // command (server→client).
        let cmd = Frame::Command { command: Command { id: "cmd_0001".into(), kind: "navigate".into(), payload: serde_json::json!({ "url": "https://example.com", "waitFor": "networkidle" }), timeout_ms: Some(20000), tab_id: None } };
        assert_eq!(
            serde_json::to_value(&cmd).unwrap(),
            serde_json::json!({ "type": "command", "command": { "id": "cmd_0001", "kind": "navigate", "payload": { "url": "https://example.com", "waitFor": "networkidle" }, "timeoutMs": 20000 } })
        );

        // result (client→server): we DECODE it.
        let ok: Frame = serde_json::from_str(
            r#"{"type":"result","result":{"id":"cmd_0001","ok":true,"data":{"url":"https://example.com/","title":"Example Domain"},"durationMs":842,"tabId":42}}"#,
        )
        .unwrap();
        match ok {
            Frame::Result { result } => {
                assert!(result.ok && result.id == "cmd_0001" && result.tab_id == Some(42));
            }
            _ => panic!("expected result"),
        }

        // refusal = result with ok:false + error.
        let refusal: Frame = serde_json::from_str(
            r#"{"type":"result","result":{"id":"cmd_0002","ok":false,"error":"rejected malformed command: payload.url must be a valid URL"}}"#,
        )
        .unwrap();
        match refusal {
            Frame::Result { result } => assert!(!result.ok && result.error.is_some()),
            _ => panic!("expected result"),
        }

        // error (server→client): we ENCODE it on a mismatch.
        let err = Frame::Error { code: "protocol_mismatch".into(), message: "bridge protocol v1, extension v2".into() };
        assert_eq!(
            serde_json::to_value(&err).unwrap(),
            serde_json::json!({ "type": "error", "code": "protocol_mismatch", "message": "bridge protocol v1, extension v2" })
        );

        // heartbeat (client→server).
        let hb: Frame = serde_json::from_str(r#"{"type":"heartbeat","at":1730000000000}"#).unwrap();
        matches!(hb, Frame::Heartbeat { at: Some(_) }).then_some(()).expect("heartbeat");

        // task (client→server).
        let task: Frame = serde_json::from_str(r#"{"type":"task","task":{"id":"task_0001","text":"open hacker news and summarise the top story"}}"#).unwrap();
        matches!(task, Frame::Task { .. }).then_some(()).expect("task");

        // event (server→client): we'd encode these later.
        let ev = Frame::Event { name: "transcript/append".into(), payload: serde_json::json!({ "role": "agent", "text": "Working on it.", "ts": 1730000000000i64 }) };
        assert_eq!(serde_json::to_value(&ev).unwrap()["type"], "event");
    }

    // The two-way HMAC's frames: the shapes the extension must speak.
    #[test]
    fn the_two_way_proof_frames() {
        let ask = Frame::Auth { identity: Identity::default(), hmac: None, challenge: Some("c1".into()) };
        assert_eq!(serde_json::to_value(&ask).unwrap(), json!({ "type": "auth", "identity": { "entitled": false }, "challenge": "c1" }));
        let proof: Frame = serde_json::from_str(r#"{"type":"auth-response","hmac":"ab"}"#).unwrap();
        assert!(matches!(proof, Frame::AuthResponse { hmac } if hmac == "ab"));
        // The labels keep the directions apart: one side's answer is never the other's.
        assert_ne!(client_proof("s", "c", "n"), host_proof("s", "n", "c"));
        assert_ne!(client_proof("s", "a", "b"), client_proof("s", "b", "a"));
        assert_eq!(client_proof("s", "c", "n"), hmac_sha256_hex(b"s", b"cn-bridge-client|c|n"));
        assert_eq!(host_proof("s", "n", "c"), hmac_sha256_hex(b"s", b"cn-bridge-host|n|c"));
    }

    #[test]
    fn the_origin_is_pinned_to_our_extension_exactly() {
        let ids = [STORE_EXTENSION_ID];
        assert!(origin_allowed("chrome-extension://iihibnlinmkkhinmjjjbfblfmogpfjlg", &ids));
        assert!(origin_allowed("chrome-extension://iihibnlinmkkhinmjjjbfblfmogpfjlg/", &ids));
        for bad in [
            "",
            "null",
            "https://iihibnlinmkkhinmjjjbfblfmogpfjlg",
            "chrome-extension://",
            "chrome-extension://someotherextension",
            "chrome-extension://iihibnlinmkkhinmjjjbfblfmogpfjlgx",
            "chrome-extension://iihibnlinmkkhinmjjjbfblfmogpfjlg.evil.com",
            "chrome-extension://iihibnlinmkkhinmjjjbfblfmogpfjlg/x",
            "CHROME-EXTENSION://iihibnlinmkkhinmjjjbfblfmogpfjlg",
            "moz-extension://iihibnlinmkkhinmjjjbfblfmogpfjlg",
            // The dev id isn't in a release build's list.
            "chrome-extension://ajcgcihjhhdcbbhahakjnbbfklcipmcp",
        ] {
            assert!(!origin_allowed(bad, &ids), "{bad:?}");
        }
        // The store id is always there; the dev id only in a debug build, or when
        // the user turned on "Accept the developer build of the extension".
        assert!(extension_ids().contains(&STORE_EXTENSION_ID));
        assert_eq!(ids_for(false), &[STORE_EXTENSION_ID]);
        assert_eq!(ids_for(true), &[DEV_EXTENSION_ID, STORE_EXTENSION_ID]);
    }

    /// Dial the host the way a stranger would: our Origin (a local process can forge
    /// it), the subprotocol, no secret.
    async fn dial_tokenless(port: u16) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::http::{header, HeaderValue};
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut req = format!("ws://127.0.0.1:{port}{BRIDGE_PATH}").into_client_request().unwrap();
        req.headers_mut().insert(header::ORIGIN, HeaderValue::from_static("chrome-extension://iihibnlinmkkhinmjjjbfblfmogpfjlg"));
        req.headers_mut().insert(header::SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(SUBPROTOCOL));
        tokio_tungstenite::client_async(req, stream).await.expect("ws upgrade").0
    }

    fn secret_identity() -> Identity {
        Identity { entitled: true, user_id: Some("user-secret-id".into()), email: Some("secret@example.com".into()), tier: None }
    }

    /// Every text frame a connection sees, until the host closes it.
    async fn frames_until_close(ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>) -> Vec<String> {
        use futures::StreamExt;
        use tokio_tungstenite::tungstenite::Message;
        let mut out = Vec::new();
        while let Ok(Some(Ok(msg))) = tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
            match msg {
                Message::Text(t) => out.push(t),
                Message::Close(_) => break,
                _ => {}
            }
        }
        out
    }

    /// The hole this replaced: anything that connected got the account token. Now a
    /// stranger gets a version and a challenge, and is closed when it can't answer.
    #[test]
    fn a_stranger_is_told_nothing_and_is_never_registered() {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message;
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (host, port) = start_on_free_port(|port| BridgeConfig { port, token: "pair-code".into(), session_secret: Some("session-secret".into()), identity: secret_identity() }).await;

            // With a nonce, answering wrongly.
            let mut ws = dial_tokenless(port).await;
            ws.send(Message::Text(r#"{"type":"hello","protocol":1,"nonce":"n1"}"#.into())).await.unwrap();
            let _ack: Frame = next_frame(&mut ws).await;
            let auth: Frame = next_frame(&mut ws).await;
            let Frame::Auth { identity, hmac, challenge } = auth else { panic!("expected auth") };
            assert!(identity.user_id.is_none() && identity.email.is_none() && !identity.entitled, "nothing about the account");
            assert!(hmac.is_none(), "no proof of ours for a stranger to replay");
            assert!(challenge.is_some());
            ws.send(Message::Text(r#"{"type":"auth-response","hmac":"00"}"#.into())).await.unwrap();
            let rest = frames_until_close(&mut ws).await;
            assert!(rest.iter().any(|f| f.contains("auth_failed")), "{rest:?}");
            assert!(!host.is_connected());

            // With no nonce at all.
            let mut ws = dial_tokenless(port).await;
            ws.send(Message::Text(r#"{"type":"hello","protocol":1}"#.into())).await.unwrap();
            let seen = frames_until_close(&mut ws).await;
            assert!(seen.iter().any(|f| f.contains("auth_failed")), "{seen:?}");
            for frame in &seen {
                for secret in ["cnat_", "proofToken", "pair-code", "session-secret", "user-secret-id", "secret@example.com"] {
                    assert!(!frame.contains(secret), "{secret} leaked in {frame}");
                }
            }
            assert!(!host.is_connected());

            // The old account proof earns nothing, and no token is taken from anyone.
            let mut ws = dial_tokenless(port).await;
            ws.send(Message::Text(r#"{"type":"hello","protocol":1,"nonce":"n2"}"#.into())).await.unwrap();
            let _ack: Frame = next_frame(&mut ws).await;
            let _auth: Frame = next_frame(&mut ws).await;
            ws.send(Message::Text(r#"{"type":"auth-proof","token":"cnat_anything"}"#.into())).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(!host.is_connected(), "auth-proof is no longer a way in");
            host.shutdown();
        });
    }

    /// A client holding the secret proves it and gets the host's proof back, with the
    /// identity, without ever sending the secret.
    #[test]
    fn the_two_way_proof_connects_a_client_that_holds_the_secret() {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message;
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let secret = "session-secret-two-way";
            let (host, port) = start_on_free_port(|port| BridgeConfig { port, token: "pair-code".into(), session_secret: Some(secret.into()), identity: secret_identity() }).await;
            let mut ws = dial_tokenless(port).await;
            ws.send(Message::Text(r#"{"type":"hello","protocol":1,"nonce":"client-nonce"}"#.into())).await.unwrap();
            let _ack: Frame = next_frame(&mut ws).await;
            let Frame::Auth { challenge: Some(challenge), .. } = next_frame(&mut ws).await else { panic!("expected a challenge") };
            let answer = serde_json::to_string(&Frame::AuthResponse { hmac: client_proof(secret, &challenge, "client-nonce") }).unwrap();
            ws.send(Message::Text(answer)).await.unwrap();
            let Frame::Auth { identity, hmac, challenge: none } = next_frame(&mut ws).await else { panic!("expected auth") };
            assert_eq!(hmac.as_deref(), Some(host_proof(secret, "client-nonce", &challenge).as_str()));
            assert_eq!(identity.user_id.as_deref(), Some("user-secret-id"));
            assert!(none.is_none());
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !host.is_connected() && std::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(host.is_connected());
            host.shutdown();
        });
    }

    /// What every released extension does: a pasted pairing code in the subprotocol.
    /// It must keep working, and it gets no token back.
    #[test]
    fn a_pairing_code_still_connects_and_no_token_comes_back() {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::http::{header, HeaderValue};
        use tokio_tungstenite::tungstenite::Message;
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (host, port) = start_on_free_port(|port| BridgeConfig { port, token: "pair-code".into(), session_secret: None, identity: secret_identity() }).await;
            let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let mut req = format!("ws://127.0.0.1:{port}{BRIDGE_PATH}").into_client_request().unwrap();
            req.headers_mut().insert(header::ORIGIN, HeaderValue::from_static("chrome-extension://iihibnlinmkkhinmjjjbfblfmogpfjlg"));
            req.headers_mut().insert(header::SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_str(&format!("{SUBPROTOCOL}, token.pair-code")).unwrap());
            let (mut ws, _) = tokio_tungstenite::client_async(req, stream).await.expect("ws upgrade");
            ws.send(Message::Text(r#"{"type":"hello","version":1,"protocol":1,"userId":"local","sessionId":"s1"}"#.into())).await.unwrap();
            let _ack: Frame = next_frame(&mut ws).await;
            let auth: Frame = next_frame(&mut ws).await;
            let text = serde_json::to_string(&auth).unwrap();
            assert!(!text.contains("proofToken") && !text.contains("cnat_"), "{text}");
            let Frame::Auth { identity, hmac, challenge } = auth else { panic!("expected auth") };
            assert_eq!(identity.user_id.as_deref(), Some("user-secret-id"));
            assert!(hmac.is_none() && challenge.is_none());
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !host.is_connected() && std::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(host.is_connected());
            host.shutdown();
        });
    }

    #[test]
    fn an_unknown_pairing_code_is_told_auth_failed() {
        use futures::StreamExt;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::http::{header, HeaderValue};
        use tokio_tungstenite::tungstenite::Message;
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (host, port) = start_on_free_port(|port| BridgeConfig { port, token: "pair-code".into(), session_secret: None, identity: secret_identity() }).await;
            let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let mut req = format!("ws://127.0.0.1:{port}{BRIDGE_PATH}").into_client_request().unwrap();
            req.headers_mut().insert(header::ORIGIN, HeaderValue::from_static("chrome-extension://iihibnlinmkkhinmjjjbfblfmogpfjlg"));
            req.headers_mut().insert(header::SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_str(&format!("{SUBPROTOCOL}, token.someone-elses")).unwrap());
            let (mut ws, _) = tokio_tungstenite::client_async(req, stream).await.expect("the upgrade is accepted");
            let mut frames = Vec::new();
            while let Ok(Some(Ok(m))) = tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
                frames.push(m);
            }
            let Some(Message::Text(t)) = frames.first() else { panic!("expected an error frame, got {frames:?}") };
            assert!(t.contains("\"auth_failed\"") && !t.contains("user-secret-id"), "{t}");
            assert!(
                frames.iter().any(|m| matches!(m, Message::Close(Some(c)) if u16::from(c.code) == CLOSE_AUTH_FAILED)),
                "{frames:?}"
            );
            assert!(!host.is_connected());
            host.shutdown();
        });
    }

    #[test]
    fn hmac_matches_a_known_vector() {
        // RFC-style vector: HMAC-SHA256(key="key", "The quick brown fox jumps over the lazy dog").
        assert_eq!(
            hmac_sha256_hex(b"key", b"The quick brown fox jumps over the lazy dog"),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
        // Empty key + message is a valid, stable value too (no panic).
        assert_eq!(hmac_sha256_hex(b"", b"").len(), 64);
    }

    #[test]
    fn port_in_use_is_detected() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            // Pick an ephemeral port by binding 0, then race a second host on it.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let cfg = BridgeConfig { port, token: "t".into(), session_secret: None, identity: Identity::default() };
            // The port is held by `listener`, so start() must report PortInUse.
            let err = BridgeHost::start(cfg).await.err().expect("should fail: port held");
            assert!(matches!(err, BridgeError::PortInUse(p) if p == port), "got {err:?}");
        });
    }

    /// Full server path in-process: a client does the real WS upgrade (Origin +
    /// subprotocol + token), the handshake (hello → hello-ack → auth), then the
    /// host sends a command and the client answers with a result. This exercises
    /// everything the real extension will, short of the extension itself.
    #[test]
    fn end_to_end_handshake_and_command_round_trip() {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::http::{header, HeaderValue};
        use tokio_tungstenite::tungstenite::Message;

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let token = "tok-abc-123";
            let (host, port) = start_on_free_port(|port| BridgeConfig {
                port,
                token: token.into(),
                session_secret: None,
                identity: Identity { entitled: true, user_id: Some("u1".into()), email: None, tier: Some("pro".into()) },
            })
            .await;

            // Connect as the extension would: Origin + the two subprotocols.
            let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let mut req = format!("ws://127.0.0.1:{port}{BRIDGE_PATH}").into_client_request().unwrap();
            req.headers_mut().insert(header::ORIGIN, HeaderValue::from_static("chrome-extension://iihibnlinmkkhinmjjjbfblfmogpfjlg"));
            req.headers_mut().insert(
                header::SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_str(&format!("{SUBPROTOCOL}, token.{token}")).unwrap(),
            );
            let (mut ws, _resp) = tokio_tungstenite::client_async(req, stream).await.expect("ws upgrade accepted");

            // hello → expect hello-ack then auth.
            ws.send(Message::Text(r#"{"type":"hello","version":1,"protocol":1,"userId":"local","sessionId":"s1"}"#.into())).await.unwrap();
            let ack: Frame = next_frame(&mut ws).await;
            matches!(ack, Frame::HelloAck { protocol: 1, .. }).then_some(()).expect("hello-ack");
            let auth: Frame = next_frame(&mut ws).await;
            match auth { Frame::Auth { identity, .. } => assert!(identity.entitled), _ => panic!("expected auth") };

            // The host issues a command; we (the client) receive it and reply ok.
            let h = host.clone();
            let cmd_task = tokio::spawn(async move { h.navigate("https://example.com").await });
            let cmd: Frame = next_frame(&mut ws).await;
            let id = match cmd { Frame::Command { command } => { assert_eq!(command.kind, "navigate"); command.id } _ => panic!("expected command") };
            let result = format!(r#"{{"type":"result","result":{{"id":"{id}","ok":true,"data":{{"url":"https://example.com/","title":"Example Domain"}},"tabId":7}}}}"#);
            ws.send(Message::Text(result)).await.unwrap();

            let res = cmd_task.await.unwrap().expect("navigate ok");
            assert!(res.ok && res.tab_id == Some(7));
            assert_eq!(res.data.unwrap()["title"], "Example Domain");
            host.shutdown();
        });
    }

    /// The realistic DRIVE sequence a form needs: navigate → extract (returns each
    /// element's x,y) → click_at(x,y) → select(x,y,option). Proves the host sends the
    /// NEW kinds with the model's payload and parses the extension's results — the
    /// desktop half of "drive the real browser" (a mock extension answers the wire).
    #[test]
    fn drives_navigate_extract_click_at_select_through_a_mock_extension() {
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::http::{header, HeaderValue};
        use tokio_tungstenite::tungstenite::Message;

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let token = "tok-drive";
            let (host, port) = start_on_free_port(|port| BridgeConfig {
                port,
                token: token.into(),
                session_secret: None,
                identity: Identity { entitled: true, ..Default::default() },
            })
            .await;

            let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let mut req = format!("ws://127.0.0.1:{port}{BRIDGE_PATH}").into_client_request().unwrap();
            req.headers_mut().insert(header::ORIGIN, HeaderValue::from_static("chrome-extension://ajcgcihjhhdcbbhahakjnbbfklcipmcp"));
            req.headers_mut().insert(
                header::SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_str(&format!("{SUBPROTOCOL}, token.{token}")).unwrap(),
            );
            let (mut ws, _resp) = tokio_tungstenite::client_async(req, stream).await.expect("ws upgrade");
            ws.send(Message::Text(r#"{"type":"hello","version":1,"protocol":1,"userId":"local","sessionId":"s1"}"#.into())).await.unwrap();
            let _ack: Frame = next_frame(&mut ws).await; // hello-ack
            let _auth: Frame = next_frame(&mut ws).await; // auth

            // The mock EXTENSION: answer each command by kind, echoing the payload so
            // we can prove the host forwarded the model's args verbatim.
            let responder = tokio::spawn(async move {
                while let Some(Ok(Message::Text(t))) = ws.next().await {
                    let Ok(Frame::Command { command }) = serde_json::from_str::<Frame>(&t) else { continue };
                    let data = match command.kind.as_str() {
                        "navigate" => serde_json::json!({ "url": "https://ex.com/", "title": "Ex" }),
                        "extract" => serde_json::json!({ "elements": [{ "role": "button", "name": "Submit", "x": 420, "y": 260 }] }),
                        "click_at" => serde_json::json!({ "clicked": true, "x": command.payload["x"], "y": command.payload["y"] }),
                        "select" => serde_json::json!({ "selected": command.payload["option"] }),
                        _ => serde_json::json!({}),
                    };
                    let res = Frame::Result { result: CommandResult { id: command.id, ok: true, data: Some(data), error: None, duration_ms: Some(5), tab_id: Some(1) } };
                    ws.send(Message::Text(serde_json::to_string(&res).unwrap())).await.unwrap();
                }
            });

            let t = Duration::from_secs(5);
            // The host registers the connection asynchronously after the handshake;
            // sending first raced it under load (NotConnected in a loaded gate run).
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !host.is_connected() && std::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // 1. navigate
            let nav = host.send("navigate", serde_json::json!({ "url": "https://ex.com", "waitFor": "networkidle" }), t).await.unwrap();
            assert!(nav.ok && nav.data.as_ref().unwrap()["title"] == "Ex");
            // 2. extract → the model reads x,y off the Submit button
            let ext = host.send("extract", serde_json::json!({ "mode": "accessibility_tree" }), t).await.unwrap();
            let el = ext.data.as_ref().unwrap()["elements"][0].clone();
            assert_eq!(el["name"], "Submit");
            assert_eq!(el["x"], 420);
            // 3. click_at those coordinates — payload forwarded verbatim
            let click = host.send("click_at", serde_json::json!({ "x": el["x"], "y": el["y"] }), t).await.unwrap();
            assert!(click.ok && click.data.as_ref().unwrap()["x"] == 420 && click.data.as_ref().unwrap()["y"] == 260);
            // 4. select a dropdown option
            let sel = host.send("select", serde_json::json!({ "x": 420, "y": 300, "option": "United States" }), t).await.unwrap();
            assert!(sel.ok && sel.data.as_ref().unwrap()["selected"] == "United States");

            host.shutdown();
            responder.abort();
        });
    }

    fn info(id: u64, version: Option<&str>) -> BrowserInfo {
        BrowserInfo {
            session_id: id,
            transport: "native",
            endpoint: "pipe".into(),
            client: ClientInfo { extension_version: version.map(str::to_string), ..Default::default() },
            connected_at_ms: 0,
            capabilities: None,
        }
    }

    /// Refs only when EVERY connected extension has them: a command can go to any.
    #[test]
    fn refs_need_every_connected_extension_at_1_1_3() {
        assert!(!supports_refs(&[]), "nothing connected");
        assert!(supports_refs(&[info(1, Some("1.1.3"))]));
        assert!(supports_refs(&[info(1, Some("1.2.0")), info(2, Some("1.1.3"))]));
        assert!(!supports_refs(&[info(1, Some("1.1.3")), info(2, Some("1.1.2"))]), "one old extension");
        assert!(!supports_refs(&[info(1, None)]), "unknown version");
        // An anonymous session beside an identified one doesn't hide features
        // (commands don't go to it unless named by session id).
        assert!(supports_refs(&[info(1, Some("1.1.5")), info(2, None)]));
        // Batch is the same rule one version on.
        assert!(all_at_least(&[info(1, Some("1.1.4"))], BATCH_MIN_VERSION));
        assert!(!all_at_least(&[info(1, Some("1.1.4")), info(2, Some("1.1.3"))], BATCH_MIN_VERSION));
    }

    /// `hello.capabilities` is kept, and the pushed `capabilities` event updates it
    /// (an agent's settings.set, or the user flipping the switch).
    #[test]
    fn capabilities_come_from_hello_and_the_capabilities_event() {
        let hello: Frame = serde_json::from_str(
            r#"{"type":"hello","protocol":1,"client":{"extensionVersion":"1.1.3"},"capabilities":{"advancedToolsEnabled":false,"allowEvaluate":false,"kinds":[]}}"#,
        )
        .unwrap();
        let caps = hello.hello_capabilities().expect("capabilities parsed");
        assert_eq!(caps.advanced_tools_enabled, Some(false));
        let shared = Shared::new();
        let (sid, _rx) = shared.register("native", "pipe".into(), hello.hello_client(), Some(caps));
        shared.update_capabilities(sid, &serde_json::json!({ "advancedToolsEnabled": true, "allowEvaluate": false, "kinds": [] }));
        let b = shared.browsers();
        assert_eq!(b[0].capabilities.as_ref().and_then(|c| c.advanced_tools_enabled), Some(true));
    }

    /// A connection from a DISALLOWED origin must be rejected at the upgrade, even
    /// holding the right token: another extension included.
    #[test]
    fn rejects_bad_origin() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::http::{header, HeaderValue};

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (host, port) = start_on_free_port(|port| BridgeConfig { port, token: "t".into(), session_secret: None, identity: Identity::default() }).await;

            for origin in ["https://evil.example.com", "chrome-extension://someotherunpackeddevextensionidxyz"] {
                let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let mut req = format!("ws://127.0.0.1:{port}{BRIDGE_PATH}").into_client_request().unwrap();
                req.headers_mut().insert(header::ORIGIN, HeaderValue::from_static(origin));
                req.headers_mut().insert(header::SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static("cyberneurova.bridge.v1, token.t"));
                let outcome = tokio_tungstenite::client_async(req, stream).await;
                assert!(outcome.is_err(), "{origin} must be rejected at the upgrade");
            }
            host.shutdown();
        });
    }

    async fn next_frame<S>(ws: &mut S) -> Frame
    where
        S: futures::Stream<Item = Result<tokio_tungstenite::tungstenite::Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
    {
        use futures::StreamExt;
        loop {
            match ws.next().await {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t))) => return serde_json::from_str(&t).expect("decode frame"),
                Some(Ok(_)) => continue,
                other => panic!("expected a text frame, got {other:?}"),
            }
        }
    }

    #[test]
    fn send_without_connection_is_not_connected() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let cfg = BridgeConfig { port: 0, token: "t".into(), session_secret: None, identity: Identity::default() };
            let host = BridgeHost::start(cfg).await.expect("bind ephemeral");
            assert!(!host.is_connected());
            let err = host.navigate("https://example.com").await.err().expect("no extension");
            assert!(matches!(err, BridgeError::NotConnected), "got {err:?}");
            host.shutdown();
        });
    }

    /// A fake browser host on the other end of an in-memory pipe: sends the
    /// extension's hello, then answers every command with ok + its browser name.
    async fn fake_browser_host(stream: tokio::io::DuplexStream, browser: &'static str) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (r, mut w) = tokio::io::split(stream);
        let hello = format!(r#"{{"type":"hello","version":1,"protocol":1,"client":{{"browser":"{browser}","os":"win","profileId":"p-{browser}"}}}}"#);
        w.write_all(format!("{hello}\n").as_bytes()).await.unwrap();
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Ok(Frame::Command { command }) = serde_json::from_str::<Frame>(&line) {
                let result = Frame::Result { result: CommandResult { id: command.id, ok: true, data: Some(json!({ "by": browser })), ..Default::default() } };
                w.write_all(format!("{}\n", serde_json::to_string(&result).unwrap()).as_bytes()).await.unwrap();
            }
        }
    }

    #[test]
    fn native_hosts_attach_and_commands_target_a_browser() {
        // Workspace reqwest ships no TLS provider; the host installs one at startup.
        // A test building a client must do the same or it panics `No provider set`
        // (fails in isolation / depending on test order). See `test_support`.
        crate::test_support::ensure_crypto_provider();
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let shared = Shared::new();
            // Two browsers attach through their hosts.
            let (app_a, host_a) = tokio::io::duplex(64 * 1024);
            let (app_b, host_b) = tokio::io::duplex(64 * 1024);
            tokio::spawn(fake_browser_host(host_a, "brave"));
            tokio::spawn(fake_browser_host(host_b, "edge"));
            let sa = tokio::spawn(run_host_session(app_a, "pipe-a", shared.clone()));
            tokio::spawn(run_host_session(app_b, "pipe-b", shared.clone()));
            for _ in 0..1_500 {
                if shared.browsers().len() == 2 { break }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let browsers = shared.browsers();
            assert_eq!(browsers.len(), 2, "both browsers attached");
            assert!(browsers.iter().all(|b| b.transport == "native" && b.client.os.as_deref() == Some("win")));

            // Target by name; default goes to the most recent.
            let r = shared.send_to(Some("brave"), "tabs.list", json!({}), Duration::from_secs(2)).await.unwrap();
            assert_eq!(r.data.unwrap()["by"], "brave");
            let r = shared.send_to(Some("p-edge"), "tabs.list", json!({}), Duration::from_secs(2)).await.unwrap();
            assert_eq!(r.data.unwrap()["by"], "edge");
            let err = shared.send_to(Some("firefox"), "tabs.list", json!({}), Duration::from_secs(2)).await.err().unwrap();
            assert!(matches!(err, BridgeError::NoSuchBrowser(_)), "got {err:?}");

            // Brave goes away: Edge must stay connected and drivable (the old single
            // slot let one session's teardown disconnect the other).
            sa.abort();
            shared.unregister(browsers.iter().find(|b| b.client.browser.as_deref() == Some("brave")).unwrap().session_id);
            assert!(shared.is_connected());
            let r = shared.send_to(None, "tabs.list", json!({}), Duration::from_secs(2)).await.unwrap();
            assert_eq!(r.data.unwrap()["by"], "edge");
        });
    }

    #[test]
    fn native_host_session_rejects_a_protocol_mismatch() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            let shared = Shared::new();
            let (app, host) = tokio::io::duplex(4096);
            let session = tokio::spawn(run_host_session(app, "pipe", shared.clone()));
            let (r, mut w) = tokio::io::split(host);
            w.write_all(b"{\"type\":\"hello\",\"protocol\":2}\n").await.unwrap();
            let line = BufReader::new(r).lines().next_line().await.unwrap().unwrap();
            assert!(line.contains("protocol_mismatch"), "got {line}");
            assert!(session.await.unwrap().is_err());
            assert!(!shared.is_connected());
        });
    }

    #[test]
    fn tab_id_targets_page_actions_but_stays_in_tab_commands() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let shared = Shared::new();
            let (_sid, mut rx) = shared.register("native", "pipe".into(), ClientInfo::default(), None);
            let short = Duration::from_millis(50);

            // Page action: tabId moves from the payload to the command.
            let s = shared.clone();
            tokio::spawn(async move { let _ = s.send_to(None, "scroll", json!({ "direction": "down", "tabId": 42 }), short).await; });
            let Frame::Command { command } = serde_json::from_str(&rx.recv().await.unwrap()).unwrap() else { panic!("expected command") };
            assert_eq!(command.tab_id, Some(42));
            assert!(command.payload.get("tabId").is_none(), "payload: {}", command.payload);

            // Tab command: tabId IS the payload, so it stays.
            let s = shared.clone();
            tokio::spawn(async move { let _ = s.send_to(None, "tabs.close", json!({ "tabId": 7 }), short).await; });
            let Frame::Command { command } = serde_json::from_str(&rx.recv().await.unwrap()).unwrap() else { panic!("expected command") };
            assert_eq!(command.tab_id, None);
            assert_eq!(command.payload["tabId"], 7);
        });
    }

    /// With no `browser` named, a command goes to the newest browser that says
    /// what it is, not to a later anonymous session; that one still answers by
    /// its session id, and alone it is the default.
    #[test]
    fn the_default_browser_is_the_newest_identified_one() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let shared = Shared::new();
            let brave = ClientInfo { browser: Some("brave".into()), extension_version: Some("1.1.5".into()), ..Default::default() };
            let (_s1, mut rx1) = shared.register("native", "pipe".into(), brave, None);
            let (s2, mut rx2) = shared.register("websocket", "ws".into(), ClientInfo::default(), None);
            let short = Duration::from_millis(50);
            let s = shared.clone();
            tokio::spawn(async move { let _ = s.send_to(None, "tabs.list", json!({}), short).await; });
            assert!(rx1.recv().await.is_some(), "the identified browser got it");
            assert!(rx2.try_recv().is_err(), "the anonymous one didn't");
            let s = shared.clone();
            let id = s2.to_string();
            tokio::spawn(async move { let _ = s.send_to(Some(&id), "tabs.list", json!({}), short).await; });
            assert!(rx2.recv().await.is_some(), "named by session id, it answers");

            let alone = Shared::new();
            let (_s, mut rx) = alone.register("websocket", "ws".into(), ClientInfo::default(), None);
            tokio::spawn(async move { let _ = alone.send_to(None, "tabs.list", json!({}), short).await; });
            assert!(rx.recv().await.is_some(), "an anonymous session alone is still the default");
        });
    }
}

/// A pretend extension on the process-wide bridge, for the engine's live tests: the
/// real host, real handshake and real `mcp__browser__*` tools, with a scripted browser
/// on the far end that records every command it is sent.
#[cfg(test)]
pub(crate) mod mock_extension {
    use super::*;
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::{header, HeaderValue};
    use tokio_tungstenite::tungstenite::Message;

    pub(crate) struct MockExtension {
        /// Every command, in order: (kind, payload).
        pub commands: Arc<std::sync::Mutex<Vec<(String, Value)>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl MockExtension {
        /// What was sent, without the gate's own tab lookup.
        pub fn real_calls(&self) -> Vec<(String, Value)> {
            self.commands.lock().unwrap().iter().filter(|(k, _)| k != "tabs.list").cloned().collect()
        }

        /// Disconnect and stop the host, and wait until the bridge says so.
        pub async fn stop(self) {
            self.task.abort();
            stop_global();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while is_connected() && std::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }

    /// Connect one. `read_text` is what any page reads as; `tabs.list` reports one
    /// active tab, on whatever URL was last navigated to.
    pub(crate) async fn connect(read_text: &str) -> MockExtension {
        let free = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let token = "tok-mock-extension";
        start_global(BridgeConfig {
            port,
            token: token.into(),
            session_secret: None,
            identity: Identity { entitled: true, ..Default::default() },
        })
        .await
        .expect("bridge host");

        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut req = format!("ws://127.0.0.1:{port}{BRIDGE_PATH}").into_client_request().unwrap();
        req.headers_mut().insert(header::ORIGIN, HeaderValue::from_static("chrome-extension://ajcgcihjhhdcbbhahakjnbbfklcipmcp"));
        req.headers_mut()
            .insert(header::SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_str(&format!("{SUBPROTOCOL}, token.{token}")).unwrap());
        let (mut ws, _resp) = tokio_tungstenite::client_async(req, stream).await.expect("ws upgrade");
        ws.send(Message::Text(
            r#"{"type":"hello","version":1,"protocol":1,"userId":"local","sessionId":"s1","client":{"extensionVersion":"1.1.5","browser":"edge"}}"#.into(),
        ))
        .await
        .unwrap();
        let _ack = ws.next().await;
        let _auth = ws.next().await;

        let commands: Arc<std::sync::Mutex<Vec<(String, Value)>>> = Default::default();
        let seen = commands.clone();
        let read_text = read_text.to_string();
        let task = tokio::spawn(async move {
            let mut at = "chrome://newtab/".to_string();
            while let Some(Ok(Message::Text(t))) = ws.next().await {
                let Ok(Frame::Command { command }) = serde_json::from_str::<Frame>(&t) else { continue };
                seen.lock().unwrap().push((command.kind.clone(), command.payload.clone()));
                let data = match command.kind.as_str() {
                    "tabs.list" => serde_json::json!([{ "id": 7, "url": at, "title": "Tab", "active": true }]),
                    "navigate" | "tabs.open" => {
                        at = command.payload["url"].as_str().unwrap_or_default().to_string();
                        serde_json::json!({ "url": at, "title": "Account", "status": 200 })
                    }
                    "extract" => serde_json::json!({ "url": at, "text": read_text, "elements": [] }),
                    "session.state" => serde_json::json!({ "signedIn": "yes", "evidence": ["an account menu"] }),
                    _ => serde_json::json!({}),
                };
                let res = Frame::Result { result: CommandResult { id: command.id, ok: true, data: Some(data), error: None, duration_ms: Some(1), tab_id: Some(7) } };
                if ws.send(Message::Text(serde_json::to_string(&res).unwrap())).await.is_err() {
                    break;
                }
            }
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !is_connected() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(is_connected(), "the mock extension didn't connect");
        MockExtension { commands, task }
    }
}
