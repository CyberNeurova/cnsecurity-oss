//! CyberNeurova OAuth 2.0 (PKCE) client for the desktop app.
//!
//! This module implements the desktop side of the OAuth flow described in
//! the server's API docs. The
//! desktop is a **public client** (PKCE-only, no client secret), registered
//! under clientId `cyberneurova_YvMA__LwZUK0lBHeA3e_5Q`.
//!
//! # Public surface
//!
//! - [`begin_login`] — full sign-in flow: PKCE → loopback → browser → callback
//!   → token exchange → keyring save. Blocking. Returns `(UserInfo, TokenPair)`.
//! - [`refresh_if_expiring`] — if the access token will expire within
//!   `config::REFRESH_SLACK_SECS`, exchange the refresh for a new pair.
//! - [`logout`] — revoke both tokens server-side and delete from keyring.
//! - [`storage::load_tokens`] / [`storage::save_tokens`] — direct keyring access.
//!
//! Internal layout: [`pkce`] (S256), [`loopback`] (HTTP listener), [`token_client`]
//! (REST), [`storage`] (keyring), [`types`] (shared structs).
//!
//! See [`CYBERNEUROVA_INTEGRATION.md`](../../../../CYBERNEUROVA_INTEGRATION.md)
//! for the broader implementation plan and phase ordering.

use std::time::Duration;

use chrono::Utc;

pub mod inference;
pub mod loopback;
pub mod pkce;
pub mod storage;
pub mod token_client;
pub mod types;

// Re-exports so callers don't have to know the submodule layout.
pub use pkce::{generate_state, PkcePair};
pub use storage::{
    clear_active_user_id, current_user_id, delete_tokens, load_active_user_id, load_tokens,
    save_active_user_id, save_tokens,
};
pub use token_client::UserInfo;
pub use types::{AccessToken, OAuthError, RefreshToken, TokenPair};

/// CyberNeurova OAuth client configuration. All values are baked in for the
/// production CyberNeurova-desktop registration; no env vars / runtime config
/// is needed.
///
/// To switch to a staging / dev backend later, swap the constants below.
pub mod config {
    /// CyberNeurova Desktop's OAuth client identifier (public — embedded in
    /// the desktop binary). The default identity's; a product host signs in
    /// with its own (`AppIdentity::oauth_client_id`): use [`client_id`].
    pub const CLIENT_ID: &str = "cyberneurova_YvMA__LwZUK0lBHeA3e_5Q";

    /// The client this host signs in with (its `AppIdentity`).
    pub fn client_id() -> &'static str {
        crate::identity::identity().oauth_client_id
    }

    /// The scopes this host asks for (its `AppIdentity`).
    pub fn scopes() -> &'static [&'static str] {
        crate::identity::identity().oauth_scopes
    }

    /// Base URL for the auth server. All endpoints below are relative to this.
    pub const AUTH_BASE_URL: &str = "https://cyberneurova.ai";

    /// User-facing consent screen.
    pub const AUTHORIZE_PATH: &str = "/oauth/authorize";

    /// Token exchange + refresh.
    pub const TOKEN_PATH: &str = "/api/oauth/token";

    /// Token revocation (sign-out).
    pub const REVOKE_PATH: &str = "/api/oauth/revoke";

    /// User identity (the `sub` / `name` / `email` / `tier` lookup).
    pub const USERINFO_PATH: &str = "/api/oauth/userinfo";

    /// Scopes requested at `/authorize`. Subset of what the app is
    /// registered for; cannot exceed the registered allow-list per
    /// the OAuth server.
    ///
    /// Per the server's API § 5, each
    /// scope is needed for specific feature surfaces:
    ///
    /// - `profile` / `email` — `/userinfo` (account widget)
    /// - `subscription` — tier badge in account widget
    /// - `read:chats` / `write:chats` — sidebar Recents + sync
    /// - `chat:completions` — the main inference API
    /// - `read:files` / `write:files` — file picker uploads
    /// - `generate:images` — image generation (queued)
    /// - `voice:connect` — voice chat (queued)
    /// - `read:memories` / `write:memories` — Memories settings (queued)
    /// - `read:projects` / `write:projects` — Projects page
    /// - `read:usage` — avatar-popup plan usage panel
    ///
    /// Excess scope makes the consent screen scarier; we deliberately
    /// don't pre-request scopes for features we haven't shipped UI for
    /// yet (e.g. `generate:videos`, `read:analytics`). Add them when
    /// the corresponding UI ships.
    pub const SCOPES: &[&str] = &[
        "profile",
        "email",
        "subscription",
        "read:chats",
        "write:chats",
        "chat:completions",
        "read:files",
        "write:files",
        "read:projects",
        "write:projects",
        "read:usage",
        "read:memories",
        "write:memories",
    ];

    /// Loopback redirect URI used for desktop OAuth callbacks. Per RFC 8252,
    /// port `0` is registered as a wildcard — the server matches any port the
    /// loopback listener picks at runtime.
    pub const LOOPBACK_REDIRECT_URI_TEMPLATE: &str = "http://127.0.0.1:0/callback";

    /// Custom-scheme fallback for environments where loopback is blocked
    /// (locked-down corporate networks, kiosks, etc.). Not used in the V1
    /// flow but registered server-side so we can switch without re-registering.
    pub const CUSTOM_SCHEME_REDIRECT_URI: &str = "cyberneurova-desktop://oauth/callback";

    /// Minimum slack before access-token expiry at which we proactively
    /// refresh. The server's TTL is 1h; we refresh ~5 min before to avoid
    /// 401 retries on in-flight requests.
    pub const REFRESH_SLACK_SECS: i64 = 5 * 60;

    /// How long to wait for the user to complete the browser OAuth dance
    /// before timing out. Generous because OAuth providers can be slow.
    pub const LOGIN_TIMEOUT_SECS: u64 = 5 * 60;
}

/// The sign-in currently waiting for the browser: its link (to open again or
/// copy) and the flag that cancels it. One at a time: starting a new sign-in
/// cancels the old one.
struct PendingSignIn {
    url: String,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

static PENDING_SIGN_IN: std::sync::Mutex<Option<PendingSignIn>> = std::sync::Mutex::new(None);

fn pending_sign_in() -> std::sync::MutexGuard<'static, Option<PendingSignIn>> {
    PENDING_SIGN_IN.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn pending_sign_in_url() -> Option<String> {
    pending_sign_in().as_ref().map(|p| p.url.clone())
}

/// Cancel the sign-in waiting for the browser. `true` if one was waiting.
pub fn cancel_sign_in() -> bool {
    match pending_sign_in().as_ref() {
        Some(p) => {
            p.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
            true
        }
        None => false,
    }
}

/// Open the waiting sign-in's page again.
pub fn reopen_sign_in_page() -> Result<(), String> {
    let url = pending_sign_in_url().ok_or_else(|| "no sign-in is waiting".to_string())?;
    open::that(&url).map_err(|e| format!("couldn't open your browser ({e})"))
}

/// Result of a successful login.
#[derive(Debug)]
pub struct LoginSuccess {
    pub user: UserInfo,
    pub tokens: TokenPair,
}

/// Run the full OAuth login flow.
///
/// Steps (mirrors OAUTH.md § Authorization flow):
/// 1. Generate PKCE pair + CSRF state
/// 2. Spawn loopback HTTP listener on `127.0.0.1:0`
/// 3. Open the user's browser to `/oauth/authorize?...`
/// 4. Wait (up to `config::LOGIN_TIMEOUT_SECS`) for the callback
/// 5. Exchange the auth code for tokens
/// 6. Fetch user identity via `/userinfo`
/// 7. Persist tokens to OS keyring
///
/// Returns `LoginSuccess` on happy path, [`OAuthError`] on any failure.
/// The keyring save happens BEFORE returning, so callers can rely on
/// the tokens being persisted by the time they see `Ok`.
///
/// **Blocking.** Call from a worker thread, not the UI thread, or the
/// app will freeze for the duration of the user's browser interaction.
pub fn begin_login() -> Result<LoginSuccess, OAuthError> {
    // 1. Generate PKCE + state
    let pkce_pair = PkcePair::generate();
    let state = generate_state();

    // 2. Spawn loopback listener (binds to port 0, OS picks a port)
    /// Open the sign-in page. In a QubesOS VM the default handler may send a URL to
    /// a DISPOSABLE VM, whose browser can't reach this qube's 127.0.0.1 callback, so
    /// prefer a browser installed in this qube.
    fn open_sign_in_page(url: &str) -> std::io::Result<()> {
        if cfg!(target_os = "linux") && std::path::Path::new("/usr/share/qubes/marker-vm").exists() {
            for browser in ["firefox", "firefox-esr", "chromium", "chromium-browser", "google-chrome", "brave-browser", "microsoft-edge"] {
                if open::with(url, browser).is_ok() {
                    return Ok(());
                }
            }
        }
        open::that(url)
    }
    let server = loopback::LoopbackServer::start(state.clone())?;
    let redirect_uri = server.redirect_uri();

    // 3. Build authorize URL and open browser
    let authorize_url = build_authorize_url(&pkce_pair.challenge, &state, &redirect_uri);
    // Make it the waiting sign-in (cancelling an earlier one still waiting), and
    // clear it however this returns.
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    if let Some(old) = pending_sign_in().replace(PendingSignIn { url: authorize_url.clone(), cancel: cancel.clone() }) {
        old.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    struct ClearPending(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl Drop for ClearPending {
        fn drop(&mut self) {
            let mut g = pending_sign_in();
            if g.as_ref().is_some_and(|p| std::sync::Arc::ptr_eq(&p.cancel, &self.0)) {
                *g = None;
            }
        }
    }
    let _clear = ClearPending(cancel.clone());
    log::info!(
        target: "cyberneurova::oauth",
        "Opening browser for OAuth login: redirect_uri={redirect_uri} authorize_url={authorize_url}"
    );
    // If we can't launch a browser (headless, a minimal Linux desktop, or a
    // QubesOS app-qube where the default handler would open in a DISPOSABLE vm —
    // in which case the 127.0.0.1 callback can't come back to this qube anyway),
    // don't dead-end with a cryptic error. Hand the user the URL so they can open
    // it themselves in a browser ON THIS SAME machine/qube, where the loopback
    // redirect resolves. (The full Qubes device-code/paste flow is a follow-up.)
    open_sign_in_page(&authorize_url).map_err(|e| {
        OAuthError::Loopback(format!(
            "couldn't open your browser automatically ({e}). Open this link to sign in, \
             in a browser on this same machine: {authorize_url}"
        ))
    })?;

    // 4. Wait for the callback. When it never comes, the page most likely opened
    // somewhere the 127.0.0.1 redirect can't return from (another qube, a
    // disposable VM): say that, with the link to open here instead.
    let callback = server
        .await_callback_cancellable(Duration::from_secs(config::LOGIN_TIMEOUT_SECS), &cancel)
        .map_err(|e| {
            if cancel.load(std::sync::atomic::Ordering::SeqCst) {
                return OAuthError::Loopback("sign-in cancelled".into());
            }
            OAuthError::Loopback(format!(
                "{e}. If the sign-in page opened in another browser, qube or VM, open this link \
                 in a browser on this same machine instead: {authorize_url}"
            ))
        })?;

    // 5. Exchange code for tokens
    log::info!(target: "cyberneurova::oauth", "Exchanging authorization code for tokens");
    let tokens = token_client::exchange_code(&callback.code, &pkce_pair.verifier, &redirect_uri)?;

    // 6. Fetch user identity
    let user = token_client::fetch_userinfo(&tokens.access)?;
    log::info!(
        target: "cyberneurova::oauth",
        "OAuth login succeeded for user {}", user.sub
    );

    // 7. Persist tokens AND mark this as the active session for startup
    //    restoration. Both are needed: `save_tokens` is keyed by user_id, but
    //    on the next launch we don't know what user_id to look up — the
    //    active_user_id pointer tells us.
    save_tokens(&user.sub, &tokens)?;
    save_active_user_id(&user.sub)?;
    // A new account (or the same one again) is live: loops tied to the previous
    // generation stop and restart for this one.
    bump_auth_generation();
    // Seed the in-memory cache so the first authenticated request after login
    // doesn't re-read (and re-prompt) the keyring we just wrote.
    auth_cache_put(&user.sub, &tokens);

    Ok(LoginSuccess { user, tokens })
}

/// Outcome of trying to resume a persisted session on app startup.
///
/// The crucial distinction is **transient vs terminal**: a network blip while
/// refreshing (an outage, offline, a 5xx) must NOT be reported as "signed out",
/// or the user is bounced to the sign-in screen even though their session is
/// perfectly valid — the bug that a mid-refresh outage used to trigger.
#[derive(Debug)]
pub enum SessionRestore {
    /// A valid session was restored (tokens confirmed via `/userinfo`).
    Session(Box<LoginSuccess>),
    /// No usable session: either nothing was stored (fresh install / after
    /// logout) OR the stored credentials are genuinely dead (refresh token or
    /// access token rejected by a reachable server). Either way the user must
    /// sign in — both land on the sign-in screen.
    SignInRequired,
    /// A session IS stored but the server is unreachable right now (connectivity
    /// failure / timeout / 5xx). The session is **left intact** — the caller
    /// should keep the user signed in (offline) and retry later, never force a
    /// re-login. This is what an outage should produce.
    Offline,
}

/// Try to resume a previously-stored session on app startup.
///
/// Reads the active-user pointer from keyring, looks up that user's tokens,
/// refreshes if they're near expiry, and confirms by calling `/userinfo`.
///
/// Infallible at the type level — every failure maps onto a [`SessionRestore`]
/// variant so the caller can react correctly (see the variant docs). A transient
/// network failure yields [`SessionRestore::Offline`] (session preserved), only a
/// definitive server rejection yields [`SessionRestore::SignInRequired`].
///
/// **Blocking.** Makes one or two HTTP calls (refresh + userinfo). Should be
/// called from a worker thread on app startup, not the UI thread.
pub fn restore_session() -> SessionRestore {
    // Reading the keyring pointer: absent → logged out; a read *error* is a local
    // hiccup, so treat it as retryable rather than nuking a possibly-valid session.
    let user_id = match load_active_user_id() {
        Ok(Some(id)) => id,
        Ok(None) => {
            log::info!(target: "cyberneurova::oauth", "No active CyberNeurova session in keyring");
            return SessionRestore::SignInRequired;
        }
        Err(e) => {
            log::warn!(target: "cyberneurova::oauth", "keyring active-user read failed ({e:?}); retryable");
            return SessionRestore::Offline;
        }
    };

    let stored_tokens = match load_tokens(&user_id) {
        Ok(Some(t)) => t,
        Ok(None) => {
            // Active-user pointer survived but tokens are gone. Genuinely
            // signed-out; clean up the dangling pointer.
            log::warn!(
                target: "cyberneurova::oauth",
                "Active user {user_id} pointer present but no tokens; clearing"
            );
            let _ = clear_active_user_id();
            return SessionRestore::SignInRequired;
        }
        Err(e) => {
            log::warn!(target: "cyberneurova::oauth", "keyring token read failed ({e:?}); retryable");
            return SessionRestore::Offline;
        }
    };

    // Refresh if near expiry. The server rotates the refresh token, so persist
    // the rotated pair. Only a definitive `invalid_grant` is terminal — any other
    // failure (network, 5xx, ambiguous) preserves the session and retries later.
    let tokens = match refresh_if_expiring(&stored_tokens) {
        Ok(t) => {
            // Persist only when the refresh token actually rotated. Compare by
            // value: `refresh_if_expiring` returns either a fresh pair or a
            // `clone()` of the input, so a pointer compare is always "different"
            // and would re-write the keyring on every single startup.
            if t.refresh.as_str() != stored_tokens.refresh.as_str() {
                persist_rotated(&user_id, &t);
            }
            t
        }
        Err(e) if e.is_invalid_grant() => {
            match load_tokens(&user_id) {
                Ok(Some(fresh)) if fresh.refresh.as_str() != stored_tokens.refresh.as_str() => {
                    log::info!(target: "cyberneurova::oauth", "refresh lost a rotation race; using the rotated tokens from the keyring");
                    fresh
                }
                _ => {
                    log::info!(target: "cyberneurova::oauth", "refresh token rejected (invalid_grant); sign-in required");
                    return SessionRestore::SignInRequired;
                }
            }
        }
        Err(e) => {
            log::warn!(
                target: "cyberneurova::oauth",
                "token refresh failed transiently ({e:?}); staying signed in offline, session preserved"
            );
            return SessionRestore::Offline;
        }
    };

    // Seed the in-memory token cache from the restored session, so authenticated
    // requests this session don't re-read (and re-prompt) the keyring.
    auth_cache_put(&user_id, &tokens);

    // Confirm the access token works + pick up the latest tier/email. A transport
    // failure here is transient (Offline); a reachable server rejecting a *fresh*
    // access token means the session is genuinely dead (sign in again).
    match token_client::fetch_userinfo(&tokens.access) {
        Ok(user) => {
            log::info!(target: "cyberneurova::oauth", "Restored CyberNeurova session for user {}", user.sub);
            SessionRestore::Session(Box::new(LoginSuccess { user, tokens }))
        }
        Err(e) if e.is_transient() => {
            log::warn!(
                target: "cyberneurova::oauth",
                "userinfo unreachable ({e:?}); staying signed in offline, session preserved"
            );
            SessionRestore::Offline
        }
        Err(e) => {
            log::info!(target: "cyberneurova::oauth", "userinfo rejected our token ({e:?}); sign-in required");
            SessionRestore::SignInRequired
        }
    }
}

/// Build the `/oauth/authorize` URL with all required query params.
fn build_authorize_url(code_challenge: &str, state: &str, redirect_uri: &str) -> String {
    let scope = config::scopes().join(" ");
    let mut url = format!(
        "{}{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}\
         &code_challenge={}&code_challenge_method=S256",
        config::AUTH_BASE_URL,
        config::AUTHORIZE_PATH,
        url_encode(config::client_id()),
        url_encode(redirect_uri),
        url_encode(&scope),
        url_encode(state),
        url_encode(code_challenge),
    );
    // Trailing newline-safety: defensive trim in case any constant ever picks up
    // a stray whitespace via paste/edit.
    url.retain(|c| !c.is_whitespace() || c == ' ');
    url
}

/// If the access token will expire within `REFRESH_SLACK_SECS`, refresh it.
/// Returns the (possibly new) `TokenPair`. Caller is responsible for storing
/// the result if it differs from the input.
pub fn refresh_if_expiring(tokens: &TokenPair) -> Result<TokenPair, OAuthError> {
    let now = Utc::now();
    let slack = chrono::Duration::seconds(config::REFRESH_SLACK_SECS);
    if tokens.expires_at - now > slack {
        // Still plenty of time — return as-is.
        return Ok(tokens.clone());
    }
    log::info!(
        target: "cyberneurova::oauth",
        "Access token expiring soon (at {}); refreshing", tokens.expires_at
    );
    refresh_logged(tokens.refresh.as_str())
}

/// The request may have reached the server without its answer reaching us. The
/// server may already have rotated the token, so the new pair is lost unless the
/// same token is sent again inside its reuse grace (60 s).
fn got_no_reply(err: &OAuthError) -> bool {
    match err {
        OAuthError::Timeout | OAuthError::Json(_) => true,
        OAuthError::Network(e) => e.status().is_none(),
        _ => false,
    }
}

fn refresh_logged(refresh_token: &str) -> Result<TokenPair, OAuthError> {
    // Told to wait, or this token was already refused: don't ask. Asking again is what
    // kept the server's IP lock closed, for every session on that IP.
    if rate_limit_active() {
        return Err(OAuthError::http_status(429, "still waiting out a rate limit".into()));
    }
    if is_refused_token(refresh_token) {
        return Err(OAuthError::Server {
            error: "invalid_grant".into(),
            error_description: "this token was already refused".into(),
        });
    }
    let result = match token_client::refresh(refresh_token) {
        Err(e) if got_no_reply(&e) => {
            log::warn!(target: "cyberneurova::oauth", "token refresh got no reply ({e}); retrying once");
            std::thread::sleep(std::time::Duration::from_secs(1));
            token_client::refresh(refresh_token)
        }
        other => other,
    };
    match &result {
        Ok(pair) => log::info!(
            target: "cyberneurova::oauth",
            "token refresh ok; access token valid until {}", pair.expires_at
        ),
        Err(e) => {
            // A non-JSON failure carries the whole response body (an HTML error page).
            let reason: String = e.to_string().chars().take(200).collect();
            log::warn!(target: "cyberneurova::oauth", "token refresh failed: {reason}");
            if e.is_invalid_grant() {
                remember_refused_token(refresh_token);
            }
        }
    }
    result
}

/// How long to wait on a 429 with no usable `Retry-After`.
const DEFAULT_RATE_LIMIT_WAIT_SECS: u64 = 60;
/// The longest a server can make this app sit out.
const MAX_RATE_LIMIT_WAIT_SECS: u64 = 15 * 60;

static RATE_LIMITED_UNTIL: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
static REFUSED_TOKEN: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);

/// `Retry-After` in seconds. Its date form isn't handled: that falls back to the default.
pub(crate) fn retry_after_secs(header: Option<&str>) -> u64 {
    header
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_RATE_LIMIT_WAIT_SECS)
        .clamp(1, MAX_RATE_LIMIT_WAIT_SECS)
}

pub(crate) fn note_rate_limited(secs: u64) {
    log::warn!(target: "cyberneurova::oauth", "token endpoint is rate limiting this address; waiting {secs} s");
    *RATE_LIMITED_UNTIL.lock().unwrap_or_else(|p| p.into_inner()) =
        Some(std::time::Instant::now() + std::time::Duration::from_secs(secs));
}

fn rate_limit_active() -> bool {
    RATE_LIMITED_UNTIL
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .is_some_and(|until| std::time::Instant::now() < until)
}

/// Only a fingerprint: this is a memory of a dead token, and no reason to keep one.
fn token_fingerprint(token: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    token.hash(&mut h);
    h.finish()
}

fn remember_refused_token(token: &str) {
    *REFUSED_TOKEN.lock().unwrap_or_else(|p| p.into_inner()) = Some(token_fingerprint(token));
}

fn is_refused_token(token: &str) -> bool {
    *REFUSED_TOKEN.lock().unwrap_or_else(|p| p.into_inner()) == Some(token_fingerprint(token))
}

/// An access token this close to expiry isn't worth sending: it can run out on the
/// way to the server.
const STILL_USABLE_SECS: i64 = 30;
/// After a failed refresh, a caller holding a still-usable token waits this long
/// before asking the server again. Short enough that a lost reply is retried inside
/// the server's 60 s reuse grace.
const REFRESH_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(15);

/// When the last refresh failed, and whether that meant the session is dead.
static LAST_REFRESH_FAILURE: std::sync::Mutex<Option<(std::time::Instant, bool)>> = std::sync::Mutex::new(None);

fn still_usable(tokens: &TokenPair) -> bool {
    tokens.expires_at - Utc::now() > chrono::Duration::seconds(STILL_USABLE_SECS)
}

/// Refresh a token that's near expiry through `refresh`, but don't let a failed
/// refresh end work the current token can still do: it has up to
/// `REFRESH_SLACK_SECS` left. A run keeps going and the next call tries again. Once
/// the token has really run out, the failure is returned, and within
/// [`REFRESH_RETRY_AFTER`] the same answer comes back without asking: every request an
/// open window makes would otherwise be another refresh. A request the server
/// answers with 401 goes through [`force_refresh_after_401_blocking`] instead,
/// which never falls back to the rejected token.
fn refresh_or_keep(
    pair: &TokenPair,
    refresh: impl FnOnce() -> Result<TokenPair, TokenError>,
) -> Result<TokenPair, TokenError> {
    let usable = still_usable(pair);
    let mut last_failure = LAST_REFRESH_FAILURE.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((_, dead)) = last_failure.filter(|(when, _)| when.elapsed() < REFRESH_RETRY_AFTER) {
        return if usable {
            Ok(pair.clone())
        } else if dead {
            Err(TokenError::AuthExpired)
        } else {
            Err(TokenError::Network("waiting before refreshing again".to_string()))
        };
    }
    match refresh() {
        Ok(new_pair) => {
            *last_failure = None;
            Ok(new_pair)
        }
        Err(e) => {
            *last_failure = Some((std::time::Instant::now(), matches!(e, TokenError::AuthExpired)));
            if !usable {
                return Err(e);
            }
            log::warn!(
                target: "cyberneurova::oauth",
                "keeping the current access token (valid until {}) after a failed refresh", pair.expires_at
            );
            Ok(pair.clone())
        }
    }
}

/// Returns `true` if the access token is within the refresh slack of expiry.
fn is_token_expiring(tokens: &TokenPair) -> bool {
    let slack = chrono::Duration::seconds(config::REFRESH_SLACK_SECS);
    tokens.expires_at - Utc::now() <= slack
}

/// Process-global lock that serializes token refresh.
///
/// The chat shell refreshes several stores (chats, usage, projects) in
/// parallel on launch. Without coordination they'd each call
/// [`token_client::refresh`] with the *same* refresh token simultaneously.
/// Because the server **rotates** refresh tokens on every use (and may revoke
/// the entire token family if a rotated-away token is reused — a standard
/// reuse-detection defense), concurrent refreshes can invalidate a perfectly
/// valid session and force a spurious logout. Holding this lock around the
/// refresh + re-reading the keyring after acquiring it collapses the stampede
/// to a single network refresh; the other callers reuse its rotated result.
static REFRESH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// In-memory cache of the active session's (user_id, tokens).
///
/// The hot path [`get_fresh_access_token_blocking`] runs on EVERY authenticated
/// request (every chat message, model-list fetch, usage/analytics poll, …) and
/// used to read the OS keyring twice each time (`load_active_user_id` +
/// `load_tokens`). On Linux a locked login keyring pops the "Authentication
/// required" unlock dialog on every one of those reads — the reported "prompted
/// for the keyring every time" — and macOS/Windows pay a Keychain/Credential
/// Manager round-trip per request too. Caching the tokens in process means the
/// keyring is consulted ONCE per session (plus whenever a refresh writes a new
/// pair), not per request. Populated on login, on the first cold read, and on
/// every refresh; cleared on logout. Holding the token in memory is no weaker than
/// during a request — the keyring stays the only at-rest store.
static AUTH_CACHE: std::sync::RwLock<Option<(String, TokenPair)>> =
    std::sync::RwLock::new(None);

fn auth_cache_get() -> Option<(String, TokenPair)> {
    AUTH_CACHE.read().ok().and_then(|g| g.clone())
}
/// The account this process is signed in as right now (restored or signed in,
/// not yet signed out), if any.
pub(crate) fn live_user_id() -> Option<String> {
    AUTH_CACHE.read().ok().and_then(|g| g.as_ref().map(|(u, _)| u.clone()))
}
/// The access token this process already holds, if it still works: no keyring and no
/// network. For the last thing said before the machine sleeps or the app exits, where
/// [`get_fresh_access_token_blocking`] would be wrong. A refresh rotates the token, and
/// one cut off there loses the reply; the old token then comes back long after the
/// server's 60 s reuse grace, and that ends the session.
pub fn cached_access_token() -> Option<String> {
    let (_, pair) = auth_cache_get()?;
    still_usable(&pair).then(|| pair.access.as_str().to_string())
}
/// Update the cache after tokens are obtained/rotated/saved.
pub(crate) fn auth_cache_put(user_id: &str, pair: &TokenPair) {
    if let Ok(mut g) = AUTH_CACHE.write() {
        *g = Some((user_id.to_string(), pair.clone()));
    }
}
/// Drop the cache on logout so a later request can't reuse a signed-out token.
pub(crate) fn auth_cache_clear() {
    if let Ok(mut g) = AUTH_CACHE.write() {
        *g = None;
    }
    // And never save a signed-out session back.
    *UNSAVED.lock().unwrap_or_else(|p| p.into_inner()) = None;
}

/// A rotated pair the keyring didn't take yet. The server has already revoked the
/// old refresh token, so a lost save means the NEXT launch starts with a dead one
/// and the session "expires" (Mac users, 2026-11: a Keychain busy on its access
/// prompt refused the write, and only a warning was logged).
static UNSAVED: std::sync::Mutex<Option<(String, TokenPair)>> = std::sync::Mutex::new(None);
const UNSAVED_RETRY: std::time::Duration = std::time::Duration::from_secs(30);

/// Save a rotated pair; if the keyring won't take it now, keep it and try again
/// every [`UNSAVED_RETRY`] until it does, a newer pair replaces it, or the user
/// signs out.
fn persist_rotated(user_id: &str, pair: &TokenPair) {
    match save_tokens(user_id, pair) {
        Ok(()) => {
            *UNSAVED.lock().unwrap_or_else(|p| p.into_inner()) = None;
        }
        Err(e) => {
            log::warn!(target: "cyberneurova::oauth", "failed to persist rotated tokens ({e:?}); will retry");
            *UNSAVED.lock().unwrap_or_else(|p| p.into_inner()) = Some((user_id.to_string(), pair.clone()));
            start_unsaved_retry();
        }
    }
}

fn start_unsaved_retry() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let _ = std::thread::Builder::new().name("token-save-retry".into()).spawn(|| loop {
            std::thread::sleep(UNSAVED_RETRY);
            retry_unsaved();
        });
    });
}

/// Save a rotated pair the keyring refused earlier, now (the host calls this on
/// quit). True when nothing is left unsaved.
pub fn save_pending_tokens() -> bool {
    retry_unsaved()
}

/// One retry of a pending save. True when nothing is left to save.
fn retry_unsaved() -> bool {
    let Some((uid, pair)) = UNSAVED.lock().unwrap_or_else(|p| p.into_inner()).clone() else { return true };
    match save_tokens(&uid, &pair) {
        Ok(()) => {
            let mut g = UNSAVED.lock().unwrap_or_else(|p| p.into_inner());
            // Clear only if a newer pair didn't arrive while we saved.
            if g.as_ref().is_some_and(|(u, p)| u == &uid && p.refresh.as_str() == pair.refresh.as_str()) {
                *g = None;
            }
            log::info!(target: "cyberneurova::oauth", "saved the rotated tokens on a retry");
            true
        }
        Err(_) => false,
    }
}

/// Outcome of trying to obtain a usable access token.
#[derive(Debug)]
pub enum TokenError {
    /// No active user, no stored tokens, or the refresh token was rejected
    /// with `invalid_grant`. Terminal — the caller should treat this as
    /// "session expired" and surface the sign-in flow.
    AuthExpired,
    /// A transient failure (network blip, keyring read error). Retryable.
    Network(String),
}

/// Returns `(user_id, access_token)` for the active user, transparently
/// refreshing the stored pair if it is within the expiry slack.
///
/// **Single-flight + keyring-coordinated.** Concurrent callers serialize on
/// [`REFRESH_LOCK`]; after acquiring it each caller re-reads the keyring, so
/// if a peer already refreshed while we waited we reuse its freshly-rotated
/// token instead of stampeding the server with a now-stale refresh token.
///
/// **Blocking** — uses `reqwest::blocking` via [`token_client::refresh`]; call
/// it from `tokio::task::spawn_blocking`.
pub fn get_fresh_access_token_blocking() -> Result<(String, String), TokenError> {
    // Fastest path: a cached, still-fresh token — NO keyring read at all. This is
    // what stops the login-keyring unlock dialog from reappearing on every request
    // (see AUTH_CACHE). The keyring is only touched on a cold cache or a refresh.
    if let Some((uid, pair)) = auth_cache_get() {
        if !is_token_expiring(&pair) {
            return Ok((uid, pair.access.as_str().to_string()));
        }
        if let Some(done) = refresh_from_cache() {
            return done;
        }
    }

    let user_id = load_active_user_id()
        .map_err(|e| TokenError::Network(format!("keyring active user: {e:?}")))?
        .ok_or(TokenError::AuthExpired)?;
    let pair = load_tokens(&user_id)
        .map_err(|e| TokenError::Network(format!("keyring load: {e:?}")))?
        .ok_or(TokenError::AuthExpired)?;

    // Fast path: token still fresh — no lock, no network. Cache it so the next
    // request skips the keyring entirely.
    if !is_token_expiring(&pair) {
        auth_cache_put(&user_id, &pair);
        return Ok((user_id, pair.access.as_str().to_string()));
    }

    // Slow path: serialize so parallel store refreshes don't each fire a
    // refresh with the same (rotating) refresh token.
    let _guard = REFRESH_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());

    // Re-read: a peer may have refreshed while we waited on the lock.
    let pair = load_tokens(&user_id)
        .map_err(|e| TokenError::Network(format!("keyring load: {e:?}")))?
        .ok_or(TokenError::AuthExpired)?;
    if !is_token_expiring(&pair) {
        auth_cache_put(&user_id, &pair);
        return Ok((user_id, pair.access.as_str().to_string()));
    }

    // We're the one who refreshes.
    let new_pair = refresh_or_keep(&pair, || refresh_or_adopt(&user_id, &pair))?;
    auth_cache_put(&user_id, &new_pair);
    Ok((user_id, new_pair.access.as_str().to_string()))
}

/// Refresh from the CACHED pair: it holds the newest refresh token this process
/// has. Re-reading the keyring here (as this used to) turned any drift between
/// the two into a sign-out: a rotated pair whose save was refused (locked Linux
/// keyring, prompt dismissed) left the keyring with a token the server had
/// already revoked, so the next refresh, an hour later, got `invalid_grant`.
/// The keyring is still read when the server says our token is spent (another
/// copy of the app may have rotated it; see [`refresh_or_adopt`]). `None` when
/// the cache emptied while we waited (signed out) — the caller takes the cold
/// path.
fn refresh_from_cache() -> Option<Result<(String, String), TokenError>> {
    // A peer is already refreshing, and with no reply that takes a minute. A caller
    // with a token that still works goes ahead instead of waiting for it.
    let _guard = match REFRESH_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(poison)) => poison.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => {
            if let Some((uid, pair)) = auth_cache_get().filter(|(_, pair)| still_usable(pair)) {
                return Some(Ok((uid, pair.access.as_str().to_string())));
            }
            REFRESH_LOCK.lock().unwrap_or_else(|poison| poison.into_inner())
        }
    };
    // A peer thread may have refreshed while we waited on the lock.
    let (uid, pair) = auth_cache_get()?;
    if !is_token_expiring(&pair) {
        return Some(Ok((uid, pair.access.as_str().to_string())));
    }
    Some(refresh_or_keep(&pair, || refresh_or_adopt(&uid, &pair)).map(|new_pair| {
        auth_cache_put(&uid, &new_pair);
        (uid, new_pair.access.as_str().to_string())
    }))
}

fn refresh_or_adopt(user_id: &str, pair: &TokenPair) -> Result<TokenPair, TokenError> {
    match refresh_logged(pair.refresh.as_str()) {
        Ok(new_pair) => {
            // The cache keeps the new pair either way; on Linux a refused save
            // still lands in the private file (see storage::set_secret).
            persist_rotated(user_id, &new_pair);
            Ok(new_pair)
        }
        Err(e) if e.is_invalid_grant() => match load_tokens(user_id) {
            Ok(Some(fresh)) if fresh.refresh.as_str() != pair.refresh.as_str() => {
                log::info!(target: "cyberneurova::oauth", "refresh lost a rotation race; adopting the rotated tokens");
                Ok(fresh)
            }
            // The keyring can't be read right now (locked): we can't tell a race
            // from a dead session, so retry later rather than sign out.
            Err(e) => Err(TokenError::Network(format!("keyring load after invalid_grant: {e:?}"))),
            _ => Err(TokenError::AuthExpired),
        },
        Err(e) => Err(classify_refresh_err(e)),
    }
}

/// Force a refresh after a request got a 401, coordinated through
/// [`REFRESH_LOCK`]. If a peer already rotated the token since `stale_access`
/// was issued, returns the fresh token without hitting the network.
///
/// **Blocking** — call from `tokio::task::spawn_blocking`.
pub fn force_refresh_after_401_blocking(
    user_id: &str,
    stale_access: &str,
) -> Result<String, TokenError> {
    let _guard = REFRESH_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    // The cached pair is the newest this process has; the keyring only on a cold cache.
    let pair = match auth_cache_get() {
        Some((uid, pair)) if uid == user_id => pair,
        _ => load_tokens(user_id)
            .map_err(|e| TokenError::Network(format!("keyring load: {e:?}")))?
            .ok_or(TokenError::AuthExpired)?,
    };
    // A peer already rotated the token since our request was built — reuse it.
    if pair.access.as_str() != stale_access {
        auth_cache_put(user_id, &pair);
        return Ok(pair.access.as_str().to_string());
    }
    let new_pair = refresh_or_adopt(user_id, &pair)?;
    auth_cache_put(user_id, &new_pair);
    Ok(new_pair.access.as_str().to_string())
}

/// Map an `OAuthError` from a refresh attempt to a [`TokenError`]: a dead
/// refresh token (`invalid_grant`) is terminal (→ `AuthExpired`); anything
/// else is treated as transient.
fn classify_refresh_err(err: OAuthError) -> TokenError {
    if err.is_invalid_grant() {
        TokenError::AuthExpired
    } else {
        TokenError::Network(format!("refresh: {err:?}"))
    }
}

// `cn_core` exposes `UserInfo` (the `/userinfo` response) directly; the Tauri
// host and frontend consume it as-is. There is no UI-framework user type to
// bridge to.

/// Sign out: revoke both tokens server-side and delete from keyring.
///
/// Per OAUTH.md, revocation does NOT cascade — we revoke access AND refresh
/// explicitly. Errors revoking are logged but not returned, so the keyring
/// always gets cleaned up (you don't want the local state to be inconsistent
/// because the server happened to be down at logout time).
pub fn logout(user_id: &str, tokens: &TokenPair) -> Result<(), OAuthError> {
    bump_auth_generation();
    auth_cache_clear();
    // Only clear the pointer if it still names THIS user (a newer sign-in wins).
    if load_active_user_id().ok().flatten().as_deref() == Some(user_id) {
        let _ = clear_active_user_id();
    }
    let res = delete_tokens(user_id);
    // Revoke in the background: best-effort, and never blocks the UI. Quitting right
    // after waits for it, bounded (`wait_for_revocations`): the refresh token first,
    // since it's the one that would stay good for 30 days.
    let (access, refresh) = (tokens.access.as_str().to_string(), tokens.refresh.as_str().to_string());
    let pending = RevokePending::begin();
    std::thread::spawn(move || {
        let _pending = pending;
        if let Err(e) = token_client::revoke(&refresh) {
            log::warn!(target: "cyberneurova::oauth", "failed to revoke refresh token: {e}");
        }
        if let Err(e) = token_client::revoke(&access) {
            log::warn!(target: "cyberneurova::oauth", "failed to revoke access token: {e}");
        }
    });
    res
}

static REVOKES_IN_FLIGHT: (std::sync::Mutex<usize>, std::sync::Condvar) =
    (std::sync::Mutex::new(0), std::sync::Condvar::new());

/// One sign-out's revocation under way. Counted down on drop, so a panic on the
/// thread can't leave quitting waiting out its whole limit.
struct RevokePending;

impl RevokePending {
    fn begin() -> Self {
        *REVOKES_IN_FLIGHT.0.lock().unwrap_or_else(|p| p.into_inner()) += 1;
        RevokePending
    }
}

impl Drop for RevokePending {
    fn drop(&mut self) {
        let mut n = REVOKES_IN_FLIGHT.0.lock().unwrap_or_else(|p| p.into_inner());
        *n = n.saturating_sub(1);
        REVOKES_IN_FLIGHT.1.notify_all();
    }
}

/// Wait up to `limit` for sign-outs still telling the server. The app calls this on
/// the way out: signing out and quitting at once used to kill the thread mid-request
/// and leave the refresh token alive for 30 days. `true`: nothing left in flight.
pub fn wait_for_revocations(limit: std::time::Duration) -> bool {
    let guard = REVOKES_IN_FLIGHT.0.lock().unwrap_or_else(|p| p.into_inner());
    let (guard, _) = REVOKES_IN_FLIGHT
        .1
        .wait_timeout_while(guard, limit, |n| *n > 0)
        .unwrap_or_else(|p| p.into_inner());
    *guard == 0
}

#[cfg(test)]
mod revoke_wait_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// The one test touching the counter, so nothing else can move it mid-test.
    #[test]
    fn quitting_waits_for_a_revocation_but_only_so_long() {
        assert!(wait_for_revocations(Duration::ZERO), "nothing in flight");

        let stuck = RevokePending::begin();
        let at = Instant::now();
        assert!(!wait_for_revocations(Duration::from_millis(60)), "gives up");
        assert!(at.elapsed() < Duration::from_secs(5));

        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            drop(stuck);
        });
        assert!(wait_for_revocations(Duration::from_secs(10)), "wakes as soon as it's done");
        thread.join().unwrap();
    }
}

/// Bumped on every sign-in and sign-out. Long-lived loops (the Bot Chat stream,
/// the scheduler, presence) capture it when they start and stop as soon as it
/// changes, so nothing keeps running for the PREVIOUS account.
static AUTH_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn auth_generation() -> u64 {
    AUTH_GENERATION.load(std::sync::atomic::Ordering::SeqCst)
}

pub fn bump_auth_generation() -> u64 {
    AUTH_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
}

/// Minimal RFC 3986 percent-encoder for query string values. Avoids the full
/// `url::form_urlencoded` API surface for a single-purpose helper.
fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_encode_unreserved_passthrough() {
        assert_eq!(url_encode("abcXYZ123-_.~"), "abcXYZ123-_.~");
    }

    #[test]
    fn url_encode_special_chars() {
        assert_eq!(url_encode("hello world"), "hello%20world");
        assert_eq!(url_encode("a:b/c"), "a%3Ab%2Fc");
        assert_eq!(url_encode("foo bar+baz"), "foo%20bar%2Bbaz");
    }

    #[test]
    fn build_authorize_url_has_all_params() {
        let url = build_authorize_url("CHALLENGE", "STATE", "http://127.0.0.1:1234/callback");
        assert!(url.starts_with("https://cyberneurova.ai/oauth/authorize?"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains(&format!("client_id={}", config::client_id())));
        assert!(url.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A1234%2Fcallback"));
        assert!(url.contains("code_challenge=CHALLENGE"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("state=STATE"));
        // Scope must include the core surfaces. The full list lives
        // in `config::SCOPES`; we check a representative subset.
        assert!(url.contains("scope=profile%20email"));
        assert!(url.contains("read%3Achats"));
        assert!(url.contains("chat%3Acompletions"));
        assert!(url.contains("read%3Ausage"));
        assert!(url.contains("read%3Aprojects"));
    }

    #[test]
    fn refresh_if_expiring_keeps_token_when_fresh() {
        let tokens = TokenPair {
            access: AccessToken::new("cnat_test"),
            refresh: RefreshToken::new("cnrt_test"),
            expires_at: Utc::now() + chrono::Duration::hours(1),
            scopes: vec![],
        };
        // Fresh token (1h left, slack is 5min) → returns clone unchanged.
        let result = refresh_if_expiring(&tokens).expect("should not call network");
        assert_eq!(result.access.as_str(), "cnat_test");
        assert_eq!(result.refresh.as_str(), "cnrt_test");
    }

    fn pair_expiring_in(access: &str, secs: i64) -> TokenPair {
        TokenPair {
            access: AccessToken::new(access),
            refresh: RefreshToken::new("cnrt_test"),
            expires_at: Utc::now() + chrono::Duration::seconds(secs),
            scopes: vec![],
        }
    }

    #[test]
    fn a_failed_refresh_keeps_a_token_that_still_works_until_it_runs_out() {
        *LAST_REFRESH_FAILURE.lock().unwrap() = None;
        let usable = pair_expiring_in("cnat_usable", 240);

        // The refresh fails: the run keeps going on the token it has.
        let kept = refresh_or_keep(&usable, || Err(TokenError::AuthExpired)).expect("token still works");
        assert_eq!(kept.access.as_str(), "cnat_usable");

        // Right after a failure, the server isn't asked again.
        let kept = refresh_or_keep(&usable, || panic!("asked again too soon")).expect("token still works");
        assert_eq!(kept.access.as_str(), "cnat_usable");

        // A token that has run out reports the failure, and doesn't ask again right away.
        *LAST_REFRESH_FAILURE.lock().unwrap() = None;
        let spent = pair_expiring_in("cnat_spent", 5);
        assert!(matches!(
            refresh_or_keep(&spent, || Err(TokenError::AuthExpired)),
            Err(TokenError::AuthExpired)
        ));
        assert!(matches!(
            refresh_or_keep(&spent, || panic!("asked again too soon")),
            Err(TokenError::AuthExpired)
        ));
        *LAST_REFRESH_FAILURE.lock().unwrap() = None;
        assert!(matches!(
            refresh_or_keep(&spent, || Err(TokenError::Network("down".into()))),
            Err(TokenError::Network(_))
        ));
        assert!(matches!(
            refresh_or_keep(&spent, || panic!("asked again too soon")),
            Err(TokenError::Network(_))
        ));
        *LAST_REFRESH_FAILURE.lock().unwrap() = None;

        // A refresh that works replaces the token and clears the wait.
        let fresh = refresh_or_keep(&spent, || Ok(pair_expiring_in("cnat_new", 3600))).expect("refreshed");
        assert_eq!(fresh.access.as_str(), "cnat_new");
        assert!(LAST_REFRESH_FAILURE.lock().unwrap().is_none());
    }

    /// Neither of these reaches the network: a real call would fail on the bogus token
    /// with a different error, or take seconds.
    #[test]
    fn a_refused_token_is_not_sent_twice() {
        remember_refused_token("cnrt_dead_for_this_test");
        let e = refresh_logged("cnrt_dead_for_this_test").unwrap_err();
        assert!(e.is_invalid_grant(), "{e}");
        assert!(!is_refused_token("cnrt_a_newer_one"), "a new token gets its own chance");
    }

    #[test]
    fn a_rate_limit_is_a_wait_and_not_a_sign_out() {
        assert_eq!(retry_after_secs(Some("120")), 120);
        assert_eq!(retry_after_secs(None), DEFAULT_RATE_LIMIT_WAIT_SECS);
        assert_eq!(retry_after_secs(Some("Wed, 21 Oct 2026 07:28:00 GMT")), DEFAULT_RATE_LIMIT_WAIT_SECS);
        assert_eq!(retry_after_secs(Some("999999")), MAX_RATE_LIMIT_WAIT_SECS);
        let limited = OAuthError::http_status(429, "waiting".into());
        assert!(limited.is_transient());
        assert!(!limited.is_invalid_grant());
    }

    #[test]
    fn only_a_missing_reply_is_retried_with_the_same_token() {
        let garbled = serde_json::from_str::<TokenPair>("<html>").unwrap_err();
        assert!(got_no_reply(&OAuthError::Json(garbled)));
        assert!(got_no_reply(&OAuthError::Timeout));
        let refused = OAuthError::Server { error: "invalid_grant".into(), error_description: String::new() };
        assert!(!got_no_reply(&refused));
        assert!(!got_no_reply(&OAuthError::http_status(503, "busy".into())));
    }
}
