//! Signing in with a CyberNeurova account (OAuth 2.0 authorization code with
//! PKCE, against `chat.cyberneurova.ai`).
//!
//! - **Web (server):** a confidential, first-party client (`[signin]
//!   client_id`, its secret from `CN_SIGNIN_SECRET`), redirect
//!   `https://<app>/auth/callback`. A signed-in browser holds an HttpOnly,
//!   Secure, SameSite=Lax session cookie; the server keeps the tokens.
//! - **Local app:** a public client with PKCE and a loopback redirect
//!   (`http://127.0.0.1:<port>/callback`), the way the desktop app signs in. The
//!   local app stays single-user; signing in links it to the account (to save
//!   keys to it, and later to run on the account's plan).
//! - **API callers** may send the account's own `cnat_…` access token as a
//!   Bearer token: it is checked with `/userinfo` (cached for a few minutes).
//!
//! Refresh tokens are kept sealed under the master key (`CN_KEYS_KEY`), only the
//! newest one, and a long job calls `/userinfo` first (a refresh doesn't check
//! whether the account is banned). Nothing here is on until a client id is set.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// The session cookie's name.
pub const COOKIE: &str = "cns_session";
/// How long a session cookie lives (the refresh token's own life).
const SESSION_SECS: u64 = 30 * 24 * 3600;
/// How long a started sign-in may take.
const PENDING_SECS: u64 = 15 * 60;
/// How long a checked `cnat_` token is trusted without asking again.
const USERINFO_CACHE_SECS: u64 = 5 * 60;

/// Sign-in settings (`[signin]` in config; the secret only from the environment).
#[derive(Clone)]
pub struct SignInConfig {
    /// `https://chat.cyberneurova.ai`.
    pub base: String,
    pub client_id: String,
    /// Confidential web clients only. Never in a config file.
    pub client_secret: Option<String>,
    /// Where the account server sends the browser back. For the local app it
    /// is made from the port it listens on.
    pub redirect: String,
    pub scopes: String,
    /// The cloud app a signed-in local app saves keys to.
    pub cloud: String,
}

impl std::fmt::Debug for SignInConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignInConfig")
            .field("base", &self.base)
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret.as_ref().map(|_| "<set>"))
            .field("redirect", &self.redirect)
            .finish()
    }
}

/// Who signed in, as `/userinfo` says.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Account {
    /// CN Security's user id for the account (its `sub`, as a UUID).
    pub user: Uuid,
    pub sub: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub picture: Option<String>,
    /// `free` | `starter` | `premium` | `pro` | `pro_max`.
    #[serde(default)]
    pub tier: Option<String>,
}

/// A signed-in browser (or the local app).
#[derive(Clone, Serialize, Deserialize)]
struct Session {
    account: Account,
    access: String,
    refresh: Option<String>,
    access_until: u64,
    created: u64,
}

struct Pending {
    verifier: String,
    next: String,
    at: u64,
}

pub struct SignIn {
    cfg: SignInConfig,
    http: reqwest::Client,
    pending: Mutex<HashMap<String, Pending>>,
    /// Keyed by the SHA-256 of the cookie value: the raw value is never kept.
    sessions: Mutex<HashMap<String, Session>>,
    checked: Mutex<HashMap<String, (Account, u64)>>,
    /// Where sessions are kept, encrypted, so a restart signs no one out.
    store: Mutex<Option<(std::path::PathBuf, std::sync::Arc<crate::accounts::Vault>)>>,
}

const SESSIONS_AAD: &str = "cn-signin-sessions-v1";

fn now() -> u64 {
    crate::projects::now()
}

fn random_b64(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    let _ = SystemRandom::new().fill(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn hash(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// The PKCE S256 challenge for a verifier.
pub fn challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// CN Security's user id for an account's `sub`: the UUID itself when it is
/// one, else a stable UUID made from it.
pub fn user_of(sub: &str) -> Uuid {
    Uuid::parse_str(sub).unwrap_or_else(|_| {
        let d = Sha256::digest(format!("cyberneurova-sub:{sub}").as_bytes());
        let mut b = [0u8; 16];
        b.copy_from_slice(&d[..16]);
        uuid::Builder::from_random_bytes(b).into_uuid()
    })
}

/// A path within this app to go back to after signing in (never another site).
fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(n) if n.starts_with('/') && !n.starts_with("//") && !n.contains('\\') => n.to_string(),
        _ => "/".to_string(),
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

impl SignIn {
    pub fn new(cfg: SignInConfig) -> Self {
        let http = reqwest::Client::builder()
            .user_agent(cn_core::api::user_agent())
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30))
            // The token exchange must never follow a redirect with the code or secret.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        Self { cfg, http, pending: Mutex::new(HashMap::new()), sessions: Mutex::new(HashMap::new()), checked: Mutex::new(HashMap::new()), store: Mutex::new(None) }
    }

    pub fn persist(&self, path: std::path::PathBuf, vault: std::sync::Arc<crate::accounts::Vault>) {
        if let Ok(bytes) = std::fs::read(&path) {
            match vault.open_blob(SESSIONS_AAD, &bytes).and_then(|p| serde_json::from_slice::<HashMap<String, Session>>(&p).map_err(|e| e.to_string())) {
                Ok(saved) => {
                    let at = now();
                    if let Ok(mut g) = self.sessions.lock() {
                        for (k, s) in saved {
                            if at.saturating_sub(s.created) < SESSION_SECS {
                                g.entry(k).or_insert(s);
                            }
                        }
                        log::info!("[signin] {} saved session(s) restored", g.len());
                    }
                }
                Err(e) => log::warn!("[signin] saved sessions not restored: {e}"),
            }
        }
        if let Ok(mut s) = self.store.lock() {
            *s = Some((path, vault));
        }
    }

    /// Write the sessions out (best effort; a failure only costs a sign-in after a restart).
    fn save(&self) {
        let Some((path, vault)) = self.store.lock().ok().and_then(|s| s.clone()) else { return };
        let Ok(data) = self.sessions.lock().map(|g| serde_json::to_vec(&*g)) else { return };
        let Ok(data) = data else { return };
        match vault.seal_blob(SESSIONS_AAD, &data) {
            Ok(sealed) => {
                let tmp = path.with_extension("tmp");
                if crate::accounts::write_private(&tmp, &sealed).is_ok() {
                    let _ = std::fs::rename(&tmp, &path);
                }
            }
            Err(e) => log::warn!("[signin] sessions not saved: {e}"),
        }
    }

    pub fn config(&self) -> &SignInConfig {
        &self.cfg
    }

    /// Start signing in: where to send the browser.
    pub fn start(&self, next: Option<&str>) -> String {
        let state = random_b64(24);
        let verifier = random_b64(48);
        let url = format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
            self.cfg.base,
            urlencode(&self.cfg.client_id),
            urlencode(&self.cfg.redirect),
            urlencode(&self.cfg.scopes),
            urlencode(&state),
            challenge(&verifier),
        );
        if let Ok(mut g) = self.pending.lock() {
            let t = now();
            g.retain(|_, p| t.saturating_sub(p.at) < PENDING_SECS);
            g.insert(state, Pending { verifier, next: safe_next(next), at: t });
        }
        url
    }

    fn form(&self, mut fields: Vec<(&str, String)>) -> reqwest::RequestBuilder {
        let url = format!("{}/api/oauth/token", self.cfg.base);
        let mut req = self.http.post(url);
        match &self.cfg.client_secret {
            // A confidential client authenticates with HTTP Basic (not also in the body).
            Some(secret) => req = req.basic_auth(&self.cfg.client_id, Some(secret)),
            None => fields.push(("client_id", self.cfg.client_id.clone())),
        }
        req.form(&fields)
    }

    async fn tokens(&self, req: reqwest::RequestBuilder) -> Result<TokenResponse, String> {
        let resp = req.send().await.map_err(|e| format!("couldn't reach the sign-in server: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            let reason = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("error_description").or_else(|| v.get("error")).and_then(|e| e.as_str()).map(str::to_string))
                .unwrap_or_else(|| format!("HTTP {status}"));
            return Err(format!("the sign-in server refused: {reason}"));
        }
        resp.json().await.map_err(|e| format!("the sign-in server's answer couldn't be read: {e}"))
    }

    /// Who an access token belongs to.
    pub async fn userinfo(&self, access: &str) -> Result<Account, String> {
        let resp = self
            .http
            .get(format!("{}/api/oauth/userinfo", self.cfg.base))
            .bearer_auth(access)
            .send()
            .await
            .map_err(|e| format!("couldn't reach the sign-in server: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("the account check failed (HTTP {})", resp.status()));
        }
        let v: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
        let sub = v.get("sub").and_then(|s| s.as_str()).filter(|s| !s.is_empty()).ok_or("the account has no id")?.to_string();
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
        Ok(Account { user: user_of(&sub), sub, name: s("name"), email: s("email"), picture: s("picture"), tier: s("tier").or_else(|| s("subscription_tier")) })
    }

    /// Finish signing in: exchange the code, learn the account, and open a
    /// session. Returns the cookie value and where to go next.
    pub async fn finish(&self, code: &str, state: &str) -> Result<(String, String, Account), String> {
        let pending = self
            .pending
            .lock()
            .ok()
            .and_then(|mut g| g.remove(state))
            .filter(|p| now().saturating_sub(p.at) < PENDING_SECS)
            .ok_or("this sign-in link has expired or was already used: sign in again")?;
        let t = self
            .tokens(self.form(vec![
                ("grant_type", "authorization_code".into()),
                ("code", code.into()),
                ("redirect_uri", self.cfg.redirect.clone()),
                ("code_verifier", pending.verifier),
            ]))
            .await?;
        let account = self.userinfo(&t.access_token).await?;
        let cookie = random_b64(32);
        let at = now();
        let session = Session {
            account: account.clone(),
            access: t.access_token,
            refresh: t.refresh_token,
            access_until: at + t.expires_in.unwrap_or(3600).saturating_sub(60),
            created: at,
        };
        if let Ok(mut g) = self.sessions.lock() {
            g.retain(|_, s| at.saturating_sub(s.created) < SESSION_SECS);
            g.insert(hash(&cookie), session);
        }
        self.save();
        crate::diag::record(
            crate::diag::Record::new(crate::diag::Level::Info, "signin", "signed_in").user(Some(account.user.to_string())),
        );
        Ok((cookie, pending.next, account))
    }

    /// The account of a session cookie.
    pub fn account(&self, cookie: &str) -> Option<Account> {
        let g = self.sessions.lock().ok()?;
        let s = g.get(&hash(cookie))?;
        (now().saturating_sub(s.created) < SESSION_SECS).then(|| s.account.clone())
    }

    /// A fresh access token for a session, refreshing it when it is about to
    /// expire. Keeps only the newest refresh token.
    pub async fn access(&self, cookie: &str) -> Result<String, String> {
        self.access_by_key(&hash(cookie)).await
    }

    async fn access_by_key(&self, key: &str) -> Result<String, String> {
        let key = key.to_string();
        let s = self.sessions.lock().ok().and_then(|g| g.get(&key).cloned()).ok_or("not signed in")?;
        if now() < s.access_until {
            return Ok(s.access);
        }
        let refresh = s.refresh.clone().ok_or("the session can't be renewed: sign in again")?;
        let t = self.tokens(self.form(vec![("grant_type", "refresh_token".into()), ("refresh_token", refresh)])).await?;
        if let Ok(mut g) = self.sessions.lock() {
            if let Some(cur) = g.get_mut(&key) {
                cur.access = t.access_token.clone();
                cur.access_until = now() + t.expires_in.unwrap_or(3600).saturating_sub(60);
                if t.refresh_token.is_some() {
                    cur.refresh = t.refresh_token;
                }
            }
        }
        self.save();
        Ok(t.access_token)
    }

    /// The local app: a fresh access token for its newest signed-in session
    /// (one person uses it), for the phone relay.
    pub async fn local_access(&self) -> Result<String, String> {
        let key = self
            .sessions
            .lock()
            .ok()
            .and_then(|g| g.iter().max_by_key(|(_, s)| s.created).map(|(k, _)| k.clone()))
            .ok_or("not signed in")?;
        self.access_by_key(&key).await
    }

    /// A signed-in session for tests: its cookie value.
    #[cfg(test)]
    pub(crate) fn test_session(&self, access: &str, account: Account) -> String {
        let cookie = random_b64(32);
        let at = now();
        let s = Session { account, access: access.into(), refresh: None, access_until: at + 3600, created: at };
        self.sessions.lock().unwrap().insert(hash(&cookie), s);
        cookie
    }

    /// The account of the newest sign-in (the Lite app and the CLI).
    pub fn newest_account(&self) -> Option<Account> {
        let g = self.sessions.lock().ok()?;
        g.values().filter(|s| now().saturating_sub(s.created) < SESSION_SECS).max_by_key(|s| s.created).map(|s| s.account.clone())
    }

    /// Forget every sign-in here and revoke their refresh tokens (the CLI's
    /// `logout`). How many there were.
    pub async fn sign_out_all(&self) -> usize {
        let all: Vec<Session> = self.sessions.lock().map(|mut g| g.drain().map(|(_, s)| s).collect()).unwrap_or_default();
        self.save();
        for refresh in all.iter().filter_map(|s| s.refresh.clone()) {
            self.revoke(refresh).await;
        }
        all.len()
    }

    async fn revoke(&self, refresh: String) {
        let url = format!("{}/api/oauth/revoke", self.cfg.base);
        let mut fields = vec![("token", refresh)];
        let mut req = self.http.post(url);
        match &self.cfg.client_secret {
            Some(secret) => req = req.basic_auth(&self.cfg.client_id, Some(secret)),
            None => fields.push(("client_id", self.cfg.client_id.clone())),
        }
        let _ = req.form(&fields).send().await;
    }

    /// Whether anyone is signed in (the local app).
    pub fn signed_in(&self) -> bool {
        self.sessions.lock().map(|g| !g.is_empty()).unwrap_or(false)
    }

    /// Sign out: forget the session and revoke its refresh token.
    pub async fn sign_out(&self, cookie: &str) {
        let s = self.sessions.lock().ok().and_then(|mut g| g.remove(&hash(cookie)));
        self.save();
        if let Some(refresh) = s.and_then(|s| s.refresh) {
            self.revoke(refresh).await;
        }
    }

    /// The account behind a `cnat_` access token, checked with `/userinfo` and
    /// trusted for a few minutes.
    pub async fn bearer(&self, token: &str) -> Option<Account> {
        let key = hash(token);
        let t = now();
        if let Some((a, at)) = self.checked.lock().ok().and_then(|g| g.get(&key).cloned()) {
            if t.saturating_sub(at) < USERINFO_CACHE_SECS {
                return Some(a);
            }
        }
        let a = self.userinfo(token).await.ok()?;
        if let Ok(mut g) = self.checked.lock() {
            g.retain(|_, (_, at)| t.saturating_sub(*at) < USERINFO_CACHE_SECS);
            g.insert(key, (a.clone(), t));
        }
        Some(a)
    }
}

/// The session cookie, as a `Set-Cookie` value. `Secure` except on the local
/// app (plain http on 127.0.0.1); HttpOnly and SameSite=Lax always.
pub fn set_cookie(value: &str, secure: bool) -> String {
    format!(
        "{COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_SECS}{}",
        if secure { "; Secure" } else { "" }
    )
}

pub fn clear_cookie(secure: bool) -> String {
    format!("{COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}", if secure { "; Secure" } else { "" })
}

/// The session cookie's value in a request.
pub fn cookie_of(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.to_string())
        .filter(|v| !v.is_empty())
}

/// A `cnat_` access token sent as `Authorization: Bearer …`.
pub fn bearer_of(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(|t| t.trim().to_string())
        .filter(|t| t.starts_with("cnat_"))
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

// ── handlers ─────────────────────────────────────────────────────────────────

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;

use crate::App;

#[derive(Deserialize)]
pub struct LoginQuery {
    next: Option<String>,
}

/// GET /auth/login: off to the account server.
pub async fn login(State(app): State<App>, Query(q): Query<LoginQuery>) -> Response {
    match app.signin.as_deref() {
        Some(s) => Redirect::to(&s.start(q.next.as_deref())).into_response(),
        None => (StatusCode::NOT_FOUND, "Sign-in isn't set up on this server.").into_response(),
    }
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

fn page(title: &str, text: &str) -> Response {
    axum::response::Html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>CN Security</title><style>:root{{color-scheme:light dark}}body{{margin:0;font:16px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;text-align:center}}</style></head><body><main><h1>{title}</h1><p>{text}</p></main></body></html>"
    ))
    .into_response()
}

/// GET /auth/callback (and /callback for the local app's loopback redirect).
pub async fn callback(State(app): State<App>, headers: HeaderMap, Query(q): Query<CallbackQuery>) -> Response {
    // The person's browser, while the app is a window of its own.
    let outside = app.local && !crate::local_key::presented(&headers);
    let Some(s) = app.signin.as_deref() else {
        return (StatusCode::NOT_FOUND, "Sign-in isn't set up on this server.").into_response();
    };
    if let Some(e) = q.error {
        let e: String = e.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(60).collect();
        if outside {
            return page("Sign-in was not finished", "Close this tab, go back to CN Security and try again.");
        }
        return Redirect::to(&format!("/#/signin-failed/{e}")).into_response();
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return (StatusCode::BAD_REQUEST, "The sign-in answer is missing its code.").into_response();
    };
    match s.finish(&code, &state).await {
        Ok(_) if outside => page("You are signed in", "Close this tab and go back to CN Security."),
        Ok((cookie, next, _)) => {
            let mut r = Redirect::to(&next).into_response();
            if let Ok(v) = HeaderValue::from_str(&set_cookie(&cookie, !app.local)) {
                r.headers_mut().insert(axum::http::header::SET_COOKIE, v);
            }
            r
        }
        Err(e) => {
            log::warn!("[signin] {e}");
            crate::diag::record(crate::diag::Record::new(crate::diag::Level::Warn, "signin", "failed").msg(e.clone()));
            (StatusCode::BAD_REQUEST, format!("Sign-in failed: {e}")).into_response()
        }
    }
}

/// POST /auth/logout.
pub async fn logout(State(app): State<App>, headers: HeaderMap) -> Response {
    match app.signin.as_deref() {
        // One person's app: whichever browser they signed in with.
        Some(s) if app.local => {
            s.sign_out_all().await;
        }
        Some(s) => {
            if let Some(c) = cookie_of(&headers) {
                s.sign_out(&c).await;
            }
        }
        None => {}
    }
    let mut r = StatusCode::NO_CONTENT.into_response();
    if let Ok(v) = HeaderValue::from_str(&clear_cookie(!app.local)) {
        r.headers_mut().insert(axum::http::header::SET_COOKIE, v);
    }
    r
}

/// GET /v1/me: whether sign-in is on, and who is signed in.
pub async fn me(State(app): State<App>, headers: HeaderMap) -> Json<serde_json::Value> {
    let account = match (app.signin.as_deref(), cookie_of(&headers)) {
        (Some(s), Some(c)) => s.account(&c),
        _ => None,
    };
    // An app (the Lite app, an API caller) signs in with its `cnat_` token instead.
    let account = match (account, app.signin.as_deref(), bearer_of(&headers)) {
        (None, Some(s), Some(t)) if !app.local => s.bearer(&t).await,
        // The local app's one person, signed in through their own browser.
        (None, Some(s), _) if app.local => s.newest_account(),
        (a, _, _) => a,
    };
    Json(serde_json::json!({
        "signin_enabled": app.signin.is_some(),
        "local": app.local,
        "account": account,
        // Whether people add their own model keys here (off: the server sets all models).
        "own_keys": app.cfg.own_model_keys,
    }))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn pkce_and_ids() {
        // RFC 7636 appendix B.
        assert_eq!(challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let u = Uuid::new_v4();
        assert_eq!(user_of(&u.to_string()), u);
        assert_eq!(user_of("12345"), user_of("12345"), "stable");
        assert_ne!(user_of("12345"), user_of("12346"));
        assert_eq!(safe_next(Some("/#/projects")), "/#/projects");
        assert_eq!(safe_next(Some("//evil.example")), "/");
        assert_eq!(safe_next(Some("https://evil.example")), "/");
        assert_eq!(safe_next(None), "/");
    }

    #[test]
    fn cookies() {
        let c = set_cookie("abc", true);
        assert!(c.contains("HttpOnly") && c.contains("SameSite=Lax") && c.contains("Secure"));
        assert!(!set_cookie("abc", false).contains("Secure"));
        let mut h = HeaderMap::new();
        h.insert(axum::http::header::COOKIE, HeaderValue::from_static("a=1; cns_session=xyz; b=2"));
        assert_eq!(cookie_of(&h).as_deref(), Some("xyz"));
    }

    /// A fake account server: authorize isn't needed (the test plays the
    /// browser); token, userinfo and revoke answer like chat.cyberneurova.ai.
    pub(crate) async fn fake_server() -> (String, std::sync::Arc<Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                log.lock().unwrap().push(req.clone());
                let first = req.lines().next().unwrap_or("").to_string();
                let body = if first.starts_with("POST /api/oauth/token") {
                    if req.contains("grant_type=refresh_token") {
                        r#"{"access_token":"cnat_second","refresh_token":"r2","expires_in":3600,"token_type":"Bearer"}"#
                    } else if req.contains("code=good") && req.contains("code_verifier=") {
                        r#"{"access_token":"cnat_first","refresh_token":"r1","expires_in":0,"token_type":"Bearer"}"#
                    } else {
                        ""
                    }
                } else if first.starts_with("GET /api/oauth/userinfo") {
                    r#"{"sub":"7d9f8b2e-1111-4222-8333-944455556666","name":"Ada","email":"ada@example.test","tier":"pro"}"#
                } else {
                    "{}"
                };
                let (code, body) = if body.is_empty() { (400, r#"{"error":"invalid_grant"}"#) } else { (200, body) };
                let resp = format!("HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (url, seen)
    }

    #[tokio::test]
    async fn the_whole_flow_against_a_fake_account_server() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (base, seen) = fake_server().await;
        let s = SignIn::new(SignInConfig {
            base: base.clone(),
            client_id: "cyberneurova_cnsecurity_web".into(),
            client_secret: Some("shh-secret".into()),
            redirect: "https://cnsecurity.cyberneurova.ai/auth/callback".into(),
            scopes: "profile email subscription".into(),
            cloud: "https://cnsecurity.cyberneurova.ai".into(),
        });
        let url = s.start(Some("/#/programs"));
        assert!(url.starts_with(&format!("{base}/oauth/authorize?response_type=code&client_id=cyberneurova_cnsecurity_web")));
        assert!(url.contains("code_challenge_method=S256") && url.contains("scope=profile%20email%20subscription"));
        let state = url.split("state=").nth(1).unwrap().split('&').next().unwrap().to_string();

        // A wrong state is refused; the right one signs in once.
        assert!(s.finish("good", "not-the-state").await.is_err());
        let (cookie, next, account) = s.finish("good", &state).await.unwrap();
        assert_eq!(next, "/#/programs");
        assert_eq!(account.name.as_deref(), Some("Ada"));
        assert_eq!(account.user.to_string(), "7d9f8b2e-1111-4222-8333-944455556666");
        assert!(s.finish("good", &state).await.is_err(), "a sign-in link works once");
        assert_eq!(s.account(&cookie).unwrap().tier.as_deref(), Some("pro"));

        // The client secret went as Basic auth, never in the body.
        let token_req = seen.lock().unwrap().iter().find(|r| r.starts_with("POST /api/oauth/token")).cloned().unwrap();
        assert!(token_req.to_ascii_lowercase().contains("authorization: basic "));
        assert!(!token_req.contains("shh-secret") && !token_req.contains("client_secret"));

        // The first access token was issued already expired: it's renewed.
        assert_eq!(s.access(&cookie).await.unwrap(), "cnat_second");
        assert_eq!(s.access(&cookie).await.unwrap(), "cnat_second", "fresh now: no second refresh");

        // A cnat_ Bearer token is checked with /userinfo, then cached.
        let before = seen.lock().unwrap().len();
        assert!(s.bearer("cnat_api").await.is_some());
        assert!(s.bearer("cnat_api").await.is_some());
        let userinfo_calls = seen.lock().unwrap()[before..].iter().filter(|r| r.starts_with("GET /api/oauth/userinfo")).count();
        assert_eq!(userinfo_calls, 1);

        s.sign_out(&cookie).await;
        assert!(s.account(&cookie).is_none());
        assert!(seen.lock().unwrap().iter().any(|r| r.starts_with("POST /api/oauth/revoke") && r.contains("token=r2")));
    }
}
