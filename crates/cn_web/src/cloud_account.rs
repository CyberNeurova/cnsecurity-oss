//! The CN Security account signed in on this computer, for the CLI's
//! `login`, `logout`, `whoami` and `--cloud` (and the Lite app, which builds
//! on it). It signs in with the public desktop client (PKCE, loopback
//! redirect; no secret) and keeps the tokens sealed in the app's home folder.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::Query;
use serde::Deserialize;

use crate::signin::{SignIn, SignInConfig};

/// The desktop sign-in client (public, PKCE, loopback redirect).
pub const DESKTOP_CLIENT: &str = cn_security::OAUTH_CLIENT_ID;

/// What `cnsecurity lite` runs with.
#[derive(Debug, Clone)]
pub struct LiteConfig {
    /// A loopback address and port.
    pub bind: std::net::SocketAddr,
    /// The CN Security server: `https://cnsecurity.cyberneurova.ai`.
    pub cloud: String,
    /// The sign-in server: `https://chat.cyberneurova.ai`.
    pub signin_base: String,
    pub client_id: String,
}

impl LiteConfig {
    /// The defaults, with `CN_LITE_CLOUD`, `CN_SIGNIN_BASE` and
    /// `CN_LITE_CLIENT_ID` over them.
    pub fn from_env(bind: std::net::SocketAddr) -> Self {
        let env = |k: &str| std::env::var(k).ok().map(|v| v.trim().trim_end_matches('/').to_string()).filter(|v| !v.is_empty());
        Self {
            bind,
            cloud: env("CN_LITE_CLOUD").unwrap_or_else(|| "https://cnsecurity.cyberneurova.ai".into()),
            signin_base: env("CN_SIGNIN_BASE").unwrap_or_else(|| "https://chat.cyberneurova.ai".into()),
            client_id: env("CN_LITE_CLIENT_ID").unwrap_or_else(|| DESKTOP_CLIENT.into()),
        }
    }

    /// Tokens only ever travel over https (or to this computer, for tests).
    pub(crate) fn check(&self) -> Result<(), String> {
        if !self.bind.ip().is_loopback() {
            return Err(format!("the Lite app listens on this computer only (got {})", self.bind));
        }
        for (what, url) in [("server", &self.cloud), ("sign-in server", &self.signin_base)] {
            let local = url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost");
            if !url.starts_with("https://") && !local {
                return Err(format!("the {what}'s address must be https (got {url})"));
            }
        }
        Ok(())
    }
}

/// The desktop client, sending the browser back to `port` on this computer.
pub(crate) fn signin_for(cfg: &LiteConfig, port: u16) -> SignIn {
    SignIn::new(SignInConfig {
        base: cfg.signin_base.clone(),
        client_id: cfg.client_id.clone(),
        // A public client never holds a secret.
        client_secret: None,
        redirect: format!("http://127.0.0.1:{port}/callback"),
        scopes: "profile email subscription".into(),
        cloud: cfg.cloud.clone(),
    })
}

/// Signed in once, signed in after a restart, in the Lite app and the CLI
/// alike: the tokens are sealed under the key in the app's home folder, as the
/// local app's saved logins are.
pub(crate) fn keep_signed_in(signin: &SignIn) {
    // Tests never touch the person's real sign-in.
    if cfg!(test) {
        return;
    }
    let (dir, key_dir) = crate::config::accounts_dirs(true, &std::env::temp_dir());
    match crate::accounts::Vault::open(dir, true, key_dir.as_deref()) {
        Ok(Some((v, _))) => {
            let at = key_dir.unwrap_or_else(std::env::temp_dir).join("lite-signin.sealed");
            signin.persist(at, Arc::new(v));
        }
        Ok(None) => log::warn!("[lite] no key for saved sign-ins: you'll sign in again after a restart"),
        Err(e) => log::warn!("[lite] saved sign-ins off: {e}"),
    }
}

// ── the terminal (the CLI's `login`, `logout`, `whoami` and `--cloud`) ──────

pub use crate::signin::Account;

/// The terminal's settings: it is never served, so the port is only a name.
pub fn terminal_config() -> LiteConfig {
    LiteConfig::from_env(std::net::SocketAddr::from(([127, 0, 0, 1], 7700)))
}

/// The account signed in on this computer (the newest sign-in), if any.
pub fn account(cfg: &LiteConfig) -> Option<Account> {
    let s = signin_for(cfg, cfg.bind.port());
    keep_signed_in(&s);
    s.newest_account()
}

/// A fresh access token for the account signed in on this computer, renewed
/// when it is about to expire. Never print it.
pub async fn access_token(cfg: &LiteConfig) -> Result<String, String> {
    cfg.check()?;
    let s = signin_for(cfg, cfg.bind.port());
    keep_signed_in(&s);
    s.local_access().await.map_err(|_| "not signed in: run `cnsecurity login` first".to_string())
}

/// Sign in from the terminal: `open` shows the person the sign-in page, and
/// the browser comes back to a one-time page on this computer.
pub async fn login(cfg: &LiteConfig, open: impl FnOnce(&str)) -> Result<Account, String> {
    cfg.check()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let signin = Arc::new(signin_for(cfg, port));
    keep_signed_in(&signin);
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Account, String>>(1);
    let s = signin.clone();
    let app = axum::Router::new()
        .route(
            "/callback",
            axum::routing::get(move |Query(q): Query<CallbackQuery>| {
                let (s, tx) = (s.clone(), tx.clone());
                async move {
                    let r = match (q.error, q.code, q.state) {
                        (Some(e), _, _) => Err(format!("the sign-in was refused ({})", e.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(60).collect::<String>())),
                        (None, Some(code), Some(state)) => s.finish(&code, &state).await.map(|(_, _, a)| a),
                        _ => Err("the sign-in answer is missing its code".into()),
                    };
                    let page = match &r {
                        Ok(_) => "Signed in to CN Security. You can close this tab and go back to the terminal.".to_string(),
                        Err(e) => format!("Sign-in failed: {e}"),
                    };
                    let _ = tx.send(r).await;
                    page
                }
            }),
        )
        .layer(axum::middleware::from_fn(crate::local_only));
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    open(&signin.start(None));
    let got = tokio::time::timeout(Duration::from_secs(15 * 60), async { let mut rx = rx; rx.recv().await }).await;
    server.abort();
    match got {
        Ok(Some(r)) => r,
        Ok(None) => Err("the sign-in stopped".into()),
        Err(_) => Err("the sign-in took too long: run `cnsecurity login` again".into()),
    }
}

/// Sign out on this computer (the CLI and the Lite app), revoking the tokens.
pub async fn logout(cfg: &LiteConfig) -> usize {
    let s = signin_for(cfg, cfg.bind.port());
    keep_signed_in(&s);
    s.sign_out_all().await
}

#[derive(Deserialize)]
pub(crate) struct CallbackQuery {
    pub(crate) code: Option<String>,
    pub(crate) state: Option<String>,
    pub(crate) error: Option<String>,
}

