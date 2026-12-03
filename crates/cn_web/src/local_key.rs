//! The local app's key. The local app has no login, and a program on this
//! computer that is not the person's browser can still reach its loopback
//! port: above all the sandbox, which reaches the computer through Docker
//! Desktop's `host.docker.internal` and could otherwise approve its own
//! actions, change a project's scope or read saved keys. Headers prove
//! nothing (a program can send any `Host` or `Origin`), so the API takes only
//! a secret the sandbox never sees: it lives in the app's home folder (never
//! mounted into a sandbox) and reaches the browser only through the link
//! `cnsecurity serve` opens, which swaps it for a cookie.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use axum::extract::Request;
use axum::http::{header, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// The header the CLI sends the key in.
pub const HEADER: &str = "x-cn-local-key";
const COOKIE: &str = "cn_local";

/// This computer's key, made on first use and kept (0600) in the app's home
/// folder, so the CLI and every `serve` share it and a bookmarked app keeps
/// working after a restart.
pub fn key() -> &'static str {
    static KEY: OnceLock<String> = OnceLock::new();
    // Tests never touch the person's real app folder.
    KEY.get_or_init(|| if cfg!(test) { fresh() } else { load_or_make(crate::config::app_home().map(|h| h.join("local.key")).as_deref()) })
}

/// The link that opens the app at `base` (`http://127.0.0.1:7700`) and signs
/// this browser in to it.
pub fn open_url(base: &str) -> String {
    format!("{}/?key={}", base.trim_end_matches('/'), key())
}

fn fresh() -> String {
    format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple())
}

fn valid(k: &str) -> bool {
    k.len() >= 32 && k.bytes().all(|b| b.is_ascii_hexdigit())
}

fn load_or_make(path: Option<&Path>) -> String {
    let Some(path) = path else { return fresh() };
    if let Ok(k) = std::fs::read_to_string(path) {
        let k = k.trim().to_string();
        if valid(&k) {
            return k;
        }
    }
    let k = fresh();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = write_private(path, &k) {
        log::warn!("[cn_web] couldn't keep the local app's key at {}: {e}; it lasts until this app stops", path.display());
    }
    k
}

fn write_private(path: &Path, k: &str) -> std::io::Result<()> {
    let tmp: PathBuf = path.with_extension("key.tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    std::io::Write::write_all(&mut opts.open(&tmp)?, k.as_bytes())?;
    std::fs::rename(&tmp, path)
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn cookie(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

/// Whether a request comes from the app's own window (or the CLI).
pub(crate) fn presented(headers: &axum::http::HeaderMap) -> bool {
    headers.get(HEADER).and_then(|v| v.to_str().ok()).or_else(|| cookie(headers)).is_some_and(|k| same(k, key()))
}

fn query_key(query: Option<&str>) -> Option<&str> {
    query?.split('&').find_map(|p| p.strip_prefix("key="))
}

/// A file of the UI (scripts, styles, images): public, and needed to draw the
/// "open it from the link" page.
fn is_asset(path: &str) -> bool {
    path.starts_with("/assets/") || (!path.starts_with("/v1/") && path.rsplit('/').next().is_some_and(|l| l.contains('.')))
}

/// One of the UI's own pages (the app is one page; its routes are in the `#`).
fn is_page(path: &str) -> bool {
    !path.starts_with("/v1/") && !path.starts_with("/auth/") && path != "/callback" && !is_asset(path)
}

const LOCKED: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CN Security</title>
<style>:root{color-scheme:light dark}body{margin:0;font:16px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;padding:16px;box-sizing:border-box}main{max-width:32rem}code{font-family:ui-monospace,monospace;padding:.1em .3em;border-radius:4px;background:rgba(127,127,127,.18)}</style></head>
<body><main><h1>Open CN Security from its link</h1><p>This app only answers the browser that opened it, so nothing else on this computer (such as a test sandbox) can use it.</p><p>Run <code>cnsecurity serve</code> again: it opens the app here, signed in. Or open the link it printed in the terminal.</p></main></body></html>"#;

/// Lets a request through only with this computer's key (the CLI's header or
/// the browser's cookie). The UI's files and `/health` are public. A page
/// opened with `?key=` sets the cookie and comes back without it.
pub async fn require(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let reading = matches!(*req.method(), Method::GET | Method::HEAD);
    // The link's key becomes the cookie, and leaves the address bar (and the
    // history) even when the browser already had the cookie.
    if reading && is_page(&path) && query_key(req.uri().query()).is_some_and(|k| same(k, key())) {
        return (
            StatusCode::SEE_OTHER,
            [
                (header::LOCATION, path),
                (header::SET_COOKIE, format!("{COOKIE}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000", key())),
                (header::CACHE_CONTROL, "no-store".to_string()),
            ],
        )
            .into_response();
    }
    let headers = req.headers();
    let presented = headers.get(HEADER).and_then(|v| v.to_str().ok()).or_else(|| cookie(headers));
    if presented.is_some_and(|k| same(k, key())) {
        return next.run(req).await;
    }
    // The account server sends the person's own browser here, which is not the
    // desktop window. It is useless without the state and code of a sign-in this
    // app started, and answers with a plain page.
    if path == "/health" || (reading && path == "/callback") || (reading && is_asset(&path)) {
        return next.run(req).await;
    }
    if reading && is_page(&path) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8"), (header::CACHE_CONTROL, "no-store")],
            LOCKED,
        )
            .into_response();
    }
    crate::diag::record(
        crate::diag::Record::new(crate::diag::Level::Warn, "server", "refused_key")
            .msg(format!("{} {} without the local app's key", req.method(), path)),
    );
    (
        StatusCode::UNAUTHORIZED,
        axum::Json(serde_json::json!({ "error": "the local app answers only the browser that opened it: run `cnsecurity serve` to open it" })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn app() -> axum::Router {
        axum::Router::new()
            .route("/v1/x", axum::routing::get(|| async { "ok" }).post(|| async { "ok" }))
            .route("/health", axum::routing::get(|| async { "ok" }))
            .fallback(|| async { "page" })
            .layer(axum::middleware::from_fn(require))
    }

    async fn send(req: Request<Body>) -> Response {
        app().oneshot(req).await.unwrap()
    }

    #[tokio::test]
    async fn only_the_key_opens_the_api() {
        let api = |h: Option<(&str, String)>| {
            let mut r = Request::post("/v1/x").header("host", "127.0.0.1:7700");
            if let Some((n, v)) = h {
                r = r.header(n, v);
            }
            r.body(Body::empty()).unwrap()
        };
        assert_eq!(send(api(None)).await.status(), 401, "a faked host is not enough");
        assert_eq!(send(api(Some((HEADER, "0".repeat(64))))).await.status(), 401);
        assert_eq!(send(api(Some((HEADER, key().to_string())))).await.status(), 200, "the CLI");
        assert_eq!(send(api(Some(("cookie", format!("a=b; {COOKIE}={}", key()))))).await.status(), 200, "the browser");
        assert_eq!(send(Request::get("/health").body(Body::empty()).unwrap()).await.status(), 200);
        assert_eq!(send(Request::get("/assets/app.js").body(Body::empty()).unwrap()).await.status(), 200);
    }

    #[tokio::test]
    async fn the_link_swaps_the_key_for_a_cookie() {
        let locked = send(Request::get("/").body(Body::empty()).unwrap()).await;
        assert_eq!(locked.status(), 401);
        let wrong = send(Request::get("/?key=abc").body(Body::empty()).unwrap()).await;
        assert_eq!(wrong.status(), 401);
        let opened = send(Request::get(format!("/?key={}", key())).body(Body::empty()).unwrap()).await;
        assert_eq!(opened.status(), 303);
        assert_eq!(opened.headers()[header::LOCATION], "/");
        let set = opened.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(set.contains("HttpOnly") && set.starts_with(&format!("{COOKIE}={}", key())), "{set}");
        let again = send(Request::get(format!("/?key={}", key())).header("cookie", format!("{COOKIE}={}", key())).body(Body::empty()).unwrap()).await;
        assert_eq!(again.status(), 303, "the key leaves the address bar even with the cookie set");
    }

    #[test]
    fn the_key_is_kept_private_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.key");
        let k = load_or_make(Some(&path));
        assert!(valid(&k));
        assert_eq!(load_or_make(Some(&path)), k);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::write(&path, "short").unwrap();
        assert_ne!(load_or_make(Some(&path)), "short", "a broken key file is replaced");
    }
}
