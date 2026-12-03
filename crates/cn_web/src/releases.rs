//! CN Security's own update manifests and installers, served from this host
//! (`cnsecurity.cyberneurova.ai`):
//!
//!   GET `/updates/{platform}/{channel}.json`  the signed manifest the app checks
//!   GET `/downloads/{file}`                   an installer or archive
//!   GET `/downloads`                          the page to download by hand
//!
//! Public, no sign-in: the app checks for updates before anyone signs in. The
//! files are whatever the release step put in `<state dir>/releases/`
//! (`updates/<platform>/<channel>.json`, `downloads/<file>`); nothing here writes.
//!
//! Why here and not CyberNeurova Desktop's `cyberneurova.ai/updates`: both
//! products carry the same update key, so one manifest path for both could
//! offer either product the other's installer. Each product has its own host,
//! and its own signature prefix (`cn_core::identity::AppIdentity`).

use std::path::{Path as FsPath, PathBuf};

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};

use crate::App;

fn releases_dir(app: &App) -> PathBuf {
    app.cfg.state_dir.join("releases")
}

/// A platform or channel name: `windows-x64`, `mac-arm64`, `stable`.
fn plain_name(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A file name in the downloads folder: no folders, no hidden files.
fn file_name(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The "no release yet" answer the app reads as "you're up to date"
/// (`cn_core::api::updates::UpdateError::NoManifest`).
fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        axum::Json(serde_json::json!({ "error": "not_found", "message": "No release has been published for this platform and channel yet." })),
    )
        .into_response()
}

pub async fn manifest(State(app): State<App>, Path((platform, channel)): Path<(String, String)>) -> Response {
    let channel = channel.strip_suffix(".json").unwrap_or(&channel);
    if !plain_name(&platform) || !plain_name(channel) {
        return not_found();
    }
    let path = releases_dir(&app).join("updates").join(&platform).join(format!("{channel}.json"));
    match tokio::fs::read(&path).await {
        Ok(body) => (
            [(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "public, max-age=60")],
            body,
        )
            .into_response(),
        Err(_) => not_found(),
    }
}

pub async fn download(State(app): State<App>, Path(file): Path<String>) -> Response {
    if !file_name(&file) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = releases_dir(&app).join("downloads").join(&file);
    let Ok(f) = tokio::fs::File::open(&path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let len = f.metadata().await.map(|m| m.len()).ok();
    let stream = futures::stream::unfold(f, |mut f| async move {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 64 * 1024];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<_, std::io::Error>(axum::body::Bytes::from(buf)), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    });
    let mut r = Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{file}\""));
    if let Some(len) = len {
        r = r.header(header::CONTENT_LENGTH, len);
    }
    r.body(Body::from_stream(stream)).unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// The files there are, newest first, for the page.
fn listed(dir: &FsPath) -> Vec<(String, u64)> {
    let mut files: Vec<(String, u64, std::time::SystemTime)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let meta = e.metadata().ok().filter(|m| m.is_file())?;
            file_name(&name).then(|| (name, meta.len(), meta.modified().unwrap_or(std::time::UNIX_EPOCH)))
        })
        .collect();
    files.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
    files.into_iter().map(|(n, s, _)| (n, s)).collect()
}

pub async fn downloads_page(State(app): State<App>) -> Html<String> {
    let files = listed(&releases_dir(&app).join("downloads"));
    let rows = if files.is_empty() {
        "<p>No downloads yet.</p>".to_string()
    } else {
        let items: String = files
            .iter()
            .map(|(n, s)| format!("<li><a href=\"/downloads/{n}\">{n}</a> <span>{:.1} MB</span></li>", *s as f64 / 1_048_576.0))
            .collect();
        format!("<ul>{items}</ul>")
    };
    Html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>CN Security downloads</title><style>body{{font:15px system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 16px;\
         color:#111;background:#fff}}@media(prefers-color-scheme:dark){{body{{color:#eee;background:#111}}a{{color:#8ab4ff}}}}\
         li{{margin:8px 0}}span{{opacity:.6;margin-left:8px}}</style></head><body><h1>CN Security downloads</h1>\
         <p>Each file has a <code>.sha256</code> next to it.</p>{rows}</body></html>"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_names_reach_the_disk() {
        assert!(plain_name("windows-x64") && plain_name("stable") && plain_name("mac-arm64"));
        for bad in ["", "..", "../x", "a/b", "Stable", "a\\b", "x.json"] {
            assert!(!plain_name(bad), "{bad:?}");
        }
        assert!(file_name("cnsecurity-windows-x86_64.zip") && file_name("cnsecurity-linux-x86_64.tar.gz.sha256"));
        for bad in ["", ".env", "..", "a/b", "a\\b", "x..y", "a b", "%2e%2e"] {
            assert!(!file_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_page_lists_only_downloadable_files() {
        let dir = std::env::temp_dir().join(format!("cnsec-rel-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("cnsecurity-linux-x86_64.tar.gz"), b"x").unwrap();
        std::fs::write(dir.join(".hidden"), b"x").unwrap();
        let names: Vec<String> = listed(&dir).into_iter().map(|(n, _)| n).collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(names, vec!["cnsecurity-linux-x86_64.tar.gz".to_string()]);
    }
}
