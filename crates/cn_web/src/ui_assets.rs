//! The web UI (`ui/`, built to `ui/dist`), served from this binary. Debug
//! builds read the folder at run time; release builds carry it inside. With no
//! build present the single-file page in `index.html` is served instead.

use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};

#[derive(rust_embed::Embed)]
#[folder = "../../ui/dist"]
#[allow_missing = true]
struct Assets;

/// Screenshots arrive as `data:` images. Workspace images and PDFs are fetched
/// as opaque bytes and shown through `blob:` URLs the page makes itself, with a
/// type it chooses (never HTML). Everything else is this origin's own.
const CSP: &str = "default-src 'self'; img-src 'self' data: blob:; frame-src 'self' blob:; \
                   style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src blob:; base-uri 'none'; \
                   frame-ancestors 'none'";

fn page(body: Vec<u8>) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
            (header::CONTENT_SECURITY_POLICY, CSP),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

pub fn has_build() -> bool {
    Assets::get("index.html").is_some()
}

/// Any path the API does not own: a built file, or the app's page for its own routes.
pub async fn serve(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.starts_with("v1/") || path == "health" {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !path.is_empty() && path != "index.html" {
        if let Some(file) = Assets::get(path) {
            // Vite names built assets by content hash, so they never change.
            let cache = if path.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
            return (
                [
                    (header::CONTENT_TYPE, file.metadata.mimetype().to_string()),
                    (header::CACHE_CONTROL, cache.to_string()),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                ],
                file.data.into_owned(),
            )
                .into_response();
        }
        // A missing file is a 404; any other path is one of the app's own pages.
        if path.rsplit('/').next().is_some_and(|last| last.contains('.')) {
            return StatusCode::NOT_FOUND.into_response();
        }
    }
    match Assets::get("index.html") {
        Some(index) => page(index.data.into_owned()),
        None => page(crate::INDEX_HTML.as_bytes().to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// The UI's own sources keep the page rules: model and target text is
    /// placed as text, and nothing loads from another origin.
    #[test]
    fn the_ui_sources_never_parse_text_as_html_or_load_from_outside() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui");
        let mut files = vec![root.join("index.html")];
        let mut dirs = vec![root.join("src")];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        assert!(files.len() > 5, "ui sources not found at {root:?}");
        for file in files {
            // Images and fonts aren't code.
            let Ok(text) = String::from_utf8(std::fs::read(&file).unwrap()) else { continue };
            for sink in ["dangerouslySetInnerHTML", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function("] {
                assert!(!text.contains(sink), "{file:?} uses {sink}");
            }
            for outside in ["https://cdn", "https://unpkg", "https://fonts.", "@import url("] {
                assert!(!text.contains(outside), "{file:?} loads from outside: {outside}");
            }
            // A saved page is shown only in a frame with every sandbox flag on.
            if text.contains("srcDoc") {
                assert!(text.contains("sandbox=\"\""), "{file:?} shows a page outside an empty sandbox");
            }
        }
    }

    /// Page-made `blob:` URLs may show images, frames (PDFs) and plugin content,
    /// never run as scripts or styles.
    #[test]
    fn blob_urls_never_run_as_script() {
        let directives: Vec<&str> = super::CSP.split(';').map(str::trim).collect();
        assert!(directives.contains(&"default-src 'self'"));
        for d in &directives {
            if d.contains("blob:") {
                assert!(
                    d.starts_with("img-src") || d.starts_with("frame-src") || d.starts_with("object-src"),
                    "blob: allowed in {d}"
                );
            }
            assert!(!d.starts_with("script-src"), "the page needs no script-src beyond default-src: {d}");
        }
    }
}
