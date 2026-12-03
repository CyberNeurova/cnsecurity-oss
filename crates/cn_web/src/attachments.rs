//! Files a person attaches to a conversation: an API spec, a scope letter, a
//! screenshot. They are the person's own files, so they go in the project's
//! `attachments/` folder (not the run output), where the agent reads them with
//! FileRead; an image comes back to it as a picture.

use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use futures_util::StreamExt;
use serde::Deserialize;
use tokio::io::AsyncWriteExt;

use crate::project_api::{project, Fail};
use crate::{err, App};

/// The folder in a project attachments go to.
pub(crate) const DIR: &str = "attachments";
/// One attachment at most this big.
const MAX_BYTES: u64 = 25 << 20;

#[derive(Deserialize)]
pub struct AttachQuery {
    file: String,
}

/// A file name safe to keep: its last part, plain characters only, no leading
/// dot (nothing hidden), at most 100 characters, the extension kept.
fn clean_name(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    let mut out: String = base
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') { c } else { '_' })
        .collect();
    out = out.trim_start_matches(['.', ' ']).trim_end().to_string();
    if out.chars().count() > 100 {
        let (stem, ext) = match out.rsplit_once('.') {
            Some((s, e)) if e.len() <= 10 => (s.to_string(), format!(".{e}")),
            _ => (out.clone(), String::new()),
        };
        out = stem.chars().take(100 - ext.len()).collect::<String>() + &ext;
    }
    if out.is_empty() || out.chars().all(|c| c == '.') { "attachment".into() } else { out }
}

/// `name`, or `name (2).ext`… when that's taken: an attachment never replaces a file.
fn free_path(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if first.symlink_metadata().is_err() {
        return first;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, format!(".{e}")),
        _ => (name, String::new()),
    };
    (2..)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| p.symlink_metadata().is_err())
        .expect("a free name")
}

fn is_image(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [".png", ".jpg", ".jpeg", ".gif", ".webp"].iter().any(|e| lower.ends_with(e))
}

/// `POST /v1/projects/:name/attachments?file=` — the body is the file.
pub async fn upload(
    State(app): State<App>,
    UrlPath(name): UrlPath<String>,
    Query(q): Query<AttachQuery>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<serde_json::Value>, Fail> {
    let (_, dir) = project(&app, &headers, None, &name).await?;
    let folder = dir.join(DIR);
    // A symlink here could send the write anywhere: only a real folder.
    if folder.symlink_metadata().is_ok_and(|m| !m.is_dir()) {
        return Err(err(StatusCode::CONFLICT, "the project's attachments folder isn't a folder"));
    }
    tokio::fs::create_dir_all(&folder).await.map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let path = free_path(&folder, &clean_name(&q.file));
    let tmp = folder.join(format!(".upload-{}", uuid::Uuid::new_v4().simple()));
    let mut file = tokio::fs::File::create(&tmp).await.map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut stream = body.into_data_stream();
    let mut size = 0u64;
    let failed = |tmp: &Path, e: Fail| {
        let _ = std::fs::remove_file(tmp);
        e
    };
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| failed(&tmp, err(StatusCode::BAD_REQUEST, "the upload was cut off")))?;
        size += chunk.len() as u64;
        if size > MAX_BYTES {
            return Err(failed(&tmp, err(StatusCode::PAYLOAD_TOO_LARGE, format!("an attachment can be at most {} MB", MAX_BYTES >> 20))));
        }
        file.write_all(&chunk).await.map_err(|e| failed(&tmp, err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())))?;
    }
    file.flush().await.map_err(|e| failed(&tmp, err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())))?;
    drop(file);
    if size == 0 {
        return Err(failed(&tmp, err(StatusCode::BAD_REQUEST, "the file is empty")));
    }
    tokio::fs::rename(&tmp, &path).await.map_err(|e| failed(&tmp, err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())))?;
    let stored = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    Ok(Json(serde_json::json!({
        "path": format!("{DIR}/{stored}"),
        "name": stored,
        "size": size,
        "image": is_image(&stored),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_kept_plain_and_never_hidden_or_outside() {
        assert_eq!(clean_name("openapi.yaml"), "openapi.yaml");
        assert_eq!(clean_name("../../etc/passwd"), "passwd");
        assert_eq!(clean_name("C:\\Users\\me\\scope letter.pdf"), "scope letter.pdf");
        assert_eq!(clean_name(".env"), "env");
        assert_eq!(clean_name("..."), "attachment");
        assert_eq!(clean_name("shot<1>?.png"), "shot_1__.png");
        let long = format!("{}.png", "a".repeat(300));
        let c = clean_name(&long);
        assert!(c.ends_with(".png") && c.chars().count() == 100, "{c}");
    }

    #[test]
    fn an_attachment_never_replaces_a_file() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(free_path(d.path(), "a.png"), d.path().join("a.png"));
        std::fs::write(d.path().join("a.png"), "x").unwrap();
        std::fs::write(d.path().join("a (2).png"), "x").unwrap();
        assert_eq!(free_path(d.path(), "a.png"), d.path().join("a (3).png"));
        assert!(is_image("Shot.JPG") && !is_image("spec.yaml"));
    }
}
