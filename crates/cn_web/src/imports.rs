//! Bring code into a new project: clone a public git repository over https, or
//! unpack an uploaded zip. Each import is built in a hidden staging folder and
//! moved into place only once it is complete and inside the limits, so a
//! failed import leaves nothing behind.

use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use futures_util::StreamExt;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

use crate::project_api::projects_root;
use crate::{err, projects, require_user, App, ErrorResp};

type Fail = (StatusCode, Json<ErrorResp>);

/// Unpacked size of one import, git history included.
pub const MAX_BYTES: u64 = 1 << 30;
pub const MAX_FILES: usize = 200_000;
/// Size of an uploaded zip.
pub const MAX_ZIP_BYTES: u64 = 512 << 20;
const CLONE_TIMEOUT: Duration = Duration::from_secs(600);
const SIZE_CHECK_EVERY: Duration = Duration::from_secs(3);

/// Imports are disk- and network-heavy; a few at a time per server.
fn slots() -> &'static Semaphore {
    static SLOTS: OnceLock<Semaphore> = OnceLock::new();
    SLOTS.get_or_init(|| Semaphore::new(2))
}

fn bad(msg: impl Into<String>) -> Fail {
    err(StatusCode::BAD_REQUEST, msg)
}

/// A staging folder under the projects root. Hidden (leading dot), so it never
/// lists as a project; removed when dropped.
struct Staging(PathBuf);

impl Staging {
    fn new(root: &Path) -> Result<Self, Fail> {
        let dir = root.join(format!(".import-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir)
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("could not make room for the import: {e}")))?;
        Ok(Self(dir))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A folder name from a repository or file name: letters, digits, '-', '_', '.'.
fn folder_name(hint: &str) -> String {
    let mapped: String =
        hint.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '-' }).collect();
    let name: String = mapped.trim_matches(|c| c == '-' || c == '.').chars().take(56).collect();
    if name.is_empty() { "import".into() } else { name }
}

fn free_name(root: &Path, base: &str) -> String {
    if root.join(base).symlink_metadata().is_err() {
        return base.into();
    }
    (2..).map(|n| format!("{base}-{n}")).find(|n| root.join(n).symlink_metadata().is_err()).unwrap_or_default()
}

/// The name asked for (which must be new), or one made from `hint`.
fn pick_name(root: &Path, asked: Option<&str>, hint: &str) -> Result<String, Fail> {
    match asked.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => {
            if !projects::valid_name(name) {
                return Err(bad("Use letters, digits, spaces, '-', '_' or '.' for the name, up to 64 characters, not starting with '.'."));
            }
            if root.join(name).symlink_metadata().is_ok() {
                return Err(err(StatusCode::CONFLICT, format!("A project called {name} already exists. Pick another name.")));
            }
            Ok(name.into())
        }
        None => Ok(free_name(root, &folder_name(hint))),
    }
}

/// Bytes and files under `dir`, without following links.
fn tree_size(dir: &Path) -> (u64, usize) {
    let (mut bytes, mut files) = (0u64, 0usize);
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&d) else { continue };
        for entry in read.flatten() {
            let Ok(meta) = entry.path().symlink_metadata() else { continue };
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                bytes += meta.len();
                files += 1;
            }
        }
    }
    (bytes, files)
}

/// Move a finished import into place as project `name`. The app's own folder is
/// dropped from it first: sessions and findings must come from our runs, not
/// from the imported content.
fn finish(content: &Path, root: &Path, name: &str) -> Result<(), Fail> {
    let meta = projects::meta(content);
    if let Ok(m) = meta.symlink_metadata() {
        let _ = if m.is_dir() { std::fs::remove_dir_all(&meta) } else { std::fs::remove_file(&meta) };
    }
    let dest = root.join(name);
    if dest.symlink_metadata().is_ok() {
        return Err(err(StatusCode::CONFLICT, format!("A project called {name} already exists. Pick another name.")));
    }
    std::fs::rename(content, &dest)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("could not move the import into place: {e}")))
}

/// What the new project holds, counted after `finish` dropped anything.
async fn size_of_project(root: &Path, name: &str) -> (u64, usize) {
    let dir = root.join(name);
    tokio::task::spawn_blocking(move || tree_size(&dir)).await.unwrap_or((0, 0))
}

fn imported(name: &str, bytes: u64, files: usize) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "project": { "name": name, "sessions": 0, "updated": projects::now() },
        "files": files,
        "bytes": bytes,
    }))
}

// ---------------------------------------------------------------------------
// git
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct GitUrl {
    url: url::Url,
    port: u16,
    repo: String,
}

fn parse_git_url(raw: &str) -> Result<GitUrl, String> {
    let url = url::Url::parse(raw.trim()).map_err(|_| "That is not a valid URL.".to_string())?;
    if url.scheme() != "https" {
        return Err("Use an https:// address. Other kinds of git address are not accepted.".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Leave sign-in details out of the address. Only public repositories can be cloned.".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("Remove the ?… or #… part of the address.".into());
    }
    if url.host().is_none() {
        return Err("The address needs a host.".into());
    }
    let repo = url
        .path_segments()
        .and_then(|mut s| s.rfind(|p| !p.is_empty()))
        .map(|s| s.trim_end_matches(".git").to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "The address needs the repository's path, like https://host/owner/repo.".to_string())?;
    let port = url.port_or_known_default().unwrap_or(443);
    Ok(GitUrl { url, port, repo })
}

/// A branch or tag name: safe as one argument, never an option.
fn valid_ref(r: &str) -> bool {
    !r.is_empty()
        && r.len() <= 200
        && !r.starts_with('-')
        && !r.contains("..")
        && r.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
}

/// On a shared server, the host must be public. Resolve it once and pin git to
/// that address, so a second lookup can't point it somewhere internal.
async fn pin_public(git: &GitUrl) -> Result<Option<String>, String> {
    let blocked = || "That address points to a private or local network, which this server can't clone from.".to_string();
    match git.url.host() {
        Some(url::Host::Ipv4(ip)) => is_public(IpAddr::V4(ip)).then_some(None).ok_or_else(blocked),
        Some(url::Host::Ipv6(ip)) => is_public(IpAddr::V6(ip)).then_some(None).ok_or_else(blocked),
        Some(url::Host::Domain(host)) => {
            let lookup = tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host((host, git.port)))
                .await
                .map_err(|_| format!("Looking up {host} took too long."))?
                .map_err(|_| format!("Couldn't find the host {host}."))?;
            let addrs: Vec<IpAddr> = lookup.map(|a| a.ip()).collect();
            if addrs.is_empty() {
                return Err(format!("Couldn't find the host {host}."));
            }
            if addrs.iter().any(|ip| !is_public(*ip)) {
                return Err(blocked());
            }
            let ip = match addrs[0] {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            };
            Ok(Some(format!("{host}:{}:{ip}", git.port)))
        }
        None => Err("The address needs a host.".into()),
    }
}

fn is_public(ip: IpAddr) -> bool {
    cn_core::tools::web_fetch::is_public_ip(ip)
}

/// git's last complaint, in words a person can act on.
fn clone_error(stderr: &str) -> String {
    let text = stderr.to_lowercase();
    if text.contains("not found") || text.contains("could not read username") || text.contains("authentication") {
        return "The repository wasn't found, or it is private. Only public repositories can be cloned.".into();
    }
    if text.contains("redirect") {
        return "The server redirected the request. Paste the repository's final address.".into();
    }
    if text.contains("remote branch") && text.contains("not found") {
        return "That branch or tag doesn't exist in the repository.".into();
    }
    let last = stderr.lines().map(str::trim).filter(|l| !l.is_empty()).last().unwrap_or("git stopped without saying why");
    let last: String = last.trim_start_matches("fatal: ").chars().take(300).collect();
    format!("git couldn't clone it: {last}")
}

fn git_command(git: &GitUrl, branch: Option<&str>, pin: Option<&str>, dest: &Path, local: bool) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("git");
    for setting in [
        "protocol.allow=never",
        "protocol.https.allow=always",
        "http.followRedirects=false",
        "core.symlinks=false",
        "core.hooksPath=/dev/null",
        "submodule.recurse=false",
        "advice.detachedHead=false",
    ] {
        cmd.arg("-c").arg(setting);
    }
    if let Some(pin) = pin {
        cmd.arg("-c").arg(format!("http.curloptResolve={pin}"));
    }
    if !local {
        // A shared server's own git settings and saved sign-ins stay out of it.
        cmd.arg("-c").arg("credential.helper=");
        cmd.env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" });
    }
    cmd.args(["clone", "--depth", "1", "--single-branch", "--no-tags", "--quiet"]);
    if let Some(b) = branch {
        cmd.arg("--branch").arg(b);
    }
    cmd.arg("--").arg(git.url.as_str()).arg(dest);
    cmd.env("GIT_TERMINAL_PROMPT", "0").env("GIT_LFS_SKIP_SMUDGE", "1").stdin(Stdio::null()).kill_on_drop(true);
    cmd
}

async fn clone(git: &GitUrl, branch: Option<&str>, pin: Option<&str>, dest: &Path, local: bool) -> Result<(), Fail> {
    let mut cmd = git_command(git, branch, pin, dest, local);
    let pending = cn_core::child_pipes::attach(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            err(StatusCode::SERVICE_UNAVAILABLE, "git isn't installed on this computer, so repositories can't be cloned.")
        } else {
            err(StatusCode::INTERNAL_SERVER_ERROR, format!("could not start git: {e}"))
        }
    })?;
    drop(cmd);
    let (_, stderr) = pending.take(&mut child).await;
    let errors = tokio::spawn(async move {
        let mut text = String::new();
        if let Some(mut s) = stderr {
            let mut buf = Vec::new();
            let _ = (&mut s).take(16 * 1024).read_to_end(&mut buf).await;
            text = String::from_utf8_lossy(&buf).into_owned();
        }
        text
    });

    let deadline = tokio::time::sleep(CLONE_TIMEOUT);
    tokio::pin!(deadline);
    let mut tick = tokio::time::interval(SIZE_CHECK_EVERY);
    let status = loop {
        tokio::select! {
            status = child.wait() => break status,
            _ = &mut deadline => {
                let _ = child.kill().await;
                return Err(err(StatusCode::REQUEST_TIMEOUT, "The clone took longer than 10 minutes and was stopped."));
            }
            _ = tick.tick() => {
                let d = dest.to_path_buf();
                let (bytes, files) = tokio::task::spawn_blocking(move || tree_size(&d)).await.unwrap_or((0, 0));
                if bytes > MAX_BYTES || files > MAX_FILES {
                    let _ = child.kill().await;
                    return Err(too_big());
                }
            }
        }
    };
    let ok = status.map(|s| s.success()).unwrap_or(false);
    if !ok {
        let text = errors.await.unwrap_or_default();
        return Err(bad(clone_error(&text)));
    }
    Ok(())
}

fn too_big() -> Fail {
    err(
        StatusCode::PAYLOAD_TOO_LARGE,
        format!("It's larger than the {} GB or {} files an import can hold.", MAX_BYTES >> 30, MAX_FILES),
    )
}

#[derive(Deserialize)]
pub struct GitReq {
    url: String,
    name: Option<String>,
    branch: Option<String>,
}

/// `POST /v1/imports/git` — clone a public repository into a new project.
pub async fn import_git(
    State(app): State<App>,
    headers: HeaderMap,
    Json(req): Json<GitReq>,
) -> Result<Json<serde_json::Value>, Fail> {
    let user = require_user(&app, &headers, None).await?;
    let git = parse_git_url(&req.url).map_err(bad)?;
    let branch = req.branch.as_deref().map(str::trim).filter(|b| !b.is_empty());
    if branch.is_some_and(|b| !valid_ref(b)) {
        return Err(bad("That branch or tag name isn't valid."));
    }
    let root = projects_root(&app, &user);
    let _ = std::fs::create_dir_all(&root);
    let name = pick_name(&root, req.name.as_deref(), &git.repo)?;
    // The local app clones for its own user, who may use a server on their network.
    let pin = if app.local { None } else { pin_public(&git).await.map_err(bad)? };

    let _slot = slots().acquire().await.map_err(|_| err(StatusCode::SERVICE_UNAVAILABLE, "imports are shut down"))?;
    let staging = Staging::new(&root)?;
    let content = staging.0.join("repo");
    clone(&git, branch, pin.as_deref(), &content, app.local).await?;
    let c = content.clone();
    let (bytes, files) = tokio::task::spawn_blocking(move || tree_size(&c)).await.unwrap_or((0, 0));
    if bytes > MAX_BYTES || files > MAX_FILES {
        return Err(too_big());
    }
    finish(&content, &root, &name)?;
    let (bytes, files) = size_of_project(&root, &name).await;
    log::info!("[cn_web] imported {} into project {name} ({files} files)", git.url);
    Ok(imported(&name, bytes, files))
}

// ---------------------------------------------------------------------------
// zip
// ---------------------------------------------------------------------------

/// Files a zip tool adds that aren't part of the code.
fn is_junk(rel: &Path) -> bool {
    rel.components().next().is_some_and(|c| c.as_os_str() == "__MACOSX")
        || rel.file_name().is_some_and(|n| n == ".DS_Store")
}

/// Unpack `archive` into `out` and return the folder that holds the code: the
/// single top-level folder when everything is inside one (as GitHub's
/// downloads are), else `out`.
fn unpack(archive: &Path, out: &Path) -> Result<(PathBuf, u64, usize), Fail> {
    let file = std::fs::File::open(archive).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut zip = zip::ZipArchive::new(file).map_err(|_| bad("That file isn't a zip archive."))?;
    if zip.len() > MAX_FILES {
        return Err(too_big());
    }
    std::fs::create_dir_all(out).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let (mut bytes, mut files) = (0u64, 0usize);
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|e| match e {
            zip::result::ZipError::UnsupportedArchive(m) if m.contains("assword") => {
                bad("Password-protected zip archives can't be imported.")
            }
            _ => bad("The zip archive is damaged."),
        })?;
        // `enclosed_name` refuses absolute paths and any that climb out with `..`.
        let Some(rel) = entry.enclosed_name() else { continue };
        if rel.as_os_str().is_empty() || is_junk(&rel) {
            continue;
        }
        // Links are skipped: one could point outside the project.
        if entry.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000) {
            continue;
        }
        let path = out.join(&rel);
        let io = |e: std::io::Error| err(StatusCode::INTERNAL_SERVER_ERROR, format!("could not unpack {}: {e}", rel.display()));
        if entry.is_dir() {
            std::fs::create_dir_all(&path).map_err(io)?;
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(io)?;
        }
        let mut f = match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io(e)),
        };
        // Count what is really written: a zip's own size fields can lie.
        let room = MAX_BYTES.saturating_sub(bytes);
        let n = std::io::copy(&mut (&mut entry).take(room + 1), &mut f).map_err(io)?;
        bytes += n;
        files += 1;
        if bytes > MAX_BYTES || files > MAX_FILES {
            return Err(too_big());
        }
    }
    if files == 0 {
        return Err(bad("The zip archive has no files in it."));
    }
    let children: Vec<PathBuf> = std::fs::read_dir(out).map(|r| r.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    let content = match children.as_slice() {
        [only] if only.symlink_metadata().is_ok_and(|m| m.is_dir()) => only.clone(),
        _ => out.to_path_buf(),
    };
    Ok((content, bytes, files))
}

#[derive(Deserialize)]
pub struct ZipQuery {
    name: Option<String>,
    /// The uploaded file's own name, to name the project after.
    file: Option<String>,
}

/// `POST /v1/imports/zip?file=&name=` — the body is the zip itself.
pub async fn import_zip(
    State(app): State<App>,
    Query(q): Query<ZipQuery>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<serde_json::Value>, Fail> {
    let user = require_user(&app, &headers, None).await?;
    let root = projects_root(&app, &user);
    let _ = std::fs::create_dir_all(&root);
    let hint = q.file.as_deref().map(|f| f.trim_end_matches(".zip").trim_end_matches(".ZIP")).unwrap_or("upload");
    let name = pick_name(&root, q.name.as_deref(), hint)?;

    let _slot = slots().acquire().await.map_err(|_| err(StatusCode::SERVICE_UNAVAILABLE, "imports are shut down"))?;
    let staging = Staging::new(&root)?;
    let archive = staging.0.join("upload.zip");
    let mut file = tokio::fs::File::create(&archive)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut stream = body.into_data_stream();
    let mut size = 0u64;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| bad("The upload was cut off."))?;
        size += chunk.len() as u64;
        if size > MAX_ZIP_BYTES {
            return Err(err(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("The zip is larger than {} MB. Clone the repository instead, or upload a smaller part.", MAX_ZIP_BYTES >> 20),
            ));
        }
        file.write_all(&chunk).await.map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    file.flush().await.map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    drop(file);

    let out = staging.0.join("files");
    let (content, _, _) = tokio::task::spawn_blocking(move || unpack(&archive, &out))
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "unpacking stopped unexpectedly"))??;
    finish(&content, &root, &name)?;
    let (bytes, files) = size_of_project(&root, &name).await;
    log::info!("[cn_web] imported a zip into project {name} ({files} files)");
    Ok(imported(&name, bytes, files))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn only_plain_public_https_addresses_are_accepted() {
        let ok = parse_git_url("https://github.com/acme/web-app.git").unwrap();
        assert_eq!(ok.repo, "web-app");
        assert_eq!(ok.port, 443);
        assert_eq!(parse_git_url("https://gitlab.example.com/group/sub/tool/").unwrap().repo, "tool");
        for bad in [
            "http://github.com/a/b",
            "git@github.com:a/b.git",
            "ssh://git@github.com/a/b",
            "file:///etc/passwd",
            "ext::sh -c id",
            "https://user:secret@github.com/a/b",
            "https://token@github.com/a/b",
            "https://github.com/a/b?x=1",
            "https://github.com/",
            "-uhttps://github.com/a/b",
        ] {
            assert!(parse_git_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_branch_name_can_never_be_an_option() {
        for ok in ["main", "release/1.2", "v2.0.1", "feature_x"] {
            assert!(valid_ref(ok), "{ok}");
        }
        for bad in ["", "--upload-pack=x", "-b", "a..b", "a b", "a;b", "$(id)"] {
            assert!(!valid_ref(bad), "{bad}");
        }
    }

    #[test]
    fn the_git_command_keeps_the_address_after_the_options() {
        let git = parse_git_url("https://github.com/acme/app").unwrap();
        let cmd = git_command(&git, Some("main"), Some("github.com:443:140.82.112.3"), Path::new("/tmp/x"), false);
        let args: Vec<String> = cmd.as_std().get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        let dash = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(&args[dash + 1..], ["https://github.com/acme/app", "/tmp/x"]);
        assert!(args.contains(&"protocol.allow=never".to_string()));
        assert!(args.contains(&"http.followRedirects=false".to_string()));
        assert!(args.contains(&"http.curloptResolve=github.com:443:140.82.112.3".to_string()));
        assert!(args.contains(&"credential.helper=".to_string()), "a shared server uses no saved sign-ins");
    }

    #[tokio::test]
    async fn a_server_will_not_clone_from_a_private_address() {
        for raw in ["https://127.0.0.1/a/b", "https://10.0.0.5/a/b", "https://[::1]/a/b", "https://169.254.169.254/a/b", "https://localhost/a/b"] {
            let git = parse_git_url(raw).unwrap();
            assert!(pin_public(&git).await.is_err(), "{raw}");
        }
        let public = parse_git_url("https://93.184.215.14/a/b").unwrap();
        assert_eq!(pin_public(&public).await.unwrap(), None, "an IP address needs no pin");
    }

    #[test]
    fn names_come_from_the_repository_and_never_collide() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(folder_name("web app (copy)"), "web-app--copy");
        assert_eq!(folder_name("..."), "import");
        assert!(projects::valid_name(&folder_name(&"x".repeat(200))));
        std::fs::create_dir(root.path().join("app")).unwrap();
        assert_eq!(pick_name(root.path(), None, "app").unwrap(), "app-2");
        assert_eq!(pick_name(root.path(), Some("app"), "x").unwrap_err().0, StatusCode::CONFLICT);
        assert_eq!(pick_name(root.path(), Some("../up"), "x").unwrap_err().0, StatusCode::BAD_REQUEST);
    }

    fn zip_of(entries: &[(&str, &[u8])]) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut w = zip::ZipWriter::new(file.reopen().unwrap());
        let opts = zip::write::SimpleFileOptions::default();
        for (name, body) in entries {
            if name.ends_with('/') {
                w.add_directory(*name, opts).unwrap();
            } else {
                w.start_file(*name, opts).unwrap();
                w.write_all(body).unwrap();
            }
        }
        w.finish().unwrap();
        file
    }

    #[test]
    fn a_zip_unpacks_inside_its_folder_and_drops_the_wrapper() {
        let dir = tempfile::tempdir().unwrap();
        let zip = zip_of(&[
            ("app-main/", b""),
            ("app-main/src/main.rs", b"fn main() {}"),
            ("app-main/README.md", b"hi"),
            ("__MACOSX/app-main/._README.md", b"junk"),
            ("app-main/.DS_Store", b"junk"),
        ]);
        let (content, bytes, files) = unpack(zip.path(), &dir.path().join("out")).unwrap();
        assert!(content.ends_with("app-main"), "the single top folder holds the code");
        assert_eq!(files, 2);
        assert_eq!(bytes, 14);
        assert!(content.join("src/main.rs").is_file());
        assert!(!content.join(".DS_Store").exists());
    }

    #[test]
    fn a_zip_cannot_write_outside_its_folder() {
        let dir = tempfile::tempdir().unwrap();
        let zip = zip_of(&[("../escape.txt", b"x"), ("/abs.txt", b"x"), ("ok.txt", b"x")]);
        let out = dir.path().join("out");
        let (content, _, files) = unpack(zip.path(), &out).unwrap();
        assert_eq!(files, 1, "the absolute and the climbing paths are dropped");
        assert!(!dir.path().join("escape.txt").exists());
        assert!(content.starts_with(&out));
    }

    #[test]
    fn a_finished_import_loses_any_app_folder_it_carried() {
        let root = tempfile::tempdir().unwrap();
        let content = root.path().join(".import-x/files");
        std::fs::create_dir_all(projects::meta(&content).join("sessions")).unwrap();
        std::fs::write(projects::meta(&content).join("sessions/fake.json"), "{}").unwrap();
        std::fs::write(content.join("main.py"), "print(1)").unwrap();
        finish(&content, root.path(), "demo").unwrap();
        let dest = root.path().join("demo");
        assert!(dest.join("main.py").is_file());
        assert!(!projects::meta(&dest).exists());
        assert_eq!(finish(&content, root.path(), "demo").unwrap_err().0, StatusCode::CONFLICT);
    }
}
