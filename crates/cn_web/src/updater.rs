//! The local app's updater. It looks for a newer release on this product's own
//! host (`cn_core::api::updates`), says so in the app, and, when the person asks,
//! downloads it, checks its SHA-256 and signature, replaces the files of this
//! install and starts the new version in its place. Nothing is ever installed
//! without being asked for.
//!
//!   GET  `/v1/update`          what is known (`enabled: false` on a server)
//!   POST `/v1/update/check`    look now
//!   POST `/v1/update/install`  download, check, install, restart
//!
//! A release is the archive `release.yml` packs: the executable, `config.toml`,
//! `profiles/`, `sandbox/` and the docs. Only what this install already has next
//! to its executable is replaced. `config.local.toml` is never touched, and
//! `config.toml` only when the person hasn't edited it. What was replaced is kept
//! in `<app home>/updates/previous`, and put back if a step fails.
//!
//! The desktop app ([`set_desktop`]) has releases of its own, under its own
//! platform names and signature prefix, so neither program is ever offered the
//! other's file: an installer on Windows, the app bundle on macOS, an AppImage on
//! Linux.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use cn_core::api::updates::{self, UpdateError, UpdateKey, UpdateManifest};
use serde::Serialize;

use crate::{err, App, ErrorResp, ScanStatus};

type Fail = (StatusCode, Json<ErrorResp>);

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The public build must never be handed this build's files, which carry the
/// closed cloud parts, so each has its own channel.
const CHANNEL: &str = if cfg!(feature = "cloud") { "stable" } else { "oss-stable" };
const CHECK_EVERY: Duration = Duration::from_secs(6 * 60 * 60);
const FIRST_CHECK: Duration = Duration::from_secs(15);
/// No release archive is near this; a bigger one is refused.
const MAX_BYTES: u64 = 1024 * 1024 * 1024;
const EXE: &str = if cfg!(windows) { "cnsecurity.exe" } else { "cnsecurity" };
/// The shipped config, to tell whether this install's copy was edited.
const SHIPPED_CONFIG: &str = include_str!("../config.toml");

const RUN_GOING: &str = "A run is going. Update when it ends.";
const UPDATING: &str = "CN Security is updating. Try again when it has restarted.";
const BAD_FILE: &str = "The download didn't pass the safety check, so nothing was installed.";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Debug, Default)]
#[serde(rename_all = "snake_case")]
enum Phase {
    #[default]
    Idle,
    Downloading,
    Installing,
    Restarting,
}

#[derive(Default)]
struct Known {
    newer: Option<UpdateManifest>,
    checked: Option<u64>,
    error: Option<String>,
    phase: Phase,
    got: u64,
    total: u64,
}

fn lock() -> std::sync::MutexGuard<'static, Known> {
    static K: OnceLock<Mutex<Known>> = OnceLock::new();
    K.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner())
}

static DESKTOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// This process is the desktop app, not the CLI. Call before the engine starts.
pub fn set_desktop() {
    DESKTOP.store(true, std::sync::atomic::Ordering::SeqCst);
}

fn desktop() -> bool {
    DESKTOP.load(std::sync::atomic::Ordering::SeqCst)
}

/// What a release's signature must start with: this program's own.
fn signature_prefix() -> String {
    let own = cn_core::identity::identity().update_signature_prefix();
    if desktop() { desktop_prefix(&own) } else { own }
}

fn desktop_prefix(own: &str) -> String {
    format!("{}-desktop-update-v1", own.trim_end_matches("-update-v1"))
}

/// This build's platform in the manifest address.
fn platform() -> Option<&'static str> {
    if desktop() {
        return match (std::env::consts::OS, std::env::consts::ARCH) {
            ("windows", "x86_64") => Some("desktop-windows-x64"),
            ("macos", "aarch64") => Some("desktop-mac-arm64"),
            ("macos", "x86_64") => Some("desktop-mac-x64"),
            ("linux", "x86_64") => Some("desktop-linux-x64"),
            _ => None,
        };
    }
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Some("windows-x64"),
        ("macos", "aarch64") => Some("mac-arm64"),
        ("macos", "x86_64") => Some("mac-x64"),
        ("linux", "x86_64") => Some("linux-x64"),
        _ => None,
    }
}

/// Debug builds only: a test manifest on this computer, and the key it is signed with.
fn test_var(name: &str) -> Option<String> {
    if !cfg!(debug_assertions) {
        return None;
    }
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn update_key() -> UpdateKey {
    test_var("CN_UPDATE_TEST_KEY").map_or_else(updates::embedded_update_key, |k| updates::parse_update_key(&k))
}

fn url_allowed(url: &str) -> bool {
    updates::is_allowed_update_url(url) || (test_var("CN_UPDATE_MANIFEST_URL").is_some() && updates::is_loopback_url(url))
}

/// Looks for a newer release. `Ok(None)`: this is the newest.
pub async fn check() -> Result<Option<UpdateManifest>, String> {
    let platform = platform().ok_or("There are no releases for this kind of computer.")?;
    let found = match test_var("CN_UPDATE_MANIFEST_URL").filter(|u| updates::is_loopback_url(u)) {
        Some(url) => updates::fetch_update_manifest_at(&url).await,
        None => updates::fetch_update_manifest(platform, CHANNEL).await,
    };
    let out = match found {
        Ok(m) if !updates::is_newer(&m.version, VERSION) => Ok(None),
        Ok(m) if !m.platform.is_empty() && m.platform != platform => Err("The update server sent another computer's release.".into()),
        Ok(m) => Ok(Some(m)),
        Err(UpdateError::NoManifest) => Ok(None),
        Err(e) => Err(e.to_string()),
    };
    let mut k = lock();
    k.checked = Some(crate::projects::now());
    match &out {
        Ok(m) => {
            k.newer = m.clone();
            k.error = None;
        }
        Err(e) => k.error = Some(e.clone()),
    }
    out
}

/// Looks a little after the start and every few hours; `CN_UPDATE_CHECK=0` turns it off.
pub(crate) fn watch() {
    clean_up();
    if std::env::var("CN_UPDATE_CHECK").is_ok_and(|v| v.trim() == "0") {
        return;
    }
    tokio::spawn(async {
        tokio::time::sleep(FIRST_CHECK).await;
        loop {
            match check().await {
                Ok(Some(m)) => log::info!("[update] version {} is available (this is {VERSION})", m.version),
                Ok(None) => {}
                Err(e) => log::info!("[update] not checked: {e}"),
            }
            tokio::time::sleep(CHECK_EVERY).await;
        }
    });
}

// ---------------------------------------------------------------------------
// This install
// ---------------------------------------------------------------------------

fn exe_path() -> Option<PathBuf> {
    let p = std::env::current_exe().ok()?;
    Some(std::fs::canonicalize(&p).map(plain_path).unwrap_or(p))
}

/// Without Windows' `\\?\` prefix, which not every program understands.
fn plain_path(p: PathBuf) -> PathBuf {
    match p.to_str().and_then(|s| s.strip_prefix(r"\\?\")).filter(|s| !s.starts_with("UNC")) {
        Some(s) => PathBuf::from(s),
        None => p,
    }
}

/// Is this copy looked after by something else (a package manager, a source build)?
fn managed(exe: &Path) -> bool {
    let p = exe.to_string_lossy().replace('\\', "/").to_lowercase();
    ["/cellar/", "/homebrew/", "/scoop/apps/", "/.cargo/bin/", "/nix/store/", "/snap/"].iter().any(|m| p.contains(m))
        || (p.contains("/target/") && (p.contains("/release/") || p.contains("/debug/")))
}

fn writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".cnsecurity-write-{}", std::process::id()));
    let ok = std::fs::write(&probe, b"").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// The executable to replace, or why this copy can't replace itself.
fn replaceable() -> Result<PathBuf, &'static str> {
    if desktop() {
        return desktop_install();
    }
    let exe = exe_path().ok_or("Couldn't find this app's own file.")?;
    if exe.file_name().and_then(|n| n.to_str()) != Some(EXE) {
        return Err("This app's file was renamed, so it can't update itself.");
    }
    if managed(&exe) {
        return Err("This copy came from a package manager or a source build. Update it there.");
    }
    if !exe.parent().is_some_and(writable) {
        return Err("This app's folder can't be written to, so it can't update itself.");
    }
    Ok(exe)
}

/// What a desktop update replaces: the installed program (Windows, whose
/// installer does it), the app bundle (macOS) or the AppImage (Linux).
fn desktop_install() -> Result<PathBuf, &'static str> {
    const NOT_INSTALLED: &str = "This copy wasn't installed, so it can't update itself.";
    let exe = exe_path().ok_or("Couldn't find this app's own file.")?;
    let place = if cfg!(windows) {
        let dir = exe.parent().ok_or(NOT_INSTALLED)?;
        if !dir.join("uninstall.exe").is_file() {
            return Err(NOT_INSTALLED);
        }
        exe.clone()
    } else if cfg!(target_os = "macos") {
        bundle_of(&exe).ok_or(NOT_INSTALLED)?
    } else {
        std::env::var_os("APPIMAGE").map(PathBuf::from).filter(|p| p.is_file()).ok_or("This copy came from a package. Update it there.")?
    };
    if !place.parent().is_some_and(writable) {
        return Err("This app's folder can't be written to, so it can't update itself.");
    }
    Ok(place)
}

/// `…/CN Security.app` around an executable inside it.
fn bundle_of(exe: &Path) -> Option<PathBuf> {
    exe.ancestors().find(|p| p.extension().is_some_and(|e| e == "app")).map(Path::to_path_buf)
}

/// Installs the checked desktop release. Returns what to start: on Windows the
/// installer itself, which replaces the program once this one has ended.
fn install_desktop(file: &Path, place: &Path) -> Result<PathBuf, String> {
    let failed = |e: std::io::Error| format!("Couldn't replace the app, so the current version was kept: {e}");
    if cfg!(windows) {
        let setup = file.with_file_name("CN-Security-setup.exe");
        let _ = std::fs::remove_file(&setup);
        std::fs::rename(file, &setup).map_err(failed)?;
        return Ok(setup);
    }
    let dir = place.parent().ok_or("Couldn't find this app's folder.")?;
    let staged = dir.join(format!(".cnsecurity-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staged);
    std::fs::create_dir_all(&staged).map_err(failed)?;
    let out = (|| {
        let new = if cfg!(target_os = "macos") {
            unpack_bundle(file, &staged)?
        } else {
            let new = staged.join("CN-Security.AppImage");
            std::fs::copy(file, &new).map_err(failed)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)).map_err(failed)?;
            }
            new
        };
        swap(&new, place).map_err(failed)
    })();
    let _ = std::fs::remove_dir_all(&staged);
    out.map(|()| place.to_path_buf())
}

/// The one `.app` in a release archive.
fn unpack_bundle(archive: &Path, into: &Path) -> Result<PathBuf, String> {
    let failed = |e: std::io::Error| format!("Couldn't unpack the update: {e}");
    let file = std::fs::File::open(archive).map_err(failed)?;
    tar::Archive::new(flate2::read::GzDecoder::new(file)).unpack(into).map_err(failed)?;
    std::fs::read_dir(into)
        .map_err(failed)?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "app") && p.join("Contents").join("MacOS").is_dir())
        .ok_or_else(|| BAD_FILE.to_string())
}

/// `new` in place of `place`, which is put back if that fails.
fn swap(new: &Path, place: &Path) -> std::io::Result<()> {
    let aside = place.with_file_name(format!(".cnsecurity-old-{}", std::process::id()));
    std::fs::rename(place, &aside)?;
    if let Err(e) = std::fs::rename(new, place) {
        std::fs::rename(&aside, place)?;
        return Err(e);
    }
    if aside.is_dir() { std::fs::remove_dir_all(&aside) } else { std::fs::remove_file(&aside) }.or(Ok(()))
}

/// Starts what [`restart_into`] named, for the desktop app, which then ends.
pub fn relaunch_desktop(what: &Path) -> std::io::Result<()> {
    let mut c = if cfg!(windows) {
        // Tauri's installer: no window, start the app afterwards.
        let mut c = std::process::Command::new(what);
        c.args(["/S", "/R", "/UPDATE"]);
        c
    } else if cfg!(target_os = "macos") {
        // Another copy, once this one has gone.
        let mut c = std::process::Command::new("/bin/sh");
        c.args(["-c", "sleep 1; exec open \"$0\""]).arg(what);
        c
    } else {
        let mut c = std::process::Command::new("/bin/sh");
        c.args(["-c", "sleep 1; exec \"$0\""]).arg(what);
        c
    };
    c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    c.spawn().map(|_| ())
}

/// Removes the executables earlier updates moved aside (Windows can't delete a
/// running one).
fn clean_up() {
    let Some(dir) = exe_path().and_then(|e| e.parent().map(Path::to_path_buf)) else { return };
    let marker = format!("{EXE}.old-");
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.file_name().to_string_lossy().starts_with(&marker) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

// ---------------------------------------------------------------------------
// Download, check, unpack, replace
// ---------------------------------------------------------------------------

/// Downloads `m`. It is checked, and the person's copy replaced, by [`install_download`].
async fn download(m: &UpdateManifest) -> Result<PathBuf, String> {
    let dir = crate::config::app_home().ok_or("No app folder to download to.")?.join("updates");
    std::fs::create_dir_all(&dir).map_err(|e| format!("Couldn't make the download folder: {e}"))?;
    let archive = dir.join(if desktop() { "download.desktop" } else if cfg!(windows) { "download.zip" } else { "download.tar.gz" });
    match fetch(m, &archive).await {
        Ok(()) => Ok(archive),
        Err(e) => {
            let _ = std::fs::remove_file(&archive);
            Err(e)
        }
    }
}

/// Checks `archive` and installs it over this copy. Returns the executable to start.
async fn install_download(m: &UpdateManifest, archive: PathBuf) -> Result<PathBuf, String> {
    let m = m.clone();
    tokio::task::spawn_blocking(move || {
        let out = replaceable().map_err(str::to_string).and_then(|exe| {
            verify(&archive, &m, &update_key(), &signature_prefix())?;
            if desktop() {
                return install_desktop(&archive, &exe);
            }
            install(&archive, &m.version, &exe, &archive.with_file_name("previous"))?;
            Ok(exe)
        });
        let _ = std::fs::remove_file(&archive);
        out
    })
    .await
    .unwrap_or_else(|e| Err(format!("The install stopped: {e}")))
}

async fn fetch(m: &UpdateManifest, to: &Path) -> Result<(), String> {
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;
    if !url_allowed(&m.download_url) {
        log::warn!("[update] refused a download from {}", m.download_url);
        return Err(BAD_FILE.into());
    }
    let cap = if m.size_bytes > 0 { m.size_bytes.min(MAX_BYTES) } else { MAX_BYTES };
    {
        let mut k = lock();
        k.got = 0;
        k.total = m.size_bytes;
    }
    let failed = |e: String| {
        log::warn!("[update] download: {e}");
        "The download failed. Check the connection and try again.".to_string()
    };
    let unwritten = |e: std::io::Error| format!("Couldn't write the download: {e}");
    let client = reqwest::Client::builder()
        .user_agent(cn_core::api::user_agent())
        .connect_timeout(Duration::from_secs(20))
        .read_timeout(Duration::from_secs(60))
        .redirect(updates::update_redirect_policy(test_var("CN_UPDATE_MANIFEST_URL").is_some()))
        .build()
        .map_err(|e| failed(e.to_string()))?;
    let r = client.get(&m.download_url).send().await.map_err(|e| failed(e.to_string()))?;
    if !r.status().is_success() {
        return Err(failed(format!("status {}", r.status())));
    }
    let mut file = tokio::fs::File::create(to).await.map_err(unwritten)?;
    let mut body = r.bytes_stream();
    let mut got = 0u64;
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(|e| failed(e.to_string()))?;
        got += chunk.len() as u64;
        if got > cap {
            return Err(BAD_FILE.into());
        }
        file.write_all(&chunk).await.map_err(unwritten)?;
        lock().got = got;
    }
    file.flush().await.map_err(unwritten)
}

/// The bytes are what the manifest says, and the owner signed them for this
/// product and version. A build with no key installs nothing.
fn verify(archive: &Path, m: &UpdateManifest, key: &UpdateKey, prefix: &str) -> Result<(), String> {
    let hash = cn_core::plugins::verify::sha256_file(archive).map_err(|e| format!("Couldn't read the download: {e}"))?;
    if !hash.eq_ignore_ascii_case(m.sha256.trim()) {
        log::warn!("[update] sha256 {hash} is not the manifest's {}", m.sha256);
        return Err(BAD_FILE.into());
    }
    match updates::verify_update_signature_for(prefix, key, &m.version, &hash, m.signature.as_deref()) {
        Ok(updates::SignatureCheck::Verified) => Ok(()),
        other => {
            log::warn!("[update] signature refused: {other:?}");
            Err(BAD_FILE.into())
        }
    }
}

fn unpack(archive: &Path, into: &Path) -> Result<(), String> {
    let failed = |e: String| format!("Couldn't unpack the update: {e}");
    let file = std::fs::File::open(archive).map_err(|e| failed(e.to_string()))?;
    // Both skip or refuse entries that would land outside the folder.
    if cfg!(windows) {
        zip::ZipArchive::new(file).and_then(|mut z| z.extract(into)).map_err(|e| failed(e.to_string()))
    } else {
        tar::Archive::new(flate2::read::GzDecoder::new(file)).unpack(into).map_err(|e| failed(e.to_string()))
    }
}

/// Every file under `dir`, relative to it. Links are left out.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            match e.file_type() {
                Ok(t) if t.is_dir() => walk(root, &e.path(), out),
                Ok(t) if t.is_file() => out.extend(e.path().strip_prefix(root).map(Path::to_path_buf).ok()),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

fn same_text(a: &str, b: &str) -> bool {
    a.replace("\r\n", "\n").trim_end() == b.replace("\r\n", "\n").trim_end()
}

/// Which of the release's files this install takes, besides the executable.
fn wanted(files: &[PathBuf], install: &Path) -> Vec<PathBuf> {
    files
        .iter()
        .filter(|f| {
            let mut parts = f.components();
            let first = parts.next().map(|c| c.as_os_str().to_string_lossy().to_string()).unwrap_or_default();
            let nested = parts.next().is_some();
            match (first.as_str(), nested) {
                (EXE, false) | ("config.local.toml", _) => false,
                ("config.toml", false) => std::fs::read_to_string(install.join("config.toml")).is_ok_and(|t| same_text(&t, SHIPPED_CONFIG)),
                // A folder or file this install doesn't have isn't added.
                ("profiles" | "sandbox", true) => install.join(&first).is_dir(),
                (_, false) => install.join(f).is_file(),
                _ => false,
            }
        })
        .cloned()
        .collect()
}

/// Runs the unpacked executable once: it must start here and be the version it
/// was signed as.
fn starts_as(exe: &Path, version: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(exe, std::fs::Permissions::from_mode(0o755)).map_err(|e| format!("Couldn't prepare the update: {e}"))?;
    }
    let out = std::process::Command::new(exe)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("The new version doesn't start on this computer, so nothing was installed: {e}"))?;
    let said = String::from_utf8_lossy(&out.stdout);
    let want = version.trim().trim_start_matches(['v', 'V']);
    if out.status.success() && said.split_whitespace().nth(1) == Some(want) {
        return Ok(());
    }
    log::warn!("[update] the new executable said {said:?}, not version {want}");
    Err("The new version isn't the one it says it is, so nothing was installed.".into())
}

/// Puts the release in `archive` in place of the install `exe` belongs to.
fn install(archive: &Path, version: &str, exe: &Path, previous: &Path) -> Result<(), String> {
    let dir = exe.parent().ok_or("Couldn't find this app's folder.")?;
    // Beside the install: a rename into place can't cross disks.
    let staged = dir.join(format!(".cnsecurity-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staged);
    std::fs::create_dir_all(&staged).map_err(|e| format!("Couldn't prepare the update: {e}"))?;
    let out = unpack(archive, &staged)
        .and_then(|()| starts_as(&staged.join(EXE), version))
        .and_then(|()| replace(&staged, dir, exe, previous));
    let _ = std::fs::remove_dir_all(&staged);
    out
}

fn replace(staged: &Path, dir: &Path, exe: &Path, previous: &Path) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(previous);
    std::fs::create_dir_all(previous).map_err(|e| format!("Couldn't keep the current version: {e}"))?;
    // (file, its kept copy when there was one)
    let mut done: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    let out = (|| -> std::io::Result<()> {
        for f in wanted(&files_under(staged), dir) {
            let (to, keep) = (dir.join(&f), previous.join(&f));
            for p in [to.parent(), keep.parent()].into_iter().flatten() {
                std::fs::create_dir_all(p)?;
            }
            let kept = if to.exists() {
                std::fs::copy(&to, &keep)?;
                Some(keep)
            } else {
                None
            };
            // Recorded first: a file half moved is put back too.
            done.push((to.clone(), kept));
            std::fs::rename(staged.join(&f), &to)?;
        }
        std::fs::copy(exe, previous.join(EXE))?;
        // A running executable can be moved aside, not overwritten, on Windows.
        let aside = dir.join(format!("{EXE}.old-{}", std::process::id()));
        let _ = std::fs::remove_file(&aside);
        std::fs::rename(exe, &aside)?;
        if let Err(e) = std::fs::rename(staged.join(EXE), exe) {
            std::fs::rename(&aside, exe)?;
            return Err(e);
        }
        let _ = std::fs::remove_file(&aside);
        Ok(())
    })();
    let Err(e) = out else { return Ok(()) };
    log::error!("[update] {e}; putting the files back");
    for (to, kept) in done.into_iter().rev() {
        let back = match kept {
            Some(k) => std::fs::copy(k, &to).map(|_| ()),
            None if to.exists() => std::fs::remove_file(&to),
            None => Ok(()),
        };
        if let Err(e) = back {
            log::error!("[update] couldn't put back {}: {e}", to.display());
        }
    }
    Err(format!("Couldn't replace the app's files, so the current version was kept: {e}"))
}

// ---------------------------------------------------------------------------
// Restart
// ---------------------------------------------------------------------------

static RESTART: OnceLock<PathBuf> = OnceLock::new();

fn restart_signal() -> &'static tokio::sync::Notify {
    static N: OnceLock<tokio::sync::Notify> = OnceLock::new();
    N.get_or_init(tokio::sync::Notify::new)
}

/// Resolves when the app should stop serving and start its new version.
pub(crate) async fn restart_wanted() {
    restart_signal().notified().await;
}

/// The new executable to start, once the server has stopped.
pub fn restart_into() -> Option<PathBuf> {
    RESTART.get().cloned()
}

/// Starts the new version with this one's arguments, in this terminal, without
/// opening the browser again (the open page reconnects). Call it after the
/// server's connections are closed. Returns only if it couldn't, or when the
/// new version has ended (Windows).
pub fn relaunch(exe: &Path) -> i32 {
    let mut c = std::process::Command::new(exe);
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let quiet = args.iter().any(|a| a == "--no-open");
    c.args(args);
    if !quiet {
        c.arg("--no-open");
    }
    #[cfg(unix)]
    let e = {
        use std::os::unix::process::CommandExt;
        c.exec()
    };
    #[cfg(not(unix))]
    let e = match c.status() {
        Ok(s) => return s.code().unwrap_or(1),
        Err(e) => e,
    };
    eprintln!("cnsecurity: updated, but the new version didn't start ({e}). Run cnsecurity serve again.");
    1
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub(crate) struct Info {
    enabled: bool,
    version: &'static str,
    available: Option<Available>,
    checked: Option<u64>,
    error: Option<String>,
    phase: Phase,
    got: u64,
    total: u64,
    /// Why this copy can't replace itself; the person downloads it by hand.
    manual: Option<&'static str>,
    downloads_page: &'static str,
}

#[derive(Serialize)]
struct Available {
    version: String,
    mandatory: bool,
    notes: Option<String>,
}

fn info(local: bool) -> Info {
    let k = lock();
    let available = k.newer.as_ref().filter(|_| local).map(|m| Available {
        version: m.version.trim_start_matches(['v', 'V']).to_string(),
        mandatory: m.mandatory,
        notes: m.release_notes_url.clone().filter(|u| updates::is_our_web_url(u)),
    });
    Info {
        enabled: local,
        version: VERSION,
        manual: if available.is_some() && k.phase == Phase::Idle { replaceable().err() } else { None },
        available,
        checked: k.checked.filter(|_| local),
        error: k.error.clone().filter(|_| local),
        phase: k.phase,
        got: k.got,
        total: k.total,
        downloads_page: updates::downloads_page(),
    }
}

pub(crate) async fn get(State(app): State<App>) -> Json<Info> {
    Json(info(app.local))
}

fn local_only(app: &App) -> Result<(), Fail> {
    if app.local { Ok(()) } else { Err(err(StatusCode::NOT_FOUND, "Only the app on your own computer updates itself.")) }
}

pub(crate) async fn check_now(State(app): State<App>) -> Result<Json<Info>, Fail> {
    local_only(&app)?;
    // A failure is in `error`, which the page shows.
    let _ = check().await;
    Ok(Json(info(true)))
}

fn run_going(app: &App) -> bool {
    app.store.lock().unwrap_or_else(|e| e.into_inner()).values().any(|s| matches!(s.status, ScanStatus::Pending | ScanStatus::Running))
}

/// No run starts while the app is replacing itself.
pub(crate) fn refusal() -> Option<Fail> {
    matches!(lock().phase, Phase::Installing | Phase::Restarting).then(|| err(StatusCode::SERVICE_UNAVAILABLE, UPDATING))
}

pub(crate) async fn install_now(State(app): State<App>) -> Result<Json<Info>, Fail> {
    local_only(&app)?;
    replaceable().map_err(|e| err(StatusCode::CONFLICT, e))?;
    if run_going(&app) {
        return Err(err(StatusCode::CONFLICT, RUN_GOING));
    }
    let m = {
        let mut k = lock();
        let m = k.newer.clone().ok_or_else(|| err(StatusCode::CONFLICT, "There is no update to install."))?;
        if k.phase != Phase::Idle {
            return Err(err(StatusCode::CONFLICT, UPDATING));
        }
        k.phase = Phase::Downloading;
        k.error = None;
        m
    };
    tokio::spawn(async move {
        match get_and_install(&app, &m).await {
            Ok(exe) => {
                log::info!("[update] version {} installed; restarting", m.version);
                lock().phase = Phase::Restarting;
                let _ = RESTART.set(exe);
                // Long enough for the page to hear it.
                tokio::time::sleep(Duration::from_millis(1500)).await;
                restart_signal().notify_one();
            }
            Err(e) => {
                let mut k = lock();
                k.phase = Phase::Idle;
                k.error = Some(e);
            }
        }
    });
    Ok(Json(info(true)))
}

async fn get_and_install(app: &App, m: &UpdateManifest) -> Result<PathBuf, String> {
    let archive = download(m).await?;
    // From here no run starts ([`refusal`]); one that started meanwhile wins.
    lock().phase = Phase::Installing;
    if run_going(app) {
        let _ = std::fs::remove_file(&archive);
        return Err(RUN_GOING.into());
    }
    install_download(m, archive).await
}

/// `cnsecurity update [--check]`.
pub async fn cli(only_check: bool) -> Result<i32, String> {
    let Some(m) = check().await? else {
        println!("CN Security {VERSION} is the newest version.");
        return Ok(0);
    };
    println!("CN Security {} is available (this is {VERSION}).", m.version);
    if only_check {
        return Ok(0);
    }
    if let Err(why) = replaceable() {
        println!("{why}\nDownload it from {}", updates::downloads_page());
        return Ok(1);
    }
    println!("Downloading…");
    let archive = download(&m).await?;
    install_download(&m, archive).await?;
    println!("Updated to {}. If CN Security is open, stop it and start it again.", m.version);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(p: PathBuf, text: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    fn read(p: PathBuf) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    fn release(d: &Path) {
        write(d.join(EXE), "new exe");
        write(d.join("config.toml"), "new config");
        write(d.join("config.local.toml"), "someone else's");
        write(d.join("CLI.md"), "new docs");
        write(d.join("profiles/web.toml"), "new web");
        write(d.join("profiles/extra.toml"), "extra");
        write(d.join("sandbox/Dockerfile"), "new sandbox");
    }

    #[test]
    fn an_update_replaces_what_the_install_has_and_keeps_the_persons_own_files() {
        let t = tempfile::tempdir().unwrap();
        let (staged, dir, prev) = (t.path().join("s"), t.path().join("i"), t.path().join("p"));
        release(&staged);
        write(dir.join(EXE), "old exe");
        write(dir.join("config.toml"), &format!("{SHIPPED_CONFIG}\n# mine"));
        write(dir.join("config.local.toml"), "my key");
        write(dir.join("profiles/web.toml"), "old web");
        write(dir.join("profiles/mine.toml"), "mine");
        replace(&staged, &dir, &dir.join(EXE), &prev).unwrap();
        assert_eq!(read(dir.join(EXE)), "new exe");
        assert!(read(dir.join("config.toml")).ends_with("# mine"), "an edited config stays");
        assert_eq!(read(dir.join("config.local.toml")), "my key");
        assert_eq!(read(dir.join("profiles/web.toml")), "new web");
        assert_eq!(read(dir.join("profiles/extra.toml")), "extra");
        assert_eq!(read(dir.join("profiles/mine.toml")), "mine");
        assert!(!dir.join("sandbox").exists() && !dir.join("CLI.md").exists(), "what wasn't there isn't added");
        assert_eq!(read(prev.join(EXE)), "old exe");
        assert_eq!(read(prev.join("profiles/web.toml")), "old web");
    }

    #[test]
    fn an_unedited_config_is_updated_whatever_its_line_ends() {
        let t = tempfile::tempdir().unwrap();
        let (staged, dir) = (t.path().join("s"), t.path().join("i"));
        release(&staged);
        write(dir.join(EXE), "old");
        write(dir.join("config.toml"), &SHIPPED_CONFIG.replace("\r\n", "\n").replace('\n', "\r\n"));
        replace(&staged, &dir, &dir.join(EXE), &t.path().join("p")).unwrap();
        assert_eq!(read(dir.join("config.toml")), "new config");
    }

    #[test]
    fn a_failed_update_puts_every_file_back() {
        let t = tempfile::tempdir().unwrap();
        let (staged, dir) = (t.path().join("s"), t.path().join("i"));
        release(&staged);
        // No executable in the release: the last step fails.
        std::fs::remove_file(staged.join(EXE)).unwrap();
        write(dir.join(EXE), "old exe");
        write(dir.join("profiles/web.toml"), "old web");
        assert!(replace(&staged, &dir, &dir.join(EXE), &t.path().join("p")).is_err());
        assert_eq!(read(dir.join(EXE)), "old exe");
        assert_eq!(read(dir.join("profiles/web.toml")), "old web");
        assert!(!dir.join("profiles/extra.toml").exists());
    }

    #[test]
    fn only_a_file_the_owner_signed_for_cn_security_is_installed() {
        use base64::Engine as _;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        // Not set for the process: the other tests share it.
        let prefix = cn_security::identity().update_signature_prefix();
        let verify = |f: &Path, m: &UpdateManifest, k: &UpdateKey| super::verify(f, m, k, &prefix);
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("a");
        std::fs::write(&file, b"release").unwrap();
        let sha = cn_core::plugins::verify::sha256_file(&file).unwrap();
        let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let key = UpdateKey::Real(pair.public_key().as_ref().try_into().unwrap());
        let sign = |prefix: &str, version: &str| {
            let msg = updates::update_signed_message_for(prefix, version, &sha);
            base64::engine::general_purpose::STANDARD.encode(pair.sign(&msg).as_ref())
        };
        let m = |sha: &str, sig: Option<String>| -> UpdateManifest {
            serde_json::from_value(serde_json::json!({ "version": "0.2.0", "download_url": "", "sha256": sha, "signature": sig })).unwrap()
        };
        let good = sign("cnsecurity-update-v1", "0.2.0");
        assert!(verify(&file, &m(&sha, Some(good.clone())), &key).is_ok());
        assert!(verify(&file, &m(&"0".repeat(64), Some(good.clone())), &key).is_err(), "other bytes");
        assert!(verify(&file, &m(&sha, None), &key).is_err(), "unsigned");
        assert!(verify(&file, &m(&sha, Some(sign("cnsecurity-update-v1", "0.1.9"))), &key).is_err(), "another version");
        assert!(verify(&file, &m(&sha, Some(sign("cyberneurova-update-v1", "0.2.0"))), &key).is_err(), "another product");
        assert!(verify(&file, &m(&sha, Some(good)), &UpdateKey::Placeholder).is_err(), "a build with no key installs nothing");
    }

    /// One program's signed file must never install over the other.
    #[test]
    fn the_desktop_app_has_its_own_signature() {
        let own = cn_security::identity().update_signature_prefix();
        assert_eq!(desktop_prefix(&own), "cnsecurity-desktop-update-v1");
        assert_ne!(desktop_prefix(&own), own);
    }

    #[test]
    fn a_desktop_app_is_swapped_whole_or_put_back() {
        let t = tempfile::tempdir().unwrap();
        let place = t.path().join("CN Security.app");
        write(place.join("Contents/MacOS/app"), "old");
        write(t.path().join("new.app/Contents/MacOS/app"), "new");
        swap(&t.path().join("new.app"), &place).unwrap();
        assert_eq!(read(place.join("Contents/MacOS/app")), "new");
        assert!(swap(&t.path().join("missing.app"), &place).is_err());
        assert_eq!(read(place.join("Contents/MacOS/app")), "new", "put back");
        assert_eq!(std::fs::read_dir(t.path()).unwrap().count(), 1, "nothing left beside it");
        assert_eq!(bundle_of(Path::new("/Applications/CN Security.app/Contents/MacOS/x")), Some(PathBuf::from("/Applications/CN Security.app")));
        assert_eq!(bundle_of(Path::new("/usr/bin/x")), None);
    }

    #[test]
    fn copies_something_else_looks_after_are_left_alone() {
        for p in [
            "/opt/homebrew/Cellar/cnsecurity/0.1/bin/cnsecurity",
            r"C:\Users\a\scoop\apps\cnsecurity\current\cnsecurity.exe",
            "/home/a/.cargo/bin/cnsecurity",
            "/src/target/release/cnsecurity",
            "/src/target/x86_64-apple-darwin/release/cnsecurity",
        ] {
            assert!(managed(Path::new(p)), "{p}");
        }
        for p in ["/home/a/cnsecurity/cnsecurity", r"D:\tools\target\cnsecurity.exe"] {
            assert!(!managed(Path::new(p)), "{p}");
        }
    }
}
