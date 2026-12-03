//! Catalog fetch + tool install.
//!
//! The full path that makes the Tools Center work: fetch + verify the signed
//! catalog, then for a chosen tool download → disk-gate → **verify sha256 +
//! Ed25519 signature** → extract → record in the lock. **Fail-closed**: nothing
//! is extracted or recorded unless the artifact's hash AND signature validate
//! against the embedded [`super::verify::PLUGINS_PUBKEY`].
//!
//! Blocking filesystem work (hash, extract) runs inside async via the bytes
//! already in memory; keep tool artifacts reasonably sized (the catalog can
//! carry `size_bytes` later for a pre-download gate via `Content-Length`).

use std::path::Path;
use std::time::Duration;

use super::catalog::{Catalog, PlatformArtifact, ToolEntry};
use super::store::{self, InstalledTool, LockFile};
use super::verify::{self, VerifyError};
use crate::resources;

/// Where the signed catalog lives (a "download", so on `cyberneurova.ai`).
pub const CATALOG_URL: &str = "https://cyberneurova.ai/tools/catalog.json";

/// Failure modes for fetch/install.
#[derive(Debug)]
pub enum InstallError {
    /// Network / HTTP error talking to the catalog or a CDN.
    Network(String),
    /// Catalog or artifact failed signature/hash verification (fail-closed).
    Verify(VerifyError),
    /// Not enough free disk to download + extract the artifact.
    InsufficientDisk { needed_bytes: u64 },
    /// Archive extraction failed.
    Extract(String),
    /// Filesystem error.
    Io(String),
    /// The tool ships no artifact for this platform.
    NoArtifactForPlatform,
    /// The catalog body didn't parse.
    CatalogParse(String),
}

impl std::fmt::Display for InstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InstallError::Network(e) => write!(f, "network error: {e}"),
            InstallError::Verify(e) => write!(f, "verification failed: {e}"),
            InstallError::InsufficientDisk { needed_bytes } => write!(
                f,
                "not enough free disk to install ({} MB needed + headroom)",
                needed_bytes / 1_048_576
            ),
            InstallError::Extract(e) => write!(f, "extraction failed: {e}"),
            InstallError::Io(e) => write!(f, "io error: {e}"),
            InstallError::NoArtifactForPlatform => {
                write!(f, "no download available for this platform")
            }
            InstallError::CatalogParse(e) => write!(f, "catalog parse error: {e}"),
        }
    }
}

impl std::error::Error for InstallError {}

fn http_client() -> Result<reqwest::Client, InstallError> {
    reqwest::Client::builder()
        .user_agent(concat!(
            "CyberNeurova-Desktop/",
            env!("CARGO_PKG_VERSION"),
            " (tools)"
        ))
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| InstallError::Network(e.to_string()))
}

/// Fetch + verify the catalog: GET `catalog.json` + `catalog.json.sig`, verify
/// the detached signature against our key, then parse. **Fail-closed** — a
/// missing or bad signature rejects the whole catalog.
pub async fn fetch_catalog() -> Result<Catalog, InstallError> {
    let client = http_client()?;

    let body = client
        .get(CATALOG_URL)
        .send()
        .await
        .map_err(|e| InstallError::Network(e.to_string()))?
        .error_for_status()
        .map_err(|e| InstallError::Network(e.to_string()))?
        .bytes()
        .await
        .map_err(|e| InstallError::Network(e.to_string()))?;

    let sig = client
        .get(format!("{CATALOG_URL}.sig"))
        .send()
        .await
        .map_err(|e| InstallError::Network(e.to_string()))?
        .error_for_status()
        .map_err(|e| InstallError::Network(e.to_string()))?
        .text()
        .await
        .map_err(|e| InstallError::Network(e.to_string()))?;

    verify::verify_catalog(&body, sig.trim()).map_err(InstallError::Verify)?;
    Catalog::parse(&body).map_err(|e| InstallError::CatalogParse(e.to_string()))
}

/// Install (or upgrade) a tool from its catalog entry. Returns the recorded
/// [`InstalledTool`]. Verified, fail-closed, and idempotent (re-installing
/// replaces the version dir + lock entry).
pub async fn install_tool(entry: &ToolEntry) -> Result<InstalledTool, InstallError> {
    let art = entry
        .artifact_for_current_platform()
        .ok_or(InstallError::NoArtifactForPlatform)?;

    let root = store::tools_dir();
    let install_dir = root.join(&entry.id).join(&entry.version);

    // Download the artifact.
    let client = http_client()?;
    let bytes = client
        .get(&art.url)
        .send()
        .await
        .map_err(|e| InstallError::Network(e.to_string()))?
        .error_for_status()
        .map_err(|e| InstallError::Network(e.to_string()))?
        .bytes()
        .await
        .map_err(|e| InstallError::Network(e.to_string()))?;

    // Disk gate: room for the extracted copy + headroom (~2.5x). Fail-safe: if
    // free space can't be read, `has_space_for` returns true and we proceed.
    if !resources::has_space_for(&root, bytes.len() as u64) {
        return Err(InstallError::InsufficientDisk {
            needed_bytes: bytes.len() as u64,
        });
    }

    // Stage to a temp file so verification reads from disk (streamed hash).
    let tmp = std::env::temp_dir().join(format!(
        "cn-tool-{}-{}-{}.dl",
        entry.id,
        entry.version,
        std::process::id()
    ));
    std::fs::write(&tmp, &bytes).map_err(|e| InstallError::Io(e.to_string()))?;

    // VERIFY before touching the install dir (fail-closed).
    if let Err(e) = verify::verify_artifact(&tmp, &art.sha256, art.sig.as_deref()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(InstallError::Verify(e));
    }

    // Fresh extract into the versioned dir.
    if install_dir.exists() {
        let _ = std::fs::remove_dir_all(&install_dir);
    }
    std::fs::create_dir_all(&install_dir).map_err(|e| InstallError::Io(e.to_string()))?;
    let extract_res = extract(&tmp, &install_dir, art);
    let _ = std::fs::remove_file(&tmp);
    extract_res?;

    // Record in the lock.
    let mut lock = LockFile::load_from(&root);
    let installed = InstalledTool {
        version: entry.version.clone(),
        dir: format!("{}/{}", entry.id, entry.version),
        sha256: art.sha256.trim().to_lowercase(),
        bin: art.bin.clone(),
        entrypoint: art.entrypoint.clone(),
        installed_at: chrono::Utc::now().to_rfc3339(),
    };
    lock.record(entry.id.clone(), installed.clone());
    lock.save_to(&root).map_err(|e| InstallError::Io(e.to_string()))?;

    log::info!(
        "[tools] installed {} {} into {}",
        entry.id,
        entry.version,
        install_dir.display()
    );
    Ok(installed)
}

/// A package-manager install recipe for a catalog tool, used when the signed
/// catalog carries no hosted artifact for this platform (which is the common
/// case for big, well-known tools we don't re-host). Windows-first: winget for
/// most, pip for Python-delivered tools. Tools with no recipe here AND no
/// artifact fall back to an "Open download page" link to their homepage.
pub struct PkgInstall {
    /// "winget" | "pip".
    pub manager: &'static str,
    /// Package id for the manager (e.g. `Insecure.Nmap`, `frida-tools`).
    pub id: &'static str,
    /// Binary the install puts on PATH — used to detect "already installed".
    pub bin: &'static str,
}

#[cfg(target_os = "windows")]
pub fn pkg_install_for(tool_id: &str) -> Option<PkgInstall> {
    let mk = |manager, id, bin| Some(PkgInstall { manager, id, bin });
    match tool_id {
        "nmap" => mk("winget", "Insecure.Nmap", "nmap"),
        "platform-tools" => mk("winget", "Google.PlatformTools", "adb"),
        "scrcpy" => mk("winget", "Genymobile.scrcpy", "scrcpy"),
        "jadx" => mk("winget", "Skylot.jadx", "jadx"),
        "rizin" => mk("winget", "Rizin.Rizin", "rizin"),
        "frida" => mk("pip", "frida-tools", "frida"),
        _ => None,
    }
}
#[cfg(not(target_os = "windows"))]
pub fn pkg_install_for(_tool_id: &str) -> Option<PkgInstall> {
    None
}

/// Is `bin` resolvable on PATH? Lets the Tools page show a tool as "Installed"
/// even when it was installed outside our managed store (winget/pip put things
/// on PATH, not in our lock dir). Runs `where`/`which` with no console flash.
pub fn bin_on_path(bin: &str) -> bool {
    #[cfg(target_os = "windows")]
    let prog = "where";
    #[cfg(not(target_os = "windows"))]
    let prog = "which";
    let mut cmd = std::process::Command::new(prog);
    cmd.arg(bin);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd.output().map(|o| o.status.success()).unwrap_or(false)
}

/// Of the given catalog tool ids, which are already present on PATH (via their
/// `pkg_install_for` binary). Blocking — call from `spawn_blocking`.
pub fn probe_present(ids: &[String]) -> std::collections::HashSet<String> {
    ids.iter()
        .filter(|id| pkg_install_for(id).is_some_and(|p| bin_on_path(p.bin)))
        .cloned()
        .collect()
}

/// Run a package-manager install for the desktop-side hardcoded recipe.
pub fn run_pkg_install(p: &PkgInstall) -> Result<(), String> {
    run_pkg_install_raw(p.manager, p.id)
}

/// Run `<manager> install <id>` (blocking — call from `spawn_blocking`),
/// applying each manager's non-interactive flags. Ok on success AND on the
/// "already installed / no upgrade" non-zero exits managers love to return. No
/// console window pops (CREATE_NO_WINDOW on Windows). Used by BOTH the catalog
/// pkg-hint path (`PkgHint { manager, id }`) and the hardcoded `PkgInstall`.
///
/// Supported managers match the catalog signer's allowlist: winget | brew |
/// apt | yum | dnf | pacman | pip | pipx | npm | scoop | choco. (apt/yum/dnf/
/// pacman generally need root on Linux — that's a Linux-packaging concern for
/// when those builds ship; Windows only ever sees winget/pip/pipx/npm/scoop/choco.)
pub fn run_pkg_install_raw(manager: &str, id: &str) -> Result<(), String> {
    use std::process::Command;
    let mut cmd;
    match manager {
        "winget" => {
            cmd = Command::new("winget");
            cmd.args([
                "install",
                "--id",
                id,
                "-e",
                "--source",
                "winget",
                "--accept-package-agreements",
                "--accept-source-agreements",
                "--disable-interactivity",
            ]);
        }
        "pip" => {
            cmd = Command::new("python");
            cmd.args(["-m", "pip", "install", "--upgrade", id]);
        }
        "pipx" => {
            cmd = Command::new("pipx");
            cmd.args(["install", id]);
        }
        "npm" => {
            cmd = Command::new("npm");
            cmd.args(["install", "-g", id]);
        }
        "scoop" => {
            cmd = Command::new("scoop");
            cmd.args(["install", id]);
        }
        "choco" => {
            cmd = Command::new("choco");
            cmd.args(["install", id, "-y"]);
        }
        "brew" => {
            cmd = Command::new("brew");
            cmd.args(["install", id]);
        }
        "apt" => {
            cmd = Command::new("apt-get");
            cmd.args(["install", "-y", id]);
        }
        "yum" => {
            cmd = Command::new("yum");
            cmd.args(["install", "-y", id]);
        }
        "dnf" => {
            cmd = Command::new("dnf");
            cmd.args(["install", "-y", id]);
        }
        "pacman" => {
            cmd = Command::new("pacman");
            cmd.args(["-S", "--noconfirm", id]);
        }
        other => return Err(format!("unsupported package manager: {other}")),
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd
        .output()
        .map_err(|e| format!("couldn't launch {manager} (is it installed?): {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stdout = String::from_utf8_lossy(&out.stdout).to_lowercase();
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{stdout}{}", stderr.to_lowercase());
    if combined.contains("already installed")
        || combined.contains("no available upgrade")
        || combined.contains("no newer")
        || combined.contains("no applicable upgrade")
    {
        return Ok(());
    }
    let tail = stderr
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim();
    Err(format!(
        "{manager} exited {}: {tail}",
        out.status.code().unwrap_or(-1)
    ))
}

/// Uninstall a tool: delete its dir + drop the lock entry.
pub fn uninstall_tool(id: &str) -> Result<(), InstallError> {
    let root = store::tools_dir();
    let mut lock = LockFile::load_from(&root);
    store::uninstall(&root, &mut lock, id).map_err(|e| InstallError::Io(e.to_string()))?;
    lock.save_to(&root).map_err(|e| InstallError::Io(e.to_string()))
}

/// Extract a verified archive into `dest`. The catalog's `bin`/`entrypoint`
/// paths are relative to the extract root, so the catalog author accounts for
/// any top-level dir inside the archive.
fn extract(archive: &Path, dest: &Path, art: &PlatformArtifact) -> Result<(), InstallError> {
    match art.archive.as_deref() {
        // Default + explicit zip (Windows tools).
        Some("zip") | None => {
            let f =
                std::fs::File::open(archive).map_err(|e| InstallError::Extract(e.to_string()))?;
            let mut zip =
                zip::ZipArchive::new(f).map_err(|e| InstallError::Extract(e.to_string()))?;
            zip.extract(dest)
                .map_err(|e| InstallError::Extract(e.to_string()))?;
            Ok(())
        }
        // gzip-compressed tar (macOS/Linux tools). flate2 gunzips, tar unpacks.
        // Accept the common spellings the catalog might use.
        Some("tar.gz") | Some("tgz") | Some("targz") => {
            let f =
                std::fs::File::open(archive).map_err(|e| InstallError::Extract(e.to_string()))?;
            let gz = flate2::read::GzDecoder::new(f);
            let mut tar = tar::Archive::new(gz);
            tar.unpack(dest)
                .map_err(|e| InstallError::Extract(e.to_string()))?;
            Ok(())
        }
        // Single executable — copy it in under the entrypoint name.
        Some("exe") => {
            let name = art.entrypoint.as_deref().unwrap_or("tool.exe");
            std::fs::copy(archive, dest.join(name))
                .map(|_| ())
                .map_err(|e| InstallError::Extract(e.to_string()))
        }
        Some(other) => Err(InstallError::Extract(format!(
            "unsupported archive format: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn artifact(archive: &str) -> PlatformArtifact {
        PlatformArtifact {
            url: String::new(),
            sha256: String::new(),
            sig: None,
            archive: Some(archive.to_string()),
            bin: vec![],
            entrypoint: None,
            pkg: None,
        }
    }

    #[test]
    fn extract_targz_round_trips() {
        use std::io::Write as _;

        let base = std::env::temp_dir().join(format!("cn-extract-targz-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // Build a .tar.gz containing nested-dir/hello.txt.
        let targz_path = base.join("bundle.tar.gz");
        {
            let f = std::fs::File::create(&targz_path).unwrap();
            let gz = flate2::write::GzEncoder::new(f, flate2::Compression::default());
            let mut builder = tar::Builder::new(gz);
            let mut header = tar::Header::new_gnu();
            let payload = b"hi from tar";
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "nested-dir/hello.txt", &payload[..])
                .unwrap();
            let gz = builder.into_inner().unwrap();
            gz.finish().unwrap().flush().unwrap();
        }

        let dest = base.join("out");
        std::fs::create_dir_all(&dest).unwrap();
        extract(&targz_path, &dest, &artifact("tar.gz")).expect("tar.gz extract");

        let extracted = dest.join("nested-dir").join("hello.txt");
        assert!(extracted.exists(), "expected {} to exist", extracted.display());
        assert_eq!(std::fs::read(&extracted).unwrap(), b"hi from tar");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn extract_rejects_unknown_archive() {
        let base = std::env::temp_dir().join(format!("cn-extract-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let f = base.join("x.bin");
        std::fs::write(&f, b"nope").unwrap();
        let err = extract(&f, &base, &artifact("rar")).unwrap_err();
        assert!(matches!(err, InstallError::Extract(_)));
        let _ = std::fs::remove_dir_all(&base);
    }
}
