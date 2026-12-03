//! On-disk store for installed tools + the lock file.
//!
//! Layout under the app data dir (`crate::paths::data_dir()`):
//! ```text
//! <data_dir>/tools/
//!   catalog.lock.json        # source of truth for what's installed
//!   scrcpy/2.4/scrcpy.exe …  # versioned per tool (atomic update + rollback)
//!   platform-tools/35.0/adb.exe …
//! ```
//!
//! The lock file is a package-lockfile-style record: id → installed version +
//! artifact sha256 + paths. Versioned install dirs mean an update downloads
//! alongside the old one, flips the lock entry, then GCs the old dir — no
//! half-overwritten installs.
//!
//! Verification: an artifact is sha256- + Ed25519-verified at install time (see
//! [`super::verify::verify_artifact`]); the extracted binaries are then trusted
//! because the signed archive was. [`verify_installed_present`] is the load-time
//! integrity check (the entrypoint still exists where the lock says). Per-file
//! re-hash-on-load is a future hardening (would require recording extracted-file
//! hashes, not just the archive hash).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::verify::VerifyError;

/// Lock-file name inside [`tools_dir`].
pub const LOCK_FILE: &str = "catalog.lock.json";

/// Managed tools root: `<data_dir>/tools/`.
pub fn tools_dir() -> PathBuf {
    crate::paths::data_dir().join("tools")
}

/// The lock file: everything currently installed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LockFile {
    /// id → installed record.
    #[serde(default)]
    pub installed: BTreeMap<String, InstalledTool>,
}

/// One installed tool's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledTool {
    /// Installed version, e.g. `"2.4"`.
    pub version: String,
    /// Install dir relative to [`tools_dir`], e.g. `"scrcpy/2.4"`.
    pub dir: String,
    /// sha256 of the downloaded artifact (matches the catalog at install time).
    pub sha256: String,
    /// Binaries this install exposes, relative to `dir`.
    #[serde(default)]
    pub bin: Vec<String>,
    /// Primary executable, relative to `dir`.
    #[serde(default)]
    pub entrypoint: Option<String>,
    /// RFC 3339 install timestamp.
    pub installed_at: String,
}

impl LockFile {
    /// Path to the lock file inside `root`.
    pub fn path_in(root: &Path) -> PathBuf {
        root.join(LOCK_FILE)
    }

    /// Load the lock from `root`, or an empty lock if it's missing/unreadable.
    /// (A corrupt lock is treated as empty rather than failing the whole Tools
    /// Center — worst case the user re-installs.)
    pub fn load_from(root: &Path) -> Self {
        match std::fs::read(Self::path_in(root)) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    /// Write the lock to `root`, creating the dir if needed.
    pub fn save_to(&self, root: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(root)?;
        let bytes =
            serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        std::fs::write(Self::path_in(root), bytes)
    }

    pub fn get(&self, id: &str) -> Option<&InstalledTool> {
        self.installed.get(id)
    }

    pub fn is_installed(&self, id: &str) -> bool {
        self.installed.contains_key(id)
    }

    /// Record (or replace) an install.
    pub fn record(&mut self, id: impl Into<String>, tool: InstalledTool) {
        self.installed.insert(id.into(), tool);
    }

    /// Remove an install from the lock, returning the old record if present.
    pub fn remove(&mut self, id: &str) -> Option<InstalledTool> {
        self.installed.remove(id)
    }
}

/// Absolute path to an installed tool's primary executable, if installed and it
/// declares an entrypoint.
pub fn entrypoint_path(root: &Path, lock: &LockFile, id: &str) -> Option<PathBuf> {
    let t = lock.get(id)?;
    let ep = t.entrypoint.as_ref()?;
    Some(root.join(&t.dir).join(ep))
}

/// Absolute paths to all binaries an installed tool exposes (for PATH-style
/// resolution by the agent's tool registry).
pub fn bin_paths(root: &Path, lock: &LockFile, id: &str) -> Vec<PathBuf> {
    match lock.get(id) {
        Some(t) => t.bin.iter().map(|b| root.join(&t.dir).join(b)).collect(),
        None => Vec::new(),
    }
}

/// Load-time integrity check: the tool's entrypoint still exists where the lock
/// says. Fail-closed for the registry — a tool whose files vanished (or whose
/// install dir was tampered into a different shape) is treated as not present.
pub fn verify_installed_present(
    root: &Path,
    lock: &LockFile,
    id: &str,
) -> Result<(), VerifyError> {
    let ep = entrypoint_path(root, lock, id)
        .ok_or_else(|| VerifyError::Io(format!("{id}: not installed or no entrypoint")))?;
    if !ep.exists() {
        return Err(VerifyError::Io(format!(
            "entrypoint missing on disk: {}",
            ep.display()
        )));
    }
    Ok(())
}

/// Delete a tool's install dir (best-effort) and drop it from the lock. The
/// caller is responsible for persisting the lock afterwards.
pub fn uninstall(root: &Path, lock: &mut LockFile, id: &str) -> std::io::Result<()> {
    if let Some(t) = lock.remove(id) {
        let dir = root.join(&t.dir);
        if dir.exists() {
            std::fs::remove_dir_all(&dir)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "cn-store-test-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    fn sample(version: &str) -> InstalledTool {
        InstalledTool {
            version: version.into(),
            dir: format!("scrcpy/{version}"),
            sha256: "abc123".into(),
            bin: vec!["scrcpy.exe".into(), "adb.exe".into()],
            entrypoint: Some("scrcpy.exe".into()),
            installed_at: "2026-05-30T00:00:00Z".into(),
        }
    }

    #[test]
    fn lock_round_trips_and_missing_is_empty() {
        let root = temp_root("rt");
        // Missing file → empty lock.
        assert!(LockFile::load_from(&root).installed.is_empty());

        let mut lock = LockFile::default();
        lock.record("scrcpy", sample("2.4"));
        lock.save_to(&root).unwrap();

        let reloaded = LockFile::load_from(&root);
        assert!(reloaded.is_installed("scrcpy"));
        assert_eq!(reloaded.get("scrcpy"), Some(&sample("2.4")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn entrypoint_and_bin_paths_resolve_under_root() {
        let root = PathBuf::from("/data/tools");
        let mut lock = LockFile::default();
        lock.record("scrcpy", sample("2.4"));
        let ep = entrypoint_path(&root, &lock, "scrcpy").unwrap();
        assert!(ep.ends_with("scrcpy/2.4/scrcpy.exe"));
        let bins = bin_paths(&root, &lock, "scrcpy");
        assert_eq!(bins.len(), 2);
        assert!(entrypoint_path(&root, &lock, "missing").is_none());
    }

    #[test]
    fn verify_present_fails_when_entrypoint_absent() {
        let root = temp_root("vp");
        let mut lock = LockFile::default();
        lock.record("scrcpy", sample("2.4"));
        // Nothing extracted on disk → fail-closed.
        assert!(verify_installed_present(&root, &lock, "scrcpy").is_err());

        // Create the entrypoint → passes.
        let dir = root.join("scrcpy/2.4");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("scrcpy.exe"), b"stub").unwrap();
        assert!(verify_installed_present(&root, &lock, "scrcpy").is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn uninstall_drops_lock_entry_and_dir() {
        let root = temp_root("un");
        let dir = root.join("scrcpy/2.4");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("scrcpy.exe"), b"stub").unwrap();
        let mut lock = LockFile::default();
        lock.record("scrcpy", sample("2.4"));

        uninstall(&root, &mut lock, "scrcpy").unwrap();
        assert!(!lock.is_installed("scrcpy"));
        assert!(!dir.exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
