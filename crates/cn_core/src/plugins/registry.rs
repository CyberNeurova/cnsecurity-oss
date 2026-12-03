//! Tool registry — resolves installed tools to managed binary paths.
//!
//! The agent's host tools (scrcpy, adb_shell, apk_analyze) currently do
//! `Command::new("scrcpy")` and rely on the **system PATH**. This registry lets
//! them prefer a **managed** install from the Tools Center, falling back to PATH
//! when the tool wasn't installed via us — so the migration is incremental and
//! never *worse* than today.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::store::{self, LockFile};

/// A read snapshot of installed tools, resolving names → managed binary paths.
pub struct ToolRegistry {
    root: PathBuf,
    lock: LockFile,
}

impl ToolRegistry {
    /// Load from the managed tools dir (`<data_dir>/tools/`).
    pub fn load() -> Self {
        let root = store::tools_dir();
        let lock = LockFile::load_from(&root);
        Self { root, lock }
    }

    /// Construct from explicit parts (tests / non-default roots).
    pub fn from_parts(root: PathBuf, lock: LockFile) -> Self {
        Self { root, lock }
    }

    /// Is a tool installed (by catalog id)?
    pub fn is_installed(&self, id: &str) -> bool {
        self.lock.is_installed(id)
    }

    /// Absolute path to a tool's primary executable, if installed AND present on
    /// disk (fail-closed: a half-deleted install resolves to `None`).
    pub fn entrypoint(&self, id: &str) -> Option<PathBuf> {
        let p = store::entrypoint_path(&self.root, &self.lock, id)?;
        p.exists().then_some(p)
    }

    /// Resolve a binary by name across all installed tools — e.g.
    /// `resolve_binary("adb")` finds `adb.exe` whether it came from the scrcpy
    /// or platform-tools install. Matches the file name or stem,
    /// case-insensitively, and only returns a path that exists on disk.
    pub fn resolve_binary(&self, name: &str) -> Option<PathBuf> {
        let want = name.to_ascii_lowercase();
        for id in self.lock.installed.keys() {
            for p in store::bin_paths(&self.root, &self.lock, id) {
                let fname = file_lower(&p, false);
                let stem = file_lower(&p, true);
                if (fname == want || stem == want) && p.exists() {
                    return Some(p);
                }
            }
        }
        None
    }

    /// Resolve a binary to a managed path if installed, else return the bare
    /// name so the OS resolves it on `PATH`. The drop-in for agent tools:
    /// `Command::new(registry.resolve_or_path("scrcpy"))`.
    pub fn resolve_or_path(&self, name: &str) -> OsString {
        match self.resolve_binary(name) {
            Some(p) => p.into_os_string(),
            None => OsString::from(name),
        }
    }

    pub fn lock(&self) -> &LockFile {
        &self.lock
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Lowercased file name (or stem) of a path.
fn file_lower(p: &Path, stem: bool) -> String {
    let part = if stem { p.file_stem() } else { p.file_name() };
    part.and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::store::InstalledTool;

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("cn-reg-test-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    fn install_stub(root: &Path, id: &str, version: &str, bins: &[&str]) -> InstalledTool {
        let dir = format!("{id}/{version}");
        let abs = root.join(&dir);
        std::fs::create_dir_all(&abs).unwrap();
        for b in bins {
            std::fs::write(abs.join(b), b"stub").unwrap();
        }
        InstalledTool {
            version: version.into(),
            dir,
            sha256: "x".into(),
            bin: bins.iter().map(|s| s.to_string()).collect(),
            entrypoint: bins.first().map(|s| s.to_string()),
            installed_at: "2026-05-30T00:00:00Z".into(),
        }
    }

    #[test]
    fn resolves_managed_binary_and_falls_back_to_path() {
        let root = temp_root("res");
        let mut lock = LockFile::default();
        lock.record("scrcpy", install_stub(&root, "scrcpy", "2.4", &["scrcpy.exe", "adb.exe"]));
        let reg = ToolRegistry::from_parts(root.clone(), lock);

        assert!(reg.is_installed("scrcpy"));
        // adb resolves to the managed path even though it came from scrcpy.
        let adb = reg.resolve_binary("adb").expect("adb should resolve");
        assert!(adb.ends_with("adb.exe") && adb.exists());
        // case-insensitive + entrypoint.
        assert!(reg.resolve_binary("SCRCPY").is_some());
        assert!(reg.entrypoint("scrcpy").is_some());
        // not installed → bare name (PATH fallback).
        assert_eq!(reg.resolve_or_path("nmap"), OsString::from("nmap"));

        let _ = std::fs::remove_dir_all(&root);
    }
}
