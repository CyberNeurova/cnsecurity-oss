//! Portable data + cache directories for the desktop app.
//!
//! `cn_core` is UI-framework-free, so it resolves these paths itself rather than
//! taking them from the Tauri host. [`data_dir`] is the durable home for things
//! like the installed-tools catalog; [`cache_dir`] is a disposable per-chat /
//! recents / userinfo cache that a "Clear cache" action may wipe. Both are keyed
//! off the app id below and are stable across the app's surfaces.

use std::path::PathBuf;

/// The PATH a login shell sets up, on macOS and Linux (`None` on Windows, or
/// when it can't be read). Used for every command and connector the agent runs.
///
/// An app opened from the Dock or a desktop launcher inherits a bare PATH
/// (`/usr/bin:/bin:/usr/sbin:/sbin`), not the user's terminal setup, so tools
/// installed with Homebrew, nvm, pyenv, cargo… weren't found: on the owner's Mac
/// `npx` and `node` failed every run until the agent found /opt/homebrew/bin
/// itself. Read once from `$SHELL -l -i`, bounded to a few seconds, and merged
/// with the app's own PATH.
pub fn login_path() -> Option<&'static str> {
    static P: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    P.get_or_init(read_login_path).as_deref()
}

#[cfg(windows)]
fn read_login_path() -> Option<String> {
    None
}

#[cfg(not(windows))]
fn read_login_path() -> Option<String> {
    use std::process::{Command, Stdio};
    let shell = std::env::var("SHELL").ok().filter(|s| s.starts_with('/')).unwrap_or_else(|| "/bin/bash".into());
    let mut child = Command::new(&shell)
        .args(["-l", "-i", "-c", "printf '__CN_PATH__%s__CN_END__' \"$PATH\""])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    // An interactive profile can hang (a prompt, a slow plugin manager): give up.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                log::warn!("[paths] reading the login shell's PATH timed out; using the app's own");
                return None;
            }
        }
    }
    let mut out = String::new();
    std::io::Read::read_to_string(child.stdout.as_mut()?, &mut out).ok()?;
    let login = out.split("__CN_PATH__").nth(1)?.split("__CN_END__").next()?.trim().to_string();
    if login.is_empty() {
        return None;
    }
    let own = std::env::var("PATH").unwrap_or_default();
    let merged = merge_path(&login, &own);
    log::info!("[paths] using the login shell's PATH ({} entries)", merged.split(':').count());
    Some(merged)
}

/// `first`'s entries, then any of `then`'s it lacks (order kept, no repeats).
#[cfg_attr(windows, allow(dead_code))]
fn merge_path(first: &str, then: &str) -> String {
    let mut seen = std::collections::HashSet::new();
    first
        .split(':')
        .chain(then.split(':'))
        .filter(|p| !p.is_empty() && seen.insert(p.to_string()))
        .collect::<Vec<_>>()
        .join(":")
}

/// App-id components for the CyberNeurova desktop binary. These are persisted on
/// disk as directory names and MUST NOT change once established, or existing user
/// data is orphaned. (Unused on macOS, which resolves a home-dir dotfile instead.)
#[cfg_attr(target_os = "macos", allow(dead_code))]
const QUALIFIER: &str = "ai";
#[cfg_attr(target_os = "macos", allow(dead_code))]
const ORGANIZATION: &str = "cyberneurova";

/// Returns the directory where durable portable user data is stored — the
/// appropriate home for things like the installed-tools catalog.
///
/// - Windows: `%LOCALAPPDATA%\cyberneurova\CyberNeurova\data`
/// - Linux:   `$XDG_DATA_HOME/cyberneurova/data` (or the platform default)
/// - macOS:   `~/.cyberneurova` (a home-dir dotfile, matching the app's
///   on-device ethos)
pub fn data_dir() -> PathBuf {
    let id = crate::identity::identity();
    if let Some(home) = cn_home_override() {
        return home.join("data");
    }
    #[cfg(target_os = "macos")]
    {
        let dir = dirs::home_dir().unwrap_or_default().join(id.home_dir_name);
        // One-time migration for the original desktop identity only. A product
        // with its own identity must not adopt an unrelated app's data.
        if id.app_id == "cyberneurova" {
            let legacy = dirs::home_dir().unwrap_or_default().join(".warp-oss");
            if legacy.is_dir() && !dir.exists() {
                let _ = std::fs::rename(&legacy, &dir);
            }
        }
        dir
    }

    #[cfg(not(target_os = "macos"))]
    {
        directories::ProjectDirs::from(QUALIFIER, ORGANIZATION, id.data_dir_application)
            .map(|dirs| dirs.data_dir().to_owned())
            .unwrap_or_default()
    }
}

/// The folder holding the desktop app's `app.log` (+ `app.log.1`): Windows
/// `%LOCALAPPDATA%\CyberNeurova\logs`, else the platform's local data dir. The
/// host writes there; `AppGuide health` reads it so the agent can report on its
/// own harness.
pub fn logs_dir() -> PathBuf {
    let id = crate::identity::identity();
    if let Some(home) = cn_home_override() {
        return home.join("logs");
    }
    std::env::var("LOCALAPPDATA")
        .ok()
        .map(PathBuf::from)
        .or_else(dirs::data_local_dir)
        .unwrap_or_else(std::env::temp_dir)
        .join(id.logs_dir_name)
        .join("logs")
}

/// Returns the app's local **cache** root — the disposable per-chat JSON cache +
/// recents + cached userinfo snapshot. This is a throw-away cache (chats are
/// re-fetched from the server on demand), NOT user data or preferences, so it is
/// safe for a "Clear cache" action to wipe. Per OS:
/// - Windows : `%LOCALAPPDATA%\cyberneurova\cyberneurova` (cache dir)
/// - macOS   : `~/Library/Caches/cyberneurova`
/// - Linux   : `$XDG_CACHE_HOME/cyberneurova`
///
/// Distinct from [`crate::preferences`] (which lives under `config_dir`, never
/// the cache) and from [`data_dir`] (the durable installed-tools catalog) — so
/// clearing the cache never touches preferences, the keyring, or user data.
///
/// Returns `None` only when the OS can't resolve a cache directory at all.
pub fn cache_dir() -> Option<PathBuf> {
    if let Some(home) = cn_home_override() {
        return Some(home.join("cache"));
    }
    dirs::cache_dir().map(|p| p.join(crate::identity::identity().cache_dir_name))
}

// ── Per-account storage root ─────────────────────────────────────────────────
//
// Account switch audit: signing out of A and
// in as B on the same OS user used to leave every per-MACHINE store (schedules,
// routines, methods, memory, connectors with their secrets, Remote Control rooms,
// open runs, deferred items, recent folders, safety prefs) visible to B — and A's
// schedules kept firing under B's token. Account-scoped stores now live under
// `~/.cyberneurova/users/<sub>/`, resolved through [`account_dir`].
//
// When nobody is signed in, [`account_dir`] is `None` and every account-scoped
// store reads as EMPTY and refuses to write. That is the contract callers rely on.

use std::path::Path;
use std::sync::Mutex;

/// `~/.cyberneurova` — the user-level root. `$CN_HOME` overrides it.
///
/// `CN_HOME` is a TEST/DEV sandbox: when it is set the legacy config root moves
/// under it too ([`config_root`]) and the active account is never read from the
/// OS keyring (it comes only from [`on_account_changed`]), so a test can never
/// touch the developer's real files or session.
pub fn cn_home() -> Option<PathBuf> {
    if let Some(h) = cn_home_override() {
        return Some(h);
    }
    dirs::home_dir().map(|h| h.join(crate::identity::identity().home_dir_name))
}

fn cn_home_override() -> Option<PathBuf> {
    std::env::var_os("CN_HOME")
        .filter(|v| !v.to_string_lossy().trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| STATE_ROOT.read().unwrap_or_else(|e| e.into_inner()).clone())
}

static STATE_ROOT: std::sync::RwLock<Option<PathBuf>> = std::sync::RwLock::new(None);

/// Put ALL of the engine's local state (data, config, cache, logs, per-account
/// stores) under `root`, instead of the user-level folders an app on someone's
/// own machine uses (`~/.<app>`, the OS config and cache dirs).
///
/// A server calls this at startup with a folder it owns. It is not a user's
/// app: it has no home folder to keep things in, no signed-in account and no
/// keyring, and what it stores belongs to its jobs. `$CN_HOME`, when set, still
/// wins (tests, and an operator's explicit choice).
pub fn set_state_root(root: PathBuf) {
    *STATE_ROOT.write().unwrap_or_else(|e| e.into_inner()) = Some(root);
}

/// `config_dir()/cyberneurova` — where `preferences.json` and the pre-split
/// (legacy, machine-wide) stores live. Under `$CN_HOME` this is `$CN_HOME/config`.
pub fn config_root() -> Option<PathBuf> {
    if let Some(h) = cn_home_override() {
        return Some(h.join("config"));
    }
    dirs::config_dir().map(|d| d.join(crate::identity::identity().config_dir_name))
}

/// The in-process cache of who is signed in. `None` = not resolved yet (the next
/// [`account_dir`] reads the keyring pointer once). `ready_dir` remembers which
/// user dir has already been migrated/created this process, so the hot path is a
/// mutex + a path join, never a keyring or filesystem probe.
struct ActiveAccount {
    sub: Option<String>,
    ready_dir: Option<PathBuf>,
    /// The lookup couldn't answer (a locked or busy keyring), so `sub: None`
    /// means "unknown", not "signed out": the next call asks again. Caching it
    /// left a signed-in user signed out of their stores until a restart.
    unknown: bool,
}

static ACTIVE: Mutex<Option<ActiveAccount>> = Mutex::new(None);

/// THE hook for sign-in / sign-out: call with the new user's `sub` after a
/// successful login (after the keyring pointer is saved) and with `None` on
/// logout (after the pointer is cleared). Every account-scoped path resolves
/// against it from the next call on; nothing re-reads the keyring.
///
/// In-memory caches that hold account data live in the host; each is keyed by
/// the path it was loaded from (so it reloads by itself when the account
/// changes) and also exposes an explicit reset — see the account-switch doc.
pub fn on_account_changed(new_sub: Option<&str>) {
    set_active_account(new_sub.map(str::to_string));
}

/// Set (or clear) the cached active account. See [`on_account_changed`].
pub fn set_active_account(sub: Option<String>) {
    let sub = sub.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let mut g = ACTIVE.lock().unwrap_or_else(|p| p.into_inner());
    *g = Some(ActiveAccount { sub, ready_dir: None, unknown: false });
}

/// Forget the cached account so the next resolution re-reads the keyring
/// pointer (outside a `CN_HOME` sandbox).
pub fn invalidate_active_account() {
    let mut g = ACTIVE.lock().unwrap_or_else(|p| p.into_inner());
    *g = None;
}

/// The signed-in user's id, from the cache (resolving it once if needed).
pub fn active_account() -> Option<String> {
    let mut g = ACTIVE.lock().unwrap_or_else(|p| p.into_inner());
    resolve_locked(&mut g).sub.clone()
}

fn resolve_locked(g: &mut Option<ActiveAccount>) -> &mut ActiveAccount {
    if g.as_ref().is_some_and(|a| a.unknown) {
        *g = None;
    }
    g.get_or_insert_with(|| match read_active_pointer() {
        Ok(sub) => ActiveAccount { sub, ready_dir: None, unknown: false },
        Err(()) => ActiveAccount { sub: None, ready_dir: None, unknown: true },
    })
}

/// The keyring pointer — never under `cfg(test)` or a `CN_HOME` sandbox.
/// `Err` = it couldn't be read right now (try again later), not "signed out".
fn read_active_pointer() -> Result<Option<String>, ()> {
    if cfg!(test) || cn_home_override().is_some() {
        return Ok(None);
    }
    crate::auth::storage::current_user_id()
        .map(|id| id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
        .map_err(|e| log::warn!("[account] couldn't tell who is signed in yet: {e}"))
}

/// `~/.cyberneurova/users/<sub>/` for the signed-in user, created (and, the first
/// time on this machine, seeded from the legacy machine-wide stores — see
/// [`migrate_legacy_into`]) on first use. `None` when nobody is signed in:
/// account-scoped stores must then read nothing and write nothing.
pub fn account_dir() -> Option<PathBuf> {
    let mut g = ACTIVE.lock().unwrap_or_else(|p| p.into_inner());
    let acct = resolve_locked(&mut g);
    let sub = acct.sub.clone()?;
    let home = cn_home()?;
    let dir = home.join("users").join(account_dir_name(&sub));
    if acct.ready_dir.as_deref() != Some(dir.as_path()) {
        // Under the lock on purpose: two first callers must not both migrate.
        match config_root() {
            Some(cfg) => migrate_legacy_into(&home, &cfg, &dir),
            None => {
                if let Err(e) = std::fs::create_dir_all(&dir) {
                    log::warn!("[account] could not create {}: {e}", dir.display());
                }
            }
        }
        acct.ready_dir = Some(dir.clone());
    }
    Some(dir)
}

/// A filesystem-safe, collision-free directory name for a user id.
///
/// Ids are normally lowercase UUID-ish strings and pass through unchanged. Any
/// other character, an uppercase letter (Windows folds case, so `Ab` and `ab`
/// would share a folder), a leading/trailing dot, a Windows device name or an
/// over-long id is rewritten AND suffixed with a stable hash of the raw id, so
/// two different ids can never land in the same folder.
pub fn account_dir_name(sub: &str) -> String {
    const MAX: usize = 96;
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
        "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    let mut out = String::with_capacity(sub.len());
    let mut changed = false;
    for c in sub.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' || c == '.' {
            out.push(c);
        } else if c.is_ascii_uppercase() {
            out.push(c.to_ascii_lowercase());
            changed = true;
        } else {
            out.push('_');
            changed = true;
        }
    }
    if out.starts_with('.') || out.ends_with('.') {
        out = out.trim_matches('.').to_string();
        changed = true;
    }
    if out.chars().count() > MAX {
        out = out.chars().take(MAX).collect();
        changed = true;
    }
    let stem = out.split('.').next().unwrap_or("").to_ascii_uppercase();
    if out.is_empty() || RESERVED.contains(&stem.as_str()) {
        changed = true;
    }
    if !changed {
        return out;
    }
    let prefix = if out.is_empty() { "user".to_string() } else { out };
    format!("{prefix}-{:016x}", fnv1a64(sub.as_bytes()))
}

/// FNV-1a 64 — stable across Rust versions (unlike `DefaultHasher`), which a
/// folder name on disk needs.
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// The marker a user dir carries once migration has been decided for it.
pub const MIGRATED_MARKER: &str = ".migrated";

/// Legacy machine-wide FILES under [`config_root`] that move into the first
/// account's folder (same file name there).
pub const LEGACY_CONFIG_FILES: [&str; 7] = [
    "schedules.json",
    "routines.json",
    "mcp.json",
    "remote-sessions.json",
    "open-runs.json",
    "deferred-items.json",
    "recent-workdirs.json",
];

/// Legacy machine-wide DIRS under [`cn_home`] that move into the first account's
/// folder (same name there): saved methods and per-project memory.
pub const LEGACY_HOME_DIRS: [&str; 2] = ["methods", "projects"];

/// One-time seeding of a user dir from the pre-split machine-wide stores.
///
/// The rule: the FIRST account to resolve its folder after the upgrade — on a
/// machine where no `users/*/.migrated` exists yet, i.e. the current owner — gets
/// every legacy store MOVED into its folder (and the account-scoped prefs COPIED
/// out of the global `preferences.json` into `account-prefs.json`). Every later,
/// different account starts clean. The marker makes this run once per user dir.
///
/// Never fatal: each failure is logged and the rest carries on, and the marker
/// is written regardless — a missing marker would let the NEXT account be
/// treated as "first" and receive the owner's data.
pub fn migrate_legacy_into(home: &Path, config: &Path, user_dir: &Path) {
    let marker = user_dir.join(MIGRATED_MARKER);
    if marker.exists() {
        return;
    }
    if let Err(e) = std::fs::create_dir_all(user_dir) {
        log::warn!("[account] could not create {}: {e}", user_dir.display());
        return;
    }
    let someone_else_migrated = std::fs::read_dir(home.join("users"))
        .map(|rd| {
            rd.flatten()
                .any(|e| e.path() != user_dir && e.path().join(MIGRATED_MARKER).exists())
        })
        .unwrap_or(false);

    let note = if someone_else_migrated {
        "clean: another account on this machine received the pre-split data\n"
    } else {
        let mut moved = 0usize;
        for name in LEGACY_CONFIG_FILES {
            moved += move_path(&config.join(name), &user_dir.join(name)) as usize;
        }
        for name in LEGACY_HOME_DIRS {
            moved += move_path(&home.join(name), &user_dir.join(name)) as usize;
        }
        crate::preferences::seed_account_prefs_from_legacy(
            &config.join("preferences.json"),
            &user_dir.join(crate::preferences::ACCOUNT_PREFS_FILE),
        );
        log::info!(
            "[account] first account on this machine: moved {moved} legacy store(s) into {}",
            user_dir.display()
        );
        "first: the pre-split machine-wide stores were moved here\n"
    };
    if let Err(e) = std::fs::write(&marker, note) {
        log::warn!("[account] could not write {}: {e}", marker.display());
    }
}

/// Move a file or directory; `false` if there was nothing to move, the
/// destination already exists (never clobber), or it failed (logged).
fn move_path(src: &Path, dest: &Path) -> bool {
    if !src.exists() || dest.exists() {
        return false;
    }
    if let Some(parent) = dest.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::rename(src, dest).is_ok() {
        return true;
    }
    // Rename can fail across volumes (or on a locked file): copy, then remove.
    let is_dir = src.is_dir();
    let copied = if is_dir { copy_dir(src, dest) } else { std::fs::copy(src, dest).map(|_| ()) };
    match copied {
        Ok(()) => {
            let removed = if is_dir { std::fs::remove_dir_all(src) } else { std::fs::remove_file(src) };
            if let Err(e) = removed {
                log::warn!("[account] copied {} but could not remove it: {e}", src.display());
            }
            true
        }
        Err(e) => {
            log::warn!("[account] could not move {} -> {}: {e}", src.display(), dest.display());
            false
        }
    }
}

fn copy_dir(src: &Path, dest: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dest)?;
    for e in std::fs::read_dir(src)? {
        let e = e?;
        let to = dest.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_dir(&e.path(), &to)?;
        } else {
            std::fs::copy(e.path(), &to)?;
        }
    }
    Ok(())
}

/// Test fixture (also used by the host's tests, so it is always compiled): points
/// `CN_HOME` at `home`, sets the active account, and holds a process-wide lock so
/// tests that do this never interleave. Dropping it restores both.
#[doc(hidden)]
pub struct AccountSandbox {
    prev_home: Option<std::ffi::OsString>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[doc(hidden)]
pub fn account_sandbox(home: &Path, sub: Option<&str>) -> AccountSandbox {
    static LOCK: Mutex<()> = Mutex::new(());
    let lock = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let prev_home = std::env::var_os("CN_HOME");
    std::env::set_var("CN_HOME", home);
    set_active_account(sub.map(str::to_string));
    AccountSandbox { prev_home, _lock: lock }
}

impl AccountSandbox {
    /// Switch account inside the sandbox (simulates sign-out / sign-in).
    pub fn switch(&self, sub: Option<&str>) {
        set_active_account(sub.map(str::to_string));
    }
}

impl Drop for AccountSandbox {
    fn drop(&mut self) {
        invalidate_active_account();
        match self.prev_home.take() {
            Some(v) => std::env::set_var("CN_HOME", v),
            None => std::env::remove_var("CN_HOME"),
        }
    }
}

#[cfg(test)]
mod account_tests {
    use super::*;

    #[test]
    fn signed_out_has_no_account_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let sb = account_sandbox(tmp.path(), None);
        assert!(account_dir().is_none());
        sb.switch(Some("   "));
        assert!(account_dir().is_none(), "a blank id is nobody");
        sb.switch(Some("abc-123"));
        let d = account_dir().expect("signed in");
        assert_eq!(d, tmp.path().join("users").join("abc-123"));
        assert!(d.is_dir());
        sb.switch(None);
        assert!(account_dir().is_none(), "sign-out drops it immediately");
    }

    #[test]
    fn dir_names_are_safe_and_collision_free() {
        assert_eq!(account_dir_name("3f2a-uuid_1.x"), "3f2a-uuid_1.x");
        for raw in ["../etc", "a/b", "a\\b", "C:x", "CON", "nul.txt", ".hidden", "", "Ab"] {
            let n = account_dir_name(raw);
            assert!(!n.is_empty() && !n.starts_with('.'), "{raw:?} -> {n:?}");
            assert!(
                n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.".contains(c)),
                "{raw:?} -> {n:?}"
            );
        }
        assert_ne!(account_dir_name("a/b"), account_dir_name("a_b"));
        assert_ne!(account_dir_name("Ab"), account_dir_name("ab"));
        assert_ne!(account_dir_name("a/b"), account_dir_name("a\\b"));
        assert!(account_dir_name(&"x".repeat(500)).len() < 120);
        // Non-Latin ids never slice mid-char (pitfall 1).
        let n = account_dir_name("用户-账号");
        assert!(n.ends_with(&format!("{:016x}", fnv1a64("用户-账号".as_bytes()))));
    }

    /// The CLI computes the same folder names; these are
    /// the standard FNV-1a 64 vectors both sides pin, so neither can drift.
    #[test]
    fn dir_name_hash_matches_the_clis() {
        assert_eq!(format!("{:016x}", fnv1a64(b"")), "cbf29ce484222325");
        assert_eq!(format!("{:016x}", fnv1a64(b"a")), "af63dc4c8601ec8c");
        assert_eq!(format!("{:016x}", fnv1a64(b"foobar")), "85944171f73967e8");
        assert_eq!(account_dir_name("6ad46912560edeca70f3b39b"), "6ad46912560edeca70f3b39b");
        assert_eq!(account_dir_name("Ab"), format!("ab-{:016x}", fnv1a64(b"Ab")));
    }

    fn seed_legacy(home: &Path) {
        let cfg = home.join("config");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("schedules.json"), "[{\"owner\":true}]").unwrap();
        std::fs::write(cfg.join("mcp.json"), "[]").unwrap();
        std::fs::write(
            cfg.join("preferences.json"),
            r#"{"version":1,"language":"es","remote_control":true,"permission_bypass":true}"#,
        )
        .unwrap();
        std::fs::create_dir_all(home.join("methods").join("general")).unwrap();
        std::fs::write(home.join("methods").join("general").join("m.md"), "# M").unwrap();
        std::fs::create_dir_all(home.join("projects").join("k").join("memory")).unwrap();
    }

    #[test]
    fn first_account_gets_the_legacy_data_and_a_second_starts_clean() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        seed_legacy(home);
        let sb = account_sandbox(home, Some("owner"));
        let a = account_dir().unwrap();
        assert_eq!(std::fs::read_to_string(a.join("schedules.json")).unwrap(), "[{\"owner\":true}]");
        assert!(a.join("mcp.json").is_file());
        assert!(a.join("methods").join("general").join("m.md").is_file());
        assert!(a.join("projects").join("k").join("memory").is_dir());
        assert!(a.join(MIGRATED_MARKER).is_file());
        assert!(!home.join("config").join("schedules.json").exists(), "moved, not copied");
        assert!(!home.join("methods").exists());
        // The safety prefs were copied out for the owner.
        let p = crate::preferences::Preferences::load();
        assert!(p.remote_control && p.permission_bypass, "owner keeps their consent prefs");
        assert_eq!(p.language, "es", "machine prefs stay global");

        // A legacy file that reappears later (an old build wrote it) must NOT be
        // handed to a different account.
        std::fs::write(home.join("config").join("routines.json"), "[\"late\"]").unwrap();
        sb.switch(Some("someone-else"));
        let b = account_dir().unwrap();
        assert_ne!(a, b);
        assert!(b.join(MIGRATED_MARKER).is_file());
        for f in LEGACY_CONFIG_FILES {
            assert!(!b.join(f).exists(), "{f} leaked into the second account");
        }
        assert!(!b.join("methods").exists() && !b.join("projects").exists());
        let p = crate::preferences::Preferences::load();
        assert!(!p.remote_control && !p.permission_bypass, "B starts with default consent");
        assert_eq!(p.language, "es");
        assert!(home.join("config").join("routines.json").exists(), "left alone");

        // Back to the owner: idempotent — nothing re-runs, the late file stays put.
        sb.switch(Some("owner"));
        assert_eq!(account_dir().unwrap(), a);
        assert!(!a.join("routines.json").exists());
        assert!(a.join("schedules.json").is_file());
        assert!(crate::preferences::Preferences::load().remote_control);
    }

    #[test]
    fn migration_is_idempotent_and_never_clobbers() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        seed_legacy(home);
        let cfg = home.join("config");
        let dir = home.join("users").join("u1");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("schedules.json"), "[\"mine\"]").unwrap();
        migrate_legacy_into(home, &cfg, &dir);
        assert_eq!(std::fs::read_to_string(dir.join("schedules.json")).unwrap(), "[\"mine\"]");
        assert!(cfg.join("schedules.json").exists(), "a clash leaves the source in place");
        assert!(dir.join("mcp.json").exists());
        // Second call: a no-op even though a legacy file is still there.
        std::fs::write(cfg.join("open-runs.json"), "[]").unwrap();
        migrate_legacy_into(home, &cfg, &dir);
        assert!(!dir.join("open-runs.json").exists());
        assert!(cfg.join("open-runs.json").exists());
    }

    /// The login shell's entries come first; the app's own are kept after them,
    /// with no repeats.
    #[test]
    fn the_login_path_is_merged_with_the_apps() {
        assert_eq!(
            merge_path("/opt/homebrew/bin:/usr/bin:/bin", "/usr/bin:/bin:/usr/sbin"),
            "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin"
        );
        assert_eq!(merge_path("", "/usr/bin"), "/usr/bin");
    }

    /// On Linux/macOS a login shell is read for real (WSL / CI); never empty.
    #[cfg(not(windows))]
    #[test]
    fn a_login_path_is_read_on_unix() {
        if let Some(p) = login_path() {
            assert!(p.contains("/usr/bin") || p.contains("/bin"), "{p}");
        }
    }
}
