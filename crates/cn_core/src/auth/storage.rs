//! OS-level secure storage for CyberNeurova OAuth tokens.
//!
//! Wraps the [`keyring`] crate which talks to:
//! - **Windows:** Credential Manager (under `Generic Credentials`)
//! - **macOS:** Keychain
//! - **Linux:** libsecret (Secret Service)
//!
//! Per `OAUTH_INTEGRATION_CHECKLIST.md § 5`: tokens MUST be in OS secure
//! storage, never plaintext SQLite or registry.
//!
//! **One exception, Linux only:** when the Secret Service is MISSING (no
//! gnome-keyring / KWallet bridge — minimal installs, many non-GNOME desktops,
//! WSL), every keyring call fails, so the user could sign in but never stay
//! signed in. Then — and only then — the session goes to a private file
//! (`~/.config/cyberneurova/credentials.json`, mode 0600 in a 0700 dir), the
//! same fallback the GitHub CLI and Docker use. A working keyring is always
//! preferred and nothing is written to the file while one is available.
//!
//! **And when the keyring is present but FORGETS** (a QubesOS app-qube: no
//! graphical login unlocks/persists gnome-keyring, so a save "succeeds" into a
//! collection that is gone after a restart — "I have to sign in every time"):
//! saving the session also drops a non-secret marker; if a later start finds the
//! marker but no session in the keyring, the keyring is not durable here, and the
//! file store is used from then on (one more sign-in, then it sticks). A Qubes VM
//! uses the file store from the start (its private volume is per-qube and
//! encrypted), and `CN_CREDENTIAL_STORE=file` forces it anywhere.

use super::types::{OAuthError, TokenPair};

/// The keyring `service` identifier, from the host identity. Keeps a product's
/// tokens out of the CyberNeurova desktop's keyring entries.
fn keyring_service() -> &'static str {
    crate::identity::identity().keyring_service
}

/// A reserved keyring `account` slot that holds the *user_id of the currently
/// active session*, so on startup we know which token entry to look up first.
/// Picked with a leading `__` to make collision with a real user `sub` value
/// astronomically unlikely.
const ACTIVE_USER_ACCOUNT: &str = "__active_user_id";

/// Persist a token pair for the given user id.
///
/// The user id is the `sub` claim from `/api/oauth/userinfo` — stable per user
/// across sessions, so this acts as the keyring `account`.
pub fn save_tokens(user_id: &str, pair: &TokenPair) -> Result<(), OAuthError> {
    let json = serde_json::to_string(pair)?;
    set_secret(user_id, &json)
}

// ── Keyring with the Linux no-Secret-Service fallback ────────────────────────

/// The keyring itself is unreachable (no Secret Service), as opposed to "no
/// entry" or a real error with a working keyring.
#[cfg(target_os = "linux")]
fn keyring_unavailable(e: &keyring::Error) -> bool {
    matches!(e, keyring::Error::PlatformFailure(_) | keyring::Error::NoStorageAccess(_))
}

/// The Secret Service is THERE but refused this call: the collection is locked
/// and the unlock prompt was dismissed, timed out or failed. The session is still
/// in the keyring, so this must never read as "signed out" (it used to: the empty
/// file store answered instead, and the app showed the sign-in screen and could
/// delete the pointer).
#[cfg(target_os = "linux")]
fn keyring_locked(e: &keyring::Error) -> bool {
    matches!(e, keyring::Error::NoStorageAccess(_))
}

// ── One keyring worker, with a time limit ─────────────────────────────────────

mod keyring_worker {
    use std::sync::mpsc;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    type Job = Box<dyn FnOnce() + Send>;

    /// How long a caller waits for its call.
    pub(super) const WAIT: Duration = Duration::from_secs(20);
    /// A call running longer than this is stuck: later ones don't queue behind it.
    const STUCK: Duration = Duration::from_secs(5);

    static QUEUE: OnceLock<Mutex<mpsc::Sender<Job>>> = OnceLock::new();
    static BUSY_SINCE: Mutex<Option<Instant>> = Mutex::new(None);

    fn queue() -> mpsc::Sender<Job> {
        QUEUE
            .get_or_init(|| {
                let (tx, rx) = mpsc::channel::<Job>();
                let _ = std::thread::Builder::new().name("keyring".into()).spawn(move || {
                    for job in rx {
                        *BUSY_SINCE.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
                        job();
                        *BUSY_SINCE.lock().unwrap_or_else(|p| p.into_inner()) = None;
                    }
                });
                Mutex::new(tx)
            })
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Run `f` on the keyring thread. `None`: the keyring is busy with a stuck
    /// call, or `f` didn't finish in time.
    pub(super) fn run<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        if BUSY_SINCE.lock().unwrap_or_else(|p| p.into_inner()).is_some_and(|t| t.elapsed() > STUCK) {
            return None;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        queue()
            .send(Box::new(move || {
                let _ = tx.send(f());
            }))
            .ok()?;
        let quick = QUICK.with(|q| q.get());
        let got = rx.recv_timeout(if quick { QUICK_WAIT } else { WAIT }).ok();
        // A full wait with no answer: the keyring is stuck on an unlock prompt
        // (see `unanswered`). A quick wait proves nothing (a prompt the user is
        // typing into takes longer than 2 s).
        if got.is_none() && !quick {
            UNANSWERED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        got
    }

    static UNANSWERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// Did a call wait the whole [`WAIT`] without an answer since the last ask?
    /// Clears the flag. (Acted on only on Linux, the file-store platform.)
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn unanswered() -> bool {
        UNANSWERED.swap(false, std::sync::atomic::Ordering::Relaxed)
    }

    /// A caller that must not stall (who is signed in, asked while the app
    /// starts) waits this long, not [`WAIT`]: a locked keyring then reads as
    /// "busy, ask again", and the window opens. The call itself keeps running,
    /// so once the user unlocks the keyring, the next ask gets the answer.
    const QUICK_WAIT: Duration = Duration::from_secs(2);
    thread_local! {
        static QUICK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Run `f` with every keyring call on THIS thread capped at [`QUICK_WAIT`].
    pub(super) fn quick<T>(f: impl FnOnce() -> T) -> T {
        QUICK.with(|q| q.set(true));
        let r = f();
        QUICK.with(|q| q.set(false));
        r
    }
}

/// The keyring didn't answer: a locked keyring waiting on its unlock prompt, or a
/// previous call still stuck there. Retry later; never read as "signed out".
fn keyring_busy() -> OAuthError {
    OAuthError::Storage("the system keyring isn't answering (locked, or waiting for its password prompt); try again".into())
}

/// The engine's own unit tests never touch the real OS keychain: on macOS each
/// rebuilt test binary would ask for the keychain password, and a test must
/// never read or change the person's real sign-in. They get this map instead.
mod test_secrets {
    use std::collections::HashMap;
    use std::sync::Mutex;

    static SECRETS: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

    pub(super) fn set(account: &str, secret: Option<&str>) {
        let mut m = SECRETS.lock().unwrap_or_else(|e| e.into_inner());
        let m = m.get_or_insert_with(HashMap::new);
        match secret {
            Some(v) => m.insert(account.to_string(), v.to_string()),
            None => m.remove(account),
        };
    }

    pub(super) fn get(account: &str) -> Option<String> {
        SECRETS.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(account).cloned())
    }
}

fn set_secret(account: &str, secret: &str) -> Result<(), OAuthError> {
    if cfg!(test) {
        test_secrets::set(account, Some(secret));
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if durability::use_file_store() {
        return file_store::set(account, Some(secret));
    }
    let res = {
        let (a, v) = (account.to_string(), secret.to_string());
        match keyring_worker::run(move || keyring::Entry::new(keyring_service(), &a).and_then(|e| e.set_password(&v))) {
            Some(r) => r,
            None => {
                // Keep a save the keyring couldn't take (a rotated token). One it
                // never answered at all moves this machine to the file for good.
                #[cfg(target_os = "linux")]
                {
                    if keyring_worker::unanswered() {
                        durability::switch_to_file_store_unanswered();
                    }
                    return file_store::set(account, Some(secret));
                }
                #[cfg(not(target_os = "linux"))]
                return Err(keyring_busy());
            }
        }
    };
    match res {
        Ok(()) => {
            #[cfg(target_os = "linux")]
            {
                if account == ACTIVE_USER_ACCOUNT {
                    durability::mark_saved_to_keyring();
                }
                // The keyring holds the newest copy now; drop any file copy a
                // refused save left behind.
                let _ = file_store::set(account, None);
            }
            Ok(())
        }
        // No Secret Service, or a locked one whose prompt was dismissed: keep the
        // secret in the private file rather than lose it. A lost rotated refresh
        // token leaves the keyring holding one the server already revoked, and
        // the next refresh then signs the user out.
        #[cfg(target_os = "linux")]
        Err(e) if keyring_unavailable(&e) => {
            if keyring_locked(&e) {
                log::warn!(target: "cyberneurova::oauth", "keyring locked; save kept in the private file instead ({e})");
            }
            file_store::set(account, Some(secret))
        }
        Err(e) => Err(OAuthError::Keyring(e)),
    }
}

fn get_secret(account: &str) -> Result<Option<String>, OAuthError> {
    if cfg!(test) {
        return Ok(test_secrets::get(account));
    }
    #[cfg(target_os = "linux")]
    if durability::use_file_store() {
        return Ok(file_store::get(account));
    }
    let res = {
        let a = account.to_string();
        match keyring_worker::run(move || keyring::Entry::new(keyring_service(), &a).and_then(|e| e.get_password())) {
            Some(r) => r,
            None => {
                // Never answered at all: use the private file from now on (a
                // session kept only in the keyring then needs one sign-in, instead
                // of every launch waiting on a prompt nobody sees).
                #[cfg(target_os = "linux")]
                if keyring_worker::unanswered() {
                    durability::switch_to_file_store_unanswered();
                    return Ok(file_store::get(account));
                }
                #[cfg(target_os = "linux")]
                if let Some(s) = file_store::get(account) {
                    return Ok(Some(s));
                }
                return Err(keyring_busy());
            }
        }
    };
    match res {
        Ok(s) => Ok(Some(s)),
        #[cfg(target_os = "linux")]
        Err(keyring::Error::NoEntry) if account == ACTIVE_USER_ACCOUNT && durability::saved_to_keyring() => {
            // We saved a session here and the keyring no longer has it: it isn't
            // durable on this machine. Use the file store from now on.
            durability::switch_to_file_store();
            Ok(file_store::get(account))
        }
        // A save the keyring refused may have gone to the file (see set_secret).
        #[cfg(target_os = "linux")]
        Err(keyring::Error::NoEntry) => Ok(file_store::get(account)),
        #[cfg(not(target_os = "linux"))]
        Err(keyring::Error::NoEntry) => Ok(None),
        // Locked: a file copy is usable; otherwise it's an ERROR (retry later),
        // never "nobody is signed in".
        #[cfg(target_os = "linux")]
        Err(e) if keyring_locked(&e) => match file_store::get(account) {
            Some(s) => Ok(Some(s)),
            None => Err(OAuthError::Keyring(e)),
        },
        #[cfg(target_os = "linux")]
        Err(e) if keyring_unavailable(&e) => Ok(file_store::get(account)),
        Err(e) => Err(OAuthError::Keyring(e)),
    }
}

/// The keyring entry holding an account's seal key (`crate::seal`).
fn seal_account(user_id: &str) -> String {
    format!("__seal:{user_id}")
}

/// This account's seal key, created if it has none. `Ok((key, true))`: it was just
/// created, so this account had nothing sealed before. `Err`: the keyring is locked,
/// busy or broken, and nobody can say whether a key exists, so nothing is created.
///
/// Capped at the quick wait: this is asked on the run path, and a keyring waiting on
/// its unlock prompt must read as "can't check right now", never hold up a run.
pub fn load_or_create_seal_key(user_id: &str) -> Result<(String, bool), OAuthError> {
    keyring_worker::quick(|| {
        let account = seal_account(user_id);
        if let Some(key) = get_secret(&account)?.filter(|k| !k.trim().is_empty()) {
            return Ok((key, false));
        }
        let mut bytes = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
        let key = hex::encode(bytes);
        set_secret(&account, &key)?;
        Ok((key, true))
    })
}

fn delete_secret(account: &str) -> Result<(), OAuthError> {
    if cfg!(test) {
        test_secrets::set(account, None);
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    let _ = file_store::set(account, None); // never leave a fallback copy behind
    // Signing out clears the pointer on purpose: that must not read as "the
    // keyring forgot it" on the next start.
    #[cfg(target_os = "linux")]
    if account == ACTIVE_USER_ACCOUNT {
        durability::forget_keyring_mark();
    }
    #[cfg(target_os = "linux")]
    if durability::use_file_store() {
        return Ok(());
    }
    let res = {
        let a = account.to_string();
        match keyring_worker::run(move || keyring::Entry::new(keyring_service(), &a).and_then(|e| e.delete_credential())) {
            Some(r) => r,
            None => return Err(keyring_busy()),
        }
    };
    match res {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        #[cfg(target_os = "linux")]
        Err(e) if keyring_unavailable(&e) => Ok(()),
        Err(e) => Err(OAuthError::Keyring(e)),
    }
}

/// Is the keyring DURABLE here? Markers (non-secret) next to the file store.
#[cfg(target_os = "linux")]
mod durability {
    fn dir() -> Option<std::path::PathBuf> {
        crate::paths::config_root()
    }
    fn marker(name: &str) -> Option<std::path::PathBuf> {
        dir().map(|d| d.join(name))
    }
    const SAVED: &str = "session-in-keyring";
    const STICKY_FILE: &str = "use-file-credential-store";

    /// QubesOS VM: its keyring is rarely durable, its private volume is.
    fn in_qubes_vm() -> bool {
        std::path::Path::new("/usr/share/qubes/marker-vm").exists()
    }

    pub(super) fn decide(env: Option<&str>, sticky: bool, qubes: bool) -> bool {
        match env.map(str::trim) {
            Some(v) if v.eq_ignore_ascii_case("file") => true,
            Some(v) if v.eq_ignore_ascii_case("keyring") => false,
            _ => sticky || qubes,
        }
    }

    pub(super) fn use_file_store() -> bool {
        let env = std::env::var("CN_CREDENTIAL_STORE").ok();
        let sticky = marker(STICKY_FILE).is_some_and(|p| p.exists());
        decide(env.as_deref(), sticky, in_qubes_vm())
    }

    pub(super) fn saved_to_keyring() -> bool {
        marker(SAVED).is_some_and(|p| p.exists())
    }

    fn touch(name: &str) {
        if let (Some(d), Some(p)) = (dir(), marker(name)) {
            let _ = std::fs::create_dir_all(d);
            let _ = std::fs::write(p, b"");
        }
    }

    pub(super) fn mark_saved_to_keyring() {
        touch(SAVED);
    }

    pub(super) fn forget_keyring_mark() {
        if let Some(p) = marker(SAVED) {
            let _ = std::fs::remove_file(p);
        }
    }

    pub(super) fn switch_to_file_store() {
        log::warn!("[auth] the keyring lost the saved session between launches; storing it in the private file from now on");
        touch(STICKY_FILE);
        forget_keyring_mark();
    }

    pub(super) fn switch_to_file_store_unanswered() {
        log::warn!("[auth] the keyring didn't answer (locked, and its unlock prompt never came up); storing the session in the private file from now on");
        touch(STICKY_FILE);
    }
}

/// The private-file fallback (Linux, no Secret Service). `{account: secret}`.
#[cfg(target_os = "linux")]
mod file_store {
    use super::OAuthError;
    use std::collections::HashMap;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    fn path() -> Option<std::path::PathBuf> {
        crate::paths::config_root().map(|d| d.join("credentials.json"))
    }

    fn read() -> HashMap<String, String> {
        path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub(super) fn get(account: &str) -> Option<String> {
        read().remove(account)
    }

    /// The one account this file holds a session for (sign-out removes its
    /// entry), or `None` when it holds none or several. Never under test: the
    /// file is the real one in the user's config folder.
    pub(super) fn only_account() -> Option<String> {
        if cfg!(test) {
            return None;
        }
        let ids: Vec<String> = read().into_keys().filter(|k| k != super::ACTIVE_USER_ACCOUNT).collect();
        match ids.as_slice() {
            [one] => Some(one.clone()),
            _ => None,
        }
    }

    pub(super) fn set(account: &str, secret: Option<&str>) -> Result<(), OAuthError> {
        let Some(p) = path() else { return Ok(()) };
        let mut all = read();
        match secret {
            Some(s) => {
                all.insert(account.to_string(), s.to_string());
            }
            None => {
                if all.remove(account).is_none() {
                    return Ok(());
                }
            }
        }
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&p)
            .map_err(|e| OAuthError::Storage(format!("couldn't save the session file: {e}")))?;
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
        use std::io::Write;
        f.write_all(serde_json::to_string(&all).unwrap_or_default().as_bytes())
            .map_err(|e| OAuthError::Storage(format!("couldn't save the session file: {e}")))
    }
}

/// Do secrets on this machine sit in the private file rather than a system keyring?
/// (A Linux machine without a working Secret Service.) That file is protected only
/// by its permissions, which the user should know before storing anything there.
pub fn secrets_in_plain_file() -> bool {
    #[cfg(target_os = "linux")]
    {
        durability::use_file_store()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// A saved environment's variables, in the OS keychain like the session.
pub fn save_environment_variables(id: &str, text: &str) -> Result<(), OAuthError> {
    set_secret(&format!("env-vars:{id}"), text)
}

pub fn load_environment_variables(id: &str) -> Result<Option<String>, OAuthError> {
    get_secret(&format!("env-vars:{id}"))
}

pub fn delete_environment_variables(id: &str) -> Result<(), OAuthError> {
    delete_secret(&format!("env-vars:{id}"))
}

/// The key `browser_cookies` encrypts its file with, one per account.
pub fn save_browser_cookie_key(account: &str, text: &str) -> Result<(), OAuthError> {
    set_secret(&format!("browser-cookies:{account}"), text)
}

pub fn load_browser_cookie_key(account: &str) -> Result<Option<String>, OAuthError> {
    get_secret(&format!("browser-cookies:{account}"))
}

pub fn delete_browser_cookie_key(account: &str) -> Result<(), OAuthError> {
    delete_secret(&format!("browser-cookies:{account}"))
}

/// Load a previously-persisted token pair for the given user id, if any.
///
/// Returns `Ok(None)` if no entry exists (e.g. fresh install, after logout).
/// Returns `Err` for any I/O / parse error.
pub fn load_tokens(user_id: &str) -> Result<Option<TokenPair>, OAuthError> {
    let stored: Option<TokenPair> = match get_secret(user_id)? {
        Some(json) => Some(serde_json::from_str(&json)?),
        None => None,
    };
    // A refresh whose keyring save was refused left the rotated pair in the file
    // while the keyring kept the spent one: the newer pair wins.
    #[cfg(target_os = "linux")]
    let stored = newer_pair(
        stored,
        file_store::get(user_id).and_then(|j| serde_json::from_str::<TokenPair>(&j).ok()),
    );
    Ok(stored)
}

/// The pair issued later (later expiry: every access token lives as long).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn newer_pair(a: Option<TokenPair>, b: Option<TokenPair>) -> Option<TokenPair> {
    match (a, b) {
        (Some(a), Some(b)) => Some(if b.expires_at > a.expires_at { b } else { a }),
        (a, b) => a.or(b),
    }
}

/// Delete the stored token pair for the given user id. Used on sign-out.
///
/// Idempotent — succeeds silently if no entry exists.
pub fn delete_tokens(user_id: &str) -> Result<(), OAuthError> {
    delete_secret(user_id)
}

/// Mark a user_id as the currently active session. Used so that on app startup
/// we can find the "current" token entry without enumerating all keyring
/// entries (keyring v3 doesn't expose enumeration on Windows).
///
/// Called after a successful login.
pub fn save_active_user_id(user_id: &str) -> Result<(), OAuthError> {
    set_secret(ACTIVE_USER_ACCOUNT, user_id)?;
    account_hint::write(Some(user_id));
    Ok(())
}

/// Read the currently active session's user_id, if any. Returns `Ok(None)`
/// when no session has been established. Reads the KEYRING (and refreshes the
/// non-secret hint); to ask "who is signed in" cheaply, use [`current_user_id`].
pub fn load_active_user_id() -> Result<Option<String>, OAuthError> {
    let id = get_secret(ACTIVE_USER_ACCOUNT)?;
    if id.is_some() || crate::auth::live_user_id().is_none() {
        account_hint::write(id.as_deref());
    }
    Ok(id)
}

/// Clear the active-session pointer. Called on sign-out.
/// Idempotent — succeeds silently if no entry exists.
pub fn clear_active_user_id() -> Result<(), OAuthError> {
    let res = delete_secret(ACTIVE_USER_ACCOUNT);
    account_hint::write(None);
    res
}

/// Who is signed in, WITHOUT touching the keyring when the hint file knows.
///
/// The UI polls this every 10 s (to notice an account switch made by another
/// copy of the app), and web search, bot sections and every run asked too. Each
/// was a keyring read, and on Linux a locked login keyring shows its unlock
/// prompt on EVERY read: the "keyring keeps asking for my password" report. The
/// hint is a non-secret copy of the pointer (the account id that already names
/// `~/.cyberneurova/users/<id>/`), written whenever the pointer is saved, read or
/// cleared. With no hint yet (first start after an upgrade) this reads the
/// keyring once.
pub fn current_user_id() -> Result<Option<String>, OAuthError> {
    if let Some(id) = crate::auth::live_user_id() {
        return Ok(Some(id));
    }
    if let Some(id) = account_hint::read() {
        return Ok(id);
    }
    #[cfg(target_os = "linux")]
    if let Some(id) = file_store::only_account() {
        account_hint::write(Some(&id));
        return Ok(Some(id));
    }
    // Only the keyring knows. Don't sit on its unlock prompt: a locked keyring
    // answers "busy" within 2 s (callers retry), and a later ask succeeds once
    // the user unlocks it.
    keyring_worker::quick(load_active_user_id)
}

/// `<config>/cyberneurova/desktop-active-account`: the active account id, empty
/// when signed out, missing when unknown. Never touched by a test build.
///
/// THIS app's session only. The CLI signs in separately and keeps its own
/// pointer; when the two shared one file, a CLI logout made the desktop read as
/// signed out and a CLI login as someone else pointed the desktop's stores at
/// that account. Both apps still meet in `users/<sub>/` when signed in to the
/// same account, because `<sub>` is the same id.
mod account_hint {
    fn path() -> Option<std::path::PathBuf> {
        if cfg!(test) {
            return None;
        }
        crate::paths::config_root().map(|d| d.join("desktop-active-account"))
    }

    /// `None` = no hint (ask the keyring); `Some(None)` = signed out.
    pub(super) fn read() -> Option<Option<String>> {
        let s = std::fs::read_to_string(path()?).ok()?;
        Some(super::parse_hint(&s))
    }

    pub(super) fn write(id: Option<&str>) {
        let Some(p) = path() else { return };
        let body = id.map(str::trim).unwrap_or("");
        if std::fs::read_to_string(&p).is_ok_and(|s| s.trim() == body) {
            return;
        }
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(&p, body);
    }
}

fn parse_hint(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

#[cfg(test)]
mod pure_tests {
    use super::*;
    use crate::auth::types::{AccessToken, RefreshToken};
    use chrono::{Duration, Utc};

    fn pair(refresh: &str, mins: i64) -> TokenPair {
        TokenPair {
            access: AccessToken::new(format!("cnat_{refresh}")),
            refresh: RefreshToken::new(refresh.to_string()),
            expires_at: Utc::now() + Duration::minutes(mins),
            scopes: vec![],
        }
    }

    /// The rotated pair (later expiry) wins over the spent one, from either side.
    #[test]
    fn the_newer_token_pair_wins() {
        let (old, new) = (pair("old", 5), pair("new", 60));
        assert_eq!(newer_pair(Some(old.clone()), Some(new.clone())).unwrap().refresh.as_str(), "new");
        assert_eq!(newer_pair(Some(new.clone()), Some(old.clone())).unwrap().refresh.as_str(), "new");
        assert_eq!(newer_pair(None, Some(old.clone())).unwrap().refresh.as_str(), "old");
        assert_eq!(newer_pair(Some(old), None).unwrap().refresh.as_str(), "old");
        assert!(newer_pair(None, None).is_none());
    }

    /// A keyring call stuck (a locked keyring waiting on its prompt) makes the next
    /// ones fail fast instead of each holding a thread; once it finishes, calls
    /// work again.
    #[test]
    fn a_stuck_keyring_call_does_not_pile_up_threads() {
        assert_eq!(keyring_worker::run(|| 7), Some(7));
        let stuck = std::thread::spawn(|| keyring_worker::run(|| std::thread::sleep(std::time::Duration::from_millis(6_500))));
        std::thread::sleep(std::time::Duration::from_millis(5_600));
        let t = std::time::Instant::now();
        assert_eq!(keyring_worker::run(|| 1), None, "busy");
        assert!(t.elapsed() < std::time::Duration::from_millis(200), "failed fast, didn't queue");
        assert!(stuck.join().unwrap().is_some(), "the slow call itself finished");
        assert_eq!(keyring_worker::run(|| 2), Some(2), "free again");

        let _ = keyring_worker::unanswered();
        let stuck = std::thread::spawn(|| keyring_worker::run(|| std::thread::sleep(std::time::Duration::from_millis(3_500))));
        std::thread::sleep(std::time::Duration::from_millis(300));
        let t = std::time::Instant::now();
        assert_eq!(keyring_worker::quick(|| keyring_worker::run(|| 3)), None);
        let took = t.elapsed();
        assert!(took >= std::time::Duration::from_millis(1_800) && took < std::time::Duration::from_millis(3_000), "{took:?}");
        assert!(!keyring_worker::unanswered(), "a quick give-up proves nothing");
        assert!(stuck.join().unwrap().is_some());
        assert_eq!(keyring_worker::run(|| 4), Some(4), "and normal calls wait in full again");
    }

    #[test]
    fn a_live_session_is_who_is_signed_in() {
        crate::auth::auth_cache_put("user-live-1", &pair("r1", 60));
        assert_eq!(current_user_id().unwrap().as_deref(), Some("user-live-1"));
        crate::auth::auth_cache_clear();
        assert_ne!(current_user_id().ok().flatten().as_deref(), Some("user-live-1"), "signed out: gone");
    }

    /// An empty hint means "signed out", not "unknown".
    #[test]
    fn the_account_hint_parses() {
        assert_eq!(parse_hint(" abc\n").as_deref(), Some("abc"));
        assert_eq!(parse_hint(""), None);
        assert_eq!(parse_hint("  \n"), None);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod durability_tests {
    /// File store when forced, when the keyring proved forgetful, or in Qubes;
    /// `CN_CREDENTIAL_STORE=keyring` overrides the automatic choices.
    #[test]
    fn the_store_choice() {
        use super::durability::decide;
        assert!(!decide(None, false, false), "the keyring by default");
        assert!(decide(None, true, false), "sticky after the keyring forgot");
        assert!(decide(None, false, true), "Qubes VM");
        assert!(decide(Some("file"), false, false));
        assert!(!decide(Some("keyring"), true, true));
        assert!(!decide(Some("junk"), false, false));
    }
}

#[cfg(test)]
mod tests {
    // Note: these tests touch the actual OS keyring, which on CI can be
    // unavailable / require user interaction. Mark them ignored by default.
    // Run locally with: cargo test -p cn_core -- --ignored cyberneurova_storage
    use super::*;
    use crate::auth::types::{AccessToken, RefreshToken};
    use chrono::{Duration, Utc};

    fn sample_pair() -> TokenPair {
        TokenPair {
            access: AccessToken::new("cnat_test_storage_roundtrip_token".to_string()),
            refresh: RefreshToken::new("cnrt_test_storage_roundtrip_refresh".to_string()),
            expires_at: Utc::now() + Duration::hours(1),
            scopes: vec!["profile".into(), "read:chats".into()],
        }
    }

    #[test]
    #[ignore = "touches OS keyring; run manually"]
    fn round_trip_save_load_delete() {
        let user_id = "test-user-storage-roundtrip";
        let pair = sample_pair();

        save_tokens(user_id, &pair).expect("save failed");
        let loaded = load_tokens(user_id).expect("load failed").expect("none");

        assert_eq!(loaded.access.as_str(), pair.access.as_str());
        assert_eq!(loaded.refresh.as_str(), pair.refresh.as_str());
        assert_eq!(loaded.scopes, pair.scopes);

        delete_tokens(user_id).expect("delete failed");
        assert!(load_tokens(user_id).expect("load after delete").is_none());
    }

    #[test]
    #[ignore = "touches OS keyring; run manually"]
    fn delete_is_idempotent_when_absent() {
        let user_id = "test-user-never-existed";
        delete_tokens(user_id).expect("delete should be no-op for missing entry");
    }

    #[test]
    #[ignore = "touches OS keyring; run manually"]
    fn active_user_id_round_trip() {
        clear_active_user_id().expect("pre-clear");
        assert!(
            load_active_user_id().expect("load empty").is_none(),
            "active user id should be empty at start"
        );

        save_active_user_id("user_active_test").expect("save");
        assert_eq!(
            load_active_user_id().expect("load after save"),
            Some("user_active_test".into())
        );

        clear_active_user_id().expect("clear");
        assert!(load_active_user_id().expect("load after clear").is_none());
    }

    #[test]
    #[ignore = "touches OS keyring; run manually"]
    fn clear_active_user_id_is_idempotent() {
        clear_active_user_id().expect("first clear");
        clear_active_user_id().expect("second clear should be no-op");
    }
}
