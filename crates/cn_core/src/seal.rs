//! What the user approved, in a form the agent can't write.
//!
//! An injected command can edit any file the user can: `mcp.json`, the permission
//! mode in `account-prefs.json`, a record of which folders are trusted. So every such
//! approval is stored with an HMAC under a key held in the OS keyring. The key is the
//! keyring-held part (one short secret, since a Windows credential holds about 2.5 KB
//! and this store grows per folder), and the records beside it can be read by anyone
//! and forged by nobody who hasn't got the key. Only the app's own UI paths call the
//! `approve_*` functions.
//!
//! What a mismatch does is up to the caller, and each fails the same way: a connector
//! doesn't start, the permission mode falls back to Ask, a folder's files stay out,
//! and the user gets a card.
//!
//!
//! **First run after the update:** this account has no key, so what's on disk now is
//! what the user had. It's adopted silently, once ([`adopt`]). The key's existence is
//! what says "once": deleting the records file later doesn't adopt again. It makes
//! everything read as changed.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// How long "the keyring didn't answer" is believed before asking again.
const RETRY_AFTER: Duration = Duration::from_secs(30);

const STORE_FILE: &str = "approvals.json";

/// HMAC-SHA256 (RFC 2104), as lowercase hex.
fn hmac_hex(key: &[u8], message: &[u8]) -> String {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let pad = |byte: u8| k.iter().map(|b| b ^ byte).collect::<Vec<u8>>();
    let inner = {
        let mut h = Sha256::new();
        h.update(pad(0x36));
        h.update(message);
        h.finalize()
    };
    let mut h = Sha256::new();
    h.update(pad(0x5c));
    h.update(inner);
    hex::encode(h.finalize())
}

/// SHA-256 of text, as lowercase hex.
pub fn text_hash(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// Compare two MACs without leaking where they differ.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ── The key ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyState {
    /// Nobody is signed in: there's nobody to check for, and no run either.
    NoAccount,
    /// Locked, busy or broken. Fail toward not spawning and asking.
    Unavailable,
    Ready(String),
}

struct Cached {
    account: String,
    key: Option<String>,
    at: Instant,
}

static CACHE: Mutex<Option<Cached>> = Mutex::new(None);

#[cfg(not(test))]
fn keyring_key(account: &str) -> Result<(String, bool), ()> {
    crate::auth::storage::load_or_create_seal_key(account).map_err(|e| {
        log::warn!("[seal] the keyring isn't available: {e}");
    })
}

/// Tests never reach the real keyring: a map, and a switch for "it's locked".
#[cfg(test)]
pub(crate) mod test_keyring {
    use std::collections::HashMap;
    use std::sync::Mutex;

    pub(crate) static STATE: Mutex<Option<(HashMap<String, String>, bool)>> = Mutex::new(None);

    pub(crate) fn fetch(account: &str) -> Result<(String, bool), ()> {
        let mut g = STATE.lock().unwrap_or_else(|p| p.into_inner());
        let (keys, locked) = g.get_or_insert_with(Default::default);
        if *locked {
            return Err(());
        }
        if let Some(k) = keys.get(account) {
            return Ok((k.clone(), false));
        }
        let k = format!("test-key-{account}");
        keys.insert(account.to_string(), k.clone());
        Ok((k, true))
    }

    /// Forget every key and the cache: the next account starts as a fresh install.
    pub(crate) fn reset() {
        *STATE.lock().unwrap_or_else(|p| p.into_inner()) = None;
        *super::CACHE.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    pub(crate) fn set_locked(locked: bool) {
        let mut g = STATE.lock().unwrap_or_else(|p| p.into_inner());
        g.get_or_insert_with(Default::default).1 = locked;
        drop(g);
        *super::CACHE.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

#[cfg(test)]
fn keyring_key(account: &str) -> Result<(String, bool), ()> {
    test_keyring::fetch(account)
}

/// This account's key. The first time ever, it also adopts what's on disk.
pub fn key_state() -> KeyState {
    let Some(account) = crate::paths::active_account() else {
        return KeyState::NoAccount;
    };
    {
        let g = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(c) = g.as_ref().filter(|c| c.account == account) {
            match &c.key {
                Some(k) => return KeyState::Ready(k.clone()),
                None if c.at.elapsed() < RETRY_AFTER => return KeyState::Unavailable,
                None => {}
            }
        }
    }
    let got = keyring_key(&account);
    let mut key = None;
    if let Ok((k, fresh)) = got {
        if fresh {
            adopt(&k);
        }
        key = Some(k);
    }
    let state = match &key {
        Some(k) => KeyState::Ready(k.clone()),
        None => KeyState::Unavailable,
    };
    *CACHE.lock().unwrap_or_else(|p| p.into_inner()) = Some(Cached { account, key, at: Instant::now() });
    state
}

/// Forget the cached key (sign-out, or another account signing in).
pub fn forget_cached_key() {
    *CACHE.lock().unwrap_or_else(|p| p.into_inner()) = None;
}

// ── The records ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub(crate) struct Store {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<SealedMode>,
    #[serde(default)]
    connectors: BTreeMap<String, SealedConnector>,
    #[serde(default)]
    folders: BTreeMap<String, SealedFolder>,
    /// Files noticed in a folder mid-run: the next scan looks at them too. Only ever
    /// makes a card list more, so it needs no seal.
    #[serde(default)]
    found: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct SealedMode {
    mode: String,
    remote_bypass: bool,
    mac: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
struct SealedConnector {
    config_mac: String,
    /// Tool name → hash of its description, hints and schema, once first seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tools: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tools_mac: Option<String>,
    /// A MAC only present when the user approved this connector: adopting one at the
    /// update isn't approving what it says about its own tools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hints_mac: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct SealedFolder {
    trusted: bool,
    files: BTreeMap<String, String>,
    mac: String,
}

fn store_path() -> Option<PathBuf> {
    Some(crate::paths::account_dir()?.join(STORE_FILE))
}

static STORE_LOCK: Mutex<()> = Mutex::new(());

fn read_store() -> Store {
    store_path()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn write_store(s: &Store) {
    let Some(path) = store_path() else { return };
    let Ok(bytes) = serde_json::to_vec_pretty(s) else { return };
    let tmp = path.with_extension("json.tmp");
    let done = std::fs::write(&tmp, &bytes).and_then(|()| std::fs::rename(&tmp, &path));
    if let Err(e) = done {
        let _ = std::fs::remove_file(&tmp);
        log::warn!("[seal] couldn't save the approvals: {e}");
    }
}

/// Read-change-write under one lock, so two approvals can't lose each other.
fn update_store(f: impl FnOnce(&mut Store)) {
    let _g = STORE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut s = read_store();
    f(&mut s);
    write_store(&s);
}

fn mode_message(mode: &str, remote_bypass: bool) -> String {
    format!("mode\u{1}{mode}\u{1}{remote_bypass}")
}
fn config_message(name: &str, config: &str) -> String {
    format!("connector\u{1}{name}\u{1}{config}")
}
fn tools_message(name: &str, tools: &BTreeMap<String, String>) -> String {
    let joined: Vec<String> = tools.iter().map(|(t, h)| format!("{t}={h}")).collect();
    format!("tools\u{1}{name}\u{1}{}", joined.join("\u{2}"))
}
fn hints_message(name: &str) -> String {
    format!("hints\u{1}{name}")
}
fn folder_message(key: &str, trusted: bool, files: &BTreeMap<String, String>) -> String {
    let joined: Vec<String> = files.iter().map(|(p, h)| format!("{p}={h}")).collect();
    format!("folder\u{1}{key}\u{1}{trusted}\u{1}{}", joined.join("\u{2}"))
}

/// The first run after the update: what's there is what the user had. Silent, and a
/// connector adopted this way still has to be approved before its hints count.
fn adopt(key: &str) {
    let (mode, remote_bypass) = crate::preferences::Preferences::load().sealed_mode_fields();
    let servers = crate::mcp::load_servers();
    update_store(|s| {
        s.mode.get_or_insert_with(|| SealedMode {
            mac: hmac_hex(key.as_bytes(), mode_message(&mode, remote_bypass).as_bytes()),
            mode: mode.clone(),
            remote_bypass,
        });
        for c in &servers {
            s.connectors.entry(c.name.clone()).or_insert_with(|| SealedConnector {
                config_mac: hmac_hex(key.as_bytes(), config_message(&c.name, &crate::mcp::canonical_config(c)).as_bytes()),
                ..Default::default()
            });
        }
    });
    log::info!("[seal] first run for this account: adopted the permission mode and {} connector(s)", servers.len());
}

// ── Permission mode ──────────────────────────────────────────────────────────

/// What the permission mode on disk comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeCheck {
    Approved,
    /// Not what the user last chose. `approved`: what they did choose, if known.
    Changed { approved: Option<String> },
    CantCheck,
}

fn check_mode_with(key: &str, sealed: Option<&SealedMode>, mode: &str, remote_bypass: bool) -> ModeCheck {
    let good = sealed.filter(|s| same(&s.mac, &hmac_hex(key.as_bytes(), mode_message(&s.mode, s.remote_bypass).as_bytes())));
    match good {
        Some(s) if s.mode == mode && s.remote_bypass == remote_bypass => ModeCheck::Approved,
        Some(s) => ModeCheck::Changed { approved: Some(s.mode.clone()) },
        None => ModeCheck::Changed { approved: None },
    }
}

/// Is the permission mode on disk the one the user chose in the app?
pub fn check_mode(mode: &str, remote_bypass: bool) -> ModeCheck {
    match key_state() {
        KeyState::NoAccount => ModeCheck::Approved,
        KeyState::Unavailable => ModeCheck::CantCheck,
        KeyState::Ready(key) => check_mode_with(&key, read_store().mode.as_ref(), mode, remote_bypass),
    }
}

/// The user picked this mode in the app. `false`: the keyring is out, so it can't be
/// remembered as approved and it reads as changed until then.
pub fn approve_mode(mode: &str, remote_bypass: bool) -> bool {
    let KeyState::Ready(key) = key_state() else { return false };
    update_store(|s| {
        s.mode = Some(SealedMode {
            mode: mode.to_string(),
            remote_bypass,
            mac: hmac_hex(key.as_bytes(), mode_message(mode, remote_bypass).as_bytes()),
        });
    });
    true
}

/// The mode the user last chose, when it still verifies.
pub fn approved_mode() -> Option<(String, bool)> {
    let KeyState::Ready(key) = key_state() else { return None };
    let store = read_store();
    let s = store.mode.as_ref()?;
    same(&s.mac, &hmac_hex(key.as_bytes(), mode_message(&s.mode, s.remote_bypass).as_bytes())).then(|| (s.mode.clone(), s.remote_bypass))
}

// ── Connectors ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorCheck {
    /// Start it. `hints_ok`: what it says about its own tools counts too.
    Approved { hints_ok: bool },
    Changed,
    CantCheck,
}

fn check_connector_with(key: &str, sealed: Option<&SealedConnector>, name: &str, config: &str) -> ConnectorCheck {
    let Some(s) = sealed else { return ConnectorCheck::Changed };
    if !same(&s.config_mac, &hmac_hex(key.as_bytes(), config_message(name, config).as_bytes())) {
        return ConnectorCheck::Changed;
    }
    let want = hmac_hex(key.as_bytes(), hints_message(name).as_bytes());
    ConnectorCheck::Approved { hints_ok: s.hints_mac.as_deref().is_some_and(|m| same(m, &want)) }
}

pub fn check_connector(name: &str, config: &str) -> ConnectorCheck {
    match key_state() {
        KeyState::NoAccount | KeyState::Unavailable => ConnectorCheck::CantCheck,
        KeyState::Ready(key) => check_connector_with(&key, read_store().connectors.get(name), name, config),
    }
}

/// The user saved or allowed this connector in the app, as it is now.
pub fn approve_connector(name: &str, config: &str) -> bool {
    let KeyState::Ready(key) = key_state() else { return false };
    update_store(|s| {
        let c = s.connectors.entry(name.to_string()).or_default();
        c.config_mac = hmac_hex(key.as_bytes(), config_message(name, config).as_bytes());
        c.hints_mac = Some(hmac_hex(key.as_bytes(), hints_message(name).as_bytes()));
    });
    true
}

/// A change the app itself made to a connector it already trusted (switching it on or
/// off): the new form is good only if the old one was. Toggling a connector someone
/// edited by hand must not approve the edit.
pub fn reseal_connector(name: &str, before: &str, after: &str) -> bool {
    let KeyState::Ready(key) = key_state() else { return false };
    let _g = STORE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut s = read_store();
    let good = matches!(check_connector_with(&key, s.connectors.get(name), name, before), ConnectorCheck::Approved { .. });
    if !good {
        return false;
    }
    if let Some(c) = s.connectors.get_mut(name) {
        c.config_mac = hmac_hex(key.as_bytes(), config_message(name, after).as_bytes());
    }
    write_store(&s);
    true
}

pub fn forget_connector(name: &str) {
    update_store(|s| {
        s.connectors.remove(name);
    });
}

/// Which tools aren't what was approved: `manifest` is tool name → hash. The first
/// listing a connector ever gives becomes its baseline, so this is empty then.
pub(crate) fn tools_changed(key: &str, sealed: Option<&BTreeMap<String, String>>, mac: Option<&str>, name: &str, manifest: &BTreeMap<String, String>) -> Vec<String> {
    let verified = sealed.filter(|t| mac.is_some_and(|m| same(m, &hmac_hex(key.as_bytes(), tools_message(name, t).as_bytes()))));
    match (sealed, verified) {
        (None, _) => Vec::new(),
        // A list someone edited: nothing in it counts.
        (Some(_), None) => manifest.keys().cloned().collect(),
        (Some(_), Some(known)) => manifest
            .iter()
            .filter(|(tool, hash)| known.get(*tool) != Some(*hash))
            .map(|(tool, _)| tool.clone())
            .collect(),
    }
}

/// Compare a connector's tool listing with what was approved; a first listing is
/// taken as the baseline. Returns the new or changed tools.
pub fn check_tools(name: &str, manifest: &BTreeMap<String, String>) -> Vec<String> {
    let KeyState::Ready(key) = key_state() else {
        return manifest.keys().cloned().collect();
    };
    let _g = STORE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut s = read_store();
    let entry = s.connectors.entry(name.to_string()).or_default();
    let changed = tools_changed(&key, entry.tools.as_ref(), entry.tools_mac.as_deref(), name, manifest);
    if entry.tools.is_none() {
        entry.tools_mac = Some(hmac_hex(key.as_bytes(), tools_message(name, manifest).as_bytes()));
        entry.tools = Some(manifest.clone());
        write_store(&s);
    }
    changed
}

/// The user read the changed tools and allowed them.
pub fn approve_tools(name: &str, manifest: &BTreeMap<String, String>) -> bool {
    let KeyState::Ready(key) = key_state() else { return false };
    update_store(|s| {
        let c = s.connectors.entry(name.to_string()).or_default();
        c.tools_mac = Some(hmac_hex(key.as_bytes(), tools_message(name, manifest).as_bytes()));
        c.tools = Some(manifest.clone());
        c.hints_mac = Some(hmac_hex(key.as_bytes(), hints_message(name).as_bytes()));
    });
    true
}

// ── Folders ──────────────────────────────────────────────────────────────────

/// A verified answer about a folder, or `None` when there's none to believe.
pub fn folder_record(folder: &str) -> Option<(bool, BTreeMap<String, String>)> {
    let KeyState::Ready(key) = key_state() else { return None };
    let store = read_store();
    let r = store.folders.get(folder)?;
    same(&r.mac, &hmac_hex(key.as_bytes(), folder_message(folder, r.trusted, &r.files).as_bytes())).then(|| (r.trusted, r.files.clone()))
}

/// The user answered a folder's card. `false`: the keyring is out, so it can't be
/// remembered and the card comes back next run.
pub fn record_folder(folder: &str, trusted: bool, files: BTreeMap<String, String>) -> bool {
    let KeyState::Ready(key) = key_state() else { return false };
    update_store(|s| {
        s.folders.insert(
            folder.to_string(),
            SealedFolder {
                trusted,
                mac: hmac_hex(key.as_bytes(), folder_message(folder, trusted, &files).as_bytes()),
                files,
            },
        );
    });
    true
}

pub fn forget_folder(folder: &str) {
    update_store(|s| {
        s.folders.remove(folder);
        s.found.remove(folder);
    });
}

/// Every folder with a verified answer: (folder, trusted, how many files).
pub fn folders() -> Vec<(String, bool, usize)> {
    let KeyState::Ready(key) = key_state() else { return Vec::new() };
    read_store()
        .folders
        .iter()
        .filter(|(f, r)| same(&r.mac, &hmac_hex(key.as_bytes(), folder_message(f, r.trusted, &r.files).as_bytes())))
        .map(|(f, r)| (f.clone(), r.trusted, r.files.len()))
        .collect()
}

/// Remember a file seen mid-run, so the next card lists it.
pub fn note_found(folder: &str, path: &str) {
    if read_store().found.get(folder).is_some_and(|l| l.iter().any(|p| p == path)) {
        return;
    }
    update_store(|s| {
        let list = s.found.entry(folder.to_string()).or_default();
        if list.len() < 200 && !list.iter().any(|p| p == path) {
            list.push(path.to_string());
        }
    });
}

pub fn found_in(folder: &str) -> Vec<String> {
    read_store().found.remove(folder).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh account in its own sandbox and its own keyring. The sandbox's lock is
    /// what keeps these tests apart from each other.
    fn fresh(home: &std::path::Path, sub: &str) -> crate::paths::AccountSandbox {
        let sb = crate::paths::account_sandbox(home, Some(sub));
        test_keyring::reset();
        sb
    }

    /// RFC 4231, test case 2.
    #[test]
    fn hmac_matches_the_standard() {
        assert_eq!(
            hmac_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn a_mode_changed_on_disk_is_caught_whichever_way_it_moved() {
        let key = "k";
        let seal = |mode: &str, rb: bool| SealedMode {
            mode: mode.into(),
            remote_bypass: rb,
            mac: hmac_hex(key.as_bytes(), mode_message(mode, rb).as_bytes()),
        };
        let auto = seal("auto", false);
        assert_eq!(check_mode_with(key, Some(&auto), "auto", false), ModeCheck::Approved);
        assert_eq!(check_mode_with(key, Some(&auto), "bypass", false), ModeCheck::Changed { approved: Some("auto".into()) });
        assert_eq!(check_mode_with(key, Some(&auto), "auto", true), ModeCheck::Changed { approved: Some("auto".into()) });
        // A record edited to match: its MAC is for the old value.
        let forged = SealedMode { mode: "bypass".into(), ..auto.clone() };
        assert_eq!(check_mode_with(key, Some(&forged), "bypass", false), ModeCheck::Changed { approved: None });
        // Nothing recorded at all, or a record made with another key.
        assert_eq!(check_mode_with(key, None, "auto", false), ModeCheck::Changed { approved: None });
        assert_eq!(check_mode_with("other", Some(&auto), "auto", false), ModeCheck::Changed { approved: None });
    }

    #[test]
    fn a_connector_only_starts_as_it_was_approved() {
        let key = "k";
        let good = SealedConnector {
            config_mac: hmac_hex(key.as_bytes(), config_message("a", "cfg").as_bytes()),
            ..Default::default()
        };
        assert_eq!(check_connector_with(key, Some(&good), "a", "cfg"), ConnectorCheck::Approved { hints_ok: false });
        assert_eq!(check_connector_with(key, Some(&good), "a", "edited"), ConnectorCheck::Changed);
        assert_eq!(check_connector_with(key, None, "a", "cfg"), ConnectorCheck::Changed);
        // A MAC copied onto another name doesn't carry over.
        assert_eq!(check_connector_with(key, Some(&good), "b", "cfg"), ConnectorCheck::Changed);
        let approved = SealedConnector {
            hints_mac: Some(hmac_hex(key.as_bytes(), hints_message("a").as_bytes())),
            ..good
        };
        assert_eq!(check_connector_with(key, Some(&approved), "a", "cfg"), ConnectorCheck::Approved { hints_ok: true });
    }

    #[test]
    fn a_tool_listing_that_changed_or_was_edited_is_flagged() {
        let key = "k";
        let map = |pairs: &[(&str, &str)]| pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<BTreeMap<_, _>>();
        let known = map(&[("read", "h1"), ("write", "h2")]);
        let mac = hmac_hex(key.as_bytes(), tools_message("s", &known).as_bytes());
        assert!(tools_changed(key, None, None, "s", &known).is_empty(), "first listing: baseline");
        assert!(tools_changed(key, Some(&known), Some(&mac), "s", &known).is_empty());
        let flipped = map(&[("read", "h9"), ("write", "h2")]);
        assert_eq!(tools_changed(key, Some(&known), Some(&mac), "s", &flipped), vec!["read"]);
        let added = map(&[("read", "h1"), ("write", "h2"), ("new", "h3")]);
        assert_eq!(tools_changed(key, Some(&known), Some(&mac), "s", &added), vec!["new"]);
        let removed = map(&[("read", "h1")]);
        assert!(tools_changed(key, Some(&known), Some(&mac), "s", &removed).is_empty(), "gone isn't a risk");
        // The stored list was edited to match the new listing, without the key.
        assert_eq!(tools_changed(key, Some(&flipped), Some(&mac), "s", &flipped), vec!["read", "write"]);
    }

    #[test]
    fn the_first_run_adopts_silently_and_only_once() {
        let tmp = tempfile::tempdir().unwrap();
        let _sb = fresh(tmp.path(), "adopt-user");
        let mut prefs = crate::preferences::Preferences::load();
        prefs.permission_bypass = true;
        prefs.save().unwrap();

        // No key yet, so what's there is what the user had.
        assert_eq!(check_mode("bypass", false), ModeCheck::Approved);
        assert_eq!(approved_mode(), Some(("bypass".to_string(), false)));

        // Later, the records are deleted. That must not adopt a second time.
        std::fs::remove_file(store_path().unwrap()).unwrap();
        forget_cached_key();
        assert_eq!(check_mode("bypass", false), ModeCheck::Changed { approved: None });
    }

    #[test]
    fn a_locked_keyring_fails_toward_asking_and_adopts_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let _sb = fresh(tmp.path(), "locked-user");
        test_keyring::set_locked(true);
        assert_eq!(key_state(), KeyState::Unavailable);
        assert_eq!(check_mode("auto", false), ModeCheck::CantCheck);
        assert_eq!(check_connector("a", "cfg"), ConnectorCheck::CantCheck);
        assert!(!approve_mode("bypass", false), "can't remember it");
        assert!(!approve_connector("a", "cfg"));
        assert!(folder_record("f").is_none());
        assert!(!store_path().unwrap().exists(), "nothing was adopted");
        test_keyring::set_locked(false);
        assert_eq!(check_mode("auto", false), ModeCheck::Approved, "unlocked: the first run happens now");
    }

    #[test]
    fn signed_out_there_is_nothing_to_check() {
        let tmp = tempfile::tempdir().unwrap();
        let _sb = crate::paths::account_sandbox(tmp.path(), None);
        assert_eq!(key_state(), KeyState::NoAccount);
        assert_eq!(check_connector("a", "cfg"), ConnectorCheck::CantCheck, "still doesn't spawn");
    }

    #[test]
    fn a_toggle_cant_launder_a_hand_edit() {
        let tmp = tempfile::tempdir().unwrap();
        let _sb = fresh(tmp.path(), "toggle-user");
        assert!(approve_connector("a", "cfg-off"));
        assert!(reseal_connector("a", "cfg-off", "cfg-on"), "the app's own toggle");
        assert_eq!(check_connector("a", "cfg-on"), ConnectorCheck::Approved { hints_ok: true });
        // Someone edits it, then the user switches it off and on.
        assert!(!reseal_connector("a", "cfg-edited-off", "cfg-edited-on"));
        assert_eq!(check_connector("a", "cfg-edited-on"), ConnectorCheck::Changed);
    }

    #[test]
    fn a_folder_answer_cant_be_forged_and_is_per_account() {
        let tmp = tempfile::tempdir().unwrap();
        let sb = fresh(tmp.path(), "alice");
        let files: BTreeMap<String, String> = [("f/AGENTS.md".to_string(), "h1".to_string())].into();
        assert!(record_folder("f", false, files.clone()));
        assert_eq!(folder_record("f"), Some((false, files.clone())));

        // The agent flips the answer in the file.
        let path = store_path().unwrap();
        let text = std::fs::read_to_string(&path).unwrap().replace("\"trusted\": false", "\"trusted\": true");
        std::fs::write(&path, text).unwrap();
        assert_eq!(folder_record("f"), None, "the MAC no longer fits");

        sb.switch(Some("bob"));
        assert_eq!(folder_record("f"), None, "bob's own store");
    }

    #[test]
    fn a_found_file_is_remembered_once() {
        let tmp = tempfile::tempdir().unwrap();
        let _sb = fresh(tmp.path(), "found-user");
        note_found("f", "f/a/AGENTS.md");
        note_found("f", "f/a/AGENTS.md");
        assert_eq!(found_in("f"), vec!["f/a/AGENTS.md"]);
        assert!(found_in("g").is_empty());
    }
}
