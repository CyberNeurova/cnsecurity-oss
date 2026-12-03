//! Keep cookies: the built-in browser's cookies, carried from one launch to the next.
//!
//! The browser's profile stays new per launch (see `browser_cdp::unique_profile_dir`:
//! a shared profile is what collides with a second copy or a zombie). So nothing of the
//! profile is kept. At launch the cookies are set from this file over CDP, and while the
//! browser runs they're read back the same way.
//!
//! What's kept is [`KeptCookie`] and nothing else. Saved passwords aren't read, imported
//! or written here: they live in a profile's `Login Data`, which is never copied, and
//! the user's own browser's profile is never opened at all.
//!
//! The file is encrypted, with the key in the system keychain, so a tool reading the
//! file gets noise. There's no plain fallback: no key means nothing is saved. Nothing
//! here takes a tool's arguments, and the `AppSettings` tool has no switch for it.
//!
//! The file existing is what "on" means, per account: one switch that can't disagree
//! with what's on disk, and that doesn't follow the account to another computer.

use std::path::{Path, PathBuf};

use ring::aead::{Aad,LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

const JAR_FILE: &str = "browser-cookies.bin";
const MAGIC: &[u8] = b"CNCK1";
const AAD: &[u8] = b"cyberneurova browser cookies";
const KEY_LEN: usize = 32;

/// One cookie as it's stored: what a browser needs to send it again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeptCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    /// Seconds since the epoch; `None` is a session cookie. Those are kept too, or most
    /// sign-ins would end at every quit, as this browser's window never stays open.
    pub expires: Option<f64>,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
}

fn jar_path() -> Option<PathBuf> {
    crate::paths::account_dir().map(|d| d.join(JAR_FILE))
}

/// Whether this account keeps the built-in browser's cookies. Always off under test, so
/// a developer's own switch can't change what the engine's tests do.
pub fn is_on() -> bool {
    !cfg!(test) && jar_path().is_some_and(|p| p.is_file())
}

/// Where they're kept, for the user to read.
pub fn stored_at() -> Option<String> {
    jar_path().map(|p| p.to_string_lossy().into_owned())
}

/// The keychain entry's name: one key per account.
fn key_account() -> Option<String> {
    let dir = crate::paths::account_dir()?;
    Some(dir.file_name()?.to_string_lossy().into_owned())
}

type KeyCache = std::sync::Mutex<Option<(String, [u8; KEY_LEN])>>;

/// The keychain is read once per account: an unlock prompt per save would be unbearable.
fn key_cache() -> &'static KeyCache {
    static CACHE: std::sync::OnceLock<KeyCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(Default::default)
}

fn decode_key(text: &str) -> Option<[u8; KEY_LEN]> {
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD.decode(text.trim()).ok()?;
    raw.try_into().ok()
}

/// This account's key, made if `create` and there's none yet.
fn account_key(create: bool) -> Result<[u8; KEY_LEN], String> {
    use base64::Engine as _;
    let account = key_account().ok_or("Sign in to keep cookies.")?;
    let mut cache = key_cache().lock().unwrap_or_else(|p| p.into_inner());
    if let Some((who, key)) = cache.as_ref() {
        if *who == account {
            return Ok(*key);
        }
    }
    let stored = crate::auth::storage::load_browser_cookie_key(&account).map_err(|_| KEYCHAIN_ERROR.to_string())?;
    let key = match stored.as_deref().and_then(decode_key) {
        Some(key) => key,
        None if create => {
            let mut key = [0u8; KEY_LEN];
            SystemRandom::new().fill(&mut key).map_err(|_| KEYCHAIN_ERROR.to_string())?;
            let text = base64::engine::general_purpose::STANDARD.encode(key);
            crate::auth::storage::save_browser_cookie_key(&account, &text).map_err(|_| KEYCHAIN_ERROR.to_string())?;
            key
        }
        None => return Err(KEYCHAIN_ERROR.to_string()),
    };
    *cache = Some((account, key));
    Ok(key)
}

const KEYCHAIN_ERROR: &str = "Couldn't use the system keychain, so nothing was saved. Cookies are never stored unencrypted.";

fn aead_key(key: &[u8; KEY_LEN]) -> Result<LessSafeKey, String> {
    UnboundKey::new(&CHACHA20_POLY1305, key).map(LessSafeKey::new).map_err(|_| "bad key".to_string())
}

/// `MAGIC`, a fresh nonce, then the encrypted list.
pub(crate) fn seal(key: &[u8; KEY_LEN], cookies: &[KeptCookie]) -> Result<Vec<u8>, String> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new().fill(&mut nonce).map_err(|_| "no randomness".to_string())?;
    let mut body = serde_json::to_vec(cookies).map_err(|e| e.to_string())?;
    aead_key(key)?
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(AAD), &mut body)
        .map_err(|_| "couldn't encrypt".to_string())?;
    let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + body.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

/// `None` for anything [`seal`] didn't write with this key.
pub(crate) fn unseal(key: &[u8; KEY_LEN], data: &[u8]) -> Option<Vec<KeptCookie>> {
    let rest = data.strip_prefix(MAGIC)?;
    if rest.len() < NONCE_LEN {
        return None;
    }
    let (nonce, cipher) = rest.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
    let mut body = cipher.to_vec();
    let plain = aead_key(key).ok()?.open_in_place(nonce, Aad::from(AAD), &mut body).ok()?;
    serde_json::from_slice(plain).ok()
}

fn is_expired(cookie: &KeptCookie, now: f64) -> bool {
    cookie.expires.is_some_and(|at| at <= now)
}

fn now_secs() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Replace the file in one step, readable by this user only where the OS can say so.
pub(crate) fn write_sealed(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

/// Save this list, if the switch is on.
pub(crate) fn save(cookies: &[KeptCookie]) -> Result<(), String> {
    let path = jar_path().ok_or("Sign in to keep cookies.")?;
    let now = now_secs();
    let live: Vec<KeptCookie> = cookies.iter().filter(|c| !is_expired(c, now)).cloned().collect();
    let key = account_key(false)?;
    write_sealed(&path, &seal(&key, &live)?)
}

/// What's kept, without the expired ones. A file this key can't open is treated as
/// empty: the next save replaces it.
pub(crate) fn load() -> Vec<KeptCookie> {
    let Some(path) = jar_path() else { return Vec::new() };
    let Ok(data) = std::fs::read(&path) else { return Vec::new() };
    let Ok(key) = account_key(false) else { return Vec::new() };
    let now = now_secs();
    unseal(&key, &data).unwrap_or_default().into_iter().filter(|c| !is_expired(c, now)).collect()
}

/// Start keeping: makes the key and an empty file. Fails without a keychain.
pub(crate) fn turn_on() -> Result<(), String> {
    let path = jar_path().ok_or("Sign in to keep cookies.")?;
    let key = account_key(true)?;
    if path.is_file() {
        return Ok(());
    }
    write_sealed(&path, &seal(&key, &[])?)
}

/// Stop keeping: the file and its key both go.
pub(crate) fn turn_off() -> Result<(), String> {
    let Some(path) = jar_path() else { return Ok(()) };
    if let Some(account) = key_account() {
        let _ = crate::auth::storage::delete_browser_cookie_key(&account);
    }
    *key_cache().lock().unwrap_or_else(|p| p.into_inner()) = None;
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

/// Which account's cookies the running browser holds. Saving under another account
/// would hand one person's sign-ins to the next.
static BROWSER_ACCOUNT: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

/// Whether the running browser's cookies may be saved under the current account. The
/// first account to ask is the browser's.
pub(crate) fn may_save_for_this_account() -> bool {
    let Some(now) = jar_path() else { return false };
    let mut owner = BROWSER_ACCOUNT.lock().unwrap_or_else(|p| p.into_inner());
    match owner.as_ref() {
        Some(who) => *who == now,
        None => {
            *owner = Some(now);
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cookie(name: &str, expires: Option<f64>) -> KeptCookie {
        KeptCookie {
            name: name.into(),
            value: "s3cret-value".into(),
            domain: ".example.com".into(),
            path: "/".into(),
            expires,
            secure: true,
            http_only: true,
            same_site: Some("Lax".into()),
        }
    }

    #[test]
    fn the_file_opens_with_its_key_only_and_shows_nothing() {
        let key = [7u8; KEY_LEN];
        let list = vec![cookie("sid", None), cookie("名前", Some(4_000_000_000.0))];
        let sealed = seal(&key, &list).unwrap();
        assert_eq!(unseal(&key, &sealed).unwrap(), list);
        let as_text = String::from_utf8_lossy(&sealed);
        for leak in ["s3cret-value", "sid", "example.com"] {
            assert!(!as_text.contains(leak), "{leak} is readable in the file");
        }
        assert!(unseal(&[8u8; KEY_LEN], &sealed).is_none(), "another key");
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(unseal(&key, &tampered).is_none(), "a changed file");
        assert!(unseal(&key, b"not ours").is_none());
        assert!(unseal(&key, MAGIC).is_none(), "cut short");
        // A fresh nonce each time, so two saves of one list don't match.
        assert_ne!(seal(&key, &list).unwrap(), sealed);
    }

    /// Only cookie fields can be in the file: there's nowhere for anything else to go.
    #[test]
    fn a_kept_cookie_holds_cookie_fields_only() {
        let json = serde_json::to_value(cookie("a", None)).unwrap();
        let mut keys: Vec<&str> = json.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["domain", "expires", "httpOnly", "name", "path", "sameSite", "secure", "value"]);
    }

    #[test]
    fn expired_cookies_are_dropped_and_session_ones_kept() {
        assert!(is_expired(&cookie("a", Some(10.0)), 11.0));
        assert!(!is_expired(&cookie("a", Some(12.0)), 11.0));
        assert!(!is_expired(&cookie("a", None), 11.0));
    }

    #[test]
    fn a_save_replaces_the_file_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join(JAR_FILE);
        write_sealed(&path, b"one").unwrap();
        write_sealed(&path, b"two").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        assert_eq!(std::fs::read_dir(path.parent().unwrap()).unwrap().count(), 1, "no temp file left");
    }
}
