//! Saved logins: accounts the agent's browser can sign in with, and the
//! sessions kept after it does.
//!
//! Each person's accounts are one file, `<dir>/<owner>.vault`, encrypted with
//! AES-256-GCM under **that person's own data key**: a random key made once
//! per owner and kept in `<dir>/keys/<owner>.key`, wrapped (encrypted) by the
//! server key. The server key is `CN_ACCOUNTS_KEY` (base64, 32 bytes); without
//! it the local app makes one in its home folder (`accounts.key`, 0600), and a
//! server has no saved logins at all: its key must not sit on the same disk as
//! the data. Reading one person's data takes their wrapped key; [`Vault::forget`]
//! deletes it, which leaves their data unreadable, backups included. Files from
//! before per-person keys are read with the server key and rewritten on first use.
//!
//! The API never returns a secret ([`View`]). A run sees the accounts whose
//! sign-in page its scope allows ([`RunLogins`]), and the engine fills the
//! password itself ([`cn_core::browser_logins`]): the model never sees one.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cn_core::browser_logins::{AccountInfo, Credentials, Logins, SavedSession};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::diag;

/// One saved login, as it is kept (inside the encrypted vault).
#[derive(Clone, Serialize, Deserialize)]
pub struct Stored {
    pub id: String,
    /// What the agent calls it: lowercase letters, digits, `-` and `_`.
    pub name: String,
    pub login_url: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub otp_secret: Option<String>,
    #[serde(default)]
    pub notes: String,
    pub created: u64,
    pub updated: u64,
    #[serde(default)]
    pub last_used: Option<u64>,
    #[serde(default)]
    pub session: Option<SavedSession>,
    #[serde(default)]
    pub session_saved: Option<u64>,
    /// The last check: signed in or not, how ("restored", "signed_in", "failed"), when.
    #[serde(default)]
    pub status: Option<Status>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Status {
    pub signed_in: bool,
    pub how: String,
    pub at: u64,
}

/// An account as the page sees it: no password, no code secret, no session contents.
#[derive(Serialize)]
pub struct View {
    pub id: String,
    pub name: String,
    pub site: String,
    pub login_url: String,
    pub username: String,
    pub has_password: bool,
    pub has_otp: bool,
    pub notes: String,
    pub created: u64,
    pub updated: u64,
    pub last_used: Option<u64>,
    pub session: Option<SessionView>,
    pub status: Option<Status>,
}

#[derive(Serialize)]
pub struct SessionView {
    pub origin: String,
    pub cookies: usize,
    pub saved: Option<u64>,
}

pub fn host_of(url: &str) -> String {
    url::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default()
}

impl Stored {
    pub fn view(&self) -> View {
        View {
            id: self.id.clone(),
            name: self.name.clone(),
            site: host_of(&self.login_url),
            login_url: self.login_url.clone(),
            username: self.username.clone(),
            has_password: !self.password.is_empty(),
            has_otp: self.otp_secret.as_deref().is_some_and(|s| !s.is_empty()),
            notes: self.notes.clone(),
            created: self.created,
            updated: self.updated,
            last_used: self.last_used,
            session: self.session.as_ref().map(|s| SessionView {
                origin: s.origin.clone(),
                cookies: s.cookies.as_array().map_or(0, Vec::len),
                saved: self.session_saved,
            }),
            status: self.status.clone(),
        }
    }
}

/// Why a name or address isn't accepted.
pub fn check_fields(name: &str, login_url: &str, username: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 40 || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
        return Err("the name is 1 to 40 lowercase letters, digits, - or _ (for example shop-admin)".into());
    }
    match url::Url::parse(login_url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => {}
        _ => return Err("the sign-in page must be an http or https address".into()),
    }
    if username.trim().is_empty() {
        return Err("give the user name or email".into());
    }
    Ok(())
}

// ── the vault ────────────────────────────────────────────────────────────────

/// Everyone's saved logins on this host, one encrypted file each.
pub struct Vault {
    dir: PathBuf,
    /// The server key: wraps each owner's data key (and server-wide blobs).
    key: LessSafeKey,
    /// Owners' data keys, unwrapped, as they are used.
    data_keys: Mutex<std::collections::HashMap<String, [u8; 32]>>,
    rng: SystemRandom,
    /// One writer at a time: a run saving a session and the page editing an
    /// account must not lose each other's change.
    lock: Mutex<()>,
}

/// Where the key comes from, for the logs and the page.
pub enum KeyFrom {
    Env,
    File(PathBuf),
}

impl Vault {
    /// The vault in `dir`, with the key from `CN_ACCOUNTS_KEY`, else (local
    /// only) a key file made once in `key_dir`. `None` when there is no key.
    pub fn open(dir: PathBuf, local: bool, key_dir: Option<&Path>) -> Result<Option<(Self, KeyFrom)>, String> {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let (raw, from) = if let Some(v) = std::env::var_os("CN_ACCOUNTS_KEY").filter(|v| !v.is_empty()) {
            let bytes = b64.decode(v.to_string_lossy().trim()).map_err(|e| format!("CN_ACCOUNTS_KEY isn't base64: {e}"))?;
            (bytes, KeyFrom::Env)
        } else if local {
            let Some(key_dir) = key_dir else { return Ok(None) };
            let path = key_dir.join("accounts.key");
            let bytes = match std::fs::read_to_string(&path) {
                Ok(text) => b64.decode(text.trim()).map_err(|e| format!("{} isn't a key: {e}", path.display()))?,
                Err(_) => {
                    let mut k = [0u8; 32];
                    SystemRandom::new().fill(&mut k).map_err(|_| "no randomness for a key".to_string())?;
                    write_private(&path, b64.encode(k).as_bytes())?;
                    k.to_vec()
                }
            };
            (bytes, KeyFrom::File(path))
        } else {
            return Ok(None);
        };
        if raw.len() != 32 {
            return Err("the accounts key must be 32 bytes (base64)".into());
        }
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &raw).map_err(|_| "bad accounts key".to_string())?);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        let keys = dir.join("keys");
        std::fs::create_dir_all(&keys).map_err(|e| format!("{}: {e}", keys.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700));
        }
        Ok(Some((Self { dir, key, data_keys: Mutex::new(Default::default()), rng: SystemRandom::new(), lock: Mutex::new(()) }, from)))
    }

    /// The folder the vault keeps its files in (private to this user).
    pub fn data_dir(&self) -> &Path {
        &self.dir
    }

    fn safe(owner: &str) -> String {
        let safe: String = owner.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
        if safe.is_empty() { "local".into() } else { safe }
    }

    fn file(&self, owner: &str) -> PathBuf {
        self.dir.join(format!("{}.vault", Self::safe(owner)))
    }

    fn key_file(&self, owner: &str) -> PathBuf {
        self.dir.join("keys").join(format!("{}.key", Self::safe(owner)))
    }

    /// `owner`'s data key: made once at random and kept wrapped by the server
    /// key, bound to the owner (another owner's key file doesn't open as theirs).
    fn data_key(&self, owner: &str) -> Result<LessSafeKey, String> {
        let mut cache = self.data_keys.lock().unwrap_or_else(|p| p.into_inner());
        let raw = match cache.get(owner) {
            Some(k) => *k,
            None => {
                let path = self.key_file(owner);
                let aad = format!("key:{owner}");
                let k: [u8; 32] = match std::fs::read(&path) {
                    Ok(bytes) => self
                        .open_blob(&aad, &bytes)?
                        .try_into()
                        .map_err(|_| "a person's key file is damaged".to_string())?,
                    Err(_) => {
                        let mut k = [0u8; 32];
                        self.rng.fill(&mut k).map_err(|_| "no randomness for a key".to_string())?;
                        write_private(&path, &self.seal_blob(&aad, &k)?)?;
                        k
                    }
                };
                cache.insert(owner.to_string(), k);
                k
            }
        };
        Ok(LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &raw).map_err(|_| "bad key".to_string())?))
    }

    fn seal_with(&self, key: &LessSafeKey, aad: &str, plain: &[u8]) -> Result<Vec<u8>, String> {
        let mut data = plain.to_vec();
        let mut nonce = [0u8; NONCE_LEN];
        self.rng.fill(&mut nonce).map_err(|_| "no randomness".to_string())?;
        key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad.as_bytes()), &mut data)
            .map_err(|_| "couldn't encrypt".to_string())?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&data);
        Ok(out)
    }

    fn open_with(key: &LessSafeKey, aad: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
        if bytes.len() < NONCE_LEN + 16 {
            return Err("too short".into());
        }
        let (nonce, sealed) = bytes.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| "bad nonce".to_string())?;
        let mut sealed = sealed.to_vec();
        let plain = key.open_in_place(nonce, Aad::from(aad.as_bytes()), &mut sealed).map_err(|_| "can't be read with this key".to_string())?;
        Ok(plain.to_vec())
    }

    /// `owner`'s accounts, and whether the file is from before per-person keys.
    fn read(&self, owner: &str) -> Result<(Vec<Stored>, bool), String> {
        let Ok(bytes) = std::fs::read(self.file(owner)) else { return Ok((Vec::new(), false)) };
        let (plain, legacy) = match bytes.strip_prefix(V2) {
            Some(rest) => (Self::open_with(&self.data_key(owner)?, owner, rest), false),
            None => (Self::open_with(&self.key, owner, &bytes), true),
        };
        let plain = plain.map_err(|_| "the saved logins can't be read with this key".to_string())?;
        let list = serde_json::from_slice(&plain).map_err(|e| format!("the saved logins file is damaged: {e}"))?;
        Ok((list, legacy))
    }

    fn write(&self, owner: &str, accounts: &[Stored]) -> Result<(), String> {
        let data = serde_json::to_vec(accounts).map_err(|e| e.to_string())?;
        let mut out = V2.to_vec();
        out.extend(self.seal_with(&self.data_key(owner)?, owner, &data)?);
        write_private(&self.file(owner), &out)
    }

    /// Encrypt a server-wide blob with the server key (`aad` binds it to its use).
    pub fn seal_blob(&self, aad: &str, plain: &[u8]) -> Result<Vec<u8>, String> {
        self.seal_with(&self.key, aad, plain)
    }

    /// Decrypt a blob made by [`Vault::seal_blob`] with the same `aad`.
    pub fn open_blob(&self, aad: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
        Self::open_with(&self.key, aad, bytes)
    }

    /// Encrypt one owner's data with their own key (`what` binds it to its use).
    pub fn seal_for(&self, owner: &str, what: &str, plain: &[u8]) -> Result<Vec<u8>, String> {
        self.seal_with(&self.data_key(owner)?, &format!("{owner}:{what}"), plain)
    }

    /// Decrypt data made by [`Vault::seal_for`] for the same owner and use.
    pub fn open_for(&self, owner: &str, what: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
        Self::open_with(&self.data_key(owner)?, &format!("{owner}:{what}"), bytes)
    }

    /// Forget `owner`: their key and their saved logins. Anything still
    /// encrypted with their key (a backup, a session file) can't be read again.
    pub fn forget(&self, owner: &str) -> Result<(), String> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        self.data_keys.lock().unwrap_or_else(|p| p.into_inner()).remove(owner);
        for path in [self.key_file(owner), self.file(owner)] {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", path.display())),
            }
        }
        Ok(())
    }

    /// `owner`'s accounts. A file from before per-person keys is rewritten
    /// with the owner's key the first time it is read.
    pub fn list(&self, owner: &str) -> Result<Vec<Stored>, String> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let (list, legacy) = self.read(owner)?;
        if legacy {
            self.write(owner, &list)?;
        }
        Ok(list)
    }

    /// Change `owner`'s accounts under the lock; `f`'s answer is passed back.
    pub fn update<T>(&self, owner: &str, f: impl FnOnce(&mut Vec<Stored>) -> Result<T, String>) -> Result<T, String> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let (mut accounts, _) = self.read(owner)?;
        let out = f(&mut accounts)?;
        self.write(owner, &accounts)?;
        Ok(out)
    }
}

/// The start of a vault file encrypted with its owner's own key.
const V2: &[u8; 4] = b"CNV2";

/// Write `bytes` to `path` readable by this user only, replacing it whole.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let tmp = path.with_extension("tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

// ── one run's view ───────────────────────────────────────────────────────────

/// The saved logins one run may use: the owner's accounts whose sign-in page
/// the run's scope allows, decided when the run starts.
pub struct RunLogins {
    vault: Arc<Vault>,
    owner: String,
    allowed: Vec<String>,
    ctx: diag::RunCtx,
}

impl RunLogins {
    /// `allows` says whether the run's scope covers a sign-in page.
    pub fn new(vault: Arc<Vault>, owner: String, ctx: diag::RunCtx, allows: impl Fn(&str) -> bool) -> Self {
        let allowed = vault
            .list(&owner)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| allows(&a.login_url))
            .map(|a| a.name)
            .collect();
        Self { vault, owner, allowed, ctx }
    }

    /// What the run is told about the accounts it may use.
    pub fn note(&self) -> Option<String> {
        let accounts = self.accounts();
        if accounts.is_empty() {
            return None;
        }
        let lines: Vec<String> = accounts
            .iter()
            .map(|a| format!("- `{}`: {} as {}{}", a.name, a.site, a.username, if a.has_session { " (a session is saved)" } else { "" }))
            .collect();
        Some(format!(
            "Saved logins you can use in the browser (Browser action \"login\" with `account`; the password is filled in for you and you never see it):\n{}",
            lines.join("\n")
        ))
    }

    fn record(&self, level: diag::Level, event: &str, msg: String, account: &str) {
        diag::record(diag::Record::new(level, "browser", event).ctx(&self.ctx).msg(msg).data(serde_json::json!({ "account": account })));
    }
}

fn now() -> u64 {
    crate::projects::now()
}

impl Logins for RunLogins {
    fn accounts(&self) -> Vec<AccountInfo> {
        self.vault
            .list(&self.owner)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| self.allowed.contains(&a.name))
            .map(|a| AccountInfo { site: host_of(&a.login_url), has_session: a.session.is_some(), name: a.name, username: a.username })
            .collect()
    }

    fn credentials(&self, account: &str) -> Result<Credentials, String> {
        let all = self.vault.list(&self.owner)?;
        let Some(a) = all.into_iter().find(|a| a.name == account) else {
            return Err(format!("there is no saved login named {account:?}"));
        };
        if !self.allowed.contains(&a.name) {
            self.record(diag::Level::Warn, "refused", format!("account {account} is outside this run's scope"), account);
            return Err(format!("the saved login {account:?} is for {}, which isn't in this run's scope", host_of(&a.login_url)));
        }
        if a.password.is_empty() {
            return Err(format!("the saved login {account:?} has no password"));
        }
        let _ = self.vault.update(&self.owner, |list| {
            if let Some(x) = list.iter_mut().find(|x| x.name == account) {
                x.last_used = Some(now());
            }
            Ok(())
        });
        Ok(Credentials { login_url: a.login_url, username: a.username, password: a.password, otp_secret: a.otp_secret })
    }

    fn session(&self, account: &str) -> Option<SavedSession> {
        if !self.allowed.iter().any(|n| n == account) {
            return None;
        }
        self.vault.list(&self.owner).ok()?.into_iter().find(|a| a.name == account)?.session
    }

    fn save_session(&self, account: &str, session: SavedSession) {
        let _ = self.vault.update(&self.owner, |list| {
            if let Some(x) = list.iter_mut().find(|x| x.name == account) {
                x.session = Some(session);
                x.session_saved = Some(now());
            }
            Ok(())
        });
    }

    fn checked(&self, account: &str, signed_in: bool, how: &str) {
        let _ = self.vault.update(&self.owner, |list| {
            if let Some(x) = list.iter_mut().find(|x| x.name == account) {
                x.status = Some(Status { signed_in, how: how.into(), at: now() });
            }
            Ok(())
        });
        if signed_in {
            self.record(diag::Level::Info, "signed_in", format!("signed in with {account} ({how})"), account);
        } else {
            self.record(diag::Level::Warn, "sign_in_failed", format!("couldn't sign in with {account}"), account);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blobs_round_trip_and_are_bound_to_their_use() {
        let dir = std::env::temp_dir().join(format!("cn-blob-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (v, _) = Vault::open(dir.join("v"), true, Some(&dir)).unwrap().unwrap();
        let sealed = v.seal_blob("sessions", b"secret tokens").unwrap();
        assert!(!sealed.windows(6).any(|w| w == b"secret"), "not in the clear");
        assert_eq!(v.open_blob("sessions", &sealed).unwrap(), b"secret tokens");
        assert!(v.open_blob("other", &sealed).is_err(), "another use can't read it");
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(v.open_blob("sessions", &bad).is_err(), "tampering is caught");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn vault(dir: &Path) -> Vault {
        Vault::open(dir.join("accounts"), true, Some(dir)).unwrap().unwrap().0
    }

    fn account(name: &str, url: &str) -> Stored {
        Stored {
            id: name.into(),
            name: name.into(),
            login_url: url.into(),
            username: "admin@shop.test".into(),
            password: "hunter22".into(),
            otp_secret: None,
            notes: String::new(),
            created: 1,
            updated: 1,
            last_used: None,
            session: None,
            session_saved: None,
            status: None,
        }
    }

    #[test]
    fn the_vault_is_encrypted_per_owner_and_never_shows_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        v.update("u1", |l| {
            l.push(account("shop-admin", "https://shop.test/login"));
            Ok(())
        })
        .unwrap();
        let raw = std::fs::read(dir.path().join("accounts/u1.vault")).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains("hunter22") && !text.contains("admin@shop.test"), "nothing readable on disk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.path().join("accounts/u1.vault")).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(dir.path().join("accounts.key")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(v.list("u1").unwrap().len(), 1);
        assert!(v.list("u2").unwrap().is_empty(), "each owner has their own");
        // Another owner's file can't be read as yours (the owner is bound in).
        std::fs::copy(dir.path().join("accounts/u1.vault"), dir.path().join("accounts/u2.vault")).unwrap();
        assert!(v.list("u2").is_err());
        // The same key opens it again; a different key can't.
        assert_eq!(vault(dir.path()).list("u1").unwrap()[0].password, "hunter22");
        let other = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(other.path().join("accounts")).unwrap();
        std::fs::copy(dir.path().join("accounts/u1.vault"), other.path().join("accounts/u1.vault")).unwrap();
        assert!(vault(other.path()).list("u1").is_err());
        let view = serde_json::to_string(&v.list("u1").unwrap()[0].view()).unwrap();
        assert!(!view.contains("hunter22") && view.contains("\"has_password\":true"), "{view}");
    }

    #[test]
    fn each_owner_has_their_own_key_and_forgetting_it_makes_their_data_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        for owner in ["u1", "u2"] {
            v.update(owner, |l| {
                l.push(account("shop-admin", "https://shop.test/login"));
                Ok(())
            })
            .unwrap();
        }
        let k1 = std::fs::read(dir.path().join("accounts/keys/u1.key")).unwrap();
        let k2 = std::fs::read(dir.path().join("accounts/keys/u2.key")).unwrap();
        assert_ne!(k1, k2);
        assert!(std::fs::read(dir.path().join("accounts/u1.vault")).unwrap().starts_with(V2));
        // A person's key file, put in another's place, doesn't open as theirs.
        std::fs::copy(dir.path().join("accounts/keys/u1.key"), dir.path().join("accounts/keys/u2.key")).unwrap();
        assert!(vault(dir.path()).list("u2").is_err());
        // Their own data, sealed for them, opens only for them and that use.
        let sealed = v.seal_for("u1", "sessions", b"cookie=abc").unwrap();
        assert_eq!(v.open_for("u1", "sessions", &sealed).unwrap(), b"cookie=abc");
        assert!(v.open_for("u1", "other", &sealed).is_err());
        assert!(vault(dir.path()).open_for("u2", "sessions", &sealed).is_err());
        // Forgotten: key and logins gone, and what was sealed with the key can't be read.
        v.forget("u1").unwrap();
        assert!(!dir.path().join("accounts/keys/u1.key").exists() && !dir.path().join("accounts/u1.vault").exists());
        assert!(vault(dir.path()).open_for("u1", "sessions", &sealed).is_err());
    }

    #[test]
    fn a_file_from_before_per_person_keys_is_read_then_rewritten() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        // The old format: the account list sealed with the server key, the owner as AAD.
        let old = v.seal_with(&v.key, "u1", &serde_json::to_vec(&vec![account("shop-admin", "https://shop.test/login")]).unwrap()).unwrap();
        std::fs::write(dir.path().join("accounts/u1.vault"), &old).unwrap();
        assert_eq!(v.list("u1").unwrap()[0].password, "hunter22");
        assert!(std::fs::read(dir.path().join("accounts/u1.vault")).unwrap().starts_with(V2), "rewritten with the owner's key");
        assert_eq!(vault(dir.path()).list("u1").unwrap().len(), 1);
    }

    #[test]
    fn a_server_without_a_key_has_no_saved_logins() {
        let dir = tempfile::tempdir().unwrap();
        if std::env::var_os("CN_ACCOUNTS_KEY").is_none() {
            assert!(Vault::open(dir.path().join("a"), false, Some(dir.path())).unwrap().is_none());
        }
    }

    #[test]
    fn a_run_sees_only_accounts_its_scope_allows() {
        let dir = tempfile::tempdir().unwrap();
        let v = Arc::new(vault(dir.path()));
        v.update("u1", |l| {
            l.push(account("shop-admin", "https://shop.test/login"));
            l.push(account("mail", "https://mail.other.test/"));
            Ok(())
        })
        .unwrap();
        let run = RunLogins::new(v.clone(), "u1".into(), diag::RunCtx::default(), |url| url.contains("shop.test"));
        let names: Vec<String> = run.accounts().into_iter().map(|a| a.name).collect();
        assert_eq!(names, ["shop-admin"]);
        assert_eq!(run.credentials("shop-admin").unwrap().password, "hunter22");
        assert!(run.credentials("mail").unwrap_err().contains("isn't in this run's scope"));
        assert!(run.credentials("nope").unwrap_err().contains("no saved login"));
        let note = run.note().unwrap();
        assert!(note.contains("shop-admin") && !note.contains("hunter22") && !note.contains("mail"), "{note}");
        run.save_session("shop-admin", SavedSession { origin: "https://shop.test".into(), ..Default::default() });
        run.checked("shop-admin", true, "signed_in");
        let a = v.list("u1").unwrap().into_iter().find(|a| a.name == "shop-admin").unwrap();
        assert!(a.session.is_some() && a.status.unwrap().signed_in && a.last_used.is_some());
        assert!(run.session("mail").is_none());
    }

    #[test]
    fn names_and_addresses_are_checked() {
        assert!(check_fields("shop-admin", "https://shop.test/login", "a").is_ok());
        assert!(check_fields("Shop Admin", "https://shop.test/login", "a").is_err());
        assert!(check_fields("shop", "javascript:alert(1)", "a").is_err());
        assert!(check_fields("shop", "https://shop.test/", " ").is_err());
    }
}
