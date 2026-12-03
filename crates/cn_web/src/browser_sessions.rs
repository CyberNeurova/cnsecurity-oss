//! Browser sessions kept per project: each in-scope site's cookies and local
//! storage, so a later run in the project starts signed in.
//!
//! - **Where:** `<accounts dir>/sessions/<owner>/<project>.bin`, beside the
//!   saved logins and never in the project's folder (which the run's sandbox
//!   mounts), encrypted with the owner's own key (`Vault::seal_for`) and bound
//!   to the project.
//! - **Which sites:** only those the run's scope covers are kept or put back.
//! - **How long:** a site's session is dropped after [`UNUSED_DAYS`] without a
//!   run keeping it again; a person can forget one or all on the project page.
//!
//! The run's browser (`cn_core::sandbox::browser`) loads them when it starts
//! and saves them as it works ([`SessionStore`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cn_core::browser_logins::{SavedSession, SessionStore};
use serde::{Deserialize, Serialize};

use crate::accounts::Vault;

/// A site's session is dropped after this many days without being kept again.
pub const UNUSED_DAYS: u64 = 30;

/// One writer at a time across runs and the page.
static WRITE: Mutex<()> = Mutex::new(());

#[derive(Clone, Serialize, Deserialize)]
struct Kept {
    session: SavedSession,
    saved: u64,
}

/// What the page sees of a kept session: never a cookie's value.
#[derive(Serialize)]
pub struct View {
    pub origin: String,
    pub site: String,
    pub cookies: usize,
    pub stored: usize,
    pub saved: u64,
}

fn project_key(project_dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(project_dir.to_string_lossy().as_bytes()))[..32].to_string()
}

fn file(vault: &Vault, owner: &str, project_dir: &Path) -> PathBuf {
    let safe: String = owner.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    vault.data_dir().join("sessions").join(if safe.is_empty() { "local".into() } else { safe }).join(format!("{}.bin", project_key(project_dir)))
}

fn what(project_dir: &Path) -> String {
    format!("browser-sessions:{}", project_key(project_dir))
}

fn read(vault: &Vault, owner: &str, project_dir: &Path) -> BTreeMap<String, Kept> {
    let Ok(bytes) = std::fs::read(file(vault, owner, project_dir)) else { return BTreeMap::new() };
    let now = crate::projects::now();
    vault
        .open_for(owner, &what(project_dir), &bytes)
        .ok()
        .and_then(|p| serde_json::from_slice::<BTreeMap<String, Kept>>(&p).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|(_, k)| now.saturating_sub(k.saved) < UNUSED_DAYS * 86_400)
        .collect()
}

fn write(vault: &Vault, owner: &str, project_dir: &Path, map: &BTreeMap<String, Kept>) -> Result<(), String> {
    let path = file(vault, owner, project_dir);
    if map.is_empty() {
        let _ = std::fs::remove_file(&path);
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    let plain = serde_json::to_vec(map).map_err(|e| e.to_string())?;
    crate::accounts::write_private(&path, &vault.seal_for(owner, &what(project_dir), &plain)?)
}

fn site_of(origin: &str) -> String {
    crate::accounts::host_of(origin)
}

/// The project's kept sessions, for the page.
pub fn list(vault: &Vault, owner: &str, project_dir: &Path) -> Vec<View> {
    read(vault, owner, project_dir)
        .into_iter()
        .map(|(origin, k)| View {
            site: site_of(&origin),
            cookies: k.session.cookies.as_array().map_or(0, Vec::len),
            stored: k.session.storage.as_array().map_or(0, Vec::len),
            saved: k.saved,
            origin,
        })
        .collect()
}

/// Forget one site's session (`origin`), or all of the project's.
pub fn forget(vault: &Vault, owner: &str, project_dir: &Path, origin: Option<&str>) -> Result<usize, String> {
    let _g = WRITE.lock().unwrap_or_else(|p| p.into_inner());
    let mut map = read(vault, owner, project_dir);
    let before = map.len();
    match origin {
        Some(o) => {
            map.remove(o);
        }
        None => map.clear(),
    }
    write(vault, owner, project_dir, &map)?;
    Ok(before - map.len())
}

/// One run's view of its project's sessions.
pub struct ProjectSessions {
    vault: Arc<Vault>,
    owner: String,
    project_dir: PathBuf,
    allows: Box<dyn Fn(&str) -> bool + Send + Sync>,
}

impl ProjectSessions {
    /// `allows` says whether the run's scope covers an address.
    pub fn new(vault: Arc<Vault>, owner: String, project_dir: PathBuf, allows: impl Fn(&str) -> bool + Send + Sync + 'static) -> Self {
        Self { vault, owner, project_dir, allows: Box::new(allows) }
    }
}

impl SessionStore for ProjectSessions {
    fn load(&self) -> Vec<SavedSession> {
        read(&self.vault, &self.owner, &self.project_dir)
            .into_values()
            .map(|k| k.session)
            .filter(|s| (self.allows)(&s.origin))
            .collect()
    }

    fn save(&self, session: SavedSession) {
        if !(self.allows)(&session.origin) {
            return;
        }
        let _g = WRITE.lock().unwrap_or_else(|p| p.into_inner());
        let mut map = read(&self.vault, &self.owner, &self.project_dir);
        map.insert(session.origin.clone(), Kept { session, saved: crate::projects::now() });
        if let Err(e) = write(&self.vault, &self.owner, &self.project_dir, &map) {
            log::warn!("[browser] the project's browser session wasn't kept: {e}");
        }
    }

    fn allows(&self, url: &str) -> bool {
        (self.allows)(url)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(origin: &str, cookie: &str) -> SavedSession {
        SavedSession {
            origin: origin.into(),
            cookies: serde_json::json!([{ "name": "sid", "value": cookie, "domain": crate::accounts::host_of(origin) }]),
            storage: serde_json::json!([["token", format!("t-{cookie}")]]),
        }
    }

    #[test]
    fn sessions_are_kept_per_person_and_project_in_scope_only() {
        let dir = tempfile::tempdir().unwrap();
        let (v, _) = Vault::open(dir.path().join("accounts"), true, Some(dir.path())).unwrap().unwrap();
        let v = Arc::new(v);
        let (p1, p2) = (PathBuf::from("/srv/users/a/projects/shop"), PathBuf::from("/srv/users/a/projects/blog"));
        let a = ProjectSessions::new(v.clone(), "user-a".into(), p1.clone(), |u| u.contains("shop.test"));
        a.save(session("https://shop.test", "sekret-1"));
        a.save(session("https://evil.test", "nope"));
        assert_eq!(a.load().len(), 1, "an out-of-scope site is never kept");
        assert_eq!(a.load()[0].cookies[0]["value"], "sekret-1");

        // Not readable as another project, another person, or off the disk.
        assert!(ProjectSessions::new(v.clone(), "user-a".into(), p2, |_| true).load().is_empty());
        assert!(ProjectSessions::new(v.clone(), "user-b".into(), p1.clone(), |_| true).load().is_empty());
        let on_disk = std::fs::read(file(&v, "user-a", &p1)).unwrap();
        assert!(!String::from_utf8_lossy(&on_disk).contains("sekret-1"));
        assert!(!file(&v, "user-a", &p1).starts_with(&p1), "never in the project's own folder");

        // A run whose scope dropped the site doesn't get it back.
        assert!(ProjectSessions::new(v.clone(), "user-a".into(), p1.clone(), |u| u.contains("other.test")).load().is_empty());

        // The page sees counts, not values; forgetting removes it.
        let seen = serde_json::to_string(&list(&v, "user-a", &p1)).unwrap();
        assert!(seen.contains("\"cookies\":1") && !seen.contains("sekret-1"), "{seen}");
        assert_eq!(forget(&v, "user-a", &p1, Some("https://shop.test")).unwrap(), 1);
        assert!(a.load().is_empty() && !file(&v, "user-a", &p1).exists());

        // Forgetting the person makes any copy unreadable.
        a.save(session("https://shop.test", "sekret-2"));
        let copy = std::fs::read(file(&v, "user-a", &p1)).unwrap();
        v.forget("user-a").unwrap();
        std::fs::write(file(&v, "user-a", &p1), copy).unwrap();
        assert!(a.load().is_empty());
    }
}
