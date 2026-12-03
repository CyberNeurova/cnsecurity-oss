//! Mirror of the local memory store to the account's cloud memories.
//!
//!
//! - A per-account map (`users/<sub>/memory-sync.json`) links each local fact
//!   (store folder + name) to its cloud copy (id, section, hash of what was sent).
//! - [`sync`] pushes the difference: new facts are created, changed ones updated,
//!   deleted ones removed from the cloud. It runs after every Memory write and at
//!   the start of a run when anything is unsynced, so an offline change catches up.
//! - A mirrored memory edited or deleted in the Memory settings (the cloud side)
//!   is applied to the local fact too ([`on_cloud_updated`], [`on_cloud_deleted`]):
//!   otherwise the next sync would quietly undo what the user just did.
//! - The account turning memory off (`409 memory_off`) stops the push silently;
//!   any other failure leaves the map unchanged so the next sync retries.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::api::chats::ApiError;

/// One local fact's cloud copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// The local store folder (`…/projects/<key>/memory`).
    pub store: String,
    /// The fact's name (filename stem) in that store.
    pub name: String,
    pub id: String,
    pub section: String,
    /// Hash of the line last sent, to tell a changed fact from an unchanged one.
    pub hash: u64,
}

/// The cloud side, as a trait so the push logic is testable without a server.
#[async_trait::async_trait]
pub trait Cloud: Send + Sync {
    async fn create(&self, content: &str, section: &str, category: &str) -> Result<String, ApiError>;
    async fn update(&self, id: &str, section: &str, content: &str, category: &str) -> Result<(), ApiError>;
    async fn delete(&self, id: &str, section: &str) -> Result<(), ApiError>;
}

/// The real server.
pub struct Account;

#[async_trait::async_trait]
impl Cloud for Account {
    async fn create(&self, content: &str, section: &str, category: &str) -> Result<String, ApiError> {
        crate::api::memories::create(content, section, Some(category), None).await.map(|m| m.id)
    }
    async fn update(&self, id: &str, section: &str, content: &str, category: &str) -> Result<(), ApiError> {
        crate::api::memories::update(id, section, Some(content), Some(category), None).await.map(|_| ())
    }
    async fn delete(&self, id: &str, section: &str) -> Result<(), ApiError> {
        crate::api::memories::delete(id, section).await
    }
}

fn map_path() -> Option<PathBuf> {
    Some(crate::paths::account_dir()?.join("memory-sync.json"))
}

/// Serialises read-modify-write of the map within this process.
fn map_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

fn load_map() -> Vec<Entry> {
    map_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_map(entries: &[Entry]) {
    let Some(p) = map_path() else { return };
    if let Ok(json) = serde_json::to_vec_pretty(entries) {
        let tmp = p.with_extension("json.tmp");
        if std::fs::write(&tmp, json).and_then(|()| std::fs::rename(&tmp, &p)).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

fn with_map<R>(f: impl FnOnce(&mut Vec<Entry>) -> R) -> R {
    let _g = map_lock().lock().unwrap_or_else(|p| p.into_inner());
    let mut m = load_map();
    let r = f(&mut m);
    save_map(&m);
    r
}

/// The cloud store takes one line of at most 500 chars.
const CLOUD_MAX: usize = 500;

/// The prefix that tells a project fact's project apart in the shared store.
/// Facts about the user (`user`, `feedback`) apply everywhere and carry none.
fn prefix(label: &str, kind: &str) -> String {
    if matches!(kind, "user" | "feedback") || label.is_empty() {
        String::new()
    } else {
        format!("[{label}] ")
    }
}

/// The line mirrored for a fact: its body (else its description) as one line,
/// prefixed with the project for project facts.
pub fn cloud_line(label: &str, m: &crate::memory::Memory) -> String {
    let text = if m.body.trim().is_empty() { &m.description } else { &m.body };
    let one: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let p = prefix(label, &m.kind);
    let room = CLOUD_MAX.saturating_sub(p.chars().count());
    format!("{p}{}", one.chars().take(room).collect::<String>())
}

fn cloud_category(kind: &str) -> &'static str {
    match kind {
        "feedback" => "preference",
        "project" => "project",
        "reference" => "context",
        _ => "fact",
    }
}

const MEMORY_OFF_RECHECK: std::time::Duration = std::time::Duration::from_secs(60 * 60);

static MEMORY_OFF: std::sync::Mutex<Option<(Option<String>, std::time::Instant)>> = std::sync::Mutex::new(None);

fn memory_off_now() -> bool {
    let off = MEMORY_OFF.lock().unwrap_or_else(|p| p.into_inner());
    off.as_ref()
        .is_some_and(|(account, at)| *account == crate::paths::active_account() && at.elapsed() < MEMORY_OFF_RECHECK)
}

/// The account's memory setting, as another call just saw it (the memory list, `/me`).
/// Turned back on: the next sync goes ahead straight away.
pub fn memory_setting_seen(enabled: bool) {
    let mut off = MEMORY_OFF.lock().unwrap_or_else(|p| p.into_inner());
    if enabled {
        *off = None;
    } else {
        *off = Some((crate::paths::active_account(), std::time::Instant::now()));
    }
}

fn hash(s: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

fn not_found(e: &ApiError) -> bool {
    matches!(e, ApiError::Server { status: 404, .. })
}

fn memory_off(e: &ApiError) -> bool {
    matches!(e, ApiError::Server { status: 409, .. })
}

/// The project label shown in front of a project fact in the cloud.
fn label_for(workdir: &Path) -> String {
    crate::project::workspace_root(workdir)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default()
}

/// Does `workdir`'s store have anything the cloud hasn't got (or has extra)?
/// Pure local check: the run-start push only goes to the network when it must.
pub fn needs_sync(workdir: &Path) -> bool {
    let Some(dir) = crate::memory::memory_dir(workdir) else { return false };
    let store = dir.to_string_lossy().to_string();
    let label = label_for(workdir);
    let facts = crate::memory::list_in(&dir);
    let map = load_map();
    let mine: Vec<&Entry> = map.iter().filter(|e| e.store == store).collect();
    let names: HashSet<&str> = facts.iter().map(|f| f.name.as_str()).collect();
    facts.iter().any(|f| {
        mine.iter()
            .find(|e| e.name == f.name)
            .is_none_or(|e| e.hash != hash(&cloud_line(&label, f)))
    }) || mine.iter().any(|e| !names.contains(e.name.as_str()))
}

/// What one push did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub created: usize,
    pub updated: usize,
    pub deleted: usize,
    /// Stopped early (offline, memory turned off, a server error): retried later.
    pub stopped: Option<String>,
    /// Stopped because the account has memory turned off (`409 memory_off`).
    pub memory_off: bool,
}

/// Push `workdir`'s store to the account (`section` for new copies).
pub async fn sync(workdir: &Path, section: &str) -> Report {
    // Unit tests save memories through the real tool paths, on a machine that may
    // be signed in: they must never write to that account. Tests drive
    // `sync_with` against a fake instead.
    if cfg!(test) {
        return Report::default();
    }
    if memory_off_now() {
        return Report { stopped: Some("memory is off for this account".into()), memory_off: true, ..Report::default() };
    }
    let r = sync_with(&Account, workdir, section).await;
    if r.memory_off {
        memory_setting_seen(false);
    }
    r
}

/// [`sync`] against any [`Cloud`].
pub async fn sync_with(cloud: &dyn Cloud, workdir: &Path, section: &str) -> Report {
    let mut r = Report::default();
    let Some(dir) = crate::memory::memory_dir(workdir) else { return r };
    let store = dir.to_string_lossy().to_string();
    let label = label_for(workdir);
    let facts = crate::memory::list_in(&dir);
    let stop = |r: &mut Report, e: &ApiError| {
        if let ApiError::Server { status: 400, body } = e {
            log::warn!("[memory_sync] the server refused a memory: {}", body.chars().take(300).collect::<String>());
        }
        r.memory_off = memory_off(e);
        r.stopped = Some(if r.memory_off { "memory is off for this account".into() } else { e.to_user_string() });
    };

    for f in &facts {
        let line = cloud_line(&label, f);
        let h = hash(&line);
        let known = load_map().into_iter().find(|e| e.store == store && e.name == f.name);
        match known {
            Some(e) if e.hash == h => {}
            Some(e) => match cloud.update(&e.id, &e.section, &line, cloud_category(&f.kind)).await {
                Ok(()) => {
                    with_map(|m| m.iter_mut().filter(|x| x.id == e.id).for_each(|x| x.hash = h));
                    r.updated += 1;
                }
                // Deleted on the server (by another device): mirror it afresh.
                Err(err) if not_found(&err) => {
                    with_map(|m| m.retain(|x| x.id != e.id));
                    match cloud.create(&line, section, cloud_category(&f.kind)).await {
                        Ok(id) => {
                            record(&store, &f.name, id, section, h);
                            r.created += 1;
                        }
                        Err(err) => {
                            stop(&mut r, &err);
                            return r;
                        }
                    }
                }
                Err(err) => {
                    stop(&mut r, &err);
                    return r;
                }
            },
            None => match cloud.create(&line, section, cloud_category(&f.kind)).await {
                Ok(id) => {
                    record(&store, &f.name, id, section, h);
                    r.created += 1;
                }
                Err(err) => {
                    stop(&mut r, &err);
                    return r;
                }
            },
        }
    }

    let names: HashSet<&str> = facts.iter().map(|f| f.name.as_str()).collect();
    let gone: Vec<Entry> = load_map()
        .into_iter()
        .filter(|e| e.store == store && !names.contains(e.name.as_str()))
        .collect();
    for e in gone {
        match cloud.delete(&e.id, &e.section).await {
            Ok(()) => {}
            Err(err) if not_found(&err) => {}
            Err(err) => {
                stop(&mut r, &err);
                return r;
            }
        }
        with_map(|m| m.retain(|x| x.id != e.id));
        r.deleted += 1;
    }
    if r.created + r.updated + r.deleted > 0 {
        log::info!(
            "[memory_sync] {}: {} created, {} updated, {} deleted in the cloud",
            dir.display(),
            r.created,
            r.updated,
            r.deleted
        );
    }
    r
}

fn record(store: &str, name: &str, id: String, section: &str, hash: u64) {
    with_map(|m| {
        m.retain(|x| !(x.store == store && x.name == name));
        m.push(Entry { store: store.to_string(), name: name.to_string(), id, section: section.to_string(), hash });
    });
}

/// A memory was deleted in the cloud (the Memory settings). If it mirrors a local
/// fact, delete that fact too. Returns whether a local fact was removed.
pub fn on_cloud_deleted(id: &str) -> bool {
    let Some(e) = with_map(|m| {
        let found = m.iter().find(|x| x.id == id).cloned();
        m.retain(|x| x.id != id);
        found
    }) else {
        return false;
    };
    crate::memory::forget_in(Path::new(&e.store), &e.name).unwrap_or(false)
}

/// A memory was edited in the cloud. If it mirrors a local fact, that fact's body
/// becomes the new text (the project prefix taken off), and the map records the
/// line as already sent, so the next push doesn't send it straight back.
pub fn on_cloud_updated(id: &str, content: &str) -> bool {
    let Some(e) = load_map().into_iter().find(|x| x.id == id) else { return false };
    let dir = Path::new(&e.store);
    let Some(fact) = crate::memory::list_in(dir).into_iter().find(|f| f.name == e.name) else { return false };
    // The label is the start of the old line's `[label] ` prefix, if any.
    let body = match content.strip_prefix('[').and_then(|r| r.split_once("] ")) {
        Some((_, rest)) if !prefix("x", &fact.kind).is_empty() => rest,
        _ => content,
    };
    if crate::memory::set_body_in(dir, &e.name, body).is_err() {
        return false;
    }
    with_map(|m| m.iter_mut().filter(|x| x.id == id).for_each(|x| x.hash = hash(content)));
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Records calls; ids are `c1`, `c2`, …; can be told to fail.
    #[derive(Default)]
    struct FakeCloud {
        calls: Mutex<Vec<String>>,
        fail_with: Mutex<Option<u16>>,
    }

    impl FakeCloud {
        fn fail(&self) -> Result<(), ApiError> {
            match *self.fail_with.lock().unwrap() {
                Some(status) => Err(ApiError::Server { status, body: String::new() }),
                None => Ok(()),
            }
        }
    }

    #[async_trait::async_trait]
    impl Cloud for FakeCloud {
        async fn create(&self, content: &str, section: &str, category: &str) -> Result<String, ApiError> {
            self.fail()?;
            let mut c = self.calls.lock().unwrap();
            c.push(format!("create {section} {category} {content}"));
            Ok(format!("c{}", c.len()))
        }
        async fn update(&self, id: &str, _section: &str, content: &str, _category: &str) -> Result<(), ApiError> {
            self.fail()?;
            self.calls.lock().unwrap().push(format!("update {id} {content}"));
            Ok(())
        }
        async fn delete(&self, id: &str, _section: &str) -> Result<(), ApiError> {
            self.fail()?;
            self.calls.lock().unwrap().push(format!("delete {id}"));
            Ok(())
        }
    }

    fn signed_in_project() -> (tempfile::TempDir, PathBuf, crate::paths::AccountSandbox) {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let sb = crate::paths::account_sandbox(&home, Some("sync-user"));
        let wd = tmp.path().join("app");
        std::fs::create_dir_all(&wd).unwrap();
        (tmp, wd, sb)
    }

    /// Create, then nothing to do, then update, then delete — each once.
    #[tokio::test]
    async fn local_changes_are_pushed_once_each() {
        let (_t, wd, _sb) = signed_in_project();
        let cloud = FakeCloud::default();
        crate::memory::remember(&wd, "build cmd", "how to build", "project", "cargo build -p app").unwrap();
        crate::memory::remember(&wd, "prefers tabs", "style", "feedback", "Owner wants tabs").unwrap();
        assert!(needs_sync(&wd));

        let r = sync_with(&cloud, &wd, "code").await;
        assert_eq!((r.created, r.updated, r.deleted), (2, 0, 0));
        let calls = cloud.calls.lock().unwrap().clone();
        assert!(calls.contains(&"create code project [app] cargo build -p app".to_string()), "{calls:?}");
        assert!(calls.contains(&"create code preference Owner wants tabs".to_string()), "user facts carry no project: {calls:?}");
        assert!(!needs_sync(&wd));
        assert_eq!(sync_with(&cloud, &wd, "code").await, Report::default(), "nothing changed");

        crate::memory::remember(&wd, "build cmd", "how to build", "project", "cargo build --release").unwrap();
        let r = sync_with(&cloud, &wd, "code").await;
        assert_eq!(r.updated, 1);

        crate::memory::forget(&wd, "prefers tabs").unwrap();
        let r = sync_with(&cloud, &wd, "code").await;
        assert_eq!(r.deleted, 1);
        assert!(!needs_sync(&wd));
    }

    /// Every local kind goes up as one of the server's five categories
    /// (`MEMORY_CATEGORIES` in the chat repo); anything else is a 400.
    #[test]
    fn every_kind_maps_to_a_category_the_server_takes() {
        const SERVER: [&str; 5] = ["preference", "fact", "project", "pattern", "context"];
        for kind in crate::memory::MEMORY_TYPES {
            assert!(SERVER.contains(&cloud_category(kind)), "{kind} -> {}", cloud_category(kind));
        }
        assert_eq!(cloud_category("feedback"), "preference");
        assert_eq!(cloud_category("something new"), "fact");
    }

    /// Turned off, then seen on: the wait ends at once.
    #[test]
    fn memory_seen_on_ends_the_wait() {
        memory_setting_seen(false);
        assert!(memory_off_now());
        memory_setting_seen(true);
        assert!(!memory_off_now());
    }

    /// Offline or memory turned off: nothing recorded, so the next push retries.
    #[tokio::test]
    async fn a_failed_push_is_retried_later() {
        let (_t, wd, _sb) = signed_in_project();
        let cloud = FakeCloud::default();
        crate::memory::remember(&wd, "fact", "hook", "project", "body").unwrap();
        *cloud.fail_with.lock().unwrap() = Some(409);
        let r = sync_with(&cloud, &wd, "code").await;
        assert_eq!(r.stopped.as_deref(), Some("memory is off for this account"));
        assert!(r.memory_off, "the caller waits before asking again");
        assert!(needs_sync(&wd), "still unsynced");
        *cloud.fail_with.lock().unwrap() = None;
        assert_eq!(sync_with(&cloud, &wd, "code").await.created, 1);
    }

    /// Deleting or editing the cloud copy in the Memory settings changes the local
    /// fact, so the next push doesn't undo it.
    #[tokio::test]
    async fn edits_in_the_memory_settings_reach_the_local_fact() {
        let (_t, wd, _sb) = signed_in_project();
        let cloud = FakeCloud::default();
        crate::memory::remember(&wd, "build cmd", "how to build", "project", "cargo build").unwrap();
        crate::memory::remember(&wd, "old note", "stale", "project", "remove me").unwrap();
        sync_with(&cloud, &wd, "code").await;
        let map = load_map();
        let id_of = |name: &str| map.iter().find(|e| e.name == name).unwrap().id.clone();

        assert!(on_cloud_updated(&id_of("build-cmd"), "[app] cargo build --locked"));
        let fact = crate::memory::list(&wd).into_iter().find(|f| f.name == "build-cmd").unwrap();
        assert_eq!(fact.body.trim(), "cargo build --locked", "the project prefix is not stored locally");

        assert!(on_cloud_deleted(&id_of("old-note")));
        assert!(crate::memory::list(&wd).iter().all(|f| f.name != "old-note"));

        assert!(!needs_sync(&wd), "nothing to push back");
        assert!(!on_cloud_deleted("not-a-mirrored-id"), "a cloud-only memory touches nothing local");
    }

    #[test]
    fn a_cloud_line_is_one_line_within_the_limit() {
        let m = crate::memory::Memory {
            name: "x".into(),
            description: "d".into(),
            kind: "project".into(),
            body: format!("line one\nline two {}", "y".repeat(600)),
        };
        let l = cloud_line("app", &m);
        assert!(l.starts_with("[app] line one line two"));
        assert_eq!(l.chars().count(), CLOUD_MAX);
    }
}
