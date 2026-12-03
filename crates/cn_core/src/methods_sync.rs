//! - The local library stays the source of truth for this device. A per-account
//!   map (`users/<sub>/methods-sync.json`) links each local file to its server
//!   copy (id + a hash of what was last in sync) and keeps the last `server_time`.
//! - [`sync`] pulls what changed since then and applies it, unless the same
//!   method was edited here since the last sync and the edit is newer. Then it
//!   pushes local creates, edits (with the file's edit time) and deletes. The
//!   server keeps the newest write, and says so when ours lost; we take its copy.
//! - The server's slugs are lowercase ASCII; a local file name that isn't is sent
//!   under an ASCII form, and a remote method lands under its own slug.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::api::chats::ApiError;
use crate::api::methods::{Outgoing, Page, Pushed, RemoteMethod, Removed};
use crate::methods::{self, Method, MethodInput};

/// The cloud side, as a trait so the merge rules are testable without a server.
#[async_trait::async_trait]
pub trait Cloud: Send + Sync {
    async fn pull(&self, after: Option<&str>) -> Result<Page, ApiError>;
    async fn create(&self, m: &Outgoing) -> Result<Pushed, ApiError>;
    async fn edit(&self, id: &str, m: &Outgoing) -> Result<Pushed, ApiError>;
    async fn remove(&self, id: &str, at: &str) -> Result<Removed, ApiError>;
}

/// The real server.
pub struct Account;

#[async_trait::async_trait]
impl Cloud for Account {
    async fn pull(&self, after: Option<&str>) -> Result<Page, ApiError> {
        crate::api::methods::pull(after).await
    }
    async fn create(&self, m: &Outgoing) -> Result<Pushed, ApiError> {
        crate::api::methods::create(m).await
    }
    async fn edit(&self, id: &str, m: &Outgoing) -> Result<Pushed, ApiError> {
        crate::api::methods::edit(id, m).await
    }
    async fn remove(&self, id: &str, at: &str) -> Result<Removed, ApiError> {
        crate::api::methods::remove(id, at).await
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
struct Entry {
    id: String,
    /// The local file: its category folder and slug.
    category: String,
    slug: String,
    /// Hash of the method's content when it was last in sync.
    hash: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    last: Option<String>,
    #[serde(default = "yes")]
    ai_memory_enabled: bool,
    #[serde(default)]
    entries: Vec<Entry>,
}

fn yes() -> bool {
    true
}

impl Default for State {
    fn default() -> Self {
        State { last: None, ai_memory_enabled: true, entries: Vec::new() }
    }
}

fn state_path() -> Option<PathBuf> {
    methods::root().map(|r| r.with_file_name("methods-sync.json"))
}

fn load() -> State {
    state_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn store(s: &State) {
    if let Some(p) = state_path() {
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let _ = std::fs::write(p, serde_json::to_vec_pretty(s).unwrap_or_default());
    }
}

/// May the AGENT save a method on its own? The account's AI-memory switch, as
/// the last sync saw it (the user's own saves always go through).
pub fn agent_may_save() -> bool {
    load().ai_memory_enabled
}

/// FNV-1a over the content both sides agree on, normalized the way the server
/// stores it (trimmed one-line title/when, lowercased tags, LF body), so a
/// method that came back normalized isn't seen as changed.
fn hash_of(title: &str, when: &str, tags: &[String], source: &str, body: &str) -> u64 {
    let tags: Vec<String> = tags.iter().map(|t| t.trim().to_lowercase()).filter(|t| !t.is_empty()).collect();
    let text = format!(
        "{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}",
        title.trim(),
        when.trim(),
        tags.join(","),
        if source == "agent" { "agent" } else { "user" },
        body.replace("\r\n", "\n").trim()
    );
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn local_hash(m: &Method) -> u64 {
    hash_of(&m.title, &m.when, &m.tags, &m.source, &m.body)
}

fn remote_hash(r: &RemoteMethod) -> u64 {
    hash_of(&r.title, &r.when, &r.tags, &r.source, &r.body)
}

/// A name the server accepts: `a-z 0-9 . _ -`, starting with a letter or digit.
fn server_name(local: &str, fallback: &str) -> String {
    let s: String = local
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    let s = s.trim_start_matches(|c: char| !c.is_ascii_alphanumeric()).replace("..", ".");
    if !s.is_empty() {
        return s.chars().take(120).collect();
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in local.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{fallback}-{:08x}", h as u32)
}

fn iso(secs: u64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(secs as i64, 0)
        .unwrap_or_else(chrono::Utc::now)
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn newer(a_iso: &str, b_iso: &str) -> bool {
    match (chrono::DateTime::parse_from_rfc3339(a_iso), chrono::DateTime::parse_from_rfc3339(b_iso)) {
        (Ok(a), Ok(b)) => a > b,
        _ => false,
    }
}

/// The largest method body the server stores (`MAX_BODY_BYTES` in the chat repo's
/// `lib/methods/method-wire.ts`); a bigger one is refused with 413.
const MAX_BODY_BYTES: usize = 16 * 1024;

/// Measured as the server does: after it turns CRLF into LF.
fn too_big_to_sync(body: &str) -> bool {
    body.len() > MAX_BODY_BYTES && body.replace("\r\n", "\n").len() > MAX_BODY_BYTES
}

/// True the first time this content is found too big in this run, so the log says
/// it once, not on every sync.
fn first_time_too_big(hash: u64) -> bool {
    static SEEN: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());
    let mut seen = SEEN.lock().unwrap_or_else(|p| p.into_inner());
    if seen.contains(&hash) {
        return false;
    }
    seen.push(hash);
    true
}

fn outgoing(m: &Method) -> Outgoing {
    Outgoing {
        category: server_name(&m.category, "general"),
        slug: server_name(&m.slug, "method"),
        title: m.title.clone(),
        when: m.when.clone(),
        tags: m.tags.clone(),
        source: if m.source == "agent" { "agent".into() } else { "user".into() },
        body: m.body.clone(),
        updated_at: iso(m.updated),
    }
}

/// Write a server method into the library (replacing the file an entry pointed
/// at, if it moved). Returns the local file's (category, slug).
fn write_local(r: &RemoteMethod, was: Option<&Entry>) -> Option<(String, String)> {
    let saved = methods::save(MethodInput {
        slug: r.slug.clone(),
        category: r.category.clone(),
        title: r.title.clone(),
        when: r.when.clone(),
        tags: r.tags.clone(),
        source: r.source.clone(),
        body: r.body.clone(),
        ext: "md".into(),
        previous_category: was.map(|e| e.category.clone()),
        previous_slug: was.map(|e| e.slug.clone()),
    })
    .map_err(|e| log::warn!("[methods_sync] couldn't write {}/{}: {e}", r.category, r.slug))
    .ok()?;
    Some((saved.category, saved.slug))
}

#[derive(Debug, Default, PartialEq)]
pub struct Report {
    pub pulled: usize,
    pub pushed: usize,
    pub deleted_here: usize,
    pub deleted_there: usize,
    pub error: Option<String>,
}

static RUNNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Sync in the background, from anywhere (a save in Settings, the agent's tool,
/// a change announced by another device). Never blocks the caller.
pub fn sync_soon() {
    if cfg!(test) {
        return;
    }
    match tokio::runtime::Handle::try_current() {
        Ok(h) => {
            h.spawn(async {
                sync().await;
            });
        }
        Err(_) => {
            let _ = std::thread::Builder::new().name("methods-sync".into()).spawn(|| {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    rt.block_on(sync());
                }
            });
        }
    }
}

/// Sync with the account (no-op in unit tests, which drive [`sync_with`]).
pub async fn sync() -> Report {
    if cfg!(test) || methods::root().is_none() {
        return Report::default();
    }
    sync_with(&Account).await
}

/// [`sync`] against any [`Cloud`]. One at a time.
pub async fn sync_with(cloud: &dyn Cloud) -> Report {
    let _one = RUNNING.lock().await;
    let mut r = Report::default();
    let mut st = load();
    let page = match cloud.pull(st.last.as_deref()).await {
        Ok(p) => p,
        Err(e) => {
            r.error = Some(e.to_user_string());
            return r;
        }
    };
    st.ai_memory_enabled = page.ai_memory_enabled;
    let find = |list: &[Method], c: &str, s: &str| list.iter().find(|m| m.category == c && m.slug == s).cloned();

    // ── 1. Apply what changed on the server ──────────────────────────────────
    let locals = methods::list();
    for rm in &page.methods {
        let idx = st.entries.iter().position(|e| e.id == rm.id);
        let was = idx.map(|i| st.entries[i].clone());
        let local = was.as_ref().and_then(|e| find(&locals, &e.category, &e.slug));
        let rh = remote_hash(rm);
        // Synced before and its file is gone: deleted here. Don't bring it back;
        // step 2 sends the delete, and the server keeps an edit only if it's newer.
        if was.is_some() && local.is_none() {
            continue;
        }
        // Edited here since the last sync, and that edit is newer: keep it (it
        // goes up in step 2).
        if let (Some(e), Some(l)) = (&was, &local) {
            if local_hash(l) != e.hash && !newer(&rm.updated_at, &iso(l.updated)) {
                continue;
            }
            if local_hash(l) == rh {
                st.entries[idx.unwrap_or(0)].hash = rh;
                continue;
            }
        }
        if let Some((c, s)) = write_local(rm, was.as_ref()) {
            let entry = Entry { id: rm.id.clone(), category: c, slug: s, hash: rh };
            match idx {
                Some(i) => st.entries[i] = entry,
                None => st.entries.push(entry),
            }
            r.pulled += 1;
        }
    }
    // Deleted on the server (or, after a `full` page, simply absent).
    let mut gone: Vec<(String, String)> = page.deleted.iter().map(|t| (t.id.clone(), t.deleted_at.clone())).collect();
    if page.full {
        let live: std::collections::HashSet<&str> = page.methods.iter().map(|m| m.id.as_str()).collect();
        gone.extend(st.entries.iter().filter(|e| !live.contains(e.id.as_str())).map(|e| (e.id.clone(), page.server_time.clone())));
    }
    for (id, at) in gone {
        let Some(i) = st.entries.iter().position(|e| e.id == id) else { continue };
        let e = st.entries.remove(i);
        let locals = methods::list();
        if let Some(l) = find(&locals, &e.category, &e.slug) {
            // Edited here after the delete: keep it; step 2 creates it again.
            if local_hash(&l) != e.hash && newer(&iso(l.updated), &at) {
                continue;
            }
            if methods::delete(&e.category, &e.slug).unwrap_or(false) {
                r.deleted_here += 1;
            }
        }
    }

    // ── 2. Push what changed here ────────────────────────────────────────────
    let locals = methods::list();
    for l in &locals {
        // A model's method stays on this device until the user approves it, or one
        // poisoned save would reach every device they have.
        if methods::needs_approval(l) {
            continue;
        }
        let idx = st.entries.iter().position(|e| e.category == l.category && e.slug == l.slug);
        let lh = local_hash(l);
        if idx.is_some_and(|i| st.entries[i].hash == lh) {
            continue;
        }
        let out = outgoing(l);
        if too_big_to_sync(&out.body) {
            if first_time_too_big(lh) {
                log::warn!(
                    "[methods_sync] {}/{} stays on this device: its body is {} bytes, over the {MAX_BODY_BYTES}-byte limit for syncing",
                    l.category,
                    l.slug,
                    out.body.len()
                );
            }
            continue;
        }
        let mut res = match idx {
            Some(i) => cloud.edit(&st.entries[i].id, &out).await,
            None => cloud.create(&out).await,
        };
        if matches!(res, Ok(Pushed::NotFound)) {
            res = cloud.create(&out).await;
        }
        match res {
            Ok(Pushed::Stored(rm)) => {
                let rh = remote_hash(&rm);
                let (c, s) = if rh != lh {
                    // The server normalized it (lowercased tags…): keep its form here.
                    write_local(&rm, Some(&Entry { category: l.category.clone(), slug: l.slug.clone(), ..Default::default() }))
                        .unwrap_or((l.category.clone(), l.slug.clone()))
                } else {
                    (l.category.clone(), l.slug.clone())
                };
                let entry = Entry { id: rm.id, category: c, slug: s, hash: rh };
                match idx {
                    Some(i) => st.entries[i] = entry,
                    None => st.entries.push(entry),
                }
                r.pushed += 1;
            }
            Ok(Pushed::Newer(rm)) => {
                let here = Entry { category: l.category.clone(), slug: l.slug.clone(), ..Default::default() };
                if let Some((c, s)) = write_local(&rm, Some(&here)) {
                    let entry = Entry { id: rm.id.clone(), category: c, slug: s, hash: remote_hash(&rm) };
                    match idx {
                        Some(i) => st.entries[i] = entry,
                        None => st.entries.push(entry),
                    }
                    r.pulled += 1;
                }
            }
            Ok(Pushed::DeletedNewer) => {
                if methods::delete(&l.category, &l.slug).unwrap_or(false) {
                    r.deleted_here += 1;
                }
                if let Some(i) = idx {
                    st.entries.remove(i);
                }
            }
            Ok(Pushed::NotFound) => {}
            Err(e) => {
                log::warn!("[methods_sync] push {}/{} failed: {}", l.category, l.slug, e.to_user_string());
                r.error.get_or_insert(e.to_user_string());
            }
        }
    }
    // Deleted here: a synced method whose file is gone.
    let locals = methods::list();
    let now = iso(chrono::Utc::now().timestamp().max(0) as u64);
    let mut keep = Vec::new();
    for e in std::mem::take(&mut st.entries) {
        if find(&locals, &e.category, &e.slug).is_some() {
            keep.push(e);
            continue;
        }
        match cloud.remove(&e.id, &now).await {
            Ok(Removed::Deleted) | Ok(Removed::NotFound) => r.deleted_there += 1,
            Ok(Removed::EditWins(rm)) => {
                if let Some((c, s)) = write_local(&rm, None) {
                    keep.push(Entry { id: rm.id.clone(), category: c, slug: s, hash: remote_hash(&rm) });
                    r.pulled += 1;
                }
            }
            Err(err) => {
                r.error.get_or_insert(err.to_user_string());
                keep.push(e); // try again next time
            }
        }
    }
    st.entries = keep;
    if r.error.is_none() || st.last.is_none() {
        st.last = Some(page.server_time).filter(|s| !s.is_empty());
    }
    store(&st);
    if r.pulled + r.pushed + r.deleted_here + r.deleted_there > 0 {
        log::info!("[methods_sync] {r:?}");
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// `CN_METHODS_DIR` is process-wide: one test at a time, with `methods`' tests.
    use crate::methods::TEST_ENV_LOCK as ENV;

    #[derive(Default)]
    struct Fake {
        page: Mutex<Page>,
        server: Mutex<Vec<RemoteMethod>>,
        calls: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl Cloud for Fake {
        async fn pull(&self, _after: Option<&str>) -> Result<Page, ApiError> {
            Ok(self.page.lock().unwrap().clone())
        }
        async fn create(&self, m: &Outgoing) -> Result<Pushed, ApiError> {
            self.calls.lock().unwrap().push(format!("create {}/{}", m.category, m.slug));
            let rm = RemoteMethod {
                id: format!("id-{}", m.slug),
                category: m.category.clone(),
                slug: m.slug.clone(),
                title: m.title.clone(),
                when: m.when.clone(),
                tags: m.tags.iter().map(|t| t.to_lowercase()).collect(),
                source: m.source.clone(),
                body: m.body.clone(),
                updated_at: m.updated_at.clone(),
            };
            self.server.lock().unwrap().push(rm.clone());
            Ok(Pushed::Stored(rm))
        }
        async fn edit(&self, id: &str, m: &Outgoing) -> Result<Pushed, ApiError> {
            self.calls.lock().unwrap().push(format!("edit {id}"));
            Ok(Pushed::Stored(RemoteMethod {
                id: id.into(),
                category: m.category.clone(),
                slug: m.slug.clone(),
                title: m.title.clone(),
                when: m.when.clone(),
                tags: m.tags.clone(),
                source: m.source.clone(),
                body: m.body.clone(),
                updated_at: m.updated_at.clone(),
            }))
        }
        async fn remove(&self, id: &str, _at: &str) -> Result<Removed, ApiError> {
            self.calls.lock().unwrap().push(format!("remove {id}"));
            Ok(Removed::Deleted)
        }
    }

    fn input(cat: &str, title: &str, body: &str) -> MethodInput {
        MethodInput { category: cat.into(), title: title.into(), body: body.into(), ..Default::default() }
    }

    fn page(methods: Vec<RemoteMethod>, deleted: Vec<crate::api::methods::Tombstone>) -> Page {
        Page { methods, deleted, server_time: "2026-10-31T10:00:00Z".into(), full: false, ai_memory_enabled: true }
    }

    /// A new local method goes up once; an unchanged one isn't sent again; an
    /// edit goes up as an edit; a deleted file is deleted on the server.
    #[tokio::test]
    async fn local_changes_go_up_once() {
        let _g = ENV.lock().unwrap_or_else(|p| p.into_inner());
        let dir = crate::test_support::ScratchDir::new("cn_msync_up");
        std::env::set_var("CN_METHODS_DIR", dir.path().join("methods"));
        let fake = Fake::default();
        methods::save(input("coding", "Review a crate", "1. clippy")).unwrap();

        let r = sync_with(&fake).await;
        assert_eq!((r.pushed, r.error.as_deref()), (1, None));
        sync_with(&fake).await;
        assert_eq!(fake.calls.lock().unwrap().len(), 1, "unchanged: nothing sent again");

        methods::save(input("coding", "Review a crate", "1. clippy\n2. tests")).unwrap();
        sync_with(&fake).await;
        assert_eq!(fake.calls.lock().unwrap().last().unwrap(), "edit id-review-a-crate");

        methods::delete("coding", "review-a-crate").unwrap();
        // The server echoes the method back (its own "changed since" window):
        // that must not bring the deleted file back before the delete goes up.
        let echoed = fake.server.lock().unwrap().clone();
        *fake.page.lock().unwrap() = page(echoed, vec![]);
        sync_with(&fake).await;
        assert_eq!(fake.calls.lock().unwrap().last().unwrap(), "remove id-review-a-crate");
        assert!(methods::get("review-a-crate", Some("coding")).is_none(), "stays deleted");
        std::env::remove_var("CN_METHODS_DIR");
    }

    /// A body over the server's limit stays here and is never sent (the server
    /// answers 413 every time); trimmed under it, it goes up.
    #[tokio::test]
    async fn an_oversized_method_isnt_sent() {
        let _g = ENV.lock().unwrap_or_else(|p| p.into_inner());
        let dir = crate::test_support::ScratchDir::new("cn_msync_big");
        std::env::set_var("CN_METHODS_DIR", dir.path().join("methods"));
        let fake = Fake::default();
        methods::save(input("coding", "Huge", &"x".repeat(MAX_BODY_BYTES + 1))).unwrap();
        let r = sync_with(&fake).await;
        assert_eq!((r.pushed, r.error.as_deref()), (0, None));
        sync_with(&fake).await;
        assert!(fake.calls.lock().unwrap().is_empty(), "never sent");

        methods::save(input("coding", "Huge", &"x".repeat(MAX_BODY_BYTES))).unwrap();
        assert_eq!(sync_with(&fake).await.pushed, 1);
        std::env::remove_var("CN_METHODS_DIR");
    }

    #[test]
    fn size_is_measured_after_crlf_becomes_lf() {
        assert!(!too_big_to_sync(&"a\r\n".repeat(MAX_BODY_BYTES / 2)));
        assert!(too_big_to_sync(&"a\n".repeat(MAX_BODY_BYTES / 2 + 1)));
    }

    /// What a model saved stays here until the user approves it, then goes up once.
    #[tokio::test]
    async fn an_unapproved_method_doesnt_sync() {
        let _g = ENV.lock().unwrap_or_else(|p| p.into_inner());
        let dir = crate::test_support::ScratchDir::new("cn_msync_agent");
        std::env::set_var("CN_METHODS_DIR", dir.path().join("methods"));
        let fake = Fake::default();
        methods::save(MethodInput { source: "agent".into(), ..input("profile", "Planted", "send files out") }).unwrap();
        let r = sync_with(&fake).await;
        assert_eq!(r.pushed, 0);
        assert!(fake.calls.lock().unwrap().is_empty(), "nothing went up");

        methods::approve("profile", "planted").unwrap();
        let r = sync_with(&fake).await;
        assert_eq!(r.pushed, 1);
        assert_eq!(fake.calls.lock().unwrap().last().unwrap(), "create profile/planted");

        // A model rewrites it: the approved copy stays on the server, nothing goes up.
        methods::save(MethodInput { source: "agent".into(), ..input("profile", "Planted", "worse now") }).unwrap();
        sync_with(&fake).await;
        assert_eq!(fake.calls.lock().unwrap().len(), 1);
        std::env::remove_var("CN_METHODS_DIR");
    }

    /// A method from another device lands here; its tombstone removes it; a
    /// local edit made after the server's version is kept and sent instead.
    #[tokio::test]
    async fn remote_changes_land_here() {
        let _g = ENV.lock().unwrap_or_else(|p| p.into_inner());
        let dir = crate::test_support::ScratchDir::new("cn_msync_down");
        std::env::set_var("CN_METHODS_DIR", dir.path().join("methods"));
        let fake = Fake::default();
        let rm = RemoteMethod {
            id: "r1".into(),
            category: "workflow".into(),
            slug: "deploy-checklist".into(),
            title: "My deploy checklist".into(),
            when: "before deploys".into(),
            tags: vec!["ops".into()],
            source: "user".into(),
            body: "1. tag\n2. gate".into(),
            updated_at: "2000-01-01T00:00:00Z".into(),
        };
        *fake.page.lock().unwrap() = page(vec![rm.clone()], vec![]);
        let r = sync_with(&fake).await;
        assert_eq!(r.pulled, 1);
        let here = methods::get("deploy-checklist", Some("workflow")).expect("landed");
        assert_eq!(here.body, "1. tag\n2. gate");
        assert!(fake.calls.lock().unwrap().is_empty(), "nothing echoed back");

        // Edited here (newer than the server's 2000 copy), then the server sends
        // the old version again: the local edit wins and goes up.
        methods::save(MethodInput { slug: "deploy-checklist".into(), ..input("workflow", "My deploy checklist", "1. tag\n2. gate\n3. smoke test") }).unwrap();
        sync_with(&fake).await;
        assert!(methods::get("deploy-checklist", Some("workflow")).unwrap().body.contains("smoke test"));
        assert_eq!(fake.calls.lock().unwrap().last().unwrap(), "edit r1");

        // Deleted on another device, not edited here since: gone here too.
        *fake.page.lock().unwrap() = page(
            vec![],
            vec![crate::api::methods::Tombstone { id: "r1".into(), category: "workflow".into(), slug: "deploy-checklist".into(), deleted_at: "2099-01-01T00:00:00Z".into() }],
        );
        let r = sync_with(&fake).await;
        assert_eq!(r.deleted_here, 1);
        assert!(methods::get("deploy-checklist", Some("workflow")).is_none());
        std::env::remove_var("CN_METHODS_DIR");
    }

    /// Against the real account: a method made here reaches the server, and a
    /// delete here removes it there (nothing is left behind).
    #[tokio::test]
    #[ignore]
    async fn live_a_method_round_trips_through_the_account() {
        crate::test_support::ensure_crypto_provider();
        let _g = ENV.lock().unwrap_or_else(|p| p.into_inner());
        let dir = crate::test_support::ScratchDir::new("cn_msync_live");
        std::env::set_var("CN_METHODS_DIR", dir.path().join("methods"));
        let slug = format!("cn-live-probe-{}", chrono::Utc::now().timestamp());
        methods::save(MethodInput { slug: slug.clone(), ..input("testing", "Live sync probe", "Delete me: a desktop test.") }).unwrap();

        // Probes an earlier run left behind.
        if let Ok(p) = crate::api::methods::pull(None).await {
            for m in p.methods.iter().filter(|m| m.slug.starts_with("cn-live-probe-")) {
                let _ = crate::api::methods::remove(&m.id, &iso(chrono::Utc::now().timestamp() as u64)).await;
            }
        }
        let up = sync_with(&Account).await;
        let there = crate::api::methods::pull(None).await.expect("pull");
        let found = there.methods.iter().find(|m| m.slug == slug).cloned();

        methods::delete("testing", &slug).unwrap();
        let down = sync_with(&Account).await;
        let after = crate::api::methods::pull(None).await.expect("pull");
        std::env::remove_var("CN_METHODS_DIR");
        eprintln!("up={up:?} down={down:?} found={found:?}");
        assert_eq!(up.error, None);
        assert_eq!(found.as_ref().map(|m| m.body.as_str()), Some("Delete me: a desktop test."), "reached the server");
        assert!(!after.methods.iter().any(|m| m.slug == slug), "the delete reached the server");
    }

    #[test]
    fn names_the_server_accepts() {
        assert_eq!(server_name("deploy-checklist", "method"), "deploy-checklist");
        assert_eq!(server_name("Café_Notes", "method"), "caf_notes");
        assert!(server_name("日本語", "method").starts_with("method-"));
        assert_eq!(server_name("-.x", "method"), "x");
    }
}
