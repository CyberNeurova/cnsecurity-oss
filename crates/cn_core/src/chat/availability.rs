//! Can this chat actually be continued *here*?
//!
//! # The problem this exists to solve
//!
//! Chats sync to the cloud. Working directories do not — they are local, by
//! design, because a path on a Mac means nothing on Windows. Put those two facts
//! together and a Code or Research chat started on one machine appears in the
//! sidebar of another, looking completely ordinary, sitting near the top of the
//! list because it was worked on recently, with a composer inviting you to
//! continue it. The directory that gave it all of its meaning is not there.
//!
//!
//! > if i did something on mac then open my account in windows the work on mac
//! > shows up in windows now how is this when its known verry the working dir is
//! > on mac this is dumb design
//!
//! They are right, and it is worse than an oversight. [`ChatSummary::local_only`]
//! was declared, and documented as keeping Code chats off the cloud entirely
//! "per the user's no chaos / no traffic directive" — but nothing in the codebase
//! ever set it or read it, and the function its documentation credited
//! (`sync_turn_pair_with_surface`) does not exist. Every surface has been syncing
//! unconditionally the whole time.
//!
//! [`ChatSummary::local_only`]: crate::api::chats::ChatSummary::local_only
//!
//! # Why the working directory is the signal, rather than a device id
//!
//! The obvious approach is to stamp each chat with the device that created it and
//! compare. That needs the server to round-trip a new field, and it answers a
//! subtly wrong question: *where was this chat born?* rather than *can it run
//! here?*
//!
//! Those differ in cases that actually happen. A directory synced between two
//! machines (Dropbox, a network share, the same repo cloned to the same path)
//! genuinely can be continued on either — a device check would wrongly lock it.
//! And a chat born on THIS machine whose folder has since been deleted genuinely
//! cannot be continued — a device check would wrongly allow it, and the agent
//! would start inventing paths.
//!
//! So the question asked here is the operational one: **is the directory this
//! chat is bound to present on this machine right now?** It needs no server
//! change, it is correct in both cases above, and it degrades honestly — a chat
//! we know nothing about is treated as belonging elsewhere rather than assumed
//! to be fine.
//!
//! Plain Chat and Cowork are unaffected: they never had a directory, so they are
//! portable and stay portable.

use std::path::Path;

use super::types::ChatSurface;

/// Whether a chat can be continued on this machine, and if not, why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatAvailability {
    /// Continue normally. Either the chat needs no directory (Chat / Cowork), or
    /// the directory it is bound to is present here.
    Active,
    /// A directory-scoped chat with no directory known on this machine — almost
    /// always because it was started on another device. Readable, not runnable.
    OtherDevice,
    /// Bound to a directory that no longer exists. The chat's memory — the files
    /// it read, wrote and reasoned about — is gone, so it is archived rather
    /// than left looking live.
    WorkdirMissing {
        /// The path as recorded, so the UI can say which folder went away.
        path: String,
    },
}

impl ChatAvailability {
    /// Can the user send a new message?
    ///
    /// Both non-`Active` states are read-only. Sending into a chat whose
    /// directory is absent is precisely the failure being fixed: the agent is
    /// handed a workspace that is not there and starts guessing at paths.
    pub fn can_send(&self) -> bool {
        matches!(self, ChatAvailability::Active)
    }

    /// Should this chat sit in the normal, recency-ordered list?
    pub fn in_active_list(&self) -> bool {
        matches!(self, ChatAvailability::Active)
    }

    /// Short label for the sidebar badge.
    pub fn badge(&self) -> Option<&'static str> {
        match self {
            ChatAvailability::Active => None,
            ChatAvailability::OtherDevice => Some("Other device"),
            ChatAvailability::WorkdirMissing { .. } => Some("Folder missing"),
        }
    }

    /// One line explaining the state, for a tooltip or the disabled composer.
    /// Says what happened and what the user can do, never just "unavailable".
    pub fn explanation(&self) -> Option<String> {
        match self {
            ChatAvailability::Active => None,
            ChatAvailability::OtherDevice => Some(
                "This chat was started on another device, in a folder that isn't on this \
                 machine. Choose that project's folder here (a clone or copy) to continue it, \
                 or keep reading it as-is."
                    .to_string(),
            ),
            ChatAvailability::WorkdirMissing { path } => Some(format!(
                "The folder this chat worked in is gone ({path}), so it has been archived. \
                 Its history is intact — start a new chat to work in a different folder."
            )),
        }
    }
}

/// Decide whether a chat can run here.
///
/// `workdir` is the directory recorded for this chat **on this machine**, which
/// is `None` for a chat that arrived from the cloud (the server does not carry
/// working directories). `exists` reports whether that path is present — passed
/// in rather than probed so this stays a pure function and the tests do not have
/// to touch the filesystem; [`availability`] is the wrapper that probes.
pub fn availability_with(
    surface: ChatSurface,
    workdir: Option<&str>,
    exists: impl Fn(&Path) -> bool,
) -> ChatAvailability {
    // Chat and Cowork never had a directory. They are portable across devices
    // and must stay that way — this is deliberately not a blanket restriction on
    // syncing, only on the surfaces where a directory is load-bearing.
    if !surface_needs_workdir(surface) {
        return ChatAvailability::Active;
    }
    match workdir.map(str::trim).filter(|s| !s.is_empty()) {
        None => ChatAvailability::OtherDevice,
        Some(dir) => {
            if exists(Path::new(dir)) {
                ChatAvailability::Active
            } else {
                ChatAvailability::WorkdirMissing { path: dir.to_string() }
            }
        }
    }
}

/// [`availability_with`], probing the real filesystem.
pub fn availability(surface: ChatSurface, workdir: Option<&str>) -> ChatAvailability {
    // An environment's folder can't be checked without starting it; a run reports it.
    availability_with(surface, workdir, |p| p.is_dir() || crate::environment::is_remote(p))
}

/// Surfaces whose work is meaningless without a directory.
pub fn surface_needs_workdir(surface: ChatSurface) -> bool {
    matches!(surface, ChatSurface::Code | ChatSurface::Research)
}

/// Why a requested working directory was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkdirLocked {
    /// The directory the chat is bound to and will keep using.
    pub locked_to: String,
    /// What was asked for instead.
    pub requested: String,
}

/// Resolve the working directory for a turn, honouring the lock.
///
/// # Why a chat's directory is fixed once it starts
///
///
/// > ones a user chooses a working dir and has alredy started chating the dir
/// > should be locked to that chat meaning user cant change it
///
/// The reason it matters is that the directory is not a setting, it is the
/// chat's memory. Every file the agent read, every path it wrote, every
/// conclusion it drew is relative to that folder. Repointing it mid-conversation
/// does not move the work — it invalidates the history while leaving it on
/// screen, and the agent then reasons confidently about files that were never
/// there.
///
/// Before this, the directory arrived from the frontend on every single send and
/// was never checked against the chat, so it could change silently between
/// turns.
///
/// The lock applies only once the chat has actually started (`has_turns`);
/// choosing, or changing your mind about, the folder for a chat that has not run
/// yet is ordinary setup and stays allowed.
pub fn resolve_workdir(
    bound: Option<&str>,
    requested: Option<&str>,
    has_turns: bool,
) -> Result<Option<String>, WorkdirLocked> {
    let clean = |s: Option<&str>| {
        s.map(str::trim).filter(|v| !v.is_empty()).map(str::to_string)
    };
    let bound = clean(bound);
    let requested = clean(requested);

    match (bound, requested) {
        // Not started yet, or never had one: whatever was asked for wins.
        (None, req) => Ok(req),
        // Bound, and the chat has not run yet — still setup, so allow a change.
        (Some(b), req) if !has_turns => Ok(req.or(Some(b))),
        // Bound and running: the binding wins. A request for the SAME directory
        // is not a conflict, and neither is sending nothing (the common case —
        // the caller simply did not supply one).
        (Some(b), None) => Ok(Some(b)),
        (Some(b), Some(r)) if same_dir(&b, &r) => Ok(Some(b)),
        (Some(b), Some(r)) => Err(WorkdirLocked { locked_to: b, requested: r }),
    }
}

/// Are these the same directory, allowing for the ways the same path gets
/// written? Windows is case-insensitive and mixes separators, and a trailing
/// slash is meaningless — treating any of those as a conflict would lock users
/// out of their own chats over cosmetics.
fn same_dir(a: &str, b: &str) -> bool {
    let norm = |s: &str| {
        let s = s.replace('\\', "/");
        let t = s.trim_end_matches('/').to_string();
        if cfg!(windows) { t.to_lowercase() } else { t }
    };
    norm(a) == norm(b)
}

// ---------------------------------------------------------------------------
// Which directory is each chat bound to, on this machine
// ---------------------------------------------------------------------------
//
// Kept HERE rather than on the chat record for two reasons. It must be local —
// a path is meaningless on another device, which is the whole point of this
// module — and it must not depend on the frontend, which previously supplied the
// directory afresh on every send with nothing checking it. A store the engine
// owns is what makes the lock real instead of advisory.

use std::collections::HashMap;

fn bindings_path() -> Option<std::path::PathBuf> {
    crate::paths::config_root().map(|d| d.join("chat-workdirs.json"))
}

static BINDINGS: std::sync::RwLock<Option<HashMap<String, String>>> =
    std::sync::RwLock::new(None);
static BINDINGS_LOADED: std::sync::Once = std::sync::Once::new();

fn load_bindings() {
    BINDINGS_LOADED.call_once(|| {
        let map = bindings_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str::<HashMap<String, String>>(&raw).ok())
            .unwrap_or_default();
        if let Ok(mut g) = BINDINGS.write() {
            *g = Some(map);
        }
    });
}

/// The directory this chat is bound to on this machine, if any.
///
/// `None` means one of two things, and they are deliberately not distinguished:
/// the chat was started elsewhere, or it is a surface that never had a
/// directory. [`availability`] separates them using the surface.
pub fn bound_workdir(chat_id: &str) -> Option<String> {
    load_bindings();
    BINDINGS
        .read()
        .ok()
        .and_then(|g| g.as_ref().and_then(|m| m.get(chat_id).cloned()))
}

/// Bind a chat to a directory. First writer wins — later calls for the same chat
/// are ignored, which is what makes the binding a lock rather than a cache.
/// [`resolve_workdir`] is where a conflicting request is reported; this is the
/// storage underneath it.
pub fn bind_workdir(chat_id: &str, dir: &str) {
    let dir = dir.trim();
    if chat_id.trim().is_empty() || dir.is_empty() {
        return;
    }
    // Every bound folder is by definition one the user works in, so this is the
    // natural place to feed the picker — no separate bookkeeping to forget.
    remember_workdir(dir);
    load_bindings();
    let mut write_out = None;
    if let Ok(mut g) = BINDINGS.write() {
        let map = g.get_or_insert_with(HashMap::new);
        if !map.contains_key(chat_id) {
            map.insert(chat_id.to_string(), dir.to_string());
            write_out = Some(map.clone());
        }
    }
    let Some(map) = write_out else { return };
    let Some(path) = bindings_path() else { return };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if serde_json::to_string_pretty(&map)
        .map(|j| std::fs::write(&path, j))
        .is_err()
    {
        log::warn!("[chat] could not persist the workdir binding for {chat_id}");
    }
}

/// Forget a chat's binding — used when the chat is deleted, so the file does not
/// accumulate entries for chats that no longer exist.
pub fn forget_workdir(chat_id: &str) {
    load_bindings();
    let mut write_out = None;
    if let Ok(mut g) = BINDINGS.write() {
        if let Some(map) = g.as_mut() {
            if map.remove(chat_id).is_some() {
                write_out = Some(map.clone());
            }
        }
    }
    let Some(map) = write_out else { return };
    let Some(path) = bindings_path() else { return };
    let _ = serde_json::to_string_pretty(&map).map(|j| std::fs::write(&path, j));
}

/// Why a rebind was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebindRefused {
    /// The chat's folder is still there — the lock holds (see [`resolve_workdir`]).
    StillPresent(String),
    /// The replacement folder doesn't exist.
    NewMissing(String),
}

impl RebindRefused {
    pub fn message(&self) -> String {
        match self {
            RebindRefused::StillPresent(p) => format!(
                "This chat is still working in {p}. A chat's folder only changes when that folder is gone."
            ),
            RebindRefused::NewMissing(p) => format!("{p} isn't a folder on this machine."),
        }
    }
}

/// The ONE way a started chat's folder changes: its folder isn't reachable here
/// and the user picks one. Two cases:
/// - its bound folder is gone (moved, renamed, deleted, drive unplugged);
/// - it has no folder on THIS machine (started on another device) — the owner:
///   "other devices' chats can also get to find a folder, this helps recovering
///   the chat" (e.g. the same repo cloned here).
pub fn rebind_allowed(
    bound: Option<&str>,
    bound_exists: bool,
    new_dir: &str,
    new_exists: bool,
) -> Result<(), RebindRefused> {
    if let Some(b) = bound.map(str::trim).filter(|s| !s.is_empty()) {
        if bound_exists {
            return Err(RebindRefused::StillPresent(b.to_string()));
        }
    }
    if !new_exists {
        return Err(RebindRefused::NewMissing(new_dir.to_string()));
    }
    Ok(())
}

/// Rebind a chat whose folder went missing to `new_dir` (see [`rebind_allowed`]).
pub fn rebind_missing_workdir(chat_id: &str, new_dir: &str) -> Result<(), RebindRefused> {
    let bound = bound_workdir(chat_id);
    let new_dir = new_dir.trim();
    rebind_allowed(
        bound.as_deref(),
        bound.as_deref().is_some_and(|b| Path::new(b).is_dir()),
        new_dir,
        Path::new(new_dir).is_dir(),
    )?;
    // `bind_workdir` is first-writer-wins (that's the lock), so clear first.
    forget_workdir(chat_id);
    bind_workdir(chat_id, new_dir);
    if let Some(old) = bound.filter(|b| b.trim() != new_dir) {
        record_move(chat_id, &old);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// A chat whose folder moved
// ---------------------------------------------------------------------------

fn moves_path() -> Option<std::path::PathBuf> {
    crate::paths::config_root().map(|d| d.join("chat-moved-from.json"))
}

fn load_moves() -> HashMap<String, String> {
    moves_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn record_move(chat_id: &str, old_dir: &str) {
    if cfg!(test) {
        return;
    }
    let Some(p) = moves_path() else { return };
    let mut m = load_moves();
    m.insert(chat_id.to_string(), old_dir.to_string());
    let _ = std::fs::write(p, serde_json::to_vec_pretty(&m).unwrap_or_default());
}

/// The note for a run in a chat whose folder moved (its history, prose and tool
/// steps alike, may still name the old one).
pub fn folder_moved_note(chat_id: &str, current: &str) -> Option<String> {
    let old = load_moves().remove(chat_id)?;
    moved_note(&old, current)
}

fn moved_note(old: &str, current: &str) -> Option<String> {
    (old.trim() != current.trim()).then(|| {
        format!(
            "\n\nThis chat's folder MOVED. Earlier messages mention `{old}` \u{2014} that folder is gone. \
             The folder is now `{current}`: use it for every path, never the old one."
        )
    })
}

/// Availability for a chat by id — the form the sidebar wants.
pub fn availability_for_chat(chat_id: &str, surface: ChatSurface) -> ChatAvailability {
    availability(surface, bound_workdir(chat_id).as_deref())
}

// ---------------------------------------------------------------------------
// Directories the user has actually worked in
// ---------------------------------------------------------------------------
//
// Picking a folder used to mean the native OS dialog, every time, starting from
// wherever it felt like â€” so returning to a project you use daily cost the same
// effort as opening one for the first time, and the app never learned anything
// about how you work.
//
// This is the list behind the folder picker: most-recent-first, deduplicated,
// and capped. It is per-user (not per-project) and lives beside the per-chat
// bindings.

/// Per account (`~/.cyberneurova/users/<sub>/recent-workdirs.json`): the folders
/// one account works in are not offered to another. Signed out there is none.
fn recents_path() -> Option<std::path::PathBuf> {
    crate::paths::account_dir().map(|d| d.join("recent-workdirs.json"))
}

/// How many directories to keep. Enough to cover the projects someone actually
/// moves between, short enough that the picker stays a list rather than a
/// filesystem browser.
const MAX_RECENT_WORKDIRS: usize = 30;

/// One entry in the picker.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecentWorkdir {
    /// Absolute path â€” what actually gets used.
    pub path: String,
    /// Last path segment, for the row label.
    pub name: String,
    /// The containing directory, shown UNDER the name.
    ///
    /// Not decoration: a user with `â€¦/Desktop/GPUfix` and `â€¦/dev/GPUfix` sees two
    /// identical rows without it, and picking the wrong one silently points the
    /// agent at the wrong project.
    pub parent: String,
}

fn to_entry(path: &str) -> RecentWorkdir {
    let norm = path.replace('\\', "/");
    let trimmed = norm.trim_end_matches('/');
    let (parent, name) = match trimmed.rsplit_once('/') {
        Some((p, n)) if !n.is_empty() => (p.to_string(), n.to_string()),
        _ => (String::new(), trimmed.to_string()),
    };
    RecentWorkdir { path: path.to_string(), name, parent }
}

/// The directories the user has worked in, most recent first.
pub fn recent_workdirs() -> Vec<RecentWorkdir> {
    let Some(p) = recents_path() else { return Vec::new() };
    let Ok(raw) = std::fs::read_to_string(p) else { return Vec::new() };
    let paths: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
    paths
        .into_iter()
        // A folder that has since been deleted or unmounted is dead weight in a
        // picker â€” silently drop it rather than offer a path that cannot work.
        .filter(|p| std::path::Path::new(p).is_dir() || crate::environment::parse(p).is_some())
        .map(|p| to_entry(&p))
        .collect()
}

/// Record that the user worked in this directory. Moves an existing entry back
/// to the front rather than duplicating it, so the list orders by RECENCY of use
/// and not by when a folder was first seen.
pub fn remember_workdir(path: &str) {
    let path = path.trim();
    if path.is_empty() {
        return;
    }
    let Some(file) = recents_path() else { return };
    let mut paths: Vec<String> = std::fs::read_to_string(&file)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();

    // Compare normalised, so `C:\Work` and `C:/work/` are recognised as the same
    // folder instead of accumulating as separate rows.
    let key = |s: &str| {
        let t = s.replace('\\', "/").trim_end_matches('/').to_string();
        if cfg!(windows) { t.to_lowercase() } else { t }
    };
    let k = key(path);
    paths.retain(|p| key(p) != k);
    paths.insert(0, path.to_string());
    paths.truncate(MAX_RECENT_WORKDIRS);

    if let Some(parent) = file.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if serde_json::to_string_pretty(&paths)
        .map(|j| std::fs::write(&file, j))
        .is_err()
    {
        log::warn!("[chat] could not persist the recent-workdir list");
    }
}

#[cfg(test)]
mod moved_tests {
    /// A moved folder names both paths and says which to use; an unchanged one
    /// says nothing.
    #[test]
    fn a_moved_folder_is_spelled_out() {
        let n = super::moved_note(r"C:\old\rc_live", r"C:\new\work").unwrap();
        assert!(n.contains(r"`C:\old\rc_live`") && n.contains(r"now `C:\new\work`") && n.contains("never the old one"));
        assert!(super::moved_note(r"C:\same", r"C:\same").is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_folders_are_per_account_and_empty_when_signed_out() {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let work = work.to_string_lossy().to_string();
        let sb = crate::paths::account_sandbox(&tmp.path().join("home"), None);
        remember_workdir(&work);
        assert!(recent_workdirs().is_empty(), "signed out: nothing kept");
        sb.switch(Some("alice"));
        remember_workdir(&work);
        assert_eq!(recent_workdirs().len(), 1);
        sb.switch(Some("bob"));
        assert!(recent_workdirs().is_empty(), "bob must not see alice's folders");
    }

    #[test]
    fn a_present_folder_stays_locked() {
        assert_eq!(
            rebind_allowed(Some("C:/work/app"), true, "C:/other", true),
            Err(RebindRefused::StillPresent("C:/work/app".into()))
        );
    }

    #[test]
    fn a_missing_folder_can_be_replaced_by_an_existing_one() {
        assert_eq!(rebind_allowed(Some("C:/work/app"), false, "D:/moved/app", true), Ok(()));
        assert_eq!(
            rebind_allowed(Some("C:/work/app"), false, "D:/nope", false),
            Err(RebindRefused::NewMissing("D:/nope".into()))
        );
    }

    #[test]
    fn another_devices_chat_can_adopt_a_folder_here() {
        assert_eq!(rebind_allowed(None, false, "C:/clone/app", true), Ok(()));
        assert_eq!(
            rebind_allowed(None, false, "C:/nope", false),
            Err(RebindRefused::NewMissing("C:/nope".into()))
        );
    }

    /// The reported case: a Code chat from a Mac, opened on Windows. No local
    /// directory, so it is readable but not runnable.
    #[test]
    fn a_code_chat_from_another_device_is_read_only() {
        let a = availability_with(ChatSurface::Code, None, |_| true);
        assert_eq!(a, ChatAvailability::OtherDevice);
        assert!(!a.can_send(), "a chat with no workspace here must not accept messages");
        assert!(!a.in_active_list(), "it must not outrank chats that can actually run");
        assert!(a.explanation().unwrap().contains("another device"));
    }

    #[test]
    fn research_is_treated_the_same_as_code() {
        assert_eq!(
            availability_with(ChatSurface::Research, None, |_| true),
            ChatAvailability::OtherDevice
        );
    }

    /// Plain Chat has no directory and never did. It must stay portable — this
    /// is a fix for directory-scoped surfaces, not a restriction on syncing.
    #[test]
    fn plain_chat_and_cowork_stay_portable() {
        for s in [ChatSurface::Chat, ChatSurface::Cowork] {
            let a = availability_with(s, None, |_| false);
            assert_eq!(a, ChatAvailability::Active, "{s:?} must not be device-locked");
            assert!(a.can_send());
        }
    }

    /// A directory present here: ordinary chat, no badge, no fuss.
    #[test]
    fn a_chat_whose_folder_is_here_is_active() {
        let a = availability_with(ChatSurface::Code, Some("/work/repo"), |_| true);
        assert_eq!(a, ChatAvailability::Active);
        assert!(a.can_send());
        assert_eq!(a.badge(), None);
    }

    /// The folder was deleted. The chat's memory is gone with it, so it is
    /// archived rather than left looking live — and the message says which
    /// folder, because "unavailable" helps nobody.
    #[test]
    fn a_chat_whose_folder_was_deleted_is_archived() {
        let a = availability_with(ChatSurface::Code, Some("/work/gone"), |_| false);
        assert_eq!(a, ChatAvailability::WorkdirMissing { path: "/work/gone".into() });
        assert!(!a.can_send());
        assert!(!a.in_active_list());
        assert!(a.explanation().unwrap().contains("/work/gone"), "name the folder");
    }

    /// A blank string is not a directory. Treating `Some("")` as a valid binding
    /// would mark a cloud chat Active and hand the agent an empty workspace.
    #[test]
    fn a_blank_workdir_counts_as_none() {
        assert_eq!(
            availability_with(ChatSurface::Code, Some("   "), |_| true),
            ChatAvailability::OtherDevice
        );
    }

    // ---- the workdir lock ----

    /// Before the chat has run, picking a folder is ordinary setup.
    #[test]
    fn the_folder_can_still_be_chosen_before_the_chat_starts() {
        assert_eq!(resolve_workdir(None, Some("/a"), false), Ok(Some("/a".into())));
        assert_eq!(resolve_workdir(Some("/a"), Some("/b"), false), Ok(Some("/b".into())));
    }

    /// Once it has run, the binding wins — the directory is the chat's memory,
    /// and repointing it invalidates the history while leaving it on screen.
    #[test]
    fn the_folder_is_locked_once_the_chat_has_started() {
        let err = resolve_workdir(Some("/a"), Some("/b"), true).unwrap_err();
        assert_eq!(err.locked_to, "/a");
        assert_eq!(err.requested, "/b");
    }

    /// Sending nothing is the common case — the caller just did not supply a
    /// directory. That must resolve to the binding, not fail.
    #[test]
    fn omitting_the_folder_uses_the_one_the_chat_is_bound_to() {
        assert_eq!(resolve_workdir(Some("/a"), None, true), Ok(Some("/a".into())));
    }

    /// Re-sending the SAME directory is not a conflict. The frontend does this
    /// on every turn, so treating it as one would break every chat immediately.
    #[test]
    fn resending_the_same_folder_is_not_a_conflict() {
        assert_eq!(resolve_workdir(Some("/a"), Some("/a"), true), Ok(Some("/a".into())));
    }

    /// ...including when it is spelled differently. A trailing slash or a
    /// backslash is cosmetic; locking someone out of their own chat over it
    /// would be a worse bug than the one this prevents.
    #[test]
    fn cosmetic_path_differences_are_not_conflicts() {
        assert!(resolve_workdir(Some("/a/b"), Some("/a/b/"), true).is_ok());
        assert!(resolve_workdir(Some("C:\\work\\repo"), Some("C:/work/repo"), true).is_ok());
        if cfg!(windows) {
            assert!(
                resolve_workdir(Some("C:\\Work\\Repo"), Some("c:\\work\\repo"), true).is_ok(),
                "Windows paths are case-insensitive"
            );
        }
    }
}
