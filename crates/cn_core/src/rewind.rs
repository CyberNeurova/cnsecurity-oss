//! `/rewind`: put a chat's files back to before a turn, as a group.
//!
//! Versions keeps a copy of a file before each agent edit, but it knows nothing about
//! chats or turns, and nothing about whether the file has been touched since. So each
//! chat keeps a ledger: for every edit its agents made, when, the copy taken before
//! it, and a hash of the file before and after.
//!
//! That is what makes a group restore safe. A file goes back only if it's still
//! exactly what the agent last left and nothing happened between its edits;
//! otherwise someone else changed it (by hand, a command, another chat), and it stays
//! as it is unless the user says otherwise, file by file. Each restore is planned
//! afresh when it's applied, so a preview left open can't overwrite a newer change.
//!
//! What the ledger can't know is anything that didn't go through the file tools:
//! commands the agent ran, and what they changed. The UI says so.
//!
//! Edits in a WSL, SSH or container folder have no ledger, for the same reason they
//! have no Versions: the copies are kept on this computer.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// One edit an agent made in a chat.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EditRecord {
    pub path: String,
    pub workdir: String,
    pub at_ms: i64,
    /// The Versions copy of the file from before this edit.
    pub version: Option<String>,
    /// Hash before the edit; `None` when the file didn't exist yet.
    pub before: Option<String>,
    /// Hash after the edit.
    pub after: Option<String>,
}

/// An edit that's about to run: what the file was.
#[derive(Debug, Clone)]
pub struct PendingEdit {
    path: PathBuf,
    workdir: PathBuf,
    version: Option<String>,
    before: Option<String>,
}

/// Records one chat's edits. Cloned into its sub-agents, whose edits are the chat's too.
#[derive(Debug, Clone)]
pub struct EditLedger {
    chat_id: String,
}

fn hash_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn hash_file(path: &Path) -> Option<String> {
    std::fs::read(path).ok().map(|b| hash_bytes(&b))
}

/// Chat ids come from the server, so they're not trusted as a file name.
fn safe_id(chat_id: &str) -> Option<String> {
    let safe: String = chat_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(128)
        .collect();
    (!safe.is_empty()).then_some(safe)
}

fn store_dir() -> PathBuf {
    crate::paths::data_dir().join("edit_ledger")
}

fn ledger_path(chat_id: &str) -> Option<PathBuf> {
    Some(store_dir().join(format!("{}.jsonl", safe_id(chat_id)?)))
}

fn undo_path(chat_id: &str) -> Option<PathBuf> {
    Some(store_dir().join(format!("{}.undo.json", safe_id(chat_id)?)))
}

/// Appends from parallel sub-agents one at a time.
static WRITE: Mutex<()> = Mutex::new(());

fn append(chat_id: &str, records: &[EditRecord]) {
    let Some(path) = ledger_path(chat_id) else { return };
    let _lock = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let mut text = String::new();
    for r in records {
        if let Ok(line) = serde_json::to_string(r) {
            text.push_str(&line);
            text.push('\n');
        }
    }
    use std::io::Write;
    let wrote = std::fs::OpenOptions::new().create(true).append(true).open(&path).and_then(|mut f| f.write_all(text.as_bytes()));
    if let Err(e) = wrote {
        log::warn!("[rewind] couldn't record an edit for {chat_id}: {e}");
    }
}

/// This chat's edits, oldest first. A line that doesn't parse is skipped.
pub fn records(chat_id: &str) -> Vec<EditRecord> {
    let Some(path) = ledger_path(chat_id) else { return Vec::new() };
    let Ok(text) = std::fs::read_to_string(&path) else { return Vec::new() };
    text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

/// Forget a deleted chat's ledger.
pub fn forget(chat_id: &str) {
    if let Some(p) = ledger_path(chat_id) {
        let _ = std::fs::remove_file(p);
    }
    if let Some(p) = undo_path(chat_id) {
        let _ = std::fs::remove_file(p);
    }
}

/// A fork's history starts as its source's, up to the cut.
pub fn copy_until(from: &str, to: &str, cut_ms: i64) {
    let kept: Vec<EditRecord> = records(from).into_iter().filter(|r| r.at_ms <= cut_ms).collect();
    if !kept.is_empty() {
        append(to, &kept);
    }
}

impl EditLedger {
    pub fn new(chat_id: impl Into<String>) -> Self {
        Self { chat_id: chat_id.into() }
    }

    /// Note a file about to be edited. `version` is its Versions copy. `None` where
    /// there's no ledger (see the module note).
    pub fn pending(&self, workdir: &Path, file: &str, version: Option<String>) -> Option<PendingEdit> {
        if crate::environment::is_remote(workdir) {
            return None;
        }
        // One form per file, however the model spelled it (relative, either slash).
        let path = crate::project::normalize(&workdir.join(file));
        let before = hash_file(&path);
        Some(PendingEdit { path, workdir: crate::project::normalize(workdir), version, before })
    }

    /// The edit went through.
    pub fn record(&self, edit: PendingEdit) {
        let record = EditRecord {
            after: hash_file(&edit.path),
            path: edit.path.to_string_lossy().to_string(),
            workdir: edit.workdir.to_string_lossy().to_string(),
            at_ms: chrono::Utc::now().timestamp_millis(),
            version: edit.version,
            before: edit.before,
        };
        append(&self.chat_id, std::slice::from_ref(&record));
    }
}

/// What a rewind would do to a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FileChange {
    /// Back to the copy from before the edits.
    Restore,
    /// An agent created it after this point, so it goes.
    Remove,
}

/// Whether a rewind may touch the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FileState {
    /// It's exactly what the agent last left.
    Clean,
    /// Something else changed it: by hand, a command, another chat. Only on request.
    Changed,
    /// The copy to go back to is gone. It can't be restored.
    NoCopy,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannedFile {
    pub path: String,
    /// Relative to the chat's folder when it's inside it.
    pub display: String,
    pub change: FileChange,
    pub state: FileState,
    pub edits: usize,
}

/// A rewind's plan, with the bytes it would write.
struct Planned {
    file: PlannedFile,
    workdir: PathBuf,
    /// What the file goes back to; `None` for a removal or when there's no copy.
    target: Option<Vec<u8>>,
    target_hash: Option<String>,
}

fn display_path(path: &str, workdir: &str) -> String {
    let shown = Path::new(path).strip_prefix(workdir).map(Path::to_path_buf).unwrap_or_else(|_| PathBuf::from(path));
    shown.to_string_lossy().replace('\\', "/")
}

/// The copy `version` of `file`, where the engine writes copies now or wrote them before.
fn read_version(workdir: &Path, file: &Path, version: &str) -> Option<Vec<u8>> {
    let name = format!("{version}.bak");
    [crate::project::versions_dir(workdir, file), crate::project::legacy_versions_dir(workdir, file)]
        .iter()
        .find_map(|d| std::fs::read(d.join(&name)).ok())
}

/// One file's edits after the cut, oldest first, as what a rewind would do. `None`
/// when the file is already what it was.
fn plan_one(path: &str, edits: &[&EditRecord]) -> Option<Planned> {
    let (first, last) = (edits[0], edits[edits.len() - 1]);
    let file = Path::new(path);
    let workdir = PathBuf::from(&first.workdir);
    let current = hash_file(file);
    if current == first.before {
        return None;
    }
    let target = first.version.as_deref().and_then(|v| read_version(&workdir, file, v)).filter(|b| Some(hash_bytes(b)) == first.before);
    let unbroken = edits.windows(2).all(|w| w[1].before == w[0].after);
    let state = if first.before.is_some() && target.is_none() {
        FileState::NoCopy
    } else if current != last.after || !unbroken {
        FileState::Changed
    } else {
        FileState::Clean
    };
    Some(Planned {
        file: PlannedFile {
            path: path.to_string(),
            display: display_path(path, &first.workdir),
            change: if first.before.is_some() { FileChange::Restore } else { FileChange::Remove },
            state,
            edits: edits.len(),
        },
        workdir,
        target,
        target_hash: first.before.clone(),
    })
}

fn plan_records(all: &[EditRecord], cut_ms: i64) -> Vec<Planned> {
    let mut order: Vec<&str> = Vec::new();
    let mut by_path: std::collections::HashMap<&str, Vec<&EditRecord>> = std::collections::HashMap::new();
    for r in all.iter().filter(|r| r.at_ms > cut_ms) {
        if !by_path.contains_key(r.path.as_str()) {
            order.push(r.path.as_str());
        }
        by_path.entry(r.path.as_str()).or_default().push(r);
    }
    order.into_iter().filter_map(|p| plan_one(p, &by_path[p])).collect()
}

/// What a rewind to just after `cut_ms` would do to this chat's files.
pub fn plan(chat_id: &str, cut_ms: i64) -> Vec<PlannedFile> {
    plan_records(&records(chat_id), cut_ms).into_iter().map(|p| p.file).collect()
}

/// One file a rewind changed, and how to change it back.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct UndoFile {
    path: String,
    workdir: String,
    /// The Versions copy of what the rewind replaced; `None` if there was no file.
    version: Option<String>,
    /// What the rewind left: `None` when it removed the file.
    left: Option<String>,
}

/// A rewind that can still be undone, kept under each chat it's reachable from.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct UndoRecord {
    ids: Vec<String>,
    files: Vec<UndoFile>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RewindOutcome {
    pub restored: Vec<String>,
    pub removed: Vec<String>,
    /// Left as they are: changed since and not asked for, or no copy.
    pub kept: Vec<String>,
    pub failed: Vec<String>,
}

/// Put the files back. Planned here, not trusted from the preview: a file changed
/// after the preview was shown counts as changed. `force` is the files the user said
/// to overwrite anyway. Every file replaced or removed gets a Versions copy first.
/// The undo is kept under each id in `undo_ids`.
pub fn apply(chat_id: &str, cut_ms: i64, force: &[String], undo_ids: &[&str]) -> RewindOutcome {
    let mut out = RewindOutcome::default();
    let mut undo: Vec<UndoFile> = Vec::new();
    for p in plan_records(&records(chat_id), cut_ms) {
        let allowed = match p.file.state {
            FileState::Clean => true,
            FileState::Changed => force.contains(&p.file.path),
            FileState::NoCopy => false,
        };
        if !allowed {
            out.kept.push(p.file.display);
            continue;
        }
        let path = Path::new(&p.file.path);
        let version = crate::engine::snapshot_before_edit(&p.workdir, &p.file.path);
        let changed = match (p.file.change, &p.target) {
            (FileChange::Restore, Some(bytes)) => {
                if let Some(dir) = path.parent() {
                    let _ = std::fs::create_dir_all(dir);
                }
                std::fs::write(path, bytes)
            }
            (FileChange::Remove, _) if !path.exists() => Ok(()),
            (FileChange::Remove, _) => std::fs::remove_file(path),
            (FileChange::Restore, None) => Err(std::io::Error::other("no copy")),
        };
        if let Err(e) = changed {
            log::warn!("[rewind] {}: {e}", p.file.path);
            out.failed.push(p.file.display);
            continue;
        }
        undo.push(UndoFile {
            path: p.file.path.clone(),
            workdir: p.workdir.to_string_lossy().to_string(),
            version,
            left: p.target_hash.clone(),
        });
        match p.file.change {
            FileChange::Restore => out.restored.push(p.file.display),
            FileChange::Remove => out.removed.push(p.file.display),
        }
    }
    if !undo.is_empty() {
        let record = UndoRecord { ids: undo_ids.iter().map(|s| s.to_string()).collect(), files: undo };
        if let Ok(json) = serde_json::to_vec(&record) {
            let _ = std::fs::create_dir_all(store_dir());
            for id in undo_ids {
                if let Some(p) = undo_path(id) {
                    let _ = std::fs::write(p, &json);
                }
            }
        }
    }
    log::info!(
        "[rewind] {chat_id}: restored {}, removed {}, kept {}, failed {}",
        out.restored.len(),
        out.removed.len(),
        out.kept.len(),
        out.failed.len()
    );
    out
}

/// There's a rewind of this chat that can still be undone.
pub fn can_undo(chat_id: &str) -> bool {
    undo_path(chat_id).is_some_and(|p| p.is_file())
}

/// Undo the last rewind: each file it changed goes back, if it's still what the
/// rewind left. A file changed since stays as it is; its copy is in Versions.
pub fn undo(chat_id: &str) -> RewindOutcome {
    let mut out = RewindOutcome::default();
    let Some(path) = undo_path(chat_id) else { return out };
    let Some(record) = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<UndoRecord>(&b).ok()) else {
        return out;
    };
    for f in record.files {
        let (file, workdir) = (Path::new(&f.path), PathBuf::from(&f.workdir));
        let shown = display_path(&f.path, &f.workdir);
        if hash_file(file) != f.left {
            out.kept.push(shown);
            continue;
        }
        let done = match f.version.as_deref() {
            Some(v) => match read_version(&workdir, file, v) {
                Some(bytes) => {
                    crate::engine::snapshot_before_edit(&workdir, &f.path);
                    if let Some(dir) = file.parent() {
                        let _ = std::fs::create_dir_all(dir);
                    }
                    std::fs::write(file, bytes).map(|()| true)
                }
                None => Err(std::io::Error::other("no copy")),
            },
            // There was no file before the rewind.
            None => {
                crate::engine::snapshot_before_edit(&workdir, &f.path);
                std::fs::remove_file(file).map(|()| false)
            }
        };
        match done {
            Ok(true) => out.restored.push(shown),
            Ok(false) => out.removed.push(shown),
            Err(e) => {
                log::warn!("[rewind] undo of {}: {e}", f.path);
                out.failed.push(shown);
            }
        }
    }
    // Spent, from whichever chat it was reachable.
    let _ = std::fs::remove_file(path);
    for id in &record.ids {
        if let Some(p) = undo_path(id) {
            let _ = std::fs::remove_file(p);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::ScratchDir;

    /// An agent edit, the way the engine makes one.
    fn agent_edit(ledger: &EditLedger, wd: &Path, file: &Path, text: &str, at_ms: i64) {
        let path = file.to_string_lossy().to_string();
        let version = crate::engine::snapshot_before_edit(wd, &path);
        let pending = ledger.pending(wd, &path, version).expect("a local folder");
        std::fs::write(file, text).unwrap();
        // Recorded with a chosen time, so tests can place it around the cut.
        let record = EditRecord {
            after: hash_file(&pending.path),
            path: pending.path.to_string_lossy().to_string(),
            workdir: pending.workdir.to_string_lossy().to_string(),
            at_ms,
            version: pending.version,
            before: pending.before,
        };
        append(&ledger.chat_id, std::slice::from_ref(&record));
    }

    fn chat(tag: &str) -> (EditLedger, String) {
        let id = format!("rewind-test-{tag}-{}", uuid::Uuid::new_v4());
        (EditLedger::new(id.clone()), id)
    }

    fn scratch(tag: &str) -> ScratchDir {
        let d = ScratchDir::new(tag);
        std::fs::create_dir_all(d.path()).unwrap();
        d
    }

    /// Two turns of edits; rewinding past the second leaves the first's work.
    #[test]
    fn a_group_restore_goes_back_to_before_the_turn() {
        let dir = scratch("cn_rw_group");
        let wd = dir.path();
        let (ledger, id) = chat("group");
        let (a, made) = (wd.join("a.txt"), wd.join("sub").join("made.txt"));
        std::fs::write(&a, "original").unwrap();
        agent_edit(&ledger, wd, &a, "turn one", 100);
        agent_edit(&ledger, wd, &a, "turn two", 200);
        agent_edit(&ledger, wd, &a, "turn two again", 201);
        std::fs::create_dir_all(made.parent().unwrap()).unwrap();
        agent_edit(&ledger, wd, &made, "new", 202);

        let planned = plan(&id, 150);
        assert_eq!(planned.len(), 2);
        assert_eq!((planned[0].display.as_str(), planned[0].change, planned[0].state, planned[0].edits), ("a.txt", FileChange::Restore, FileState::Clean, 2));
        assert_eq!((planned[1].display.as_str(), planned[1].change, planned[1].state), ("sub/made.txt", FileChange::Remove, FileState::Clean));

        let done = apply(&id, 150, &[], &[&id]);
        assert_eq!((done.restored.len(), done.removed.len(), done.kept.len(), done.failed.len()), (1, 1, 0, 0));
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "turn one");
        assert!(!made.exists());
        assert!(plan(&id, 150).is_empty(), "nothing left to do");
        forget(&id);
    }

    /// The file changed after the agent's last edit: never overwritten silently.
    #[test]
    fn a_file_changed_by_hand_stays_unless_the_user_says_otherwise() {
        let dir = scratch("cn_rw_hand");
        let wd = dir.path();
        let (ledger, id) = chat("hand");
        let a = wd.join("a.txt");
        std::fs::write(&a, "original").unwrap();
        agent_edit(&ledger, wd, &a, "agent", 100);
        std::fs::write(&a, "my own edit").unwrap();

        assert_eq!(plan(&id, 0)[0].state, FileState::Changed);
        let done = apply(&id, 0, &[], &[&id]);
        assert_eq!(done.kept, ["a.txt"]);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "my own edit");

        let path = plan(&id, 0)[0].path.clone();
        let done = apply(&id, 0, &[path], &[&id]);
        assert_eq!(done.restored, ["a.txt"], "when asked");
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "original");
        forget(&id);
    }

    /// Another chat, or a command, changed it between two of this chat's edits. The
    /// file now matches this chat's last edit, but going back would lose that change.
    #[test]
    fn a_change_between_the_agents_edits_counts_as_changed() {
        let dir = scratch("cn_rw_between");
        let wd = dir.path();
        let (ledger, id) = chat("between");
        let a = wd.join("a.txt");
        std::fs::write(&a, "original").unwrap();
        agent_edit(&ledger, wd, &a, "agent one", 100);
        std::fs::write(&a, "someone else").unwrap();
        agent_edit(&ledger, wd, &a, "agent two", 110);
        assert_eq!(plan(&id, 0)[0].state, FileState::Changed);
        forget(&id);
    }

    /// A file a command deleted: it's "changed", and restored only on request.
    #[test]
    fn a_file_deleted_since_counts_as_changed() {
        let dir = scratch("cn_rw_deleted");
        let wd = dir.path();
        let (ledger, id) = chat("deleted");
        let a = wd.join("a.txt");
        std::fs::write(&a, "original").unwrap();
        agent_edit(&ledger, wd, &a, "agent", 100);
        std::fs::remove_file(&a).unwrap();
        assert_eq!(plan(&id, 0)[0].state, FileState::Changed);
        assert_eq!(apply(&id, 0, &[], &[&id]).kept, ["a.txt"]);
        assert!(!a.exists());
        forget(&id);
    }

    /// The copy is gone or doesn't match: refused, even if asked.
    #[test]
    fn with_no_copy_there_is_no_restore() {
        let dir = scratch("cn_rw_nocopy");
        let wd = dir.path();
        let (ledger, id) = chat("nocopy");
        let a = wd.join("a.txt");
        std::fs::write(&a, "original").unwrap();
        agent_edit(&ledger, wd, &a, "agent", 100);
        std::fs::remove_dir_all(wd.join(".neurova").join("versions")).unwrap();
        assert_eq!(plan(&id, 0)[0].state, FileState::NoCopy);
        let path = a.to_string_lossy().to_string();
        assert_eq!(apply(&id, 0, &[path], &[&id]).kept, ["a.txt"]);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "agent");
        forget(&id);
    }

    /// A file already back where it was isn't listed as a change.
    #[test]
    fn a_file_already_as_it_was_is_left_out() {
        let dir = scratch("cn_rw_same");
        let wd = dir.path();
        let (ledger, id) = chat("same");
        let a = wd.join("a.txt");
        std::fs::write(&a, "original").unwrap();
        agent_edit(&ledger, wd, &a, "agent", 100);
        std::fs::write(&a, "original").unwrap();
        assert!(plan(&id, 0).is_empty());
        forget(&id);
    }

    /// A rewind can be undone as a whole, and each file it replaced is in Versions.
    #[test]
    fn a_rewind_can_be_undone_and_stays_in_versions() {
        let dir = scratch("cn_rw_undo");
        let wd = dir.path();
        let (ledger, id) = chat("undo");
        let (a, made, later) = (wd.join("a.txt"), wd.join("made.txt"), wd.join("later.txt"));
        std::fs::write(&a, "original").unwrap();
        std::fs::write(&later, "original").unwrap();
        agent_edit(&ledger, wd, &a, "agent", 100);
        agent_edit(&ledger, wd, &made, "new", 101);
        agent_edit(&ledger, wd, &later, "agent", 102);
        let snapshots = |p: &str| std::fs::read_dir(wd.join(".neurova").join("versions").join(p)).map_or(0, |d| d.count());
        let (fork, _) = chat("undo-fork");
        let fork_id = fork.chat_id.clone();

        apply(&id, 0, &[], &[&id, &fork_id]);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "original");
        assert!(!made.exists());
        assert_eq!(snapshots("a.txt"), 2, "before the edit, and before the rewind");
        assert_eq!(snapshots("made.txt"), 1, "a removed file keeps a copy");
        assert!(can_undo(&id) && can_undo(&fork_id), "from either chat");

        // A file changed since the rewind stays changed.
        std::fs::write(&later, "my work since").unwrap();
        let back = undo(&fork_id);
        assert_eq!(back.restored.len(), 2);
        assert_eq!(back.kept, ["later.txt"]);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "agent");
        assert_eq!(std::fs::read_to_string(&made).unwrap(), "new");
        assert_eq!(std::fs::read_to_string(&later).unwrap(), "my work since");
        assert!(!can_undo(&fork_id));
        assert!(!can_undo(&id), "spent from either chat");
        forget(&id);
        forget(&fork_id);
    }

    /// A fork takes the history up to its cut, so it can rewind further back.
    #[test]
    fn a_fork_keeps_the_ledger_up_to_its_cut() {
        let dir = scratch("cn_rw_fork");
        let wd = dir.path();
        let (ledger, id) = chat("fork");
        let (_, fork_id) = chat("fork-copy");
        let a = wd.join("a.txt");
        std::fs::write(&a, "original").unwrap();
        agent_edit(&ledger, wd, &a, "one", 100);
        agent_edit(&ledger, wd, &a, "two", 200);
        copy_until(&id, &fork_id, 150);
        let copied = records(&fork_id);
        assert_eq!(copied.len(), 1);
        assert_eq!(copied[0].at_ms, 100);
        forget(&id);
        forget(&fork_id);
    }

    /// However the model spells the path it's one file, with a copy to go back to.
    #[test]
    fn a_relative_path_gets_a_copy_and_counts_as_the_same_file() {
        let dir = scratch("cn_rw_rel");
        let wd = dir.path();
        let (ledger, id) = chat("rel");
        std::fs::create_dir_all(wd.join("sub")).unwrap();
        let abs = wd.join("sub").join("a.txt");
        std::fs::write(&abs, "original").unwrap();
        let version = crate::engine::snapshot_before_edit(wd, "sub/a.txt");
        assert!(version.is_some(), "a relative path is read from the chat's folder");
        let edit = ledger.pending(wd, "sub/a.txt", version).unwrap();
        std::fs::write(&abs, "one").unwrap();
        ledger.record(edit);
        let version = crate::engine::snapshot_before_edit(wd, &abs.to_string_lossy());
        let edit = ledger.pending(wd, &abs.to_string_lossy(), version).unwrap();
        std::fs::write(&abs, "two").unwrap();
        ledger.record(edit);

        let planned = plan(&id, 0);
        assert_eq!(planned.len(), 1, "{planned:?}");
        assert_eq!((planned[0].edits, planned[0].state, planned[0].display.as_str()), (2, FileState::Clean, "sub/a.txt"));
        apply(&id, 0, &[], &[&id]);
        assert_eq!(std::fs::read_to_string(&abs).unwrap(), "original");
        forget(&id);
    }

    #[test]
    fn a_chat_id_cant_leave_the_store() {
        let p = ledger_path("../../etc/passwd").unwrap();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        assert!(!name.contains("..") && !name.contains('/') && !name.contains('\\'), "{name}");
        assert!(ledger_path("").is_none());
    }

    /// Non-Latin names and contents go through unharmed.
    #[test]
    fn non_latin_paths_and_contents_round_trip() {
        let dir = scratch("cn_rw_utf8");
        let wd = dir.path();
        let (ledger, id) = chat("utf8");
        let a = wd.join("\u{6587}\u{4EF6}.txt");
        std::fs::write(&a, "\u{539F}\u{6587}").unwrap();
        agent_edit(&ledger, wd, &a, "\u{4FEE}\u{6539}", 100);
        let planned = plan(&id, 0);
        assert_eq!(planned[0].display, "\u{6587}\u{4EF6}.txt");
        apply(&id, 0, &[], &[&id]);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "\u{539F}\u{6587}");
        forget(&id);
    }
}
