//! Persistent agent memory — a user-level, file-based store.
//!
//! # Where memory lives, and why it moved
//!
//! Memory used to be written into `<workdir>/.neurova/memory/`, inside the user's
//! project. That conflated three different things, which the reference
//! implementation (Claude Code) keeps strictly apart:
//!
//!
//! Memory is the user's data about their work, not part of their repository. Kept
//! inside the project it gets committed by accident, wiped by a clean checkout,
//! duplicated per clone, and lost when a directory is deleted — while polluting
//! the diff of every project the agent touches. It now lives under the user's home
//! directory, per project, exactly as `~/.claude/projects/<slug>/memory/` does.
//!
//! `dirs::home_dir()` resolves this correctly on all three platforms:
//! `C:\Users\<you>\.cyberneurova` on Windows, `/home/<you>/.cyberneurova` on
//! Linux, `/Users/<you>/.cyberneurova` on macOS.
//!
//!
//! # The index must never drift
//!
//! The store is two tiers: a small `MEMORY.md` index loaded into every session,
//! and the fact files it points at, pulled in on demand. A fact that is on disk
//! but missing from the index is invisible — the agent never learns it exists.
//!
//! The live reference store had drifted to **220 fact files against 66 index
//! lines**: ~154 memories the agent could not see, because writing the file and
//! updating the index were two separate steps and the second was sometimes
//! skipped. This implementation makes that failure impossible rather than
//! unlikely: **the index is always REBUILT FROM THE FILES** on every write and
//! every delete. It is derived state, never independently maintained, so it
//! cannot fall behind what is actually stored.
//!
//! # Memories are data, not instructions
//!
//! Recalled content is framed as background context in the prompt. A memory file
//! must never be able to issue a command — see `tools::append_memory_context`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// One stored fact, parsed from its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Memory {
    /// Filename stem; unique within a project's store.
    pub name: String,
    /// One-line hook shown in the index and used to judge relevance on recall.
    pub description: String,
    /// `user` | `feedback` | `project` | `reference`.
    pub kind: String,
    /// The fact itself (everything after the frontmatter).
    pub body: String,
}

/// The four memory types. Anything else is normalised to `project`, so a
/// hand-edited or legacy file still loads instead of being dropped.
pub const MEMORY_TYPES: [&str; 4] = ["user", "feedback", "project", "reference"];

fn normalise_type(raw: &str) -> String {
    let t = raw.trim().to_ascii_lowercase();
    if MEMORY_TYPES.contains(&t.as_str()) { t } else { "project".to_string() }
}

/// `~/.cyberneurova` — the user-level root for everything this app stores about
/// the user (as opposed to about their project).
pub fn app_home() -> Option<PathBuf> {
    crate::paths::cn_home()
}

/// A stable, filesystem-safe key for a working directory.
///
/// Mirrors the reference implementation's project slugs (`G--development-AI-...`):
/// the absolute path with separators and colons folded into `-`, lowercased on
/// Windows because its paths are case-insensitive and `C:\Work` and `c:\work` are
/// the same project. Without that, the same folder could grow two stores.
pub fn project_key(workdir: &Path) -> String {
    let raw = workdir.to_string_lossy();
    let raw = if cfg!(windows) { raw.to_lowercase() } else { raw.to_string() };
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '/' | '\\' | ':' => out.push('-'),
            c if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' => out.push(c),
            _ => out.push('-'),
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() { "default".to_string() } else { trimmed }
}

/// The memory directory for a project, for the signed-in account:
/// `~/.cyberneurova/users/<sub>/projects/<key>/memory/`.
///
/// `key` is the PROJECT's identity, not the folder as typed: the project that
/// encloses `workdir` (`repo/src` → `repo`), keyed by its git remote when it has
/// one, else its canonical path (see [`crate::project`]). Keying by the raw path
/// gave `repo` and `repo/src` two stores, and orphaned memory whenever a repo was
/// moved or cloned elsewhere. A store kept under the old path key is adopted the
/// first time the new one is resolved.
///
/// `None` when nobody is signed in (or the home directory cannot be determined),
/// in which case the caller degrades to no memory rather than falling back into
/// the project.
pub fn memory_dir(workdir: &Path) -> Option<PathBuf> {
    let projects = crate::paths::account_dir()?.join("projects");
    let root = crate::project::workspace_root(workdir);
    let dir = projects.join(crate::project::identity_key(&root)).join("memory");
    for legacy_key in [project_key(workdir), project_key(&root)] {
        let legacy = projects.join(legacy_key).join("memory");
        if legacy != dir {
            adopt_legacy_store(&legacy, &dir);
        }
    }
    Some(dir)
}

/// Left in a path-keyed store once its facts moved to the project's store.
const ADOPTED_MARKER: &str = ".adopted-by-project-store";

/// Move the facts of a store kept under an old (path) key into `into`, once.
/// Never overwrites a fact already there; leaves a marker so it never re-runs.
fn adopt_legacy_store(legacy: &Path, into: &Path) {
    if !legacy.is_dir() || legacy.join(ADOPTED_MARKER).exists() {
        return;
    }
    let Ok(rd) = std::fs::read_dir(legacy) else { return };
    if std::fs::create_dir_all(into).is_err() {
        return;
    }
    let mut moved = 0usize;
    for e in rd.flatten() {
        let p = e.path();
        let is_fact = p.extension().is_some_and(|x| x == "md") && p.file_name().is_some_and(|n| n != "MEMORY.md");
        let Some(name) = p.file_name() else { continue };
        if !is_fact || into.join(name).exists() {
            continue;
        }
        if std::fs::copy(&p, into.join(name)).is_ok() && std::fs::remove_file(&p).is_ok() {
            moved += 1;
        }
    }
    let _ = std::fs::write(
        legacy.join(ADOPTED_MARKER),
        format!("Facts moved to {} (memory is now keyed by project). Safe to delete.\n", into.display()),
    );
    if moved > 0 {
        let _ = write_index_at(into);
        log::info!("[memory] adopted {moved} fact(s) from {} into {}", legacy.display(), into.display());
    }
}

/// Path of the index file.
pub fn index_path(workdir: &Path) -> Option<PathBuf> {
    Some(memory_dir(workdir)?.join("MEMORY.md"))
}

/// Split `---\nfrontmatter\n---\nbody` into its parts. Tolerant: a file with no
/// frontmatter is treated as all body, so a hand-written note still loads.
fn split_frontmatter(text: &str) -> (BTreeMap<String, String>, String) {
    let t = text.trim_start_matches('\u{feff}');
    let mut fields = BTreeMap::new();
    let Some(rest) = t.strip_prefix("---") else {
        return (fields, t.to_string());
    };
    let Some(end) = rest.find("\n---") else {
        return (fields, t.to_string());
    };
    let (fm, body) = rest.split_at(end);
    for line in fm.lines() {
        let line = line.trim();
        // `metadata:` nests `type:` under it; both spellings are accepted so a
        // flat `type:` works too.
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().trim_start_matches('-').trim();
            let v = v.trim();
            if !k.is_empty() && !v.is_empty() {
                fields.insert(k.to_ascii_lowercase(), v.to_string());
            }
        }
    }
    let body = body.trim_start_matches("\n---").trim_start().to_string();
    (fields, body)
}

/// Read one fact file.
fn read_memory(path: &Path) -> Option<Memory> {
    let name = path.file_stem()?.to_string_lossy().to_string();
    if name.eq_ignore_ascii_case("MEMORY") {
        return None; // the index is not a fact
    }
    let text = std::fs::read_to_string(path).ok()?;
    let (fm, body) = split_frontmatter(&text);
    Some(Memory {
        description: fm
            .get("description")
            .cloned()
            .unwrap_or_else(|| body.lines().next().unwrap_or("").trim().to_string()),
        kind: normalise_type(fm.get("type").map(String::as_str).unwrap_or("project")),
        // `name` in the file is advisory; the FILENAME is authoritative, so a
        // mismatched frontmatter can never make a file unreachable.
        name,
        body,
    })
}

/// Every stored fact, sorted by name.
pub fn list(workdir: &Path) -> Vec<Memory> {
    let Some(dir) = memory_dir(workdir) else { return Vec::new() };
    list_in(&dir)
}

/// [`list`] for a store directory given directly.
pub(crate) fn list_in(dir: &Path) -> Vec<Memory> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut out: Vec<Memory> = rd
        .flatten()
        .filter(|e| e.path().extension().map(|x| x == "md").unwrap_or(false))
        .filter_map(|e| read_memory(&e.path()))
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Rebuild `MEMORY.md` from the files on disk.
///
/// This is why the index cannot drift: it is never edited incrementally, only
/// re-derived. Called after every write and delete.
fn rebuild_index(workdir: &Path) -> std::io::Result<()> {
    let Some(dir) = memory_dir(workdir) else { return Ok(()) };
    write_index_at(&dir)
}

/// [`rebuild_index`] for a store directory given directly.
fn write_index_at(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut s = String::from(
        "# Memory index\n\n\
         One line per remembered fact. Generated from the files in this folder — \
         edit the fact files, not this list.\n\n",
    );
    let all = list_in(dir);
    if all.is_empty() {
        s.push_str("_No memories yet._\n");
    } else {
        for m in &all {
            let title = m.name.replace('-', " ");
            let hook = m.description.replace('\n', " ");
            s.push_str(&format!("- [{title}]({}.md) — {hook}\n", m.name));
        }
    }
    std::fs::write(dir.join("MEMORY.md"), s)
}

/// The index as loaded into a session, or `None` when there is nothing stored.
pub fn load_index(workdir: &Path) -> Option<String> {
    let p = index_path(workdir)?;
    let s = std::fs::read_to_string(p).ok()?;
    let t = s.trim();
    if t.is_empty() || t.contains("_No memories yet._") { None } else { Some(t.to_string()) }
}

/// Turn a title into a filename-safe slug.
pub fn slugify(s: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for c in s.trim().chars() {
        if c.is_alphanumeric() {
            out.extend(c.to_lowercase());
            dash = false;
        } else if !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
    }
    let t = out.trim_matches('-').to_string();
    if t.is_empty() { "note".to_string() } else { t.chars().take(60).collect() }
}

/// Write (or replace) one fact, then rebuild the index — one operation.
///
/// Returns the slug it stored under. Writing the file and updating the index can
/// never be separated, which is the whole point: an orphaned fact file is
/// invisible to the agent forever.
pub fn remember(
    workdir: &Path,
    name: &str,
    description: &str,
    kind: &str,
    body: &str,
) -> std::io::Result<String> {
    let dir = memory_dir(workdir).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "no home directory for the memory store")
    })?;
    std::fs::create_dir_all(&dir)?;
    let slug = slugify(name);
    let kind = normalise_type(kind);
    let desc = description.trim().replace('\n', " ");
    let file = format!(
        "---\nname: {slug}\ndescription: {desc}\nmetadata:\n  type: {kind}\n---\n\n{}\n",
        body.trim()
    );
    std::fs::write(dir.join(format!("{slug}.md")), file)?;
    rebuild_index(workdir)?;
    Ok(slug)
}

/// Delete a fact and rebuild the index. `false` when there was nothing to delete.
pub fn forget(workdir: &Path, name: &str) -> std::io::Result<bool> {
    let Some(dir) = memory_dir(workdir) else { return Ok(false) };
    forget_in(&dir, name)
}

/// [`forget`] in a store directory given directly (the cloud mirror's way back,
/// [`crate::memory_sync`]).
pub(crate) fn forget_in(dir: &Path, name: &str) -> std::io::Result<bool> {
    let p = dir.join(format!("{}.md", slugify(name)));
    if !p.is_file() {
        return Ok(false);
    }
    std::fs::remove_file(p)?;
    write_index_at(dir)?;
    Ok(true)
}

/// Replace a stored fact's body, keeping its name, description and type (an
/// edit made to its cloud copy, [`crate::memory_sync`]).
pub(crate) fn set_body_in(dir: &Path, name: &str, body: &str) -> std::io::Result<()> {
    let m = list_in(dir).into_iter().find(|m| m.name == name).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, format!("no fact named {name}"))
    })?;
    let file = format!(
        "---\nname: {}\ndescription: {}\nmetadata:\n  type: {}\n---\n\n{}\n",
        m.name,
        m.description,
        m.kind,
        body.trim()
    );
    std::fs::write(dir.join(format!("{name}.md")), file)?;
    write_index_at(dir)
}

/// Facts whose name, description or body match a query (case-insensitive
/// substring). Plain matching is deliberate — it is predictable, needs no model
/// call, and the index already narrows what is worth pulling.
pub fn recall(workdir: &Path, query: &str) -> Vec<Memory> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return list(workdir);
    }
    let terms: Vec<&str> = q.split_whitespace().collect();
    list(workdir)
        .into_iter()
        .filter(|m| {
            let hay = format!("{} {} {}", m.name, m.description, m.body).to_lowercase();
            terms.iter().any(|t| hay.contains(t))
        })
        .collect()
}

/// What a consolidation pass changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Consolidation {
    /// Files whose frontmatter was missing or malformed and has been rewritten
    /// into the current schema.
    pub normalised: Vec<String>,
    /// Near-duplicate facts folded into the one that survived.
    pub merged: Vec<String>,
    /// The index was rebuilt because it disagreed with the files.
    pub index_rebuilt: bool,
    /// How many facts the index was missing before the rebuild â€” the
    /// 220-vs-66 measurement, per project.
    pub orphans_found: usize,
    /// True when nothing in the store says who the user is.
    pub missing_user_memory: bool,
    /// Total facts after the pass.
    pub total: usize,
}

/// Is `a` a near-duplicate of `b`?
///
/// Deliberately conservative â€” merging two facts that were NOT duplicates
/// destroys information, which is worse than leaving a duplicate in place. Two
/// facts count as the same only when one description contains the other (after
/// normalising), or their word sets overlap almost entirely. Nothing fuzzy, no
/// model call: a hygiene pass must be predictable enough to run unattended.
fn near_duplicate(a: &Memory, b: &Memory) -> bool {
    if a.kind != b.kind {
        return false; // a `user` fact is never a duplicate of a `project` one
    }
    let norm = |s: &str| {
        s.to_lowercase()
            .chars()
            .map(|c| if c.is_alphanumeric() { c } else { ' ' })
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    let (x, y) = (norm(&a.description), norm(&b.description));
    if x.is_empty() || y.is_empty() {
        return false;
    }
    if x == y || x.contains(&y) || y.contains(&x) {
        return true;
    }
    fn words(s: &str) -> std::collections::BTreeSet<&str> {
        s.split(' ').filter(|w| w.len() > 3).collect()
    }
    let (wx, wy) = (words(&x), words(&y));
    if wx.len() < 3 || wy.len() < 3 {
        return false; // too little signal to call it a duplicate
    }
    let shared = wx.intersection(&wy).count();
    let smaller = wx.len().min(wy.len());
    shared * 10 >= smaller * 9 // â‰¥90% of the smaller set
}

/// Run the hygiene pass over a project's store.
///
/// Does four things, all of them safe to repeat:
/// - normalises legacy/untyped files into the current frontmatter,
/// - folds near-duplicates into the longest-bodied survivor,
/// - rebuilds `MEMORY.md` from the files and reports how many were orphaned,
/// - reports whether the store still has no `user` memory.
///
/// The index rebuild alone is the backstop the plan asks for: even if some future
/// path writes a file without updating the index, running this restores the
/// invariant, and `orphans_found` says how bad the drift had become.
pub fn consolidate(workdir: &Path) -> std::io::Result<Consolidation> {
    let Some(dir) = memory_dir(workdir) else {
        return Ok(Consolidation::default());
    };
    if !dir.is_dir() {
        return Ok(Consolidation::default());
    }
    let mut report = Consolidation::default();

    // How many facts the CURRENT index lists, before we touch anything â€” the
    // drift measurement. Counted from index lines that point at a `.md` file.
    let before_index_lines = std::fs::read_to_string(dir.join("MEMORY.md"))
        .map(|s| s.lines().filter(|l| l.trim_start().starts_with("- [") && l.contains(".md)")).count())
        .unwrap_or(0);

    // 1. Normalise anything whose frontmatter is missing or incomplete. Rewritten
    //    through `remember`, so the file comes back in the canonical shape.
    for m in list(workdir) {
        let path = dir.join(format!("{}.md", m.name));
        let raw = std::fs::read_to_string(&path).unwrap_or_default();
        let (fm, _) = split_frontmatter(&raw);
        let complete = fm.contains_key("name")
            && fm.contains_key("description")
            && fm.get("type").map(|t| MEMORY_TYPES.contains(&t.trim().to_ascii_lowercase().as_str())).unwrap_or(false);
        if !complete {
            remember(workdir, &m.name, &m.description, &m.kind, &m.body)?;
            report.normalised.push(m.name.clone());
        }
    }

    // 2. Fold near-duplicates. The survivor is the one with the most body text â€”
    //    the fuller record â€” and the other is deleted. Only ever within a type.
    let all = list(workdir);
    let mut dropped: std::collections::BTreeSet<String> = Default::default();
    for i in 0..all.len() {
        if dropped.contains(&all[i].name) {
            continue;
        }
        for j in (i + 1)..all.len() {
            if dropped.contains(&all[j].name) || !near_duplicate(&all[i], &all[j]) {
                continue;
            }
            let (keep, drop) = if all[i].body.len() >= all[j].body.len() {
                (&all[i], &all[j])
            } else {
                (&all[j], &all[i])
            };
            if forget(workdir, &drop.name)? {
                report.merged.push(format!("{} -> {}", drop.name, keep.name));
                dropped.insert(drop.name.clone());
            }
        }
    }

    // 3. Rebuild the index from the files, unconditionally â€” this is the backstop.
    rebuild_index(workdir)?;
    let after = list(workdir);
    report.total = after.len();
    report.orphans_found = after.len().saturating_sub(before_index_lines);
    report.index_rebuilt = report.orphans_found > 0
        || !report.normalised.is_empty()
        || !report.merged.is_empty();

    // 4. Flag a store that knows the projects but not the person.
    report.missing_user_memory = !after.iter().any(|m| m.kind == "user");
    Ok(report)
}

/// Move a project's old in-repo memory (`<workdir>/.neurova/memory/*.md`) to the
/// user-level store, once.
///
/// Runs at most once per project: after a successful move the source directory is
/// left with a marker so a later session does not re-scan it. Non-fatal
/// throughout — a failure here must never stop a run, it just means memory stays
/// where it was.
///
/// `codemap.json` is deliberately NOT migrated: it is a derived cache of the
/// project's symbols, not a fact about the user, and it belongs with the project.
pub fn migrate_from_project(workdir: &Path) -> usize {
    let old = workdir.join(".neurova").join("memory");
    if !old.is_dir() {
        return 0;
    }
    let marker = old.join(".migrated-to-user-store");
    if marker.exists() {
        return 0;
    }
    let Some(new_dir) = memory_dir(workdir) else { return 0 };
    if std::fs::create_dir_all(&new_dir).is_err() {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(&old) else { return 0 };
    let mut moved = 0usize;
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().map(|x| x != "md").unwrap_or(true) {
            continue; // codemap.json and friends stay with the project
        }
        let Some(fname) = p.file_name() else { continue };
        let dest = new_dir.join(fname);
        // Never clobber a fact already in the user store — the newer one wins.
        if dest.exists() {
            continue;
        }
        if std::fs::copy(&p, &dest).is_ok() && std::fs::remove_file(&p).is_ok() {
            moved += 1;
        }
    }
    let _ = std::fs::write(
        &marker,
        "Memory moved to ~/.cyberneurova/users/<account>/projects/<key>/memory/.\n\
         This folder is project state; agent memory is the user's data and lives\n\
         outside the repository. Safe to delete.\n",
    );
    if moved > 0 {
        let _ = rebuild_index(workdir);
        log::info!(
            "[memory] migrated {moved} memory file(s) out of {} into the user store",
            old.display()
        );
    }
    moved
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A project key is stable, filesystem-safe, and the same folder never gets
    /// two stores just because the path was spelled differently.
    #[test]
    fn a_project_key_is_stable_and_safe() {
        let a = project_key(Path::new(r"G:\dev\my proj"));
        assert!(!a.contains(':') && !a.contains('\\') && !a.contains(' '), "unsafe key: {a}");
        assert_eq!(a, project_key(Path::new(r"G:\dev\my proj")), "must be deterministic");
        if cfg!(windows) {
            assert_eq!(
                project_key(Path::new(r"G:\Dev\Proj")),
                project_key(Path::new(r"g:\dev\proj")),
                "Windows paths are case-insensitive - one folder, one store"
            );
        }
        // Different projects never collide.
        assert_ne!(project_key(Path::new("/a/one")), project_key(Path::new("/a/two")));
    }

    #[test]
    fn frontmatter_parses_and_tolerates_a_bare_note() {
        let (fm, body) = split_frontmatter(
            "---\nname: x\ndescription: a hook\nmetadata:\n  type: feedback\n---\n\nthe fact\n",
        );
        assert_eq!(fm.get("description").map(String::as_str), Some("a hook"));
        assert_eq!(fm.get("type").map(String::as_str), Some("feedback"));
        assert_eq!(body.trim(), "the fact");
        // No frontmatter at all still loads as a body rather than being dropped.
        let (fm2, body2) = split_frontmatter("just a note\n");
        assert!(fm2.is_empty());
        assert_eq!(body2.trim(), "just a note");
    }

    #[test]
    fn an_unknown_type_normalises_instead_of_being_rejected() {
        assert_eq!(normalise_type("Feedback"), "feedback");
        assert_eq!(normalise_type("nonsense"), "project");
        assert_eq!(normalise_type(""), "project");
    }


    /// Existing in-project memory is MOVED to the user store, once, without
    /// touching the project's own cached data.
    ///
    /// Real stores on this machine hold a mix: fact files (`MEMORY.md`,
    /// `tor-js-exec-map.md`) alongside `codemap.json`, a derived cache of the
    /// project's symbols. The facts are the user's and must move; the cache is
    /// about the project and must stay, or a symbol map would end up in the user's
    /// home for a repo they may delete tomorrow.
    /// Set up a temp HOME so a test never touches the developer's real store.
    /// (`CN_HOME` + a signed-in test account: the store is per account.)
    fn with_temp_home() -> (tempfile::TempDir, std::path::PathBuf, crate::paths::AccountSandbox) {
        let tmp = tempfile::tempdir().expect("tmp");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let sb = crate::paths::account_sandbox(&home, Some("test-user"));
        let wd = tmp.path().join("proj");
        std::fs::create_dir_all(&wd).unwrap();
        (tmp, wd, sb)
    }

    /// The store is the signed-in account's, and there is none signed out.
    #[test]
    fn the_store_is_per_account_and_absent_when_signed_out() {
        let (_t, wd, sb) = with_temp_home();
        let a = memory_dir(&wd).expect("signed in");
        assert!(a.to_string_lossy().contains("test-user"), "{}", a.display());
        sb.switch(Some("other"));
        let b = memory_dir(&wd).expect("signed in");
        assert_ne!(a, b, "two accounts must not share a memory store");
        sb.switch(None);
        assert!(memory_dir(&wd).is_none());
        assert!(index_path(&wd).is_none());
        assert!(list(&wd).is_empty());
    }

    /// A fact saved mid-run replaces the index inside an already-built prompt (C12).
    #[test]
    fn a_saved_fact_reaches_an_already_built_prompt() {
        let (_t, wd, _sb) = with_temp_home();
        let mut sys = String::from("persona\n\n");
        crate::tools::append_workdir_context(&mut sys, &wd, crate::chat::types::ChatSurface::Code, "glm5.3");
        assert!(sys.contains("The memory index is empty so far."));
        remember(&wd, "deploy cmd", "how to deploy", "project", "make deploy").unwrap();
        assert!(crate::tools::refresh_memory_index(&mut sys, &wd));
        assert!(sys.contains("deploy-cmd.md") && !sys.contains("empty so far"), "{sys}");
        remember(&wd, "test cmd", "how to test", "project", "make test").unwrap();
        assert!(crate::tools::refresh_memory_index(&mut sys, &wd));
        assert!(sys.contains("test-cmd.md") && sys.contains("deploy-cmd.md"));
        assert_eq!(sys.matches("Current memory index").count(), 1, "replaced, not appended");
    }

    /// `repo` and `repo/src` are one project: one store, not two.
    #[test]
    fn a_subfolder_shares_its_repos_memory() {
        let (_t, wd, _sb) = with_temp_home();
        std::fs::create_dir_all(wd.join(".git")).unwrap();
        std::fs::create_dir_all(wd.join("src")).unwrap();
        remember(&wd, "build cmd", "how to build", "project", "cargo build -p app").unwrap();
        let from_sub = list(&wd.join("src"));
        assert_eq!(from_sub.len(), 1, "opened from a subfolder, the repo's memory is there");
        assert_eq!(memory_dir(&wd), memory_dir(&wd.join("src")));
    }

    /// A store kept under the old raw-path key is adopted into the project's,
    /// once, without overwriting.
    #[test]
    fn an_old_path_keyed_store_is_adopted() {
        let (_t, wd, _sb) = with_temp_home();
        std::fs::create_dir_all(wd.join(".git")).unwrap();
        std::fs::write(wd.join(".git").join("config"), "[remote \"origin\"]\n\turl = https://github.com/me/app\n").unwrap();
        let legacy = crate::paths::account_dir().unwrap().join("projects").join(project_key(&wd)).join("memory");
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("old-fact.md"), "---\nname: old fact\ndescription: kept\ntype: project\n---\nbody\n").unwrap();

        let dir = memory_dir(&wd).unwrap();
        assert!(dir.to_string_lossy().contains("git-github.com-me-app"), "{}", dir.display());
        assert_eq!(list(&wd).len(), 1, "the old fact moved into the project store");
        assert!(load_index(&wd).unwrap().contains("old-fact.md"));
        assert!(legacy.join(ADOPTED_MARKER).exists());
        assert!(!legacy.join("old-fact.md").exists());
    }

    /// The 220-vs-66 case: fact files present, index under-counting. The pass
    /// must restore the index and REPORT how many were invisible.
    #[test]
    fn consolidation_rebuilds_an_index_that_under_counts() {
        let (_t, wd, _sb) = with_temp_home();
        for i in 0..5 {
            remember(&wd, &format!("fact {i}"), &format!("hook {i}"), "project", "body").unwrap();
        }
        // Simulate the drift: an index that lists only one of the five.
        let dir = memory_dir(&wd).unwrap();
        std::fs::write(dir.join("MEMORY.md"), "# Memory index\n\n- [fact 0](fact-0.md) â€” hook 0\n").unwrap();

        let r = consolidate(&wd).expect("consolidate");
        assert_eq!(r.total, 5);
        assert_eq!(r.orphans_found, 4, "four facts were invisible: {r:?}");
        assert!(r.index_rebuilt);
        let idx = load_index(&wd).expect("index");
        for i in 0..5 {
            assert!(idx.contains(&format!("fact-{i}.md")), "fact {i} still missing: {idx}");
        }
    }

    /// A legacy file with no frontmatter is normalised in place, not discarded.
    #[test]
    fn consolidation_normalises_a_legacy_untyped_file() {
        let (_t, wd, _sb) = with_temp_home();
        let dir = memory_dir(&wd).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("old-note.md"), "just a bare note with no frontmatter\n").unwrap();

        let r = consolidate(&wd).expect("consolidate");
        assert!(r.normalised.contains(&"old-note".to_string()), "{r:?}");
        let back = list(&wd);
        assert_eq!(back.len(), 1, "the note must survive, not be dropped");
        assert_eq!(back[0].kind, "project", "an untyped file normalises to project");
        assert!(back[0].body.contains("bare note"), "the content must be preserved");
    }

    /// Near-duplicates fold into the FULLER record; unrelated facts are left
    /// alone. Merging two facts that were not duplicates destroys information,
    /// so this must err toward keeping both.
    #[test]
    fn consolidation_merges_duplicates_but_spares_distinct_facts() {
        let (_t, wd, _sb) = with_temp_home();
        remember(&wd, "deploy a", "how the deploy runbook works", "reference", "short").unwrap();
        remember(&wd, "deploy b", "How the deploy runbook works.", "reference",
                 "much longer body with the actual detail in it").unwrap();
        remember(&wd, "unrelated", "brand colour is teal", "reference", "#2FE0C7").unwrap();

        let r = consolidate(&wd).expect("consolidate");
        assert_eq!(r.merged.len(), 1, "exactly one merge expected: {r:?}");
        let names: Vec<String> = list(&wd).into_iter().map(|m| m.name).collect();
        assert!(names.contains(&"deploy-b".to_string()), "the fuller record must survive: {names:?}");
        assert!(!names.contains(&"deploy-a".to_string()), "the thinner duplicate should be gone");
        assert!(names.contains(&"unrelated".to_string()), "a distinct fact must NOT be merged");
    }

    /// A store that knows the projects but not the person is flagged â€” the live
    /// reference store had 0 `user` memories.
    #[test]
    fn consolidation_flags_a_missing_user_memory() {
        let (_t, wd, _sb) = with_temp_home();
        remember(&wd, "some project fact", "a hook", "project", "body").unwrap();
        assert!(consolidate(&wd).unwrap().missing_user_memory, "no user memory - should flag");

        remember(&wd, "who the owner is", "runs the infra solo", "user", "body").unwrap();
        assert!(!consolidate(&wd).unwrap().missing_user_memory, "now it should not flag");
    }

    /// Running it twice changes nothing the second time â€” a hygiene pass must be
    /// safe to run on a timer.
    #[test]
    fn consolidation_is_idempotent() {
        let (_t, wd, _sb) = with_temp_home();
        remember(&wd, "a fact", "a hook", "project", "body").unwrap();
        let _ = consolidate(&wd).unwrap();
        let second = consolidate(&wd).unwrap();
        assert!(second.normalised.is_empty(), "nothing left to normalise: {second:?}");
        assert!(second.merged.is_empty(), "nothing left to merge: {second:?}");
        assert_eq!(second.orphans_found, 0, "index already correct: {second:?}");
    }

    #[test]
    fn migration_moves_facts_and_leaves_project_caches() {
        let tmp = tempfile::tempdir().expect("tmp");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let _sb = crate::paths::account_sandbox(&home, Some("test-user"));

        let wd = tmp.path().join("proj");
        let old = wd.join(".neurova").join("memory");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("MEMORY.md"), "- [old](old.md) â€” hook\n").unwrap();
        std::fs::write(
            old.join("api-notes.md"),
            "---\nname: api-notes\ndescription: where the API lives\nmetadata:\n  type: reference\n---\n\nthe fact\n",
        ).unwrap();
        std::fs::write(old.join("codemap.json"), "{\"symbols\":[]}").unwrap();

        let moved = migrate_from_project(&wd);
        assert!(moved >= 1, "facts should have moved, moved={moved}");

        // The fact is in the user store and reachable.
        let all = list(&wd);
        assert!(all.iter().any(|m| m.name == "api-notes"), "fact did not arrive: {all:?}");
        assert!(!old.join("api-notes.md").exists(), "fact should be gone from the project");

        // The project's derived cache stayed put.
        assert!(old.join("codemap.json").is_file(), "codemap.json must NOT be migrated");

        // The index was rebuilt from the files, so the migrated fact is visible.
        let idx = load_index(&wd).expect("index");
        assert!(idx.contains("api-notes.md"), "migrated fact missing from the index: {idx}");

        // Running again is a no-op â€” migration must not loop or re-copy.
        assert_eq!(migrate_from_project(&wd), 0, "migration must run at most once");
    }

    #[test]
    fn slugs_are_filesystem_safe() {
        assert_eq!(slugify("Owner prefers PowerShell!"), "owner-prefers-powershell");
        assert_eq!(slugify("  --weird-- "), "weird");
        assert!(!slugify("").is_empty());
    }
}

#[cfg(test)]
mod live_path_tests {
    use super::*;

    #[test]
    #[ignore = "reads the real HOME; run explicitly"]
    fn the_store_is_under_the_users_home() {
        // Not `memory_dir`: resolving a real account dir would create (and, on a
        // fresh machine, MIGRATE into) a folder in the real home. The shape is
        // `app_home()/users/<sub>/projects/<key>/memory`.
        let wd = std::path::Path::new(if cfg!(windows) { r"G:\dev\demo" } else { "/dev/demo" });
        let dir = app_home()
            .expect("home resolves")
            .join("users")
            .join(crate::paths::account_dir_name("someone"))
            .join("projects")
            .join(project_key(wd))
            .join("memory");
        let home = dirs::home_dir().expect("home");
        eprintln!("memory dir = {}", dir.display());
        assert!(dir.starts_with(&home), "must live under the user's home: {}", dir.display());
        assert!(
            dir.to_string_lossy().contains(".cyberneurova"),
            "must be the .cyberneurova root: {}",
            dir.display()
        );
        assert!(dir.ends_with("memory"));
    }
}
