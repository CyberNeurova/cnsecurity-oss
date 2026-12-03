//! Which project a path belongs to — worked out from the filesystem, never
//! hard-coded.
//!
//!
//! The rule here:
//!
//! - A **project root** is the nearest folder, walking up from a path, that holds
//!   `.git` (a repo, worktree or submodule). The walk goes up to the workspace,
//!   then above it, stopping below the home folder.
//! - `.neurova/` is NOT a marker: builds before this created one in EVERY folder a
//!   chat was opened on, so a `repo/src` opened once would count as its own project
//!   forever. Build manifests (`Cargo.toml`, `package.json`) are not boundaries
//!   either: a monorepo's packages are one project, not twenty.
//! - No marker anywhere: the workspace itself is the project.
//! - A project's **identity** (what memory is keyed by) is its git remote when it
//!   has one, so a move or a fresh clone finds the same memory; otherwise its
//!   canonical path.

use std::path::{Component, Path, PathBuf};

const GIT: &str = ".git";
const NEUROVA: &str = crate::neurova_dir::NEUROVA_DIR_NAME;

/// An absolute, comparable form of `p`: the longest existing prefix is
/// canonicalised (true case, symlinks/junctions and 8.3 names resolved, no `\\?\`
/// prefix) and any not-yet-existing tail is appended lexically, so a path the agent
/// is about to create compares equal to its existing parent's form.
pub fn normalize(p: &Path) -> PathBuf {
    let lexical = lexical(p);
    let mut existing = lexical.as_path();
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    loop {
        if let Ok(c) = std::fs::canonicalize(existing) {
            let mut out = strip_verbatim(c);
            for part in tail.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name);
                existing = parent;
            }
            _ => return lexical,
        }
    }
}

/// `.` and `..` folded away without touching the disk.
fn lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// `\\?\C:\x` → `C:\x` (what `canonicalize` returns on Windows). UNC verbatim
/// paths are left alone.
fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => p,
    }
}

fn has_git(dir: &Path) -> bool {
    dir.join(GIT).exists()
}

/// The walk above the workspace never reaches the home folder or a drive root:
/// those are not projects even when someone keeps a dotfiles repo there.
fn is_stop(dir: &Path, home: Option<&Path>) -> bool {
    dir.parent().is_none() || home.is_some_and(|h| dir == h)
}

/// The project `path` belongs to, given the chat's `workspace`.
///
/// Walks up from `path` (its folder, if it is a file) to the workspace, then
/// above it, taking the first folder with `.git`; else the workspace.
pub fn project_root(path: &Path, workspace: &Path) -> PathBuf {
    let ws = normalize(workspace);
    let p = normalize(path);
    let start = if p.is_file() { p.parent().map(Path::to_path_buf).unwrap_or(p.clone()) } else { p.clone() };
    if start.starts_with(&ws) {
        let mut dir = start.as_path();
        loop {
            if has_git(dir) {
                return dir.to_path_buf();
            }
            if dir == ws {
                break;
            }
            match dir.parent() {
                Some(up) => dir = up,
                None => break,
            }
        }
    }
    enclosing_above(&ws).unwrap_or(ws)
}

/// The project the workspace itself belongs to: the workspace when it is marked,
/// else the nearest repo above it (`repo/src` → `repo`), else the workspace.
pub fn workspace_root(workspace: &Path) -> PathBuf {
    project_root(workspace, workspace)
}

fn enclosing_above(ws: &Path) -> Option<PathBuf> {
    let home = dirs::home_dir().map(|h| normalize(&h));
    let mut dir = ws.parent()?;
    loop {
        if is_stop(dir, home.as_deref()) {
            return None;
        }
        if has_git(dir) {
            return Some(dir.to_path_buf());
        }
        dir = dir.parent()?;
    }
}

/// What memory is keyed by: `git-<remote>` when the project has a remote (so the
/// same repo anywhere on disk — moved, re-cloned, a worktree — shares one store),
/// else the canonical root path as a filesystem-safe key.
pub fn identity_key(root: &Path) -> String {
    match git_remote(root) {
        Some(url) => format!("git-{}", slug(&normalize_remote(&url))),
        None => crate::memory::project_key(&normalize(root)),
    }
}

fn slug(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| if c.is_alphanumeric() || c == '.' || c == '_' { c } else { '-' })
        .collect();
    let t = out.trim_matches('-').to_string();
    if t.is_empty() { "default".to_string() } else { t }
}

/// The remote URL of the repo at `root` (`origin` first, else the first remote).
/// Reads `.git/config` directly; for a worktree or submodule (`.git` is a file
/// saying `gitdir: …`) it follows the pointer and its `commondir`.
fn git_remote(root: &Path) -> Option<String> {
    let dot = root.join(GIT);
    let git_dir = if dot.is_dir() {
        dot
    } else {
        let text = std::fs::read_to_string(&dot).ok()?;
        let target = text.lines().find_map(|l| l.trim().strip_prefix("gitdir:"))?.trim();
        let p = Path::new(target);
        if p.is_absolute() { p.to_path_buf() } else { root.join(p) }
    };
    let mut configs = vec![git_dir.join("config")];
    if let Ok(common) = std::fs::read_to_string(git_dir.join("commondir")) {
        configs.push(git_dir.join(common.trim()).join("config"));
    }
    configs.iter().find_map(|c| std::fs::read_to_string(c).ok().and_then(|t| remote_in_config(&t)))
}

fn remote_in_config(config: &str) -> Option<String> {
    let mut current: Option<String> = None;
    let mut first: Option<String> = None;
    for line in config.lines().map(str::trim) {
        if line.starts_with('[') {
            current = line
                .strip_prefix("[remote \"")
                .and_then(|r| r.strip_suffix("\"]"))
                .map(str::to_string);
            continue;
        }
        let Some(name) = current.as_deref() else { continue };
        let Some(url) = line.strip_prefix("url").map(str::trim_start).and_then(|r| r.strip_prefix('=')) else {
            continue;
        };
        let url = url.trim().to_string();
        if name == "origin" {
            return Some(url);
        }
        first.get_or_insert(url);
    }
    first
}

/// One spelling per repo: `https://user@github.com/Org/Repo.git`,
/// `git@github.com:org/repo` and `ssh://git@github.com/org/repo/` all become
/// `github.com/org/repo`.
fn normalize_remote(url: &str) -> String {
    let mut u = url.trim().to_lowercase();
    for scheme in ["https://", "http://", "ssh://", "git://", "file://"] {
        if let Some(rest) = u.strip_prefix(scheme) {
            u = rest.to_string();
            break;
        }
    }
    if let Some(at) = u.find('@') {
        if !u[..at].contains('/') {
            u = u[at + 1..].to_string();
        }
    }
    // scp-style `host:org/repo` (but not a Windows drive like `c:/…`)
    if let Some(colon) = u.find(':') {
        if colon > 1 && !u[..colon].contains('/') {
            u.replace_range(colon..=colon, "/");
        }
    }
    let u = u.trim_end_matches('/');
    u.strip_suffix(".git").unwrap_or(u).to_string()
}

/// The folders from `path`'s folder up to, but not including, `stop` — nearest
/// first. Empty when `path` is not under `stop`. Used to find the instruction
/// files a subfolder adds on top of the workspace's own.
pub fn dirs_between(path: &Path, stop: &Path) -> Vec<PathBuf> {
    let stop = normalize(stop);
    let p = normalize(path);
    let start = if p.is_file() { p.parent().map(Path::to_path_buf).unwrap_or(p.clone()) } else { p.clone() };
    if !start.starts_with(&stop) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut dir = start.as_path();
    while dir != stop.as_path() {
        out.push(dir.to_path_buf());
        match dir.parent() {
            Some(up) => dir = up,
            None => break,
        }
    }
    out
}

/// Where a file's pre-edit snapshots go: `<workspace project>/.neurova/versions/`,
/// mirroring the path relative to that project. A file outside it is stored under
/// its bare name (as before).
pub fn versions_dir(workspace: &Path, file: &Path) -> PathBuf {
    let root = workspace_root(workspace);
    let f = normalize(file);
    let rel = f
        .strip_prefix(&root)
        .map(Path::to_path_buf)
        .unwrap_or_else(|_| PathBuf::from(f.file_name().unwrap_or_default()));
    root.join(crate::identity::identity().project_dir).join("versions").join(rel)
}

/// Where snapshots were kept before project resolution: `<workspace as typed>/
/// .neurova/versions/<relpath>`. Read for history; never written.
pub fn legacy_versions_dir(workspace: &Path, file: &Path) -> PathBuf {
    let rel = file
        .strip_prefix(workspace)
        .map(Path::to_path_buf)
        .unwrap_or_else(|_| PathBuf::from(file.file_name().unwrap_or_default()));
    workspace.join(NEUROVA).join("versions").join(rel)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(p: &Path) {
        std::fs::create_dir_all(p).unwrap();
    }

    /// A parent of several repos: each file belongs to its own repo, a loose file
    /// to the parent, and the parent's own state stays the parent's.
    #[test]
    fn a_parent_of_several_repos_resolves_each_file_to_its_own_repo() {
        let t = tempfile::tempdir().unwrap();
        let ws = t.path().join("dev");
        mk(&ws.join("a").join(".git"));
        mk(&ws.join("b").join(".git"));
        mk(&ws.join("a").join("src"));
        mk(&ws.join("b").join("lib"));
        std::fs::write(ws.join("a").join("src").join("main.rs"), "").unwrap();
        std::fs::write(ws.join("notes.txt"), "").unwrap();

        let ws_n = normalize(&ws);
        assert_eq!(project_root(&ws.join("a").join("src").join("main.rs"), &ws), ws_n.join("a"));
        assert_eq!(project_root(&ws.join("b").join("lib"), &ws), ws_n.join("b"));
        assert_eq!(project_root(&ws.join("notes.txt"), &ws), ws_n);
        assert_eq!(workspace_root(&ws), ws_n, "the parent is not one of its children");
        // A file the agent is about to create, in a folder that doesn't exist yet.
        assert_eq!(project_root(&ws.join("a").join("new").join("x.rs"), &ws), ws_n.join("a"));
    }

    /// Opening a subfolder of a repo is the repo, not a new project.
    #[test]
    fn a_subfolder_of_a_repo_is_that_repo() {
        let t = tempfile::tempdir().unwrap();
        let repo = t.path().join("repo");
        mk(&repo.join(".git"));
        mk(&repo.join("src").join("deep"));
        assert_eq!(workspace_root(&repo.join("src").join("deep")), normalize(&repo));
    }

    /// A `.neurova` is not a project marker: older builds left one in every
    /// folder ever opened, above or below the workspace.
    #[test]
    fn a_leftover_neurova_is_not_a_project() {
        let t = tempfile::tempdir().unwrap();
        mk(&t.path().join(".neurova"));
        let ws = t.path().join("plain");
        mk(&ws.join("sub").join(".neurova"));
        assert_eq!(workspace_root(&ws), normalize(&ws));
        assert_eq!(project_root(&ws.join("sub"), &ws), normalize(&ws));
    }

    /// Manifests are not boundaries: a monorepo package is part of the repo.
    #[test]
    fn a_monorepo_package_is_part_of_the_repo() {
        let t = tempfile::tempdir().unwrap();
        let repo = t.path().join("mono");
        mk(&repo.join(".git"));
        mk(&repo.join("crates").join("core"));
        std::fs::write(repo.join("crates").join("core").join("Cargo.toml"), "").unwrap();
        assert_eq!(project_root(&repo.join("crates").join("core"), &repo), normalize(&repo));
    }

    #[test]
    fn remotes_are_spelled_one_way() {
        for url in [
            "https://user@github.com/Org/Repo.git",
            "git@github.com:org/repo",
            "ssh://git@github.com/org/repo/",
            "http://github.com/org/repo",
        ] {
            assert_eq!(normalize_remote(url), "github.com/org/repo", "{url}");
        }
    }

    /// The same remote in two folders is one identity; no remote falls back to
    /// the path.
    #[test]
    fn identity_follows_the_remote_not_the_folder() {
        let t = tempfile::tempdir().unwrap();
        let config = "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = https://x.org/up/r\n[remote \"origin\"]\n\turl = git@github.com:me/app.git\n";
        for name in ["one", "two"] {
            let d = t.path().join(name).join(".git");
            mk(&d);
            std::fs::write(d.join("config"), config).unwrap();
        }
        let a = identity_key(&t.path().join("one"));
        assert_eq!(a, identity_key(&t.path().join("two")));
        assert_eq!(a, "git-github.com-me-app");
        let plain = t.path().join("plain");
        mk(&plain);
        assert!(!identity_key(&plain).starts_with("git-"));
    }

    /// A worktree's `.git` is a file pointing at the main repo's git dir.
    #[test]
    fn a_worktree_finds_the_main_repos_remote() {
        let t = tempfile::tempdir().unwrap();
        let main_git = t.path().join("main").join(".git");
        let wt_git = main_git.join("worktrees").join("feat");
        mk(&wt_git);
        std::fs::write(main_git.join("config"), "[remote \"origin\"]\n\turl = https://github.com/me/app\n").unwrap();
        std::fs::write(wt_git.join("commondir"), "../..\n").unwrap();
        let wt = t.path().join("feat");
        mk(&wt);
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", wt_git.display())).unwrap();
        assert_eq!(identity_key(&wt), "git-github.com-me-app");
    }

    #[test]
    fn dirs_between_lists_the_subfolders_nearest_first() {
        let t = tempfile::tempdir().unwrap();
        let ws = t.path().join("ws");
        mk(&ws.join("a").join("b"));
        let n = normalize(&ws);
        assert_eq!(dirs_between(&ws.join("a").join("b"), &ws), vec![n.join("a").join("b"), n.join("a")]);
        assert!(dirs_between(&ws, &ws).is_empty());
        assert!(dirs_between(t.path(), &ws).is_empty(), "outside the workspace");
    }

    #[test]
    fn normalize_folds_dots_and_keeps_a_new_tail() {
        let t = tempfile::tempdir().unwrap();
        let base = normalize(t.path());
        assert_eq!(normalize(&t.path().join("x").join("..").join("y").join("new.txt")), base.join("y").join("new.txt"));
    }
}
