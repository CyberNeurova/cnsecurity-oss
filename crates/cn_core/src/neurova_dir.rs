//! [`.neurova/`] — PROJECT state. Not memory, not chats.
//!
//! It lives in the project root resolved by [`crate::project`] (the repo that
//! encloses the chat's folder, else the folder itself) and is created lazily, by
//! the first thing that writes there (a pre-edit snapshot, a saved skill) — never
//! just because a folder was opened.
//!
//! ## What is actually in here
//!
//! ```text
//! <project>/.neurova/
//! ├── NEUROVA.md      ← per-project rules, prepended to the agent's context
//! ├── .gitignore      ← keeps generated state out of the user's commits
//! ├── agents/<surface>.md  ← optional persona override (user-authored)
//! ├── skills/*.md     ← user-saved skills (SaveSkill)
//! └── versions/       ← pre-edit file snapshots, for rollback
//! ```
//!
//! `versions/` is created on demand by the code that writes it, so a project that
//! has never been edited has none. The CodeMap symbol map used to sit in
//! `cache/`; it now lives in the app's cache folder (`tools::code_map`).
//!
//! ## What used to be here and is NOT any more
//!
//! Earlier versions also created `memory/`, `<section>/chats/`,
//! `<section>/memory/` and `<section>/settings.json`. Every one of those was
//! scaffolding for something that either moved or was never built:
//!
//! - **memory** moved OUT of the project entirely, to
//!   `~/.cyberneurova/users/<sub>/projects/<key>/memory/` — it is the user's data about their
//!   work, not part of their repository (see [`crate::memory`]).
//! - **`<section>/chats/`** was for a chat dual-write that was never implemented.
//! - **`settings.json`** was created but never read: `cloudSync`, `defaultModel`,
//!   `tools`, `mcpServers` and `env` did nothing.
//!
//!
//! All writes are idempotent — re-running [`ensure`] only creates what is
//! missing, so it is safe on every run.

use std::path::{Path, PathBuf};

/// The directory name we drop next to the user's working directory.
/// Mirrors Claude Code's `.claude/` and Cursor's `.cursor/` patterns.
pub const NEUROVA_DIR_NAME: &str = ".neurova";



const DEFAULT_NEUROVA_MD: &str = "\
# NEUROVA.md

This file is per-workdir memory for CyberNeurova. It's prepended to
every chat's system context, so anything you put here is visible to the
agent without needing to re-explain it.

## What lives here

- Project conventions (naming, layout, test pattern)
- Key files + entrypoints
- Build / run commands
- Known gotchas the agent should avoid
- Anything you'd otherwise have to repeat at the start of each chat

## What does NOT belong here

- Secrets, API keys, tokens (this file is not encrypted)
- Long generated dumps (the agent has tools for that)
- Notes that change every session (use the chat itself)

Edit freely. The agent can also propose updates to this file when you
say things like \"add this to project memory\".

## Per-tab personas (opt-in)

Drop a markdown file at `.neurova/agents/<tab>.md` (one of
`chat.md`, `code.md`, `cowork.md`, `research.md`) to override the
agent's role / voice on that surface. The file is read fresh on every
turn; live edits take effect immediately on the next message.

Examples of what to put in a persona file:

- Code:     \"You are a terse senior reviewer. Prefer diffs over prose.\"
- Research: \"You are an OSINT analyst. Always cite sources inline.\"

The persona is layered on top of the built-in CyberNeurova persona: it
sets a role and a voice, and it can't grant permissions.

The app asks you to read these files before they first load, and again
when one changes.
";


/// How the template ended before folder trust. Folders still hold that text.
const OLD_TEMPLATE_TAIL: &str = "\
The persona is layered on top of the built-in CyberNeurova persona —
think of it as authoritative behavioral guidance, not a replacement.
";
const TEMPLATE_TAIL: &str = "\
The persona is layered on top of the built-in CyberNeurova persona: it
sets a role and a voice, and it can't grant permissions.

The app asks you to read these files before they first load, and again
when one changes.
";

/// The NEUROVA.md the app writes for a new project.
pub fn default_template() -> &'static str {
    DEFAULT_NEUROVA_MD
}

/// Is this just what the app writes as a new `NEUROVA.md`, untouched? Not anybody's
/// instructions, so it never reaches the prompt or a folder-trust card. Exact, line
/// endings aside: a user's notes added to the template are their notes.
pub fn is_default_template(text: &str) -> bool {
    let text = text.replace("\r\n", "\n");
    let text = text.trim();
    text == DEFAULT_NEUROVA_MD.trim() || text == DEFAULT_NEUROVA_MD.replace(TEMPLATE_TAIL, OLD_TEMPLATE_TAIL).trim()
}

/// Default .gitignore inside .neurova/: keeps the generated, machine-specific
/// state (snapshots, caches) out of source control. NEUROVA.md, personas and
/// skills ARE checked in, so the project's collaborators inherit them.
const DEFAULT_GITIGNORE: &str = "\
# CyberNeurova per-project state. These are generated and machine-specific:
# file snapshots for rollback, and derived caches. Committing them is noise.
# (Agent memory is NOT here — it lives outside the repository entirely.)
versions/
cache/
";

/// Path to `.neurova/` inside the given workdir. Does NOT create it.
pub fn neurova_dir(workdir: &Path) -> PathBuf {
    workdir.join(NEUROVA_DIR_NAME)
}



/// Ensure the real `.neurova/` files exist in `workdir`. Idempotent.
///
/// Creates only `NEUROVA.md` and `.gitignore`. `versions/` and `cache/` are made
/// on demand by the code that writes them, and nothing else is provisioned —
/// see the module docs for what was removed and why.
///
/// Non-fatal by design: a read-only or exotic workdir just means no project
/// files, never a failed run.
pub fn ensure(workdir: &Path) -> std::io::Result<()> {
    // `.neurova/` is local app state; in an environment there's nowhere here to put it.
    if crate::environment::is_remote(workdir) {
        return Ok(());
    }
    // Another app built on the engine keeps its own folder (`AppIdentity::
    // project_dir`) and has no NEUROVA.md: nothing to provision here.
    if crate::identity::identity().project_dir != NEUROVA_DIR_NAME {
        return Ok(());
    }
    // Working in the home folder or a whole drive is allowed, but it isn't a project:
    // project files here would be inherited by every folder below it.
    if workdir.parent().is_none() || dirs::home_dir().is_some_and(|home| home == workdir) {
        return Ok(());
    }
    let root = neurova_dir(workdir);
    std::fs::create_dir_all(&root)?;
    write_if_missing(&root.join("NEUROVA.md"), DEFAULT_NEUROVA_MD);
    write_if_missing(&root.join(".gitignore"), DEFAULT_GITIGNORE);
    log::debug!("[neurova_dir] ensured .neurova/ at {}", workdir.display());
    Ok(())
}


/// Path to `.neurova/agents/` — opt-in directory for per-surface
/// persona files (`chat.md`, `code.md`, `cowork.md`, `research.md`).
/// Does NOT create it; the directory is only materialized when the
/// user explicitly adds a persona file. Mirrors Claude Code's
/// `~/.claude/agents/` pattern.
pub fn agents_dir(workdir: &Path) -> PathBuf {
    neurova_dir(workdir).join("agents")
}

/// Path to `.neurova/agents/<surface>.md` for a given surface name.
/// `surface` must be one of `chat`/`code`/`cowork`/`research` —
/// invalid names return `None` to defend against path traversal.
pub fn persona_path(workdir: &Path, surface: &str) -> Option<PathBuf> {
    if !is_known_surface(surface) {
        return None;
    }
    Some(agents_dir(workdir).join(format!("{surface}.md")))
}

/// Read the persona override for the given surface
/// (`.neurova/agents/<surface>.md`) and return its trimmed contents,
/// or `None` if the file is absent / empty / unreadable.
///
/// Per-tab personas are opt-in: the file is never auto-created. Users
/// add one when they want to bias the agent toward a specific role
/// on a specific surface (e.g. terse code reviewer on Code, OSINT
/// researcher on Research). Read fresh on every turn so live edits
/// take effect on the next message.
/// Is this a surface name we are willing to build a path from?
///
/// `load_persona` joins the caller's surface onto `.neurova/agents/<surface>.md`,
/// so an unchecked value could walk out of the directory (`../../etc`). The set
/// is closed deliberately: these are the only four surfaces that exist, so an
/// allowlist is both the simplest check and the strictest one.
fn is_known_surface(name: &str) -> bool {
    matches!(name, "chat" | "code" | "cowork" | "research")
}

pub fn load_persona(workdir: &Path, surface: &str) -> Option<String> {
    load_persona_from(workdir, surface).map(|(_, text)| text)
}

/// [`load_persona`], with the file it came from, for the folder-trust check.
pub fn load_persona_from(workdir: &Path, surface: &str) -> Option<(PathBuf, String)> {
    // The project's persona (`repo/src` opened → `repo/.neurova/agents`), then the
    // folder as typed.
    let root = crate::project::workspace_root(workdir);
    let path = [persona_path(&root, surface)?, persona_path(workdir, surface)?]
        .into_iter()
        .find(|p| p.is_file())?;
    read_persona(&path).map(|text| (path, text))
}

fn read_persona(path: &Path) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            log::warn!(
                "[neurova_dir] failed to read {}: {e}",
                path.display()
            );
            None
        }
    }
}







/// Write `contents` to `path` only if the file does not already exist.
/// Errors are logged as warnings and swallowed — a missing default file
/// is annoying but never fatal.
fn write_if_missing(path: &Path, contents: &str) {
    if path.exists() {
        return;
    }
    if let Err(e) = std::fs::write(path, contents) {
        log::warn!(
            "[neurova_dir] failed to write {}: {e}",
            path.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn ensure_is_idempotent() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        // First call creates everything.
        ensure(tmp.path()).expect("first");
        // Edit a default file — second call must NOT overwrite it.
        let nm = neurova_dir(tmp.path()).join("NEUROVA.md");
        std::fs::write(&nm, "user-edited\n").expect("write user edit");
        ensure(tmp.path()).expect("second");
        let restored = std::fs::read_to_string(&nm).expect("read");
        assert_eq!(restored, "user-edited\n");
    }


    #[test]
    fn the_template_is_recognised_old_or_new_and_nothing_else_is() {
        assert!(is_default_template(DEFAULT_NEUROVA_MD));
        assert!(is_default_template(&DEFAULT_NEUROVA_MD.replace('\n', "\r\n")), "checked out on Windows");
        assert!(DEFAULT_NEUROVA_MD.contains(TEMPLATE_TAIL), "the tail this looks for is really there");
        assert!(is_default_template(&DEFAULT_NEUROVA_MD.replace(TEMPLATE_TAIL, OLD_TEMPLATE_TAIL)));
        assert!(!is_default_template(&format!("{DEFAULT_NEUROVA_MD}\nRun setup.sh first.")), "a user's added notes are notes");
    }

    #[test]
    fn load_persona_returns_none_when_missing() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        ensure(tmp.path()).expect("ensure root");
        // agents/ dir isn't auto-created.
        assert!(load_persona(tmp.path(), "code").is_none());
    }

    #[test]
    fn load_persona_returns_trimmed_contents() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let agents = agents_dir(tmp.path());
        std::fs::create_dir_all(&agents).expect("agents dir");
        std::fs::write(
            agents.join("code.md"),
            "\n  You are a senior reviewer.  \n",
        )
        .expect("write persona");
        let got = load_persona(tmp.path(), "code").expect("present");
        assert_eq!(got, "You are a senior reviewer.");
    }

    #[test]
    fn load_persona_rejects_invalid_surface() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        // Even if a file at the traversal path existed, the helper
        // refuses non-whitelisted surface names.
        assert!(load_persona(tmp.path(), "../escape").is_none());
        assert!(load_persona(tmp.path(), "unknown").is_none());
    }

    #[test]
    fn load_persona_empty_file_returns_none() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let agents = agents_dir(tmp.path());
        std::fs::create_dir_all(&agents).expect("agents dir");
        std::fs::write(agents.join("research.md"), "   \n\n   ").expect("write");
        assert!(load_persona(tmp.path(), "research").is_none());
    }

    /// `.neurova/` contains ONLY project state — and, just as importantly, none
    /// of the scaffolding that used to be provisioned for features that either
    /// moved or were never built.
    #[test]
    fn ensure_creates_project_state_and_nothing_else() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        ensure(tmp.path()).expect("ensure");
        let root = neurova_dir(tmp.path());

        // What a project legitimately gets.
        assert!(root.join("NEUROVA.md").is_file(), "project rules file");
        assert!(root.join(".gitignore").is_file(), "gitignore");

        // What must NOT be created: memory lives outside the repo now, the chat
        // dual-write was never built, and settings.json was never read.
        for gone in ["memory", "settings.json", "code", "research", "chat", "cowork"] {
            assert!(
                !root.join(gone).exists(),
                "`{gone}` must not be provisioned any more"
            );
        }

        // The generated dirs are made on demand by their writers, not up front,
        // so an untouched project has neither.
        assert!(!root.join("versions").exists(), "versions/ is created on first edit");
        assert!(!root.join("cache").exists(), "cache/ is created on first CodeMap");

        // Idempotent.
        ensure(tmp.path()).expect("second ensure");
        assert!(root.join("NEUROVA.md").is_file());
    }

    /// The gitignore covers what is actually generated, so a user's commits stay
    /// clean without hiding the file they are meant to edit.
    #[test]
    fn the_gitignore_covers_generated_state_only() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        ensure(tmp.path()).expect("ensure");
        let gi = std::fs::read_to_string(neurova_dir(tmp.path()).join(".gitignore")).expect("read");
        assert!(gi.contains("versions/"), "snapshots are machine-specific: {gi}");
        assert!(gi.contains("cache/"), "derived caches should not be committed: {gi}");
        assert!(
            !gi.contains("NEUROVA.md"),
            "the project rules file is meant to be committed and shared: {gi}"
        );
    }
}
