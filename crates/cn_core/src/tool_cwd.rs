//! Ambient working directory for the duration of one tool call.
//!
//! # The split-brain this closes
//!
//! `HeadlessConfig::set_process_cwd` is deliberately `false` under the desktop app
//! and under orchestration: the process CWD is global, so a long-lived app (or two
//! parallel sub-agents on different folders) must not `set_current_dir`. Instead
//! the workdir is injected into the system prompt as an absolute-path instruction.
//!
//! That covers the path-taking tools — `FileRead`, `FileWrite`, `ListDir` — which
//! receive a path argument the model can make absolute. It does NOT cover the tools
//! whose directory is implicit. `ShellExec`, `RunTests`, `Glob` and `Grep` all
//! defaulted to `std::env::current_dir()` when the model didn't pass an explicit
//! `cwd`, and in the desktop app that is **wherever the executable was launched
//! from** — never the chat's workdir.
//!
//! So half the toolset operated in the user's project and half in the app's install
//! directory, and the split was invisible from either side. Observed live, with a
//! workdir set:
//!
//! ```text
//! ShellExec "Get-Location"  ->  C:\work\app
//! ListDir   "."             ->  ...\scratchpad\s5_cwd
//! ```
//!
//! The model's own words, from the same run: *"the shell's actual cwd differs from
//! the session's scoped working directory."* In a longer run it produced a working
//! project, then spent six of sixteen iterations re-listing directories and
//! concluding *"the files are gone from disk"* — because the shell it was checking
//! with was looking somewhere else. `npm install`, `pytest`, `git status` and
//! `cargo build` all ran in the wrong place.
//!
//! # The fix
//!
//! The engine scopes the run's workdir as a task local around each tool call, and
//! the implicit-directory tools use [`current`] as their default instead of the
//! process CWD. An explicit `cwd` argument still wins, so nothing that already
//! worked changes.
//!
//! Same two limits as [`crate::cancel`], for the same reason:
//!
//! - Task locals do NOT propagate into `tokio::spawn`; a tool that moves work onto
//!   a spawned task must read the value before spawning.
//! - Scoping is per tool call, so parallel sub-agents on different folders each see
//!   their own — which is exactly why this is a task local and not a global.

use std::path::PathBuf;
use std::sync::Arc;

tokio::task_local! {
    /// The agent workdir for the tool call running in this task, if any.
    static TOOL_WORKDIR: Arc<PathBuf>;
}

/// Run `fut` with `dir` installed as the ambient working directory.
pub async fn scoped<F>(dir: Arc<PathBuf>, fut: F) -> F::Output
where
    F: std::future::Future,
{
    TOOL_WORKDIR.scope(dir, fut).await
}

/// Run `fut` with `dir` installed when there is one, and unchanged when there
/// isn't — so a run without a workdir keeps the previous process-CWD behavior
/// byte for byte.
pub async fn scoped_opt<F>(dir: Option<Arc<PathBuf>>, fut: F) -> F::Output
where
    F: std::future::Future,
{
    match dir {
        Some(d) => TOOL_WORKDIR.scope(d, fut).await,
        None => fut.await,
    }
}

/// The ambient workdir for this tool call, if one is installed.
///
/// `None` outside a scoped run (a library caller, a test, a run with no workdir),
/// so an unscoped tool behaves exactly as it did before.
pub fn current() -> Option<PathBuf> {
    TOOL_WORKDIR.try_with(|d| d.as_ref().clone()).ok()
}

/// The directory an implicit-directory tool should use: the shell session's
/// current directory first (so `ShellExec` / `RunTests` follow a `cd` the model
/// ran in a prior `ShellExec`, like a real terminal; the looking tools use
/// [`anchor`] instead), else the ambient
/// run workdir, else the process CWD, else `.`.
///
/// This is the one-line replacement for the `std::env::current_dir()` fallback
/// those tools used to have. The session cwd is only honoured when it still
/// exists on disk — a stale `cd` into a since-deleted directory falls through to
/// the run workdir instead of spawning into a vanished path.
pub fn effective() -> PathBuf {
    let remote = crate::environment::current();
    if let Some(sc) = crate::shell_session::current_cwd() {
        // A folder in an environment can't be checked from here; a `cd` the shell
        // just reported is real, and a stale one fails the command rather than
        // running anywhere else.
        if remote.is_some() || sc.is_dir() {
            return sc;
        }
    }
    if let Some(remote) = remote {
        return PathBuf::from(remote.workdir);
    }
    current().unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

/// The directory the LOOKING tools (FileRead, ListDir, Grep, Glob) anchor to: the
/// run's workdir when there is one, else [`effective`].
pub fn anchor() -> PathBuf {
    current().map(|d| crate::environment::inner_path(&d)).unwrap_or_else(effective)
}

/// A path argument as the looking tools use it: absolute as given, relative to
/// [`anchor`] otherwise. A relative path used to resolve against the PROCESS
/// directory, which under the desktop app is where the executable lives.
pub fn resolve(p: &str) -> PathBuf {
    if let Some(remote) = crate::environment::current() {
        return PathBuf::from(remote.resolve(p));
    }
    // A path the agent saw inside the run's sandbox (`/workspace/…`): the same
    // file, where this machine has it.
    if let Some(host) = crate::tools::contained::host_path(p) {
        return host;
    }
    let path = PathBuf::from(p);
    if path.is_absolute() {
        path
    } else {
        anchor().join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The looking tools anchor to the workdir, and relative paths resolve there.
    #[tokio::test]
    async fn looking_tools_anchor_to_the_workdir() {
        let dir = std::env::temp_dir().join("cn_tool_anchor_test");
        scoped(Arc::new(dir.clone()), async {
            assert_eq!(anchor(), dir);
            assert_eq!(resolve("src/main.rs"), dir.join("src/main.rs"));
            let abs = std::env::temp_dir().join("elsewhere.txt");
            assert_eq!(resolve(abs.to_str().unwrap()), abs, "an absolute path is kept");
        })
        .await;
    }

    #[tokio::test]
    async fn unscoped_falls_back_to_the_process_cwd() {
        assert!(current().is_none());
        assert_eq!(effective(), std::env::current_dir().unwrap());
    }

    #[tokio::test]
    async fn scoped_overrides_the_process_cwd() {
        let dir = std::env::temp_dir().join("cn_tool_cwd_test");
        scoped(Arc::new(dir.clone()), async {
            assert_eq!(current().as_deref(), Some(dir.as_path()));
            assert_eq!(effective(), dir);
        })
        .await;
        // The scope ends with the call — it never leaks into the next tool.
        assert!(current().is_none());
    }

    #[tokio::test]
    async fn scoped_opt_none_is_a_no_op() {
        scoped_opt(None, async {
            assert!(current().is_none());
        })
        .await;
    }

    /// Parallel sub-agents on different folders must not see each other's — the
    /// reason this is a task local rather than a global.
    #[tokio::test]
    async fn parallel_scopes_do_not_leak_into_each_other() {
        let a = std::env::temp_dir().join("cn_cwd_a");
        let b = std::env::temp_dir().join("cn_cwd_b");
        let (ra, rb) = tokio::join!(
            scoped(Arc::new(a.clone()), async {
                tokio::task::yield_now().await;
                current()
            }),
            scoped(Arc::new(b.clone()), async {
                tokio::task::yield_now().await;
                current()
            }),
        );
        assert_eq!(ra.as_deref(), Some(a.as_path()));
        assert_eq!(rb.as_deref(), Some(b.as_path()));
    }
}
