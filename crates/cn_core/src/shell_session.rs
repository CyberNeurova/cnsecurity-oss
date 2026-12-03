//! Per-run shell session state — a working directory that PERSISTS across
//! `ShellExec` calls, so `cd build` in one call is still in effect for the next,
//! the way a real terminal session behaves.
//!
//! # The statelessness this closes
//!
//! Each `ShellExec` spawns a fresh `Command`; the child's working directory,
//! environment, and any `cd` die with the process. So a model that ran `cd build`
//! as one call and `make` as the next found itself back at the project root for
//! `make` — the `cd` had no effect. The model had to reconstruct that state in
//! every command string (`cd build && make`), and every reconstruction was a
//! chance to get it wrong. It fell hardest on multi-step tasks — the ones already
//! hardest to carry through.
//!
//! # The fix
//!
//! The engine installs one session per run (a shared `Arc<Mutex<..>>`) and scopes
//! it as a task local around every tool call — the same shape as [`crate::cancel`]
//! and [`crate::tool_cwd`]. `ShellExec` runs its command, then learns the shell's
//! final directory (via a tiny `pwd`-to-tempfile probe that does NOT touch the
//! command's own stdout or exit code) and records it here. The next call reads it
//! back as its default directory, and so does every other implicit-directory tool
//! ([`crate::tool_cwd::effective`] consults the session first), so `RunTests`
//! follows the shell's `cd` like a terminal. The looking tools (`FileRead`,
//! `ListDir`, `Grep`, `Glob`) anchor to the workdir instead
//! ([`crate::tool_cwd::anchor`]): a `cd` the model forgot about sent searches to
//! the wrong tree.
//!
//! Same two limits as [`crate::cancel`] / [`crate::tool_cwd`]:
//!
//! - Task locals do NOT propagate into `tokio::spawn`; read the value before
//!   spawning if a tool moves work onto a spawned task.
//! - Scoping is per tool call off the SAME shared `Arc`, so the state is one
//!   session for the whole run — but a parallel sub-agent gets its own session
//!   (its own `new_session`), so two fan-out agents on different folders never
//!   cross-contaminate each other's directory.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// The mutable state of one run's shell session.
#[derive(Default)]
pub struct State {
    /// The directory the last `ShellExec` ended in (after any `cd`). `None` until
    /// the first command teaches us one.
    cwd: Option<PathBuf>,
    /// Environment variables an earlier command exported or changed (vs the app's
    /// own environment), applied to every later command, like a terminal. `None`
    /// value = the command unset it.
    env: std::collections::BTreeMap<String, Option<String>>,
}

/// A run's shell session — shared across every tool call in that run.
pub type Session = Arc<Mutex<State>>;

tokio::task_local! {
    static SESSION: Session;
}

/// A fresh, empty session for one run (or one sub-agent).
pub fn new_session() -> Session {
    Arc::new(Mutex::new(State::default()))
}

/// Run `fut` with `session` installed as the ambient shell session, or unchanged
/// when there is none — so a run without a session behaves exactly as before.
pub async fn scoped_opt<F>(session: Option<Session>, fut: F) -> F::Output
where
    F: std::future::Future,
{
    match session {
        Some(s) => SESSION.scope(s, fut).await,
        None => fut.await,
    }
}

/// Is a session installed for this call? `ShellExec` uses this to decide whether
/// to run the cwd probe at all — no session ⇒ byte-for-byte the old behavior.
pub fn active() -> bool {
    SESSION.try_with(|_| ()).is_ok()
}

/// The directory the session is currently "in", if a session is installed and a
/// prior command has taught it one. `None` otherwise.
pub fn current_cwd() -> Option<PathBuf> {
    SESSION
        .try_with(|s| s.lock().ok().and_then(|g| g.cwd.clone()))
        .ok()
        .flatten()
}

/// Where this session's shell is now, for a caller outside the tool's task (the
/// approval gate, judging a relative path).
pub fn cwd_of(session: &Session) -> Option<PathBuf> {
    session.lock().ok().and_then(|g| g.cwd.clone())
}

/// Record the directory a command ended in, for the next call to default to.
/// No-op when no session is installed.
pub fn set_cwd(dir: PathBuf) {
    let _ = SESSION.try_with(|s| {
        if let Ok(mut g) = s.lock() {
            g.cwd = Some(dir);
        }
    });
}

/// The variables earlier commands in this session exported (`None` = unset).
pub fn env_overrides() -> std::collections::BTreeMap<String, Option<String>> {
    SESSION.try_with(|s| s.lock().map(|g| g.env.clone()).unwrap_or_default()).unwrap_or_default()
}

/// Record the environment a command ended with: every variable that differs
/// from `base` (the environment it was started with, before the session's own
/// overrides). Shell bookkeeping (PWD, SHLVL, `_`, BASH_*) is ignored.
pub fn set_env_from(after: &std::collections::BTreeMap<String, String>, base: &std::collections::BTreeMap<String, String>) {
    fn bookkeeping(k: &str) -> bool {
        matches!(k, "PWD" | "OLDPWD" | "SHLVL" | "_" | "SHELLOPTS" | "BASHOPTS")
            || k.starts_with("BASH_")
            // Set for one install's line. Carried on, `npm run build` next would lose
            // its prebuild and postbuild steps.
            || crate::engine::package_guard::GUARD_VARS.contains(&k)
    }
    let mut env = std::collections::BTreeMap::new();
    for (k, v) in after {
        if !bookkeeping(k) && base.get(k) != Some(v) {
            env.insert(k.clone(), Some(v.clone()));
        }
    }
    for k in base.keys() {
        if !bookkeeping(k) && !after.contains_key(k) {
            env.insert(k.clone(), None);
        }
    }
    let _ = SESSION.try_with(|s| {
        if let Ok(mut g) = s.lock() {
            g.env = env;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scripts-off is for one install's line. Carried into the next command, `npm run
    /// build` would lose its prebuild and postbuild steps.
    #[tokio::test]
    async fn the_package_guards_variables_never_carry_over() {
        scoped_opt(Some(new_session()), async {
            let base = std::collections::BTreeMap::new();
            let mut after = base.clone();
            for k in crate::engine::package_guard::GUARD_VARS {
                after.insert(k.to_string(), "x".to_string());
            }
            after.insert("MINE".to_string(), "1".to_string());
            set_env_from(&after, &base);
            let env = env_overrides();
            assert_eq!(env.get("MINE"), Some(&Some("1".to_string())), "the agent's own export still carries");
            assert_eq!(env.len(), 1, "{env:?}");
        })
        .await;
    }

    /// What a command exports carries into the next one; what it unsets stays
    /// unset; the shell's own bookkeeping doesn't.
    #[tokio::test]
    async fn exported_variables_carry_into_the_next_command() {
        let s = new_session();
        scoped_opt(Some(s), async {
            let base: std::collections::BTreeMap<String, String> =
                [("HOME", "/h"), ("GONE", "x"), ("PATH", "/usr/bin")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            let mut after = base.clone();
            after.remove("GONE");
            after.insert("PATH".into(), "/opt/homebrew/bin:/usr/bin".into());
            after.insert("NODE_ENV".into(), "test".into());
            after.insert("SHLVL".into(), "2".into());
            set_env_from(&after, &base);
            let env = env_overrides();
            assert_eq!(env.get("PATH"), Some(&Some("/opt/homebrew/bin:/usr/bin".to_string())));
            assert_eq!(env.get("NODE_ENV"), Some(&Some("test".to_string())));
            assert_eq!(env.get("GONE"), Some(&None));
            assert!(!env.contains_key("HOME") && !env.contains_key("SHLVL"));
        })
        .await;
        assert!(env_overrides().is_empty(), "no session, no overrides");
    }

    #[tokio::test]
    async fn unscoped_is_inert() {
        assert!(!active());
        assert!(current_cwd().is_none());
        set_cwd(PathBuf::from("/tmp")); // no session ⇒ silently ignored
        assert!(current_cwd().is_none());
    }

    #[tokio::test]
    async fn learns_and_remembers_a_cwd_within_a_session() {
        let session = new_session();
        scoped_opt(Some(session), async {
            assert!(active());
            assert!(current_cwd().is_none());
            set_cwd(PathBuf::from("/tmp/build"));
            assert_eq!(current_cwd(), Some(PathBuf::from("/tmp/build")));
            set_cwd(PathBuf::from("/tmp/build/sub"));
            assert_eq!(current_cwd(), Some(PathBuf::from("/tmp/build/sub")));
        })
        .await;
    }

    #[tokio::test]
    async fn the_cwd_does_not_leak_past_the_session_scope() {
        let session = new_session();
        scoped_opt(Some(session), async {
            set_cwd(PathBuf::from("/tmp/x"));
        })
        .await;
        assert!(current_cwd().is_none());
    }

    #[tokio::test]
    async fn two_sessions_are_independent() {
        let a = new_session();
        let b = new_session();
        scoped_opt(Some(a), async { set_cwd(PathBuf::from("/a")) }).await;
        scoped_opt(Some(b.clone()), async {
            assert!(current_cwd().is_none(), "session b saw session a's cwd");
            set_cwd(PathBuf::from("/b"));
        })
        .await;
        // b retained its own value (shared Arc), a is untouched.
        scoped_opt(Some(b), async {
            assert_eq!(current_cwd(), Some(PathBuf::from("/b")));
        })
        .await;
    }
}
