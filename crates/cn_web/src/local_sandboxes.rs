//! The local app's sandboxes: one container per project, with only that
//! project's folder at `/workspace` and a home volume of its own. A run that
//! is talked into running a target's code (a pickled backup, a poisoned
//! package) can then reach neither another client's files and scope nor the
//! next engagement through a planted program in the home folder.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cn_core::sandbox::user::UserSandbox;

/// What a run may read in its project but only the app may change: the
/// project's own folder (its brief is the scope) and the findings, which pass
/// the proof check only through FindingsWrite.
fn protected() -> [String; 2] {
    [format!("{}/", cn_core::identity::identity().project_dir), cn_security::output::findings_rel()]
}

#[derive(Clone)]
pub(crate) struct LocalSandboxes {
    inner: Arc<Inner>,
}

struct Inner {
    workspace: PathBuf,
    scratch: PathBuf,
    each: Mutex<HashMap<PathBuf, UserSandbox>>,
}

impl LocalSandboxes {
    /// `workspace` holds the projects; `scratch` is where runs outside a
    /// project work (never the workspace itself, which holds every project).
    pub(crate) fn new(workspace: PathBuf, scratch: PathBuf) -> Self {
        Self { inner: Arc::new(Inner { workspace, scratch, each: Mutex::new(HashMap::new()) }) }
    }

    pub(crate) fn workspace(&self) -> &Path {
        &self.inner.workspace
    }

    pub(crate) fn scratch(&self) -> &Path {
        &self.inner.scratch
    }

    /// The sandbox whose `/workspace` is `dir`.
    pub(crate) fn for_dir(&self, dir: &Path) -> UserSandbox {
        self.inner
            .each
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(dir.to_path_buf())
            .or_insert_with(|| UserSandbox::new(dir.to_path_buf()).with_read_only(&protected().iter().map(String::as_str).collect::<Vec<_>>()))
            .clone()
    }

    /// Every sandbox this app has used since it started.
    pub(crate) fn all(&self) -> Vec<UserSandbox> {
        self.inner.each.lock().unwrap_or_else(|e| e.into_inner()).values().cloned().collect()
    }

    /// A folder that is gone or moved: its container goes, and with `volume`
    /// its home volume too.
    pub(crate) async fn forget(&self, dir: &Path, volume: bool) {
        let sandbox = self.inner.each.lock().unwrap_or_else(|e| e.into_inner()).remove(dir).unwrap_or_else(|| UserSandbox::new(dir.to_path_buf()));
        if volume {
            sandbox.discard().await;
        } else {
            sandbox.remove().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_project_has_its_own_container_and_home() {
        let s = LocalSandboxes::new("/w".into(), "/s".into());
        let (a, b) = (s.for_dir(Path::new("/w/a")), s.for_dir(Path::new("/w/b")));
        assert_ne!(a.label(), b.label());
        assert_ne!(a.home_volume(), b.home_volume());
        assert_eq!(a.workspace(), Path::new("/w/a"), "only the project is mounted");
        assert_eq!(s.for_dir(Path::new("/w/a")).label(), a.label(), "the same project, the same container");
        assert_eq!(s.all().len(), 2);
    }
}
