//! Patches: every file a run changes, kept as it was before and after the
//! change, so a person can see each patch as a diff and undo it.
//!
//! - **When:** the engine tells us just before an approved edit runs
//!   (`HeadlessConfig::before_edit`), and the edit's result comes back through
//!   the run's tool observer. Each change is one record in
//!   `<project>/.cnsecurity/patches/<run>/<n>.json`.
//! - **Undo** puts the file back only if it is still exactly what the patch
//!   left; anything else changed it since, and it stays as it is.
//! - **Critical parts** (auth, secrets, payments, config, migrations, deploys)
//!   are what "ask before critical patches" asks about.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::project_api::{project, Fail};
use crate::{err, App};

/// Files bigger than this are recorded without their contents.
const MAX_KEPT: u64 = 2 * 1024 * 1024;

/// Parts of a codebase whose patches ask first under "ask before critical patches".
pub fn is_critical_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase().replace('\\', "/");
    const WORDS: &[&str] = &[
        "auth", "login", "session", "passw", "secret", "token", "crypt", "cert", "key", "permission", "role", "acl",
        "admin", "security", "payment", "billing", "checkout", "invoice", "wallet", "migrat", "schema", "config",
        "settings", "deploy", "infra", "terraform", "helm", "k8s", "kube", "docker", ".github/", ".gitlab", "ci/",
    ];
    const FILES: &[&str] = &[
        ".env", "dockerfile", "docker-compose", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock",
        "requirements.txt", "pyproject.toml", "poetry.lock", "cargo.toml", "cargo.lock", "go.mod", "go.sum", "gemfile",
        "pom.xml", "build.gradle", "makefile", "nginx", ".htaccess", "web.config",
    ];
    let name = p.rsplit('/').next().unwrap_or(&p);
    WORDS.iter().any(|w| p.contains(w)) || FILES.iter().any(|f| name.starts_with(f))
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Patch {
    pub seq: usize,
    pub run: String,
    /// Relative to the project.
    pub path: String,
    pub tool: String,
    /// `None`: the file didn't exist (the patch created it).
    pub before: Option<String>,
    /// `None`: too big or not text, so it can't be shown or undone.
    pub after: Option<String>,
    pub time: u64,
    #[serde(default)]
    pub undone: bool,
}

/// One run's record of patches.
pub struct Journal {
    project: PathBuf,
    /// Where the project is inside the run's container (`/workspace/<name>`).
    container_dir: String,
    run: String,
    pending: Mutex<HashMap<String, Option<String>>>,
    seq: AtomicUsize,
}

fn dir_of(project: &Path, run: &str) -> PathBuf {
    crate::projects::meta(project).join("patches").join(run)
}

fn read_text(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_KEPT {
        return None;
    }
    String::from_utf8(std::fs::read(path).ok()?).ok()
}

impl Journal {
    pub fn new(project: PathBuf, container_dir: String, run: String) -> Self {
        let seq = std::fs::read_dir(dir_of(&project, &run)).map(|d| d.count()).unwrap_or(0);
        Self { project, container_dir, run, pending: Mutex::new(HashMap::new()), seq: AtomicUsize::new(seq) }
    }

    /// The project-relative path an edit names, if it is inside the project.
    fn relative(&self, path: &str) -> Option<String> {
        let p = path.trim();
        let inner = if let Some(rest) = p.strip_prefix(&self.container_dir) {
            rest.trim_start_matches('/').to_string()
        } else if let Some(rest) = p.strip_prefix(self.project.to_string_lossy().as_ref()) {
            rest.trim_start_matches('/').to_string()
        } else if p.starts_with('/') {
            return None;
        } else {
            p.trim_start_matches("./").to_string()
        };
        let clean = Path::new(&inner);
        if inner.is_empty() || clean.components().any(|c| !matches!(c, Component::Normal(_))) {
            return None;
        }
        Some(inner)
    }

    /// Whether an edit's file is a critical part, judged by its place in the
    /// project, not the folders above it: those hold the app's own home
    /// (".cnsecurity", which contains "security") and made every edit critical.
    pub fn is_critical(&self, path: &str) -> bool {
        match self.relative(path) {
            Some(rel) => is_critical_path(&rel),
            None => is_critical_path(path),
        }
    }

    /// Just before an edit: keep the file as it is.
    pub fn before(&self, path: &str) {
        let Some(rel) = self.relative(path) else { return };
        let now = read_text(&self.project.join(&rel));
        self.pending.lock().unwrap().entry(rel).or_insert(now);
    }

    /// After an edit came back: record the patch, if the file changed.
    pub fn after(&self, tool: &str, detail: Option<&cn_core::engine::ToolDetail>) {
        let Some(cn_core::engine::ToolDetail::Diff { path, .. }) = detail else { return };
        let Some(rel) = self.relative(path) else { return };
        let before = self.pending.lock().unwrap().remove(&rel).flatten();
        let after = read_text(&self.project.join(&rel));
        if before == after && after.is_some() {
            return;
        }
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let patch = Patch { seq, run: self.run.clone(), path: rel, tool: tool.to_string(), before, after, time: crate::projects::now(), undone: false };
        let dir = dir_of(&self.project, &self.run);
        if std::fs::create_dir_all(&dir).is_ok() {
            if let Ok(bytes) = serde_json::to_vec(&patch) {
                let _ = std::fs::write(dir.join(format!("{seq:05}.json")), bytes);
            }
        }
    }
}

/// Every patch in the project, newest first.
pub fn list(project: &Path) -> Vec<Patch> {
    let mut out = Vec::new();
    let Ok(runs) = std::fs::read_dir(crate::projects::meta(project).join("patches")) else { return out };
    for run in runs.flatten() {
        let Ok(files) = std::fs::read_dir(run.path()) else { continue };
        for f in files.flatten() {
            if let Some(p) = std::fs::read(f.path()).ok().and_then(|b| serde_json::from_slice::<Patch>(&b).ok()) {
                out.push(p);
            }
        }
    }
    out.sort_by(|a, b| b.time.cmp(&a.time).then(b.seq.cmp(&a.seq)));
    out
}

fn valid(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Put a file back as it was before a patch, if nothing else changed it since.
pub fn undo(project: &Path, run: &str, seq: usize) -> Result<Patch, String> {
    if !valid(run) {
        return Err("bad run id".into());
    }
    let file = dir_of(project, run).join(format!("{seq:05}.json"));
    let mut p: Patch = serde_json::from_slice(&std::fs::read(&file).map_err(|_| "no such patch")?).map_err(|e| e.to_string())?;
    if p.undone {
        return Ok(p);
    }
    let target = project.join(&p.path);
    let Some(after) = p.after.as_deref() else { return Err("this patch was too big to keep: undo it by hand".into()) };
    if read_text(&target).as_deref() != Some(after) {
        return Err("the file changed after this patch, so it was left as it is: undo it by hand".into());
    }
    match &p.before {
        Some(before) => std::fs::write(&target, before).map_err(|e| e.to_string())?,
        None => std::fs::remove_file(&target).map_err(|e| e.to_string())?,
    }
    p.undone = true;
    std::fs::write(&file, serde_json::to_vec(&p).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    Ok(p)
}

/// GET /v1/projects/:name/patches
pub async fn list_patches(State(app): State<App>, UrlPath(name): UrlPath<String>, headers: HeaderMap) -> Result<Json<serde_json::Value>, Fail> {
    let (_, dir) = project(&app, &headers, None, &name).await?;
    let patches = tokio::task::spawn_blocking(move || list(&dir)).await.map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "listing failed"))?;
    Ok(Json(serde_json::json!({ "patches": patches })))
}

/// POST /v1/projects/:name/patches/:run/:seq/undo
pub async fn undo_patch(
    State(app): State<App>,
    UrlPath((name, run, seq)): UrlPath<(String, String, usize)>,
    headers: HeaderMap,
) -> Result<Json<Patch>, Fail> {
    let (_, dir) = project(&app, &headers, None, &name).await?;
    tokio::task::spawn_blocking(move || undo(&dir, &run, seq))
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "undo failed"))?
        .map(Json)
        .map_err(|e| err(StatusCode::CONFLICT, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cn_core::engine::ToolDetail;

    fn diff(path: &str) -> ToolDetail {
        ToolDetail::Diff { path: path.into(), old: String::new(), new: String::new() }
    }

    #[test]
    fn every_patch_is_kept_and_undone_only_if_untouched_since() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().to_path_buf();
        std::fs::create_dir_all(project.join("shop")).unwrap();
        std::fs::write(project.join("shop/users.py"), "q = '%s' % name\n").unwrap();
        let j = Journal::new(project.clone(), "/workspace/demo".into(), "run-1".into());

        // An edit named by its container path, and a new file named relatively.
        j.before("/workspace/demo/shop/users.py");
        std::fs::write(project.join("shop/users.py"), "q = db.execute('?', (name,))\n").unwrap();
        j.after("FileEdit", Some(&diff("/workspace/demo/shop/users.py")));
        j.before("shop/new.py");
        std::fs::write(project.join("shop/new.py"), "x = 1\n").unwrap();
        j.after("FileWrite", Some(&diff("shop/new.py")));
        // Outside the project: not ours to keep.
        j.before("/etc/passwd");
        j.after("FileWrite", Some(&diff("/etc/passwd")));
        j.before("../escape.txt");

        let all = list(&project);
        assert_eq!(all.len(), 2, "two patches inside the project");
        let edit = all.iter().find(|p| p.path == "shop/users.py").unwrap();
        assert_eq!(edit.before.as_deref(), Some("q = '%s' % name\n"));
        assert!(all.iter().any(|p| p.path == "shop/new.py" && p.before.is_none()));

        // Changed by hand since: undo refuses and leaves it.
        std::fs::write(project.join("shop/users.py"), "edited by hand\n").unwrap();
        assert!(undo(&project, "run-1", edit.seq).is_err());
        assert_eq!(std::fs::read_to_string(project.join("shop/users.py")).unwrap(), "edited by hand\n");

        // Untouched: undo puts it back; a created file is removed.
        let new = all.iter().find(|p| p.path == "shop/new.py").unwrap();
        assert!(undo(&project, "run-1", new.seq).unwrap().undone);
        assert!(!project.join("shop/new.py").exists());
        assert!(undo(&project, "../x", 1).is_err());
    }

    #[test]
    fn a_file_is_judged_by_its_place_in_the_project() {
        // The app's home folder is ".cnsecurity": its "security" must not make every edit critical.
        let j = Journal::new(PathBuf::from("/Users/ada/.cnsecurity/workspace/shop"), "/workspace/shop".into(), "run-1".into());
        for p in ["app.py", "./app.py", "/workspace/shop/app.py", "/Users/ada/.cnsecurity/workspace/shop/app.py"] {
            assert!(!j.is_critical(p), "{p}");
        }
        for p in ["settings.py", "/workspace/shop/settings.py", "/Users/ada/.cnsecurity/workspace/shop/src/auth.py"] {
            assert!(j.is_critical(p), "{p}");
        }
    }

    #[test]
    fn critical_parts_are_the_ones_that_hurt() {
        for p in ["src/auth/login.py", "config/settings.py", ".env", "db/migrations/0003.sql", "Dockerfile", ".github/workflows/ci.yml", "payments/stripe.ts", "package.json"] {
            assert!(is_critical_path(p), "{p}");
        }
        for p in ["shop/cart.py", "README.md", "src/components/Button.tsx", "tests/test_cart.py"] {
            assert!(!is_critical_path(p), "{p}");
        }
    }
}
