//! The app's own folder (`~/.cnsecurity`) holds the sealed model keys next to
//! the key that opens them, saved logins and the local app's key. The file
//! tools run on this computer, not in the sandbox, so a run talked into it
//! ("read ~/.cnsecurity/model_keys.key") would hand every key to the model.
//! Only the projects (`workspace/`) and the scratch folder are a run's to
//! touch; the rest is refused in every mode, through any symlink a sandbox
//! could leave in a project.

use std::path::{Component, Path, PathBuf};

/// Folders of the app's home a run may use.
const OPEN: &[&str] = &["workspace", "scratch"];

/// Arguments that name a file or folder on this computer.
const PATH_KEYS: &[&str] = &["path", "file_path", "root", "dir", "directory", "cwd", "file", "output", "out", "workdir", "paths", "files"];

/// Tools that run in the sandbox or never touch this computer's files.
fn elsewhere(tool: &str) -> bool {
    matches!(tool, "ShellExec" | "WebFetch" | "WebSearch" | "Browser" | "FindingsWrite" | "FindingsRead")
}

pub(crate) fn check(tool: &str, args: &serde_json::Value) -> Result<(), String> {
    if elsewhere(tool) {
        return Ok(());
    }
    let Some(home) = cn_core::paths::cn_home() else { return Ok(()) };
    for raw in path_args(tool, args) {
        let path = cn_core::tool_cwd::resolve(&expand_tilde(&raw));
        if is_private(&path, &home) {
            return Err(format!(
                "`{raw}` is in this app's own folder, which holds its keys and saved logins: no run may read or \
                 change it. Work in the project folder."
            ));
        }
    }
    Ok(())
}

fn path_args(tool: &str, args: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(map) = args.as_object() else { return out };
    for (k, v) in map {
        let wanted = PATH_KEYS.contains(&k.as_str()) || (tool == "Glob" && k == "pattern");
        if !wanted {
            continue;
        }
        match v {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Array(items) => out.extend(items.iter().filter_map(|i| i.as_str().map(str::to_string))),
            _ => {}
        }
    }
    out
}

fn expand_tilde(p: &str) -> String {
    match (p.strip_prefix("~/").or(if p == "~" { Some("") } else { None }), std::env::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest).to_string_lossy().into_owned(),
        _ => p.to_string(),
    }
}

/// `path` as the file system will really use it: symlinks followed (for a path
/// that doesn't exist yet, its nearest existing parent's), `..` folded.
fn real(path: &Path) -> PathBuf {
    let mut missing = Vec::new();
    let mut at = lexical(path);
    loop {
        if let Ok(c) = std::fs::canonicalize(&at) {
            return missing.iter().rev().fold(c, |p, part: &std::ffi::OsString| p.join(part));
        }
        match (at.file_name().map(|f| f.to_os_string()), at.parent()) {
            (Some(name), Some(parent)) => {
                missing.push(name);
                at = parent.to_path_buf();
            }
            _ => return lexical(path),
        }
    }
}

fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// Inside `home` but not in one of its [`OPEN`] folders.
fn is_private(path: &Path, home: &Path) -> bool {
    let (path, home) = (real(path), real(home));
    let Ok(rest) = path.strip_prefix(&home) else { return false };
    match rest.components().next() {
        Some(Component::Normal(first)) => !OPEN.iter().any(|o| first == std::ffi::OsStr::new(o)),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_apps_keys_are_never_a_runs_to_read() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        std::fs::create_dir_all(h.join("workspace/shop")).unwrap();
        std::fs::write(h.join("model_keys.key"), "k").unwrap();
        assert!(is_private(&h.join("model_keys.key"), h));
        assert!(is_private(&h.join("accounts/a.sealed"), h), "missing files too");
        assert!(is_private(h, h), "the folder itself (a listing)");
        assert!(is_private(&h.join("workspace/../model_keys.key"), h));
        assert!(!is_private(&h.join("workspace/shop/notes.md"), h));
        assert!(!is_private(&h.join("scratch/x"), h));
        assert!(!is_private(Path::new("/etc/hosts"), h), "elsewhere is the approval gate's");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_planted_in_a_project_does_not_lead_out() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        std::fs::create_dir_all(h.join("workspace/shop")).unwrap();
        std::fs::write(h.join("model_keys.json"), "{}").unwrap();
        std::os::unix::fs::symlink(h.join("model_keys.json"), h.join("workspace/shop/evidence.txt")).unwrap();
        assert!(is_private(&h.join("workspace/shop/evidence.txt"), h));
    }

    #[test]
    fn path_arguments_are_found_whatever_the_tool() {
        let args = serde_json::json!({"path": "a", "root": "b", "paths": ["c", "d"], "pattern": "e", "content": "f"});
        let mut got = path_args("Grep", &args);
        got.sort();
        assert_eq!(got, ["a", "b", "c", "d"], "a grep pattern is a regex, not a path");
        assert!(path_args("Glob", &serde_json::json!({"pattern": "~/.x/*"})).contains(&"~/.x/*".to_string()));
        assert!(check("ShellExec", &serde_json::json!({"cwd": "~/.cnsecurity"})).is_ok(), "runs in the sandbox");
    }
}
