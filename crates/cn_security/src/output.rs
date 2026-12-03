//! Where a project's run output lives. The project folder is the person's:
//! their uploads and their code. What runs make goes in one folder of its own,
//! [`OUTPUT_DIR`]: the findings, the latest report, and the agent's notes and
//! evidence. The app's state stays in the identity's hidden folder
//! (`.cnsecurity/`).

use std::path::{Path, PathBuf};

use crate::findings::FINDINGS_FILE;

/// The run output folder in a project. Brand-free, and unlikely to clash with
/// a folder of the person's own code.
pub const OUTPUT_DIR: &str = "agent-output";

/// The latest report's copy in the output folder (each run's own report is
/// kept with the run).
pub const REPORT_FILE: &str = "report.md";

pub fn output_dir(project: &Path) -> PathBuf {
    project.join(OUTPUT_DIR)
}

/// A project's findings file.
pub fn findings_in(project: &Path) -> PathBuf {
    output_dir(project).join(FINDINGS_FILE)
}

/// A project's latest report.
pub fn report_in(project: &Path) -> PathBuf {
    output_dir(project).join(REPORT_FILE)
}

/// The findings file as a path relative to a project (for prompts and mounts).
pub fn findings_rel() -> String {
    format!("{OUTPUT_DIR}/{FINDINGS_FILE}")
}

/// Projects from before the output folder kept findings and reports at their
/// root: move those (they are the app's own files) into it. Idempotent and
/// quiet: a file that can't be moved stays where it is and is still read.
pub fn adopt_legacy(project: &Path) {
    let old = project.join(FINDINGS_FILE);
    if old.is_file() && std::fs::create_dir_all(output_dir(project)).is_ok() {
        let new = findings_in(project);
        if !new.exists() {
            let _ = std::fs::rename(&old, &new);
        } else if let Ok(text) = std::fs::read_to_string(&old) {
            // Both exist (written by two versions): older lines first.
            let mut merged = text;
            if !merged.is_empty() && !merged.ends_with('\n') {
                merged.push('\n');
            }
            merged.push_str(&std::fs::read_to_string(&new).unwrap_or_default());
            if std::fs::write(&new, merged).is_ok() {
                let _ = std::fs::remove_file(&old);
            }
        }
    }
    // `report.md` and the dated `report.<time>.md` an older version kept.
    let Ok(entries) = std::fs::read_dir(project) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let dated = name.strip_prefix("report.").and_then(|r| r.strip_suffix(".md")).is_some_and(|stamp| {
            stamp.len() >= 16 && stamp.starts_with("20") && stamp.contains('T') && stamp.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
        if name != REPORT_FILE && !dated {
            continue;
        }
        let into = if dated { output_dir(project).join("reports") } else { output_dir(project) };
        if std::fs::create_dir_all(&into).is_ok() && !into.join(&name).exists() {
            let _ = std::fs::rename(entry.path(), into.join(&name));
        }
    }
}

/// `project` is the run's folder. The policy check runs before the engine sets
/// the tool's folder, so a relative path there resolves against the server's
/// own directory: only `project` says where the output folder really is.
pub(crate) fn is_output(path: &str, project: Option<&Path>) -> bool {
    let given = path.trim();
    if given.is_empty() || Path::new(given).components().any(|c| c == std::path::Component::ParentDir) {
        return false;
    }
    let roots = output_roots(project);
    let full = match project {
        Some(dir) if Path::new(given).is_relative() => dir.join(given),
        _ => cn_core::tool_cwd::resolve(given),
    };
    roots.iter().any(|root| full.starts_with(root))
}

fn output_roots(project: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = vec![cn_core::tool_cwd::resolve(OUTPUT_DIR)];
    if let Some(dir) = cn_core::tool_cwd::current() {
        roots.push(dir.join(OUTPUT_DIR));
    }
    if let Some(dir) = project {
        roots.push(dir.join(OUTPUT_DIR));
    }
    if let Some((host, inner)) = cn_core::sandbox::docker::active_container().and_then(|c| c.mount()) {
        let inner = PathBuf::from(inner);
        for root in roots.clone() {
            if let Ok(rest) = root.strip_prefix(&inner) {
                roots.push(host.join(rest));
            }
            if let Ok(rest) = root.strip_prefix(&host) {
                roots.push(inner.join(rest));
            }
        }
    }
    for root in roots.clone() {
        if let Ok(real) = root.canonicalize() {
            roots.push(real);
        }
    }
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mounted(PathBuf);

    #[async_trait::async_trait]
    impl cn_core::sandbox::docker::ContainerShell for Mounted {
        async fn exec_in_container(&self, _cmd: &str, _t: std::time::Duration) -> anyhow::Result<cn_core::sandbox::docker::ContainerOutput> {
            Ok(Default::default())
        }
        fn label(&self) -> String {
            "mounted".into()
        }
        fn mount(&self) -> Option<(PathBuf, String)> {
            Some((self.0.clone(), "/workspace".into()))
        }
    }

    /// The live case: the check runs with no tool folder set, from a server
    /// whose own directory is elsewhere, and the run's container is active.
    #[tokio::test]
    async fn the_guard_finds_the_output_folder_from_the_project_alone() {
        let d = tempfile::tempdir().unwrap();
        let project = d.path().join("juice-live");
        std::fs::create_dir_all(project.join(OUTPUT_DIR)).unwrap();
        let host_file = project.join("agent-output/recon.md").display().to_string();
        let shell: std::sync::Arc<dyn cn_core::sandbox::docker::ContainerShell> = std::sync::Arc::new(Mounted(project.clone()));
        let project2 = project.clone();
        cn_core::sandbox::docker::with_container(shell, async move {
            for p in ["agent-output/recon.md", host_file.as_str()] {
                assert!(is_output(p, Some(&project2)), "{p}");
            }
            // A container path is absolute only where the container runs (not on Windows).
            if cfg!(unix) {
                assert!(is_output("/workspace/agent-output/report.md", Some(&project2)));
            }
            for p in ["recon.md", "agent-output/../app.py", "/workspace/app.py", "/etc/agent-output/x"] {
                assert!(!is_output(p, Some(&project2)), "{p}");
            }
        }).await;
        assert!(!is_output(&project.join("agent-output/x.md").display().to_string(), None), "without the project it can't know");
    }

    #[tokio::test]
    async fn the_output_folder_counts_by_any_of_its_names() {
        let d = tempfile::tempdir().unwrap();
        let host = d.path().to_path_buf();
        std::fs::create_dir_all(host.join(OUTPUT_DIR)).unwrap();
        let host_file = host.join("agent-output/recon.md").display().to_string();
        for workdir in [host.clone(), PathBuf::from("/workspace")] {
            let shell: std::sync::Arc<dyn cn_core::sandbox::docker::ContainerShell> = std::sync::Arc::new(Mounted(host.clone()));
            let host_file = host_file.clone();
            cn_core::sandbox::docker::with_container(shell, cn_core::tool_cwd::scoped(std::sync::Arc::new(workdir.clone()), async move {
                for p in ["agent-output/recon.md", host_file.as_str(), "/workspace/agent-output/recon.md", "./agent-output/x.md"] {
                    assert!(is_output(p, None), "{p} (workdir {})", workdir.display());
                }
                for p in ["recon.md", "/workspace/app.py", "agent-output/../app.py", "/etc/agent-output/x", "agent-outputs/x.md"] {
                    assert!(!is_output(p, None), "{p} (workdir {})", workdir.display());
                }
            })).await;
        }
    }

    #[test]
    fn old_projects_get_their_output_moved_and_nothing_else() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        std::fs::write(p.join("findings.jsonl"), "{\"title\":\"old\"}\n").unwrap();
        std::fs::write(p.join("report.md"), "# latest").unwrap();
        std::fs::write(p.join("report.20261122T053635Z.md"), "# older").unwrap();
        std::fs::write(p.join("report-replay-diff.md"), "the agent's notes").unwrap();
        std::fs::write(p.join("app.py"), "print(1)").unwrap();
        adopt_legacy(p);
        assert_eq!(std::fs::read_to_string(findings_in(p)).unwrap(), "{\"title\":\"old\"}\n");
        assert_eq!(std::fs::read_to_string(report_in(p)).unwrap(), "# latest");
        assert!(output_dir(p).join("reports/report.20261122T053635Z.md").is_file());
        for kept in ["app.py", "report-replay-diff.md"] {
            assert!(p.join(kept).is_file(), "{kept} isn't the app's to move");
        }
        assert!(!p.join("findings.jsonl").exists() && !p.join("report.md").exists());
        adopt_legacy(p);
        assert!(findings_in(p).is_file(), "a second pass changes nothing");
    }

    #[test]
    fn findings_from_two_versions_are_merged_oldest_first() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        std::fs::create_dir_all(output_dir(p)).unwrap();
        std::fs::write(findings_in(p), "{\"title\":\"new\"}\n").unwrap();
        std::fs::write(p.join("findings.jsonl"), "{\"title\":\"old\"}").unwrap();
        adopt_legacy(p);
        assert_eq!(std::fs::read_to_string(findings_in(p)).unwrap(), "{\"title\":\"old\"}\n{\"title\":\"new\"}\n");
        assert!(!p.join("findings.jsonl").exists());
    }
}
