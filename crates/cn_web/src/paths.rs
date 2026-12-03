//! What the page is shown never names the server's own folders: a run's
//! events, findings and report say `report.md`, not
//! `/home/svc/.cnsecurity/workspace/acme/report.md`. Files on disk keep their
//! real paths; only what leaves the server is rewritten.

use std::borrow::Cow;
use std::path::Path;

/// The ways a project folder can be written: as given, and resolved (on macOS
/// `/var/…` is `/private/var/…`). Longest first, so the fuller form wins.
pub fn roots_of(dir: &Path) -> Vec<String> {
    let mut roots = vec![trim_sep(&dir.to_string_lossy())];
    if let Ok(real) = dir.canonicalize() {
        let real = trim_sep(&real.to_string_lossy());
        // Windows resolves a path to `\\?\C:\…`; text has it with and without.
        let plain = real.strip_prefix(VERBATIM).unwrap_or(&real).to_string();
        for r in [real, plain] {
            if !roots.contains(&r) {
                roots.push(r);
            }
        }
    }
    // A Windows folder is also written with `/`.
    for r in roots.clone() {
        if r.contains('\\') && !r.starts_with(VERBATIM) {
            roots.push(r.replace('\\', "/"));
        }
    }
    // A root of one or two characters ("/", "C:") would rewrite everything.
    roots.retain(|r| r.strip_prefix(VERBATIM).unwrap_or(r).len() > 3);
    // The same folder as a `file://` URL (an agent may try to fetch one).
    let urls: Vec<String> = roots
        .iter()
        .filter_map(|r| match r.starts_with('/') {
            true => Some(format!("file://{r}")),
            false => (r.contains(":/")).then(|| format!("file:///{r}")),
        })
        .collect();
    roots.extend(urls);
    // Outside the project, the server's home folder still says too much about
    // the machine: it is written `~`. Longest first, so the project wins.
    if let Some(home) = home_root() {
        roots.push(home);
    }
    roots.sort_by_key(|r| std::cmp::Reverse(r.len()));
    roots
}

/// Only the server's home folder, for text that belongs to no one project
/// (the platform log): it is written `~`.
pub fn home_only() -> Vec<String> {
    home_root().into_iter().collect()
}

/// What Windows puts in front of a resolved path.
const VERBATIM: &str = r"\\?\";

/// A root that stands for the server's home folder rather than the project.
const HOME_MARK: char = '\u{1}';

fn home_root() -> Option<String> {
    let home = trim_sep(&dirs_home()?.to_string_lossy());
    (home.len() > 3).then(|| format!("{HOME_MARK}{home}"))
}

fn dirs_home() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(std::path::PathBuf::from)
}

fn trim_sep(s: &str) -> String {
    s.trim_end_matches(['/', '\\']).to_string()
}

/// A character that can continue a path or a word: a root next to one of these
/// is part of something longer (a URL, `…/acme-old`), not the project folder.
fn joins(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '~' | '/' | '\\' | '%' | '@')
}

/// `text` with every standalone mention of a root made relative: `root/x`
/// becomes `x`, and the root alone becomes `./` (never `.`, which next to a
/// full stop would read as the parent folder).
pub fn relativize<'a>(text: &'a str, roots: &[String]) -> Cow<'a, str> {
    if roots.is_empty() || !roots.iter().any(|r| text.contains(r.trim_start_matches(HOME_MARK))) {
        return Cow::Borrowed(text);
    }
    let mut out = text.to_string();
    for root in roots {
        let (root, home) = match root.strip_prefix(HOME_MARK) {
            Some(r) => (r, true),
            None => (&root[..], false),
        };
        let mut from = 0;
        while let Some(found) = out[from..].find(root) {
            let at = from + found;
            let end = at + root.len();
            let before_ok = out[..at].chars().next_back().is_none_or(|c| !joins(c));
            let next = out[end..].chars().next();
            if home {
                // `~` keeps whatever follows: `/home/svc/x` → `~/x`.
                if before_ok && next.is_none_or(|c| !joins(c) || c == '/' || c == '\\') {
                    out.replace_range(at..end, "~");
                    from = at + 1;
                } else {
                    from = end;
                }
                continue;
            }
            let (replace_end, with) = match next {
                Some('/' | '\\') if before_ok => (end + 1, ""),
                None if before_ok => (end, "./"),
                Some(c) if before_ok && !joins(c) => (end, "./"),
                // `.` right after the root ends a sentence ("…/acme.") unless a
                // name follows it ("…/acme.old").
                Some('.') if before_ok && out[end + 1..].chars().next().is_none_or(|c| !joins(c) || c == '.') => (end, "./"),
                _ => {
                    from = end;
                    continue;
                }
            };
            out.replace_range(at..replace_end, with);
            from = at + with.len();
        }
    }
    Cow::Owned(out)
}

/// Every string in `value`, made relative.
pub fn relativize_value(value: &mut serde_json::Value, roots: &[String]) {
    use serde_json::Value;
    match value {
        Value::String(s) => {
            if let Cow::Owned(new) = relativize(s, roots) {
                *s = new;
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| relativize_value(v, roots)),
        Value::Object(map) => map.values_mut().for_each(|v| relativize_value(v, roots)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots() -> Vec<String> {
        vec!["/home/svc/.cnsecurity/workspace/acme".to_string()]
    }

    #[test]
    fn paths_inside_the_project_lose_the_server_part() {
        let r = roots();
        assert_eq!(relativize("report written to /home/svc/.cnsecurity/workspace/acme/report.md", &r), "report written to report.md");
        assert_eq!(relativize("cd /home/svc/.cnsecurity/workspace/acme && ls", &r), "cd ./ && ls");
        assert_eq!(relativize("(\"/home/svc/.cnsecurity/workspace/acme/a b.txt\")", &r), "(\"a b.txt\")");
        assert_eq!(relativize("Work in /home/svc/.cnsecurity/workspace/acme.", &r), "Work in ./.");
        assert_eq!(relativize("`/home/svc/.cnsecurity/workspace/acme/evidence/x.png`", &r), "`evidence/x.png`");
        let mut with_url = r.clone();
        with_url.insert(0, "file:///home/svc/.cnsecurity/workspace/acme".to_string());
        assert_eq!(relativize("target `file:///home/svc/.cnsecurity/workspace/acme/a.md` is out", &with_url), "target `a.md` is out");
    }

    #[test]
    fn other_text_is_left_alone() {
        let r = roots();
        for keep in [
            "https://site.test/home/svc/.cnsecurity/workspace/acme/x",
            "/home/svc/.cnsecurity/workspace/acme-old/report.md",
            "/home/svc/.cnsecurity/workspace/acme.bak",
            "nothing to see",
        ] {
            assert_eq!(relativize(keep, &r), keep);
        }
    }

    #[test]
    fn json_values_are_rewritten_everywhere() {
        let mut v = serde_json::json!({
            "target": "/home/svc/.cnsecurity/workspace/acme/notes.md",
            "detail": { "paths": ["/home/svc/.cnsecurity/workspace/acme/a.py", 3] },
        });
        relativize_value(&mut v, &roots());
        assert_eq!(v["target"], "notes.md");
        assert_eq!(v["detail"]["paths"][0], "a.py");
        assert_eq!(v["detail"]["paths"][1], 3);
    }

    #[test]
    fn a_folder_is_also_known_as_its_file_url() {
        let dir = tempfile::tempdir().unwrap();
        let roots = roots_of(dir.path());
        assert!(roots.iter().any(|r| r.starts_with("file://")), "{roots:?}");
        assert!(roots.first().unwrap().starts_with("file://"), "the longest spelling goes first: {roots:?}");
        let real = dir.path().canonicalize().unwrap().to_string_lossy().replace(VERBATIM, "").replace('\\', "/");
        let text = format!("fetch file://{}{real}/notes.md", if cfg!(windows) { "/" } else { "" });
        assert_eq!(relativize(&text, &roots), "fetch notes.md");
        let native = dir.path().join("notes.md");
        assert_eq!(relativize(&native.to_string_lossy(), &roots), "notes.md");
        let resolved = dir.path().canonicalize().unwrap().join("notes.md");
        assert_eq!(relativize(&resolved.to_string_lossy(), &roots), "notes.md");
    }

    #[test]
    fn the_servers_home_outside_the_project_is_written_as_tilde() {
        let r = vec![
            "/home/svc/.cnsecurity/workspace/acme".to_string(),
            format!("{HOME_MARK}/home/svc"),
        ];
        assert_eq!(relativize("find /home/svc/.cnsecurity/workspace -name x", &r), "find ~/.cnsecurity/workspace -name x");
        assert_eq!(relativize("ls /home/svc/.cnsecurity/workspace/acme/a.md", &r), "ls a.md");
        assert_eq!(relativize("cd /home/svc && ls", &r), "cd ~ && ls");
        assert_eq!(relativize("/home/svcx/a", &r), "/home/svcx/a");
    }

    #[test]
    fn a_tiny_root_is_never_used() {
        // Only the home entry is left: "/" itself never becomes a project root.
        assert!(roots_of(Path::new("/")).iter().all(|r| r.starts_with(HOME_MARK)));
    }
}
