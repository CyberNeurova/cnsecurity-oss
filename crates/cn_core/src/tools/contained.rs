//! Where a typed tool's external program runs.
//!
//! `ShellExec` already routes through the run's sandbox container. Typed tools
//! that start a program of their own (a decompiler, a disassembler, an APK
//! reader) used to start it in this process's environment even when the run had
//! a container: on a server that meant parsing an uploaded binary outside the
//! sandbox, with whatever the server had installed. [`place`] gives such a tool
//! the run's container, with the host↔container path mapping it needs, and
//! refuses (rather than falling back here) when the container can't say what it
//! mounts.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::sandbox::docker::{active_container, ContainerOutput, ContainerShell};

/// The run's container and the folder it shares with this process.
pub(crate) struct Contained {
    shell: Arc<dyn ContainerShell>,
    host_root: PathBuf,
    inner_root: String,
}

pub(crate) enum Place {
    /// No container for this run: start the program here, as before.
    Here,
    Container(Contained),
}

/// Where this run's typed tools start their programs.
pub(crate) fn place() -> Result<Place, String> {
    let Some(shell) = active_container() else { return Ok(Place::Here) };
    let Some((host_root, inner_root)) = shell.mount() else {
        return Err(format!(
            "this run's sandbox ({}) didn't say which folder it shares, so the program can't run there, and it won't run outside it",
            shell.label()
        ));
    };
    let host_root = host_root.canonicalize().unwrap_or(host_root);
    Ok(Place::Container(Contained { shell, host_root, inner_root }))
}

/// `cmd` with each mention of the shared folder's host path written as the
/// container sees it. The prompt names the working folder by its host path,
/// while a command runs inside the container: `ls /Users/me/…/project` failed
/// there, `ls /workspace/project` works. Only whole path prefixes are
/// replaced (`/a/ws` in `/a/ws2` is left alone).
pub(crate) fn to_container_paths(cmd: &str, shell: &dyn ContainerShell) -> String {
    let Some((host, inner)) = shell.mount() else { return cmd.to_string() };
    let inner = inner.trim_end_matches('/');
    let clean = |p: &str| p.trim_start_matches(r"\\?\").trim_end_matches(['/', '\\']).to_string();
    let mut forms = vec![clean(&host.to_string_lossy())];
    if let Ok(real) = host.canonicalize() {
        let real = clean(&real.to_string_lossy());
        if !forms.contains(&real) {
            forms.push(real);
        }
    }
    // A Windows folder is also written with `/`, or with each `\` doubled.
    for f in forms.clone().into_iter().filter(|f| f.contains('\\')) {
        forms.extend([f.replace('\\', "/"), f.replace('\\', r"\\")]);
    }
    forms.retain(|f| f.len() > 1);
    forms.sort_by_key(|f| std::cmp::Reverse(f.len()));
    let mut out = cmd.to_string();
    for form in forms {
        out = replace_prefix_paths(&out, &form, inner);
    }
    out
}

fn replace_prefix_paths(text: &str, from: &str, to: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(from) {
        let after = &rest[i + from.len()..];
        let whole = after.chars().next().is_none_or(|c| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.')));
        out.push_str(&rest[..i]);
        out.push_str(if whole { to } else { from });
        rest = after;
        // The rest of a Windows path: the container's shell would drop its `\`.
        if whole && from.contains(':') {
            let end = rest.find(|c: char| c.is_whitespace() || "'\"`;&|<>()$*?:,".contains(c)).unwrap_or(rest.len());
            out.push_str(&rest[..end].replace(r"\\", "/").replace('\\', "/"));
            rest = &rest[end..];
        }
    }
    out.push_str(rest);
    out
}

/// A path inside the container (`/workspace/project/x`) as it is on this
/// machine, for the file tools, which run here. `None` when no container is
/// active or the path isn't in its shared folder.
pub(crate) fn host_path(path: &str) -> Option<PathBuf> {
    let shell = active_container()?;
    let (host, inner) = shell.mount()?;
    let inner = inner.trim_end_matches('/');
    let rest = path.trim().strip_prefix(inner)?;
    if !(rest.is_empty() || rest.starts_with('/')) {
        return None;
    }
    let rest = rest.trim_start_matches('/');
    if rest.split('/').any(|part| part == "..") {
        return None;
    }
    Some(if rest.is_empty() { host } else { host.join(rest) })
}

/// A path the agent gave, resolved against the run's working folder.
pub(crate) fn resolve(path: &str) -> PathBuf {
    let p = PathBuf::from(path.trim());
    if p.is_absolute() { p } else { crate::tool_cwd::effective().join(p) }
}

/// Quote one word for a POSIX shell.
pub(crate) fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

impl Contained {
    /// `host` as the container sees it. Refused when it lies outside the shared
    /// folder (a link pointing out counts as outside).
    pub(crate) fn inner_path(&self, host: &Path) -> Result<String, String> {
        let real = real_path(host).ok_or_else(|| outside(host))?;
        let rel = real.strip_prefix(&self.host_root).map_err(|_| outside(host))?;
        let mut inner = self.inner_root.trim_end_matches('/').to_string();
        for part in rel.components() {
            match part {
                Component::Normal(p) => {
                    inner.push('/');
                    inner.push_str(&p.to_string_lossy());
                }
                Component::CurDir => {}
                _ => return Err(outside(host)),
            }
        }
        if inner.is_empty() { inner.push('/'); }
        Ok(inner)
    }

    /// Run `script` (POSIX shell) in the container.
    pub(crate) async fn sh(&self, script: &str, timeout: Duration) -> Result<ContainerOutput, String> {
        self.shell.exec_in_container(script, timeout).await.map_err(|e| format!("the sandbox couldn't run it: {e}"))
    }

    /// Run one program with these arguments in the container.
    pub(crate) async fn run(&self, argv: &[&str], timeout: Duration) -> Result<ContainerOutput, String> {
        let line: Vec<String> = argv.iter().map(|a| quote(a)).collect();
        self.sh(&line.join(" "), timeout).await
    }

    pub(crate) fn label(&self) -> String {
        self.shell.label()
    }
}

/// A shell snippet that writes `content` to `inner_path` inside the container.
/// `content` must not contain the end marker (checked by the tools' tests).
pub(crate) fn write_file_snippet(inner_path: &str, content: &str) -> String {
    debug_assert!(!content.contains(END_MARK));
    format!("cat > {} <<'{END_MARK}'\n{content}\n{END_MARK}\n", quote(inner_path))
}
pub(crate) const END_MARK: &str = "CN_CONTAINED_EOF";

/// The exit status a POSIX shell gives a command it couldn't find.
pub(crate) const NOT_FOUND: i32 = 127;

fn outside(p: &Path) -> String {
    format!(
        "{} is outside the folder this run's sandbox shares, so the program there can't open it. Copy it into the project folder first.",
        p.display()
    )
}

/// The real location of `p`: links resolved. A path that doesn't exist yet is
/// its nearest existing parent's real path plus the rest, and the rest may not
/// climb with `..`.
fn real_path(p: &Path) -> Option<PathBuf> {
    if let Ok(real) = p.canonicalize() {
        return Some(real);
    }
    let mut rest = Vec::new();
    let mut cur = p;
    loop {
        let name = cur.file_name()?;
        rest.push(name.to_os_string());
        cur = cur.parent()?;
        if let Ok(real) = cur.canonicalize() {
            let mut out = real;
            for part in rest.iter().rev() {
                if part == ".." || part == "." {
                    return None;
                }
                out.push(part);
            }
            return Some(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::docker::with_container;
    use std::sync::Mutex;

    /// A container that records what it was asked to run and mounts `root`.
    pub(crate) struct FakeBox {
        pub root: Option<PathBuf>,
        pub ran: Mutex<Vec<String>>,
        pub reply: ContainerOutput,
    }

    #[async_trait::async_trait]
    impl ContainerShell for FakeBox {
        async fn exec_in_container(&self, cmd: &str, _t: Duration) -> anyhow::Result<ContainerOutput> {
            self.ran.lock().unwrap().push(cmd.to_string());
            Ok(self.reply.clone())
        }
        fn label(&self) -> String {
            "fake".into()
        }
        fn mount(&self) -> Option<(PathBuf, String)> {
            self.root.clone().map(|r| (r, "/workspace".to_string()))
        }
    }

    fn ok_reply(stdout: &str) -> ContainerOutput {
        ContainerOutput { stdout: stdout.into(), stderr: String::new(), exit_code: Some(0), timed_out: false }
    }

    /// The prompt names the working folder by its host path; commands run in
    /// the container, where it is `/workspace` (a live run failed on this).
    #[test]
    fn host_paths_in_a_command_become_container_paths() {
        let fake = FakeBox { root: Some(PathBuf::from("/Users/me/ws")), ran: Mutex::new(vec![]), reply: ok_reply("") };
        let c = |cmd: &str| to_container_paths(cmd, &fake);
        assert_eq!(c("ls -la /Users/me/ws/proj"), "ls -la /workspace/proj");
        assert_eq!(c("cd '/Users/me/ws' && find /Users/me/ws -name x"), "cd '/workspace' && find /workspace -name x");
        assert_eq!(c("cat /Users/me/ws2/a /Users/me/ws.bak"), "cat /Users/me/ws2/a /Users/me/ws.bak", "only whole prefixes");
        assert_eq!(c("echo résumé > /Users/me/ws/é.txt"), "echo résumé > /workspace/é.txt");
        let none = FakeBox { root: None, ran: Mutex::new(vec![]), reply: ok_reply("") };
        assert_eq!(to_container_paths("ls /Users/me/ws", &none), "ls /Users/me/ws");
    }

    /// A local model on Windows: a path under the folder became
    /// `/workspaceagent-outputapp.py`.
    #[test]
    fn windows_paths_in_a_command_become_container_paths() {
        let fake = FakeBox { root: Some(PathBuf::from(r"C:\Users\me\ws")), ran: Mutex::new(vec![]), reply: ok_reply("") };
        let c = |cmd: &str| to_container_paths(cmd, &fake);
        assert_eq!(c(r"python3 C:\Users\me\ws\out\app.py"), "python3 /workspace/out/app.py");
        assert_eq!(c(r#"cat "C:\Users\me\ws\out\a.py" 'C:/Users/me/ws/b.py' | grep '\d'"#), r#"cat "/workspace/out/a.py" '/workspace/b.py' | grep '\d'"#);
        assert_eq!(c(r"cat C:\\Users\\me\\ws\\out\\a.py"), "cat /workspace/out/a.py");
        assert_eq!(c(r"cat C:\Users\me\ws2\a"), r"cat C:\Users\me\ws2\a");
    }

    /// On Windows the agent was told PowerShell while its commands ran in Linux.
    #[tokio::test]
    async fn the_prompt_names_the_sandboxs_shell() {
        let fake = std::sync::Arc::new(FakeBox { root: Some(PathBuf::from(r"C:\Users\me\ws")), ran: Mutex::new(vec![]), reply: ok_reply("") });
        let note = with_container(fake, async { crate::tools::shell_note() }).await;
        assert!(note.contains("Linux sandbox") && note.contains("/workspace/"));
        assert_eq!(crate::tools::shell_note(), crate::tools::SHELL_NOTE);
    }

    /// The reverse, for the file tools that run on this machine.
    #[tokio::test]
    async fn container_paths_resolve_to_host_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let fake: Arc<dyn ContainerShell> = Arc::new(FakeBox { root: Some(root.clone()), ran: Mutex::new(vec![]), reply: ok_reply("") });
        with_container(fake, async move {
            assert_eq!(host_path("/workspace/proj/shot.png"), Some(root.join("proj/shot.png")));
            assert_eq!(host_path("/workspace"), Some(root.clone()));
            assert_eq!(host_path("/workspace/../etc/passwd"), None);
            assert_eq!(host_path("/workspaces/x"), None);
            assert_eq!(host_path("relative/x"), None);
            assert_eq!(crate::tool_cwd::resolve("/workspace/proj/a.txt"), root.join("proj/a.txt"));
        })
        .await;
        assert_eq!(host_path("/workspace/x"), None, "no container, no mapping");
    }

    #[tokio::test]
    async fn without_a_container_programs_run_here() {
        assert!(matches!(place(), Ok(Place::Here)));
    }

    #[tokio::test]
    async fn a_container_that_wont_say_what_it_mounts_is_refused_not_bypassed() {
        let fake = Arc::new(FakeBox { root: None, ran: Mutex::new(vec![]), reply: ok_reply("") });
        let r = with_container(fake, async { place().map(|_| ()) }).await;
        assert!(r.unwrap_err().contains("won't run outside it"));
    }

    #[tokio::test]
    async fn paths_map_into_the_shared_folder_and_nowhere_else() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::write(root.join("bin/app.so"), b"x").unwrap();
        let outside_dir = tempfile::tempdir().unwrap();
        std::fs::write(outside_dir.path().join("secret"), b"x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside_dir.path().join("secret"), root.join("link")).unwrap();

        let fake = Arc::new(FakeBox { root: Some(root.clone()), ran: Mutex::new(vec![]), reply: ok_reply("") });
        let root2 = root.clone();
        let outside_path = outside_dir.path().join("secret");
        with_container(fake.clone(), async move {
            let Ok(Place::Container(c)) = place() else { panic!("expected the container") };
            assert_eq!(c.inner_path(&root2.join("bin/app.so")).unwrap(), "/workspace/bin/app.so");
            assert_eq!(c.inner_path(&root2.join("out/new/dir")).unwrap(), "/workspace/out/new/dir", "a folder still to be made");
            assert!(c.inner_path(&outside_path).is_err());
            assert!(c.inner_path(&root2.join("../escape")).is_err());
            #[cfg(unix)]
            assert!(c.inner_path(&root2.join("link")).is_err(), "a link out of the folder is outside");
            c.run(&["rizin", "-c", "a'b", "/workspace/x"], Duration::from_secs(5)).await.unwrap();
        })
        .await;
        assert_eq!(fake.ran.lock().unwrap()[0], r"'rizin' '-c' 'a'\''b' '/workspace/x'");
    }
}
