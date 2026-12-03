//! Which paths hold credentials, and which writes make something run later.
//!
//! Shared by the approval gate (`engine::risk`), the tree-walking tools (`Grep`,
//! `Glob`) and the shell reader (`engine::shell_risk`), so all of them see one
//! path the same way, whichever way it was spelled: `\` or `/`, any case, relative
//! to the run's folder, through `..`, `~`, `$HOME` or `$env:USERPROFILE`.
//!
//! Lexical on purpose: a write's target may not exist yet, and a path in WSL or a
//! container can't be looked at from here. [`is_credential_path`] also follows a
//! symlink when the target is on this computer, since a repo can ship one.

use std::path::Path;

/// A path as the gate compares it: lowercase, `/`-separated, `.` and `..` resolved.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct NormPath {
    /// `""` relative, `/`, `d:/`, or `//` for a network share.
    pub root: String,
    pub parts: Vec<String>,
    /// How many `..` climbed above the start of a RELATIVE path with no base.
    pub above: usize,
}

impl NormPath {
    pub fn is_absolute(&self) -> bool {
        !self.root.is_empty()
    }

    pub fn joined(&self) -> String {
        format!("{}{}", self.root, self.parts.join("/"))
    }

    /// `self` is `other` or something inside it. Never true across roots.
    pub fn is_within(&self, other: &NormPath) -> bool {
        self.root == other.root && self.parts.len() >= other.parts.len() && self.parts[..other.parts.len()] == other.parts[..]
    }

    /// A whole drive or `/`, with nothing below it.
    pub fn is_root(&self) -> bool {
        self.is_absolute() && (self.parts.is_empty() || (self.root == "//" && self.parts.len() <= 2))
    }
}

fn home_lower() -> Option<String> {
    Some(dirs::home_dir()?.to_string_lossy().to_lowercase().replace('\\', "/"))
}

/// Replace a leading home shortcut with the real folder: `~`, `$HOME`, `${HOME}`,
/// `$env:USERPROFILE`, `%USERPROFILE%`, `%HOMEDRIVE%%HOMEPATH%`. Takes a lowercase,
/// `/`-separated path. With no home folder known it stays recognisably absolute.
fn expand_home(s: &str) -> String {
    const SHORTCUTS: &[&str] = &[
        "%homedrive%%homepath%",
        "$env:homedrive$env:homepath",
        "${env:userprofile}",
        "$env:userprofile",
        "%userprofile%",
        "$env:homepath",
        "%homepath%",
        "$env:home",
        "${home}",
        "$home",
        "~",
    ];
    for sc in SHORTCUTS {
        if let Some(rest) = s.strip_prefix(sc) {
            if rest.is_empty() || rest.starts_with('/') {
                return format!("{}{rest}", home_lower().unwrap_or_else(|| "/~home".to_string()));
            }
        }
    }
    s.to_string()
}

/// A path as the gate compares it. See [`NormPath`].
pub(crate) fn normalize(raw: &str) -> NormPath {
    let lower = raw.trim().trim_matches(|c| c == '"' || c == '\'').to_lowercase().replace('\\', "/");
    let lower = lower.strip_prefix("//?/").or_else(|| lower.strip_prefix("//./")).map_or(lower.clone(), str::to_string);
    let s = expand_home(&lower);
    let b = s.as_bytes();
    let (mut root, rest): (String, &str) = if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        (format!("{}:/", b[0] as char), s[2..].trim_start_matches('/'))
    } else if s.starts_with("//") {
        ("//".to_string(), s.trim_start_matches('/'))
    } else if s.starts_with('/') {
        ("/".to_string(), s.trim_start_matches('/'))
    } else {
        (String::new(), s.as_str())
    };
    let mut parts: Vec<String> = Vec::new();
    let mut above = 0usize;
    for comp in rest.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() && root.is_empty() {
                    above += 1;
                }
            }
            c => {
                // Windows opens `.env.` and `.env::$data` as `.env`.
                let c = c.split(':').next().unwrap_or(c);
                let c = c.trim_end_matches(['.', ' ']);
                if !c.is_empty() {
                    parts.push(c.to_string());
                }
            }
        }
    }
    // WSL's and Git Bash's spelling of a Windows drive.
    if root == "/" {
        let letter = |p: &str| p.len() == 1 && p.as_bytes()[0].is_ascii_alphabetic();
        if parts.len() >= 2 && parts[0] == "mnt" && letter(&parts[1]) {
            root = format!("{}:/", parts[1]);
            parts.drain(..2);
        } else if cfg!(windows) && !parts.is_empty() && letter(&parts[0]) {
            root = format!("{}:/", parts[0]);
            parts.remove(0);
        }
    }
    NormPath { root, parts, above }
}

/// [`normalize`], with a relative path taken from `base`.
pub(crate) fn resolve(raw: &str, base: Option<&NormPath>) -> NormPath {
    let n = normalize(raw);
    match base {
        Some(b) if !n.is_absolute() => {
            let mut parts = b.parts.clone();
            let mut above = b.above;
            for _ in 0..n.above {
                if parts.pop().is_none() && b.root.is_empty() {
                    above += 1;
                }
            }
            parts.extend(n.parts);
            NormPath { root: b.root.clone(), parts, above }
        }
        _ => n,
    }
}

/// The run's folder as a base for [`resolve`], its inner path for an environment
/// (`wsl://Ubuntu/home/me/p` is `/home/me/p`).
pub(crate) fn base_of(dir: &Path) -> NormPath {
    normalize(&crate::environment::inner_path(dir).to_string_lossy())
}

/// `seq` appears, in order and adjacent, somewhere in `parts`.
fn has_seq(parts: &[String], seq: &[&str]) -> bool {
    parts.windows(seq.len()).any(|w| w.iter().zip(seq).all(|(a, b)| a == b))
}

/// A folder of the browser's own: saved passwords, cookies and session tokens.
fn is_browser_profile(parts: &[String]) -> bool {
    const VENDORS: &[&str] = &["chrome", "chromium", "edge", "brave", "vivaldi", "opera", "yandex", "thorium", "arc"];
    let vendor = |p: &str| VENDORS.iter().any(|v| p.contains(v));
    // A project may well have a folder called "User Data". Only one a browser (or
    // anything installed under AppData) keeps counts.
    let user_data = parts.iter().enumerate().any(|(i, p)| {
        p == "user data" && i > 0 && (vendor(&parts[i - 1]) || parts[..i].iter().any(|a| a == "appdata"))
    });
    user_data
        || has_seq(parts, &["firefox", "profiles"])
        || has_seq(parts, &[".mozilla", "firefox"])
        || parts.windows(2).any(|w| {
            w[0] == ".config" && ["google-chrome", "chromium", "microsoft-edge", "bravesoftware", "vivaldi"].contains(&w[1].as_str())
        })
        || parts.windows(3).any(|w| {
            w[0] == "library"
                && w[1] == "application support"
                && ["google", "microsoft edge", "bravesoftware", "firefox", "chromium", "vivaldi"].contains(&w[2].as_str())
        })
}

/// Does this path hold credentials? By component, so, `.environment`
/// and `src/.ssh-notes.md` don't count and `sub/dir/.ssh/id_rsa` does.
pub(crate) fn is_credential(parts: &[String]) -> bool {
    let last = parts.last().map(String::as_str).unwrap_or_default();
    if parts.iter().any(|p| matches!(p.as_str(), ".ssh" | ".aws" | ".azure" | ".gnupg" | ".kube")) {
        return true;
    }
    if matches!(last, ".npmrc" | ".pypirc" | ".netrc" | "_netrc" | ".git-credentials") {
        return true;
    }
    // The file only: a Python virtualenv is often a FOLDER called `.env`.
    if last == ".env" || (last.starts_with(".env.") && !matches!(last, ".env.example" | ".env.sample")) {
        return true;
    }
    has_seq(parts, &[".docker", "config.json"])
        || has_seq(parts, &[".config", "gh"])
        || has_seq(parts, &[".config", "gcloud"])
        || has_seq(parts, &[".cyberneurova", "users"])
        || is_app_secret(parts)
        || is_browser_profile(parts)
}

/// The app's own key files in its home folder (`~/.cnsecurity`): sealed model
/// keys and the key beside them, saved logins, the local app's key.
fn is_app_secret(parts: &[String]) -> bool {
    let home = crate::identity::identity().home_dir_name.to_ascii_lowercase();
    let Some(at) = parts.iter().position(|p| *p == home) else { return false };
    let inside = &parts[at + 1..];
    let last = inside.last().map(String::as_str).unwrap_or_default();
    !inside.is_empty()
        && (last.ends_with(".key")
            || last.ends_with(".sealed")
            || matches!(last, "model_keys.json" | "local.key")
            || inside.first().is_some_and(|f| f == "accounts"))
}

/// [`is_credential`] for a path as a tool was given it. Follows a symlink when the
/// target is on this computer: a repo can ship `docs/notes -> ~/.ssh/id_rsa`.
pub(crate) fn is_credential_path(raw: &str, workdir: Option<&Path>) -> bool {
    let base = workdir.map(base_of);
    if is_credential(&resolve(raw, base.as_ref()).parts) {
        return true;
    }
    if workdir.is_some_and(crate::environment::is_remote) || crate::environment::has_scheme(raw) {
        return false;
    }
    let p = Path::new(raw.trim());
    let full = match workdir {
        Some(w) if !p.is_absolute() => w.join(p),
        _ => p.to_path_buf(),
    };
    std::fs::canonicalize(full).is_ok_and(|real| is_credential(&normalize(&real.to_string_lossy()).parts))
}

/// What a tree walk (`Grep`, `Glob`) kept back. Below the root, credentials aren't
/// returned and the result says so; the model can then `FileRead` one, which asks.
/// A root that is itself a credential path has already been asked about, so a walk
/// of it leaves nothing out.
#[derive(Debug, Default)]
pub(crate) struct LeftOut {
    approved_root: bool,
    names: Vec<String>,
    more: usize,
}

const LEFT_OUT_SHOWN: usize = 20;

impl LeftOut {
    pub fn new(root: &Path) -> Self {
        Self { approved_root: is_credential(&normalize(&root.to_string_lossy()).parts), ..Default::default() }
    }

    pub fn is_credential_file(&self, path: &Path) -> bool {
        !self.approved_root && is_credential(&normalize(&path.to_string_lossy()).parts)
    }

    pub fn add(&mut self, path: &Path, root: &Path) {
        if self.names.len() < LEFT_OUT_SHOWN {
            self.names.push(path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/"));
        } else {
            self.more += 1;
        }
    }

    /// Note this file if it's a credential; true means leave it out.
    pub fn check_file(&mut self, path: &Path, root: &Path) -> bool {
        let hit = self.is_credential_file(path);
        if hit {
            self.add(path, root);
        }
        hit
    }

    /// As [`check_file`](Self::check_file), for a folder the walk would go into. A
    /// folder that's only inside one is reached through it, so the top one is named.
    pub fn check_dir(&mut self, path: &Path, root: &Path) -> bool {
        self.check_file(path, root)
    }

    pub fn absorb(&mut self, other: LeftOut) {
        for n in other.names {
            if self.names.len() < LEFT_OUT_SHOWN {
                self.names.push(n);
            } else {
                self.more += 1;
            }
        }
        self.more += other.more;
    }

    /// Say so in a tool's result, only if something was left out.
    pub fn report(&self, data: &mut serde_json::Value) {
        if self.names.is_empty() {
            return;
        }
        data["left_out"] = serde_json::json!(self.names);
        if self.more > 0 {
            data["left_out_more"] = serde_json::json!(self.more);
        }
        data["left_out_note"] = serde_json::json!(
            "These look like credentials, so they were left out of the results. If the task really needs one, read it with FileRead, which asks the user first."
        );
    }
}

/// One of this app's own settings files: the consent prefs, the preferences, the
/// connector list. A project's own `preferences.json` or `.vscode/mcp.json` isn't.
pub(crate) fn is_app_settings(parts: &[String]) -> bool {
    let Some((last, before)) = parts.split_last() else { return false };
    match last.as_str() {
        "account-prefs.json" | "remote-consent.json" => true,
        "preferences.json" | "mcp.json" if before.last().is_some_and(|d| d == "cyberneurova") => true,
        "mcp.json" => before.iter().any(|d| d == ".cyberneurova"),
        _ => false,
    }
}

/// A system file, a credential, or something that runs later without the user
/// doing anything they'd connect to this agent (a shell rc file, an autostart
/// entry, a git hook). Writing one always asks.
pub(crate) fn is_critical(p: &NormPath) -> bool {
    let parts = &p.parts;
    if is_app_settings(parts) {
        return true;
    }
    // System locations, from the ROOT only: `src/library/util.js` and
    // `node_modules/.bin/vite` are ordinary project files, and a dialog on them
    // teaches people to dismiss it.
    let first = parts.first().map(String::as_str).unwrap_or_default();
    let unix_system = p.root == "/" && matches!(first, "etc" | "usr" | "bin" | "sbin" | "boot" | "system" | "library");
    let windows_system = p.root.ends_with(":/") && matches!(first, "windows" | "program files" | "program files (x86)");
    if (unix_system && parts.len() > 1) || windows_system {
        return true;
    }
    let last = parts.last().map(String::as_str).unwrap_or_default();
    // Credentials.
    parts.iter().any(|c| c == ".ssh")
        || last.starts_with("id_rsa")
        || last.starts_with("id_ed25519")
        || matches!(last, "known_hosts" | "authorized_keys" | ".netrc" | "_netrc" | ".git-credentials")
        || has_seq(parts, &[".aws", "credentials"])
        || has_seq(parts, &[".aws", "config"])
        || has_seq(parts, &[".config", "gcloud"])
        || has_seq(parts, &[".kube", "config"])
        // Runs later.
        || matches!(last, ".bashrc" | ".bash_profile" | ".bash_login" | ".zshrc" | ".zshenv" | ".zprofile" | ".profile" | ".gitconfig")
        || has_seq(parts, &["start menu", "programs", "startup"])
        || has_seq(parts, &[".config", "autostart"])
        || has_seq(parts, &[".config", "systemd"])
        || parts.iter().any(|c| c == "launchagents" || c == "launchdaemons")
        || has_seq(parts, &[".git", "hooks"])
        || has_seq(parts, &[".git", "config"])
        || ((last == "profile.ps1" || last.ends_with("_profile.ps1"))
            && parts.iter().any(|c| c == "powershell" || c == "windowspowershell"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(p: &str) -> Vec<String> {
        normalize(p).parts
    }

    #[test]
    fn any_spelling_of_a_path_compares_the_same() {
        assert_eq!(normalize(r"C:\Users\Me\.SSH\id_rsa").joined(), "c:/users/me/.ssh/id_rsa");
        assert_eq!(normalize(r"d:\x\..\y\.\z").joined(), "d:/y/z");
        assert_eq!(normalize("/mnt/d/work").joined(), "d:/work");
        assert_eq!(normalize(r"\\?\C:\a").joined(), "c:/a");
        assert!(normalize("D:").is_root() && normalize(r"D:\").is_root() && normalize("/").is_root());
        // Windows drops trailing dots and alternate-stream suffixes when it opens a file.
        assert_eq!(parts(".env."), [".env"]);
        assert_eq!(parts(".env::$DATA"), [".env"]);
        let base = normalize("/work/proj");
        assert_eq!(resolve("../.ssh/id_rsa", Some(&base)).joined(), "/work/.ssh/id_rsa");
        assert_eq!(resolve("../../..", Some(&base)).joined(), "/");
        assert_eq!(normalize("../x").above, 1, "no base: remembers it climbed out");
    }

    #[test]
    fn the_apps_own_key_files_are_credentials() {
        let home = crate::identity::identity().home_dir_name;
        for f in ["model_keys.key", "model_keys.json", "local.key", "signin-sessions.sealed", "accounts/x.json"] {
            assert!(is_credential(&parts(&format!("/home/me/{home}/{f}"))), "{f}");
        }
        assert!(!is_credential(&parts(&format!("/home/me/{home}/workspace/shop/notes.md"))));
        assert!(!is_credential(&parts(&format!("/home/me/{home}/skills/web.md"))));
    }

    #[test]
    fn credentials_are_matched_by_component() {
        for p in [
            "/home/u/.ssh/id_rsa",
            ".ssh",
            ".env",
            ".env.local",
            "apps/web/.env.production",
            ".aws/credentials",
            r"C:\Users\u\.azure\accessTokens.json",
            "/home/u/.gnupg/secring.gpg",
            ".kube/config",
            ".docker/config.json",
            ".config/gh/hosts.yml",
            ".npmrc",
            ".pypirc",
            ".netrc",
            ".git-credentials",
            "/home/u/.cyberneurova/users/abc/mcp.json",
            r"C:\Users\u\.cyberneurova\users\abc\transcripts\a.json",
            r"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data",
            r"C:\Users\u\AppData\Local\Microsoft\Edge\User Data\Default",
            r"C:\Users\u\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\logins.json",
            "/home/u/.config/google-chrome/Default/Cookies",
            "/Users/u/Library/Application Support/Google/Chrome/Default/Cookies",
        ] {
            assert!(is_credential(&parts(p)), "missed {p}");
        }
        for p in [
            ".env.example",
            ".env.sample",
            ".environment",
            ".envrc",
            "env.ts",
            ".env/bin/python",
            "docs/aws.md",
            "src/aws/config.ts",
            "src/.ssh-notes.md",
            ".docker/compose.yml",
            ".config/nvim/init.lua",
            ".cyberneurova/browsers/a.json",
            "User Data/report.csv",
            "tests/fixtures/profiles/a.json",
            "docker/config.json",
        ] {
            assert!(!is_credential(&parts(p)), "false alarm on {p}");
        }
    }

    #[test]
    fn a_relative_path_is_taken_from_the_runs_folder() {
        let home = Path::new("/home/u");
        assert!(is_credential_path("id_rsa", Some(Path::new("/home/u/.ssh"))));
        assert!(is_credential_path(".ssh/id_rsa", Some(home)));
        assert!(is_credential_path("../.ssh/id_rsa", Some(Path::new("/home/u/proj"))));
        assert!(!is_credential_path("src/main.rs", Some(Path::new("/home/u/proj"))));
        assert!(is_credential_path(".env", Some(Path::new("wsl://Ubuntu/home/u/proj"))));
    }

    /// A repo can ship a symlink pointing at the user's keys.
    #[cfg(unix)]
    #[test]
    fn a_symlink_into_a_credential_folder_counts() {
        let tmp = tempfile::tempdir().unwrap();
        let keys = tmp.path().join(".ssh");
        std::fs::create_dir(&keys).unwrap();
        std::fs::write(keys.join("id_rsa"), "secret").unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir(&proj).unwrap();
        std::os::unix::fs::symlink(keys.join("id_rsa"), proj.join("notes")).unwrap();
        assert!(is_credential_path("notes", Some(&proj)));
    }

    #[test]
    fn critical_paths_are_found_whether_relative_or_not() {
        for p in [
            ".git/hooks/pre-commit",
            "myrepo/.git/hooks/pre-commit",
            ".git/config",
            ".gitconfig",
            ".zshenv",
            "~/.aws/config",
            "~/.bashrc",
            r"C:\Users\u\Documents\PowerShell\Microsoft.PowerShell_profile.ps1",
            r"C:\Users\u\Documents\WindowsPowerShell\profile.ps1",
            "/home/u/.config/powershell/Microsoft.PowerShell_profile.ps1",
            r"D:\Windows\System32\x.dll",
            "/etc/hosts",
        ] {
            assert!(is_critical(&normalize(p)), "missed {p}");
        }
        for p in ["src/library/util.js", "node_modules/.bin/vite", "docs/etc/notes.md", ".gitignore", "git/hooks/a", "scripts/profile.ps1"] {
            assert!(!is_critical(&normalize(p)), "false alarm on {p}");
        }
    }
}
