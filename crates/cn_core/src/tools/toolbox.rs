//! External-tool registry + availability detection — the **Plugin Center**
//! backend.
//!
//! Many capabilities (reverse engineering, network recon, Android, APK work)
//! shell out to an external program that may or may not be installed. This
//! module is the single source of truth for: which external program each
//! capability needs, how to PROBE for it, how to INSTALL it per-OS, and where
//! the docs are.
//!
//! It powers three things, all backend-first (no UI required):
//!   1. **Capability awareness** — the engine injects "what's installed on this
//!      machine" into the system prompt so the model doesn't claim it can't do
//!      something when the real issue is a missing tool it could install.
//!   2. **Auto-install** — the `EnsureTool` tool resolves a missing program and
//!      (under permission) installs it, so "scan my network" works even when
//!      `nmap` isn't present yet.
//!   3. **Plugin Center UI** — reads `availability()` to show installed/missing
//!      tools with one-click install + docs links.

use std::path::PathBuf;

/// One optional external program a capability depends on.
#[derive(Debug, Clone)]
pub struct ExternalTool {
    /// Stable key (e.g. `"ghidra"`).
    pub key: &'static str,
    /// One-line human purpose.
    pub purpose: &'static str,
    /// Executable name(s) to probe on PATH (first found wins).
    pub exes: &'static [&'static str],
    /// Install command on Windows / macOS / Linux. Empty / "(manual…)" when
    /// there's no clean package (e.g. commercial IDA) — then `docs` is the path.
    pub install_win: &'static str,
    pub install_mac: &'static str,
    pub install_linux: &'static str,
    /// Install/troubleshooting docs URL.
    pub docs: &'static str,
}

/// The known external-tool catalog. Primary RE backend is **headless Ghidra**;
/// rizin is the fallback; IDA is optional for Windows binaries.
pub fn known_tools() -> &'static [ExternalTool] {
    &[
        ExternalTool { key: "ghidra", purpose: "reverse engineer / decompile binaries (headless, PRIMARY)", exes: &["analyzeHeadless", "ghidraRun", "ghidra"], install_win: "scoop install ghidra", install_mac: "brew install --cask ghidra", install_linux: "sudo snap install ghidra", docs: "https://ghidra-sre.org/InstallationGuide.html" },
        ExternalTool { key: "rizin", purpose: "binary RE FALLBACK (decompile / strings / xrefs)", exes: &["rizin", "rz"], install_win: "scoop install rizin", install_mac: "brew install rizin", install_linux: "sudo apt-get install -y rizin", docs: "https://rizin.re/install/" },
        ExternalTool { key: "ida", purpose: "Windows-binary RE (optional, commercial)", exes: &["ida64", "ida", "idat64", "idat"], install_win: "(manual: install IDA from Hex-Rays, then add to PATH)", install_mac: "(manual)", install_linux: "(manual)", docs: "https://hex-rays.com/ida-pro/" },
        ExternalTool { key: "nmap", purpose: "network scanning / recon", exes: &["nmap"], install_win: "scoop install nmap", install_mac: "brew install nmap", install_linux: "sudo apt-get install -y nmap", docs: "https://nmap.org/book/install.html" },
        ExternalTool { key: "adb", purpose: "Android device shell + file access", exes: &["adb"], install_win: "scoop install adb", install_mac: "brew install --cask android-platform-tools", install_linux: "sudo apt-get install -y adb", docs: "https://developer.android.com/tools/adb" },
        ExternalTool { key: "scrcpy", purpose: "Android screen mirror", exes: &["scrcpy"], install_win: "scoop install scrcpy", install_mac: "brew install scrcpy", install_linux: "sudo apt-get install -y scrcpy", docs: "https://github.com/Genymobile/scrcpy" },
        ExternalTool { key: "apktool", purpose: "APK decode / rebuild", exes: &["apktool"], install_win: "scoop install apktool", install_mac: "brew install apktool", install_linux: "sudo apt-get install -y apktool", docs: "https://apktool.org/" },
        ExternalTool { key: "python", purpose: "polyglot scripting + code map", exes: &["python3", "python"], install_win: "scoop install python", install_mac: "brew install python", install_linux: "sudo apt-get install -y python3", docs: "https://www.python.org/downloads/" },
        ExternalTool { key: "java", purpose: "JVM (Ghidra + Java tooling)", exes: &["java"], install_win: "scoop install openjdk", install_mac: "brew install openjdk", install_linux: "sudo apt-get install -y default-jdk", docs: "https://adoptium.net/" },
        ExternalTool { key: "frida", purpose: "dynamic instrumentation / runtime tracing (Monitor)", exes: &["frida", "frida-trace"], install_win: "pip install frida-tools", install_mac: "pip install frida-tools", install_linux: "pip install frida-tools", docs: "https://frida.re/docs/installation/" },
    ]
}

/// Find an executable on PATH (handles Windows PATHEXT extensions). `None` if
/// not installed. Cheap directory-listing probe — no process spawn.
pub fn which(exe: &str) -> Option<PathBuf> {
    // The login shell's PATH when it's known: an app started from the desktop often
    // has a much shorter one (no homebrew, nvm, cargo).
    let path = crate::paths::login_path()
        .map(std::ffi::OsString::from)
        .or_else(|| std::env::var_os("PATH"))?;
    for dir in std::env::split_paths(&path) {
        let bare = dir.join(exe);
        if bare.is_file() {
            return Some(bare);
        }
        if cfg!(windows) {
            let exts = std::env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.BAT;.CMD".into());
            for ext in exts.split(';') {
                let ext = ext.trim().trim_start_matches('.');
                if ext.is_empty() {
                    continue;
                }
                let cand = dir.join(format!("{exe}.{ext}"));
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

/// Where a program was found on this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// Downloaded through the Tools Center, or shipped with this app.
    WithTheApp,
    /// On PATH: the bare name works in a command.
    OnPath,
    /// An installed app that isn't on PATH: a command needs the full path.
    InstalledApp,
}

impl Place {
    pub fn describe(&self) -> &'static str {
        match self {
            Place::WithTheApp => "comes with this app; use the full path",
            Place::OnPath => "on PATH; run it by name",
            Place::InstalledApp => "an installed app, not on PATH; use the full path",
        }
    }
}

/// Find a program wherever programs live here: with the app, on PATH, or installed as
/// an app in the OS's usual places. A cheap look at the disk; nothing is run.
pub fn locate(exe: &str) -> Option<(PathBuf, Place)> {
    if let Some(p) = crate::plugins::ToolRegistry::load().resolve_binary(exe) {
        return Some((p, Place::WithTheApp));
    }
    let bundled = super::resolve_bundled_binary(exe);
    if bundled.is_absolute() && bundled.is_file() {
        return Some((bundled, Place::WithTheApp));
    }
    if let Some(p) = which(exe) {
        return Some((p, Place::OnPath));
    }
    installed_apps().get(&exe.to_lowercase()).map(|p| (p.clone(), Place::InstalledApp))
}

/// Executables in the OS's usual install places, by lowercase name. Built once per
/// process and again after an install: it lists a few hundred folders.
fn installed_apps() -> std::collections::HashMap<String, PathBuf> {
    if let Some(hit) = app_index_cell().read().ok().and_then(|g| g.clone()) {
        return hit;
    }
    let mut index = std::collections::HashMap::new();
    for dir in app_dirs() {
        index_folder(&dir, &mut index);
    }
    if let Ok(mut g) = app_index_cell().write() {
        *g = Some(index.clone());
    }
    index
}

fn app_index_cell() -> &'static std::sync::RwLock<Option<std::collections::HashMap<String, PathBuf>>> {
    static CELL: std::sync::OnceLock<std::sync::RwLock<Option<std::collections::HashMap<String, PathBuf>>>> =
        std::sync::OnceLock::new();
    CELL.get_or_init(|| std::sync::RwLock::new(None))
}

fn index_folder(dir: &std::path::Path, index: &mut std::collections::HashMap<String, PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = program_name(&path) {
            index.entry(name).or_insert(path);
        }
    }
}

/// The name a program is run by, `None` for a file that isn't a program. On Windows
/// that's its extension; elsewhere every file in these folders counts.
fn program_name(path: &std::path::Path) -> Option<String> {
    if cfg!(windows) {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        if !matches!(ext.as_str(), "exe" | "cmd" | "bat") {
            return None;
        }
        return Some(path.file_stem()?.to_str()?.to_lowercase());
    }
    Some(path.file_name()?.to_str()?.to_lowercase())
}

/// The folders programs get installed to on this OS, including one level into each
/// app's own folder (`Program Files/Nmap`, `/opt/foo/bin`, `Foo.app/Contents/MacOS`).
fn app_dirs() -> Vec<PathBuf> {
    let env = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let home = dirs::home_dir();
    let in_home = |rel: &str| home.as_ref().map(|h| h.join(rel));
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut with_children = |root: Option<PathBuf>, inner: &[&str]| {
        let Some(root) = root else { return };
        let Ok(entries) = std::fs::read_dir(&root) else { return };
        for entry in entries.flatten() {
            let app = entry.path();
            if app.is_dir() {
                dirs.push(app.clone());
                dirs.extend(inner.iter().map(|i| app.join(i)));
            }
        }
    };
    if cfg!(windows) {
        for root in [env("ProgramFiles"), env("ProgramFiles(x86)"), env("ProgramW6432"), env("LOCALAPPDATA").map(|d| d.join("Programs"))] {
            with_children(root, &["bin"]);
        }
    } else if cfg!(target_os = "macos") {
        for root in [Some(PathBuf::from("/Applications")), in_home("Applications")] {
            with_children(root, &["Contents/MacOS"]);
        }
    } else {
        with_children(Some(PathBuf::from("/opt")), &["bin"]);
    }
    let direct: Vec<Option<PathBuf>> = if cfg!(windows) {
        vec![
            env("LOCALAPPDATA").map(|d| d.join("Microsoft").join("WinGet").join("Links")),
            in_home("scoop/shims"),
            env("ChocolateyInstall").map(|d| d.join("bin")),
            in_home(".cargo/bin"),
        ]
    } else {
        ["/usr/local/bin", "/usr/local/sbin", "/usr/sbin", "/sbin", "/opt/homebrew/bin", "/snap/bin", "/var/lib/flatpak/exports/bin"]
            .iter()
            .map(|d| Some(PathBuf::from(d)))
            .chain([in_home(".local/bin"), in_home(".cargo/bin"), in_home("go/bin")])
            .collect()
    };
    dirs.extend(direct.into_iter().flatten());
    dirs
}

/// A program name it's safe to look up.
pub fn valid_program_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

/// The same program inside the WSL distros on this machine, as `(label, path)`. Starts
/// the distro if it's stopped, so it runs only when a program wasn't found here.
pub async fn locate_in_environments(exe: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    // WSL only: looking on an SSH host would connect to it unasked.
    for detected in crate::environment::detect_wsl().await {
        let env = crate::environment::Environment::Wsl { distro: detected };
        if let Some(path) = env.find_program(exe).await {
            found.push((env.label(), path));
        }
    }
    found
}

/// For a model that called a program's name as if it were a tool. `None` when the name
/// isn't a program here; the caller then gives its usual answer.
pub fn called_as_a_tool(name: &str) -> Option<String> {
    if !valid_program_name(name) {
        return None;
    }
    let lower = name.to_lowercase();
    let known = find(&lower).map(|t| t.exes).unwrap_or(&[]);
    let hit = std::iter::once(lower.as_str()).chain(known.iter().copied()).find_map(locate);
    match hit {
        Some((path, Place::OnPath)) => Some(format!(
            "`{name}` is a program on this computer ({}), not one of your tools. Run it with ShellExec.",
            path.display()
        )),
        Some((path, _)) => Some(format!(
            "`{name}` is a program on this computer, not one of your tools. Run it with ShellExec using its full path: {}",
            path.display()
        )),
        None if !known.is_empty() => Some(format!(
            "`{name}` is a program, not one of your tools, and it isn't on this computer's PATH. Call EnsureTool with {{\"tool\": \"{lower}\"}}: it looks everywhere first."
        )),
        None => None,
    }
}

/// Resolve a tool to the first of its candidate executables, wherever it is.
pub fn resolve_tool(t: &ExternalTool) -> Option<PathBuf> {
    t.exes.iter().find_map(|e| locate(e)).map(|(p, _)| p)
}

/// Locate Ghidra's `analyzeHeadless` launcher — it's usually NOT on PATH (it
/// lives in `<ghidra>/support/`). Checks, in order: `CYBERNEUROVA_GHIDRA_HOME`,
/// `GHIDRA_HOME`, PATH, then common install roots (incl. a `ghidra_*_PUBLIC`
/// glob). Returns the launcher path (`.bat` on Windows) so the RE tool can run
/// it. `None` ⇒ Ghidra isn't installed (caller falls back to rizin / EnsureTool).
pub fn ghidra_headless() -> Option<PathBuf> {
    let launcher = if cfg!(windows) { "analyzeHeadless.bat" } else { "analyzeHeadless" };
    // 1. Explicit env (the Plugin Center / user sets one of these to the install).
    for var in ["CYBERNEUROVA_GHIDRA_HOME", "GHIDRA_HOME", "GHIDRA_INSTALL_DIR"] {
        if let Some(home) = std::env::var_os(var) {
            let cand = PathBuf::from(home).join("support").join(launcher);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    // 2. On PATH (some installs symlink it).
    if let Some(p) = which("analyzeHeadless") {
        return Some(p);
    }
    // 3. Common install roots — scan each for `<root>/support/<launcher>` and a
    //    one-level `ghidra*_PUBLIC` subdir (the standard release layout).
    let mut roots: Vec<PathBuf> = Vec::new();
    for base in [
        std::env::var_os("ProgramFiles").map(PathBuf::from),
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
        std::env::var_os("USERPROFILE").map(PathBuf::from),
        Some(PathBuf::from("/opt")),
        Some(PathBuf::from("/usr/local")),
    ]
    .into_iter()
    .flatten()
    {
        roots.push(base.join("ghidra"));
        if let Ok(rd) = std::fs::read_dir(&base) {
            for e in rd.flatten() {
                let name = e.file_name();
                if name.to_string_lossy().to_lowercase().starts_with("ghidra") {
                    roots.push(e.path());
                }
            }
        }
    }
    for root in roots {
        let direct = root.join("support").join(launcher);
        if direct.is_file() {
            return Some(direct);
        }
        // nested ghidra_*_PUBLIC
        if let Ok(rd) = std::fs::read_dir(&root) {
            for e in rd.flatten() {
                let cand = e.path().join("support").join(launcher);
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

/// Look up a tool by key.
pub fn find(key: &str) -> Option<&'static ExternalTool> {
    known_tools().iter().find(|t| t.key == key)
}

/// The OS-appropriate install command for a tool.
pub fn install_command(t: &ExternalTool) -> &'static str {
    if cfg!(windows) {
        t.install_win
    } else if cfg!(target_os = "macos") {
        t.install_mac
    } else {
        t.install_linux
    }
}

/// Availability status of one tool (for the Plugin Center + capability probe).
#[derive(Debug, Clone)]
pub struct ToolStatus {
    pub key: &'static str,
    pub purpose: &'static str,
    pub installed: bool,
    pub path: Option<String>,
}

/// Probe every known tool's install status, hitting the filesystem every time.
///
/// This is the honest, uncached answer, and it is what the Plugin Center wants:
/// the user may have installed something outside the app since we last looked, and
/// a stale "not installed" there is a bug they can see. The prompt path wants
/// [`availability`] instead.
pub fn availability_uncached() -> Vec<ToolStatus> {
    known_tools()
        .iter()
        .map(|t| {
            let p = resolve_tool(t);
            ToolStatus {
                key: t.key,
                purpose: t.purpose,
                installed: p.is_some(),
                path: p.map(|x| x.to_string_lossy().to_string()),
            }
        })
        .collect()
}

/// Process-wide cache of the probe above.
static AVAILABILITY: std::sync::OnceLock<std::sync::RwLock<Option<Vec<ToolStatus>>>> =
    std::sync::OnceLock::new();

fn availability_cell() -> &'static std::sync::RwLock<Option<Vec<ToolStatus>>> {
    AVAILABILITY.get_or_init(|| std::sync::RwLock::new(None))
}

/// Every known tool's install status, cached for the life of the process.
///
/// Measured: this probe is ~140 ms, and it is ~all of what building the system
/// prompt costs — 14 tools x up to 3 candidate names, each `which` walking every
/// PATH entry against every PATHEXT extension on Windows. The prompt was paying
/// it on EVERY send (twice, until the engine stopped building the prompt twice),
/// which is a fifth of a second of dead latency before a request goes out, spent
/// re-deriving an answer that had not changed.
///
/// Installing a tool is the one thing that changes it, and that goes through
/// `EnsureTool`, which calls [`invalidate_availability`]. Anything that must see
/// the filesystem as it is right now calls [`availability_uncached`].
pub fn availability() -> Vec<ToolStatus> {
    if let Some(hit) = availability_cell().read().ok().and_then(|g| g.clone()) {
        return hit;
    }
    let fresh = availability_uncached();
    if let Ok(mut g) = availability_cell().write() {
        *g = Some(fresh.clone());
    }
    fresh
}

/// Drop the cached probe, so the next [`availability`] looks at the filesystem
/// again. Call after installing (or removing) a tool.
pub fn invalidate_availability() {
    if let Ok(mut g) = availability_cell().write() {
        *g = None;
    }
    if let Ok(mut g) = app_index_cell().write() {
        *g = None;
    }
}

/// Compact block injected into the system prompt so the model KNOWS what's
/// usable here — and that a missing tool is installable, not a dead end.
pub fn available_tools_block() -> String {
    let statuses = availability();
    let have: Vec<&str> = statuses.iter().filter(|s| s.installed).map(|s| s.key).collect();
    let missing: Vec<&str> = statuses.iter().filter(|s| !s.installed).map(|s| s.key).collect();
    let mut out = String::from(
        "\n\n## PROGRAMS ON THIS MACHINE\n\
         Programs are not your tools. Your tools are only the functions you can call; \
         run a program (nmap, git, python) with ShellExec.\n",
    );
    out.push_str(&format!(
        "- Installed: {}\n",
        if have.is_empty() { "(none)".to_string() } else { have.join(", ") }
    ));
    out.push_str(&format!(
        "- NOT installed on PATH: {}\n",
        if missing.is_empty() { "(none)".to_string() } else { missing.join(", ") }
    ));
    out.push_str(
        "That's only a sample. For any program, EnsureTool looks with the app, on PATH, in \
         installed apps and in WSL. It only looks; installing is a separate step the user \
         approves. Don't claim you can't do something until it has looked.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_well_formed() {
        let tools = known_tools();
        assert!(tools.len() >= 8, "expected a real catalog");
        for t in tools {
            assert!(!t.key.is_empty());
            assert!(!t.exes.is_empty(), "{} needs probe exes", t.key);
            assert!(!t.docs.is_empty(), "{} needs docs", t.key);
            assert!(!install_command(t).is_empty(), "{} needs an install cmd", t.key);
        }
        assert!(find("ghidra").is_some());
        assert!(find("nmap").is_some());
        assert!(find("nonexistent").is_none());
    }

    #[test]
    fn which_finds_nothing_for_bogus_and_something_real() {
        assert!(which("__definitely_not_a_real_binary_zzz__").is_none());
        // A shell interpreter is essentially always on PATH on either OS.
        let shell = if cfg!(windows) { "cmd" } else { "sh" };
        assert!(which(shell).is_some(), "{shell} should be on PATH");
    }

    #[test]
    fn availability_covers_every_known_tool() {
        assert_eq!(availability().len(), known_tools().len());
    }

    #[test]
    fn prompt_block_partitions_installed_vs_missing() {
        let block = available_tools_block();
        assert!(block.contains("Installed"));
        assert!(block.contains("NOT installed"));
        assert!(block.contains("EnsureTool"));
        assert!(block.contains("not your tools") && block.contains("ShellExec"));
    }

    #[test]
    fn a_program_is_found_and_described() {
        let shell = if cfg!(windows) { "cmd" } else { "sh" };
        let (path, place) = locate(shell).expect("the shell exists");
        assert!(path.is_file());
        assert_eq!(place, Place::OnPath);
        assert!(locate("__definitely_not_a_real_binary_zzz__").is_none());
    }

    #[test]
    fn calling_a_program_as_a_tool_gets_pointed_at_the_shell() {
        let shell = if cfg!(windows) { "cmd" } else { "sh" };
        let note = called_as_a_tool(shell).expect("a program here");
        assert!(note.contains("not one of your tools") && note.contains("ShellExec"), "{note}");
        assert!(called_as_a_tool("__definitely_not_a_real_binary_zzz__").is_none());
        assert!(called_as_a_tool("ReadCode").is_none());
    }

    #[test]
    fn a_catalog_program_that_isnt_here_points_at_ensure_tool() {
        // `ida` is commercial, so essentially never installed; skip if it is.
        if locate("ida").is_none() && locate("ida64").is_none() && locate("idat").is_none() && locate("idat64").is_none() {
            let note = called_as_a_tool("ida").expect("in the catalog");
            assert!(note.contains("EnsureTool"), "{note}");
        }
    }

    #[test]
    fn only_plain_program_names_are_looked_up() {
        assert!(valid_program_name("nmap"));
        assert!(valid_program_name("python3.12"));
        assert!(valid_program_name("g++"));
        for bad in ["", "-x", "a b", "a;rm -rf", "../x", "$(id)", "a/b", r"a\b"] {
            assert!(!valid_program_name(bad), "{bad}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn program_names_on_unix_are_the_file_name() {
        assert_eq!(program_name(std::path::Path::new("/opt/foo/bin/Tool")).as_deref(), Some("tool"));
    }

    #[cfg(windows)]
    #[test]
    fn program_names_on_windows_need_a_program_extension() {
        let name = |p: &str| program_name(std::path::Path::new(p));
        assert_eq!(name(r"C:\Program Files\Nmap\nmap.exe").as_deref(), Some("nmap"));
        assert_eq!(name(r"C:\x\Tool.CMD").as_deref(), Some("tool"));
        assert_eq!(name(r"C:\Program Files\Nmap\readme.txt"), None);
    }
}
