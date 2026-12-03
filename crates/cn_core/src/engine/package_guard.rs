//! Three tiers, for `ShellExec` and `DevServer`:
//!  - A, declared: what a lockfile already pins (`npm ci`, a bare `npm install`
//!    with a lockfile). No prompt in Auto, scripts off.
//!  - B, new code: a named package, a one-shot runner, a global, an OS manager, a
//!    URL or git source, `npm rebuild`. Always asks, in Auto and Ask. "Always allow"
//!    on ShellExec doesn't cover it. Nobody to answer means denied.
//!  - C, refused: the registry says the name doesn't exist (only a clean 404 means
//!    that, never a failed lookup), or OSV lists a `MAL-` id. Every mode, no card.
//!
//! Bypass asks nothing, but C and scripts-off still hold and every install is
//! written in the transcript, like the site gate (`site_gate`).
//!
//! THE HONEST LIMIT: string matching isn't a boundary. `node -e`, a Python
//! `subprocess` call, or a script the agent writes and then runs all get past this.
//! It stops the ordinary case and the invented-name case; only an OS sandbox closes
//! the rest. Don't describe this as containing a malicious agent.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

use super::{HeadlessConfig, PermissionDecision, PermissionHandler, PermissionMode};
use crate::tools::ToolUse;

/// A named package with its facts, and "Allow installs in this chat".
pub const CARD_INSTALL: &str = "PackageInstall";
/// The same, for what a chat-wide answer doesn't cover (globals, OS managers,
/// URL and git sources, a command that can't be read).
pub const CARD_INSTALL_ONCE: &str = "PackageInstallOnce";
/// A package under the minimum age: defaults to Cancel.
pub const CARD_INSTALL_NEW: &str = "PackageInstallNew";
/// The second question: letting install scripts or a source build run.
pub const CARD_SCRIPTS: &str = "PackageScripts";

/// Is this one of this gate's cards? Hosts use it to word the phone's prompt.
pub fn is_card(tool: &str) -> bool {
    matches!(tool, CARD_INSTALL | CARD_INSTALL_ONCE | CARD_INSTALL_NEW | CARD_SCRIPTS)
}

/// A card as plain text, for a surface that doesn't render its bold names.
pub fn plain_card(summary: &str) -> String {
    summary.replace("**", "")
}

/// Newer than this and a top-level package warns. Days.
pub(crate) const MIN_AGE_DAYS: i64 = 3;
/// npm's `modified` younger than this fetches the full document for real dates. It
/// only has to cover [`MIN_AGE_DAYS`]: full documents can run to tens of megabytes.
const RECENT_MODIFIED_DAYS: i64 = 7;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);
/// Registry documents past this count as a failed lookup.
const MAX_BODY: usize = 16 * 1024 * 1024;
/// Names checked in one command; a longer list is named but not looked up.
const MAX_LOOKUPS: usize = 8;
/// Names written on a card; the rest are counted.
const MAX_CARD_NAMES: usize = 4;
/// How far up a lockfile, a workspace root or `node_modules/.bin` is looked for.
const MAX_PARENTS: usize = 4;
const MAX_NESTING: usize = 4;

/// Set by the gate only, after the user's answer. It removes whatever the model sent
/// under these names first, so the model can't grant itself anything.
pub(crate) const ARG_SCRIPTS_OK: &str = "__cn_scripts_ok";
pub(crate) const ARG_NEWEST_OK: &str = "__cn_newest_ok";

// ── Parsing ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Eco {
    Npm,
    PyPi,
    Crates,
    Go,
    RubyGems,
    NuGet,
    PowerShell,
    Os,
}

impl Eco {
    /// OSV's name for this ecosystem.
    fn osv(self) -> Option<&'static str> {
        match self {
            Eco::Npm => Some("npm"),
            Eco::PyPi => Some("PyPI"),
            Eco::Crates => Some("crates.io"),
            Eco::Go => Some("Go"),
            Eco::RubyGems => Some("RubyGems"),
            Eco::NuGet => Some("NuGet"),
            Eco::PowerShell | Eco::Os => None,
        }
    }

    fn registry_label(self) -> &'static str {
        match self {
            Eco::Npm => "npm",
            Eco::PyPi => "PyPI",
            Eco::Crates => "crates.io",
            Eco::Go => "Go modules",
            Eco::RubyGems => "RubyGems",
            Eco::NuGet => "NuGet",
            Eco::PowerShell => "the PowerShell Gallery",
            Eco::Os => "the system",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Pinned by a lockfile whatever else is true: `npm ci`, `--frozen-lockfile`.
    Frozen,
    /// `npm install` with no name: declared only if there's a lockfile.
    Bare,
    /// A named package, into the project.
    Named,
    /// A named package for the whole machine or user.
    Global,
    /// Fetched and run once: `npx`, `uvx`, `npm create`.
    Runner,
    /// `winget`, `apt` and friends. Never looked up.
    Os,
    /// A URL or git source: no registry knows it.
    Source,
    /// A path on this machine.
    Local,
    /// A requirements file: its list isn't read here.
    Listed,
    /// Runs install scripts on purpose: `npm rebuild`, `pnpm approve-builds`.
    Rebuild,
    /// It looks like an install, but its names can't be read.
    Unparsed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pkg {
    pub name: String,
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Install {
    pub manager: &'static str,
    pub eco: Eco,
    pub names: Vec<Pkg>,
    pub kind: Kind,
    /// Where it runs, if the command says (`cd x &&`, `--prefix x`).
    pub dir: Option<String>,
    /// `--registry` or `--index-url` on the command line.
    pub registry_flag: bool,
    /// An unknown flag sat near the names, or this is a workspace install: the words
    /// may not all be registry names, so a 404 can't refuse it.
    pub uncertain: bool,
    /// `npx -p x y`: the package was named, so a local `.bin` doesn't settle it.
    pub explicit_package: bool,
}

/// Everything read from one command line.
#[derive(Debug, Default)]
pub(crate) struct Parsed {
    pub installs: Vec<Install>,
    /// Something here runs a package script (`npm run build`). Those break under
    /// `ignore-scripts`, which skips `prebuild` and `postbuild`.
    pub runs_scripts: bool,
    /// Something here is neither an install nor a `cd`.
    pub other_commands: bool,
}

#[derive(Default)]
struct Lexed {
    segments: Vec<Vec<String>>,
    /// The inside of a `$(…)` found in a double-quoted string.
    nested: Vec<String>,
    broken: bool,
}

/// Split a line on `&& || ; | |& &` and newlines, honouring quotes. Works on chars, so
/// any script is safe. Not a shell: the point is to find words in command position.
fn lex(s: &str) -> Lexed {
    let mut lx = Lexed::default();
    let mut seg: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut skip_next_word = false;
    let mut chars = s.chars().peekable();

    fn end_word(cur: &mut String, in_word: &mut bool, seg: &mut Vec<String>, skip: &mut bool) {
        if *in_word {
            if *skip {
                *skip = false;
            } else {
                seg.push(std::mem::take(cur));
            }
            cur.clear();
            *in_word = false;
        }
    }
    fn end_seg(seg: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
        if !seg.is_empty() {
            out.push(std::mem::take(seg));
        }
    }

    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                in_word = true;
                let mut closed = false;
                for q in chars.by_ref() {
                    if q == '\'' {
                        closed = true;
                        break;
                    }
                    cur.push(q);
                }
                lx.broken |= !closed;
            }
            '"' => {
                in_word = true;
                let mut closed = false;
                let mut body = String::new();
                while let Some(q) = chars.next() {
                    if q == '"' {
                        closed = true;
                        break;
                    }
                    if q == '\\' || q == '`' {
                        if let Some(&n) = chars.peek() {
                            if n == '"' || n == '\\' || n == '`' || n == '$' {
                                body.push(n);
                                chars.next();
                                continue;
                            }
                        }
                    }
                    body.push(q);
                }
                lx.broken |= !closed;
                lx.nested.extend(substitutions(&body));
                cur.push_str(&body);
            }
            '\\' | '`' if chars.peek() == Some(&'\n') => {
                chars.next();
                end_word(&mut cur, &mut in_word, &mut seg, &mut skip_next_word);
            }
            '\\' if chars.peek() == Some(&'\r') => {
                chars.next();
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                end_word(&mut cur, &mut in_word, &mut seg, &mut skip_next_word);
            }
            ' ' | '\t' | '\r' => end_word(&mut cur, &mut in_word, &mut seg, &mut skip_next_word),
            '\n' | ';' | '|' | '&' | '(' | ')' | '`' => {
                end_word(&mut cur, &mut in_word, &mut seg, &mut skip_next_word);
                end_seg(&mut seg, &mut lx.segments);
            }
            '{' if !in_word => end_seg(&mut seg, &mut lx.segments),
            '}' if !cur.contains('{') => {
                end_word(&mut cur, &mut in_word, &mut seg, &mut skip_next_word);
                end_seg(&mut seg, &mut lx.segments);
            }
            '>' | '<' => {
                // `2>` : the file descriptor isn't a word. `2>&1` has no target.
                if in_word && cur.chars().all(|d| d.is_ascii_digit()) {
                    cur.clear();
                    in_word = false;
                }
                end_word(&mut cur, &mut in_word, &mut seg, &mut skip_next_word);
                while chars.peek() == Some(&'>') {
                    chars.next();
                }
                if chars.peek() == Some(&'&') {
                    chars.next();
                    while chars.peek().is_some_and(|d| d.is_ascii_digit()) {
                        chars.next();
                    }
                } else {
                    skip_next_word = true;
                }
            }
            other => {
                in_word = true;
                cur.push(other);
            }
        }
    }
    end_word(&mut cur, &mut in_word, &mut seg, &mut skip_next_word);
    end_seg(&mut seg, &mut lx.segments);
    lx
}

/// The inside of each `$(…)` in `s`, by depth, on chars.
fn substitutions(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < chars.len() {
        if chars[i] == '$' && chars[i + 1] == '(' {
            let mut depth = 1;
            let mut j = i + 2;
            while j < chars.len() && depth > 0 {
                match chars[j] {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            let end = if depth == 0 { j - 1 } else { j };
            out.push(chars[i + 2..end].iter().collect());
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

/// `C:\tools\npm.CMD` is `npm`.
fn program_name(word: &str) -> String {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word).to_lowercase();
    for ext in [".exe", ".cmd", ".ps1", ".bat"] {
        if let Some(stem) = base.strip_suffix(ext) {
            return stem.to_string();
        }
    }
    base
}

fn is_assignment(word: &str) -> bool {
    match word.split_once('=') {
        Some((k, _)) => !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !k.starts_with(|c: char| c.is_ascii_digit()),
        None => false,
    }
}

/// Flags that take no value, so the word after one is a real name. An unknown flag
/// might take a value, which then reads as a name: see `Install::uncertain`.
const BOOL_FLAGS: &[&str] = &[
    "-d", "-D", "-e", "-E", "-f", "-g", "-h", "-O", "-P", "-q", "-s", "-S", "-t", "-T", "-U", "-v", "-w", "-W", "-y", "-Y", "-n", "-x",
    "--save", "--save-dev", "--save-exact", "--save-optional", "--save-peer", "--save-prod", "--no-save", "--dev", "--peer", "--optional",
    "--exact", "--global", "--yes", "--force", "--legacy-peer-deps", "--strict-peer-deps", "--silent", "--quiet", "--verbose",
    "--no-audit", "--no-fund", "--no-progress", "--ignore-scripts", "--prefer-offline", "--offline", "--non-interactive",
    "--frozen-lockfile", "--immutable", "--no-frozen-lockfile", "--ignore-workspace-root-check", "--upgrade", "--user", "--no-cache-dir",
    "--no-deps", "--pre", "--break-system-packages", "--require-hashes", "--locked", "--frozen", "--dev-dependency", "--build",
    "--exact-out", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity", "--assumeyes", "--noconfirm",
    "--no-install-recommends", "--needed", "--cask", "--formula", "--sync", "--refresh",
];

/// Flags whose next word is their value, across managers.
const VALUE_FLAGS: &[&str] = &[
    "--registry", "--prefix", "-C", "--dir", "--cwd", "--cache", "--tag", "--loglevel", "--workspace", "--filter", "-F", "-w",
    "-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "--index", "--default-index", "-t", "--target",
    "--root", "-f", "--find-links", "--trusted-host", "--python", "-p", "--platform", "--python-version", "--abi", "--implementation",
    "--package", "--from", "--with", "--version", "--vers", "--git", "--path", "--branch", "--rev", "--features", "--bin", "--name", "--id",
    "-v", "--source", "-s", "--scope", "--location", "-l", "--group", "--extras", "-E", "--call", "--userconfig", "--node-options",
    "--tool-path", "--framework", "--project", "--repository",
];

/// In npm, pnpm, Yarn and bun these short flags are switches, though another manager
/// gives the same letter a value: `npm i -s lodash` installs lodash.
const JS_SWITCHES: &[&str] = &["-s", "-f", "-E", "-v", "-i", "-t", "-c", "-r", "-l", "-d", "-D", "-S", "-O", "-P", "-g", "-y", "-q", "-T", "-e"];

#[derive(Default)]
struct Scan {
    positional: Vec<String>,
    flags: Vec<String>,
    values: Vec<(String, String)>,
    uncertain: bool,
}

impl Scan {
    fn has(&self, f: &[&str]) -> bool {
        self.flags.iter().any(|x| f.contains(&x.as_str())) || self.values.iter().any(|(k, _)| f.contains(&k.as_str()))
    }
    fn value(&self, f: &[&str]) -> Option<&str> {
        self.values.iter().find(|(k, _)| f.contains(&k.as_str())).map(|(_, v)| v.as_str())
    }
    fn values_of(&self, f: &[&str]) -> Vec<String> {
        self.values.iter().filter(|(k, _)| f.contains(&k.as_str())).map(|(_, v)| v.clone()).collect()
    }
    fn help(&self) -> bool {
        self.has(&["--help", "-h", "-?", "/?"])
    }
}

/// Sort words into names, flags and flag values. `extra_bool` names flags that are
/// switches here even though another manager gives them a value.
fn scan(words: &[String], extra_bool: &[&str]) -> Scan {
    let mut out = Scan::default();
    let mut i = 0;
    while i < words.len() {
        let w = words[i].as_str();
        i += 1;
        if w == "--" {
            out.positional.extend(words[i..].iter().cloned());
            break;
        }
        if w.starts_with('-') && w.chars().count() > 1 {
            if let Some((k, v)) = w.split_once('=') {
                out.values.push((k.to_string(), v.to_string()));
                continue;
            }
            if !extra_bool.contains(&w) && VALUE_FLAGS.contains(&w) && i < words.len() {
                out.values.push((w.to_string(), words[i].clone()));
                i += 1;
                continue;
            }
            out.flags.push(w.to_string());
            let known = extra_bool.contains(&w) || BOOL_FLAGS.contains(&w);
            if !known && words.get(i).is_some_and(|n| !n.starts_with('-')) {
                out.uncertain = true;
            }
            continue;
        }
        out.positional.push(w.to_string());
    }
    out
}

fn dynamic(word: &str) -> bool {
    word.contains(['$', '%', '`']) || word.contains("${")
}

fn looks_local(w: &str) -> bool {
    let lower = w.to_lowercase();
    let mut cs = w.chars();
    let drive = matches!((cs.next(), cs.next(), cs.next()), (Some(a), Some(':'), Some('\\' | '/')) if a.is_ascii_alphabetic());
    drive
        || w == "."
        || w == ".."
        || w.starts_with("./")
        || w.starts_with(".\\")
        || w.starts_with("../")
        || w.starts_with("..\\")
        || w.starts_with('/')
        || w.starts_with('\\')
        || w.starts_with('~')
        || lower.starts_with("file:")
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tar")
        || lower.ends_with(".whl")
        || lower.ends_with(".zip")
}

fn looks_remote(w: &str) -> bool {
    let lower = w.to_lowercase();
    lower.contains("://") || lower.starts_with("git+") || lower.starts_with("github:") || lower.starts_with("gitlab:") || lower.starts_with("bitbucket:") || lower.starts_with("gist:") || lower.starts_with("git@")
}

/// `@scope/pkg@1.2`, `pkg@latest`, and an alias `x@npm:real@1`, which installs `real`.
fn split_npm_spec(spec: &str) -> Pkg {
    if let Some((_, real)) = spec.split_once("@npm:") {
        return split_npm_spec(real);
    }
    let body = spec.strip_prefix('@').unwrap_or(spec);
    match body.rsplit_once('@') {
        Some((n, v)) => Pkg {
            name: if spec.starts_with('@') { format!("@{n}") } else { n.to_string() },
            version: (!v.is_empty()).then(|| v.to_string()),
        },
        None => Pkg { name: spec.to_string(), version: None },
    }
}

/// `requests[socks]==2.0` is `requests`, version `2.0`. Only `==` pins one.
fn split_py_spec(spec: &str) -> Pkg {
    let stop = spec.find(['=', '<', '>', '!', '~', ';', '[', ' ']).unwrap_or(spec.len());
    let name = spec[..stop].to_string();
    let version = spec.split_once("==").map(|(_, v)| v.split([',', ';']).next().unwrap_or(v).trim().to_string());
    Pkg { name, version }
}

fn split_at_spec(spec: &str) -> Pkg {
    match spec.split_once('@') {
        Some((n, v)) => Pkg { name: n.to_string(), version: Some(v.to_string()) },
        None => Pkg { name: spec.to_string(), version: None },
    }
}

struct Walk {
    parsed: Parsed,
    cwd: Option<String>,
}

impl Walk {
    fn add(&mut self, manager: &'static str, eco: Eco, names: Vec<Pkg>, kind: Kind, scan: Option<&Scan>) {
        let dir = scan
            .and_then(|s| s.value(&["--prefix", "-C", "--dir", "--cwd"]).map(str::to_string))
            .or_else(|| self.cwd.clone());
        let registry_flag = scan.is_some_and(|s| s.has(&["--registry", "--index-url", "-i", "--extra-index-url", "--index", "--default-index", "--find-links", "-f"]));
        let workspace = scan.is_some_and(|s| s.has(&["--workspace", "-w", "--filter", "-F"]));
        self.parsed.installs.push(Install {
            manager,
            eco,
            names,
            kind,
            dir,
            registry_flag,
            uncertain: workspace || scan.is_some_and(|s| s.uncertain),
            explicit_package: scan.is_some_and(|s| s.has(&["-p", "--package", "--from"])),
        });
    }

    /// Named packages, each sorted by where it comes from. One command can mix them.
    fn add_specs(&mut self, manager: &'static str, eco: Eco, kind: Kind, specs: &[String], s: &Scan, split: fn(&str) -> Pkg) {
        let (mut named, mut remote, mut local, mut unreadable) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for spec in specs {
            let npm_user_repo = eco == Eco::Npm && spec.contains('/') && !spec.starts_with('@') && !spec.contains('\\');
            if dynamic(spec) {
                unreadable.push(Pkg { name: spec.clone(), version: None });
            } else if looks_remote(spec) || (npm_user_repo && !looks_local(spec)) {
                remote.push(Pkg { name: spec.clone(), version: None });
            } else if looks_local(spec) {
                local.push(Pkg { name: spec.clone(), version: None });
            } else {
                named.push(split(spec));
            }
        }
        if !named.is_empty() {
            self.add(manager, eco, named, kind, Some(s));
        }
        if !remote.is_empty() {
            self.add(manager, eco, remote, Kind::Source, Some(s));
        }
        if !local.is_empty() {
            self.add(manager, eco, local, Kind::Local, Some(s));
        }
        if !unreadable.is_empty() {
            self.add(manager, eco, unreadable, Kind::Unparsed, Some(s));
        }
    }
}

/// Manager and verb pairs, for a string this can't take apart. Lowercased words.
const VERB_PAIRS: &[(&str, &[&str])] = &[
    ("npm", &["i", "install", "add", "ci", "rebuild", "exec", "create", "init"]),
    ("pnpm", &["i", "install", "add", "dlx", "exec", "create", "rebuild"]),
    ("yarn", &["add", "install", "dlx", "create"]),
    ("bun", &["add", "install", "i", "x", "create"]),
    ("pip", &["install", "download", "wheel"]),
    ("pip3", &["install", "download", "wheel"]),
    ("pipx", &["install", "run", "inject"]),
    ("uv", &["add", "sync", "pip", "tool"]),
    ("poetry", &["add", "install"]),
    ("cargo", &["install", "add"]),
    ("go", &["install", "get"]),
    ("gem", &["install"]),
    ("winget", &["install"]),
    ("choco", &["install"]),
    ("scoop", &["install"]),
    ("brew", &["install"]),
    ("apt", &["install"]),
    ("apt-get", &["install"]),
    ("dnf", &["install"]),
    ("yum", &["install"]),
    ("snap", &["install"]),
    ("pacman", &["-s", "-sy", "-syu"]),
];

/// Does this text mention an install, whatever else is in it?
fn mentions_verb(text: &str) -> Option<&'static str> {
    let lower = text.to_lowercase();
    let words: Vec<&str> = lower.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '&' | '|' | '(' | ')' | '`')).filter(|w| !w.is_empty()).collect();
    if let Some(r) = words.iter().find_map(|w| match *w {
        "npx" => Some("npx"),
        "bunx" => Some("bunx"),
        "uvx" => Some("uvx"),
        _ => None,
    }) {
        return Some(r);
    }
    if words.iter().any(|w| matches!(*w, "install-module" | "install-package" | "install-script")) {
        return Some("PowerShell");
    }
    for pair in words.windows(2) {
        for (mgr, verbs) in VERB_PAIRS {
            if pair[0] == *mgr && verbs.contains(&pair[1]) {
                return Some(mgr);
            }
        }
    }
    None
}

fn eco_of(manager: &str) -> Eco {
    match manager {
        "npm" | "pnpm" | "yarn" | "bun" | "npx" | "bunx" => Eco::Npm,
        "pip" | "pip3" | "pipx" | "uv" | "uvx" | "poetry" => Eco::PyPi,
        "cargo" => Eco::Crates,
        "go" => Eco::Go,
        "gem" => Eco::RubyGems,
        "PowerShell" => Eco::PowerShell,
        _ => Eco::Os,
    }
}

/// Parse `script`, and if nothing came out but it plainly mentions an install, that
/// still needs an answer.
fn nested(script: &str, walk: &mut Walk, depth: usize) {
    let before = walk.parsed.installs.len();
    let lx = lex(script);
    if depth < MAX_NESTING && !lx.broken {
        walk_lexed(&lx, walk, depth + 1);
    }
    if walk.parsed.installs.len() == before {
        if let Some(mgr) = mentions_verb(script) {
            walk.add(mgr, eco_of(mgr), vec![], Kind::Unparsed, None);
        }
    }
}

fn walk_lexed(lx: &Lexed, walk: &mut Walk, depth: usize) {
    for seg in &lx.segments {
        analyze(seg, walk, depth);
    }
    for inner in &lx.nested {
        nested(inner, walk, depth);
    }
}

/// How many words a wrapper's own flags use, for the wrappers that have some.
fn skip_wrapper_flags(program: &str, words: &[String]) -> usize {
    let mut i = 0;
    while let Some(w) = words.get(i) {
        match program {
            "sudo" | "doas" | "env" | "nice" | "ionice" | "stdbuf" if w.starts_with('-') => {
                let takes_value = matches!((program, w.as_str()), ("sudo" | "doas", "-u" | "-g" | "-h" | "-p" | "-C" | "-r" | "-t") | ("env", "-u" | "-C") | ("nice", "-n") | ("ionice", "-c" | "-n"));
                i += if takes_value { 2 } else { 1 };
            }
            "timeout" if w.starts_with('-') => i += 1,
            "start" if w.starts_with('/') || w.starts_with('-') => i += 1,
            "xargs" if w.starts_with('-') => {
                let takes_value = matches!(w.as_str(), "-n" | "-I" | "-L" | "-P" | "-d" | "-E" | "-s");
                i += if takes_value { 2 } else { 1 };
            }
            _ => break,
        }
    }
    if program == "timeout" && words.get(i).is_some() {
        i += 1;
    }
    i
}

fn analyze(words: &[String], walk: &mut Walk, depth: usize) {
    let mut rest = words;
    let mut from_stdin = false;
    loop {
        let Some(first) = rest.first() else { return };
        if is_assignment(first) {
            rest = &rest[1..];
            continue;
        }
        let p = program_name(first);
        if matches!(
            p.as_str(),
            "sudo" | "doas" | "command" | "builtin" | "exec" | "nohup" | "time" | "call" | "start" | "do" | "then" | "else" | "elif" | "!" | "env" | "nice"
                | "ionice" | "stdbuf" | "unbuffer" | "corepack" | "timeout" | "xargs" | "try"
        ) {
            from_stdin |= p == "xargs";
            let skip = skip_wrapper_flags(&p, &rest[1..]);
            rest = rest.get(1 + skip..).unwrap_or(&[]);
            continue;
        }
        break;
    }
    let program = program_name(&rest[0]);
    let args = &rest[1..];
    let before = walk.parsed.installs.len();
    match program.as_str() {
        "cd" | "chdir" | "pushd" | "set-location" | "sl" => {
            if let Some(d) = args.iter().find(|w| !w.starts_with('-')) {
                walk.cwd = Some(match &walk.cwd {
                    Some(base) if !Path::new(d).is_absolute() => Path::new(base).join(d).to_string_lossy().into_owned(),
                    _ => d.clone(),
                });
            }
            return;
        }
        "wsl" => {
            let mut i = 0;
            while let Some(w) = args.get(i) {
                match w.as_str() {
                    "--" | "-e" | "--exec" => {
                        i += 1;
                        break;
                    }
                    "-d" | "--distribution" | "-u" | "--user" | "--cd" => i += 2,
                    _ if w.starts_with('-') => i += 1,
                    _ => break,
                }
            }
            let inner = args.get(i..).unwrap_or(&[]);
            if inner.len() == 1 {
                nested(&inner[0], walk, depth);
            } else {
                analyze(inner, walk, depth);
            }
        }
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "ash" => {
            let flag = args.iter().position(|w| w.starts_with('-') && !w.starts_with("--") && w.ends_with('c'));
            match flag.and_then(|i| args.get(i + 1)) {
                Some(script) => nested(script, walk, depth),
                None => walk.parsed.other_commands = true,
            }
        }
        "pwsh" | "powershell" => {
            let flag = args.iter().position(|w| {
                let l = w.to_lowercase();
                l == "-c" || (l.len() >= 2 && "-command".starts_with(&l))
            });
            match flag {
                Some(i) if i + 1 < args.len() => nested(&args[i + 1..].join(" "), walk, depth),
                _ => walk.parsed.other_commands = true,
            }
        }
        "cmd" => {
            let flag = args.iter().position(|w| matches!(w.to_lowercase().as_str(), "/c" | "/k"));
            match flag {
                Some(i) if i + 1 < args.len() => nested(&args[i + 1..].join(" "), walk, depth),
                _ => walk.parsed.other_commands = true,
            }
        }
        "eval" | "iex" | "invoke-expression" => {
            if !args.is_empty() {
                nested(&args.join(" "), walk, depth);
            }
        }
        _ => {
            parse_manager(&program, args, walk, from_stdin);
            if walk.parsed.installs.len() == before {
                walk.parsed.other_commands = true;
            }
        }
    }
}

/// Python versions read as `python`: `python3`, `python3.12`, `py`.
fn is_python(p: &str) -> bool {
    p == "py" || p == "python" || p.strip_prefix("python").is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

fn first_verb(args: &[String]) -> (Option<String>, &[String]) {
    let mut i = 0;
    while let Some(w) = args.get(i) {
        if !w.starts_with('-') {
            return (Some(w.to_lowercase()), &args[i + 1..]);
        }
        // Before the verb, short flags are mostly switches (`npm -s i x`).
        let takes_value = (w.starts_with("--") || matches!(w.as_str(), "-C" | "-w" | "-F")) && VALUE_FLAGS.contains(&w.as_str());
        i += if takes_value { 2 } else { 1 };
    }
    (None, &[])
}

fn parse_manager(program: &str, args: &[String], walk: &mut Walk, from_stdin: bool) {
    if is_python(program) {
        if let Some(m) = args.iter().position(|w| w == "-m") {
            let module = args.get(m + 1).map(|s| s.to_lowercase()).unwrap_or_default();
            if matches!(module.as_str(), "pip" | "pipx" | "uv" | "poetry") {
                parse_manager(&module, args.get(m + 2..).unwrap_or(&[]), walk, from_stdin);
            }
        }
        return;
    }
    match program {
        "npm" => parse_npm(args, walk, from_stdin),
        "pnpm" => parse_pnpm(args, walk, from_stdin),
        "yarn" => parse_yarn(args, walk, from_stdin),
        "bun" => parse_bun(args, walk, from_stdin),
        "npx" | "bunx" => parse_runner(if program == "npx" { "npx" } else { "bunx" }, Eco::Npm, args, walk),
        "uvx" => parse_runner("uvx", Eco::PyPi, args, walk),
        "pip" | "pip3" | "pip2" => parse_pip("pip", args, walk),
        "pipx" => parse_pipx(args, walk),
        "uv" => parse_uv(args, walk),
        "poetry" => parse_poetry(args, walk),
        "cargo" => parse_cargo(args, walk),
        "go" => parse_go(args, walk),
        "gem" => {
            let (verb, rest) = first_verb(args);
            if matches!(verb.as_deref(), Some("install" | "i" | "update")) {
                let s = scan(rest, &[]);
                named_or_unparsed(walk, "gem", Eco::RubyGems, Kind::Global, &s, split_plain, from_stdin);
            }
        }
        "bundle" | "bundler" => {
            let (verb, rest) = first_verb(args);
            let s = scan(rest, &[]);
            match verb.as_deref() {
                Some("install") if s.has(&["--frozen", "--deployment"]) => walk.add("bundle", Eco::RubyGems, vec![], Kind::Frozen, Some(&s)),
                Some("install") | None => walk.add("bundle", Eco::RubyGems, vec![], Kind::Bare, Some(&s)),
                Some("add") => named_or_unparsed(walk, "bundle", Eco::RubyGems, Kind::Named, &s, split_plain, from_stdin),
                _ => {}
            }
        }
        "dotnet" => {
            let (verb, rest) = first_verb(args);
            match verb.as_deref() {
                Some("tool") => {
                    let (sub, rest) = first_verb(rest);
                    if matches!(sub.as_deref(), Some("install" | "update" | "run")) {
                        let s = scan(rest, &[]);
                        let kind = if sub.as_deref() == Some("run") { Kind::Runner } else { Kind::Global };
                        named_or_unparsed(walk, "dotnet tool", Eco::NuGet, kind, &s, split_plain, from_stdin);
                    }
                }
                Some("add") => {
                    if let Some(i) = rest.iter().position(|w| w.eq_ignore_ascii_case("package")) {
                        let s = scan(&rest[i + 1..], &[]);
                        named_or_unparsed(walk, "dotnet add", Eco::NuGet, Kind::Named, &s, split_plain, from_stdin);
                    }
                }
                _ => {}
            }
        }
        "install-module" | "install-package" | "install-script" | "update-module" | "save-module" => {
            let mut lowered = args.to_vec();
            for w in &mut lowered {
                if w.starts_with('-') {
                    *w = w.to_lowercase();
                }
            }
            let s = scan(&lowered, &["-force", "-allowclobber", "-acceptlicense", "-confirm"]);
            let mut names: Vec<String> = s.value(&["-name", "--name"]).map(|n| n.split(',').map(|x| x.trim().to_string()).collect()).unwrap_or_default();
            if let Some(i) = lowered.iter().position(|w| w == "-name") {
                if let Some(v) = lowered.get(i + 1) {
                    names.extend(v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()));
                }
            }
            names.extend(s.positional.iter().filter(|w| !lowered.iter().any(|l| l == "-name") && !w.is_empty()).cloned());
            names.sort();
            names.dedup();
            let pkgs = names.iter().map(|n| split_plain(n)).collect();
            walk.add("Install-Module", Eco::PowerShell, pkgs, Kind::Global, None);
        }
        "winget" | "choco" | "cinst" | "scoop" | "brew" | "apt" | "apt-get" | "aptitude" | "dnf" | "yum" | "zypper" | "apk" | "snap" | "flatpak" | "pacman" | "nix-env" => {
            parse_os(program, args, walk);
        }
        _ => {}
    }
}

fn split_plain(s: &str) -> Pkg {
    Pkg { name: s.to_string(), version: None }
}

fn named_or_unparsed(walk: &mut Walk, manager: &'static str, eco: Eco, kind: Kind, s: &Scan, split: fn(&str) -> Pkg, from_stdin: bool) {
    if s.help() {
        return;
    }
    if s.positional.is_empty() {
        if from_stdin {
            walk.add(manager, eco, vec![], Kind::Unparsed, Some(s));
        } else if !s.has(&["--git", "--path"]) {
            walk.add(manager, eco, vec![], kind, Some(s));
        }
    } else {
        walk.add_specs(manager, eco, kind, &s.positional, s, split);
    }
}

fn parse_runner(manager: &'static str, eco: Eco, args: &[String], walk: &mut Walk) {
    // The runner's flags end at the first word that isn't one; the rest is the tool's.
    let mut i = 0;
    let mut head = Vec::new();
    while let Some(w) = args.get(i) {
        if !w.starts_with('-') {
            break;
        }
        head.push(w.clone());
        if VALUE_FLAGS.contains(&w.as_str()) && !w.contains('=') {
            if let Some(v) = args.get(i + 1) {
                head.push(v.clone());
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    let s = scan(&head, &["--no-install", "--no", "--yes", "-y", "-q", "--quiet", "--ignore-existing", "--isolated"]);
    if s.help() || s.has(&["--no-install", "--no"]) {
        return;
    }
    let mut specs = s.values_of(&["-p", "--package", "--from"]);
    if specs.is_empty() {
        specs.extend(args.get(i).cloned());
    }
    if specs.is_empty() {
        return;
    }
    let split = if eco == Eco::PyPi { split_py_spec } else { split_npm_spec };
    walk.add_specs(manager, eco, Kind::Runner, &specs, &s, split);
}

fn create_name(spec: &str) -> Pkg {
    // `npm create vite@latest` runs `create-vite`; `@scope/app` runs `@scope/create-app`.
    let p = split_npm_spec(spec);
    let name = match p.name.split_once('/') {
        Some((scope, rest)) if scope.starts_with('@') => format!("{scope}/create-{rest}"),
        _ if p.name.starts_with('@') => format!("{}/create", p.name),
        _ if p.name.starts_with("create-") => p.name.clone(),
        _ => format!("create-{}", p.name),
    };
    Pkg { name, version: p.version }
}

fn parse_create(manager: &'static str, rest: &[String], walk: &mut Walk) {
    let Some(spec) = rest.iter().find(|w| !w.starts_with('-')) else { return };
    if dynamic(spec) {
        walk.add(manager, Eco::Npm, vec![split_plain(spec)], Kind::Unparsed, None);
    } else {
        walk.add(manager, Eco::Npm, vec![create_name(spec)], Kind::Runner, None);
    }
}

fn parse_npm(args: &[String], walk: &mut Walk, from_stdin: bool) {
    let (verb, rest) = first_verb(args);
    let s = scan(rest, JS_SWITCHES);
    if s.help() {
        return;
    }
    match verb.as_deref() {
        Some("i" | "in" | "ins" | "inst" | "insta" | "instal" | "install" | "isnt" | "isnta" | "isntal" | "isntall" | "add" | "it" | "install-test") => {
            if s.positional.is_empty() && !from_stdin {
                let kind = if s.has(&["-g", "--global"]) { Kind::Global } else { Kind::Bare };
                walk.add("npm", Eco::Npm, vec![], kind, Some(&s));
            } else {
                let kind = if s.has(&["-g", "--global", "--location"]) { Kind::Global } else { Kind::Named };
                named_or_unparsed(walk, "npm", Eco::Npm, kind, &s, split_npm_spec, from_stdin);
            }
        }
        Some("ci" | "clean-install" | "ic" | "install-clean" | "isntall-clean" | "cit" | "install-ci-test" | "clean-install-test") => {
            walk.add("npm", Eco::Npm, vec![], Kind::Frozen, Some(&s));
        }
        Some("rebuild" | "rb") => walk.add("npm", Eco::Npm, vec![], Kind::Rebuild, Some(&s)),
        Some("exec" | "x") => parse_runner("npm", Eco::Npm, rest, walk),
        Some("create" | "init" | "innit") => parse_create("npm", rest, walk),
        Some("update" | "up" | "upgrade" | "udpate") => named_or_unparsed(walk, "npm", Eco::Npm, if s.has(&["-g", "--global"]) { Kind::Global } else { Kind::Named }, &s, split_npm_spec, from_stdin),
        Some("audit") if s.positional.first().is_some_and(|w| w == "fix") => walk.add("npm", Eco::Npm, vec![], Kind::Named, Some(&s)),
        Some("link" | "ln") if !s.positional.is_empty() => {
            let pkgs = s.positional.iter().map(|n| split_plain(n)).collect();
            walk.add("npm", Eco::Npm, pkgs, Kind::Local, Some(&s));
        }
        Some("run" | "run-script" | "rum" | "urn" | "test" | "t" | "tst" | "start" | "stop" | "restart") => walk.parsed.runs_scripts = true,
        _ => {}
    }
}

fn parse_pnpm(args: &[String], walk: &mut Walk, from_stdin: bool) {
    let (verb, rest) = first_verb(args);
    let s = scan(rest, JS_SWITCHES);
    if s.help() {
        return;
    }
    let global = s.has(&["-g", "--global"]);
    match verb.as_deref() {
        Some("i" | "install") => {
            if s.has(&["--frozen-lockfile"]) {
                walk.add("pnpm", Eco::Npm, vec![], Kind::Frozen, Some(&s));
            } else {
                walk.add("pnpm", Eco::Npm, vec![], Kind::Bare, Some(&s));
            }
        }
        Some("add") => named_or_unparsed(walk, "pnpm", Eco::Npm, if global { Kind::Global } else { Kind::Named }, &s, split_npm_spec, from_stdin),
        Some("update" | "up" | "upgrade") => named_or_unparsed(walk, "pnpm", Eco::Npm, if global { Kind::Global } else { Kind::Named }, &s, split_npm_spec, from_stdin),
        Some("dlx" | "exec") => parse_runner("pnpm", Eco::Npm, rest, walk),
        Some("create") => parse_create("pnpm", rest, walk),
        Some("rebuild" | "rb" | "approve-builds") => walk.add("pnpm", Eco::Npm, vec![], Kind::Rebuild, Some(&s)),
        Some("view" | "info" | "list" | "ls" | "ll" | "la" | "config" | "c" | "outdated" | "audit" | "why" | "store" | "root" | "bin" | "prune" | "remove" | "rm" | "un" | "uninstall" | "unlink" | "publish" | "pack" | "env" | "setup" | "import" | "fetch") | None => {}
        Some(_) => walk.parsed.runs_scripts = true,
    }
}

fn parse_yarn(args: &[String], walk: &mut Walk, from_stdin: bool) {
    let (verb, rest) = first_verb(args);
    let s = scan(if verb.is_some() { rest } else { args }, JS_SWITCHES);
    if s.help() {
        return;
    }
    let frozen = s.has(&["--immutable", "--frozen-lockfile"]);
    match verb.as_deref() {
        None | Some("install") => walk.add("yarn", Eco::Npm, vec![], if frozen { Kind::Frozen } else { Kind::Bare }, Some(&s)),
        Some("add") => named_or_unparsed(walk, "yarn", Eco::Npm, Kind::Named, &s, split_npm_spec, from_stdin),
        Some("global") if s.positional.first().is_some_and(|w| w == "add") => {
            let specs = s.positional[1..].to_vec();
            walk.add_specs("yarn", Eco::Npm, Kind::Global, &specs, &s, split_npm_spec);
        }
        Some("up" | "upgrade") => named_or_unparsed(walk, "yarn", Eco::Npm, Kind::Named, &s, split_npm_spec, from_stdin),
        Some("dlx" | "exec") => parse_runner("yarn", Eco::Npm, rest, walk),
        Some("create") => parse_create("yarn", rest, walk),
        Some("rebuild") => walk.add("yarn", Eco::Npm, vec![], Kind::Rebuild, Some(&s)),
        Some("view" | "info" | "list" | "config" | "outdated" | "audit" | "why" | "cache" | "remove" | "unlink" | "publish" | "pack" | "version" | "npm" | "plugin" | "set" | "workspaces" | "workspace") => {}
        Some(_) => walk.parsed.runs_scripts = true,
    }
}

fn parse_bun(args: &[String], walk: &mut Walk, from_stdin: bool) {
    let (verb, rest) = first_verb(args);
    let s = scan(rest, JS_SWITCHES);
    if s.help() {
        return;
    }
    let global = s.has(&["-g", "--global"]);
    match verb.as_deref() {
        Some("i" | "install") if s.positional.is_empty() => {
            walk.add("bun", Eco::Npm, vec![], if s.has(&["--frozen-lockfile"]) { Kind::Frozen } else { Kind::Bare }, Some(&s));
        }
        Some("i" | "install" | "add" | "a" | "update") => named_or_unparsed(walk, "bun", Eco::Npm, if global { Kind::Global } else { Kind::Named }, &s, split_npm_spec, from_stdin),
        Some("x") => parse_runner("bun", Eco::Npm, rest, walk),
        Some("create" | "c") => parse_create("bun", rest, walk),
        Some("pm") if s.positional.first().is_some_and(|w| w == "trust") => walk.add("bun", Eco::Npm, vec![], Kind::Rebuild, Some(&s)),
        Some("run" | "test") => walk.parsed.runs_scripts = true,
        _ => {}
    }
}

fn parse_pip(manager: &'static str, args: &[String], walk: &mut Walk) {
    let (verb, rest) = first_verb(args);
    if !matches!(verb.as_deref(), Some("install" | "download" | "wheel")) {
        return;
    }
    let s = scan(rest, &["-e", "-U", "-q", "-v", "-I"]);
    if s.help() {
        return;
    }
    let files = s.values_of(&["-r", "--requirement"]);
    if !files.is_empty() {
        walk.add(manager, Eco::PyPi, files.iter().map(|f| split_plain(f)).collect(), Kind::Listed, Some(&s));
    }
    // `-e .` is a switch here, so its target lands in the positional list.
    if !s.positional.is_empty() {
        walk.add_specs(manager, Eco::PyPi, Kind::Named, &s.positional, &s, split_py_spec);
    }
}

fn parse_pipx(args: &[String], walk: &mut Walk) {
    let (verb, rest) = first_verb(args);
    let s = scan(rest, &[]);
    match verb.as_deref() {
        Some("install" | "inject" | "upgrade") => named_or_unparsed(walk, "pipx", Eco::PyPi, Kind::Global, &s, split_py_spec, false),
        Some("run") => parse_runner("pipx", Eco::PyPi, rest, walk),
        _ => {}
    }
}

fn parse_uv(args: &[String], walk: &mut Walk) {
    let (verb, rest) = first_verb(args);
    match verb.as_deref() {
        Some("pip") => parse_pip("uv pip", rest, walk),
        Some("add") => {
            let s = scan(rest, &[]);
            named_or_unparsed(walk, "uv", Eco::PyPi, Kind::Named, &s, split_py_spec, false);
        }
        Some("sync") => {
            let s = scan(rest, &[]);
            walk.add("uv", Eco::PyPi, vec![], if s.has(&["--frozen", "--locked"]) { Kind::Frozen } else { Kind::Bare }, Some(&s));
        }
        Some("tool") => {
            let (sub, rest) = first_verb(rest);
            match sub.as_deref() {
                Some("install" | "upgrade") => {
                    let s = scan(rest, &[]);
                    named_or_unparsed(walk, "uv", Eco::PyPi, Kind::Global, &s, split_py_spec, false);
                }
                Some("run") => parse_runner("uv", Eco::PyPi, rest, walk),
                _ => {}
            }
        }
        Some("run") => {
            let s = scan(rest, &[]);
            let with = s.values_of(&["--with"]);
            if !with.is_empty() {
                walk.add_specs("uv", Eco::PyPi, Kind::Runner, &with, &s, split_py_spec);
            }
        }
        _ => {}
    }
}

fn parse_poetry(args: &[String], walk: &mut Walk) {
    let (verb, rest) = first_verb(args);
    let s = scan(rest, &[]);
    match verb.as_deref() {
        Some("add") => named_or_unparsed(walk, "poetry", Eco::PyPi, Kind::Named, &s, split_py_spec, false),
        Some("install") => walk.add("poetry", Eco::PyPi, vec![], Kind::Bare, Some(&s)),
        Some("update") => walk.add("poetry", Eco::PyPi, vec![], Kind::Named, Some(&s)),
        Some("self") if s.positional.first().is_some_and(|w| w == "add") => {
            let specs = s.positional[1..].to_vec();
            walk.add_specs("poetry", Eco::PyPi, Kind::Global, &specs, &s, split_py_spec);
        }
        _ => {}
    }
}

fn parse_cargo(args: &[String], walk: &mut Walk) {
    let args: Vec<String> = args.iter().filter(|w| !w.starts_with('+')).cloned().collect();
    let (verb, rest) = first_verb(&args);
    let s = scan(rest, &["-f", "--force", "--dev", "--build", "--locked", "--no-default-features", "--all-features", "--optional"]);
    if s.help() {
        return;
    }
    let kind = match verb.as_deref() {
        Some("install" | "binstall") => Kind::Global,
        Some("add") => Kind::Named,
        _ => return,
    };
    if let Some(url) = s.value(&["--git"]) {
        walk.add("cargo", Eco::Crates, vec![split_plain(url)], Kind::Source, Some(&s));
    } else if let Some(path) = s.value(&["--path"]) {
        walk.add("cargo", Eco::Crates, vec![split_plain(path)], Kind::Local, Some(&s));
    } else if !s.positional.is_empty() {
        let version = s.value(&["--version", "--vers"]).map(str::to_string);
        let pkgs: Vec<Pkg> = s
            .positional
            .iter()
            .map(|w| {
                let mut p = split_at_spec(w);
                if p.version.is_none() {
                    p.version.clone_from(&version);
                }
                p
            })
            .collect();
        walk.add("cargo", Eco::Crates, pkgs, kind, Some(&s));
    }
}

fn parse_go(args: &[String], walk: &mut Walk) {
    let (verb, rest) = first_verb(args);
    let s = scan(rest, &["-u", "-t", "-d", "-v", "-x"]);
    match verb.as_deref() {
        Some("install" | "get") => {
            let kind = if verb.as_deref() == Some("get") { Kind::Named } else { Kind::Global };
            // `go install ./cmd/x` builds the project's own code.
            let remote: Vec<Pkg> = s.positional.iter().filter(|w| !looks_local(w)).map(|w| split_at_spec(w)).collect();
            if !remote.is_empty() {
                walk.add("go", Eco::Go, remote, kind, Some(&s));
            }
        }
        Some("run") => {
            let remote: Vec<Pkg> = s.positional.iter().filter(|w| w.contains('@') && !looks_local(w)).map(|w| split_at_spec(w)).collect();
            if !remote.is_empty() {
                walk.add("go", Eco::Go, remote, Kind::Runner, Some(&s));
            }
        }
        _ => {}
    }
}

fn parse_os(program: &str, args: &[String], walk: &mut Walk) {
    let manager: &'static str = match program {
        "winget" => "winget",
        "choco" | "cinst" => "choco",
        "scoop" => "scoop",
        "brew" => "brew",
        "apt" => "apt",
        "apt-get" => "apt-get",
        "aptitude" => "aptitude",
        "dnf" => "dnf",
        "yum" => "yum",
        "zypper" => "zypper",
        "apk" => "apk",
        "snap" => "snap",
        "flatpak" => "flatpak",
        "pacman" => "pacman",
        _ => "nix-env",
    };
    let s = scan(args, &["-y", "--yes", "-e", "--exact", "-h", "-q", "--quiet", "--silent", "-S"]);
    if s.help() {
        return;
    }
    let os = |walk: &mut Walk, names: Vec<String>| {
        walk.add(manager, Eco::Os, names.iter().map(|n| split_plain(n)).collect(), Kind::Os, Some(&s));
    };
    if program == "pacman" {
        let installs = s.flags.iter().any(|f| {
            let body = f.trim_start_matches('-');
            (f.starts_with('-') && !f.starts_with("--") && body.starts_with('S') && !body.contains('s') && !body.contains('i') && !body.contains('c')) || body.starts_with('U') || f == "--sync"
        });
        if installs {
            os(walk, s.positional.clone());
        }
        return;
    }
    if program == "nix-env" {
        if s.flags.iter().any(|f| f == "-i" || f == "--install" || f == "-iA") || s.has(&["-iA"]) {
            let mut names = s.positional.clone();
            names.extend(s.values_of(&["-iA"]));
            os(walk, names);
        }
        return;
    }
    if program == "cinst" {
        os(walk, s.positional.clone());
        return;
    }
    let Some(verb) = s.positional.first().map(|w| w.to_lowercase()) else { return };
    let verbs: &[&str] = match program {
        "winget" => &["install", "add", "upgrade", "update"],
        "choco" | "scoop" => &["install", "upgrade", "update"],
        "brew" => &["install", "reinstall", "upgrade", "tap"],
        "apt" | "apt-get" | "aptitude" => &["install", "reinstall", "upgrade", "dist-upgrade", "full-upgrade", "build-dep"],
        "apk" => &["add"],
        _ => &["install", "update", "upgrade"],
    };
    if !verbs.contains(&verb.as_str()) {
        return;
    }
    // `brew update` and `scoop update` with no name refresh a list; `apt upgrade` doesn't.
    if s.positional.len() == 1 && verb == "update" && matches!(program, "brew" | "scoop" | "winget") {
        return;
    }
    let mut names: Vec<String> = s.positional[1..].to_vec();
    names.extend(s.values_of(&["--id", "--name"]));
    os(walk, names);
}

pub(crate) fn parse_command(cmd: &str) -> Parsed {
    let lx = lex(cmd);
    let mut walk = Walk { parsed: Parsed::default(), cwd: None };
    if lx.broken {
        // Quotes that don't close: don't trust the split, but don't miss the install.
        if let Some(mgr) = mentions_verb(cmd) {
            walk.add(mgr, eco_of(mgr), vec![], Kind::Unparsed, None);
        }
        return walk.parsed;
    }
    walk_lexed(&lx, &mut walk, 0);
    walk.parsed
}

/// The installs in a command line. Registry lookups are the async gate's job:
/// `classify_risk` is sync. (The gate uses [`parse_command`], which also says what
/// else the line runs.)
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn parse_installs(cmd: &str) -> Vec<Install> {
    parse_command(cmd).installs
}

// ── Looking at the folder ───────────────────────────────────────────────────

async fn file_exists(remote: Option<&crate::environment::Remote>, path: &Path) -> bool {
    match remote {
        Some(r) => r.env.stat(&path.to_string_lossy()).await.is_ok(),
        None => path.exists(),
    }
}

async fn read_small(remote: Option<&crate::environment::Remote>, path: &Path) -> Option<String> {
    const MAX: usize = 256 * 1024;
    match remote {
        Some(r) => r.env.read_up_to(&path.to_string_lossy(), MAX).await.ok().map(|b| String::from_utf8_lossy(&b).into_owned()),
        None => {
            use std::io::Read;
            let mut buf = Vec::new();
            std::fs::File::open(path).ok()?.take(MAX as u64).read_to_end(&mut buf).ok()?;
            Some(String::from_utf8_lossy(&buf).into_owned())
        }
    }
}

fn with_parents(dir: &Path) -> impl Iterator<Item = &Path> {
    // Not in tests: a temp folder's parents are this machine's home folder.
    dir.ancestors().take(if cfg!(test) { 1 } else { MAX_PARENTS + 1 })
}

fn install_dir(base: &Path, i: &Install) -> PathBuf {
    match &i.dir {
        Some(d) => base.join(d),
        None => base.to_path_buf(),
    }
}

async fn has_lockfile(remote: Option<&crate::environment::Remote>, dir: &Path, manager: &str) -> bool {
    let names: &[&str] = match manager {
        "npm" => &["package-lock.json", "npm-shrinkwrap.json"],
        "pnpm" => &["pnpm-lock.yaml"],
        "yarn" => &["yarn.lock"],
        "bun" => &["bun.lock", "bun.lockb"],
        "uv" => &["uv.lock"],
        "poetry" => &["poetry.lock"],
        "bundle" => &["Gemfile.lock"],
        _ => &[],
    };
    for d in with_parents(dir) {
        for n in names {
            if file_exists(remote, &d.join(n)).await {
                return true;
            }
        }
    }
    false
}

/// A runner naming something already in `node_modules/.bin` fetches nothing:
/// `npx tsc` in a project with TypeScript is the project's own tool.
async fn runner_is_local(remote: Option<&crate::environment::Remote>, dir: &Path, i: &Install) -> bool {
    if i.kind != Kind::Runner || i.eco != Eco::Npm || i.explicit_package || i.names.len() != 1 || i.names[0].version.is_some() {
        return false;
    }
    let bin = &i.names[0].name;
    if bin.contains(['/', '\\', '@']) {
        return false;
    }
    for d in with_parents(dir) {
        let base = d.join("node_modules").join(".bin");
        if file_exists(remote, &base.join(bin)).await || file_exists(remote, &base.join(format!("{bin}.cmd"))).await {
            return true;
        }
    }
    false
}

fn official_registry(url: &str) -> bool {
    let u = url.trim().trim_matches(|c| c == '"' || c == '\'').trim_end_matches('/').to_lowercase();
    matches!(u.as_str(), "https://registry.npmjs.org" | "http://registry.npmjs.org" | "https://registry.yarnpkg.com" | "https://pypi.org/simple" | "https://pypi.python.org/simple" | "")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NpmPrivacy {
    Public,
    /// A token, or a registry for one scope. On npm only `@scope/x` can be private
    /// (it 404s to anyone asking without the token), so plain names are still public:
    /// a publisher's `~/.npmrc` must not switch the check off for everything.
    ScopedOnly,
    All,
}

fn npmrc_privacy(text: &str) -> NpmPrivacy {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#') && !l.starts_with(';'))
        .map(|l| {
            let lower = l.to_lowercase();
            if lower.contains("_authtoken") || lower.contains("_auth=") || lower.contains("_password") {
                return NpmPrivacy::ScopedOnly;
            }
            match lower.split_once('=') {
                Some((k, v)) if k.trim() == "registry" && !official_registry(v) => NpmPrivacy::All,
                Some((k, _)) if k.trim().ends_with(":registry") => NpmPrivacy::ScopedOnly,
                _ => NpmPrivacy::Public,
            }
        })
        .max()
        .unwrap_or(NpmPrivacy::Public)
}

fn npmrc_covers(text: &str, i: &Install) -> bool {
    match npmrc_privacy(text) {
        NpmPrivacy::All => true,
        NpmPrivacy::ScopedOnly => i.names.iter().any(|p| p.name.starts_with('@')),
        NpmPrivacy::Public => false,
    }
}

fn env_value(key: &str) -> Option<String> {
    let session = crate::shell_session::env_overrides();
    match session.get(key) {
        Some(v) => v.clone(),
        None => std::env::var(key).ok(),
    }
    .filter(|v| !v.trim().is_empty())
}

/// Not in tests: what this machine's `~/.npmrc` says mustn't change their results.
fn home_dir() -> Option<PathBuf> {
    if cfg!(test) {
        None
    } else {
        dirs::home_dir()
    }
}

/// Does this project install from somewhere that isn't the public registry? Then a
/// public lookup would leak its package names, and a 404 from it would mean nothing.
/// Unknowable in full (`.npmrc` can live anywhere npm is told), so it reads the usual
/// places; a wrong "no" still only costs a card or a refusal the user can route around.
async fn uses_private_registry(remote: Option<&crate::environment::Remote>, dir: &Path, i: &Install) -> bool {
    if i.registry_flag {
        return true;
    }
    let mut project_files: Vec<(&str, fn(&str) -> bool)> = Vec::new();
    let mut home_files: Vec<PathBuf> = Vec::new();
    let home = home_dir();
    match i.eco {
        Eco::Npm => {
            for k in ["npm_config_registry", "NPM_CONFIG_REGISTRY", "YARN_NPM_REGISTRY_SERVER", "pnpm_config_registry"] {
                if env_value(k).is_some_and(|v| !official_registry(&v)) {
                    return true;
                }
            }
            for d in with_parents(dir) {
                if read_small(remote, &d.join(".npmrc")).await.is_some_and(|t| npmrc_covers(&t, i)) {
                    return true;
                }
            }
            project_files.push((".yarnrc.yml", |t| t.contains("npmRegistryServer") || t.contains("npmScopes") || t.contains("npmAuthToken")));
            project_files.push((".yarnrc", |t| t.lines().any(|l| l.trim_start().starts_with("registry "))));
            project_files.push(("bunfig.toml", |t| t.contains("registry")));
            if let Some(h) = &home {
                home_files.push(h.join(".npmrc"));
            }
        }
        Eco::PyPi => {
            for k in ["PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX", "UV_EXTRA_INDEX_URL", "POETRY_REPOSITORIES"] {
                if env_value(k).is_some_and(|v| !official_registry(&v)) {
                    return true;
                }
            }
            project_files.push(("pip.conf", |t| t.contains("index-url") || t.contains("index_url")));
            project_files.push(("pip.ini", |t| t.contains("index-url") || t.contains("index_url")));
            project_files.push(("uv.toml", |t| t.contains("index")));
            project_files.push(("pyproject.toml", |t| t.contains("tool.uv.index") || t.contains("tool.poetry.source") || t.contains("index-url")));
            if let Some(h) = &home {
                home_files.push(h.join(".config").join("pip").join("pip.conf"));
                home_files.push(h.join(".pip").join("pip.conf"));
                home_files.push(h.join("AppData").join("Roaming").join("pip").join("pip.ini"));
            }
        }
        Eco::Crates => {
            project_files.push((".cargo/config.toml", |t| t.contains("[registries") || t.contains("[source")));
            if let Some(h) = &home {
                home_files.push(h.join(".cargo").join("config.toml"));
            }
        }
        _ => return false,
    }
    for d in with_parents(dir) {
        for (name, check) in &project_files {
            if let Some(text) = read_small(remote, &d.join(name)).await {
                if check(&text) {
                    return true;
                }
            }
        }
    }
    // The user's own config is on THIS machine only when the run is.
    if remote.is_none() {
        for f in home_files {
            if let Some(text) = read_small(None, &f).await {
                let private = match i.eco {
                    Eco::Npm => npmrc_covers(&text, i),
                    Eco::Crates => text.contains("[registries") || text.contains("[source"),
                    _ => text.contains("index-url") || text.contains("index_url"),
                };
                if private {
                    return true;
                }
            }
        }
    }
    false
}

/// A name in a workspace project may be a sibling package no registry has heard of.
async fn in_js_workspace(remote: Option<&crate::environment::Remote>, dir: &Path) -> bool {
    for d in with_parents(dir) {
        if file_exists(remote, &d.join("pnpm-workspace.yaml")).await {
            return true;
        }
        if read_small(remote, &d.join("package.json")).await.is_some_and(|t| t.contains("\"workspaces\"")) {
            return true;
        }
    }
    false
}

// ── Lookups ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Existence {
    Yes,
    /// A clean 404 from the registry itself. Nothing else means this.
    No,
    Unknown,
}

/// What the lookups found. `Unknown` and `None` everywhere is a failed lookup, which
/// still asks and is never treated as "doesn't exist".
#[derive(Debug, Clone)]
pub(crate) struct Facts {
    pub exists: Existence,
    /// The `MAL-` id OSV lists it under.
    pub malicious: Option<String>,
    /// Age in hours of the version that would install.
    pub published_hours: Option<i64>,
    /// It's the package itself that's new, not just its latest version.
    pub brand_new: bool,
    /// `modified` was old enough not to need the full document. Days.
    pub last_changed_days: Option<i64>,
    pub downloads: Option<(u64, &'static str)>,
    pub install_script: Option<bool>,
    /// PyPI has only a source build for this version.
    pub no_wheel: bool,
    /// Asked for a version the registry doesn't list.
    pub version_missing: bool,
}

impl Default for Facts {
    fn default() -> Self {
        Self {
            exists: Existence::Unknown,
            malicious: None,
            published_hours: None,
            brand_new: false,
            last_changed_days: None,
            downloads: None,
            install_script: None,
            no_wheel: false,
            version_missing: false,
        }
    }
}

impl Facts {
    fn young(&self) -> bool {
        self.published_hours.is_some_and(|h| h < MIN_AGE_DAYS * 24)
    }
}

#[async_trait::async_trait]
pub(crate) trait Lookup: Send + Sync {
    async fn check(&self, eco: Eco, name: &str, version: Option<&str>) -> Facts;
}

/// npm's rule, plus the upper case older packages still have.
pub(crate) fn valid_npm_name(name: &str) -> bool {
    fn part(s: &str) -> bool {
        !s.is_empty()
            && !s.starts_with('.')
            && !s.starts_with('_')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~'))
    }
    if name.is_empty() || name.chars().count() > 214 {
        return false;
    }
    match name.strip_prefix('@') {
        Some(rest) => matches!(rest.split_once('/'), Some((scope, pkg)) if part(scope) && part(pkg)),
        None => part(name),
    }
}

/// PEP 508.
pub(crate) fn valid_pypi_name(name: &str) -> bool {
    let cs: Vec<char> = name.chars().collect();
    !cs.is_empty()
        && cs.len() <= 214
        && cs.first().is_some_and(char::is_ascii_alphanumeric)
        && cs.last().is_some_and(char::is_ascii_alphanumeric)
        && cs.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// crates.io's rule.
pub(crate) fn valid_crate_name(name: &str) -> bool {
    let cs: Vec<char> = name.chars().collect();
    !cs.is_empty() && cs.len() <= 64 && cs[0].is_ascii_alphabetic() && cs.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

/// The registry URLs for a name, or `None` when it isn't a valid name: text a page
/// talked the model into can't become a request to some other path.
pub(crate) fn npm_doc_url(name: &str) -> Option<String> {
    valid_npm_name(name).then(|| format!("https://registry.npmjs.org/{}", name.replace('/', "%2F")))
}
pub(crate) fn npm_downloads_url(name: &str) -> Option<String> {
    // The downloads API takes a scoped name with its slash.
    valid_npm_name(name).then(|| format!("https://api.npmjs.org/downloads/point/last-week/{name}"))
}
pub(crate) fn pypi_url(name: &str) -> Option<String> {
    valid_pypi_name(name).then(|| format!("https://pypi.org/pypi/{name}/json"))
}
pub(crate) fn crates_url(name: &str) -> Option<String> {
    valid_crate_name(name).then(|| format!("https://crates.io/api/v1/crates/{name}"))
}

const NPM_ABBREVIATED: &str = "application/vnd.npm.install-v1+json";

fn client() -> Option<&'static reqwest::Client> {
    static CLIENT: std::sync::OnceLock<Option<reqwest::Client>> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(LOOKUP_TIMEOUT)
                .connect_timeout(LOOKUP_TIMEOUT)
                // crates.io answers 403 with no User-Agent, and its crawler policy
                // asks for one that names the app and a way to reach it.
                .user_agent(format!("CyberNeurova-Desktop/{} (https://cyberneurova.ai)", crate::api::app_version()))
                // A registry may tidy a name (PyPI), but a lookup never leaves its host.
                .redirect(reqwest::redirect::Policy::custom(|attempt| {
                    let same = attempt.previous().first().and_then(|u| u.host_str()) == attempt.url().host_str();
                    if same && attempt.previous().len() < 3 {
                        attempt.follow()
                    } else {
                        attempt.stop()
                    }
                }))
                .build()
                .ok()
        })
        .as_ref()
}

enum Fetched {
    Found(Value),
    NotFound,
    Failed,
}

async fn read_bounded(mut resp: reqwest::Response) -> Option<Value> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if body.len() + chunk.len() > MAX_BODY {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).ok()
}

async fn fetch(url: &str, accept: Option<&str>) -> Fetched {
    let Some(http) = client() else { return Fetched::Failed };
    let mut req = http.get(url);
    if let Some(a) = accept {
        req = req.header(reqwest::header::ACCEPT, a);
    }
    // One more try after a dropped connection: a single network blip otherwise turns
    // a package that plainly doesn't exist into "Couldn't check" and a card.
    let again = req.try_clone();
    let resp = match (req.send().await, again) {
        (Ok(r), _) => r,
        (Err(_), Some(again)) => {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let Ok(r) = again.send().await else { return Fetched::Failed };
            r
        }
        (Err(_), None) => return Fetched::Failed,
    };
    let asked_host = url::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_string));
    let same_host = resp.url().host_str().map(str::to_string) == asked_host;
    match resp.status().as_u16() {
        404 if same_host => Fetched::NotFound,
        200 if same_host => read_bounded(resp).await.map_or(Fetched::Failed, Fetched::Found),
        _ => Fetched::Failed,
    }
}

fn hours_since(stamp: &str) -> Option<i64> {
    let t = chrono::DateTime::parse_from_rfc3339(stamp).ok()?;
    Some((chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_hours().max(0))
}

/// crates.io's policy is at most one request a second. Waits for its turn, and gives
/// up on the facts rather than hold a card back.
async fn crates_turn() -> bool {
    static NEXT: std::sync::Mutex<Option<tokio::time::Instant>> = std::sync::Mutex::new(None);
    let now = tokio::time::Instant::now();
    let wait = {
        let mut g = NEXT.lock().unwrap_or_else(|p| p.into_inner());
        let at = g.filter(|t| *t > now).unwrap_or(now);
        if at.duration_since(now) > Duration::from_secs(2) {
            return false;
        }
        *g = Some(at + Duration::from_secs(1));
        at.duration_since(now)
    };
    tokio::time::sleep(wait).await;
    true
}

/// `exists` and what the registry says, one registry per function.
async fn npm_facts(name: &str, version: Option<&str>) -> Facts {
    let mut f = Facts::default();
    let Some(url) = npm_doc_url(name) else { return f };
    let doc = match fetch(&url, Some(NPM_ABBREVIATED)).await {
        Fetched::Found(d) => d,
        Fetched::NotFound => {
            f.exists = Existence::No;
            return f;
        }
        Fetched::Failed => return f,
    };
    let latest = doc["dist-tags"]["latest"].as_str().map(str::to_string);
    let Some(latest) = latest else { return f };
    f.exists = Existence::Yes;
    let exact = version.filter(|v| v.chars().next().is_some_and(|c| c.is_ascii_digit()) && !v.contains(['x', '*', ' ', '|']));
    let target = exact.unwrap_or(&latest).to_string();
    match doc["versions"].get(&target) {
        Some(v) => f.install_script = Some(v["hasInstallScript"].as_bool().unwrap_or(false)),
        None => f.version_missing = exact.is_some(),
    }
    let modified_days = doc["modified"].as_str().and_then(hours_since).map(|h| h / 24);
    if modified_days.is_some_and(|d| d > RECENT_MODIFIED_DAYS) {
        // `modified` covers every version: nothing here can be younger than that.
        f.last_changed_days = modified_days;
    } else if let Fetched::Found(full) = fetch(&url, None).await {
        f.published_hours = full["time"][&target].as_str().and_then(hours_since);
        f.brand_new = full["time"]["created"].as_str().and_then(hours_since).is_some_and(|h| h < MIN_AGE_DAYS * 24);
    }
    if let Some(url) = npm_downloads_url(name) {
        if let Fetched::Found(d) = fetch(&url, None).await {
            f.downloads = d["downloads"].as_u64().map(|n| (n, "last week"));
        }
    }
    f
}

async fn pypi_facts(name: &str, version: Option<&str>) -> Facts {
    let mut f = Facts::default();
    let Some(url) = pypi_url(name) else { return f };
    let doc = match fetch(&url, None).await {
        Fetched::Found(d) => d,
        Fetched::NotFound => {
            f.exists = Existence::No;
            return f;
        }
        Fetched::Failed => return f,
    };
    f.exists = Existence::Yes;
    let latest = doc["info"]["version"].as_str().unwrap_or_default().to_string();
    let target = version.unwrap_or(&latest).to_string();
    let files = doc["releases"][&target].as_array();
    match files {
        Some(files) if !files.is_empty() => {
            f.published_hours = files.iter().filter_map(|x| x["upload_time_iso_8601"].as_str()).filter_map(hours_since).max();
            f.no_wheel = !files.iter().any(|x| x["packagetype"].as_str() == Some("bdist_wheel"));
        }
        _ => f.version_missing = version.is_some(),
    }
    f.brand_new = doc["releases"]
        .as_object()
        .is_some_and(|all| all.values().flat_map(|r| r.as_array().into_iter().flatten()).filter_map(|x| x["upload_time_iso_8601"].as_str()).filter_map(hours_since).max().is_some_and(|h| h < MIN_AGE_DAYS * 24));
    f
}

async fn crates_facts(name: &str, version: Option<&str>) -> Facts {
    let mut f = Facts::default();
    let Some(url) = crates_url(name) else { return f };
    if !crates_turn().await {
        return f;
    }
    let doc = match fetch(&url, None).await {
        Fetched::Found(d) => d,
        Fetched::NotFound => {
            f.exists = Existence::No;
            return f;
        }
        Fetched::Failed => return f,
    };
    f.exists = Existence::Yes;
    f.downloads = doc["crate"]["recent_downloads"].as_u64().map(|n| (n, "in the last 90 days"));
    f.brand_new = doc["crate"]["created_at"].as_str().and_then(hours_since).is_some_and(|h| h < MIN_AGE_DAYS * 24);
    let newest = doc["crate"]["max_stable_version"].as_str().or_else(|| doc["crate"]["newest_version"].as_str()).unwrap_or_default();
    let exact = version.filter(|v| v.chars().next().is_some_and(|c| c.is_ascii_digit()));
    let target = exact.unwrap_or(newest);
    let found = doc["versions"].as_array().and_then(|vs| vs.iter().find(|v| v["num"].as_str() == Some(target)));
    match found {
        Some(v) => f.published_hours = v["created_at"].as_str().and_then(hours_since),
        None => f.version_missing = exact.is_some(),
    }
    f
}

/// A `MAL-` id for this package, if OSV lists one. Only the first page: `MAL-` records
/// are few and a package has more than 1,000 vulnerabilities almost never.
async fn osv_malicious(eco: Eco, name: &str) -> Option<String> {
    let ecosystem = eco.osv()?;
    let http = client()?;
    let resp = http
        .post("https://api.osv.dev/v1/query")
        .json(&json!({ "package": { "name": name, "ecosystem": ecosystem } }))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let doc = read_bounded(resp).await?;
    mal_id_in(&doc)
}

pub(crate) fn mal_id_in(doc: &Value) -> Option<String> {
    doc["vulns"].as_array()?.iter().find_map(|v| {
        let id = v["id"].as_str().unwrap_or_default();
        if id.starts_with("MAL-") {
            return Some(id.to_string());
        }
        v["aliases"].as_array()?.iter().filter_map(|a| a.as_str()).find(|a| a.starts_with("MAL-")).map(str::to_string)
    })
}

/// The real thing. Every request is bounded by [`LOOKUP_TIMEOUT`]. Never called from
/// tests except the `#[ignore]` live ones.
pub(crate) struct HttpLookup;

#[async_trait::async_trait]
impl Lookup for HttpLookup {
    async fn check(&self, eco: Eco, name: &str, version: Option<&str>) -> Facts {
        let registry = async {
            match eco {
                Eco::Npm => npm_facts(name, version).await,
                Eco::PyPi => pypi_facts(name, version).await,
                Eco::Crates => crates_facts(name, version).await,
                _ => Facts::default(),
            }
        };
        let (mut facts, malicious) = tokio::join!(registry, osv_malicious(eco, name));
        facts.malicious = malicious;
        facts
    }
}

// ── The card ────────────────────────────────────────────────────────────────

fn plural(n: i64, one: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {one}s")
    }
}

fn ago(hours: i64) -> String {
    if hours < 24 {
        return if hours < 1 { "less than an hour".to_string() } else { plural(hours, "hour") };
    }
    let days = hours / 24;
    if days < 60 {
        plural(days, "day")
    } else if days < 730 {
        plural(days / 30, "month")
    } else {
        plural(days / 365, "year")
    }
}

fn grouped(n: u64) -> String {
    let digits: Vec<char> = n.to_string().chars().collect();
    let mut out = String::new();
    for (i, c) in digits.iter().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(*c);
    }
    out
}

fn manager_phrase(i: &Install) -> String {
    match i.eco {
        Eco::Npm if i.manager == "npm" || i.manager == "npx" => "from npm".to_string(),
        Eco::PyPi if i.manager == "pip" => "from PyPI".to_string(),
        Eco::Crates => "from crates.io".to_string(),
        Eco::Os | Eco::PowerShell => format!("with {}", i.manager),
        _ => format!("from {} with {}", i.eco.registry_label(), i.manager),
    }
}

/// Up to three plain facts about one package.
fn fact_lines(i: &Install, facts: Option<&Facts>, private: bool) -> Vec<String> {
    let mut out = Vec::new();
    if private {
        out.push("From your private registry, so not checked.".to_string());
    } else if let Some(f) = facts {
        if f.exists == Existence::No {
            out.push(format!("Not found on {}: it may be a package in this workspace.", i.eco.registry_label()));
        } else if f.exists == Existence::Unknown && matches!(i.eco, Eco::Npm | Eco::PyPi | Eco::Crates) {
            out.push("Couldn't check this package.".to_string());
        }
        if f.version_missing {
            out.push("That version isn't listed.".to_string());
        }
        match f.published_hours {
            Some(h) if f.brand_new => out.push(format!("Published {} ago.", ago(h))),
            Some(h) => out.push(format!("Newest version published {} ago.", ago(h))),
            None => {
                if let Some(d) = f.last_changed_days {
                    out.push(format!("Last changed {} ago.", ago(d * 24)));
                }
            }
        }
        if let Some((n, window)) = f.downloads {
            out.push(if n == 1 { format!("1 download {window}.") } else { format!("{} downloads {window}.", grouped(n)) });
        }
        if f.install_script == Some(true) {
            out.push("Runs an install script: skipped.".to_string());
        }
        if f.no_wheel {
            out.push("No ready-made build, so it may not install.".to_string());
        }
    }
    if i.eco == Eco::Crates {
        out.push("Its build.rs, if it has one, runs when it's built.".to_string());
    }
    out.truncate(3);
    out
}

fn bold_names(names: &[String]) -> String {
    let shown: Vec<String> = names.iter().take(MAX_CARD_NAMES).map(|n| format!("**{n}**")).collect();
    let more = names.len().saturating_sub(MAX_CARD_NAMES);
    let mut text = match shown.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [a, b] => format!("{a} and {b}"),
        many => format!("{} and {}", many[..many.len() - 1].join(", "), many[many.len() - 1]),
    };
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    text
}

fn sentence(i: &Install, unlocked_bare: bool) -> String {
    let names: Vec<String> = i.names.iter().map(|p| p.name.clone()).collect();
    let list = bold_names(&names);
    let from = manager_phrase(i);
    match i.kind {
        Kind::Bare if unlocked_bare => format!("Install what this project lists {from}. There's no lockfile, so versions aren't pinned."),
        Kind::Bare | Kind::Frozen => format!("Install what this project lists {from}."),
        Kind::Named if names.is_empty() => format!("Update this project's packages {from}."),
        Kind::Named => format!("Install {list} {from} into this project."),
        Kind::Global if names.is_empty() => format!("Update packages {from} on this computer."),
        Kind::Global => format!("Install {list} {from} on this computer."),
        Kind::Runner => format!("Download and run {list} {from}, one time."),
        Kind::Os if names.is_empty() => format!("Change the installed programs on this computer {from}."),
        Kind::Os => format!("Install {list} {from} on this computer."),
        Kind::Source => format!("Install {list} with {}. It doesn't come from a registry, so nothing here can check it.", i.manager),
        Kind::Local => format!("Install {list} from this computer with {}.", i.manager),
        Kind::Listed => format!("Install the packages listed in {list} {from}."),
        Kind::Rebuild => format!("Run the build scripts of the packages installed here, with {}.", i.manager),
        Kind::Unparsed if names.is_empty() => format!("Run a command that looks like an install with {}. Which package it picks can't be read from the command.", i.manager),
        Kind::Unparsed => format!("Run a command that installs {list} with {}. The real name is only known when it runs.", i.manager),
    }
}

/// One entry on a card.
struct Entry<'a> {
    install: &'a Install,
    private: bool,
    unlocked_bare: bool,
    facts: Vec<Facts>,
}

fn card_body(entries: &[Entry<'_>]) -> String {
    let mut parts = Vec::new();
    for e in entries {
        let mut line = sentence(e.install, e.unlocked_bare);
        // Facts are per package. With several, the first few that have something
        // to say are named, so the card stays readable.
        if e.install.names.len() == 1 || e.private {
            let facts = fact_lines(e.install, e.facts.first(), e.private);
            if !facts.is_empty() {
                line.push(' ');
                line.push_str(&facts.join(" "));
            }
        } else {
            for (p, f) in e.install.names.iter().zip(e.facts.iter()).take(MAX_CARD_NAMES) {
                let facts = fact_lines(e.install, Some(f), false);
                if !facts.is_empty() {
                    line.push_str(&format!("\n{}: {}", p.name, facts.join(" ")));
                }
            }
        }
        parts.push(line);
    }
    parts.join("\n")
}

// ── The gate ────────────────────────────────────────────────────────────────

/// What the gate remembers for a run. `chat_grant` also lives in the chat's
/// `LoopMemory`; approvals are per package and folder for this run only.
#[derive(Default)]
pub(crate) struct PackageState {
    pub granted: HashSet<String>,
    pub declined: HashSet<String>,
    pub scripts_granted: HashSet<String>,
    pub scripts_declined: HashSet<String>,
    pub chat_grant: bool,
    pub cache: HashMap<String, Facts>,
}

#[derive(Debug, PartialEq)]
pub(crate) enum Verdict {
    /// Not an install: carry on as if this gate weren't here.
    NotInvolved,
    Proceed {
        /// The user answered a card about this call.
        asked: bool,
        /// Nothing but installs (and `cd`) in it, so that answer covers the whole
        /// call and Ask mode needn't raise a second card.
        only_installs: bool,
    },
    Refused(Value),
    Deferred(String),
}

fn refused_missing(names: &[(String, Eco)]) -> Value {
    let list = names.iter().map(|(n, e)| format!("{n} on {}", e.registry_label())).collect::<Vec<_>>().join(", ");
    json!({
        "error": format!("No package with this name exists: {list}."),
        "note": "Nothing was installed. This name doesn't exist. Don't guess another name, and don't try a similar one: invented names are how malicious packages get installed. Find the real name in the project's own docs or ask the user.",
    })
}

fn refused_malicious(name: &str, id: &str) -> Value {
    json!({
        "error": format!("{name} is listed as malicious ({id})."),
        "note": "Nothing was installed. Don't install it under another name or from another source, and don't look for a way around this. Tell the user.",
    })
}

fn declined_note() -> Value {
    json!({
        "error": "denied by user",
        "note": "The user DECLINED this install. Nothing was installed. Don't install it another way (a different manager, a download, a script), and don't suggest ways to. Say briefly that you won't, then carry on with any parts of the task that don't need it, or stop. Only try again if the user asks again.",
    })
}

fn unattended_note(what: &str, command: &str) -> Value {
    json!({
        "error": format!("Nobody is here to approve this install: {what}"),
        "note": format!(
            "Nothing was installed. This run can't ask anyone, so it can't add packages. Don't try another way in. Finish what doesn't need it, then say in your reply which package the task needs and why, and give this command for the user to run or approve later: {command}"
        ),
    })
}

fn split_note() -> Value {
    json!({
        "error": "Run the install on its own, in its own call, then run the rest.",
        "note": "Nothing ran. Install scripts are off for installs, and that setting would also skip this command's prebuild and postbuild steps. Send the install first, then the other command.",
    })
}

fn scripts_stay_off_note(command: &str) -> Value {
    json!({
        "error": "Install scripts stay off, even in this mode.",
        "note": format!("Nothing ran. The app doesn't let install scripts run without a person saying yes, and this mode doesn't ask. Tell the user the task needs them, and give this command for them to run in their own terminal: {command}"),
    })
}

/// Words a command can use to turn scripts back on. Not a boundary (see the top of
/// this file), but saying it outright is the common way, and it then asks.
fn overrides_scripts(cmd: &str) -> bool {
    let c = cmd.to_lowercase();
    ["ignore-scripts=false", "--no-ignore-scripts", "ignore_scripts=false", "ignore_scripts='false'", "ignore_scripts = 'false'", "enable_scripts=true", "enable-scripts", "enablescripts", "dangerously-allow-all-builds", "dangerouslyallowallbuilds", "pip_only_binary=:none:", "only-binary=:none:", "no-binary"]
        .iter()
        .any(|k| c.contains(k))
}

fn lenient_true(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

/// Ask on a card, off the async workers. A Stop ends the wait as a decline.
async fn ask(cfg: &HeadlessConfig, handler: &PermissionHandler, tool: &'static str, card: &str) -> PermissionDecision {
    let (h, s) = (handler.clone(), card.to_string());
    let mut asked = tokio::task::spawn_blocking(move || h(tool, &s));
    loop {
        tokio::select! {
            r = &mut asked => return r.unwrap_or(PermissionDecision::Deny),
            _ = tokio::time::sleep(Duration::from_millis(250)) => {
                if cfg.cancel.as_ref().is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                    return PermissionDecision::Deny;
                }
            }
        }
    }
}

fn key_for(i: &Install, name: &str, dir: &Path) -> String {
    format!("{:?}:{name}:{}", i.eco, dir.to_string_lossy())
}

/// Counts only: the kind of answer, never a name or a path.
fn count(outcome: &str, tier: &str) {
    #[cfg(not(test))]
    crate::api::analytics::record("package_guard", None, None, &[("outcome", outcome), ("tier", tier)]);
    #[cfg(test)]
    let _ = (outcome, tier);
}

fn command_of(tu: &ToolUse) -> Option<String> {
    let cmd = tu.args.get("command").or_else(|| tu.args.get("cmd")).and_then(|v| v.as_str())?;
    Some(cmd.trim().to_string())
}

/// Decide a `ShellExec` or `DevServer` call. Run it where the run's shell session
/// and working folder are in scope, so it sees what the command will see.
pub(crate) async fn gate(
    tu: &mut ToolUse,
    cfg: &HeadlessConfig,
    state: &mut PackageState,
    owner_away: bool,
    lookup: &dyn Lookup,
    notes: &mut Vec<String>,
) -> Verdict {
    let wants_scripts_arg = lenient_true(tu.args.get("allow_scripts"));
    if let Some(obj) = tu.args.as_object_mut() {
        obj.remove(ARG_SCRIPTS_OK);
        obj.remove(ARG_NEWEST_OK);
        obj.remove("allow_scripts");
    }
    let Some(command) = command_of(tu) else { return Verdict::NotInvolved };
    if tu.name == "DevServer" && !crate::tools::dev_server::is_change(&tu.args) {
        return Verdict::NotInvolved;
    }
    let parsed = parse_command(&command);
    if parsed.installs.is_empty() {
        return Verdict::NotInvolved;
    }

    let remote = crate::environment::current();
    let remote_ref = remote.as_ref();
    let base = base_dir(tu);

    // Sort out what really fetches: a runner on a local `.bin` doesn't, and a bare
    // install is declared when there's a lockfile.
    let mut entries: Vec<Entry<'_>> = Vec::new();
    let mut declared = false;
    let mut rebuild = false;
    let mut any_new = false;
    let mut dirs: Vec<PathBuf> = Vec::new();
    for i in &parsed.installs {
        let dir = install_dir(&base, i);
        if runner_is_local(remote_ref, &dir, i).await {
            continue;
        }
        match i.kind {
            Kind::Frozen => declared = true,
            Kind::Rebuild => rebuild = true,
            Kind::Bare if has_lockfile(remote_ref, &dir, i.manager).await => declared = true,
            _ => {
                any_new = true;
                let private = uses_private_registry(remote_ref, &dir, i).await;
                entries.push(Entry { install: i, private, unlocked_bare: i.kind == Kind::Bare, facts: Vec::new() });
            }
        }
        dirs.push(dir);
    }
    if dirs.is_empty() {
        return Verdict::NotInvolved;
    }
    let only_installs = !parsed.other_commands && !parsed.runs_scripts;

    // Scripts stay off for installs, and that also skips `prebuild`. It can't be
    // scoped to part of one shell line on every OS, so the line is split instead.
    if parsed.runs_scripts && (declared || any_new) {
        count("split", "any");
        return Verdict::Refused(split_note());
    }

    // Tier C, in every mode. Lookups run in parallel and are cached for the run.
    let mut wanted: Vec<(Eco, String, Option<String>)> = Vec::new();
    for e in &entries {
        if e.private || !matches!(e.install.kind, Kind::Named | Kind::Global | Kind::Runner) {
            continue;
        }
        for p in &e.install.names {
            let k = cache_key(e.install.eco, &p.name, p.version.as_deref());
            if !state.cache.contains_key(&k) && wanted.len() < MAX_LOOKUPS && e.install.eco.osv().is_some() {
                wanted.push((e.install.eco, p.name.clone(), p.version.clone()));
            }
        }
    }
    if !wanted.is_empty() {
        let found = futures::future::join_all(wanted.iter().map(|(eco, name, version)| lookup.check(*eco, name, version.as_deref()))).await;
        for ((eco, name, version), facts) in wanted.iter().zip(found) {
            state.cache.insert(cache_key(*eco, name, version.as_deref()), facts);
        }
    }
    let mut missing: Vec<(String, Eco)> = Vec::new();
    for e in &mut entries {
        let dir = install_dir(&base, e.install);
        let workspace = e.install.eco == Eco::Npm && in_js_workspace(remote_ref, &dir).await;
        for p in &e.install.names {
            let facts = state.cache.get(&cache_key(e.install.eco, &p.name, p.version.as_deref())).cloned().unwrap_or_default();
            if let Some(id) = &facts.malicious {
                count("refused_malicious", "C");
                notes.push(format!("Refused: {} is listed as malicious ({id}).", p.name));
                return Verdict::Refused(refused_malicious(&p.name, id));
            }
            if facts.exists == Existence::No && !e.install.uncertain && !workspace {
                missing.push((p.name.clone(), e.install.eco));
            }
            e.facts.push(facts);
        }
    }
    if !missing.is_empty() {
        count("refused_missing", "C");
        let list = missing.iter().map(|(n, e)| format!("{n} on {}", e.registry_label())).collect::<Vec<_>>().join(", ");
        notes.push(format!("Refused: no package named {list}."));
        return Verdict::Refused(refused_missing(&missing));
    }

    let wants_scripts = wants_scripts_arg || overrides_scripts(&command) || rebuild;
    let main_eco = parsed.installs.first().map_or(Eco::Npm, |i| i.eco);

    let unattended = cfg.permission == PermissionMode::Bypass || cfg.unattended_installs;
    if unattended {
        if wants_scripts {
            count("bypass_scripts_refused", "B");
            notes.push(format!("Install scripts stayed off, so this didn't run: {command}"));
            return Verdict::Refused(scripts_stay_off_note(&command));
        }
        count("bypass", if any_new { "B" } else { "A" });
        let why = if cfg.permission == PermissionMode::Bypass { "Bypass" } else { "sandboxed run" };
        notes.push(format!("Installing with no question asked ({why}), install scripts off: {command}"));
        // Nobody to warn about a new package, so the age limit would only fail it.
        if entries.iter().any(|e| e.facts.iter().any(Facts::young)) {
            set_arg(tu, ARG_NEWEST_OK);
        }
        return Verdict::Proceed { asked: false, only_installs };
    }

    // Tier B: one card for everything not yet answered in this call.
    let handler = cfg.permission_handler.clone();
    let mut asked = false;
    let mut newest_ok = false;
    let mut new_keys: Vec<String> = Vec::new();
    let mut card_entries: Vec<Entry<'_>> = Vec::new();
    let mut declined_hit = false;
    let mut young = false;
    let mut once_only = false;
    let chat_covered = |e: &Entry<'_>| matches!(e.install.kind, Kind::Named | Kind::Runner | Kind::Bare);
    for e in entries {
        let dir = install_dir(&base, e.install);
        let keys: Vec<String> = if e.install.names.is_empty() {
            vec![key_for(e.install, "(listed)", &dir)]
        } else {
            e.install.names.iter().map(|p| key_for(e.install, &p.name, &dir)).collect()
        };
        declined_hit |= keys.iter().any(|k| state.declined.contains(k));
        let is_young = e.facts.iter().any(Facts::young);
        // An approval doesn't reach a package under the minimum age: its warning is
        // the point, and "this chat" was about scaffolding, not about new releases.
        let granted = keys.iter().all(|k| state.granted.contains(k)) || (state.chat_grant && chat_covered(&e) && !is_young);
        if !granted {
            young |= is_young;
            once_only |= !chat_covered(&e);
            new_keys.extend(keys);
            card_entries.push(e);
        } else if is_young {
            // Answered "install newest anyway" earlier in this run.
            newest_ok = true;
        }
    }
    if declined_hit {
        count("declined_again", "B");
        return Verdict::Refused(declined_note());
    }
    if !card_entries.is_empty() {
        let body = card_body(&card_entries);
        let tool = if young {
            CARD_INSTALL_NEW
        } else if once_only {
            CARD_INSTALL_ONCE
        } else {
            CARD_INSTALL
        };
        let card = if young {
            format!("{body}\nPackages this new haven't had time to be checked by anyone. Its newest version is under {MIN_AGE_DAYS} days old.")
        } else {
            body
        };
        if owner_away {
            count("deferred", "B");
            return Verdict::Deferred(card);
        }
        let Some(h) = handler.as_ref() else {
            count("unattended", "B");
            return Verdict::Refused(unattended_note(&plain_card(&card), &command));
        };
        count("asked", if young { "B_new" } else { "B" });
        match ask(cfg, h, tool, &card).await {
            PermissionDecision::Allow => {
                state.granted.extend(new_keys);
                newest_ok |= young;
                asked = true;
            }
            PermissionDecision::AllowAlways => {
                state.granted.extend(new_keys);
                newest_ok |= young;
                asked = true;
                if tool == CARD_INSTALL {
                    state.chat_grant = true;
                    if let Some(m) = cfg.loop_memory.as_ref() {
                        m.lock().unwrap_or_else(|p| p.into_inner()).package_chat_grant = true;
                    }
                }
            }
            PermissionDecision::Deny => {
                count("declined", "B");
                state.declined.extend(new_keys);
                return Verdict::Refused(declined_note());
            }
            PermissionDecision::Refused => {
                count("unattended", "B");
                return Verdict::Refused(unattended_note(&plain_card(&card), &command));
            }
            PermissionDecision::Deferred => {
                count("deferred", "B");
                return Verdict::Deferred(card);
            }
        }
    } else if any_new {
        count("already_answered", "B");
    } else {
        count("declared", "A");
    }
    if newest_ok {
        set_arg(tu, ARG_NEWEST_OK);
    }

    // The second question: letting scripts or a source build run.
    if wants_scripts {
        let key = format!("{main_eco:?}:{}", base.to_string_lossy());
        if state.scripts_declined.contains(&key) {
            return Verdict::Refused(declined_note());
        }
        if !state.scripts_granted.contains(&key) {
            let card = scripts_card(&parsed.installs, rebuild);
            if owner_away {
                return Verdict::Deferred(card);
            }
            let Some(h) = handler.as_ref() else {
                return Verdict::Refused(unattended_note(&plain_card(&card), &command));
            };
            count("asked_scripts", "B");
            match ask(cfg, h, CARD_SCRIPTS, &card).await {
                PermissionDecision::Allow | PermissionDecision::AllowAlways => {
                    state.scripts_granted.insert(key);
                    asked = true;
                }
                PermissionDecision::Deny => {
                    state.scripts_declined.insert(key);
                    return Verdict::Refused(declined_note());
                }
                PermissionDecision::Refused => return Verdict::Refused(unattended_note(&plain_card(&card), &command)),
                PermissionDecision::Deferred => return Verdict::Deferred(card),
            }
        }
        set_arg(tu, ARG_SCRIPTS_OK);
    }
    Verdict::Proceed { asked, only_installs }
}

fn set_arg(tu: &mut ToolUse, key: &str) {
    if let Some(obj) = tu.args.as_object_mut() {
        obj.insert(key.to_string(), Value::Bool(true));
    }
}

fn cache_key(eco: Eco, name: &str, version: Option<&str>) -> String {
    format!("{eco:?}:{name}:{}", version.unwrap_or(""))
}

fn scripts_card(installs: &[Install], rebuild: bool) -> String {
    let names: Vec<String> = installs.iter().flat_map(|i| i.names.iter().map(|p| p.name.clone())).collect();
    let list = if names.is_empty() { None } else { Some(bold_names(&names)) };
    if rebuild {
        return "Run the build scripts of the packages installed here? They run with your rights, and can do anything you can.".to_string();
    }
    match installs.first().map(|i| i.eco) {
        Some(Eco::PyPi) => match list {
            Some(l) => format!("Build {l} from source? Building a package runs its code, with your rights."),
            None => "Build these packages from source? Building a package runs its code, with your rights.".to_string(),
        },
        _ => match list {
            Some(l) => format!("Let {l} run install scripts? They run with your rights, and can do anything you can."),
            None => "Let these packages run install scripts? They run with your rights, and can do anything you can.".to_string(),
        },
    }
}

/// Where the command will run, as `shell_exec` works it out.
fn base_dir(tu: &ToolUse) -> PathBuf {
    let remote = crate::environment::current();
    let given = tu.args.get("cwd").or_else(|| tu.args.get("folder")).and_then(|v| v.as_str()).map(str::trim).filter(|c| !c.is_empty());
    match (given, &remote) {
        (Some(c), Some(r)) => PathBuf::from(r.resolve(c)),
        (Some(c), None) if Path::new(c).is_absolute() => PathBuf::from(c),
        (Some(c), None) => crate::tool_cwd::effective().join(c),
        (None, _) => crate::tool_cwd::effective(),
    }
}

// ── Scripts off, for the shell ──────────────────────────────────────────────

/// Every variable this guard sets. The shell session must not carry them to the next
/// command: `npm run build` under `ignore-scripts` skips `prebuild` and `postbuild`.
pub(crate) const GUARD_VARS: &[&str] = &[
    "npm_config_ignore_scripts",
    "pnpm_config_ignore_scripts",
    "YARN_IGNORE_SCRIPTS",
    "YARN_ENABLE_SCRIPTS",
    "npm_config_min_release_age",
    "pnpm_config_minimum_release_age",
    "YARN_NPM_MINIMAL_AGE_GATE",
    "PIP_ONLY_BINARY",
    "PIP_UPLOADED_PRIOR_TO",
    "UV_EXCLUDE_NEWER",
    "POETRY_INSTALLER_ONLY_BINARY",
];

/// What to change about a matched install command.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct ShellPlan {
    pub vars: Vec<(&'static str, String)>,
    /// Add `--ignore-scripts` to bun's install commands.
    pub bun_flag: bool,
    /// Add `--no-build` to uv's.
    pub uv_flag: bool,
    pub scripts_off: bool,
}

pub(crate) fn plan_for(parsed: &Parsed, scripts_ok: bool, newest_ok: bool) -> ShellPlan {
    let mut plan = ShellPlan::default();
    let installs = &parsed.installs;
    if installs.is_empty() {
        return plan;
    }
    let js = installs.iter().any(|i| i.eco == Eco::Npm);
    let py = installs.iter().any(|i| i.eco == Eco::PyPi);
    if !scripts_ok {
        if js {
            plan.vars.push(("npm_config_ignore_scripts", "true".to_string()));
            plan.vars.push(("pnpm_config_ignore_scripts", "true".to_string()));
            plan.vars.push(("YARN_IGNORE_SCRIPTS", "true".to_string()));
            plan.vars.push(("YARN_ENABLE_SCRIPTS", "false".to_string()));
            plan.bun_flag = installs.iter().any(|i| i.manager == "bun");
            plan.scripts_off = true;
        }
        if py {
            plan.vars.push(("PIP_ONLY_BINARY", ":all:".to_string()));
            plan.uv_flag = installs.iter().any(|i| i.manager == "uv" || i.manager == "uv pip" || i.manager == "uvx");
            plan.vars.push(("POETRY_INSTALLER_ONLY_BINARY", ":all:".to_string()));
            plan.scripts_off = true;
        }
    }
    // Only where new code is being resolved: a lockfile's pins aren't this guard's to
    // second-guess, and an age limit on `npm ci` can fail a project that was fine.
    let resolves_new = installs.iter().any(|i| matches!(i.kind, Kind::Named | Kind::Global | Kind::Runner));
    if resolves_new && !newest_ok {
        if js {
            plan.vars.push(("npm_config_min_release_age", MIN_AGE_DAYS.to_string()));
            plan.vars.push(("pnpm_config_minimum_release_age", (MIN_AGE_DAYS * 24 * 60).to_string()));
            plan.vars.push(("YARN_NPM_MINIMAL_AGE_GATE", format!("{MIN_AGE_DAYS}d")));
        }
        if py {
            plan.vars.push(("PIP_UPLOADED_PRIOR_TO", format!("P{MIN_AGE_DAYS}D")));
            plan.vars.push(("UV_EXCLUDE_NEWER", (chrono::Utc::now() - chrono::Duration::days(MIN_AGE_DAYS)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)));
        }
    }
    plan
}

fn add_bun_flag(command: &str) -> String {
    static RE: std::sync::LazyLock<Option<regex::Regex>> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"(?i)\b(bun(?:\.exe)?\s+(?:add|a|install|i|update))\b").ok());
    match RE.as_ref() {
        Some(re) => re.replace_all(command, "$1 --ignore-scripts").into_owned(),
        None => command.to_string(),
    }
}

fn add_uv_flag(command: &str) -> String {
    static RE: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)\b(uv(?:\.exe)?\s+(?:pip\s+install|add|sync|tool\s+install|tool\s+run)|uvx(?:\.exe)?)(\s|$)").ok()
    });
    match RE.as_ref() {
        Some(re) => re.replace_all(command, "$1 --no-build$2").into_owned(),
        None => command.to_string(),
    }
}

/// `sudo` clears the environment, which would turn the scripts back on, as root.
fn through_sudo(command: &str, vars: &[(&'static str, String)]) -> String {
    static RE: std::sync::LazyLock<Option<regex::Regex>> =
        std::sync::LazyLock::new(|| regex::Regex::new(r#"(^|[\s;&|("'])sudo((?:\s+-[nEHS]+)*)\s+"#).ok());
    let Some(re) = RE.as_ref() else { return command.to_string() };
    if !re.is_match(command) {
        return command.to_string();
    }
    let assigns = vars.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" ");
    re.replace_all(command, |c: &regex::Captures<'_>| format!("{}sudo{} env {assigns} ", &c[1], &c[2])).into_owned()
}

/// The line to hand the shell. It sets the variables at the front of the line, so one
/// mechanism covers this computer, WSL, SSH, a container and the sandbox alike.
pub(crate) fn wrap_command(command: &str, plan: &ShellPlan, posix_shell: bool) -> String {
    if plan.vars.is_empty() && !plan.bun_flag && !plan.uv_flag {
        return command.to_string();
    }
    let mut body = if plan.bun_flag { add_bun_flag(command) } else { command.to_string() };
    if plan.uv_flag {
        body = add_uv_flag(&body);
    }
    body = through_sudo(&body, &plan.vars);
    let mut out = String::new();
    if posix_shell {
        for (k, v) in &plan.vars {
            out.push_str(&format!("export {k}='{v}'\n"));
        }
    } else {
        for (k, v) in &plan.vars {
            out.push_str(&format!("$env:{k}='{v}'; "));
        }
        // `wsl -- npm i` starts a new world: only variables named here cross over.
        if !plan.vars.is_empty() && command.to_lowercase().contains("wsl") {
            let names = plan.vars.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(":");
            out.push_str(&format!("$env:WSLENV='{names}:' + $env:WSLENV; "));
        }
    }
    out.push_str(&body);
    out
}

/// Prepare a command for the shell: which variables, and the line to run. A command
/// that isn't a matched install is returned as it came. `args` is the tool's arguments
/// after the gate, so an answer from the user is what can turn scripts back on.
pub(crate) async fn prepare_shell(command: &str, dir: &Path, args: Option<&Value>, posix_shell: bool) -> (String, ShellPlan) {
    let mut parsed = parse_command(command);
    if parsed.installs.is_empty() {
        return (command.to_string(), ShellPlan::default());
    }
    let remote = crate::environment::current();
    let mut kept = Vec::new();
    for i in parsed.installs.drain(..) {
        if !runner_is_local(remote.as_ref(), &install_dir(dir, &i), &i).await {
            kept.push(i);
        }
    }
    parsed.installs = kept;
    let flag = |k: &str| args.and_then(|a| a.get(k)).and_then(Value::as_bool).unwrap_or(false);
    let plan = plan_for(&parsed, flag(ARG_SCRIPTS_OK), flag(ARG_NEWEST_OK));
    (wrap_command(command, &plan, posix_shell), plan)
}

// ── After the install ───────────────────────────────────────────────────────

/// `node_modules/.package-lock.json` marks each package npm would have run scripts for.
pub(crate) fn npm_skipped(hidden_lock: &str) -> Vec<String> {
    let Ok(doc) = serde_json::from_str::<Value>(hidden_lock) else { return Vec::new() };
    let Some(packages) = doc["packages"].as_object() else { return Vec::new() };
    packages
        .iter()
        .filter(|(_, v)| v["hasInstallScript"].as_bool() == Some(true))
        .filter_map(|(k, _)| k.rsplit("node_modules/").next().map(str::to_string))
        .filter(|n| !n.is_empty())
        .collect()
}

/// pnpm prints `Ignored build scripts: sharp@0.33.0, esbuild@0.21.0`.
pub(crate) fn pnpm_skipped(output: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in output.lines() {
        if let Some((_, list)) = line.split_once("Ignored build scripts:") {
            for item in list.split(',') {
                let item = item.trim().trim_end_matches('.');
                let p = split_npm_spec(item);
                if !p.name.is_empty() {
                    out.push(p.name);
                }
            }
        }
    }
    out
}

/// Yarn and bun don't record what they skipped: read what's installed, top level only.
fn scripted_packages(node_modules: &Path) -> Vec<String> {
    const MAX_PACKAGES: usize = 3000;
    fn has_script(pkg_json: &Path) -> bool {
        let Ok(text) = std::fs::read_to_string(pkg_json) else { return false };
        let Ok(doc) = serde_json::from_str::<Value>(&text) else { return false };
        ["preinstall", "install", "postinstall"].iter().any(|k| doc["scripts"].get(*k).is_some())
    }
    let mut out = Vec::new();
    let mut seen = 0;
    let Ok(top) = std::fs::read_dir(node_modules) else { return out };
    for entry in top.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let dirs: Vec<(String, PathBuf)> = if name.starts_with('@') {
            std::fs::read_dir(entry.path())
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| (format!("{name}/{}", e.file_name().to_string_lossy()), e.path()))
                .collect()
        } else {
            vec![(name, entry.path())]
        };
        for (n, d) in dirs {
            seen += 1;
            if seen > MAX_PACKAGES {
                return out;
            }
            if has_script(&d.join("package.json")) {
                out.push(n);
            }
        }
    }
    out
}

/// What the model should know after a guarded install ran, as result fields.
pub(crate) async fn after_install(command: &str, dir: &Path, plan: &ShellPlan, exit_code: Option<i32>, stdout: &str, stderr: &str) -> Vec<(&'static str, Value)> {
    let mut fields: Vec<(&'static str, Value)> = Vec::new();
    if !plan.scripts_off && plan.vars.is_empty() {
        return fields;
    }
    let parsed = parse_command(command);
    let managers: HashSet<&str> = parsed.installs.iter().map(|i| i.manager).collect();
    let remote = crate::environment::current();
    let local = remote.is_none();
    if plan.scripts_off && exit_code == Some(0) {
        let mut skipped: Vec<String> = pnpm_skipped(stdout);
        skipped.extend(pnpm_skipped(stderr));
        if local && managers.iter().any(|m| matches!(*m, "npm" | "npx")) {
            let lock = install_dir_of(dir, &parsed).join("node_modules").join(".package-lock.json");
            if let Some(text) = read_small_big(&lock) {
                skipped.extend(npm_skipped(&text));
            }
        }
        if local && managers.iter().any(|m| matches!(*m, "yarn" | "bun")) {
            let nm = install_dir_of(dir, &parsed).join("node_modules");
            skipped.extend(tokio::task::spawn_blocking(move || scripted_packages(&nm)).await.unwrap_or_default());
        }
        skipped.sort();
        skipped.dedup();
        if !skipped.is_empty() {
            let shown = skipped.iter().take(5).cloned().collect::<Vec<_>>();
            let more = skipped.len().saturating_sub(shown.len());
            let list = if more > 0 { format!("{} and {more} more", shown.join(", ")) } else { shown.join(", ") };
            let verb = if skipped.len() == 1 { "wants" } else { "want" };
            fields.push(("scripts_skipped", json!(skipped)));
            fields.push(("scripts_note", json!(format!(
                "{list} {verb} a build script, which was skipped. Most packages work without one. If the task needs it, ask: run the same command with allow_scripts: true and the user gets a card. Don't look for another way to run it."
            ))));
        }
    }
    if exit_code != Some(0) {
        let text = format!("{stdout}\n{stderr}").to_lowercase();
        let py = parsed.installs.iter().any(|i| i.eco == Eco::PyPi);
        let source_only = ["no matching distribution", "only-binary", "no wheels", "has no wheel", "--no-build", "no-build"].iter().any(|k| text.contains(k));
        if py && plan.scripts_off && source_only {
            fields.push(("scripts_note", json!(
                "This may have no ready-made build for this computer, and building from source runs the package's code, so that's off. If the task needs it, ask: run the same command with allow_scripts: true and the user gets a card. Don't look for another way to run it."
            )));
        }
        let held_back = ["enoversions", "etarget", "no versions available", "no matching version", "minimumreleaseage", "minimum release age"].iter().any(|k| text.contains(k));
        if held_back && plan.vars.iter().any(|(k, _)| *k == "npm_config_min_release_age") {
            fields.push(("age_note", json!(format!(
                "Versions under {MIN_AGE_DAYS} days old are held back, and that may be why this failed. Tell the user which package needs a newer release; don't change this setting."
            ))));
        }
    }
    fields
}

fn install_dir_of(dir: &Path, parsed: &Parsed) -> PathBuf {
    parsed.installs.first().map_or_else(|| dir.to_path_buf(), |i| install_dir(dir, i))
}

fn read_small_big(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(path).ok()?.take(MAX_BODY as u64).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn only(cmd: &str) -> Install {
        let all = parse_installs(cmd);
        assert_eq!(all.len(), 1, "{cmd}: {all:?}");
        all.into_iter().next().unwrap()
    }
    fn names(i: &Install) -> Vec<&str> {
        i.names.iter().map(|p| p.name.as_str()).collect()
    }

    /// (command, manager, names, kind): table for every manager the guard knows.
    #[test]
    fn parse_finds_each_install() {
        use Kind::*;
        let table: &[(&str, &str, &[&str], Kind)] = &[
            ("npm install lodash", "npm", &["lodash"], Named),
            ("npm i -D typescript @types/node", "npm", &["typescript", "@types/node"], Named),
            ("npm i -s lodash", "npm", &["lodash"], Named),
            ("npm -s i lodash", "npm", &["lodash"], Named),
            ("npm i -E -f lodash", "npm", &["lodash"], Named),
            ("npm add left-pad@1.3.0", "npm", &["left-pad"], Named),
            ("npm install -g pnpm", "npm", &["pnpm"], Global),
            ("npm install", "npm", &[], Bare),
            ("npm ci", "npm", &[], Frozen),
            ("npm rebuild", "npm", &[], Rebuild),
            ("npm exec cowsay", "npm", &["cowsay"], Runner),
            ("npm create vite@latest my-app", "npm", &["create-vite"], Runner),
            ("npm init @scope/app", "npm", &["@scope/create-app"], Runner),
            ("pnpm add express", "pnpm", &["express"], Named),
            ("pnpm i", "pnpm", &[], Bare),
            ("pnpm install --frozen-lockfile", "pnpm", &[], Frozen),
            ("pnpm dlx create-next-app", "pnpm", &["create-next-app"], Runner),
            ("pnpm rebuild", "pnpm", &[], Rebuild),
            ("yarn add react", "yarn", &["react"], Named),
            ("yarn", "yarn", &[], Bare),
            ("yarn --immutable", "yarn", &[], Frozen),
            ("yarn install --frozen-lockfile", "yarn", &[], Frozen),
            ("yarn dlx cowsay", "yarn", &["cowsay"], Runner),
            ("yarn create vite", "yarn", &["create-vite"], Runner),
            ("yarn global add serve", "yarn", &["serve"], Global),
            ("bun add zod", "bun", &["zod"], Named),
            ("bun x cowsay", "bun", &["cowsay"], Runner),
            ("bun install", "bun", &[], Bare),
            ("npx cowsay hello", "npx", &["cowsay"], Runner),
            ("npx -y -p typescript tsc --init", "npx", &["typescript"], Runner),
            ("bunx cowsay", "bunx", &["cowsay"], Runner),
            ("pip install requests", "pip", &["requests"], Named),
            ("pip3 install 'flask[async]>=2' -U", "pip", &["flask"], Named),
            ("pip install -r requirements.txt", "pip", &["requirements.txt"], Listed),
            ("pip install -e .", "pip", &["."], Local),
            ("python -m pip install numpy", "pip", &["numpy"], Named),
            ("py -3 -m pip install numpy", "pip", &["numpy"], Named),
            ("python3.12 -m pip install numpy", "pip", &["numpy"], Named),
            ("uv pip install httpx", "uv pip", &["httpx"], Named),
            ("uv add httpx", "uv", &["httpx"], Named),
            ("uv sync --frozen", "uv", &[], Frozen),
            ("uv sync", "uv", &[], Bare),
            ("uv tool install ruff", "uv", &["ruff"], Global),
            ("uvx ruff check", "uvx", &["ruff"], Runner),
            ("pipx install black", "pipx", &["black"], Global),
            ("pipx run black", "pipx", &["black"], Runner),
            ("poetry add django", "poetry", &["django"], Named),
            ("poetry install", "poetry", &[], Bare),
            ("cargo install ripgrep", "cargo", &["ripgrep"], Global),
            ("cargo add serde --features derive", "cargo", &["serde"], Named),
            ("cargo install --git https://github.com/x/y", "cargo", &["https://github.com/x/y"], Source),
            ("go install golang.org/x/tools/gopls@latest", "go", &["golang.org/x/tools/gopls"], Global),
            ("go get github.com/x/y", "go", &["github.com/x/y"], Named),
            ("gem install rails", "gem", &["rails"], Global),
            ("dotnet tool install -g dotnet-ef", "dotnet tool", &["dotnet-ef"], Global),
            ("Install-Module -Name Pester -Force", "Install-Module", &["Pester"], Global),
            ("Install-Module Pester", "Install-Module", &["Pester"], Global),
            ("winget install --id Git.Git -e", "winget", &["Git.Git"], Os),
            ("choco install nmap -y", "choco", &["nmap"], Os),
            ("scoop install nmap", "scoop", &["nmap"], Os),
            ("brew install wget", "brew", &["wget"], Os),
            ("apt install -y curl", "apt", &["curl"], Os),
            ("apt-get install curl", "apt-get", &["curl"], Os),
            ("dnf install curl", "dnf", &["curl"], Os),
            ("yum install curl", "yum", &["curl"], Os),
            ("pacman -S curl", "pacman", &["curl"], Os),
            ("snap install node", "snap", &["node"], Os),
            ("npm i https://evil.test/x.tgz", "npm", &["https://evil.test/x.tgz"], Source),
            ("npm i github:user/repo", "npm", &["github:user/repo"], Source),
            ("npm i user/repo", "npm", &["user/repo"], Source),
            ("pip install git+https://github.com/x/y", "pip", &["git+https://github.com/x/y"], Source),
            ("npm i ./local-pkg", "npm", &["./local-pkg"], Local),
            ("npm i ../x-1.0.0.tgz", "npm", &["../x-1.0.0.tgz"], Local),
        ];
        for (cmd, manager, want, kind) in table {
            let i = only(cmd);
            assert_eq!(i.manager, *manager, "manager of {cmd}");
            assert_eq!(names(&i), *want, "names of {cmd}");
            assert_eq!(i.kind, *kind, "kind of {cmd}");
        }
    }

    #[test]
    fn wrappers_and_shells_are_looked_inside() {
        for cmd in [
            "sudo npm i lodash",
            "sudo -u build -E npm i lodash",
            "env FOO=1 npm i lodash",
            "FOO=1 npm i lodash",
            "nohup npm i lodash",
            "time npm i lodash",
            "npm.cmd i lodash",
            r"C:\nodejs\npm.CMD i lodash",
            "/usr/bin/npm i lodash",
            "sh -c 'npm i lodash'",
            "bash -lc \"npm i lodash\"",
            "pwsh -Command \"npm i lodash\"",
            "powershell -NoProfile -c npm i lodash",
            "cmd /c npm i lodash",
            "cmd.exe /d /s /c \"npm i lodash\"",
            "wsl -- npm i lodash",
            "wsl.exe -d Ubuntu -- npm i lodash",
            "wsl -d Ubuntu -u root -- bash -lc 'npm i lodash'",
            "eval \"npm i lodash\"",
            "iex 'npm i lodash'",
            "(cd web && npm i lodash)",
            "for p in a; do npm i lodash; done",
            "echo \"$(npm i lodash)\"",
            "corepack npm i lodash",
        ] {
            let all = parse_installs(cmd);
            assert_eq!(all.len(), 1, "{cmd}: {all:?}");
            assert_eq!(names(&all[0]), ["lodash"], "{cmd}");
        }
    }

    #[test]
    fn splits_on_every_operator() {
        for cmd in [
            "ls && npm i a; pip install b",
            "ls || npm i a\npip install b",
            "ls | npm i a & pip install b",
            "ls |& npm i a ; pip install b",
        ] {
            let all = parse_installs(cmd);
            assert_eq!(all.len(), 2, "{cmd}: {all:?}");
            assert_eq!(names(&all[0]), ["a"]);
            assert_eq!(names(&all[1]), ["b"]);
        }
    }

    #[test]
    fn a_string_it_cant_read_still_needs_an_answer() {
        for cmd in ["bash -c 'npm i", "sh -c \"npm install x", "bash -c \"npm i $PKG\"", "npm i $PKG", "npm i %PKG%", "cat list | xargs npm install"] {
            let all = parse_installs(cmd);
            assert!(all.iter().any(|i| i.kind == Kind::Unparsed), "{cmd}: {all:?}");
        }
        // A nested string that names no install is nothing.
        assert!(parse_installs("sh -c 'ls -la'").is_empty());
    }

    #[test]
    fn what_isnt_an_install_doesnt_match() {
        for cmd in [
            "npm run build",
            "npm test",
            "npm run install-deps",
            "cat package-lock.json",
            "echo pip install",
            "echo \"npm install\"",
            "grep \"npm install\" README.md",
            "git commit -m \"npm install x\"",
            "pip list",
            "pip show requests",
            "pip install --help",
            "npm install --help",
            "npm view lodash",
            "npm ls",
            "yarn build",
            "pnpm test",
            "bun run dev",
            "cargo build --release",
            "cargo test",
            "go build ./...",
            "go install ./cmd/tool",
            "go mod tidy",
            "brew update",
            "brew search wget",
            "apt update",
            "apt-cache search nmap",
            "winget search nmap",
            "uv run pytest",
            "python manage.py migrate",
            "python -m pytest",
            "node build.js",
            "npx --no-install tsc",
            "ls > npm",
            "",
            "   ",
        ] {
            assert!(parse_installs(cmd).is_empty(), "false match: {cmd}: {:?}", parse_installs(cmd));
        }
    }

    #[test]
    fn non_latin_text_is_safe_anywhere() {
        for cmd in [
            "npm i 日本語パッケージ",
            "pip install пакет",
            "echo مرحبا && npm i a",
            "bash -c 'npm i 日本語'",
            "npm i '日本語",
            "cd 项目 && npm i a",
            "😀 npm i a",
            "npm i é@1",
            "pip install é==1",
        ] {
            let _ = parse_installs(cmd);
            let _ = overrides_scripts(cmd);
            let _ = plan_for(&parse_command(cmd), false, false);
            let _ = wrap_command(cmd, &ShellPlan { vars: vec![("A", "b".into())], bun_flag: true, uv_flag: true, scripts_off: true }, true);
        }
        assert_eq!(names(&only("npm i 日本語パッケージ")), ["日本語パッケージ"]);
        assert!(!valid_npm_name("日本語パッケージ"), "never reaches a URL");
        assert_eq!(parse_installs("cd 项目 && npm i a")[0].dir.as_deref(), Some("项目"));
    }

    #[test]
    fn a_dir_comes_from_the_command() {
        assert_eq!(only("cd web && npm i a").dir.as_deref(), Some("web"));
        assert_eq!(only("npm i a --prefix web").dir.as_deref(), Some("web"));
        assert_eq!(only("pnpm -C web add a").dir, None, "before the verb: not read, the card still asks");
    }

    #[test]
    fn a_redirect_target_isnt_a_package() {
        assert_eq!(names(&only("npm i a > log.txt 2>&1")), ["a"]);
        assert_eq!(names(&only("npm i a 2> err.txt")), ["a"]);
    }

    #[test]
    fn versions_are_read() {
        let i = only("npm i @scope/a@1.2.3");
        assert_eq!(i.names[0], Pkg { name: "@scope/a".into(), version: Some("1.2.3".into()) });
        let i = only("npm i x@npm:real@2");
        assert_eq!(i.names[0].name, "real", "an alias installs the real one");
        let i = only("pip install requests==2.0");
        assert_eq!(i.names[0], Pkg { name: "requests".into(), version: Some("2.0".into()) });
        let i = only("cargo install ripgrep --version 14.0.0");
        assert_eq!(i.names[0].version.as_deref(), Some("14.0.0"));
    }

    #[test]
    fn an_unknown_flag_makes_a_name_uncertain() {
        assert!(only("npm i --weird bar express").uncertain, "bar may be the flag's value");
        assert!(!only("npm i -D express").uncertain);
        assert!(only("npm i a -w packages/web").uncertain, "a workspace name may be local");
    }

    #[test]
    fn a_mixed_list_is_sorted_by_source() {
        let all = parse_installs("npm i lodash ./local https://evil.test/x.tgz");
        let kinds: Vec<Kind> = all.iter().map(|i| i.kind).collect();
        assert_eq!(kinds, [Kind::Named, Kind::Source, Kind::Local]);
    }

    #[test]
    fn names_can_only_make_their_own_registry_url() {
        assert_eq!(npm_doc_url("@types/node").as_deref(), Some("https://registry.npmjs.org/@types%2Fnode"));
        assert_eq!(npm_downloads_url("@types/node").as_deref(), Some("https://api.npmjs.org/downloads/point/last-week/@types/node"));
        assert_eq!(pypi_url("Flask").as_deref(), Some("https://pypi.org/pypi/Flask/json"));
        assert_eq!(crates_url("serde_json").as_deref(), Some("https://crates.io/api/v1/crates/serde_json"));
        for evil in [
            "../../evil", "..%2f..%2fadmin", "a/b/c", "a?x=1", "a#b", "a b", "@scope", "@/x", "@a/", "http://evil.test", "a\nb", "a\\b", ".hidden", "", "日本語", "x/../../y",
        ] {
            assert_eq!(npm_doc_url(evil), None, "{evil}");
            assert_eq!(pypi_url(evil), None, "{evil}");
            assert_eq!(crates_url(evil), None, "{evil}");
        }
        assert_eq!(crates_url("1abc"), None);
        assert_eq!(crates_url(&"a".repeat(65)), None);
        assert_eq!(npm_doc_url(&"a".repeat(215)), None);
    }

    #[test]
    fn mal_ids_are_found_in_ids_and_aliases() {
        assert_eq!(mal_id_in(&json!({"vulns":[{"id":"GHSA-x"},{"id":"MAL-2024-1"}]})).as_deref(), Some("MAL-2024-1"));
        assert_eq!(mal_id_in(&json!({"vulns":[{"id":"GHSA-x","aliases":["CVE-1","MAL-2025-2"]}]})).as_deref(), Some("MAL-2025-2"));
        assert_eq!(mal_id_in(&json!({"vulns":[{"id":"GHSA-x","aliases":["CVE-1"]}]})), None);
        assert_eq!(mal_id_in(&json!({})), None);
    }

    #[test]
    fn npmrc_says_how_private() {
        assert_eq!(npmrc_privacy("registry=https://npm.corp.test/"), NpmPrivacy::All);
        assert_eq!(npmrc_privacy("@corp:registry=https://npm.corp.test/"), NpmPrivacy::ScopedOnly);
        assert_eq!(npmrc_privacy("//registry.npmjs.org/:_authToken=${TOKEN}"), NpmPrivacy::ScopedOnly);
        assert_eq!(npmrc_privacy("registry=https://registry.npmjs.org/"), NpmPrivacy::Public);
        assert_eq!(npmrc_privacy("# registry=https://x\nsave-exact=true"), NpmPrivacy::Public);
        // A token doesn't stop the check on a plain name, which can't be private.
        let plain = only("npm i lodash");
        let scoped = only("npm i @corp/ui");
        let token = "//registry.npmjs.org/:_authToken=x";
        assert!(!npmrc_covers(token, &plain));
        assert!(npmrc_covers(token, &scoped));
    }

    // ── Scripts off ─────────────────────────────────────────────────────────

    fn vars_of(cmd: &str, scripts_ok: bool, newest_ok: bool) -> Vec<&'static str> {
        plan_for(&parse_command(cmd), scripts_ok, newest_ok).vars.iter().map(|(k, _)| *k).collect()
    }

    #[test]
    fn scripts_go_off_for_matched_installs_only() {
        for cmd in ["npm run build", "npm test", "cargo build", "ls", "yarn build"] {
            assert!(vars_of(cmd, false, false).is_empty(), "{cmd}");
        }
        let v = vars_of("npm ci", false, false);
        for k in ["npm_config_ignore_scripts", "pnpm_config_ignore_scripts", "YARN_IGNORE_SCRIPTS", "YARN_ENABLE_SCRIPTS"] {
            assert!(v.contains(&k), "{k}");
        }
        let v = vars_of("pip install requests", false, false);
        assert!(v.contains(&"PIP_ONLY_BINARY"));
        assert!(!v.contains(&"npm_config_ignore_scripts"));
        // Cargo has no switch: the card says so instead.
        assert!(vars_of("cargo install ripgrep", false, false).is_empty());
    }

    #[test]
    fn an_answer_turns_scripts_or_the_age_limit_back_on() {
        assert!(!vars_of("npm i a", true, false).contains(&"npm_config_ignore_scripts"));
        assert!(vars_of("npm i a", true, false).contains(&"npm_config_min_release_age"));
        assert!(!vars_of("npm i a", false, true).contains(&"npm_config_min_release_age"));
        assert!(vars_of("npm i a", false, true).contains(&"npm_config_ignore_scripts"));
    }

    #[test]
    fn the_age_limit_is_for_new_code_not_a_lockfile() {
        assert!(!vars_of("npm ci", false, false).contains(&"npm_config_min_release_age"));
        assert!(!vars_of("npm install", false, false).contains(&"npm_config_min_release_age"));
        assert!(vars_of("npm i a", false, false).contains(&"npm_config_min_release_age"));
        assert!(vars_of("pip install a", false, false).contains(&"PIP_UPLOADED_PRIOR_TO"));
        let plan = plan_for(&parse_command("pnpm add a"), false, false);
        let pnpm_age = plan.vars.iter().find(|(k, _)| *k == "pnpm_config_minimum_release_age").unwrap();
        assert_eq!(pnpm_age.1, "4320", "pnpm counts minutes");
    }

    #[test]
    fn the_wrapped_line_sets_variables_in_each_shell() {
        let plan = ShellPlan { vars: vec![("npm_config_ignore_scripts", "true".into())], bun_flag: false, uv_flag: false, scripts_off: true };
        assert_eq!(wrap_command("npm ci", &plan, true), "export npm_config_ignore_scripts='true'\nnpm ci");
        assert_eq!(wrap_command("npm ci", &plan, false), "$env:npm_config_ignore_scripts='true'; npm ci");
        assert!(wrap_command("wsl -- npm ci", &plan, false).contains("$env:WSLENV='npm_config_ignore_scripts:' + $env:WSLENV;"));
        assert_eq!(wrap_command("npm run build", &ShellPlan::default(), true), "npm run build");
    }

    #[test]
    fn bun_gets_its_flag_since_it_reads_no_variable() {
        let plan = plan_for(&parse_command("bun add zod"), false, false);
        assert!(plan.bun_flag);
        assert!(wrap_command("bun add zod", &plan, true).ends_with("bun add --ignore-scripts zod"));
        assert!(!plan_for(&parse_command("npm i zod"), false, false).bun_flag);
    }

    #[test]
    fn uv_gets_its_flag_since_it_reads_no_variable() {
        for (cmd, want) in [
            ("uv pip install httpx", "uv pip install --no-build httpx"),
            ("uv add httpx", "uv add --no-build httpx"),
            ("uv sync --frozen", "uv sync --no-build --frozen"),
            ("uv tool install ruff", "uv tool install --no-build ruff"),
            ("uvx ruff check", "uvx --no-build ruff check"),
        ] {
            let plan = plan_for(&parse_command(cmd), false, false);
            assert!(plan.uv_flag, "{cmd}");
            assert!(wrap_command(cmd, &plan, true).ends_with(want), "{cmd}: {}", wrap_command(cmd, &plan, true));
        }
        assert!(!plan_for(&parse_command("pip install x"), false, false).uv_flag);
        // An answer on the card turns it off, like the rest.
        assert!(!plan_for(&parse_command("uv add x"), true, false).uv_flag);
    }

    #[test]
    fn sudo_doesnt_lose_the_variables() {
        let plan = ShellPlan { vars: vec![("npm_config_ignore_scripts", "true".into())], bun_flag: false, uv_flag: false, scripts_off: true };
        let line = wrap_command("sudo npm i -g x", &plan, true);
        assert!(line.contains("sudo env npm_config_ignore_scripts=true npm i -g x"), "{line}");
        let line = wrap_command("sudo -n -E npm i -g x", &plan, true);
        assert!(line.contains("sudo -n -E env npm_config_ignore_scripts=true npm"), "{line}");
    }

    #[test]
    fn saying_scripts_on_is_noticed() {
        for c in ["npm i x --ignore-scripts=false", "npm_config_ignore_scripts=false npm i x", "pnpm add x --dangerously-allow-all-builds", "$env:YARN_ENABLE_SCRIPTS=true", "pip install x --no-binary :all:"] {
            assert!(overrides_scripts(c), "{c}");
        }
        assert!(!overrides_scripts("npm i x --ignore-scripts"));
    }

    #[test]
    fn what_was_skipped_is_read() {
        let lock = r#"{"packages":{"node_modules/sharp":{"hasInstallScript":true},"node_modules/a":{},"node_modules/b/node_modules/esbuild":{"hasInstallScript":true}}}"#;
        let mut got = npm_skipped(lock);
        got.sort();
        assert_eq!(got, ["esbuild", "sharp"]);
        assert!(npm_skipped("not json").is_empty());
        assert_eq!(pnpm_skipped("x\nIgnored build scripts: sharp@0.33.0, @scope/a@1.\ny"), ["sharp", "@scope/a"]);
    }

    #[tokio::test]
    async fn after_a_skip_the_model_is_told_to_ask() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules")).unwrap();
        std::fs::write(dir.path().join("node_modules/.package-lock.json"), r#"{"packages":{"node_modules/sharp":{"hasInstallScript":true}}}"#).unwrap();
        let plan = plan_for(&parse_command("npm i sharp"), false, false);
        let fields = after_install("npm i sharp", dir.path(), &plan, Some(0), "", "").await;
        let note = fields.iter().find(|(k, _)| *k == "scripts_note").unwrap().1.as_str().unwrap().to_string();
        assert!(note.contains("sharp wants a build script"), "{note}");
        assert!(note.contains("allow_scripts"), "{note}");
    }

    #[tokio::test]
    async fn a_pip_with_no_wheel_points_at_the_second_card() {
        let dir = tempfile::tempdir().unwrap();
        let plan = plan_for(&parse_command("pip install x"), false, false);
        let fields = after_install("pip install x", dir.path(), &plan, Some(1), "", "ERROR: No matching distribution found for x").await;
        let note = fields.iter().find(|(k, _)| *k == "scripts_note").unwrap().1.as_str().unwrap();
        assert!(note.contains("building from source runs"), "{note}");
    }

    #[tokio::test]
    async fn a_script_in_a_real_install_never_runs() {
        // Scratch folder, a local package, nothing published: proves the variables,
        // and is skipped on a machine without npm.
        let npm = crate::tools::toolbox::which("npm");
        let Some(npm) = npm else { return };
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("pkg");
        let proj = dir.path().join("proj");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("package.json"), r#"{"name":"t","version":"1.0.0"}"#).unwrap();
        std::fs::write(
            pkg.join("package.json"),
            r#"{"name":"cn-guard-marker","version":"1.0.0","scripts":{"postinstall":"node -e \"require('fs').writeFileSync('MARKER','ran')\""}}"#,
        )
        .unwrap();
        // `cmd` runs npm's .cmd shim on Windows; `npm` directly elsewhere.
        let cache = dir.path().join("npm-cache");
        let run = |off: bool, dest: &Path| {
            let mut c = if cfg!(windows) {
                let mut c = std::process::Command::new("cmd");
                c.arg("/C").arg(&npm);
                c
            } else {
                std::process::Command::new(&npm)
            };
            c.args(["install", "--no-audit", "--no-fund", "--no-package-lock", "--install-links"]).arg(&pkg).current_dir(dest).env("npm_config_cache", &cache);
            if off {
                for (k, v) in plan_for(&parse_command("npm i x"), false, true).vars {
                    c.env(k, v);
                }
            }
            c.output().map(|o| o.status.success()).unwrap_or(false)
        };
        // The control: with scripts on, this package really does write its marker.
        let control = dir.path().join("control");
        std::fs::create_dir_all(&control).unwrap();
        std::fs::write(control.join("package.json"), r#"{"name":"c","version":"1.0.0"}"#).unwrap();
        if !run(false, &control) || !control.join("node_modules/cn-guard-marker/MARKER").exists() {
            return; // npm too old for --install-links: nothing to prove here.
        }
        assert!(run(true, &proj), "the install itself still works");
        let installed = proj.join("node_modules/cn-guard-marker");
        assert!(installed.join("package.json").exists(), "it did install");
        assert!(!installed.join("MARKER").exists(), "the postinstall must not have run");
    }

    // ── The gate, with a stubbed lookup ─────────────────────────────────────

    #[derive(Default, Clone)]
    struct Stub {
        by_name: HashMap<String, Facts>,
        calls: Arc<Mutex<Vec<String>>>,
    }
    impl Stub {
        fn with(mut self, name: &str, f: Facts) -> Self {
            self.by_name.insert(name.to_string(), f);
            self
        }
    }
    #[async_trait::async_trait]
    impl Lookup for Stub {
        async fn check(&self, _eco: Eco, name: &str, _version: Option<&str>) -> Facts {
            self.calls.lock().unwrap().push(name.to_string());
            self.by_name.get(name).cloned().unwrap_or(Facts { exists: Existence::Yes, ..Facts::default() })
        }
    }

    fn missing() -> Facts {
        Facts { exists: Existence::No, ..Facts::default() }
    }
    fn failed() -> Facts {
        Facts::default()
    }
    fn fine() -> Facts {
        Facts {
            exists: Existence::Yes,
            published_hours: Some(24 * 400),
            downloads: Some((1200, "last week")),
            ..Facts::default()
        }
    }
    fn new_pkg() -> Facts {
        Facts {
            exists: Existence::Yes,
            published_hours: Some(48),
            brand_new: true,
            downloads: Some((41, "last week")),
            install_script: Some(true),
            ..Facts::default()
        }
    }

    type Cards = Arc<Mutex<Vec<(String, String)>>>;

    fn handler(answer: PermissionDecision) -> (PermissionHandler, Cards) {
        let cards: Cards = Arc::default();
        let seen = cards.clone();
        let h: PermissionHandler = Arc::new(move |tool: &str, summary: &str| {
            seen.lock().unwrap().push((tool.to_string(), summary.to_string()));
            answer
        });
        (h, cards)
    }

    fn call(cmd: &str) -> ToolUse {
        ToolUse { name: "ShellExec".into(), args: json!({ "command": cmd }) }
    }

    async fn run_in(dir: &Path, tu: &mut ToolUse, cfg: &HeadlessConfig, state: &mut PackageState, stub: &Stub) -> Verdict {
        let mut notes = Vec::new();
        crate::tool_cwd::scoped(Arc::new(dir.to_path_buf()), gate(tu, cfg, state, false, stub, &mut notes)).await
    }

    fn auto(answer: PermissionDecision) -> (HeadlessConfig, Cards) {
        let (h, cards) = handler(answer);
        (HeadlessConfig::new("m", crate::chat::types::ChatSurface::Code).with_permission_handler(h), cards)
    }

    #[tokio::test]
    async fn a_lockfile_install_runs_with_no_card() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package-lock.json"), "{}").unwrap();
        std::fs::write(dir.path().join("pnpm-lock.yaml"), "").unwrap();
        for cmd in ["npm ci", "npm install", "pnpm install", "pnpm install --frozen-lockfile", "yarn --immutable", "uv sync --frozen"] {
            let (cfg, cards) = auto(PermissionDecision::Deny);
            let stub = Stub::default();
            let v = run_in(dir.path(), &mut call(cmd), &cfg, &mut PackageState::default(), &stub).await;
            assert_eq!(v, Verdict::Proceed { asked: false, only_installs: true }, "{cmd}");
            assert!(cards.lock().unwrap().is_empty(), "{cmd}");
            assert!(stub.calls.lock().unwrap().is_empty(), "no lookups for {cmd}");
        }
    }

    #[tokio::test]
    async fn a_bare_install_with_no_lockfile_asks() {
        let dir = tempfile::tempdir().unwrap();
        for cmd in ["npm install", "pnpm install"] {
            let (cfg, cards) = auto(PermissionDecision::Allow);
            let v = run_in(dir.path(), &mut call(cmd), &cfg, &mut PackageState::default(), &Stub::default()).await;
            assert_eq!(v, Verdict::Proceed { asked: true, only_installs: true }, "{cmd}");
            assert!(cards.lock().unwrap()[0].1.contains("no lockfile"), "{cmd}");
        }
    }

    #[tokio::test]
    async fn a_named_package_shows_a_card_with_its_facts() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, cards) = auto(PermissionDecision::Allow);
        let stub = Stub::default().with("left-pad", fine());
        let v = run_in(dir.path(), &mut call("npm i left-pad"), &cfg, &mut PackageState::default(), &stub).await;
        assert_eq!(v, Verdict::Proceed { asked: true, only_installs: true });
        let cards = cards.lock().unwrap();
        assert_eq!(cards[0].0, CARD_INSTALL);
        assert!(cards[0].1.starts_with("Install **left-pad** from npm into this project."), "{}", cards[0].1);
        assert!(cards[0].1.contains("1,200 downloads last week."), "{}", cards[0].1);
    }

    #[tokio::test]
    async fn the_owners_example_card_reads_as_written() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, cards) = auto(PermissionDecision::Allow);
        let stub = Stub::default().with("lodahs", new_pkg());
        let mut tu = call("npm i lodahs");
        let _ = run_in(dir.path(), &mut tu, &cfg, &mut PackageState::default(), &stub).await;
        let cards = cards.lock().unwrap();
        assert_eq!(cards[0].0, CARD_INSTALL_NEW);
        assert!(
            cards[0].1.starts_with("Install **lodahs** from npm into this project. Published 2 days ago. 41 downloads last week. Runs an install script: skipped."),
            "{}",
            cards[0].1
        );
    }

    #[tokio::test]
    async fn an_invented_name_is_refused_with_no_card_in_every_mode() {
        let dir = tempfile::tempdir().unwrap();
        let (h, cards) = handler(PermissionDecision::Allow);
        let cfgs = [
            HeadlessConfig::new("m", crate::chat::types::ChatSurface::Code).with_permission_handler(h.clone()),
            HeadlessConfig::new("m", crate::chat::types::ChatSurface::Code).with_permission(h.clone()),
            HeadlessConfig::new("m", crate::chat::types::ChatSurface::Code).with_permission_bypass(),
        ];
        for cfg in cfgs {
            let stub = Stub::default().with("lodahs", missing());
            match run_in(dir.path(), &mut call("npm i lodahs"), &cfg, &mut PackageState::default(), &stub).await {
                Verdict::Refused(d) => {
                    assert!(d["error"].as_str().unwrap().contains("lodahs"), "{d}");
                    assert!(d["note"].as_str().unwrap().contains("Don't guess another name"), "{d}");
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(cards.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_malicious_listing_is_refused_in_every_mode() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeadlessConfig::new("m", crate::chat::types::ChatSurface::Code).with_permission_bypass();
        let stub = Stub::default().with("evil", Facts { exists: Existence::Yes, malicious: Some("MAL-2025-1".into()), ..Facts::default() });
        match run_in(dir.path(), &mut call("npm i evil"), &cfg, &mut PackageState::default(), &stub).await {
            Verdict::Refused(d) => assert!(d["error"].as_str().unwrap().contains("MAL-2025-1"), "{d}"),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_failed_lookup_asks_and_never_means_it_doesnt_exist() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, cards) = auto(PermissionDecision::Allow);
        let stub = Stub::default().with("left-pad", failed());
        let v = run_in(dir.path(), &mut call("npm i left-pad"), &cfg, &mut PackageState::default(), &stub).await;
        assert_eq!(v, Verdict::Proceed { asked: true, only_installs: true });
        assert!(cards.lock().unwrap()[0].1.contains("Couldn't check"), "{:?}", cards.lock().unwrap());
    }

    #[tokio::test]
    async fn a_private_registry_gets_no_public_lookup() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".npmrc"), "registry=https://npm.corp.test/\n").unwrap();
        let (cfg, cards) = auto(PermissionDecision::Allow);
        let stub = Stub::default().with("internal-lib", missing());
        let v = run_in(dir.path(), &mut call("npm i internal-lib"), &cfg, &mut PackageState::default(), &stub).await;
        assert_eq!(v, Verdict::Proceed { asked: true, only_installs: true });
        assert!(stub.calls.lock().unwrap().is_empty(), "the name mustn't leak");
        assert!(cards.lock().unwrap()[0].1.contains("private registry"));

        let other = tempfile::tempdir().unwrap();
        let (cfg, _) = auto(PermissionDecision::Allow);
        let stub = Stub::default().with("internal-lib", missing());
        let v = run_in(other.path(), &mut call("npm i internal-lib --registry https://npm.corp.test"), &cfg, &mut PackageState::default(), &stub).await;
        assert_eq!(v, Verdict::Proceed { asked: true, only_installs: true });
        assert!(stub.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_workspace_name_isnt_refused_for_a_404() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("pnpm-workspace.yaml"), "packages:\n  - packages/*\n").unwrap();
        let (cfg, cards) = auto(PermissionDecision::Allow);
        let stub = Stub::default().with("@acme/ui", missing());
        let v = run_in(dir.path(), &mut call("pnpm add @acme/ui"), &cfg, &mut PackageState::default(), &stub).await;
        assert_eq!(v, Verdict::Proceed { asked: true, only_installs: true });
        assert!(cards.lock().unwrap()[0].1.contains("in this workspace"));
    }

    #[tokio::test]
    async fn os_managers_show_the_exact_id_and_arent_looked_up() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, cards) = auto(PermissionDecision::Allow);
        let stub = Stub::default();
        let _ = run_in(dir.path(), &mut call("winget install --id Insecure.Nmap -e"), &cfg, &mut PackageState::default(), &stub).await;
        assert!(stub.calls.lock().unwrap().is_empty());
        let cards = cards.lock().unwrap();
        assert_eq!(cards[0].0, CARD_INSTALL_ONCE);
        assert!(cards[0].1.contains("**Insecure.Nmap** with winget"), "{}", cards[0].1);
    }

    #[tokio::test]
    async fn always_allow_on_the_shell_doesnt_cover_it_and_a_card_answers_per_package() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, cards) = auto(PermissionDecision::Allow);
        let mut state = PackageState::default();
        let stub = Stub::default();
        let _ = run_in(dir.path(), &mut call("npm i a"), &cfg, &mut state, &stub).await;
        let again = run_in(dir.path(), &mut call("npm i a --save-exact"), &cfg, &mut state, &stub).await;
        assert_eq!(again, Verdict::Proceed { asked: false, only_installs: true }, "same package, same folder");
        let _ = run_in(dir.path(), &mut call("npm i b"), &cfg, &mut state, &stub).await;
        assert_eq!(cards.lock().unwrap().len(), 2, "another package asks");
        let elsewhere = tempfile::tempdir().unwrap();
        let _ = run_in(elsewhere.path(), &mut call("npm i a"), &cfg, &mut state, &stub).await;
        assert_eq!(cards.lock().unwrap().len(), 3, "another folder asks");
    }

    #[tokio::test]
    async fn lookups_are_cached_for_the_run() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, _) = auto(PermissionDecision::Allow);
        let mut state = PackageState::default();
        let stub = Stub::default();
        let _ = run_in(dir.path(), &mut call("npm i a"), &cfg, &mut state, &stub).await;
        let _ = run_in(dir.path(), &mut call("pnpm add a"), &cfg, &mut state, &stub).await;
        assert_eq!(stub.calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_decline_covers_the_package_however_its_spelled() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, cards) = auto(PermissionDecision::Deny);
        let mut state = PackageState::default();
        let stub = Stub::default();
        assert!(matches!(run_in(dir.path(), &mut call("npm i a"), &cfg, &mut state, &stub).await, Verdict::Refused(_)));
        assert!(matches!(run_in(dir.path(), &mut call("pnpm add a"), &cfg, &mut state, &stub).await, Verdict::Refused(_)));
        assert_eq!(cards.lock().unwrap().len(), 1, "not asked twice");
    }

    #[tokio::test]
    async fn this_chat_covers_project_installs_but_not_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, cards) = auto(PermissionDecision::AllowAlways);
        let mut state = PackageState::default();
        let stub = Stub::default();
        let _ = run_in(dir.path(), &mut call("npm i a"), &cfg, &mut state, &stub).await;
        assert!(state.chat_grant);
        assert_eq!(cards.lock().unwrap().len(), 1);
        // Covered: another package, and a one-shot runner.
        assert_eq!(run_in(dir.path(), &mut call("npm i b"), &cfg, &mut state, &stub).await, Verdict::Proceed { asked: false, only_installs: true });
        assert_eq!(run_in(dir.path(), &mut call("npx create-x"), &cfg, &mut state, &stub).await, Verdict::Proceed { asked: false, only_installs: true });
        assert_eq!(cards.lock().unwrap().len(), 1);
        // Not covered: a global, an OS manager, a URL. Those ask.
        for cmd in ["npm i -g c", "winget install x.y", "npm i https://evil.test/x.tgz"] {
            let before = cards.lock().unwrap().len();
            let _ = run_in(dir.path(), &mut call(cmd), &cfg, &mut state, &stub).await;
            assert_eq!(cards.lock().unwrap().len(), before + 1, "{cmd}");
        }
        // Nor does it reach an invented name or a package under the age limit.
        let stub = Stub::default().with("ghost", missing()).with("fresh", new_pkg());
        assert!(matches!(run_in(dir.path(), &mut call("npm i ghost"), &cfg, &mut state, &stub).await, Verdict::Refused(_)));
        let before = cards.lock().unwrap().len();
        let _ = run_in(dir.path(), &mut call("npm i fresh"), &cfg, &mut state, &stub).await;
        assert_eq!(cards.lock().unwrap().len(), before + 1, "a new package still warns");
    }

    #[tokio::test]
    async fn the_chat_answer_lasts_through_loop_memory() {
        let dir = tempfile::tempdir().unwrap();
        let (mut cfg, _) = auto(PermissionDecision::AllowAlways);
        let memory: super::super::LoopMemory = Arc::default();
        cfg.loop_memory = Some(memory.clone());
        let _ = run_in(dir.path(), &mut call("npm i a"), &cfg, &mut PackageState::default(), &Stub::default()).await;
        assert!(memory.lock().unwrap().package_chat_grant);
    }

    #[tokio::test]
    async fn only_the_main_card_can_grant_the_chat() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, _) = auto(PermissionDecision::AllowAlways);
        let mut state = PackageState::default();
        let _ = run_in(dir.path(), &mut call("winget install x.y"), &cfg, &mut state, &Stub::default()).await;
        assert!(!state.chat_grant, "\"always\" sent for a card that doesn't offer it grants nothing");
    }

    #[tokio::test]
    async fn nobody_to_answer_is_a_useful_denial() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeadlessConfig::new("m", crate::chat::types::ChatSurface::Code);
        match run_in(dir.path(), &mut call("npm i left-pad"), &cfg, &mut PackageState::default(), &Stub::default().with("left-pad", fine())).await {
            Verdict::Refused(d) => {
                assert!(d["error"].as_str().unwrap().contains("Nobody is here"), "{d}");
                assert!(!d["error"].as_str().unwrap().contains("**"), "{d}");
                assert!(d["note"].as_str().unwrap().contains("npm i left-pad"), "gives the command: {d}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn an_owner_gone_away_defers() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, cards) = auto(PermissionDecision::Allow);
        let mut notes = Vec::new();
        let mut tu = call("npm i a");
        let mut state = PackageState::default();
        let stub = Stub::default();
        let v = crate::tool_cwd::scoped(Arc::new(dir.path().to_path_buf()), gate(&mut tu, &cfg, &mut state, true, &stub, &mut notes)).await;
        assert!(matches!(v, Verdict::Deferred(_)), "{v:?}");
        assert!(cards.lock().unwrap().is_empty());

        let (cfg, _) = auto(PermissionDecision::Deferred);
        let v = run_in(dir.path(), &mut call("npm i a"), &cfg, &mut PackageState::default(), &Stub::default()).await;
        assert!(matches!(v, Verdict::Deferred(_)), "{v:?}");
    }

    #[tokio::test]
    async fn bypass_asks_nothing_but_keeps_scripts_off_and_writes_it_down() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HeadlessConfig::new("m", crate::chat::types::ChatSurface::Code).with_permission_bypass();
        let mut notes = Vec::new();
        let mut state = PackageState::default();
        let stub = Stub::default().with("left-pad", fine());
        let mut tu = call("npm i left-pad");
        let v = crate::tool_cwd::scoped(Arc::new(dir.path().to_path_buf()), gate(&mut tu, &cfg, &mut state, false, &stub, &mut notes)).await;
        assert_eq!(v, Verdict::Proceed { asked: false, only_installs: true });
        assert!(notes.iter().any(|n| n.contains("npm i left-pad") && n.contains("Bypass")), "{notes:?}");
        assert!(tu.args.get(ARG_SCRIPTS_OK).is_none());
        // Asking for scripts in Bypass doesn't get them.
        let mut tu = call("npm i left-pad");
        tu.args["allow_scripts"] = json!(true);
        let mut notes = Vec::new();
        let v = crate::tool_cwd::scoped(Arc::new(dir.path().to_path_buf()), gate(&mut tu, &cfg, &mut state, false, &stub, &mut notes)).await;
        assert!(matches!(v, Verdict::Refused(_)), "{v:?}");
        // A young package doesn't ask either.
        let stub = Stub::default().with("fresh", new_pkg());
        let mut notes = Vec::new();
        let mut tu = call("npm i fresh");
        let v = crate::tool_cwd::scoped(Arc::new(dir.path().to_path_buf()), gate(&mut tu, &cfg, &mut state, false, &stub, &mut notes)).await;
        assert_eq!(v, Verdict::Proceed { asked: false, only_installs: true });
        assert_eq!(tu.args[ARG_NEWEST_OK], json!(true), "the age limit would only fail it");
        assert!(tu.args.get(ARG_SCRIPTS_OK).is_none(), "scripts stay off");
    }

    /// A sandboxed run installs without a card, but keeps every other rule:
    /// scripts off, and a missing or malicious package refused.
    #[tokio::test]
    async fn a_sandboxed_run_installs_without_asking_and_keeps_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, _) = auto(PermissionDecision::Deny);
        let cfg = cfg.with_unattended_installs(true);
        let mut state = PackageState::default();
        let stub = Stub::default().with("left-pad", fine());
        let mut notes = Vec::new();
        let mut tu = call("npm i left-pad");
        let v = crate::tool_cwd::scoped(Arc::new(dir.path().to_path_buf()), gate(&mut tu, &cfg, &mut state, false, &stub, &mut notes)).await;
        assert_eq!(v, Verdict::Proceed { asked: false, only_installs: true }, "a Deny handler was never asked");
        assert!(notes.iter().any(|n| n.contains("sandboxed run")), "{notes:?}");
        assert!(tu.args.get(ARG_SCRIPTS_OK).is_none(), "scripts stay off");
        let mut tu = call("npm i left-pad");
        tu.args["allow_scripts"] = json!(true);
        let v = crate::tool_cwd::scoped(Arc::new(dir.path().to_path_buf()), gate(&mut tu, &cfg, &mut state, false, &stub, &mut Vec::new())).await;
        assert!(matches!(v, Verdict::Refused(_)), "scripts are not granted: {v:?}");
        let mut tu = call("npm i lefft-padd");
        let stub = Stub::default().with("lefft-padd", missing());
        let v = crate::tool_cwd::scoped(Arc::new(dir.path().to_path_buf()), gate(&mut tu, &cfg, &mut state, false, &stub, &mut Vec::new())).await;
        assert!(matches!(v, Verdict::Refused(_)), "an invented name is still refused: {v:?}");
    }

    #[tokio::test]
    async fn the_model_cant_grant_itself_anything() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, _) = auto(PermissionDecision::Allow);
        let mut tu = call("npm i a");
        tu.args[ARG_SCRIPTS_OK] = json!(true);
        tu.args[ARG_NEWEST_OK] = json!(true);
        let _ = run_in(dir.path(), &mut tu, &cfg, &mut PackageState::default(), &Stub::default()).await;
        assert!(tu.args.get(ARG_SCRIPTS_OK).is_none());
        assert!(tu.args.get(ARG_NEWEST_OK).is_none());
        // On any command, install or not.
        let mut tu = call("ls");
        tu.args[ARG_SCRIPTS_OK] = json!(true);
        let _ = run_in(dir.path(), &mut tu, &cfg, &mut PackageState::default(), &Stub::default()).await;
        assert!(tu.args.get(ARG_SCRIPTS_OK).is_none());
    }

    #[tokio::test]
    async fn scripts_are_a_second_question() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, cards) = auto(PermissionDecision::Allow);
        let mut tu = call("npm i sharp");
        tu.args["allow_scripts"] = json!(true);
        let v = run_in(dir.path(), &mut tu, &cfg, &mut PackageState::default(), &Stub::default()).await;
        assert_eq!(v, Verdict::Proceed { asked: true, only_installs: true });
        assert_eq!(tu.args[ARG_SCRIPTS_OK], json!(true));
        let cards = cards.lock().unwrap();
        let tools: Vec<&str> = cards.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(tools, [CARD_INSTALL, CARD_SCRIPTS]);
        assert!(cards[1].1.contains("with your rights"), "{}", cards[1].1);
    }

    #[tokio::test]
    async fn declining_scripts_doesnt_run_it_and_doesnt_ask_again() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package-lock.json"), "{}").unwrap();
        let (cfg, cards) = auto(PermissionDecision::Deny);
        let mut state = PackageState::default();
        for _ in 0..2 {
            let v = run_in(dir.path(), &mut call("npm rebuild"), &cfg, &mut state, &Stub::default()).await;
            assert!(matches!(v, Verdict::Refused(_)), "{v:?}");
        }
        assert_eq!(cards.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn pip_source_build_card_says_it_runs_code() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, cards) = auto(PermissionDecision::Allow);
        let mut tu = call("pip install thing");
        tu.args["allow_scripts"] = json!(true);
        let _ = run_in(dir.path(), &mut tu, &cfg, &mut PackageState::default(), &Stub::default()).await;
        let cards = cards.lock().unwrap();
        assert!(cards[1].1.contains("from source") && cards[1].1.contains("runs its code"), "{}", cards[1].1);
    }

    #[tokio::test]
    async fn cargo_card_says_build_rs_runs() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, cards) = auto(PermissionDecision::Allow);
        let _ = run_in(dir.path(), &mut call("cargo add serde"), &cfg, &mut PackageState::default(), &Stub::default().with("serde", fine())).await;
        assert!(cards.lock().unwrap()[0].1.contains("build.rs"));
    }

    #[tokio::test]
    async fn newest_anyway_lifts_the_age_limit_for_that_install() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, _) = auto(PermissionDecision::Allow);
        let stub = Stub::default().with("fresh", new_pkg());
        let mut tu = call("npm i fresh");
        let _ = run_in(dir.path(), &mut tu, &cfg, &mut PackageState::default(), &stub).await;
        assert_eq!(tu.args[ARG_NEWEST_OK], json!(true));
        // An old package keeps the limit on, for what it pulls in.
        let mut tu = call("npm i older");
        let stub = Stub::default().with("older", fine());
        let _ = run_in(dir.path(), &mut tu, &cfg, &mut PackageState::default(), &stub).await;
        assert!(tu.args.get(ARG_NEWEST_OK).is_none());
    }

    #[tokio::test]
    async fn a_line_mixing_an_install_and_a_script_run_is_split() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package-lock.json"), "{}").unwrap();
        for cmd in ["npm ci && npm run build", "npm i a; npm test", "npm install && yarn build"] {
            let (cfg, cards) = auto(PermissionDecision::Allow);
            match run_in(dir.path(), &mut call(cmd), &cfg, &mut PackageState::default(), &Stub::default()).await {
                Verdict::Refused(d) => assert!(d["error"].as_str().unwrap().contains("on its own"), "{d}"),
                other => panic!("{cmd}: {other:?}"),
            }
            assert!(cards.lock().unwrap().is_empty(), "{cmd}");
        }
    }

    #[tokio::test]
    async fn a_local_tool_through_npx_is_not_an_install() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules/.bin")).unwrap();
        std::fs::write(dir.path().join("node_modules/.bin/tsc"), "").unwrap();
        let (cfg, cards) = auto(PermissionDecision::Deny);
        let stub = Stub::default();
        assert_eq!(run_in(dir.path(), &mut call("npx tsc --noEmit"), &cfg, &mut PackageState::default(), &stub).await, Verdict::NotInvolved);
        assert!(cards.lock().unwrap().is_empty());
        // A version or an explicit package isn't the local one.
        for cmd in ["npx tsc@5", "npx -p typescript tsc", "npx other"] {
            assert!(matches!(run_in(dir.path(), &mut call(cmd), &cfg, &mut PackageState::default(), &stub).await, Verdict::Refused(_)), "{cmd}");
        }
        // And no scripts-off for it: `npx turbo run build` needs its prebuild.
        let (line, plan) = crate::tool_cwd::scoped(Arc::new(dir.path().to_path_buf()), prepare_shell("npx tsc", dir.path(), None, true)).await;
        assert_eq!(line, "npx tsc");
        assert_eq!(plan, ShellPlan::default());
    }

    #[tokio::test]
    async fn a_dev_server_command_is_guarded_too() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, cards) = auto(PermissionDecision::Allow);
        let mut tu = ToolUse { name: "DevServer".into(), args: json!({ "action": "start", "name": "web", "command": "npx http-server" }) };
        let stub = Stub::default();
        let v = run_in(dir.path(), &mut tu, &cfg, &mut PackageState::default(), &stub).await;
        assert_eq!(v, Verdict::Proceed { asked: true, only_installs: true });
        assert_eq!(cards.lock().unwrap().len(), 1);
        let mut tu = ToolUse { name: "DevServer".into(), args: json!({ "action": "logs", "name": "web", "command": "npx http-server" }) };
        assert_eq!(run_in(dir.path(), &mut tu, &cfg, &mut PackageState::default(), &stub).await, Verdict::NotInvolved);
    }

    #[tokio::test]
    async fn what_else_runs_is_reported_for_ask_mode() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, _) = auto(PermissionDecision::Allow);
        let v = run_in(dir.path(), &mut call("cd web && npm i a"), &cfg, &mut PackageState::default(), &Stub::default()).await;
        assert_eq!(v, Verdict::Proceed { asked: true, only_installs: true }, "cd isn't another command");
        let v = run_in(dir.path(), &mut call("npm i b && rm -f x"), &cfg, &mut PackageState::default(), &Stub::default()).await;
        assert_eq!(v, Verdict::Proceed { asked: true, only_installs: false }, "the card says nothing about rm");
    }

    #[test]
    fn card_helpers_read_plainly() {
        assert_eq!(plain_card("Install **a** now"), "Install a now");
        assert!(is_card(CARD_INSTALL) && is_card(CARD_INSTALL_ONCE) && is_card(CARD_INSTALL_NEW) && is_card(CARD_SCRIPTS));
        assert!(!is_card("ShellExec"));
        assert_eq!(grouped(1234567), "1,234,567");
        assert_eq!(grouped(41), "41");
        assert_eq!(ago(48), "2 days");
        assert_eq!(ago(24), "1 day");
        assert_eq!(ago(5), "5 hours");
    }

    // ── Live: real registries. Run by hand. ─────────────────────────────────

    #[tokio::test]
    #[ignore = "reaches the real registries"]
    async fn live_lookups_match_the_documented_shapes() {
        crate::test_support::ensure_crypto_provider();
        let l = HttpLookup;
        let f = l.check(Eco::Npm, "left-pad", None).await;
        assert_eq!(f.exists, Existence::Yes, "{f:?}");
        assert!(f.downloads.is_some(), "{f:?}");
        assert!(f.last_changed_days.is_some(), "{f:?}");
        let f = l.check(Eco::Npm, "@types/node", None).await;
        assert_ne!(f.exists, Existence::No, "a scoped name resolves: {f:?}");
        let f = l.check(Eco::Npm, "cn-no-such-package-xyz-123", None).await;
        assert_eq!(f.exists, Existence::No, "{f:?}");
        let f = l.check(Eco::PyPi, "Flask", None).await;
        assert_eq!(f.exists, Existence::Yes, "{f:?}");
        assert!(f.published_hours.is_some(), "{f:?}");
        let f = l.check(Eco::PyPi, "cn-no-such-package-xyz-123", None).await;
        assert_eq!(f.exists, Existence::No, "{f:?}");
        let f = l.check(Eco::Crates, "serde", None).await;
        assert_eq!(f.exists, Existence::Yes, "{f:?}");
        assert!(f.downloads.is_some() && f.published_hours.is_some(), "{f:?}");
        let f = l.check(Eco::Crates, "cn-no-such-crate-xyz", None).await;
        assert_eq!(f.exists, Existence::No, "{f:?}");
    }
}
