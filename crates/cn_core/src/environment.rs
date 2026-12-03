//! Environments: where a chat's work happens when it isn't this computer.
//!
//! The engine, the sign-in token and the chat stay here. Only the tools' work runs in
//! the environment, so the token never reaches it..
//!
//! # A workdir says where it is
//!
//! A chat's working folder is one string, and for an environment it is a URI:
//! `wsl://Ubuntu/home/me/project`. Everything that already carries the workdir (the
//! chat's binding, recents, the folder lock, sub-agents, background jobs) carries the
//! environment with it. Code that doesn't know about environments treats it as a local
//! path that doesn't exist, so it fails. It can never run on this computer by accident,
//! which is the one rule here that must always hold: a command meant for a Linux
//! distro must not run on the user's Windows.
//!
//! Tools ask [`current`], which reads the same task-local as `tool_cwd`.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;

const WSL_PREFIX: &str = "wsl://";
const SSH_PREFIX: &str = "ssh://";
const DOCKER_PREFIX: &str = "docker://";
const PODMAN_PREFIX: &str = "podman://";
const FILE_OP_TIMEOUT: Duration = Duration::from_secs(120);

// The Files panel's scripts. Paths are only ever `$1…`. Each folder opens with a record
// saying whether it could be read, then one `kind\tsize\tname` record per entry, so one
// process answers for every folder open in the tree. `-L` and `stat -L` follow links, as
// the local listing does; a broken link stays listed (`l`). BusyBox's `find` has no
// `-printf`, and its names end at a newline, as in `list`.
const CHILDREN_SCRIPT: &str = r#"for d in "$@"; do if [ ! -e "$d" ]; then printf 'E:missing\0'; continue; fi; if [ ! -d "$d" ]; then printf 'E:notdir\0'; continue; fi; if [ ! -r "$d" ] || [ ! -x "$d" ]; then printf 'E:denied\0'; continue; fi; printf 'D\0'; if find /dev/null -maxdepth 0 -printf '' 2>/dev/null; then find -L "$d" -mindepth 1 -maxdepth 1 -printf '%y\t%s\t%f\0' 2>/dev/null; else find "$d" -mindepth 1 -maxdepth 1 -exec stat -Lc '%F|%s|%n' -- {} + 2>/dev/null | while IFS='|' read -r k s p; do case "$k" in directory) k=d;; regular*) k=f;; *) k=o;; esac; printf '%s\t%s\t%s\0' "$k" "$s" "${p##*/}"; done; find "$d" -mindepth 1 -maxdepth 1 -type l | while IFS= read -r p; do [ -e "$p" ] || printf 'l\t0\t%s\0' "${p##*/}"; done; fi; done"#;
// One line per path, blank for anything that isn't a regular file. `%y` keeps the
// fraction of a second, so an edit that leaves the size alone still moves the stamp.
const STAMPS_SCRIPT: &str = r#"for p in "$@"; do if [ -f "$p" ]; then stat -Lc '%s:%y' -- "$p" 2>/dev/null || echo; else echo; fi; done"#;
// `set -C` makes the create fail rather than truncate, whatever got there first.
const CREATE_FILE_SCRIPT: &str = r#"if [ -e "$1" ] || [ -L "$1" ]; then echo "$1: File exists" >&2; exit 1; fi; (set -C; : > "$1")"#;
const CREATE_DIR_SCRIPT: &str = r#"mkdir -- "$1""#;
// `mv` onto a folder would move into it, and onto a file would replace it.
const RENAME_SCRIPT: &str = r#"if [ -e "$2" ] || [ -L "$2" ]; then echo "$2: File exists" >&2; exit 1; fi; mv -- "$1" "$2""#;
const REMOVE_SCRIPT: &str = r#"rm -rf -- "$1""#;
// Save from the Files panel. `$1` is the path and `$2` the stamp it was loaded at, or `-`
// to overwrite whatever is there; the text comes in on stdin, so no byte of it is ever
// parsed by a shell. Exit 73 means the file isn't what was loaded, and nothing changed.
// Through a temp file in the same folder, so a reader never sees half a file and a
// failed write leaves the old one whole. In place when a rename would break something:
// a hard link, an owner this user can't give the new file, a folder it can't write to.
// The stamp printed is the temp file's: `mv` keeps it, and anything that writes after
// the rename still shows up as a change.
const SAVE_SCRIPT: &str = r#"p="$1"; want="$2"; if [ -d "$p" ]; then echo "$p: Is a directory" >&2; exit 1; fi; now=; if [ -f "$p" ]; then now=$(stat -Lc '%s:%y' -- "$p" 2>/dev/null); fi; if [ "$want" != - ] && [ "$now" != "$want" ]; then exit 73; fi; if [ -e "$p" ] && [ ! -f "$p" ]; then echo "$p: not a regular file" >&2; exit 1; fi; if [ -e "$p" ] && [ ! -w "$p" ]; then echo "$p: Permission denied" >&2; exit 1; fi; if [ -L "$p" ]; then p=$(readlink -f -- "$p") || exit 1; fi; case "$p" in */*) d="${p%/*}/";; *) d=;; esac; t="$d.cn-save.$$.tmp"; trap 'rm -f -- "$t"' EXIT; made=; if [ ! -e "$p" ] || [ "$(stat -Lc %h -- "$p")" = 1 ]; then if ( : > "$t" ) 2>/dev/null; then made=1; fi; fi; if [ -z "$made" ]; then cat > "$p" || exit 1; stat -Lc '%s:%y' -- "$p"; exit 0; fi; cat > "$t" || exit 1; inplace=; if [ -e "$p" ]; then o=$(stat -Lc %u:%g -- "$p"); if [ "$(stat -c %u:%g -- "$t")" != "$o" ]; then chown "$o" "$t" 2>/dev/null || inplace=1; fi; chmod "$(stat -Lc %a -- "$p")" "$t" 2>/dev/null; fi; if [ -n "$inplace" ]; then cat "$t" > "$p" || exit 1; stat -Lc '%s:%y' -- "$p"; exit 0; fi; s=$(stat -c '%s:%y' -- "$t"); mv -f -- "$t" "$p" || exit 1; printf '%s\n' "$s""#;

// Search across files. Runs `$1` with the rest as its arguments and the search's own
// session, and ends that session when this script's stdin closes. Killing `docker exec`,
// `wsl.exe` or `ssh` leaves the command running on the other side; their stdin closing is
// the one thing that always reaches it, however they died.
const WATCHED_SCRIPT: &str = r#"inner=$1; shift; exec 3<&0; if command -v setsid >/dev/null 2>&1; then setsid sh -c "$inner" sh "$@" </dev/null 3<&- & else sh -c "$inner" sh "$@" </dev/null 3<&- & fi; p=$!; ( cat <&3 >/dev/null; kill -TERM -"$p" 2>/dev/null || kill -TERM "$p" 2>/dev/null; sleep 2; kill -KILL -"$p" 2>/dev/null ) >/dev/null 2>&1 & w=$!; exec 3<&-; wait "$p"; c=$?; kill "$w" 2>/dev/null; exit "$c""#;
// `$1` folder, `$2` pattern, `$3` 1 for a literal, `$4` 1 to ignore case, `$5` lines per
// file, `$6` the script for one file at a time, the rest folder names to leave out. Prints
// `path NUL line:text LF`. Paths are relative. `rg` where it's installed, then `grep`.
// `find` does the walking for `grep`, since `--include` and `--exclude-dir` aren't
// everywhere; a grep with no `-Z` or `-I` (BusyBox) goes one file at a time. Exit 74 is a
// pattern this tool won't take: BusyBox refuses one only once it has a line to read, and
// with exit 1, the same as no match, so there it's what it says on stderr. GNU's warnings
// go there too, hence only there.
// Nothing but `$1…` carries the user's text.
const SEARCH_SCRIPT: &str = r#"root=$1; pat=$2; fixed=$3; nocase=$4; per=$5; each=$6; shift 6; cd -- "$root" || exit 3; i=; if [ "$nocase" = 1 ]; then i=-i; fi; if command -v rg >/dev/null 2>&1; then m=; if [ "$fixed" = 1 ]; then m=-F; fi; printf '' | rg --no-config $m $i -e "$pat" >/dev/null 2>&1; if [ $? -ge 2 ]; then exit 74; fi; for a in "$@"; do shift; set -- "$@" -g "!$a/"; done; rg --no-config --no-ignore --hidden --no-messages --color=never --no-heading --with-filename --line-number --null --max-filesize 8M -m "$per" $m $i "$@" -e "$pat" -- .; exit 0; fi; if [ "$fixed" = 1 ]; then m=-F; elif printf 'x\n' | grep -P -e '^x$' >/dev/null 2>&1; then m=-P; else m=-E; fi; full=; case "$(printf 'x\n' | grep -HZnI -e x 2>/dev/null | tr '\000' '|')" in *'|1:x') full=1;; esac; err=$(printf 'x\n' | grep $m $i -e "$pat" 2>&1 >/dev/null); rc=$?; if [ "$rc" -ge 2 ]; then exit 74; fi; if [ -z "$full" ] && [ "$rc" != 0 ] && [ -n "$err" ]; then exit 74; fi; for a in "$@"; do shift; set -- "$@" -o -name "$a"; done; set -- . -type d "(" -name .cn-none "$@" ")" -prune -o -type f -size -16385; if [ -n "$full" ]; then find "$@" -exec grep -HZnI $m $i -m "$per" -e "$pat" {} + 2>/dev/null; else find "$@" -exec sh -c "$each" sh "$m" "$i" "$per" "$pat" {} + 2>/dev/null; fi; exit 0"#;
// One file at a time, for a `grep` that can't mark where a name ends or skip binary files.
// The binary check runs only on a file with a match, which keeps the cost in the misses.
const SEARCH_EACH_SCRIPT: &str = r#"m=$1; i=$2; per=$3; pat=$4; shift 4; for f do if grep -q $m $i -e "$pat" "$f"; then b=$(head -c 8192 "$f" | tr -d -c '\000' | tr '\000' x | head -c 1); if [ -z "$b" ]; then grep -n $m $i -m "$per" -e "$pat" "$f" | while IFS= read -r l; do printf '%s\0%s\n' "$f" "$l"; done; fi; fi; done"#;
/// [`SEARCH_SCRIPT`]'s way of saying the pattern isn't one the tool there takes.
const SEARCH_BAD_PATTERN_EXIT: i32 = 74;

// Git status for the Files tree: the folder's place in its repository, then the status of
// what's under it. Exit 75 is no git, or not a repository, and nothing is ever installed.
// `--no-optional-locks` so this can't get in the way of a commit running at the time, and
// no fsmonitor, which a repository's config could point at any program.
const GIT_STATUS_SCRIPT: &str = r#"command -v git >/dev/null 2>&1 || exit 75; cd -- "$1" || exit 3; prefix=$(git rev-parse --show-prefix 2>/dev/null) || exit 75; printf '%s\0' "$prefix"; git -c core.fsmonitor=false --no-optional-locks status --porcelain=v1 -z --untracked-files=normal --ignored=traditional -- . 2>/dev/null || exit 75"#;
const GIT_NONE_EXIT: i32 = 75;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Environment {
    Wsl { distro: String },
    /// A host as the user's own `ssh` knows it (a `~/.ssh/config` name or
    /// `user@address`). Their `ssh` connects, so their config, keys, agent and jump
    /// hosts all work and we never hold a key.
    Ssh { host: String },
    /// A running container, reached with the user's own `docker` or `podman`. A stopped
    /// one is never started for them.
    Container { engine: &'static str, name: String },
}

/// What to hand `ssh` for a host. `user@server:2222` isn't a form it reads, but
/// `ssh://user@server:2222` is, so a typed port works.
pub fn ssh_destination(host: &str) -> String {
    if host.contains(':') { format!("ssh://{host}") } else { host.to_string() }
}

/// A name that can't be read as an option or break out of the URI.
fn safe_target(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name.chars().all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':' | ' '))
}

/// Quote for a POSIX shell. `ssh` joins its arguments into one string the remote shell
/// parses, so anything sent that way goes through here.
fn sh_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// How `ssh` is always run: never prompt (a hidden password prompt would hang the run),
/// and never forward the user's agent, X or ports to the host. Host keys keep the user's
/// own policy: `BatchMode` makes an unknown or changed key a refusal, never an acceptance.
const SSH_OPTIONS: &[&str] = &[
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=15",
    "-o", "LogLevel=ERROR",
    "-o", "ForwardAgent=no",
    "-o", "ForwardX11=no",
    "-o", "ClearAllForwardings=yes",
];

/// How a save from the Files panel ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveOutcome {
    /// Written. The file's stamp now, in the form [`Environment::stamps`] gives.
    Saved { stamp: String },
    /// The file isn't the version that was loaded, or is gone. Nothing was written.
    Changed,
}

/// The script's way of saying [`SaveOutcome::Changed`].
const SAVE_CHANGED_EXIT: i32 = 73;

/// An environment and the folder a chat works in there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    pub env: Environment,
    pub workdir: String,
}

/// Build the workdir string for a folder in a WSL distro.
pub fn wsl_uri(distro: &str, path: &str) -> String {
    format!("{WSL_PREFIX}{distro}/{}", path.trim_start_matches('/'))
}

/// The workdir string for this folder in this environment.
pub fn uri(env: &Environment, path: &str) -> String {
    match env {
        Environment::Wsl { distro } => wsl_uri(distro, path),
        Environment::Ssh { host } => format!("{SSH_PREFIX}{host}/{}", path.trim_start_matches('/')),
        Environment::Container { engine, name } => format!("{engine}://{name}/{}", path.trim_start_matches('/')),
    }
}

/// The environment named by a detected kind and name.
pub fn from_kind(kind: &str, name: &str) -> Option<Environment> {
    if !safe_target(name) {
        return None;
    }
    match kind {
        "wsl" => Some(Environment::Wsl { distro: name.to_string() }),
        "ssh" => Some(Environment::Ssh { host: name.to_string() }),
        "docker" => Some(Environment::Container { engine: "docker", name: name.to_string() }),
        "podman" => Some(Environment::Container { engine: "podman", name: name.to_string() }),
        _ => None,
    }
}

/// The environment a workdir string names, `None` for a local folder.
pub fn parse(workdir: &str) -> Option<Remote> {
    let (kind, rest) = if let Some(rest) = workdir.strip_prefix(WSL_PREFIX) {
        ("wsl", rest)
    } else if let Some(rest) = workdir.strip_prefix(DOCKER_PREFIX) {
        ("docker", rest)
    } else if let Some(rest) = workdir.strip_prefix(PODMAN_PREFIX) {
        ("podman", rest)
    } else {
        ("ssh", workdir.strip_prefix(SSH_PREFIX)?)
    };
    let (name, path) = rest.split_once('/').unwrap_or((rest, ""));
    Some(Remote { env: from_kind(kind, name)?, workdir: format!("/{path}") })
}

pub fn is_remote(workdir: &Path) -> bool {
    workdir.to_str().is_some_and(|s| parse(s).is_some())
}

/// Whether a path claims to be in an environment, even one [`parse`] refuses. Such a
/// path must be turned down, not handed to the local disk.
pub fn has_scheme(path: &str) -> bool {
    [WSL_PREFIX, SSH_PREFIX, DOCKER_PREFIX, PODMAN_PREFIX].iter().any(|p| path.starts_with(p))
}

/// Whether a port a command opens in this folder answers on this computer's localhost.
/// WSL forwards them. A host doesn't, and a container only if the user published it.
pub fn ports_reach_localhost(workdir: &str) -> bool {
    !matches!(parse(workdir).map(|r| r.env), Some(Environment::Ssh { .. } | Environment::Container { .. }))
}

/// How a command's stdin must be set. In a container it has to stay open, because that
/// is how Stop reaches the command (see `shell_argv`).
static CONTAINER_JOBS_RELEASED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Let every background job running in a container keep running after this process
/// ends, instead of being ended with it. For a headless runner whose result is the
/// container itself (a benchmark: the server the agent left running is part of the
/// answer). The app never calls it: there a job ends with the run or the app.
/// Jobs see it within half a second.
pub fn release_container_jobs() {
    CONTAINER_JOBS_RELEASED.store(true, std::sync::atomic::Ordering::SeqCst);
}

pub(crate) fn container_jobs_released() -> bool {
    CONTAINER_JOBS_RELEASED.load(std::sync::atomic::Ordering::SeqCst)
}

pub fn command_stdin(remote: Option<&Remote>) -> Stdio {
    if matches!(remote.map(|r| &r.env), Some(Environment::Container { .. })) {
        Stdio::piped()
    } else {
        Stdio::null()
    }
}

// ── Saved environments ───────────────────────────────────────────────────────

/// A named place to work. The variables' values are in the keychain, not here.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedEnvironment {
    pub id: String,
    pub name: String,
    pub workdir: String,
    #[serde(default)]
    pub variable_names: Vec<String>,
}

fn saved_path() -> Option<PathBuf> {
    crate::paths::account_dir().map(|d| d.join("environments.json"))
}

pub fn saved() -> Vec<SavedEnvironment> {
    saved_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn write_saved(list: &[SavedEnvironment]) -> Result<(), String> {
    let path = saved_path().ok_or("Sign in to save environments.")?;
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let json = serde_json::to_string_pretty(list).map_err(|e| e.to_string())?;
    std::fs::write(path, json).map_err(|e| e.to_string())
}

/// Save an environment. Blank variables store nothing.
pub fn save_environment(name: &str, workdir: &str, variables: &str) -> Result<SavedEnvironment, String> {
    let name = name.trim();
    if name.is_empty() || workdir.trim().is_empty() {
        return Err("An environment needs a name and a folder.".to_string());
    }
    if has_scheme(workdir.trim()) && parse(workdir.trim()).is_none() {
        return Err("That environment's name can't be used.".to_string());
    }
    let parsed = parse_dotenv(variables);
    let id = uuid::Uuid::new_v4().to_string();
    if !parsed.is_empty() {
        crate::auth::storage::save_environment_variables(&id, variables).map_err(|e| e.to_string())?;
    }
    let entry = SavedEnvironment {
        id,
        name: name.to_string(),
        workdir: workdir.trim().to_string(),
        variable_names: parsed.into_iter().map(|(k, _)| k).collect(),
    };
    let mut list = saved();
    list.insert(0, entry.clone());
    write_saved(&list)?;
    forget_cached_variables();
    Ok(entry)
}

pub fn delete_environment(id: &str) -> Result<(), String> {
    let _ = crate::auth::storage::delete_environment_variables(id);
    let mut list = saved();
    list.retain(|e| e.id != id);
    forget_cached_variables();
    write_saved(&list)
}

type VariableCache = std::sync::Mutex<std::collections::HashMap<String, Vec<(String, String)>>>;

fn variable_cache() -> &'static VariableCache {
    static CACHE: std::sync::OnceLock<VariableCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(Default::default)
}

fn forget_cached_variables() {
    variable_cache().lock().unwrap_or_else(|p| p.into_inner()).clear();
}

/// The variables saved for a workdir. The keychain is read once per folder, as an
/// unlock prompt per command would be unbearable.
pub fn variables_for(workdir: &str) -> Vec<(String, String)> {
    let mut cache = variable_cache().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(hit) = cache.get(workdir) {
        return hit.clone();
    }
    let vars = saved()
        .into_iter()
        .find(|e| e.workdir == workdir && !e.variable_names.is_empty())
        .and_then(|e| crate::auth::storage::load_environment_variables(&e.id).ok().flatten())
        .map(|text| parse_dotenv(&text))
        .unwrap_or_default();
    cache.insert(workdir.to_string(), vars.clone());
    vars
}

/// Give a command its environment's variables without putting the values on a command
/// line, where other users of a machine can read them. That rules SSH out for now:
/// `SendEnv` needs the host to agree, and the fallback would be the command line. A
/// container is told the names (see [`Environment::shell_argv`]), and `docker exec -e
/// NAME` takes the value from the environment set here.
pub fn apply_variables(cmd: &mut tokio::process::Command) {
    let Some(dir) = crate::tool_cwd::current() else { return };
    let Some(dir) = dir.to_str() else { return };
    let remote = parse(dir);
    if matches!(remote.as_ref().map(|r| &r.env), Some(Environment::Ssh { .. })) {
        return;
    }
    let vars = variables_for(dir);
    if vars.is_empty() {
        return;
    }
    let names: Vec<&str> = vars.iter().map(|(k, _)| k.as_str()).collect();
    if matches!(remote.as_ref().map(|r| &r.env), Some(Environment::Wsl { .. })) {
        // WSLENV is how Windows passes variables into a distro.
        let existing = std::env::var("WSLENV").unwrap_or_default();
        let forward = names.join(":");
        cmd.env("WSLENV", if existing.is_empty() { forward } else { format!("{existing}:{forward}") });
    }
    cmd.envs(vars.iter().map(|(k, v)| (k.as_str(), v.as_str())));
}

/// `.env` text as name/value pairs. A quoted value can span lines.
pub fn parse_dotenv(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim();
        let valid = key.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            continue;
        }
        let value = value.trim();
        let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''));
        let parsed = match quote {
            Some(q) => {
                let mut body = value[1..].to_string();
                while !body.trim_end().ends_with(q) {
                    match lines.next() {
                        Some(more) => {
                            body.push('\n');
                            body.push_str(more);
                        }
                        None => break,
                    }
                }
                let end = body.trim_end().len();
                if body[..end].ends_with(q) {
                    body.truncate(end - 1);
                }
                body
            }
            None => value.split(" #").next().unwrap_or(value).trim_end().to_string(),
        };
        out.push((key.to_string(), parsed));
    }
    out
}

/// `docker exec` flags for a saved environment's variables: names only, so the values
/// come from the client's own environment and never appear on a command line.
fn container_env_flags(names: &[&str]) -> Vec<String> {
    names.iter().flat_map(|n| ["-e".to_string(), n.to_string()]).collect()
}

/// Whether a workdir's environment can be worked in right now, in words the panels can
/// say. Only a container is asked: WSL would wake a stopped distro and SSH would connect,
/// and neither should happen because a menu is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Ready,
    Stopped,
    Paused,
    /// No container by that name any more.
    Gone,
    /// The engine is installed but its service isn't up.
    EngineDown,
    /// No `docker` or `podman` here. We never install one.
    EngineMissing,
    /// No clear answer in time, which isn't a reason to tell the user something's wrong.
    Unknown,
}

impl Availability {
    /// What to say about a command that couldn't run, `None` when there's nothing to say.
    pub fn problem(self) -> Option<&'static str> {
        match self {
            Availability::Ready | Availability::Unknown => None,
            Availability::Stopped => Some("This container isn't running. Start it yourself, then try again."),
            Availability::Paused => Some("This container is paused. Unpause it yourself, then try again."),
            Availability::Gone => Some("This container doesn't exist any more. Choose another one."),
            Availability::EngineDown => Some("Docker or Podman isn't running on this computer. Start it, then try again."),
            Availability::EngineMissing => Some("Docker or Podman isn't installed on this computer, or can't be found. The app doesn't install them."),
        }
    }
}

/// What `<engine> container inspect` said, as an answer.
fn read_availability(ok: bool, stdout: &str, stderr: &str) -> Availability {
    if ok {
        return match stdout.trim() {
            "running" | "restarting" => Availability::Ready,
            "paused" => Availability::Paused,
            "created" | "exited" | "dead" | "removing" | "stopped" | "stopping" | "configured" | "initialized" => Availability::Stopped,
            _ => Availability::Unknown,
        };
    }
    let low = stderr.to_lowercase();
    if low.contains("no such container") || low.contains("no such object") || low.contains("no container with") {
        Availability::Gone
    } else if low.contains("cannot connect to the docker daemon") || low.contains("docker daemon is not running") || low.contains("unable to connect to podman") || low.contains("error during connect") {
        Availability::EngineDown
    } else {
        Availability::Unknown
    }
}

/// Look at a workdir's container, reading only: it's never started or changed. Anything
/// that isn't a container is [`Availability::Ready`] (see [`Availability`]).
pub async fn availability(workdir: &str) -> Availability {
    let Some(Remote { env: Environment::Container { engine, name }, .. }) = parse(workdir) else {
        return Availability::Ready;
    };
    let mut cmd = tokio::process::Command::new(engine);
    cmd.args(["container", "inspect", "--format", "{{.State.Status}}", &name])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(path) = crate::paths::login_path() {
        cmd.env("PATH", path);
    }
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    match tokio::time::timeout(Duration::from_secs(5), cmd.output()).await {
        Ok(Ok(out)) => read_availability(out.status.success(), &String::from_utf8_lossy(&out.stdout), &String::from_utf8_lossy(&out.stderr)),
        Ok(Err(e)) if e.kind() == io::ErrorKind::NotFound => Availability::EngineMissing,
        _ => Availability::Unknown,
    }
}

/// The environment of the tool call running in this task.
pub fn current() -> Option<Remote> {
    let dir = crate::tool_cwd::current()?;
    parse(dir.to_str()?)
}

/// The folder as the environment sees it; a local path comes back unchanged.
pub fn inner_path(workdir: &Path) -> PathBuf {
    match workdir.to_str().and_then(parse) {
        Some(remote) => PathBuf::from(remote.workdir),
        None => workdir.to_path_buf(),
    }
}

impl Environment {
    /// For the user: which environment a command will run in.
    pub fn label(&self) -> String {
        match self {
            Environment::Wsl { distro } => format!("WSL · {distro}"),
            Environment::Ssh { host } => format!("SSH · {host}"),
            Environment::Container { engine: "podman", name } => format!("Podman · {name}"),
            Environment::Container { name, .. } => format!("Docker · {name}"),
        }
    }

    fn program(&self) -> PathBuf {
        match self {
            Environment::Wsl { .. } => PathBuf::from("wsl.exe"),
            Environment::Ssh { .. } => PathBuf::from("ssh"),
            Environment::Container { engine, .. } => PathBuf::from(engine),
        }
    }

    /// Arguments that run `script` there with `args` as `$1…`. wsl.exe passes them as
    /// given; `ssh` joins them for the remote shell, so there they're quoted.
    fn argv(&self, script: &str, args: &[&str], tty: bool) -> Vec<String> {
        match self {
            Environment::Wsl { distro } => {
                let mut v: Vec<String> = vec!["-d".into(), distro.clone(), "--exec".into()];
                v.extend(["sh", "-c", script, "sh"].map(String::from));
                v.extend(args.iter().map(|a| a.to_string()));
                v
            }
            Environment::Ssh { host } => {
                let mut v: Vec<String> = SSH_OPTIONS.iter().map(|o| o.to_string()).collect();
                // With a terminal, closing `ssh` hangs up the command on the host, which
                // is how Stop and a timeout reach it.
                if tty {
                    v.push("-tt".into());
                }
                v.push(ssh_destination(host));
                let mut remote = format!("sh -c {} sh", sh_quote(script));
                for arg in args {
                    remote.push(' ');
                    remote.push_str(&sh_quote(arg));
                }
                v.push(remote);
                v
            }
            Environment::Container { name, .. } => {
                let mut v: Vec<String> = vec!["exec".into(), "-i".into(), name.clone()];
                v.extend(["sh", "-c", script, "sh"].map(String::from));
                v.extend(args.iter().map(|a| a.to_string()));
                v
            }
        }
    }

    /// Program and arguments for a shell command in `dir`. It's a login shell, so the
    /// user's PATH (nvm, cargo, pyenv) is there. A missing folder fails the command;
    /// it doesn't run somewhere else. Nothing here goes through a Windows shell:
    /// the folder and command are separate arguments, unquoted by `sh`.
    pub fn shell_argv(&self, dir: &str, command: &str) -> (PathBuf, Vec<String>) {
        const SCRIPT: &str = r#"cd -- "$1" || exit 127; shift; if command -v bash >/dev/null 2>&1; then exec bash -lc "$1"; else exec sh -lc "$1"; fi"#;
        // The terminal `ssh` asks for would echo, translate newlines and invite colour.
        const OVER_SSH: &str = r#"stty -echo -onlcr 2>/dev/null; export TERM=dumb; "#;
        // Killing `docker exec` leaves the command running in the container, so it watches
        // for its own end. The client's stdin closes when the client dies, however it died,
        // and then the command's whole process group is ended. A background job's stdin
        // is /dev/null, so the watcher gets the real one through fd 3. Not a login shell:
        // that would replace the PATH the image set. A `release` line instead lets the
        // command go on after the client ends (see [`release_container_jobs`]).
        const IN_CONTAINER: &str = r#"cd -- "$1" || exit 127; shift; exec 3<&0; if command -v bash >/dev/null 2>&1; then s=bash; else s=sh; fi; if command -v setsid >/dev/null 2>&1; then setsid "$s" -c "$1" </dev/null 3<&- & else "$s" -c "$1" </dev/null 3<&- & fi; p=$!; ( read -r x <&3; [ "$x" = release ] && exit 0; cat <&3 >/dev/null; kill -TERM -"$p" 2>/dev/null || kill -TERM "$p" 2>/dev/null; sleep 2; kill -KILL -"$p" 2>/dev/null ) >/dev/null 2>&1 & w=$!; exec 3<&-; wait "$p"; c=$?; kill "$w" 2>/dev/null; exit "$c""#;
        let script = match self {
            Environment::Ssh { .. } => format!("{OVER_SSH}{SCRIPT}"),
            Environment::Wsl { .. } => SCRIPT.to_string(),
            Environment::Container { .. } => IN_CONTAINER.to_string(),
        };
        let mut argv = self.argv(&script, &[dir, command], true);
        if matches!(self, Environment::Container { .. }) {
            let saved_vars = crate::tool_cwd::current().and_then(|d| d.to_str().map(variables_for)).unwrap_or_default();
            let names: Vec<&str> = saved_vars.iter().map(|(k, _)| k.as_str()).collect();
            argv.splice(2..2, container_env_flags(&names));
        }
        (self.program(), argv)
    }

    /// Settings every process launched for this environment needs.
    pub fn prepare_command(&self, cmd: &mut tokio::process::Command) {
        match self {
            // wsl.exe's own messages are UTF-16 without this.
            Environment::Wsl { .. } => {
                cmd.env("WSL_UTF8", "1");
            }
            Environment::Ssh { .. } => {}
            // An app opened from a Mac's Dock has no PATH to find `docker` with.
            Environment::Container { .. } => {
                if let Some(path) = crate::paths::login_path() {
                    cmd.env("PATH", path);
                }
            }
        }
    }

    /// Run a script with its arguments as `$1…` and return what it printed.
    async fn run(&self, script: &str, args: &[&str], stdin: Option<&[u8]>) -> io::Result<Captured> {
        let mut cmd = tokio::process::Command::new(self.program());
        cmd.args(self.argv(script, args, false));
        self.prepare_command(&mut cmd);
        cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);
        crate::agent_job::prepare(&mut cmd);
        let mut child = cmd.spawn()?;
        crate::agent_job::adopt(&child);
        let input = child.stdin.take();
        let data = stdin.map(<[u8]>::to_vec);
        let feed = async move {
            if let (Some(mut pipe), Some(data)) = (input, data) {
                pipe.write_all(&data).await?;
                pipe.shutdown().await?;
            }
            Ok::<(), io::Error>(())
        };
        let (fed, output) = tokio::time::timeout(FILE_OP_TIMEOUT, async { tokio::join!(feed, child.wait_with_output()) })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("{} didn't answer in time", self.label())))?;
        let output = output?;
        // A full pipe breaking usually means the script failed; its status says why.
        if let Err(e) = fed {
            if output.status.success() {
                return Err(e);
            }
        }
        Ok(Captured {
            ok: output.status.success(),
            code: output.status.code(),
            stdout: output.stdout,
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        })
    }

    /// The same, blocking: for the prompt, which is built outside the async tools.
    fn run_blocking(&self, script: &str, args: &[&str]) -> Option<Vec<u8>> {
        let mut cmd = std::process::Command::new(self.program());
        cmd.args(self.argv(script, args, false));
        cmd.env("WSL_UTF8", "1").stdin(Stdio::null()).stderr(Stdio::null());
        if let (Environment::Container { .. }, Some(path)) = (self, crate::paths::login_path()) {
            cmd.env("PATH", path);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        cmd.output().ok().filter(|o| o.status.success()).map(|o| o.stdout)
    }

    /// The contents of the files that exist out of `paths`, in order.
    pub fn read_existing_blocking(&self, paths: &[String]) -> Vec<(String, String)> {
        const SCRIPT: &str = r#"for p in "$@"; do if [ -f "$p" ]; then printf '%s\0' "$p"; head -c 262144 -- "$p" | tr -d '\000'; printf '\0'; fi; done"#;
        let args: Vec<&str> = paths.iter().map(String::as_str).collect();
        let Some(out) = self.run_blocking(SCRIPT, &args) else { return Vec::new() };
        let mut fields = out.split(|b| *b == 0);
        let mut found = Vec::new();
        while let (Some(path), Some(body)) = (fields.next(), fields.next()) {
            found.push((String::from_utf8_lossy(path).into_owned(), String::from_utf8_lossy(body).into_owned()));
        }
        found
    }

    /// Read a shell's saved directory and remove the file.
    pub async fn take_text(&self, path: &str) -> Option<String> {
        const SCRIPT: &str = r#"cat -- "$1" && rm -f -- "$1""#;
        let out = self.run(SCRIPT, &[path], None).await.ok()?;
        out.ok.then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub async fn stat(&self, path: &str) -> io::Result<Meta> {
        let out = self.run(r#"stat -Lc '%F|%s' -- "$1""#, &[path], None).await?;
        let out = out.checked(path)?;
        let text = String::from_utf8_lossy(&out.stdout);
        let (kind, size) = text.trim().rsplit_once('|').unwrap_or(("", "0"));
        Ok(Meta {
            file: kind.contains("regular"),
            dir: kind == "directory",
            size: size.parse().unwrap_or(0),
        })
    }

    pub async fn read_up_to(&self, path: &str, max: usize) -> io::Result<Vec<u8>> {
        let n = max.to_string();
        Ok(self.run(r#"head -c "$2" -- "$1""#, &[path, &n], None).await?.checked(path)?.stdout)
    }

    pub async fn read(&self, path: &str) -> io::Result<Vec<u8>> {
        Ok(self.run(r#"cat -- "$1""#, &[path], None).await?.checked(path)?.stdout)
    }

    /// Replace a file in one step, keeping its permissions. A symlink is written
    /// through, so it stays a link.
    pub async fn write(&self, path: &str, data: &[u8]) -> io::Result<()> {
        const SCRIPT: &str = r#"if [ -L "$1" ]; then exec cat > "$1"; fi; t="$1.cn-tmp.$$"; cat > "$t" || { rm -f -- "$t"; exit 1; }; if [ -e "$1" ]; then chmod --reference="$1" "$t" 2>/dev/null; fi; mv -f -- "$t" "$1""#;
        self.run(SCRIPT, &[path], Some(data)).await?.checked(path)?;
        Ok(())
    }

    /// Save for the Files panel: refuse if the file isn't at `expected` (`None`
    /// overwrites), keep its permissions and owner, and return its new stamp. See
    /// [`SAVE_SCRIPT`].
    pub async fn save(&self, path: &str, expected: Option<&str>, data: &[u8]) -> io::Result<SaveOutcome> {
        let out = self.run(SAVE_SCRIPT, &[path, expected.unwrap_or("-")], Some(data)).await?;
        if out.code == Some(SAVE_CHANGED_EXIT) {
            return Ok(SaveOutcome::Changed);
        }
        let out = out.checked(path)?;
        Ok(SaveOutcome::Saved { stamp: String::from_utf8_lossy(&out.stdout).trim().to_string() })
    }

    pub async fn append(&self, path: &str, data: &[u8]) -> io::Result<()> {
        self.run(r#"cat >> "$1""#, &[path], Some(data)).await?.checked(path)?;
        Ok(())
    }

    pub async fn create_dirs(&self, path: &str) -> io::Result<()> {
        self.run(r#"mkdir -p -- "$1""#, &[path], None).await?.checked(path)?;
        Ok(())
    }

    /// One folder's entries.
    pub async fn list(&self, path: &str) -> io::Result<Vec<DirEntry>> {
        const SCRIPT: &str = r#"if find /dev/null -maxdepth 0 -printf '' 2>/dev/null; then find "$1" -mindepth 1 -maxdepth 1 -printf '%y\t%s\t%f\0'; else [ -d "$1" ] || { echo "$1: No such file or directory" >&2; exit 1; }; find "$1" -mindepth 1 -maxdepth 1 | while IFS= read -r p; do case "$(stat -c %F "$p")" in directory) k=d;; symbolic*) k=l;; regular*) k=f;; *) k=o;; esac; printf '%s\t%s\t%s\0' "$k" "$(stat -c %s "$p")" "${p##*/}"; done; fi"#;
        let out = self.run(SCRIPT, &[path], None).await?.checked(path)?;
        Ok(out
            .stdout
            .split(|b| *b == 0)
            .filter_map(|row| {
                let row = String::from_utf8_lossy(row);
                let mut parts = row.splitn(3, '\t');
                let (kind, size, name) = (parts.next()?, parts.next()?, parts.next()?);
                let kind = match kind {
                    "d" => "dir",
                    "f" => "file",
                    "l" => "symlink",
                    _ => "other",
                };
                Some(DirEntry { name: name.to_string(), kind, size: size.parse().unwrap_or(0) })
            })
            .collect())
    }

    /// Several folders' entries in one process, following links, for the Files panel.
    /// The outer error is the environment not answering; the inner one, that folder.
    pub async fn children(&self, dirs: &[&str]) -> io::Result<Vec<io::Result<Vec<DirEntry>>>> {
        let out = self.run(CHILDREN_SCRIPT, dirs, None).await?.checked("listing")?;
        parse_children(&out.stdout, dirs.len())
    }

    /// A stamp per path, `None` for one that isn't a regular file, in one process.
    pub async fn stamps(&self, paths: &[&str]) -> io::Result<Vec<Option<String>>> {
        let out = self.run(STAMPS_SCRIPT, paths, None).await?.checked("stamps")?;
        parse_stamps(&out.stdout, paths.len())
    }

    /// Make an empty file. An existing one is refused, never truncated.
    pub async fn create_file(&self, path: &str) -> io::Result<()> {
        self.run(CREATE_FILE_SCRIPT, &[path], None).await?.checked(path)?;
        Ok(())
    }

    /// Make one folder. Unlike [`Self::create_dirs`], an existing one is refused.
    pub async fn create_dir(&self, path: &str) -> io::Result<()> {
        self.run(CREATE_DIR_SCRIPT, &[path], None).await?.checked(path)?;
        Ok(())
    }

    /// Rename without replacing anything.
    pub async fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.run(RENAME_SCRIPT, &[from, to], None).await?.checked(from)?;
        Ok(())
    }

    /// Delete a file or a whole folder, for good: an environment has no recycle bin. A
    /// link goes, and what it points at stays.
    pub async fn remove(&self, path: &str) -> io::Result<()> {
        self.run(REMOVE_SCRIPT, &[path], None).await?.checked(path)?;
        Ok(())
    }

    /// Files under `root`, relative to it, skipping folders named in `skip`.
    pub async fn walk_files(&self, root: &str, max_depth: usize, skip: &[&str]) -> io::Result<Vec<String>> {
        // `$3…` are the skipped names; the `-o -name` chain is built in the shell so
        // nothing is interpolated into the script.
        const SCRIPT: &str = r#"root=$1; depth=$2; shift 2; if find /dev/null -maxdepth 0 -printf '' 2>/dev/null; then set -- "$root" -maxdepth "$depth" -type d "(" -name .cn-none "$@" ")" -prune -o -type f -printf '%P\0'; find "$@" | head -z -n 200000; else cd -- "$root" || exit 1; set -- . -maxdepth "$depth" -type d "(" -name .cn-none "$@" ")" -prune -o -type f -print; find "$@" | head -n 200000 | sed 's|^\./||' | tr '\n' '\000'; fi"#;
        let depth = max_depth.to_string();
        let mut args: Vec<&str> = vec![root, &depth];
        for name in skip {
            args.extend(["-o", "-name", name]);
        }
        let out = self.run(SCRIPT, &args, None).await?.checked(root)?;
        Ok(out.stdout.split(|b| *b == 0).filter(|p| !p.is_empty()).map(|p| String::from_utf8_lossy(p).into_owned()).collect())
    }

    /// Search file contents with the environment's `grep`. Perl syntax where it's
    /// available, as it's the closest to what the local Grep accepts.
    pub async fn grep(&self, query: &GrepQuery<'_>) -> io::Result<Vec<GrepHit>> {
        const SCRIPT: &str = r#"root=$1; pat=$2; total=$3; per=$4; shift 4; grep -P '' /dev/null 2>/dev/null; if [ $? -eq 2 ]; then mode=-E; else mode=-P; fi; grep -rnIZ -e x /dev/null 2>/dev/null; if [ $? -ne 2 ]; then grep -rnIZ "$mode" -m "$per" "$@" -e "$pat" -- "$root" | head -n "$total"; else inc=; for a in "$@"; do shift; case "$a" in --exclude-dir=*) set -- "$@" -o -name "${a#--exclude-dir=}";; --include=*) inc=${a#--include=};; esac; done; if [ -n "$inc" ]; then set -- "$root" -type d "(" -name .cn-none "$@" ")" -prune -o -type f -name "$inc"; else set -- "$root" -type d "(" -name .cn-none "$@" ")" -prune -o -type f; fi; find "$@" -exec grep -Hn "$mode" -m "$per" -e "$pat" {} + | head -n "$total"; fi"#;
        let total = query.max_total.to_string();
        let per = query.max_per_file.to_string();
        let mut owned: Vec<String> = query.skip.iter().map(|d| format!("--exclude-dir={d}")).collect();
        if let Some(glob) = query.include {
            owned.push(format!("--include={glob}"));
        }
        let mut args: Vec<&str> = vec![query.root, query.pattern, &total, &per];
        args.extend(owned.iter().map(String::as_str));
        let out = self.run(SCRIPT, &args, None).await?.checked(query.root)?;
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text
            .lines()
            .filter_map(|row| {
                // BusyBox's grep has no `-Z`, so there the name ends at a colon.
                let (file, rest) = row.split_once('\0').or_else(|| row.split_once(':'))?;
                let (line, text) = rest.split_once(':')?;
                Some(GrepHit { file: file.to_string(), line: line.parse().ok()?, text: text.to_string() })
            })
            .collect())
    }

    /// Search file contents for the Files panel, handing over each line as it's found:
    /// `on_hit(path relative to the root, line, text)`, and `false` from it ends the
    /// search. So does dropping this future, on both sides: see [`WATCHED_SCRIPT`].
    pub async fn search_contents(&self, query: &ContentSearch<'_>, on_hit: &mut (dyn FnMut(&str, u64, &str) -> bool + Send)) -> io::Result<SearchEnd> {
        use tokio::io::AsyncReadExt;
        let (fixed, nocase, per) = (if query.literal { "1" } else { "0" }, if query.ignore_case { "1" } else { "0" }, query.max_per_file.to_string());
        let mut args: Vec<&str> = vec![SEARCH_SCRIPT, query.root, query.pattern, fixed, nocase, &per, SEARCH_EACH_SCRIPT];
        args.extend(query.skip.iter().map(String::as_str));
        let mut cmd = tokio::process::Command::new(self.program());
        cmd.args(self.argv(WATCHED_SCRIPT, &args, false));
        self.prepare_command(&mut cmd);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);
        crate::agent_job::prepare(&mut cmd);
        let mut child = cmd.spawn()?;
        crate::agent_job::adopt(&child);
        // Held until the end: closing it is what stops the search over there.
        let held_open = child.stdin.take();
        let mut out = child.stdout.take().ok_or_else(|| io::Error::other("no output pipe"))?;
        let mut err = child.stderr.take().ok_or_else(|| io::Error::other("no error pipe"))?;
        let stderr = tokio::spawn(async move {
            let mut text = Vec::new();
            let _ = err.read_to_end(&mut text).await;
            String::from_utf8_lossy(&text).trim().to_string()
        });
        let mut records = HitRecords::default();
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let n = out.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if !records.feed(&chunk[..n], on_hit) {
                stderr.abort();
                return Ok(SearchEnd::Finished);
            }
        }
        drop(held_open);
        let status = child.wait().await?;
        let stderr = stderr.await.unwrap_or_default();
        if status.code() == Some(SEARCH_BAD_PATTERN_EXIT) {
            return Ok(SearchEnd::BadPattern);
        }
        Captured { ok: status.success(), code: status.code(), stdout: Vec::new(), stderr }.checked(query.root)?;
        Ok(SearchEnd::Finished)
    }

    /// `git status` for a folder, as the folder's prefix in its repository, a NUL, and
    /// `--porcelain=v1 -z`. `None` when git isn't there or this isn't a repository.
    pub async fn git_status(&self, dir: &str) -> io::Result<Option<Vec<u8>>> {
        let out = self.run(GIT_STATUS_SCRIPT, &[dir], None).await?;
        if out.code == Some(GIT_NONE_EXIT) {
            return Ok(None);
        }
        Ok(Some(out.checked(dir)?.stdout))
    }

    /// Where a program is there, if it is. The name is passed as an argument.
    pub async fn find_program(&self, name: &str) -> Option<String> {
        let out = self.run(r#"command -v -- "$1""#, &[name], None).await.ok()?;
        let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (out.ok && !path.is_empty()).then_some(path)
    }

    /// Where the folder picker opens: the user's home folder, or in a container the
    /// image's working folder, which is usually the project.
    pub async fn home(&self) -> io::Result<String> {
        let script = match self {
            Environment::Container { .. } => r#"printf %s "$PWD""#,
            _ => r#"printf %s "$HOME""#,
        };
        let out = self.run(script, &[], None).await?.checked("home")?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// A folder's real path and its visible subfolders, for the picker.
    pub async fn browse(&self, path: &str) -> io::Result<(String, Vec<String>)> {
        const SCRIPT: &str = r#"cd -- "$1" && pwd && find . -mindepth 1 -maxdepth 1 -type d -not -name '.*' | sed 's|^\./||'"#;
        let out = self.run(SCRIPT, &[path], None).await?.checked(path)?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut lines = text.lines();
        let real = lines.next().unwrap_or(path).to_string();
        let mut dirs: Vec<String> = lines.map(str::to_string).collect();
        dirs.sort_by_key(|d| d.to_lowercase());
        Ok((real, dirs))
    }
}

pub struct GrepQuery<'a> {
    pub root: &'a str,
    pub pattern: &'a str,
    pub include: Option<&'a str>,
    pub skip: &'a [&'a str],
    pub max_total: usize,
    pub max_per_file: usize,
}

pub struct GrepHit {
    pub file: String,
    pub line: usize,
    pub text: String,
}

/// One [`Environment::search_contents`].
pub struct ContentSearch<'a> {
    pub root: &'a str,
    pub pattern: &'a str,
    /// `pattern` is plain text, not a regex.
    pub literal: bool,
    pub ignore_case: bool,
    pub max_per_file: usize,
    /// Folder names to leave out, anywhere. Plain names, not patterns.
    pub skip: &'a [String],
}

/// How a search ended. A file with no match isn't an error, and neither is one that
/// can't be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchEnd {
    Finished,
    BadPattern,
}

/// Cuts [`SEARCH_SCRIPT`]'s output into hits, as it arrives in pieces. A record split
/// across two reads, or a multibyte character split inside one, waits for the rest.
#[derive(Default)]
struct HitRecords {
    pending: Vec<u8>,
    /// How far `pending` has been looked through, so a long line isn't rescanned per read.
    scanned: usize,
}

impl HitRecords {
    /// `false` once `on_hit` has said to stop.
    fn feed(&mut self, bytes: &[u8], on_hit: &mut (dyn FnMut(&str, u64, &str) -> bool + Send)) -> bool {
        self.pending.extend_from_slice(bytes);
        let mut start = 0;
        let mut go_on = true;
        while go_on {
            let Some(nul) = self.pending[start..].iter().position(|b| *b == 0).map(|p| p + start) else { break };
            let from = self.scanned.max(nul + 1);
            let Some(end) = self.pending[from..].iter().position(|b| *b == b'\n').map(|p| p + from) else {
                self.scanned = self.pending.len();
                break;
            };
            self.scanned = 0;
            let body = String::from_utf8_lossy(&self.pending[nul + 1..end]);
            // Anything else is a tool's note, such as `rg` stopping at a binary file.
            if let Some((line, text)) = body.split_once(':') {
                if let Ok(line) = line.parse::<u64>() {
                    let path = String::from_utf8_lossy(&self.pending[start..nul]);
                    let path = path.strip_prefix("./").unwrap_or(&path);
                    go_on = on_hit(path, line, text.strip_suffix('\r').unwrap_or(text));
                }
            }
            start = end + 1;
        }
        if start > 0 {
            self.scanned = self.scanned.saturating_sub(start);
            self.pending.drain(..start);
        }
        go_on
    }
}

pub struct DirEntry {
    pub name: String,
    pub kind: &'static str,
    pub size: u64,
}

/// What [`CHILDREN_SCRIPT`] printed, one result per folder. Anything short of that many
/// answers is a broken reply, and a folder must not read as empty because of it.
fn parse_children(raw: &[u8], folders: usize) -> io::Result<Vec<io::Result<Vec<DirEntry>>>> {
    let mut found: Vec<io::Result<Vec<DirEntry>>> = Vec::with_capacity(folders);
    for record in raw.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let record = String::from_utf8_lossy(record);
        match record.as_ref() {
            "D" => found.push(Ok(Vec::new())),
            "E:missing" => found.push(Err(io::Error::new(io::ErrorKind::NotFound, "No such file or directory"))),
            "E:denied" => found.push(Err(io::Error::new(io::ErrorKind::PermissionDenied, "Permission denied"))),
            "E:notdir" => found.push(Err(io::Error::other("Not a directory"))),
            row => {
                let mut parts = row.splitn(3, '\t');
                let (Some(kind), Some(size), Some(name)) = (parts.next(), parts.next(), parts.next()) else { continue };
                if let Some(Ok(entries)) = found.last_mut() {
                    let kind = match kind {
                        "d" => "dir",
                        "f" => "file",
                        "l" => "symlink",
                        _ => "other",
                    };
                    entries.push(DirEntry { name: name.to_string(), kind, size: size.parse().unwrap_or(0) });
                }
            }
        }
    }
    if found.len() != folders {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "The folder listing came back incomplete."));
    }
    Ok(found)
}

/// What [`STAMPS_SCRIPT`] printed. A short reply is an error: reading it as "gone" would
/// tell an open tab that its file was deleted.
fn parse_stamps(raw: &[u8], paths: usize) -> io::Result<Vec<Option<String>>> {
    let text = String::from_utf8_lossy(raw);
    let stamps: Vec<Option<String>> = text.lines().map(|l| Some(l.trim().to_string()).filter(|s| !s.is_empty())).collect();
    if stamps.len() != paths {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "The file check came back incomplete."));
    }
    Ok(stamps)
}

struct Captured {
    ok: bool,
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: String,
}

impl Captured {
    fn checked(self, what: &str) -> io::Result<Self> {
        if self.ok {
            return Ok(self);
        }
        let low = self.stderr.to_lowercase();
        if low.contains("is not running") || low.contains("can only exec into running") {
            return Err(io::Error::other("This container isn't running. Start it yourself, then try again."));
        }
        if low.contains("is paused") {
            return Err(io::Error::other("This container is paused. Unpause it yourself, then try again."));
        }
        // A minimal image: `docker exec` found no `sh` to run our scripts with.
        if low.contains("\"sh\": executable file not found") || low.contains("exec: \"sh\"") {
            return Err(io::Error::other("This container has no shell, so it can't be worked in. Choose another one."));
        }
        if low.contains("no such container") {
            return Err(io::Error::new(io::ErrorKind::NotFound, "This container doesn't exist any more. Choose another one."));
        }
        if low.contains("cannot connect to the docker daemon") || low.contains("docker daemon is not running") || low.contains("unable to connect to podman") {
            return Err(io::Error::other("Docker or Podman isn't running on this computer. Start it, then try again."));
        }
        // What `ssh` says when it can't get in, as what to do about it.
        if low.contains("host key verification failed") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "This host's key isn't trusted yet, or it has changed. Connect once with ssh in a terminal to check and accept it, then try again.",
            ));
        }
        if low.contains("permission denied (") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "This host didn't accept your SSH key. Passwords can't be typed here: set up a key or ssh-agent for it, then try again.",
            ));
        }
        let kind = if low.contains("no such file") {
            io::ErrorKind::NotFound
        } else if low.contains("file exists") {
            io::ErrorKind::AlreadyExists
        } else if low.contains("permission denied") {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::Other
        };
        let detail: String = if self.stderr.is_empty() {
            format!("exit code {:?}", self.code)
        } else {
            self.stderr.chars().take(400).collect()
        };
        Err(io::Error::new(kind, format!("{what}: {detail}")))
    }
}

/// Something on this machine that work could run in.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Detected {
    /// `wsl`, `docker`, `podman`, `ssh`, `lima`, `multipass`, `distrobox`, `toolbox`.
    pub kind: &'static str,
    pub name: String,
    /// A chat can work in it today; the others are shown, marked as coming. Only running
    /// containers are listed.
    pub ready: bool,
}

/// What this machine already has, on any OS. We find environments and never install
/// any. Detection only reads: list commands and the SSH config file. Nothing connects,
/// nothing starts (no stopped VM wakes, no remote host is contacted), and a tool that
/// isn't installed or doesn't answer is just absent from the list.
pub async fn detect() -> Vec<Detected> {
    let (wsl, docker, podman, lima, multipass, distrobox, toolbox) = tokio::join!(
        listed("wsl.exe", &["-l", "-q"], parse_distros),
        listed("docker", &["ps", "--format", "{{.Names}}"], parse_names),
        listed("podman", &["ps", "--format", "{{.Names}}"], parse_names),
        listed("limactl", &["list", "--quiet"], parse_names),
        listed("multipass", &["list", "--format", "csv"], parse_csv_names),
        listed("distrobox", &["list", "--no-color"], parse_table_names),
        listed("toolbox", &["list", "--containers"], parse_toolbox_names),
    );
    let mut found = Vec::new();
    let mut add = |kind, ready, names: Vec<String>| {
        found.extend(names.into_iter().map(|name| Detected { kind, name, ready }));
    };
    add("wsl", true, wsl);
    add("ssh", true, ssh_hosts());
    add("docker", true, docker);
    add("podman", true, podman);
    add("lima", false, lima);
    add("multipass", false, multipass);
    add("distrobox", false, distrobox);
    add("toolbox", false, toolbox);
    found
}

/// The WSL distros on this machine.
pub async fn detect_wsl() -> Vec<String> {
    listed("wsl.exe", &["-l", "-q"], parse_distros).await
}

/// Run one list command, briefly. Any failure means there's nothing to offer.
async fn listed(program: &str, args: &[&str], parse: fn(&[u8]) -> Vec<String>) -> Vec<String> {
    if program.ends_with(".exe") && !cfg!(windows) {
        return Vec::new();
    }
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args).env("WSL_UTF8", "1").stdin(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
    if let Some(path) = crate::paths::login_path() {
        cmd.env("PATH", path);
    }
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    match tokio::time::timeout(Duration::from_secs(5), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => parse(&out.stdout),
        _ => Vec::new(),
    }
}

fn usable_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('-')
}

fn parse_names(raw: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(raw).lines().map(str::trim).filter(|n| usable_name(n)).map(str::to_string).collect()
}

/// `multipass list --format csv`: a header, then `Name,State,…`.
fn parse_csv_names(raw: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(raw);
    text.lines().skip(1).filter_map(|l| l.split(',').next()).map(str::trim).filter(|n| usable_name(n)).map(str::to_string).collect()
}

/// `distrobox list`: a header, then `ID | NAME | STATUS | IMAGE`.
fn parse_table_names(raw: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(raw);
    text.lines().skip(1).filter_map(|l| l.split('|').nth(1)).map(str::trim).filter(|n| usable_name(n)).map(str::to_string).collect()
}

/// `toolbox list --containers`: a header, then `ID  NAME  CREATED  STATUS  IMAGE`.
fn parse_toolbox_names(raw: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(raw);
    text.lines().skip(1).filter_map(|l| l.split_whitespace().nth(1)).filter(|n| usable_name(n)).map(str::to_string).collect()
}

/// The hosts named in the user's SSH config. Only the config is read, never a key, and
/// nothing connects.
fn ssh_hosts() -> Vec<String> {
    let Some(ssh_dir) = dirs::home_dir().map(|h| h.join(".ssh")) else { return Vec::new() };
    let mut hosts = Vec::new();
    let mut seen_files = 0;
    read_ssh_config(&ssh_dir.join("config"), &ssh_dir, &mut hosts, &mut seen_files);
    hosts
}

fn read_ssh_config(path: &Path, ssh_dir: &Path, hosts: &mut Vec<String>, files: &mut usize) {
    // A bound, because `Include` can point anywhere, including back at itself.
    *files += 1;
    if *files > 32 {
        return;
    }
    let Ok(text) = std::fs::read_to_string(path) else { return };
    let (names, includes) = parse_ssh_config(&text);
    for name in names {
        if !hosts.contains(&name) {
            hosts.push(name);
        }
    }
    for include in includes {
        for file in include_files(&include, ssh_dir) {
            read_ssh_config(&file, ssh_dir, hosts, files);
        }
    }
}

/// Git services take a key but give no shell, so an alias for one isn't an environment.
const GIT_ONLY_HOSTS: &[&str] = &["github.com", "gitlab.com", "bitbucket.org", "ssh.dev.azure.com"];

/// `Host` names you can actually connect to (no patterns) and `Include` targets.
fn parse_ssh_config(text: &str) -> (Vec<String>, Vec<String>) {
    let (mut names, mut includes) = (Vec::new(), Vec::new());
    let mut block_start = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
        let (key, value) = (parts.next().unwrap_or(""), parts.next().unwrap_or("").trim());
        if key.eq_ignore_ascii_case("hostname") {
            if GIT_ONLY_HOSTS.contains(&value.to_lowercase().as_str()) {
                names.truncate(block_start);
            }
        } else if key.eq_ignore_ascii_case("host") {
            block_start = names.len();
            names.extend(
                value
                    .split_whitespace()
                    .map(|n| n.trim_matches('"'))
                    .filter(|n| usable_name(n) && !n.contains(['*', '?', '!']))
                    .map(str::to_string),
            );
        } else if key.eq_ignore_ascii_case("include") {
            includes.extend(value.split_whitespace().map(|n| n.trim_matches('"').to_string()));
        }
    }
    (names, includes)
}

/// An `Include` target's files. Relative means under `~/.ssh`. Handles the common
/// `dir/*` and `dir/*.conf` forms.
fn include_files(pattern: &str, ssh_dir: &Path) -> Vec<PathBuf> {
    let expanded = match pattern.strip_prefix("~/") {
        Some(rest) => dirs::home_dir().map(|h| h.join(rest)).unwrap_or_else(|| PathBuf::from(pattern)),
        None if Path::new(pattern).is_absolute() => PathBuf::from(pattern),
        None => ssh_dir.join(pattern),
    };
    let leaf = expanded.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let Some((before, after)) = leaf.split_once('*') else { return vec![expanded] };
    let Some(Ok(entries)) = expanded.parent().map(std::fs::read_dir) else { return Vec::new() };
    entries
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with(before) && name.ends_with(after)
        })
        .map(|e| e.path())
        .collect()
}

fn parse_distros(raw: &[u8]) -> Vec<String> {
    // Older wsl.exe ignores WSL_UTF8 and answers in UTF-16.
    let text: String = String::from_utf8_lossy(raw).chars().filter(|c| *c != '\0').collect();
    text.lines()
        .map(str::trim)
        // Docker's own distros are its plumbing, not somewhere to work.
        .filter(|d| !d.is_empty() && !d.starts_with('-') && !d.starts_with("docker-desktop"))
        .map(str::to_string)
        .collect()
}

/// Tools that act on this computer's own files, devices or processes and have no
/// version for an environment yet. They refuse rather than do it here by mistake.
const LOCAL_ONLY_TOOLS: &[&str] = &[
    "AdbShell", "ApkAnalyze", "Artifact", "BinaryInfo", "BinaryStrings", "CodeMap",
    "DecompileFunction", "EnsureTool", "FindFolders", "FindRefs", "FunctionTable",
    "GhidraDecompile", "Monitor", "PatchBinary", "Recon", "RunTests", "SaveSkill",
    "Scrcpy", "SetWorkdir", "ShowInApp", "UseSkill",
];

pub fn tool_works_in_environment(name: &str) -> bool {
    !LOCAL_ONLY_TOOLS.contains(&name)
}

impl Remote {
    /// A tool's path argument: absolute as given, otherwise under the chat's folder.
    pub fn resolve(&self, path: &str) -> String {
        if path.starts_with('/') {
            return path.to_string();
        }
        let rel = path.strip_prefix("./").unwrap_or(path);
        if rel.is_empty() || rel == "." {
            return self.workdir.clone();
        }
        format!("{}/{rel}", self.workdir.trim_end_matches('/'))
    }

    /// The prompt's note, so the model works for Linux, not the desktop's OS.
    pub fn prompt_note(&self) -> String {
        let container = if matches!(self.env, Environment::Container { .. }) {
            "It's a container: files outside its mounted folders are lost when it's recreated, \
             and a port you open answers on the desktop only if the user published it. "
        } else {
            ""
        };
        format!(
            "This session runs inside {}, not on the user's desktop. It's a Unix system: paths \
             look like `/home/...`, and ShellExec runs bash, not PowerShell. Every file tool and \
             command acts there, whatever this prompt says about the desktop's OS. Tools that \
             only work on the desktop refuse; use ShellExec for those jobs. Check a program \
             with `command -v`; programs aren't your tools, so run them with ShellExec.\n{container}",
            self.env.label()
        )
    }
}

pub struct Meta {
    file: bool,
    dir: bool,
    size: u64,
}

impl Meta {
    pub fn is_file(&self) -> bool {
        self.file
    }
    pub fn is_dir(&self) -> bool {
        self.dir
    }
    pub fn len(&self) -> u64 {
        self.size
    }
}

impl From<std::fs::Metadata> for Meta {
    fn from(m: std::fs::Metadata) -> Self {
        Self { file: m.is_file(), dir: m.is_dir(), size: m.len() }
    }
}

/// File operations for the tools: the chat's environment when it has one, otherwise
/// `tokio::fs`, exactly as before.
pub mod fs {
    use super::*;

    fn text(path: &Path) -> String {
        path.to_string_lossy().into_owned()
    }

    pub async fn metadata(path: &Path) -> io::Result<Meta> {
        match current() {
            Some(r) => r.env.stat(&text(path)).await,
            None => tokio::fs::metadata(path).await.map(Meta::from),
        }
    }

    pub async fn read(path: &Path) -> io::Result<Vec<u8>> {
        match current() {
            Some(r) => r.env.read(&text(path)).await,
            None => tokio::fs::read(path).await,
        }
    }

    pub async fn read_to_string(path: &Path) -> io::Result<String> {
        match current() {
            Some(r) => String::from_utf8(r.env.read(&text(path)).await?)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            None => tokio::fs::read_to_string(path).await,
        }
    }

    pub async fn write(path: &Path, data: &[u8]) -> io::Result<()> {
        match current() {
            Some(r) => r.env.write(&text(path), data).await,
            None => tokio::fs::write(path, data).await,
        }
    }

    pub async fn create_dir_all(path: &Path) -> io::Result<()> {
        match current() {
            Some(r) => r.env.create_dirs(&text(path)).await,
            None => tokio::fs::create_dir_all(path).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotenv_text_parses_the_usual_forms() {
        let vars = parse_dotenv(
            "# comment\nNODE_ENV=production\nexport A_B = spaced \nQ=\"quoted # kept\"\nS='x'\nCONFIG=\"key1=val1\nkey2=val2\"\n1BAD=no\nnot a line\nTAIL=v # note\n",
        );
        let get = |k: &str| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("NODE_ENV"), Some("production"));
        assert_eq!(get("A_B"), Some("spaced"));
        assert_eq!(get("Q"), Some("quoted # kept"));
        assert_eq!(get("S"), Some("x"));
        assert_eq!(get("CONFIG"), Some("key1=val1\nkey2=val2"));
        assert_eq!(get("TAIL"), Some("v"));
        assert_eq!(get("1BAD"), None);
        assert_eq!(vars.len(), 6);
    }

    #[test]
    fn an_ssh_folder_names_its_host() {
        let r = parse("ssh://me@10.0.0.5/srv/my app").expect("an SSH folder");
        assert_eq!(r.env, Environment::Ssh { host: "me@10.0.0.5".into() });
        assert_eq!(r.workdir, "/srv/my app");
        assert_eq!(uri(&r.env, &r.workdir), "ssh://me@10.0.0.5/srv/my app");
        for bad in ["ssh://-oProxyCommand=x/a", "ssh:///a", "ssh://a;b/c", "ssh://a$(id)/c"] {
            assert!(parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn ssh_never_prompts_or_forwards_and_quotes_what_it_sends() {
        let env = Environment::Ssh { host: "box".into() };
        let (program, args) = env.shell_argv("/srv/it's", "echo \"$HOME\"; rm x");
        assert_eq!(program, PathBuf::from("ssh"));
        for must in ["BatchMode=yes", "ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes"] {
            assert!(args.iter().any(|a| a == must), "{must}: {args:?}");
        }
        assert!(!args.iter().any(|a| a.contains("StrictHostKeyChecking") || a == "-A"), "{args:?}");
        let remote = args.last().unwrap();
        assert!(remote.contains(r"'/srv/it'\''s'"), "{remote}");
        assert!(remote.contains(r#"'echo "$HOME"; rm x'"#), "{remote}");
        assert_eq!(sh_quote("a'b"), r"'a'\''b'");
    }

    #[test]
    fn a_container_folder_names_its_engine_and_never_runs_here() {
        let r = parse("docker://web-1/var/www/my app").expect("a Docker folder");
        assert_eq!(r.env, Environment::Container { engine: "docker", name: "web-1".into() });
        assert_eq!(r.workdir, "/var/www/my app");
        assert_eq!(uri(&r.env, &r.workdir), "docker://web-1/var/www/my app");
        assert_eq!(parse("podman://db/x").unwrap().env.label(), "Podman · db");
        for bad in ["docker://-e/x", "docker:///x", "docker://a;b/x", "podman://$(id)/x"] {
            assert!(parse(bad).is_none(), "{bad}");
        }
        assert!(!ports_reach_localhost("docker://web-1/app"));
        assert!(ports_reach_localhost("wsl://Ubuntu/app"));
    }

    #[test]
    fn a_container_command_is_passed_whole_and_stays_stoppable() {
        let env = Environment::Container { engine: "docker", name: "web-1".into() };
        let (program, args) = env.shell_argv("/my app", "echo \"$HOME\" && ls");
        assert_eq!(program, PathBuf::from("docker"));
        assert_eq!(args[..3], ["exec", "-i", "web-1"]);
        assert_eq!(args[args.len() - 2], "/my app");
        assert_eq!(args[args.len() - 1], "echo \"$HOME\" && ls");
    }

    /// A saved environment's variables reach `docker exec` by name, with the name read
    /// as an option there, never a value.
    #[test]
    fn a_container_gets_variable_names_never_values() {
        assert!(container_env_flags(&[]).is_empty());
        assert_eq!(container_env_flags(&["API_KEY", "NODE_ENV"]), ["-e", "API_KEY", "-e", "NODE_ENV"]);
        let env = Environment::Container { engine: "podman", name: "db".into() };
        let (_, args) = env.shell_argv("/x", "true");
        assert_eq!(args[..3], ["exec", "-i", "db"], "no tool folder, no variables");
    }

    #[test]
    fn a_saved_container_is_described_plainly() {
        let say = |ok, out: &str, err: &str| read_availability(ok, out, err);
        assert_eq!(say(true, "running\n", ""), Availability::Ready);
        assert_eq!(say(true, "exited\n", ""), Availability::Stopped);
        assert_eq!(say(true, "created", ""), Availability::Stopped);
        assert_eq!(say(true, "paused", ""), Availability::Paused);
        assert_eq!(say(true, "something new", ""), Availability::Unknown);
        assert_eq!(say(false, "", "Error: No such container: web-1"), Availability::Gone);
        assert_eq!(say(false, "", "Error response from daemon: No such object: web-1"), Availability::Gone);
        assert_eq!(say(false, "", "Error: no container with name or ID \"web-1\" found"), Availability::Gone);
        assert_eq!(say(false, "", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock."), Availability::EngineDown);
        assert_eq!(say(false, "", "error during connect: Get \"http://...\": open //./pipe/docker_engine"), Availability::EngineDown);
        assert_eq!(say(false, "", "Error: unable to connect to Podman socket"), Availability::EngineDown);
        assert_eq!(say(false, "", "something odd"), Availability::Unknown);
        // Nothing raw ever reaches the user, and only real trouble says anything.
        for state in [Availability::Stopped, Availability::Paused, Availability::Gone, Availability::EngineDown, Availability::EngineMissing] {
            let text = state.problem().unwrap();
            assert!(!text.contains("daemon") && !text.contains("Error"), "{text}");
        }
        assert_eq!(Availability::Ready.problem(), None);
        assert_eq!(Availability::Unknown.problem(), None);
    }

    /// The words the Files panel's error codes match are still there.
    #[test]
    fn a_failed_exec_says_what_to_do() {
        let fail = |stderr: &str| Captured { ok: false, code: Some(1), stdout: vec![], stderr: stderr.into() }.checked("x").err().unwrap().to_string();
        assert!(fail("Error response from daemon: container abc is not running").contains("isn't running"));
        assert!(fail("Error response from daemon: Container abc is paused, unpause the container before exec").contains("paused"));
        assert!(fail("OCI runtime exec failed: exec failed: unable to start container process: exec: \"sh\": executable file not found in $PATH").contains("no shell"));
        assert!(fail("Error: No such container: abc").contains("doesn't exist"));
    }

    #[tokio::test]
    async fn a_local_folder_or_another_environment_is_never_asked_about() {
        for dir in ["C:/work", "/home/me", "wsl://Ubuntu/home", "ssh://me@box/home", "docker://-bad/x"] {
            assert_eq!(availability(dir).await, Availability::Ready, "{dir}");
        }
    }

    /// A container that stops, returns and goes, on a real engine. It makes and removes
    /// its own container, named `cn-test-*`, and touches no other.
    ///   cargo test -p cn_core --lib live_saved_container -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "live: makes and removes its own Docker container (needs Docker and the alpine image)"]
    async fn live_saved_container_stops_returns_and_goes() {
        struct Remove(String);
        impl Drop for Remove {
            fn drop(&mut self) {
                let _ = std::process::Command::new("docker").args(["rm", "-f", &self.0]).output();
            }
        }
        let docker = |args: &[&str]| {
            let out = std::process::Command::new("docker").args(args).output().expect("docker");
            assert!(out.status.success(), "docker {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        };
        let name = format!("cn-test-saved-{}", std::process::id());
        let _cleanup = Remove(name.clone());
        docker(&["run", "-d", "--name", &name, "alpine", "sleep", "600"]);
        let env = Environment::Container { engine: "docker", name: name.clone() };
        let dir = uri(&env, "/tmp");
        assert_eq!(availability(&dir).await, Availability::Ready);
        assert!(env.browse("/tmp").await.is_ok());

        docker(&["stop", "-t", "0", &name]);
        assert_eq!(availability(&dir).await, Availability::Stopped);
        let said = env.browse("/tmp").await.err().expect("stopped").to_string();
        assert!(said.contains("isn't running"), "{said}");

        // What a run's command gets: the same words, not Docker's.
        let session = crate::shell_session::new_session();
        let result = crate::shell_session::scoped_opt(Some(session), crate::tool_cwd::scoped(std::sync::Arc::new(PathBuf::from(&dir)), async {
            use crate::tools::{shell_exec::ShellExec, Tool};
            ShellExec::new().run(serde_json::json!({ "command": "echo hi" })).await
        }))
        .await;
        assert!(!result.ok);
        assert!(result.data["error"].as_str().unwrap_or_default().contains("isn't running"), "{}", result.data);

        docker(&["start", &name]);
        assert_eq!(availability(&dir).await, Availability::Ready);
        assert!(env.browse("/tmp").await.is_ok(), "works again once it's back");

        docker(&["rm", "-f", &name]);
        assert_eq!(availability(&dir).await, Availability::Gone);
        let said = env.browse("/tmp").await.err().expect("gone").to_string();
        assert!(said.contains("doesn't exist"), "{said}");
    }

    #[test]
    fn git_only_hosts_arent_environments() {
        let (names, _) = parse_ssh_config(
            "Host work\n  HostName 10.0.0.1\nHost github-me github-two\n  HostName github.com\n  User git\nHost later\n  HostName 10.0.0.2\n",
        );
        assert_eq!(names, vec!["work", "later"]);
    }

    #[test]
    fn a_workdir_names_its_environment() {
        let r = parse("wsl://Ubuntu/home/me/my project").expect("a WSL folder");
        assert_eq!(r.env, Environment::Wsl { distro: "Ubuntu".into() });
        assert_eq!(r.workdir, "/home/me/my project");
        assert_eq!(wsl_uri("Ubuntu", "/home/me/my project"), "wsl://Ubuntu/home/me/my project");
        assert_eq!(parse("wsl://Ubuntu").unwrap().workdir, "/");
    }

    #[test]
    fn a_local_folder_is_not_an_environment() {
        for local in [r"C:\work", "/home/me/x", "wsl", "wsl:/x", r"\\wsl$\Ubuntu\home"] {
            assert!(parse(local).is_none(), "{local}");
            assert_eq!(inner_path(Path::new(local)), Path::new(local));
        }
    }

    #[test]
    fn a_distro_name_cant_become_an_option() {
        assert!(parse("wsl://-d/x").is_none());
        assert!(parse("wsl:///x").is_none());
        assert_eq!(parse_distros(b"-bad\r\nUbuntu\r\n"), vec!["Ubuntu"]);
    }

    #[test]
    fn unknown_tools_are_allowed_but_local_ones_refuse() {
        assert!(tool_works_in_environment("ShellExec"));
        assert!(tool_works_in_environment("FileEdit"));
        assert!(!tool_works_in_environment("RunTests"));
        assert!(!tool_works_in_environment("AdbShell"));
    }

    #[test]
    fn paths_resolve_inside_the_environment() {
        let r = parse("wsl://Ubuntu/home/me/app").unwrap();
        assert_eq!(r.resolve("src/main.rs"), "/home/me/app/src/main.rs");
        assert_eq!(r.resolve("./a.txt"), "/home/me/app/a.txt");
        assert_eq!(r.resolve("/etc/hosts"), "/etc/hosts");
        assert_eq!(r.resolve("."), "/home/me/app");
    }

    #[test]
    fn ssh_config_gives_hosts_you_can_connect_to() {
        let (names, includes) = parse_ssh_config(
            "# a comment\nHost prod-box staging\n  HostName 10.0.0.1\n  IdentityFile ~/.ssh/key\n\
             Host *\n  ForwardAgent no\nhost=lower\nHost *.example.com !bad\nHost -oProxyCommand=x\n\
             Include config.d/*\nMatch all\n",
        );
        assert_eq!(names, vec!["prod-box", "staging", "lower"]);
        assert_eq!(includes, vec!["config.d/*"]);
    }

    #[test]
    fn each_tools_list_format_gives_names() {
        assert_eq!(parse_names(b"web-1\n  db\n\n-bad\n"), vec!["web-1", "db"]);
        assert_eq!(parse_csv_names(b"Name,State,IPv4\nprimary,Running,10.0.0.2\n"), vec!["primary"]);
        assert_eq!(parse_table_names(b"ID | NAME | STATUS | IMAGE\nabc | dev | Up | fedora\n"), vec!["dev"]);
        assert_eq!(parse_toolbox_names(b"CONTAINER ID  CONTAINER NAME  CREATED\nabc  fedora-40  2 days ago\n"), vec!["fedora-40"]);
    }

    /// A program inside the distro is found from here:
    ///   cargo test -p cn_core --lib live_finds_a_program -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "needs WSL (Ubuntu)"]
    async fn live_finds_a_program_in_wsl() {
        eprintln!("distros: {:?}", detect_wsl().await);
        let found = crate::tools::toolbox::locate_in_environments("sh").await;
        eprintln!("sh: {found:?}");
        assert!(found.iter().any(|(_, path)| path.ends_with("/sh")), "{found:?}");
        assert!(crate::tools::toolbox::locate_in_environments("cn-no-such-program").await.is_empty());
    }

    /// What this machine really has:
    ///   cargo test -p cn_core --lib live_detect -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "reads this machine"]
    async fn live_detect_lists_this_machine() {
        for d in detect().await {
            eprintln!("{} {} ready={}", d.kind, d.name, d.ready);
        }
    }

    #[tokio::test]
    async fn a_tool_that_isnt_installed_is_just_absent() {
        assert!(listed("cn-no-such-program", &["list"], parse_names).await.is_empty());
    }

    #[test]
    fn a_typed_port_reaches_ssh_in_a_form_it_reads() {
        assert_eq!(ssh_destination("prod-box"), "prod-box");
        assert_eq!(ssh_destination("me@10.0.0.5"), "me@10.0.0.5");
        assert_eq!(ssh_destination("me@10.0.0.5:2222"), "ssh://me@10.0.0.5:2222");
        let r = parse("ssh://me@10.0.0.5:2222/srv/app").expect("parses");
        assert_eq!(r.workdir, "/srv/app");
        assert!(r.env.shell_argv("/srv/app", "ls").1.iter().any(|a| a == "ssh://me@10.0.0.5:2222"));
    }

    #[test]
    fn docker_desktops_distros_arent_offered() {
        assert_eq!(parse_distros(b"Ubuntu\r\ndocker-desktop\r\ndocker-desktop-data\r\n\r\n"), vec!["Ubuntu"]);
        // UTF-16 from an older wsl.exe.
        let utf16: Vec<u8> = "Ubuntu\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(parse_distros(&utf16), vec!["Ubuntu"]);
    }

    /// The real tools against a real distro. Needs WSL with Ubuntu:
    ///   cargo test -p cn_core --lib live_wsl_tools -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "needs WSL (Ubuntu)"]
    async fn live_wsl_tools_work_inside_the_distro() {
        tools_work_in(Environment::Wsl { distro: "Ubuntu".into() }).await;
    }

    /// The same over SSH. Set the host first:
    ///   CN_TEST_SSH_HOST=me@host cargo test -p cn_core --lib live_ssh_tools -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "needs an SSH host"]
    async fn live_ssh_tools_work_on_the_host() {
        let host = std::env::var("CN_TEST_SSH_HOST").expect("CN_TEST_SSH_HOST");
        tools_work_in(Environment::Ssh { host }).await;
    }

    /// The same in a running container, and Stop reaching inside it. Name one you can spare:
    ///   CN_TEST_CONTAINER=my-box cargo test -p cn_core --lib live_container_tools -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "needs a running container"]
    async fn live_container_tools_work_inside_and_stop_reaches_them() {
        use std::sync::Arc;
        let name = std::env::var("CN_TEST_CONTAINER").expect("CN_TEST_CONTAINER");
        let env = Environment::Container { engine: "docker", name };
        tools_work_in(env.clone()).await;

        // What the tools do on Stop and at a time limit: the client is killed.
        let tag = 720_000 + std::process::id() % 200_000;
        let count = format!("n=0; for p in /proc/[0-9]*; do case \"$(tr '\\000' ' ' < \"$p/cmdline\" 2>/dev/null)\" in 'sleep {tag}'*) n=$((n+1));; esac; done; echo $n");
        let running = || async {
            let out = env.run(&count, &[], None).await.unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let dir = uri(&env, "/tmp");
        let session = crate::shell_session::new_session();
        crate::shell_session::scoped_opt(Some(session), crate::tool_cwd::scoped(Arc::new(PathBuf::from(&dir)), async {
            use crate::tools::{shell_exec::ShellExec, Tool};
            let r = ShellExec::new().run(serde_json::json!({ "command": format!("sleep {tag} & sleep {tag}"), "timeout_seconds": 3 })).await;
            assert!(!r.ok, "{}", r.data);
            let r = ShellExec::new().run(serde_json::json!({ "command": "echo out; exit 7" })).await;
            assert_eq!(r.data["exit_code"], serde_json::json!(7), "{}", r.data);
            assert!(r.data.to_string().contains("out"), "{}", r.data);
        }))
        .await;
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(running().await, "0", "the command must not outlive its Stop");
    }

    /// A released background job keeps running in the container after its client
    /// is gone; it isn't ended the way a Stop ends one. Sets a process-wide flag, so
    /// run it on its own:
    ///   CN_TEST_CONTAINER=my-box cargo test -p cn_core --lib live_released_container_job -- --ignored
    #[tokio::test]
    #[ignore = "needs a running container; sets a process-wide flag"]
    async fn live_released_container_job_outlives_its_client() {
        use std::sync::{atomic::AtomicBool, Arc};
        let name = std::env::var("CN_TEST_CONTAINER").expect("CN_TEST_CONTAINER");
        let env = Environment::Container { engine: "docker", name };
        let tag = 740_000 + std::process::id() % 200_000;
        let count = format!("n=0; for p in /proc/[0-9]*; do case \"$(tr '\\000' ' ' < \"$p/cmdline\" 2>/dev/null)\" in 'sleep {tag}'*) n=$((n+1));; esac; done; echo $n");
        let running = || async {
            let out = env.run(&count, &[], None).await.unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let dir = uri(&env, "/tmp");
        let session = crate::shell_session::new_session();
        // Spawned the way the engine runs a job: in its own task, with the folder in scope.
        let job = tokio::spawn(crate::shell_session::scoped_opt(Some(session), crate::tool_cwd::scoped(Arc::new(PathBuf::from(&dir)), crate::tools::shell_exec::run_background_shell(
            serde_json::json!({ "command": format!("sleep {tag}"), "background": true }),
            Arc::new(AtomicBool::new(false)),
        ))));
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(running().await, "1", "the job started in the container");
        release_container_jobs();
        let r = tokio::time::timeout(Duration::from_secs(5), job).await.expect("the job hands off").unwrap();
        assert_eq!(r.data["status"], serde_json::json!("still_running"), "{}", r.data);
        // The client is gone now; the watcher would have ended the job within ~2 s.
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(running().await, "1", "a released job keeps running");
        let _ = env.run(&format!("pkill -f 'sleep {tag}' || kill $(pidof sleep) 2>/dev/null; true"), &[], None).await;
    }

    async fn tools_work_in(env: Environment) {
        use crate::tools::{file_edit::FileEdit, file_read::FileRead, file_write::FileWrite, glob::Glob, grep::Grep, list_dir::ListDir, shell_exec::ShellExec, Tool};
        use serde_json::json;
        use std::sync::Arc;

        let dir = format!("/tmp/cn env test {} 日本語", std::process::id());
        env.create_dirs(&dir).await.expect("make the test folder");
        let uri = uri(&env, &dir);
        let session = crate::shell_session::new_session();

        crate::shell_session::scoped_opt(Some(session), crate::tool_cwd::scoped(Arc::new(PathBuf::from(&uri)), async {
            assert_eq!(current().expect("the environment is in scope").workdir, dir);

            // Commands run in the folder, on Linux, with text intact.
            let r = ShellExec::new().run(json!({ "command": "pwd; uname -s; echo 'привет $HOME' \"$((1+1))\"" })).await;
            let out = r.data.to_string();
            assert!(r.ok, "{out}");
            assert!(out.contains(&dir), "{out}");
            assert!(out.contains("Linux"), "{out}");
            assert!(out.contains("привет $HOME 2"), "{out}");

            // A failure is a failure, and `cd` carries to the next command.
            let r = ShellExec::new().run(json!({ "command": "mkdir -p sub && cd sub && false" })).await;
            assert_eq!(r.data["exit_code"], json!(1), "{}", r.data);
            if !matches!(env, Environment::Container { .. }) {
                assert_eq!(r.data["shell"], json!("bash"), "{}", r.data);
            }
            let r = ShellExec::new().run(json!({ "command": "pwd" })).await;
            assert!(r.data.to_string().contains(&format!("{dir}/sub")), "{}", r.data);
            let r = ShellExec::new().run(json!({ "command": "cd .. && pwd" })).await;
            assert!(r.ok, "{}", r.data);

            // A missing folder fails. It doesn't run anywhere else.
            let r = ShellExec::new().run(json!({ "command": "pwd", "cwd": "/no/such/folder" })).await;
            assert_eq!(r.data["exit_code"], json!(127), "{}", r.data);

            // File tools.
            let r = FileWrite::new().run(json!({ "path": "src/a.rs", "content": "fn main() {}\n// héllo 世界\n", "create_dirs": true })).await;
            assert!(r.ok, "{}", r.data);
            let r = FileRead::new().run(json!({ "path": "src/a.rs" })).await;
            assert!(r.ok && r.data.to_string().contains("héllo 世界"), "{}", r.data);
            let r = FileEdit::new().run(json!({ "path": "src/a.rs", "old_string": "fn main() {}", "new_string": "fn main() { run(); }" })).await;
            assert!(r.ok, "{}", r.data);
            assert!(String::from_utf8_lossy(&env.read(&format!("{dir}/src/a.rs")).await.unwrap()).contains("run();"));
            let r = FileRead::new().run(json!({ "path": "nope.txt" })).await;
            assert_eq!(r.data["not_found"], json!(true), "{}", r.data);
            let r = FileWrite::new().run(json!({ "path": "log.txt", "content": "one\n" })).await;
            assert!(r.ok, "{}", r.data);
            let r = FileWrite::new().run(json!({ "path": "log.txt", "content": "two\n", "append": true })).await;
            assert!(r.ok, "{}", r.data);
            assert_eq!(env.read(&format!("{dir}/log.txt")).await.unwrap(), b"one\ntwo\n");

            // Looking tools.
            let r = ListDir::new().run(json!({ "path": "." })).await;
            let out = r.data.to_string();
            assert!(r.ok && out.contains("log.txt") && out.contains("\"src\""), "{out}");
            let r = Glob::new().run(json!({ "patterns": "*.rs" })).await;
            assert!(r.ok && r.data["matches"].to_string().contains("src/a.rs"), "{}", r.data);
            let r = Grep::new().run(json!({ "pattern": r"run\(\)", "glob": "*.rs" })).await;
            assert!(r.ok && r.data["count"] == json!(1), "{}", r.data);
            assert_eq!(r.data["matches"][0]["file"], json!("src/a.rs"));
            assert_eq!(r.data["matches"][0]["line"], json!(1));

            // A timeout stops the command inside the distro too.
            let tag = 700_000 + std::process::id() % 200_000;
            let r = ShellExec::new().run(json!({ "command": format!("sleep {tag}"), "timeout_seconds": 2 })).await;
            assert!(!r.ok, "{}", r.data);
        }))
        .await;

        // The project's own rules come from inside the distro.
        env.write(&format!("{dir}/AGENTS.md"), b"Use tabs here.").await.unwrap();
        let rules = crate::instruction_files::discover(Path::new(&uri));
        assert!(rules.iter().any(|f| f.content.contains("Use tabs here.")), "{}", rules.len());

        // Nothing landed on this computer.
        assert!(!Path::new(&dir).exists() && !Path::new(&uri).exists());
        let _ = env.run(r#"rm -rf -- "$1""#, &[&dir], None).await;
    }

    /// Paths reach the Files panel's scripts as arguments. A hostile name stays one
    /// argument, and over SSH, where the remote shell parses it, stays quoted.
    #[test]
    fn file_panel_scripts_take_paths_as_arguments() {
        let nasty = "/srv/a'b $(id) `id`.txt";
        for script in [CHILDREN_SCRIPT, STAMPS_SCRIPT, CREATE_FILE_SCRIPT, CREATE_DIR_SCRIPT, RENAME_SCRIPT, REMOVE_SCRIPT, SAVE_SCRIPT] {
            assert!(script.contains("\"$1\"") || script.contains("\"$@\""), "{script}");
            let wsl = Environment::Wsl { distro: "Ubuntu".into() }.argv(script, &[nasty], false);
            assert_eq!(wsl.last().unwrap(), nasty);
            assert_eq!(wsl[wsl.len() - 2], "sh", "{wsl:?}");
            let docker = Environment::Container { engine: "docker", name: "web".into() }.argv(script, &[nasty], false);
            assert_eq!(docker.last().unwrap(), nasty);
            let ssh = Environment::Ssh { host: "box".into() }.argv(script, &[nasty], false);
            assert!(ssh.last().unwrap().ends_with(&sh_quote(nasty)), "{ssh:?}");
        }
    }

    #[test]
    fn a_scheme_is_a_claim_even_when_the_rest_is_refused() {
        for bad in ["ssh://-oProxyCommand=x/a", "wsl:///x", "docker://a;b/x", "podman://"] {
            assert!(parse(bad).is_none(), "{bad}");
            assert!(has_scheme(bad), "{bad}");
        }
        for local in [r"C:\work", "/home/me", "wsl", r"\\wsl$\Ubuntu\home", "https://x/y"] {
            assert!(!has_scheme(local), "{local}");
        }
    }

    #[test]
    fn a_children_reply_keeps_each_folder_apart() {
        let raw = b"D\0d\t0\tsrc\0f\t12\tna\tme.txt\0l\t0\tgone\0E:missing\0D\0E:denied\0E:notdir\0";
        let out = parse_children(raw, 5).unwrap();
        let first = out[0].as_ref().unwrap();
        assert_eq!(first.iter().map(|e| (e.name.as_str(), e.kind, e.size)).collect::<Vec<_>>(), [("src", "dir", 0), ("na\tme.txt", "file", 12), ("gone", "symlink", 0)]);
        assert_eq!(out[1].as_ref().err().unwrap().kind(), io::ErrorKind::NotFound);
        assert!(out[2].as_ref().unwrap().is_empty());
        assert_eq!(out[3].as_ref().err().unwrap().kind(), io::ErrorKind::PermissionDenied);
        assert!(out[4].is_err());
        // A cut-off reply is an error, not an empty folder.
        assert!(parse_children(b"D\0", 2).is_err());
    }

    #[test]
    fn a_stamps_reply_has_one_answer_per_path() {
        let out = parse_stamps(b"12:2026-01-01 10:00:00.5 +0000\n\n7:x\n", 3).unwrap();
        assert_eq!(out, vec![Some("12:2026-01-01 10:00:00.5 +0000".to_string()), None, Some("7:x".to_string())]);
        assert!(parse_stamps(b"", 2).is_err());
    }

    /// Run a script with this machine's `sh` in `dir`. `None` where there isn't one
    /// (a Windows shell without Git's tools), and the test stands down.
    fn run_sh(dir: &Path, script: &str, args: &[&str]) -> Option<std::process::Output> {
        let mut cmd = std::process::Command::new("sh");
        cmd.current_dir(dir).arg("-c").arg(script).arg("sh").args(args);
        cmd.output().ok()
    }

    /// Run the search script here, as [`Environment::search_contents`] would there, with
    /// `prefix` in front of it to take a branch this machine's tools wouldn't.
    fn search_sh(dir: &Path, prefix: &str, pattern: &str, literal: bool, nocase: bool, skip: &[&str]) -> Option<(Option<i32>, Vec<(String, u64, String)>)> {
        let mut args = vec![".", pattern, if literal { "1" } else { "0" }, if nocase { "1" } else { "0" }, "3", SEARCH_EACH_SCRIPT];
        args.extend(skip);
        let out = run_sh(dir, &format!("{prefix}{SEARCH_SCRIPT}"), &args)?;
        let mut hits = Vec::new();
        HitRecords::default().feed(&out.stdout, &mut |p, l, t| {
            hits.push((p.to_string(), l, t.to_string()));
            true
        });
        hits.sort();
        Some((out.status.code(), hits))
    }

    fn search_tree() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/deep")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/x")).unwrap();
        std::fs::write(root.join("src/a.txt"), "one\nNeedle here\nneedle again\nneedle 3\nneedle 4\nneedle 5\n").unwrap();
        std::fs::write(root.join("src/deep/it's $(b) c.txt"), "first\nit's a $(needle) \"q\"\n").unwrap();
        std::fs::write(root.join("node_modules/x/i.js"), "needle\n").unwrap();
        std::fs::write(root.join("bin.dat"), b"needle\0binary\n").unwrap();
        dir
    }

    /// No `rg`, and then `grep` with only the options BusyBox's has: the branch that goes
    /// a file at a time.
    const NO_RG: &str = r#"command() { if [ "$2" = rg ]; then return 1; fi; }; "#;
    const NO_Z: &str = r#"grep() { case "$*" in *-HZnI*) echo "grep: unrecognized option" >&2; return 2;; esac; env grep "$@"; }; "#;

    /// On this machine's tools, so it proves the scripts' logic rather than BusyBox itself:
    /// `live_search_in_container` is for that.
    #[test]
    fn the_search_script_finds_the_same_on_both_grep_branches() {
        for prefix in [NO_RG.to_string(), format!("{NO_RG}{NO_Z}")] {
            let dir = search_tree();
            let Some((code, hits)) = search_sh(dir.path(), &prefix, "needle", true, false, &["node_modules"]) else { return };
            assert_eq!(code, Some(0));
            let files: Vec<&str> = hits.iter().map(|h| h.0.as_str()).collect();
            assert!(!files.iter().any(|f| f.contains("node_modules")), "left out by name: {files:?}");
            assert!(!files.contains(&"bin.dat"), "binary files are skipped: {files:?}");
            assert!(hits.contains(&("src/deep/it's $(b) c.txt".to_string(), 2, "it's a $(needle) \"q\"".to_string())), "{hits:?}");
            // The per-file limit, and the case of the literal.
            assert_eq!(files.iter().filter(|f| **f == "src/a.txt").count(), 3, "{hits:?}");
            assert!(hits.contains(&("src/a.txt".to_string(), 3, "needle again".to_string())), "{hits:?}");

            // As a regex: the grep in Git for Windows aborts on `-F -i`. The live tests try
            // that pair on real Linux.
            let (_, hits) = search_sh(dir.path(), &prefix, "NEEDLE here", false, true, &[]).unwrap();
            assert_eq!(hits, [("src/a.txt".to_string(), 2, "Needle here".to_string())]);

            // A shell's own characters are only ever text here.
            let (_, hits) = search_sh(dir.path(), &prefix, "$(needle) \"q\"", true, false, &[]).unwrap();
            assert_eq!(hits.len(), 1, "{hits:?}");
            let (_, hits) = search_sh(dir.path(), &prefix, "it's a", true, false, &[]).unwrap();
            assert_eq!(hits.len(), 1, "{hits:?}");

            let (_, hits) = search_sh(dir.path(), &prefix, "^ne+dle [0-9]$", false, false, &[]).unwrap();
            assert_eq!(hits.iter().map(|h| h.1).collect::<Vec<_>>(), [4, 5, 6], "a regex: {hits:?}");

            let (code, _) = search_sh(dir.path(), &prefix, "a(b", false, false, &[]).unwrap();
            assert_eq!(code, Some(SEARCH_BAD_PATTERN_EXIT), "a pattern the tool refuses says so");
        }
    }

    /// What `rg` is given, with a stand-in for it: its quoting can't be left to chance on
    /// a machine with no `rg`. Printed one argument per line.
    #[test]
    fn the_search_script_gives_rg_its_arguments_whole() {
        let dir = search_tree();
        let tools = dir.path().join("tools");
        std::fs::create_dir_all(&tools).unwrap();
        std::fs::write(tools.join("rg"), "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done\n").unwrap();
        let prefix = r#"rg() { sh "$PWD/tools/rg" "$@"; }; command() { return 0; }; "#;
        let args = [".", "a b' $(c)", "1", "1", "3", SEARCH_EACH_SCRIPT, "node_modules", "my dir"];
        let Some(out) = run_sh(dir.path(), &format!("{prefix}{SEARCH_SCRIPT}"), &args) else { return };
        let text = String::from_utf8_lossy(&out.stdout).replace('\r', "");
        let got: Vec<&str> = text.lines().collect();
        for want in ["--no-ignore", "--hidden", "--null", "-F", "-i", "!node_modules/", "!my dir/", "a b' $(c)"] {
            assert!(got.contains(&want), "{want} in {got:?}");
        }
        assert_eq!(got.last(), Some(&"."), "the path comes last, after --: {got:?}");
    }

    /// A record cut anywhere, including inside a character, comes out whole.
    #[test]
    fn a_hit_split_across_reads_comes_out_whole() {
        let raw = "./a/é.txt\05:héllo: wörld\r\nb.txt\07:世界\n./note\0: WARNING stopped\nc.txt\09:x\n".as_bytes();
        for cut in 0..raw.len() {
            let mut hits = Vec::new();
            let mut records = HitRecords::default();
            let mut take = |p: &str, l: u64, t: &str| {
                hits.push((p.to_string(), l, t.to_string()));
                true
            };
            records.feed(&raw[..cut], &mut take);
            records.feed(&raw[cut..], &mut take);
            assert_eq!(
                hits,
                [
                    ("a/é.txt".to_string(), 5, "héllo: wörld".to_string()),
                    ("b.txt".to_string(), 7, "世界".to_string()),
                    ("c.txt".to_string(), 9, "x".to_string())
                ],
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn a_hit_handler_can_stop_the_reading() {
        let mut seen = 0;
        let go_on = HitRecords::default().feed(b"a\x001:x\nb\x002:y\n", &mut |_, _, _| {
            seen += 1;
            false
        });
        assert!(!go_on);
        assert_eq!(seen, 1);
    }

    #[test]
    fn the_git_script_says_nothing_outside_a_repository_or_without_git() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_str().unwrap();
        let Some(out) = run_sh(dir.path(), GIT_STATUS_SCRIPT, &[path]) else { return };
        assert_eq!(out.status.code(), Some(GIT_NONE_EXIT), "not a repository");
        let no_git = format!(r#"command() {{ return 1; }}; {GIT_STATUS_SCRIPT}"#);
        let out = run_sh(dir.path(), &no_git, &[path]).unwrap();
        assert_eq!(out.status.code(), Some(GIT_NONE_EXIT), "no git");
    }

    /// `CN_TEST_WSL`, `CN_TEST_SSH`: a distro, a host. Run with `--ignored --nocapture`.
    #[tokio::test]
    #[ignore = "live: needs CN_TEST_WSL"]
    async fn live_search_in_wsl() {
        let Ok(distro) = std::env::var("CN_TEST_WSL") else { return };
        search_works_in(Environment::Wsl { distro }).await;
    }

    #[tokio::test]
    #[ignore = "live: needs CN_TEST_SSH"]
    async fn live_search_over_ssh() {
        let Ok(host) = std::env::var("CN_TEST_SSH") else { return };
        search_works_in(Environment::Ssh { host }).await;
    }

    /// `CN_TEST_CONTAINER` is a running Docker container; an Alpine one tries BusyBox.
    #[tokio::test]
    #[ignore = "live: needs CN_TEST_CONTAINER"]
    async fn live_search_in_container() {
        let Ok(name) = std::env::var("CN_TEST_CONTAINER") else { return };
        search_works_in(Environment::Container { engine: "docker", name }).await;
    }

    async fn search_works_in(env: Environment) {
        let dir = format!("/tmp/cn-search-test-{}", std::process::id());
        env.create_dirs(&format!("{dir}/sub dir/node_modules")).await.unwrap();
        env.write(&format!("{dir}/sub dir/it's $(a).txt"), "one\nit's a $(needle) \"q\" 世界\nNEEDLE\n".as_bytes()).await.unwrap();
        env.write(&format!("{dir}/sub dir/node_modules/n.js"), b"needle\n").await.unwrap();
        env.write(&format!("{dir}/bin.dat"), b"needle\0x\n").await.unwrap();
        let skip = vec!["node_modules".to_string()];
        let find = |pattern: &'static str, literal: bool, ignore_case: bool| {
            let (env, dir, skip) = (env.clone(), dir.clone(), skip.clone());
            async move {
                let mut hits = Vec::new();
                let q = ContentSearch { root: &dir, pattern, literal, ignore_case, max_per_file: 10, skip: &skip };
                let end = env
                    .search_contents(&q, &mut |p, l, t| {
                        hits.push((p.to_string(), l, t.to_string()));
                        true
                    })
                    .await
                    .unwrap();
                hits.sort();
                (end, hits)
            }
        };
        let name = "sub dir/it's $(a).txt".to_string();
        let (end, hits) = find("$(needle) \"q\"", true, false).await;
        assert_eq!(end, SearchEnd::Finished);
        assert_eq!(hits, [(name.clone(), 2, "it's a $(needle) \"q\" 世界".to_string())]);
        let (_, hits) = find("needle", true, true).await;
        assert_eq!(hits.iter().map(|h| h.1).collect::<Vec<_>>(), [2, 3], "case, binary and left-out folders: {hits:?}");
        let (_, hits) = find("^N+E+DLE$", false, false).await;
        assert_eq!(hits.len(), 1, "a regex: {hits:?}");
        assert_eq!(find("世界", true, false).await.1.len(), 1, "non-Latin text survives the trip");
        assert_eq!(find("a(b", false, false).await.0, SearchEnd::BadPattern);

        // Stopping early ends the search over there, not just this end of it.
        let marker = format!("{dir}/stop");
        let mut cmd = tokio::process::Command::new(env.program());
        cmd.args(env.argv(WATCHED_SCRIPT, &["sleep 6; echo done > \"$1\"", &marker], false));
        env.prepare_command(&mut cmd);
        cmd.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
        let child = cmd.spawn().unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        drop(child);
        tokio::time::sleep(Duration::from_secs(8)).await;
        assert!(env.stamps(&[&marker]).await.unwrap()[0].is_none(), "killed on the far side");

        // Without git, or outside a repository, there's nothing to say and no error.
        let tree = env.git_status(&dir).await.unwrap();
        assert!(tree.is_none(), "{tree:?}");
        if env.find_program("git").await.is_some() {
            env.run(r#"cd -- "$1" && git init -q"#, &[&dir], None).await.unwrap();
            let raw = env.git_status(&dir).await.unwrap().expect("a repository now");
            assert!(String::from_utf8_lossy(&raw).contains("?? sub dir/"), "{}", String::from_utf8_lossy(&raw));
        }
        let _ = env.remove(&dir).await;
    }

    /// The scripts really running, on `sh`'s `find` and again down the branch taken
    /// when `find` has no `-printf`. That branch runs on this machine's tools, so it
    /// proves the script's logic, not BusyBox itself.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_listing_script_works_on_both_branches() {
        const NO_PRINTF: &str = r#"find() { case "$*" in "/dev/null -maxdepth 0 -printf "*) return 1;; esac; command find "$@"; }; "#;
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("sub dir")).unwrap();
        std::fs::write(d.path().join("sub dir").join("日本語 it's.txt"), "abc").unwrap();
        // A `|` is the fallback branch's separator, but Windows won't have it in a name.
        let odd = if cfg!(windows) { "a b.txt" } else { "a|b.txt" };
        std::fs::write(d.path().join(odd), "x").unwrap();
        for prefix in ["", NO_PRINTF] {
            let script = format!("{prefix}{CHILDREN_SCRIPT}");
            let Some(out) = run_sh(d.path(), &script, &["sub dir", ".", "missing", odd]) else { return };
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            let got = parse_children(&out.stdout, 4).unwrap();
            let inside = got[0].as_ref().unwrap();
            assert_eq!(inside.len(), 1, "{prefix}");
            assert_eq!((inside[0].name.as_str(), inside[0].kind, inside[0].size), ("日本語 it's.txt", "file", 3));
            let mut top: Vec<(&str, &str)> = got[1].as_ref().unwrap().iter().map(|e| (e.name.as_str(), e.kind)).collect();
            top.sort();
            assert_eq!(top, [(odd, "file"), ("sub dir", "dir")], "{prefix}");
            assert_eq!(got[2].as_ref().err().unwrap().kind(), io::ErrorKind::NotFound);
            assert!(got[3].is_err(), "a file isn't a folder");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_file_scripts_refuse_to_overwrite_and_the_stamps_line_up() {
        let d = tempfile::tempdir().unwrap();
        let ok = |out: std::process::Output| out.status.success();
        let Some(made) = run_sh(d.path(), CREATE_FILE_SCRIPT, &["new it's.txt"]) else { return };
        assert!(ok(made));
        std::fs::write(d.path().join("new it's.txt"), "keep").unwrap();

        let again = run_sh(d.path(), CREATE_FILE_SCRIPT, &["new it's.txt"]).unwrap();
        assert!(!again.status.success());
        assert!(String::from_utf8_lossy(&again.stderr).to_lowercase().contains("file exists"));
        assert_eq!(std::fs::read_to_string(d.path().join("new it's.txt")).unwrap(), "keep", "not truncated");

        assert!(ok(run_sh(d.path(), CREATE_DIR_SCRIPT, &["folder"]).unwrap()));
        assert!(!ok(run_sh(d.path(), CREATE_DIR_SCRIPT, &["folder"]).unwrap()));

        // Onto a file and onto a folder: both refused, nothing moved.
        assert!(!ok(run_sh(d.path(), RENAME_SCRIPT, &["folder", "new it's.txt"]).unwrap()));
        assert!(!ok(run_sh(d.path(), RENAME_SCRIPT, &["new it's.txt", "folder"]).unwrap()));
        assert!(d.path().join("new it's.txt").is_file() && d.path().join("folder").is_dir());
        assert!(ok(run_sh(d.path(), RENAME_SCRIPT, &["new it's.txt", "renamed.txt"]).unwrap()));
        assert!(d.path().join("renamed.txt").is_file());

        let out = run_sh(d.path(), STAMPS_SCRIPT, &["renamed.txt", "folder", "missing"]).unwrap();
        let stamps = parse_stamps(&out.stdout, 3).unwrap();
        assert!(stamps[0].as_deref().is_some_and(|s| s.starts_with("4:")), "{stamps:?}");
        assert_eq!((stamps[1].as_deref(), stamps[2].as_deref()), (None, None));

        std::fs::write(d.path().join("folder").join("inner.txt"), "x").unwrap();
        assert!(ok(run_sh(d.path(), REMOVE_SCRIPT, &["folder"]).unwrap()));
        assert!(!d.path().join("folder").exists());
    }

    /// [`SAVE_SCRIPT`] with this machine's `sh`, the text on stdin as the real run feeds it.
    fn save_sh(dir: &Path, path: &str, want: &str, data: &[u8]) -> Option<std::process::Output> {
        use std::io::Write as _;
        let mut child = std::process::Command::new("sh")
            .current_dir(dir)
            .arg("-c")
            .arg(SAVE_SCRIPT)
            .arg("sh")
            .args([path, want])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .ok()?;
        let mut pipe = child.stdin.take()?;
        // Exit 73 leaves stdin unread, so a broken pipe here is expected.
        let _ = pipe.write_all(data);
        drop(pipe);
        child.wait_with_output().ok()
    }

    /// Every byte value, quotes, `$(...)` and both newlines come through exactly, because
    /// they never pass through a shell. The stamp lines up with the one the viewer polls.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_save_script_keeps_every_byte_and_refuses_a_changed_file() {
        let d = tempfile::tempdir().unwrap();
        let name = "it's a $(file).txt";
        let mut body: Vec<u8> = (0..=255u8).collect();
        body.extend_from_slice(b"\n'quoted' \"double\" $(touch pwned) `touch pwned2`\r\n$HOME\n");
        std::fs::write(d.path().join(name), "old").unwrap();
        let Some(st) = run_sh(d.path(), STAMPS_SCRIPT, &[name]) else { return };
        let Ok(stamps) = parse_stamps(&st.stdout, 1) else { return };
        let loaded = stamps[0].clone().unwrap();

        let out = save_sh(d.path(), name, &loaded, &body).unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(std::fs::read(d.path().join(name)).unwrap(), body);
        assert!(!d.path().join("pwned").exists() && !d.path().join("pwned2").exists());
        let saved = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let now = run_sh(d.path(), STAMPS_SCRIPT, &[name]).unwrap();
        assert_eq!(parse_stamps(&now.stdout, 1).unwrap()[0].as_deref(), Some(saved.as_str()));

        // The version it was loaded at is gone now: refused, and the file is untouched.
        let out = save_sh(d.path(), name, &loaded, b"stale").unwrap();
        assert_eq!(out.status.code(), Some(SAVE_CHANGED_EXIT));
        assert_eq!(std::fs::read(d.path().join(name)).unwrap(), body);

        // Overwrite doesn't ask, and a deleted file comes back with it.
        assert!(save_sh(d.path(), name, "-", b"mine").unwrap().status.success());
        assert_eq!(std::fs::read(d.path().join(name)).unwrap(), b"mine");
        std::fs::remove_file(d.path().join(name)).unwrap();
        let out = save_sh(d.path(), name, &saved, b"x").unwrap();
        assert_eq!(out.status.code(), Some(SAVE_CHANGED_EXIT), "a stamp for a file that's gone");
        assert!(save_sh(d.path(), name, "-", b"back").unwrap().status.success());
        assert_eq!(std::fs::read(d.path().join(name)).unwrap(), b"back");

        // No temp file left behind, and a folder is refused rather than replaced.
        std::fs::create_dir(d.path().join("folder")).unwrap();
        assert!(!save_sh(d.path(), "folder", "-", b"x").unwrap().status.success());
        assert!(d.path().join("folder").is_dir());
        let names: Vec<String> = std::fs::read_dir(d.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert!(!names.iter().any(|n| n.contains("cn-save")), "{names:?}");
    }

    /// The real route, with a Linux `sh`: permissions, links and bytes over wsl.exe's pipe.
    ///   cargo test -p cn_core --lib live_save_in_wsl -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "live: needs a WSL distro named Ubuntu"]
    async fn live_save_in_wsl() {
        save_works_in(Environment::Wsl { distro: "Ubuntu".into() }).await;
    }

    /// `CN_TEST_SSH_HOST` is a host the user's own `ssh` reaches without a prompt.
    #[tokio::test]
    #[ignore = "live: needs CN_TEST_SSH_HOST"]
    async fn live_save_over_ssh() {
        let Ok(host) = std::env::var("CN_TEST_SSH_HOST") else { return };
        save_works_in(Environment::Ssh { host }).await;
    }

    /// `CN_TEST_CONTAINER` is a running Docker container.
    #[tokio::test]
    #[ignore = "live: needs CN_TEST_CONTAINER"]
    async fn live_save_in_container() {
        let Ok(name) = std::env::var("CN_TEST_CONTAINER") else { return };
        save_works_in(Environment::Container { engine: "docker", name }).await;
    }

    async fn save_works_in(env: Environment) {
        let dir = format!("/tmp/cn-save-test-{}", std::process::id());
        env.create_dirs(&dir).await.unwrap();
        let f = format!("{dir}/it's $(a).txt");
        let mut body: Vec<u8> = (0..=255u8).collect();
        body.extend_from_slice(b"\r\n'q' \"d\" $(id) `id`\n");

        env.write(&f, b"old").await.unwrap();
        env.run(r#"chmod 640 "$1""#, &[&f], None).await.unwrap().checked(&f).unwrap();
        let loaded = env.stamps(&[&f]).await.unwrap().pop().flatten().unwrap();
        let saved = match env.save(&f, Some(&loaded), &body).await.unwrap() {
            SaveOutcome::Saved { stamp } => stamp,
            SaveOutcome::Changed => panic!("unchanged file refused"),
        };
        assert_eq!(env.read(&f).await.unwrap(), body, "every byte");
        assert_eq!(env.stamps(&[&f]).await.unwrap().pop().flatten().as_deref(), Some(saved.as_str()));
        let mode = env.run(r#"stat -c %a "$1""#, &[&f], None).await.unwrap().checked(&f).unwrap().stdout;
        assert_eq!(String::from_utf8_lossy(&mode).trim(), "640", "permissions kept");

        assert_eq!(env.save(&f, Some(&loaded), b"stale").await.unwrap(), SaveOutcome::Changed);
        assert_eq!(env.read(&f).await.unwrap(), body, "a refused save changes nothing");

        // A link stays a link, and a hard link still shares its text.
        let (link, hard) = (format!("{dir}/link"), format!("{dir}/hard"));
        env.run(r#"ln -s "$1" "$2"; ln "$1" "$3""#, &[&f, &link, &hard], None).await.unwrap().checked(&f).unwrap();
        assert!(matches!(env.save(&link, None, b"through").await.unwrap(), SaveOutcome::Saved { .. }));
        let is_link = env.run(r#"[ -L "$1" ] && echo yes"#, &[&link], None).await.unwrap().stdout;
        assert_eq!(String::from_utf8_lossy(&is_link).trim(), "yes");
        assert_eq!(env.read(&f).await.unwrap(), b"through");
        assert_eq!(env.read(&hard).await.unwrap(), b"through", "written in place for a hard link");

        let listed = env.list(&dir).await.unwrap();
        assert!(!listed.iter().any(|e| e.name.contains("cn-save")), "no temp file left");
        env.remove(&dir).await.unwrap();
    }

    #[test]
    fn a_command_is_passed_whole_and_never_through_a_windows_shell() {
        let env = Environment::Wsl { distro: "Ubuntu".into() };
        let (program, args) = env.shell_argv("/home/me/my app", "echo \"$HOME\" && ls");
        assert_eq!(program, PathBuf::from("wsl.exe"));
        assert_eq!(args[..3], ["-d", "Ubuntu", "--exec"]);
        assert_eq!(args[args.len() - 2], "/home/me/my app");
        assert_eq!(args[args.len() - 1], "echo \"$HOME\" && ls");
    }
}
