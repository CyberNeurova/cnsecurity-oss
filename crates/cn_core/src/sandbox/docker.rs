//! Docker container routing for shell commands.
//!
//! When a Docker container is active for a job (set by the host via
//! `with_container`), `ShellExec` routes commands through the container
//! instead of running on the host. One Linux container per mission, on every
//! host OS (Docker Desktop on Windows/macOS, Docker Engine on Linux).
//!
//! # Usage
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use cn_core::sandbox::docker::{DockerSandbox, DockerSandboxConfig, SandboxContainer, with_container};
//!
//! let sandbox = DockerSandbox::new(DockerSandboxConfig::default());
//! sandbox.launch("mission-1", std::path::Path::new("/tmp/work")).await?;
//! let container = Arc::new(SandboxContainer::new(sandbox.clone(), "mission-1".into()));
//! with_container(container, run_job()).await;
//! // Every ShellExec inside run_job now routes through the Docker container.
//! ```
//!
//! # No host fallback
//!
//! `exec` refuses when no container is registered. A security mission must not
//! silently run on the host because Docker was unavailable; the host decides
//! whether to fail or run unsandboxed (and should default to failing).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::process::Command;

// ── Trait ─────────────────────────────────────────────────────────────────────

/// What a command run inside a container produced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContainerOutput {
    pub stdout: String,
    pub stderr: String,
    /// The command's own exit status; `None` when a signal ended it.
    pub exit_code: Option<i32>,
    /// The time limit ended it: its process group was killed inside the container.
    pub timed_out: bool,
}

impl ContainerOutput {
    /// It ran to the end and exited 0.
    pub fn success(&self) -> bool {
        self.exit_code == Some(0) && !self.timed_out
    }

    /// stdout followed by stderr, for callers that show one stream.
    pub fn combined(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

/// Something that can run a shell command inside a container.
#[async_trait::async_trait]
pub trait ContainerShell: Send + Sync + 'static {
    /// Run `cmd` inside the container. `Ok` means the command RAN: read its
    /// `exit_code` to know whether it worked. `Err` means it could not be run
    /// (no container, the daemon refused, the wait itself was lost).
    async fn exec_in_container(&self, cmd: &str, timeout: Duration) -> Result<ContainerOutput>;

    /// A short label (e.g. `cnsec-{job[:8]}`) for log messages.
    fn label(&self) -> String;

    /// The host folder shared with the container, and where it appears inside.
    /// Typed tools that start a program use it to translate paths
    /// (`tools::contained`); `None` makes them refuse rather than run outside.
    fn mount(&self) -> Option<(std::path::PathBuf, String)> {
        None
    }

    /// The Docker container's name, for a caller that needs `docker exec -i`
    /// (a stream rather than one command's output: `sandbox::browser`'s relay).
    fn docker_name(&self) -> Option<String> {
        None
    }

    /// The run's request log, when this container's commands are recorded
    /// ([`super::recording::RecordingShell`]).
    fn traffic(&self) -> Option<Arc<crate::browser_net::NetLog>> {
        None
    }

    /// The same container without the recording proxy (for the run's browser,
    /// which records itself).
    fn unrecorded(&self) -> Option<Arc<dyn ContainerShell>> {
        None
    }
}

// ── Task-local active container ───────────────────────────────────────────────

tokio::task_local! {
    static ACTIVE_CONTAINER: Arc<dyn ContainerShell>;
}

/// Run `fut` inside a scope where [`active_container()`] returns `container`.
///
/// The host (cn_web) calls this around `run_job`; every `ShellExec` tool call
/// that happens inside `fut` will then see the container and route through it.
pub async fn with_container<F, T>(container: Arc<dyn ContainerShell>, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    ACTIVE_CONTAINER.scope(container, fut).await
}

/// `cmd` as it runs in `shell`: the shared folder by its name in there.
pub fn command_in(cmd: &str, shell: &dyn ContainerShell) -> String {
    crate::tools::contained::to_container_paths(cmd, shell)
}

/// Returns the active Docker container for this task, if one is installed.
pub fn active_container() -> Option<Arc<dyn ContainerShell>> {
    ACTIVE_CONTAINER.try_with(|c| c.clone()).ok()
}

/// Carry the caller's active container onto a future bound for ANOTHER task.
///
/// The container is task-local, so a bare `tokio::spawn` starts without one and
/// its commands would run on the host. Wrap the future at the spawn site:
/// `tokio::spawn(carry_container(fut))`. With no container active it is `fut`.
pub fn carry_container<F>(fut: F) -> impl std::future::Future<Output = F::Output>
where
    F: std::future::Future,
{
    let container = active_container();
    async move {
        match container {
            Some(c) => ACTIVE_CONTAINER.scope(c, fut).await,
            None => fut.await,
        }
    }
}

// ── Running a command in a container ──────────────────────────────────────────

/// Runs `$3` under a time limit of `$2` seconds and records, in `$1`, the pid
/// whose process group holds the command, so it can be stopped from outside.
/// `timeout` puts the command in its own group and kills that group at the
/// limit (exit 124, or 137 when it needed SIGKILL). The command runs in bash
/// when the image has it: models write bash (`${v:0:40}`, `[[ ]]`), and dash
/// rejects it with "Bad substitution".
const EXEC_SCRIPT: &str = r#"s=sh
command -v bash >/dev/null 2>&1 && s=bash
if command -v timeout >/dev/null 2>&1; then
  timeout -k 5 "$2" "$s" -c "$3" &
else
  "$s" -c "$3" &
fi
p=$!
echo "$p" > "$1" 2>/dev/null
wait "$p"
rc=$?
rm -f "$1"
exit "$rc""#;

/// Kills the process group recorded in `$1` (and the pid itself, for an image
/// with no `timeout`).
const REAP_SCRIPT: &str = r#"p=$(cat "$1" 2>/dev/null) || exit 0
[ -n "$p" ] || exit 0
kill -s KILL -- "-$p" 2>/dev/null
kill -s KILL "$p" 2>/dev/null
rm -f "$1""#;

/// How long the host waits past the in-container limit before giving up on the
/// `docker exec` client itself.
const EXEC_GRACE: Duration = Duration::from_secs(15);

/// Stops an abandoned command INSIDE the container. Killing the `docker exec`
/// client leaves the process it started running, so a timeout or a user Stop
/// has to reach in. Armed until the command is known to have ended.
struct ExecReaper {
    container: String,
    pidfile: String,
    armed: bool,
}

impl Drop for ExecReaper {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let (container, pidfile) = (self.container.clone(), self.pidfile.clone());
        log::info!("[sandbox] stopping an abandoned command in {container}");
        let args = ["exec".to_string(), container, "sh".into(), "-c".into(), REAP_SCRIPT.into(), "reap".into(), pidfile];
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn(async move {
                    let _ = Command::new("docker").args(&args).output().await;
                });
            }
            // No runtime left (shutdown): still send the kill, unwaited.
            Err(_) => {
                let _ = std::process::Command::new("docker")
                    .args(&args)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn();
            }
        }
    }
}

/// Run `cmd` in the container named `container`, with its real exit status.
///
/// The time limit is enforced inside the container, where it can kill the whole
/// process group. If this future is dropped first (a user Stop, an outer
/// timeout), the command is killed too.
pub(crate) async fn exec_in(container: &str, cmd: &str, timeout: Duration) -> Result<ContainerOutput> {
    let pidfile = format!("/tmp/.cn-exec-{}.pid", uuid::Uuid::new_v4().simple());
    let secs = timeout.as_secs().max(1).to_string();
    let mut reaper = ExecReaper { container: container.to_string(), pidfile: pidfile.clone(), armed: true };
    let started = std::time::Instant::now();
    let fut = Command::new("docker")
        .args(["exec", container, "sh", "-c", EXEC_SCRIPT, "exec", &pidfile, &secs, cmd])
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(timeout + EXEC_GRACE, fut)
        .await
        .context("sandbox exec timed out")?
        .context("docker exec failed")?;
    // The command has ended (the wrapper removed its pidfile): nothing to stop.
    reaper.armed = false;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let exit_code = output.status.code();
    // The daemon could not run it at all (container gone, not running): that is
    // not the command failing, and must not read as its output.
    if exit_code != Some(0) && stdout.is_empty() && is_daemon_error(&stderr) {
        anyhow::bail!("docker exec failed: {}", stderr.trim());
    }
    let timed_out = exit_code == Some(124) || (exit_code == Some(137) && started.elapsed() >= timeout);
    Ok(ContainerOutput { stdout, stderr, exit_code, timed_out })
}

fn is_daemon_error(stderr: &str) -> bool {
    let s = stderr.trim_start();
    s.starts_with("Error response from daemon") || s.starts_with("Error: No such container")
}

// ── Sandbox manager ───────────────────────────────────────────────────────────

/// The image each mission container is launched from.
pub const DEFAULT_IMAGE: &str = "cn-sec-sandbox:v1";

#[derive(Debug, Clone)]
pub struct DockerSandboxConfig {
    pub image: String,
    pub memory: String,
    pub cpus: String,
    /// Optional `--network` value (`none`, a bridge, …). `None` keeps Docker's default.
    pub network: Option<String>,
    /// Per-process session, so startup cleanup never removes another live host's containers.
    pub session: String,
}

impl Default for DockerSandboxConfig {
    fn default() -> Self {
        Self {
            image: default_image(),
            memory: "512m".into(),
            cpus: "1.0".into(),
            network: None,
            session: uuid::Uuid::new_v4().simple().to_string(),
        }
    }
}

/// Make sure the network sandboxes run on exists, with container-to-container
/// traffic off (`enable_icc=false`): one user's sandbox can't reach another's,
/// while both reach the internet. `bridge` names the host interface, so the
/// host's firewall can also keep sandboxes away from the host, private
/// networks and the cloud metadata service (see `deploy/sandbox-firewall.sh`).
/// An existing network is checked, not recreated: one that allows
/// container-to-container traffic is an error.
pub async fn ensure_isolated_network(name: &str, bridge: &str) -> Result<()> {
    let inspect = Command::new("docker")
        .args(["network", "inspect", "--format", "{{json .Options}}", name])
        .output()
        .await
        .context("docker network inspect")?;
    if inspect.status.success() {
        let opts = String::from_utf8_lossy(&inspect.stdout);
        if !opts.contains("\"com.docker.network.bridge.enable_icc\":\"false\"") {
            anyhow::bail!(
                "docker network {name} lets sandboxes reach each other; remove it (docker network rm {name}) \
                 so it is made again with container-to-container traffic off"
            );
        }
        return Ok(());
    }
    let create = Command::new("docker")
        .args([
            "network",
            "create",
            "--driver",
            "bridge",
            "--opt",
            "com.docker.network.bridge.enable_icc=false",
            "--opt",
            &format!("com.docker.network.bridge.name={bridge}"),
            name,
        ])
        .output()
        .await
        .context("docker network create")?;
    if !create.status.success() {
        anyhow::bail!("could not create docker network {name}: {}", String::from_utf8_lossy(&create.stderr).trim());
    }
    log::info!("[sandbox] made isolated network {name} (bridge {bridge}, no container-to-container traffic)");
    Ok(())
}

fn default_image() -> String {
    crate::identity::identity()
        .env("SANDBOX_IMAGE")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_IMAGE.to_string())
}

/// One Docker container per mission, on every host OS.
#[derive(Clone)]
pub struct DockerSandbox {
    inner: Arc<Mutex<Inner>>,
}

struct Inner {
    config: DockerSandboxConfig,
    /// mission id → docker container id
    containers: HashMap<String, String>,
}

impl DockerSandbox {
    pub fn new(config: DockerSandboxConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner { config, containers: HashMap::new() })),
        }
    }

    pub fn config(&self) -> DockerSandboxConfig {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).config.clone()
    }

    /// Launch a container for `mission_id`, mounting `workdir` at `/workspace`.
    pub async fn launch(&self, mission_id: &str, workdir: &Path) -> Result<String> {
        let cfg = self.config();
        let workdir_str = workdir.to_str().context("workdir path is not valid UTF-8")?;
        let mount = windows_path_to_docker(workdir_str);
        let name = self.container_name(mission_id);

        // Recover from a stale same-name container left by a crash.
        let _ = Command::new("docker").args(["rm", "-f", &name]).output().await;

        let mut cmd = Command::new("docker");
        // `--init`: a real PID 1 that reaps exited processes. With `sleep` as PID 1,
        // anything started in the background (the agent's browser, a dev server)
        // leaves zombies that count against `--pids-limit`.
        cmd.args(["run", "--detach", "--rm", "--init", "--name", &name]);
        for (key, value) in self.labels(mission_id) {
            cmd.args(["--label", &format!("{key}={value}")]);
        }
        cmd.args([
            "--volume",
            &format!("{mount}:/workspace"),
            "--workdir",
            "/workspace",
            "--memory",
            &cfg.memory,
            "--cpus",
            &cfg.cpus,
            "--pids-limit",
            "512",
            "--security-opt",
            "no-new-privileges",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "NET_RAW",
            "--cap-add",
            "NET_ADMIN",
            "-e",
            "HOME=/workspace",
        ]);
        if let Some(network) = &cfg.network {
            // The sandbox's loopback must stay its own: on the host's network it
            // would be this computer's, and its browser could reach local services.
            if network.trim().eq_ignore_ascii_case("host") {
                anyhow::bail!("the sandbox can't use the host's network");
            }
        }
        // Behind an egress gateway (`egress`) the sandbox has no network of its
        // own: a cable to its gateway, on the sandbox network, is its way out.
        let outside = cfg.network.clone().unwrap_or_else(|| "bridge".to_string());
        let labels: Vec<(String, String)> = self.labels(mission_id).into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let gateway = super::egress::ensure_gateway(&name, &outside, &labels).await?;
        if gateway.is_some() {
            cmd.args(["--network", "none"]);
        } else if let Some(network) = &cfg.network {
            cmd.args(["--network", network]);
        }
        #[cfg(unix)]
        {
            // Match the host user so the bind-mounted workdir stays writable.
            let uid = unsafe { libc::getuid() };
            let gid = unsafe { libc::getgid() };
            cmd.args(["--user", &format!("{uid}:{gid}")]);
        }
        cmd.arg(&cfg.image);

        let output = cmd.output().await.context("docker run failed")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            anyhow::bail!("docker run failed: {}", stderr.trim());
        }
        let id = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if let Some(gw) = &gateway {
            if let Err(e) = super::egress::attach_sandbox(&name, gw).await {
                let _ = Command::new("docker").args(["rm", "-f", &name]).output().await;
                super::egress::remove(&name).await;
                return Err(e.context("the sandbox couldn't be joined to its gateway"));
            }
        }
        log::info!("[sandbox] launched {name} ({id}) for mission {mission_id}");
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .containers
            .insert(mission_id.to_string(), id.clone());
        Ok(id)
    }

    /// Stop and remove the container for `mission_id`. Idempotent.
    pub async fn kill(&self, mission_id: &str) {
        let id = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .containers
            .remove(mission_id);
        let name = self.container_name(mission_id);
        // The run's browser container and egress gateway go with it.
        let _ = Command::new("docker").args(["rm", "-f", &super::browser_box::name_for(&name)]).output().await;
        super::egress::remove(&name).await;
        let targets: Vec<&str> = {
            let mut v = vec![name.as_str()];
            if let Some(ref id) = id {
                v.push(id.as_str());
            }
            v
        };
        for target in targets {
            let out = Command::new("docker").args(["rm", "-f", target]).output().await;
            if out.map(|o| o.status.success()).unwrap_or(false) {
                log::info!("[sandbox] removed {target} for mission {mission_id}");
                return;
            }
        }
        log::warn!("[sandbox] could not remove {name} for mission {mission_id}");
    }

    /// Run a command inside the mission's container. **Never** runs on the host:
    /// no container is an error, so a security host can fail closed.
    pub async fn exec(&self, mission_id: &str, cmd: &str, timeout: Duration) -> Result<ContainerOutput> {
        let name = self.container_name(mission_id);
        let running = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .containers
            .contains_key(mission_id);
        if !running {
            anyhow::bail!("no sandbox container for mission {mission_id}");
        }
        exec_in(&name, cmd, timeout).await
    }

    /// This process's job containers as Docker lists them, running or not:
    /// `(container name, mission id)`. Read from Docker, not from memory, so a
    /// container whose removal failed is still found.
    pub async fn own_containers(&self) -> Vec<(String, String)> {
        let cfg = self.config();
        let app = crate::identity::identity().app_id;
        let filter = format!("label=io.{app}.session={}", cfg.session);
        let format = format!("{{{{.Names}}}}\t{{{{.Label \"io.{app}.mission\"}}}}");
        let Ok(out) = Command::new("docker").args(["ps", "-a", "--filter", &filter, "--format", &format]).output().await else {
            return Vec::new();
        };
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.split_once('\t'))
            .filter(|(_, m)| !m.is_empty())
            .map(|(n, m)| (n.to_string(), m.to_string()))
            .collect()
    }

    /// Remove containers a DEAD session of this app left behind. Only containers
    /// carrying our label are considered; other apps' containers are untouched.
    ///
    /// A container is an orphan when it names a session that is not ours AND the
    /// process that launched it is gone. So this never removes:
    /// - another live host's containers (a second server, a running CLI mission);
    /// - a persistent user sandbox, which belongs to no session.
    pub async fn sweep_orphans(&self) -> usize {
        let cfg = self.config();
        let app = crate::identity::identity().app_id;
        let filter = format!("label=io.{app}.managed=true");
        let format = format!(
            "{{{{.Names}}}}\t{{{{.Label \"io.{app}.session\"}}}}\t{{{{.Label \"io.{app}.owner-pid\"}}}}"
        );
        let out = match Command::new("docker")
            .args(["ps", "-a", "--filter", &filter, "--format", &format])
            .output()
            .await
        {
            Ok(o) if o.status.success() => o,
            Ok(o) => {
                log::warn!("[sandbox] list failed: {}", String::from_utf8_lossy(&o.stderr).trim());
                return 0;
            }
            Err(e) => {
                log::warn!("[sandbox] docker unavailable for orphan sweep: {e}");
                return 0;
            }
        };
        let mut removed = 0;
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let mut parts = line.splitn(3, '\t');
            let name = parts.next().unwrap_or("");
            let session = parts.next().unwrap_or("");
            let owner = parts.next().unwrap_or("");
            if !is_orphan(session, owner, &cfg.session, process_alive) {
                continue;
            }
            if name.is_empty() {
                continue;
            }
            if Command::new("docker")
                .args(["rm", "-f", name])
                .output()
                .await
                .map(|o| o.status.success())
                .unwrap_or(false)
            {
                removed += 1;
            }
        }
        if removed > 0 {
            log::info!("[sandbox] removed {removed} stale container(s)");
        }
        removed
    }

    pub fn container_id(&self, mission_id: &str) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .containers
            .get(mission_id)
            .cloned()
    }

    pub fn container_name(&self, mission_id: &str) -> String {
        let short: String = mission_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(8)
            .collect();
        let short = if short.is_empty() { "mission".into() } else { short };
        let app: String = crate::identity::identity()
            .app_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(12)
            .collect();
        format!("{app}-{short}")
    }

    fn labels(&self, mission_id: &str) -> Vec<(String, String)> {
        let app = crate::identity::identity().app_id;
        let cfg = self.config();
        vec![
            (format!("io.{app}.managed"), "true".into()),
            (format!("io.{app}.session"), cfg.session),
            // Who launched it, so a later sweep can tell a dead session's
            // leftovers from a live host's containers.
            (format!("io.{app}.owner-pid"), std::process::id().to_string()),
            (format!("io.{app}.mission"), mission_id.chars().take(64).collect()),
        ]
    }
}

/// Whether a labelled container is a dead session's leftover (see
/// [`DockerSandbox::sweep_orphans`]). `session` and `owner_pid` are its labels,
/// empty when absent.
fn is_orphan(session: &str, owner_pid: &str, our_session: &str, alive: impl Fn(u32) -> bool) -> bool {
    let (session, owner_pid) = (session.trim(), owner_pid.trim());
    // No session: a persistent user sandbox. Ours: a mission running right now.
    if session.is_empty() || session == our_session {
        return false;
    }
    match owner_pid.parse::<u32>() {
        Ok(pid) => !alive(pid),
        // Launched by a build that didn't record its owner: nothing can still
        // be using it through this code, so it is a leftover.
        Err(_) => true,
    }
}

fn process_alive(pid: u32) -> bool {
    use sysinfo::{Pid, ProcessesToUpdate, System};
    let pid = Pid::from_u32(pid);
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
    sys.process(pid).is_some()
}

/// Wires one mission's [`DockerSandbox`] into the [`ContainerShell`] task-local.
pub struct SandboxContainer {
    sandbox: DockerSandbox,
    mission_id: String,
    /// The folder `launch` mounted at `/workspace`.
    workdir: Option<std::path::PathBuf>,
}

impl SandboxContainer {
    pub fn new(sandbox: DockerSandbox, mission_id: String) -> Self {
        Self { sandbox, mission_id, workdir: None }
    }

    /// The folder this mission's container was launched with (see [`DockerSandbox::launch`]).
    pub fn with_workdir(mut self, workdir: std::path::PathBuf) -> Self {
        self.workdir = Some(workdir);
        self
    }
}

#[async_trait::async_trait]
impl ContainerShell for SandboxContainer {
    async fn exec_in_container(&self, cmd: &str, timeout: Duration) -> Result<ContainerOutput> {
        self.sandbox.exec(&self.mission_id, cmd, timeout).await
    }

    fn label(&self) -> String {
        self.sandbox.container_name(&self.mission_id)
    }

    fn mount(&self) -> Option<(std::path::PathBuf, String)> {
        self.workdir.clone().map(|w| (w, "/workspace".to_string()))
    }

    fn docker_name(&self) -> Option<String> {
        Some(self.sandbox.container_name(&self.mission_id))
    }
}

/// Convert a Windows absolute path to the form Docker Desktop expects for bind
/// mounts: `C:\foo\bar` → `/c/foo/bar`. Unix paths pass through.
pub fn windows_path_to_docker(path: &str) -> String {
    if path.starts_with('/') {
        return path.to_string();
    }
    let path = path.replace('\\', "/");
    if let Some(rest) = path.strip_prefix("C:/").or_else(|| path.strip_prefix("c:/")) {
        return format!("/c/{rest}");
    }
    if path.len() >= 3 && &path[1..2] == ":" {
        let drive = path.chars().next().unwrap().to_ascii_lowercase();
        let rest = &path[3..];
        return format!("/{drive}/{rest}");
    }
    path
}

#[cfg(test)]
mod docker_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn the_exec_wrapper_runs_bash_when_there_is_one() {
        if crate::tools::toolbox::which("bash").is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let out = std::process::Command::new("sh")
            .args(["-c", EXEC_SCRIPT, "exec", pidfile.to_str().unwrap(), "10", "v=abcdef; echo ${v:0:3}"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "abc");
        assert!(!pidfile.exists());
    }

    #[test]
    fn windows_paths_are_converted() {
        assert_eq!(windows_path_to_docker(r"C:\Users\foo\bar"), "/c/Users/foo/bar");
        assert_eq!(windows_path_to_docker(r"D:\scan\job1"), "/d/scan/job1");
        assert_eq!(windows_path_to_docker("/tmp/foo"), "/tmp/foo");
    }

    #[tokio::test]
    async fn exec_without_a_container_is_an_error_not_a_host_fallback() {
        let sandbox = DockerSandbox::new(DockerSandboxConfig::default());
        let err = sandbox
            .exec("missing", "echo hi", Duration::from_secs(1))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("no sandbox container"), "{err}");
    }

    #[test]
    fn container_names_are_sanitized_and_namespaced() {
        let sandbox = DockerSandbox::new(DockerSandboxConfig::default());
        let name = sandbox.container_name("abc-123/../bad name");
        assert!(name.starts_with("cyberneurova-"), "{name}");
        assert!(name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'), "{name}");
    }

    #[test]
    fn the_sweep_spares_live_hosts_and_the_user_sandbox() {
        let dead = |_pid: u32| false;
        let live = |_pid: u32| true;
        // A persistent user sandbox carries no session label.
        assert!(!is_orphan("", "", "mine", dead));
        // A mission this process is running now.
        assert!(!is_orphan("mine", "41", "mine", dead));
        // Another host that is still running (a second server, a CLI mission).
        assert!(!is_orphan("theirs", "42", "mine", live));
        // That host has exited: its container is a leftover.
        assert!(is_orphan("theirs", "42", "mine", dead));
        // A leftover from a build that recorded no owner.
        assert!(is_orphan("theirs", "", "mine", live));
    }

    #[test]
    fn this_process_is_alive_and_a_made_up_pid_is_not() {
        assert!(process_alive(std::process::id()));
        assert!(!process_alive(u32::MAX - 7));
    }

    #[test]
    fn a_daemon_refusal_is_not_command_output() {
        assert!(is_daemon_error("Error response from daemon: No such container: x\n"));
        assert!(!is_daemon_error("grep: nothing: No such file or directory\n"));
    }

    #[test]
    fn success_needs_exit_zero_and_no_timeout() {
        let ok = ContainerOutput { exit_code: Some(0), ..Default::default() };
        assert!(ok.success());
        assert!(!ContainerOutput { exit_code: Some(1), ..Default::default() }.success());
        assert!(!ContainerOutput { exit_code: None, ..Default::default() }.success());
        assert!(!ContainerOutput { exit_code: Some(0), timed_out: true, ..Default::default() }.success());
    }

    struct Fake;

    #[async_trait::async_trait]
    impl ContainerShell for Fake {
        async fn exec_in_container(&self, _cmd: &str, _timeout: Duration) -> Result<ContainerOutput> {
            Ok(ContainerOutput::default())
        }
        fn label(&self) -> String {
            "fake".into()
        }
    }

    #[tokio::test]
    async fn a_spawned_task_keeps_the_container_only_when_it_is_carried() {
        let (bare, carried) = with_container(Arc::new(Fake), async {
            let bare = tokio::spawn(async { active_container().is_some() }).await.unwrap();
            let carried = tokio::spawn(carry_container(async { active_container().is_some() })).await.unwrap();
            (bare, carried)
        })
        .await;
        assert!(!bare, "task-locals are not inherited: this is why spawn sites must carry it");
        assert!(carried, "a carried task lost its container and would run on the host");
        // With nothing to carry, the future just runs.
        assert!(!carry_container(async { active_container().is_some() }).await);
    }
}

#[cfg(test)]
mod egress_live_tests {
    use super::*;

    /// Live (needs Docker, the sandbox and `cn-egress` images, and something
    /// listening on host.docker.internal:3000): a per-run sandbox behind its
    /// own gateway reaches its policy's host and nothing else, and its gateway
    /// goes with it. `cargo test -p cn_core --lib live_run_sandbox_behind -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn live_run_sandbox_behind_its_gateway() {
        let sb = DockerSandbox::new(DockerSandboxConfig::default());
        let dir = tempfile::tempdir().unwrap();
        let id = format!("egress-live-{}", std::process::id());
        sb.launch(&id, dir.path()).await.unwrap();
        let name = sb.container_name(&id);
        assert!(super::super::egress::gateway_ip(&name).await.is_some(), "a gateway for {name}");
        let policy = super::super::egress::EgressPolicy { allow: vec!["host.docker.internal".into()], ..Default::default() };
        super::super::egress::apply(&name, &policy).await.unwrap();
        let curl = |url: &str| format!("curl -s -o /dev/null -w '%{{http_code}}' --max-time 8 --noproxy '*' {url} || echo BLOCKED");
        let inside = exec_in(&name, &curl("http://host.docker.internal:3000/"), Duration::from_secs(30)).await.unwrap();
        let outside = exec_in(&name, &curl("http://1.1.1.1/"), Duration::from_secs(30)).await.unwrap();
        sb.kill(&id).await;
        let gw_left = tokio::process::Command::new("docker").args(["inspect", &super::super::egress::gateway_name(&name)]).output().await.unwrap();
        assert!(inside.stdout.contains("200"), "in scope: {inside:?}");
        assert!(outside.stdout.contains("BLOCKED"), "out of scope: {outside:?}");
        assert!(!gw_left.status.success(), "the gateway is removed with the run");
    }
}

#[cfg(test)]
mod isolated_network_tests {
    /// Live (needs Docker): the network is made with container-to-container
    /// traffic off, accepted when it exists, and a permissive one is refused.
    /// `cargo test -p cn_core --lib live_isolated_network -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn live_isolated_network_is_made_and_checked() {
        let name = "cnsec-test-isolated";
        let _ = tokio::process::Command::new("docker").args(["network", "rm", name]).output().await;
        super::ensure_isolated_network(name, "cnsec-test0").await.unwrap();
        super::ensure_isolated_network(name, "cnsec-test0").await.unwrap();
        let _ = tokio::process::Command::new("docker").args(["network", "rm", name]).output().await;
        let _ = tokio::process::Command::new("docker").args(["network", "create", name]).output().await;
        let err = super::ensure_isolated_network(name, "cnsec-test0").await.unwrap_err();
        assert!(err.to_string().contains("reach each other"), "{err}");
        let _ = tokio::process::Command::new("docker").args(["network", "rm", name]).output().await;
    }
}
