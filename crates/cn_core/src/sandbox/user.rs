//! Persistent per-user sandbox for the local single-user host.
//!
//! Unlike the per-mission [`super::docker::DockerSandbox`], this container
//! survives between jobs. It is the user's Linux "computer": `/home/cnsec` is a
//! named volume, `/workspace` is the user's persistent workspace on the host,
//! and the agent may install missing packages with `apt-get`, `pip`, `go`, …
//! because the container runs as root. Root *inside* the container is not host
//! root; the host filesystem is only visible through the `/workspace` mount.
//!
//! Local mode is single-user and serializes jobs, so there is no cross-user
//! sharing. Server mode keeps the per-mission sandbox in `docker.rs`.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::process::Command;

use super::docker::{ContainerOutput, ContainerShell, DEFAULT_IMAGE};

/// The isolation settings a user container is made with. A stopped container
/// made with others is made again at its next start. With an egress gateway
/// the spec ends in `g` (no network of its own: a cable to its gateway).
const SPEC: &str = "4";

fn spec(gateway: bool) -> String {
    if gateway { format!("{SPEC}g") } else { SPEC.to_string() }
}

/// The local sandboxes' own network: not Docker's default bridge (where the
/// person's other containers are), with container-to-container traffic off.
fn local_network(app: &str) -> String {
    format!("{app}-local-sandbox")
}

/// Linux interface names are at most 15 characters.
fn local_bridge(app: &str) -> String {
    format!("{}-lsbx", app.chars().take(10).collect::<String>())
}

#[derive(Clone)]
pub struct UserSandbox {
    inner: Arc<Inner>,
}

struct Inner {
    workspace: PathBuf,
    name: String,
    home_volume: String,
    /// Paths under the workspace mounted read-only (a trailing `/` is a folder).
    read_only: Vec<String>,
    image: String,
    /// One start at a time: two runs starting together would both find no
    /// container and both `docker run` it, and the second would fail on the
    /// name. Held across [`UserSandbox::ensure`].
    starting: tokio::sync::Mutex<()>,
}

impl UserSandbox {
    /// `workspace` is the host directory mounted at `/workspace`. It is created
    /// if missing and is intentionally persistent across jobs.
    pub fn new(workspace: PathBuf) -> Self {
        let app = crate::identity::identity().app_id;
        let mut hasher = DefaultHasher::new();
        workspace.hash(&mut hasher);
        let tag = format!("{:x}", hasher.finish());
        let tag = &tag[..tag.len().min(10)];
        let name = format!("{app}-user-{tag}");
        let home_volume = format!("{app}-home-{tag}");
        let image = crate::identity::identity()
            .env("SANDBOX_IMAGE")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_IMAGE.to_string());
        Self {
            inner: Arc::new(Inner {
                workspace,
                name,
                home_volume,
                image,
                read_only: Vec::new(),
                starting: tokio::sync::Mutex::new(()),
            }),
        }
    }

    /// Mount these paths under the workspace read-only (a trailing `/` marks a
    /// folder), so what runs inside can read them but never change them. Each
    /// is made (empty) first: Docker would otherwise make a missing file a folder.
    pub fn with_read_only(mut self, paths: &[&str]) -> Self {
        Arc::get_mut(&mut self.inner).expect("set before the sandbox is shared").read_only = paths.iter().map(|p| p.to_string()).collect();
        self
    }

    fn read_only_mounts(&self) -> Vec<String> {
        let mut out = Vec::new();
        for rel in &self.inner.read_only {
            let host = self.inner.workspace.join(rel.trim_end_matches('/'));
            let made = if rel.ends_with('/') {
                std::fs::create_dir_all(&host).is_ok()
            } else {
                host.is_file() || std::fs::OpenOptions::new().create(true).append(true).open(&host).is_ok()
            };
            if made {
                out.push("--volume".to_string());
                out.push(format!("{}:/workspace/{}:ro", host.to_string_lossy(), rel.trim_end_matches('/')));
            }
        }
        out
    }

    pub fn workspace(&self) -> &Path {
        &self.inner.workspace
    }

    pub fn label(&self) -> String {
        self.inner.name.clone()
    }

    /// Start the persistent container if it isn't running. Idempotent.
    pub async fn ensure(&self) -> Result<()> {
        let _one_at_a_time = self.inner.starting.lock().await;
        std::fs::create_dir_all(&self.inner.workspace)
            .with_context(|| format!("create workspace {}", self.inner.workspace.display()))?;

        let app = crate::identity::identity().app_id;
        // The way out: an egress gateway when its image is here (see `egress`).
        let outside = local_network(app);
        super::docker::ensure_isolated_network(&outside, &local_bridge(app)).await?;
        let labels = vec![(format!("io.{app}.managed"), "true".to_string()), (format!("io.{app}.user"), "true".to_string())];
        let gateway = super::egress::ensure_gateway(&self.inner.name, &outside, &labels).await?;
        let want_spec = spec(gateway.is_some());

        // Existing container? Start it if stopped.
        let format = format!("{{{{.State.Running}}}} {{{{.Image}}}} {{{{index .Config.Labels \"io.{app}.spec\"}}}}");
        let inspect = Command::new("docker").args(["inspect", "--format", &format, &self.inner.name]).output().await;
        let mut exists = false;
        if let Ok(out) = &inspect {
            if out.status.success() {
                exists = true;
                let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let mut parts = state.split(' ');
                let (running, made_from, spec) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                // A running container is never replaced: it may have jobs.
                // On the gateway's network, its route and DNS are checked.
                if running == "true" {
                    if let (Some(gw), true) = (&gateway, spec == want_spec) {
                        super::egress::attach_sandbox(&self.inner.name, gw).await?;
                    }
                    return Ok(());
                }
                // Made with older isolation settings: make it again (the home
                // volume and the workspace stay).
                if spec != want_spec {
                    log::info!("[sandbox] user sandbox {} has older isolation settings; making it again", self.inner.name);
                    let _ = Command::new("docker").args(["rm", "-f", &self.inner.name]).output().await;
                    exists = false;
                }
                // Stopped: bring the image up to date, and if the container
                // was made from another image, make it again (the home volume
                // and the workspace stay), so it gets what the new image has.
                super::image::ensure(&self.inner.image).await?;
                if let (true, Some(now)) = (exists, super::image::image_id(&self.inner.image).await) {
                    if !made_from.is_empty() && made_from != now {
                        log::info!("[sandbox] user sandbox {} is on an older image; making it again", self.inner.name);
                        let _ = Command::new("docker").args(["rm", "-f", &self.inner.name]).output().await;
                        exists = false;
                    }
                }
            }
        }
        if exists {
            {
                let start = Command::new("docker")
                    .args(["start", &self.inner.name])
                    .output()
                    .await
                    .context("docker start user sandbox")?;
                if !start.status.success() {
                    anyhow::bail!(
                        "could not start user sandbox {}: {}",
                        self.inner.name,
                        String::from_utf8_lossy(&start.stderr).trim()
                    );
                }
                if let Some(gw) = &gateway {
                    super::egress::attach_sandbox(&self.inner.name, gw).await?;
                }
                return Ok(());
            }
        }

        super::image::ensure(&self.inner.image).await?;
        let _ = Command::new("docker")
            .args(["volume", "create", &self.inner.home_volume])
            .output()
            .await;

        let network = match &gateway {
            Some(_) => "none".to_string(),
            None => outside.clone(),
        };
        let mut cmd = Command::new("docker");
        // `--init` reaps exited background processes (see `DockerSandbox::launch`).
        cmd.args(["run", "--detach", "--init", "--name", &self.inner.name, "--network", &network]);
        for (key, value) in [
            (format!("io.{app}.managed"), "true".to_string()),
            (format!("io.{app}.user"), "true".to_string()),
            (format!("io.{app}.spec"), want_spec.clone()),
        ] {
            cmd.args(["--label", &format!("{key}={value}")]);
        }
        let workspace = self.inner.workspace.to_string_lossy().to_string();
        let home = format!("{}:/home/cnsec", self.inner.home_volume);
        // After the workspace mount, so they sit on top of it.
        let read_only = self.read_only_mounts();
        cmd.args([
            "--volume",
            &format!("{workspace}:/workspace"),
            "--volume",
            &home,
        ]);
        cmd.args(&read_only);
        cmd.args([
            "--workdir",
            "/workspace",
            "--memory",
            "2g",
            "--cpus",
            "2",
            "--pids-limit",
            "1024",
            "--security-opt",
            "no-new-privileges",
            "--cap-drop",
            "ALL",
            // NET_RAW for raw-socket scans; no NET_ADMIN, which would let the
            // sandbox re-route or spoof on its network.
            "--cap-add",
            "NET_RAW",
            "--cap-add",
            "CHOWN",
            "--cap-add",
            "FOWNER",
            "--cap-add",
            "DAC_OVERRIDE",
            "--cap-add",
            "DAC_READ_SEARCH",
            "--cap-add",
            "SETUID",
            "--cap-add",
            "SETGID",
            "-e",
            "HOME=/home/cnsec",
            "-e",
            // The image's programs first: a `curl` dropped in the home folder must
            // not stand in for the real one.
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/home/cnsec/go/bin:/home/cnsec/.local/bin",
            // Root inside the container is what lets the agent install tools.
            // The host is only reachable through the /workspace bind mount.
            "--user",
            "0:0",
            &self.inner.image,
            "sleep",
            "infinity",
        ]);
        let out = cmd.output().await.context("docker run user sandbox")?;
        if !out.status.success() {
            anyhow::bail!(
                "could not start user sandbox {}: {} (build it: docker build -t cn-sec-sandbox:v1 -f sandbox/Dockerfile sandbox)",
                self.inner.name,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        if let Some(gw) = &gateway {
            super::egress::attach_sandbox(&self.inner.name, gw).await?;
        }
        log::info!(
            "[sandbox] user sandbox {} started (workspace {}, home volume {})",
            self.inner.name,
            self.inner.workspace.display(),
            self.inner.home_volume
        );
        Ok(())
    }

    pub async fn exec(&self, cmd: &str, timeout: Duration) -> Result<ContainerOutput> {
        self.ensure().await?;
        super::docker::exec_in(&self.inner.name, cmd, timeout).await
    }

    /// After a root-run job, hand the workspace back to the host user so the
    /// UI/report tools can read and clean it up. Best-effort.
    pub async fn fix_permissions(&self) {
        #[cfg(unix)]
        {
            let uid = unsafe { libc::getuid() };
            let gid = unsafe { libc::getgid() };
            let _ = Command::new("docker")
                .args([
                    "exec",
                    "-u",
                    "0:0",
                    &self.inner.name,
                    "chown",
                    "-R",
                    &format!("{uid}:{gid}"),
                    "/workspace",
                ])
                .output()
                .await;
        }
    }

    /// The named volume mounted as the sandbox's home folder.
    pub fn home_volume(&self) -> &str {
        &self.inner.home_volume
    }

    /// Stop the container if it is running: tools installed in its layer and the
    /// home volume are kept, and [`Self::ensure`] starts it again. True when it
    /// was running and is now stopped.
    pub async fn stop(&self) -> bool {
        let running = Command::new("docker")
            .args(["inspect", "--format", "{{.State.Running}}", &self.inner.name])
            .output()
            .await
            .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
            .unwrap_or(false);
        if !running {
            return false;
        }
        Command::new("docker")
            .args(["stop", "--time", "5", &self.inner.name])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    /// Remove the container (tools installed in its layer are lost); the home
    /// volume is kept. Use only for an explicit reset.
    pub async fn remove(&self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.inner.name])
            .output()
            .await;
        super::egress::remove(&self.inner.name).await;
    }

    /// Remove the container and its home volume: for a workspace that is gone.
    pub async fn discard(&self) {
        self.remove().await;
        let _ = Command::new("docker").args(["volume", "rm", "-f", &self.inner.home_volume]).output().await;
    }
}

#[async_trait::async_trait]
impl ContainerShell for UserSandbox {
    async fn exec_in_container(&self, cmd: &str, timeout: Duration) -> Result<ContainerOutput> {
        self.exec(cmd, timeout).await
    }

    fn label(&self) -> String {
        self.inner.name.clone()
    }

    fn mount(&self) -> Option<(std::path::PathBuf, String)> {
        Some((self.workspace().to_path_buf(), "/workspace".to_string()))
    }

    fn docker_name(&self) -> Option<String> {
        Some(self.inner.name.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_paths_are_mounted_read_only_on_top() {
        let dir = tempfile::tempdir().unwrap();
        let s = UserSandbox::new(dir.path().to_path_buf()).with_read_only(&[".app/", "findings.jsonl"]);
        let args = s.read_only_mounts();
        let host = |f: &str| dir.path().join(f).to_string_lossy().into_owned();
        assert_eq!(
            args,
            vec![
                "--volume".to_string(),
                format!("{}:/workspace/.app:ro", host(".app")),
                "--volume".to_string(),
                format!("{}:/workspace/findings.jsonl:ro", host("findings.jsonl")),
            ]
        );
        assert!(dir.path().join(".app").is_dir());
        assert!(dir.path().join("findings.jsonl").is_file(), "a file, or Docker makes it a folder");
    }

    #[test]
    fn the_sandbox_gets_its_own_short_bridge() {
        assert_eq!(local_network("cnsecurity"), "cnsecurity-local-sandbox");
        assert!(local_bridge("a-very-long-application-id").len() <= 15);
    }

    /// Docker and the sandbox image (`CN_TEST_SANDBOX_IMAGE`, default
    /// `cn-sec-sandbox:v1`): an idle stop keeps the container and its files, and
    /// the next `ensure` brings it back. Run with
    /// `cargo test -p cn_core --lib live_user_sandbox -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn live_user_sandbox_stops_when_idle_and_comes_back() {
        let image = std::env::var("CN_TEST_SANDBOX_IMAGE").unwrap_or_else(|_| "cn-sec-sandbox:v1".into());
        std::env::set_var("CYBERNEUROVA_SANDBOX_IMAGE", &image);
        let dir = tempfile::tempdir().unwrap();
        let sandbox = UserSandbox::new(dir.path().canonicalize().unwrap());
        let running = || async {
            let out = Command::new("docker").args(["inspect", "--format", "{{.State.Running}}", &sandbox.inner.name]).output().await.unwrap();
            String::from_utf8_lossy(&out.stdout).trim() == "true"
        };
        sandbox.ensure().await.expect("start the sandbox");
        sandbox.exec("echo kept > /home/cnsec/marker 2>/dev/null || echo kept > /tmp/marker", Duration::from_secs(20)).await.unwrap();
        assert!(running().await);

        assert!(sandbox.stop().await, "it was running, so stop() stops it");
        assert!(!running().await);
        assert!(!sandbox.stop().await, "stopping a stopped sandbox does nothing");

        let back = sandbox.exec("cat /home/cnsec/marker 2>/dev/null || cat /tmp/marker", Duration::from_secs(30)).await.unwrap();
        let alive = running().await;
        sandbox.remove().await;
        let _ = Command::new("docker").args(["volume", "rm", "-f", sandbox.home_volume()]).output().await;
        assert!(alive, "the next command started it again");
        assert_eq!(back.stdout.trim(), "kept", "stopped, not removed: its files stay");
    }
}
