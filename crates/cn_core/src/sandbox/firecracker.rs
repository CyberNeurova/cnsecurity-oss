//! Firecracker microVM sandbox tier (Linux + KVM only).
//!
//! Each `FirecrackerVm` owns one Firecracker process and the vsock channel to
//! the in-VM guest agent. The `ShellExec`, `FileRead`, and `FileWrite` tools
//! check [`active_vm()`] and route through the VM when one is installed.
//!
//! # Usage
//!
//! ```rust,no_run
//! # #[cfg(target_os = "linux")]
//! # async fn example() -> anyhow::Result<()> {
//! use std::sync::Arc;
//! use crate::sandbox::firecracker::{FirecrackerConfig, FirecrackerVm, with_vm};
//!
//! let cfg = FirecrackerConfig {
//!     firecracker_bin: "/usr/bin/firecracker".into(),
//!     kernel: "/opt/cn-security/vmlinux.bin".into(),
//!     rootfs: "/opt/cn-security/rootfs.ext4".into(),
//!     vcpus: 2,
//!     mem_mib: 1024,
//!     network: None,
//! };
//! let vm = Arc::new(FirecrackerVm::spawn(cfg).await?);
//! let result = with_vm(vm, async {
//!     // Any ShellExec inside this scope runs inside the VM
//!     "work".to_string()
//! }).await;
//! # Ok(())
//! # }
//! ```
//!
//! # Firecracker vsock routing
//!
//! Firecracker exposes the guest's vsock as a Unix-domain socket on the host.
//! To reach guest port N the host connects to the UDS and sends `CONNECT N\n`.
//! Firecracker replies `OK N\n` and the stream is then end-to-end with our
//! guest agent. All subsequent traffic is newline-delimited JSON per
//! [`super::firecracker_protocol`].

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::Child;

use super::firecracker_protocol::{
    GuestRequest, GuestResponse, GUEST_AGENT_PORT, MAX_RESPONSE_BYTES,
};

// ── Task-local active VM ──────────────────────────────────────────────────────

tokio::task_local! {
    static ACTIVE_VM: Arc<FirecrackerVm>;
}

/// Run `fut` inside a scope where [`active_vm()`] returns `vm`.
/// The engine calls this around `run_headless_inner` when a Firecracker VM
/// is configured; every tool that runs inside the future can then see the VM.
pub async fn with_vm<F, T>(vm: Arc<FirecrackerVm>, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    ACTIVE_VM.scope(vm, fut).await
}

/// Returns the active Firecracker VM for this task, if one is installed.
pub fn active_vm() -> Option<Arc<FirecrackerVm>> {
    ACTIVE_VM.try_with(|vm| vm.clone()).ok()
}

// ── Config ────────────────────────────────────────────────────────────────────

/// Configuration for a single Firecracker microVM.
#[derive(Debug, Clone)]
pub struct FirecrackerConfig {
    /// Path to the `firecracker` binary (or `jailer`-wrapped).
    pub firecracker_bin: PathBuf,
    /// Linux kernel image (`vmlinux.bin` — raw binary, not bzImage).
    pub kernel: PathBuf,
    /// Root filesystem image (ext4, writable).
    pub rootfs: PathBuf,
    /// Number of vCPUs to give the VM.
    pub vcpus: u32,
    /// Memory in MiB.
    pub mem_mib: u32,
    /// Optional network: tap device name + guest IP/gateway.
    pub network: Option<NetworkConfig>,
}

#[derive(Debug, Clone)]
pub struct NetworkConfig {
    /// Host-side TAP device (pre-created, e.g. `tap0`).
    pub tap_dev: String,
    /// Guest IP in CIDR notation (e.g. `172.16.0.2/24`).
    pub guest_ip: String,
    /// Gateway IP (e.g. `172.16.0.1`).
    pub gateway: String,
}

impl Default for FirecrackerConfig {
    fn default() -> Self {
        Self {
            firecracker_bin: PathBuf::from("/usr/bin/firecracker"),
            kernel: PathBuf::from("/opt/cn-security/vmlinux.bin"),
            rootfs: PathBuf::from("/opt/cn-security/rootfs.ext4"),
            vcpus: 2,
            mem_mib: 512,
            network: None,
        }
    }
}

// ── VM handle ─────────────────────────────────────────────────────────────────

/// A running Firecracker microVM with an open vsock channel to the guest agent.
pub struct FirecrackerVm {
    id: String,
    _process: Child,
    vm_dir: PathBuf,
    vsock_uds_path: PathBuf,
}

impl std::fmt::Debug for FirecrackerVm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FirecrackerVm({})", self.id)
    }
}

impl Drop for FirecrackerVm {
    fn drop(&mut self) {
        // Child::kill is sync; best-effort cleanup.
        // The process will also be killed when _process is dropped via kill_on_drop.
        let _ = std::fs::remove_dir_all(&self.vm_dir);
    }
}

impl FirecrackerVm {
    /// Spawn a Firecracker microVM and wait until the guest agent is reachable.
    ///
    /// Takes up to `boot_timeout` (default 5 s) for the VM to boot and the
    /// guest agent to start accepting vsock connections.
    pub async fn spawn(cfg: FirecrackerConfig) -> Result<Self, FirecrackerError> {
        let id = uuid_short();
        let vm_dir = std::env::temp_dir().join(format!("cn-fc-{id}"));
        std::fs::create_dir_all(&vm_dir)
            .map_err(|e| FirecrackerError::Setup(format!("mkdir {}: {e}", vm_dir.display())))?;

        let vsock_uds_path = vm_dir.join("vsock.sock");
        let api_sock_path = vm_dir.join("api.sock");
        let config_path = vm_dir.join("config.json");

        // Build the JSON config for `--config-file` mode.
        let fc_config = build_config_json(&cfg, &vsock_uds_path)?;
        std::fs::write(&config_path, &fc_config)
            .map_err(|e| FirecrackerError::Setup(format!("write config: {e}")))?;

        // Launch Firecracker. We use --config-file (one-shot: reads config, boots, done).
        let mut child = tokio::process::Command::new(&cfg.firecracker_bin)
            .arg("--api-sock")
            .arg(&api_sock_path)
            .arg("--config-file")
            .arg(&config_path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                FirecrackerError::Spawn(format!(
                    "spawn {}: {e} — is firecracker installed?",
                    cfg.firecracker_bin.display()
                ))
            })?;

        let vm = Self {
            id,
            _process: child,
            vm_dir,
            vsock_uds_path: vsock_uds_path.clone(),
        };

        // Wait for the guest agent to be reachable (VM boot + agent start ~125–500 ms).
        vm.wait_until_ready(Duration::from_secs(10)).await?;
        Ok(vm)
    }

    /// Wait until the vsock channel is open and the guest agent responds to Ping.
    async fn wait_until_ready(&self, timeout: Duration) -> Result<(), FirecrackerError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut delay = Duration::from_millis(50);
        loop {
            match self.ping().await {
                Ok(()) => return Ok(()),
                Err(_) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(FirecrackerError::Boot(
                            "guest agent did not become reachable within timeout".into(),
                        ));
                    }
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_millis(500));
                }
            }
        }
    }

    /// Verify the guest agent is alive.
    pub async fn ping(&self) -> Result<(), FirecrackerError> {
        let id = uuid_short();
        let req = GuestRequest::Ping { id: id.clone() };
        let resp = self.send_request(req).await?;
        if resp.ok && resp.id == id {
            Ok(())
        } else {
            Err(FirecrackerError::Protocol("ping failed".into()))
        }
    }

    /// Run a shell command inside the VM and return the output.
    pub async fn run_shell(
        &self,
        cmd: &str,
        cwd: &str,
        timeout_ms: u64,
    ) -> Result<VsockShellResult, FirecrackerError> {
        let id = uuid_short();
        let req = GuestRequest::Shell {
            id: id.clone(),
            cmd: cmd.to_string(),
            cwd: cwd.to_string(),
            timeout_ms,
        };
        let resp = self.send_request(req).await?;
        if resp.id != id {
            return Err(FirecrackerError::Protocol("response id mismatch".into()));
        }
        Ok(VsockShellResult {
            ok: resp.ok,
            stdout: resp.stdout.unwrap_or_default(),
            stderr: resp.stderr.unwrap_or_default(),
            exit_code: resp.exit_code,
            timed_out: resp.timed_out,
            error: resp.error,
        })
    }

    /// Read a file from inside the VM. Returns raw bytes (base64-decoded).
    pub async fn read_file(&self, path: &str) -> Result<Vec<u8>, FirecrackerError> {
        let id = uuid_short();
        let req = GuestRequest::Read { id: id.clone(), path: path.to_string() };
        let resp = self.send_request(req).await?;
        if !resp.ok {
            return Err(FirecrackerError::Guest(resp.error.unwrap_or_else(|| "read failed".into())));
        }
        let b64 = resp.data.unwrap_or_default();
        base64_decode(&b64).map_err(|e| FirecrackerError::Protocol(format!("base64 decode: {e}")))
    }

    /// Write raw bytes to a file inside the VM (base64-encoded over the wire).
    pub async fn write_file(&self, path: &str, data: &[u8]) -> Result<(), FirecrackerError> {
        let id = uuid_short();
        let req = GuestRequest::Write {
            id: id.clone(),
            path: path.to_string(),
            data: base64_encode(data),
        };
        let resp = self.send_request(req).await?;
        if !resp.ok {
            return Err(FirecrackerError::Guest(resp.error.unwrap_or_else(|| "write failed".into())));
        }
        Ok(())
    }

    // ── vsock channel ─────────────────────────────────────────────────────────

    /// Open a vsock connection to the guest agent, send one request, return the
    /// response, and close the connection.
    ///
    /// Firecracker's vsock UDS proxy protocol:
    ///   host → `CONNECT <port>\n`
    ///   host ← `OK <port>\n`
    ///   then: bidirectional raw stream to guest port <port>.
    async fn send_request(&self, req: GuestRequest) -> Result<GuestResponse, FirecrackerError> {
        let stream = UnixStream::connect(&self.vsock_uds_path).await.map_err(|e| {
            FirecrackerError::Channel(format!(
                "connect to vsock UDS {}: {e}",
                self.vsock_uds_path.display()
            ))
        })?;

        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);

        // Firecracker vsock handshake.
        let handshake = format!("CONNECT {GUEST_AGENT_PORT}\n");
        writer.write_all(handshake.as_bytes()).await.map_err(|e| {
            FirecrackerError::Channel(format!("vsock handshake write: {e}"))
        })?;

        let mut ack = String::new();
        reader.read_line(&mut ack).await.map_err(|e| {
            FirecrackerError::Channel(format!("vsock handshake read: {e}"))
        })?;
        if !ack.trim_end().starts_with("OK") {
            return Err(FirecrackerError::Channel(format!(
                "vsock handshake expected OK, got: {ack:?}"
            )));
        }

        // Send the JSON request (newline-delimited).
        let mut line = serde_json::to_string(&req)
            .map_err(|e| FirecrackerError::Protocol(format!("serialize request: {e}")))?;
        line.push('\n');
        writer.write_all(line.as_bytes()).await.map_err(|e| {
            FirecrackerError::Channel(format!("send request: {e}"))
        })?;

        // Read the response line (bounded).
        let mut resp_line = String::new();
        let n = reader.read_line(&mut resp_line).await.map_err(|e| {
            FirecrackerError::Channel(format!("read response: {e}"))
        })?;
        if n == 0 {
            return Err(FirecrackerError::Channel("guest closed the channel".into()));
        }
        if resp_line.len() > MAX_RESPONSE_BYTES {
            return Err(FirecrackerError::Protocol("response too large".into()));
        }

        serde_json::from_str(resp_line.trim_end())
            .map_err(|e| FirecrackerError::Protocol(format!("deserialize response: {e} body={resp_line:?}")))
    }
}

// ── Result type ───────────────────────────────────────────────────────────────

#[derive(Debug)]
pub struct VsockShellResult {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub error: Option<String>,
}

// ── Errors ────────────────────────────────────────────────────────────────────

#[derive(Debug)]
pub enum FirecrackerError {
    /// Binary not found or could not be spawned.
    Spawn(String),
    /// VM dir / config file / TAP setup failed.
    Setup(String),
    /// VM failed to boot before timeout.
    Boot(String),
    /// vsock channel error (connect/read/write).
    Channel(String),
    /// Protocol-level error (serialization, id mismatch, …).
    Protocol(String),
    /// Guest returned ok:false.
    Guest(String),
}

impl std::fmt::Display for FirecrackerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FirecrackerError::Spawn(e) => write!(f, "firecracker spawn: {e}"),
            FirecrackerError::Setup(e) => write!(f, "firecracker setup: {e}"),
            FirecrackerError::Boot(e) => write!(f, "firecracker boot: {e}"),
            FirecrackerError::Channel(e) => write!(f, "vsock channel: {e}"),
            FirecrackerError::Protocol(e) => write!(f, "vsock protocol: {e}"),
            FirecrackerError::Guest(e) => write!(f, "guest error: {e}"),
        }
    }
}

impl std::error::Error for FirecrackerError {}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn uuid_short() -> String {
    // 16 random hex chars — unique enough for temp dirs.
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    // Mix in thread ID + nanos for local uniqueness.
    let tid = std::thread::current().id();
    let mut h = DefaultHasher::new();
    nanos.hash(&mut h);
    format!("{:?}", tid).hash(&mut h);
    // Add a random component via /dev/urandom if available.
    let r: u64 = {
        let mut buf = [0u8; 8];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            use std::io::Read;
            let _ = f.read_exact(&mut buf);
        }
        u64::from_ne_bytes(buf)
    };
    r.hash(&mut h);
    format!("{:016x}", h.finish())
}

fn base64_encode(data: &[u8]) -> String {
    use std::fmt::Write;
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((data.len() + 2) / 3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    let val = |c: char| -> Result<u8, String> {
        match c {
            'A'..='Z' => Ok(c as u8 - b'A'),
            'a'..='z' => Ok(c as u8 - b'a' + 26),
            '0'..='9' => Ok(c as u8 - b'0' + 52),
            '+' => Ok(62),
            '/' => Ok(63),
            '=' => Ok(0),
            _ => Err(format!("invalid base64 char {c:?}")),
        }
    };
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let chars: Vec<char> = s.chars().collect();
    for chunk in chars.chunks(4) {
        if chunk.len() < 4 { break; }
        let (a, b, c, d) = (val(chunk[0])?, val(chunk[1])?, val(chunk[2])?, val(chunk[3])?);
        out.push((a << 2) | (b >> 4));
        if chunk[2] != '=' { out.push((b << 4) | (c >> 2)); }
        if chunk[3] != '=' { out.push((c << 6) | d); }
    }
    Ok(out)
}

/// Serialize the Firecracker `--config-file` JSON.
fn build_config_json(
    cfg: &FirecrackerConfig,
    vsock_uds: &std::path::Path,
) -> Result<String, FirecrackerError> {
    let kernel_path = cfg.kernel.to_string_lossy();
    let rootfs_path = cfg.rootfs.to_string_lossy();
    let uds_path = vsock_uds.to_string_lossy();

    let mut doc = json!({
        "boot-source": {
            "kernel_image_path": kernel_path.as_ref(),
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
        },
        "drives": [{
            "drive_id": "rootfs",
            "path_on_host": rootfs_path.as_ref(),
            "is_root_device": true,
            "is_read_only": false
        }],
        "machine-config": {
            "vcpu_count": cfg.vcpus,
            "mem_size_mib": cfg.mem_mib
        },
        "vsock": {
            "guest_cid": super::firecracker_protocol::GUEST_CID,
            "uds_path": uds_path.as_ref()
        }
    });

    if let Some(net) = &cfg.network {
        doc["network-interfaces"] = json!([{
            "iface_id": "eth0",
            "guest_mac": "AA:FC:00:00:00:01",
            "host_dev_name": net.tap_dev
        }]);
    }

    serde_json::to_string_pretty(&doc)
        .map_err(|e| FirecrackerError::Setup(format!("serialize config: {e}")))
}

// ── Tool-layer helpers ────────────────────────────────────────────────────────

/// Convert a Firecracker shell result into a `ToolResult` for `ShellExec`.
pub fn fc_shell_to_tool_result(name: &str, r: VsockShellResult) -> crate::tools::ToolResult {
    crate::tools::ToolResult {
        name: name.to_string(),
        ok: r.ok,
        data: serde_json::json!({
            "stdout": r.stdout,
            "stderr": r.stderr,
            "exit_code": r.exit_code,
            "timed_out": r.timed_out,
            "sandbox": "firecracker",
            "error": r.error,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip() {
        let data = b"Hello, Firecracker! \x00\xff\xfe";
        let enc = base64_encode(data);
        let dec = base64_decode(&enc).unwrap();
        assert_eq!(dec, data);
    }

    #[test]
    fn uuid_short_is_16_hex() {
        let id = uuid_short();
        assert_eq!(id.len(), 16);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()), "not hex: {id}");
    }

    #[test]
    fn config_json_contains_vsock() {
        let cfg = FirecrackerConfig::default();
        let uds = std::path::Path::new("/tmp/test/vsock.sock");
        let json = build_config_json(&cfg, uds).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        // The VM config names the vsock device only (its CID and host socket);
        // the guest agent's port is sent when connecting (`CONNECT <port>`).
        assert!(v["vsock"]["guest_cid"].as_u64().is_some(), "no vsock CID in config: {json}");
        assert_eq!(v["vsock"]["uds_path"], "/tmp/test/vsock.sock");
        assert_eq!(GUEST_AGENT_PORT, 52525, "the port the guest agent listens on");
    }

    #[test]
    fn config_json_has_all_sections() {
        let cfg = FirecrackerConfig::default();
        let uds = std::path::Path::new("/tmp/test/vsock.sock");
        let json_val: serde_json::Value = serde_json::from_str(&build_config_json(&cfg, uds).unwrap()).unwrap();
        assert!(json_val.get("boot-source").is_some());
        assert!(json_val.get("drives").is_some());
        assert!(json_val.get("machine-config").is_some());
        assert!(json_val.get("vsock").is_some());
    }
}
