//! Live system hardware snapshot (CPU / memory / disk / GPU) for the **System**
//! settings tab. Pure data-gathering via `sysinfo` — no UI, no host coupling.
//!
//! Discipline (borrowed from a well-built local-inference app): **never fabricate
//! a metric we can't actually read.** VRAM in particular is not reliably available
//! cross-platform without the inference backend's own device query, so we report
//! the GPU *name* (cheap + reliable) and leave VRAM `None` — the UI renders that
//! as `--` rather than a made-up 0. Proper VRAM sizing lands with local models
//! (the llama.cpp device view is the authoritative source).

use serde::Serialize;

/// A full hardware snapshot. All byte fields are raw bytes; percentages are 0–100.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemSnapshot {
    pub cpu: CpuInfo,
    pub memory: MemInfo,
    pub disk: DiskInfo,
    pub gpus: Vec<GpuInfo>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CpuInfo {
    /// Overall CPU utilisation, 0–100.
    pub usage_pct: f32,
    /// Logical cores (threads).
    pub logical_cores: usize,
    /// Physical cores, when the platform reports them.
    pub physical_cores: Option<usize>,
    /// CPU brand string (e.g. "AMD Ryzen 9 7950X").
    pub brand: String,
    /// Reported frequency in MHz (0 when unknown).
    pub freq_mhz: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemInfo {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub usage_pct: f32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskInfo {
    /// Mount point of the disk the user's home directory lives on.
    pub mount: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub usage_pct: f32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GpuInfo {
    pub name: String,
    /// `None` when we can't read it honestly (see the module note).
    pub vram_total_bytes: Option<u64>,
    pub vram_used_bytes: Option<u64>,
    /// Inference backend the GPU is used through, when known (filled once local
    /// models land — llama.cpp reports whether it's CUDA / ROCm / Vulkan / Metal).
    pub backend: Option<String>,
}

fn pct(used: u64, total: u64) -> f32 {
    if total == 0 {
        0.0
    } else {
        ((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32
    }
}

/// Gather a fresh snapshot. Blocking (~200 ms — CPU usage needs two samples a
/// short interval apart), so call it from a blocking task.
pub fn snapshot() -> SystemSnapshot {
    use sysinfo::System;

    // CPU usage needs a delta between two refreshes; the recommended minimum
    // interval keeps the first sample from reading a bogus 0/100.
    let mut sys = System::new();
    sys.refresh_cpu_usage();
    std::thread::sleep(std::time::Duration::from_millis(200));
    sys.refresh_cpu_usage();
    sys.refresh_memory();

    let cpus = sys.cpus();
    let cpu = CpuInfo {
        usage_pct: sys.global_cpu_usage().clamp(0.0, 100.0),
        logical_cores: cpus.len(),
        physical_cores: System::physical_core_count(),
        brand: cpus.first().map(|c| c.brand().trim().to_string()).unwrap_or_default(),
        freq_mhz: cpus.first().map(|c| c.frequency()).unwrap_or(0),
    };

    let total_mem = sys.total_memory();
    let used_mem = sys.used_memory();
    let memory = MemInfo {
        total_bytes: total_mem,
        used_bytes: used_mem,
        available_bytes: sys.available_memory(),
        usage_pct: pct(used_mem, total_mem),
    };

    let disk = home_disk();
    let gpus = gpu_info();

    SystemSnapshot { cpu, memory, disk, gpus }
}

/// This machine's host name (the session rail's "Environment" device row). Cheap
/// and non-blocking — an OS query, no refresh. `None` when the platform won't say.
pub fn host_name() -> Option<String> {
    sysinfo::System::host_name()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
}

/// The disk the user's home directory lives on (that's the one that matters for
/// model storage), by longest matching mount point; falls back to the largest.
fn home_disk() -> DiskInfo {
    let disks = sysinfo::Disks::new_with_refreshed_list();
    let home = dirs::home_dir().unwrap_or_default();
    let chosen = disks
        .iter()
        .filter(|d| home.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len())
        .or_else(|| disks.iter().max_by_key(|d| d.total_space()));

    match chosen {
        Some(d) => {
            let total = d.total_space();
            let free = d.available_space();
            DiskInfo {
                mount: d.mount_point().to_string_lossy().to_string(),
                total_bytes: total,
                free_bytes: free,
                usage_pct: pct(total.saturating_sub(free), total),
            }
        }
        None => DiskInfo {
            mount: String::new(),
            total_bytes: 0,
            free_bytes: 0,
            usage_pct: 0.0,
        },
    }
}

/// GPU list — cached, since the hardware doesn't change within a session and the
/// query spawns a subprocess. `snapshot()` clones the cached value.
fn gpu_info() -> Vec<GpuInfo> {
    static CACHE: std::sync::OnceLock<Vec<GpuInfo>> = std::sync::OnceLock::new();
    CACHE.get_or_init(query_gpu_names).clone()
}

/// Best-effort GPU *names*. VRAM stays `None` (see the module note). Windows
/// reads them from the video-controller CIM class; other platforms return empty
/// for now (proper detection arrives with the local-inference backend).
#[cfg(windows)]
fn query_gpu_names() -> Vec<GpuInfo> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name }",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .map(|name| GpuInfo {
                name: name.to_string(),
                vram_total_bytes: None,
                vram_used_bytes: None,
                backend: None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(not(windows))]
fn query_gpu_names() -> Vec<GpuInfo> {
    Vec::new()
}

/// Can the user see a tray icon? Windows and macOS always have one. On Linux a
/// tray icon is a StatusNotifierItem, shown only when a host owns
/// `org.kde.StatusNotifierWatcher` on the session bus (KDE, XFCE, Cinnamon,
/// GNOME with the AppIndicator extension). Stock GNOME has none, and an app
/// that "hides to the tray" there is a process nobody can reach or quit (the
/// reported "it doesn't exit"). Asked once via `gdbus`; if that can't be run,
/// assume a tray (the old behaviour).
pub fn tray_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        static CACHED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *CACHED.get_or_init(|| {
            let out = std::process::Command::new("gdbus")
                .args([
                    "call", "--session", "--dest", "org.freedesktop.DBus", "--object-path", "/org/freedesktop/DBus",
                    "--method", "org.freedesktop.DBus.NameHasOwner", "org.kde.StatusNotifierWatcher",
                ])
                .output();
            match out {
                Ok(o) if o.status.success() => parse_name_has_owner(&String::from_utf8_lossy(&o.stdout)).unwrap_or(true),
                _ => true,
            }
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// `gdbus call` prints a GVariant tuple: `(true,)` or `(false,)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_name_has_owner(out: &str) -> Option<bool> {
    match out.trim() {
        "(true,)" => Some(true),
        "(false,)" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_has_owner_output_is_read() {
        assert_eq!(parse_name_has_owner("(true,)\n"), Some(true));
        assert_eq!(parse_name_has_owner("(false,)"), Some(false));
        assert_eq!(parse_name_has_owner("Error: no bus"), None);
        // Runs for real on Linux (gdbus present or not, it must not panic).
        let _ = tray_available();
    }

    #[test]
    fn snapshot_reports_sane_values() {
        let s = snapshot();
        // A real machine always has >=1 logical core and some memory.
        assert!(s.cpu.logical_cores >= 1);
        assert!(s.memory.total_bytes > 0);
        assert!((0.0..=100.0).contains(&s.cpu.usage_pct));
        assert!((0.0..=100.0).contains(&s.memory.usage_pct));
        assert!((0.0..=100.0).contains(&s.disk.usage_pct));
    }

    #[test]
    fn pct_is_bounded() {
        assert_eq!(pct(0, 0), 0.0);
        assert_eq!(pct(50, 100), 50.0);
        assert_eq!(pct(200, 100), 100.0); // clamped
    }
}

#[cfg(windows)]
pub fn keep_socket_private(s: &impl std::os::windows::io::AsRawSocket) {
    use windows::Win32::Foundation::{SetHandleInformation, HANDLE, HANDLE_FLAGS, HANDLE_FLAG_INHERIT};
    // SAFETY: the socket handle is valid for the borrow; clearing the inherit flag
    // changes nothing else about it.
    unsafe {
        let _ = SetHandleInformation(HANDLE(s.as_raw_socket() as *mut core::ffi::c_void), HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0));
    }
}

/// See the Windows version: sockets are close-on-exec here already.
#[cfg(not(windows))]
pub fn keep_socket_private<T>(_s: &T) {}
