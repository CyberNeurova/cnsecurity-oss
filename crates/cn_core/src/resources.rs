//! Lean system-resource sampler.
//!
//! Replaces the `SystemInfo` sampler removed in the blob gut — read-only, **no
//! telemetry**. Gates heavy operations (tool downloads/installs, and later
//! sandbox provisioning + agent concurrency) so a big install or VM spin-up
//! doesn't thrash the user's machine. Surface *why* something is throttled
//! rather than silently freezing.

// WIP: consumed by the tool install path + the Tools Center load indicator
// (and later the sandbox tiers). Remove once those wire it up.
#![allow(dead_code)]

use std::path::Path;

use sysinfo::{Disks, System};

/// A point-in-time snapshot of memory + CPU.
#[derive(Debug, Clone, Copy)]
pub struct ResourceSnapshot {
    pub total_mem_bytes: u64,
    pub available_mem_bytes: u64,
    /// Global CPU usage 0–100. Approximate (single sample) — fine for gating.
    pub cpu_usage_percent: f32,
    pub logical_cores: usize,
}

impl ResourceSnapshot {
    /// Sample memory + CPU now. Cheap; safe to call before a heavy op.
    pub fn sample() -> Self {
        let mut sys = System::new();
        sys.refresh_memory();
        sys.refresh_cpu_usage();
        ResourceSnapshot {
            total_mem_bytes: sys.total_memory(),
            available_mem_bytes: sys.available_memory(),
            cpu_usage_percent: sys.global_cpu_usage(),
            logical_cores: sys.cpus().len().max(1),
        }
    }

    /// Available RAM below ~15% of total → back off heavy work.
    pub fn memory_pressure(&self) -> bool {
        self.total_mem_bytes > 0
            && (self.available_mem_bytes as f64) < (self.total_mem_bytes as f64 * 0.15)
    }

    /// Global CPU usage above ~85%.
    pub fn cpu_saturated(&self) -> bool {
        self.cpu_usage_percent > 85.0
    }

    /// Suggested cap on concurrent heavy tasks (e.g. parallel agent tool execs
    /// or installs): half the cores, min 1, dropping to 1 under pressure.
    pub fn suggested_concurrency(&self) -> usize {
        if self.cpu_saturated() || self.memory_pressure() {
            return 1;
        }
        (self.logical_cores / 2).max(1)
    }
}

/// Free (available) bytes on the volume that contains `path`. `None` if it
/// can't be determined (no matching mount point).
pub fn free_disk_bytes(path: &Path) -> Option<u64> {
    let disks = Disks::new_with_refreshed_list();
    // Pick the mount point that is the longest prefix of `path` (handles
    // nested mounts; on Windows this is the drive root).
    let mut best: Option<(usize, u64)> = None;
    for d in disks.list() {
        let mp = d.mount_point();
        if path.starts_with(mp) {
            let len = mp.as_os_str().len();
            if best.is_none_or(|(blen, _)| len > blen) {
                best = Some((len, d.available_space()));
            }
        }
    }
    best.map(|(_, free)| free)
}

/// Is there room to download + extract an artifact of `artifact_bytes` into the
/// volume containing `dest`? Needs the download + the extracted copy + headroom
/// (~2.5×). If free space can't be determined, returns `true` (don't block —
/// let the filesystem surface the real error).
pub fn has_space_for(dest: &Path, artifact_bytes: u64) -> bool {
    match free_disk_bytes(dest) {
        Some(free) => (free as u128) >= (artifact_bytes as u128) * 5 / 2,
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_is_sane() {
        let s = ResourceSnapshot::sample();
        assert!(s.total_mem_bytes > 0, "total memory should be > 0");
        assert!(s.logical_cores >= 1);
        assert!(s.suggested_concurrency() >= 1);
        // cpu_usage is 0..=100*cores-ish; just ensure it's not NaN/negative.
        assert!(s.cpu_usage_percent >= 0.0);
    }

    #[test]
    fn space_gate_rejects_absurd_size() {
        // An exabyte won't fit anywhere → false (free space is determinable on
        // the test machine's temp volume).
        let huge = u64::MAX / 4;
        assert!(!has_space_for(&std::env::temp_dir(), huge));
        // A few bytes always fits.
        assert!(has_space_for(&std::env::temp_dir(), 16));
    }
}
