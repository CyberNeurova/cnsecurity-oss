//! Sandbox capability detection.
//!
//! At startup (or on demand) we report which isolation tiers this machine can
//! actually provide, so the UI can show the user their protection level and the
//! `SandboxRunner` never silently runs at a weaker tier than expected.
//!
//! - **Tier 0 (AppContainer)** — available on any Windows 10/11, any edition.
//! - **Tier 1 (Windows Sandbox)** — Pro/Enterprise/Education + the
//!   "Containers-DisposableClientVM" feature (`WindowsSandbox.exe` present).
//! - **Tier 2 (Hyper-V detonation)** — Hyper-V role installed (`vmms.exe`).
//!
//! Tier 1/2 *backends* aren't built yet (P3/P4); detection still reports them so
//! the user sees what's possible and we can light them up without re-detecting.

use super::SandboxTier;

/// What this machine can provide.
#[derive(Debug, Clone)]
pub struct SandboxCapabilities {
    /// `"windows"`, `"linux"`, or `"other"`.
    pub os: &'static str,
    /// Windows EditionID (e.g. `"Professional"`, `"Core"` = Home), or `""`.
    pub edition: String,
    /// Tier 0 AppContainer — available on Windows.
    pub tier0_appcontainer: bool,
    /// Tier 1 Windows Sandbox available (backend is P3).
    pub tier1_windows_sandbox: bool,
    /// Tier 2 Hyper-V available (backend is P4).
    pub tier2_hyperv: bool,
    /// WSL2 present (a possible Tier-1 degrade target on Home).
    pub wsl2: bool,
    /// Tier 3 Firecracker — `/dev/kvm` exists and `firecracker` binary is on PATH.
    pub tier3_firecracker: bool,
}

impl SandboxCapabilities {
    /// The strongest tier we can actually RUN today.
    pub fn strongest_runnable(&self) -> SandboxTier {
        if self.tier3_firecracker {
            return SandboxTier::Firecracker;
        }
        if self.tier0_appcontainer {
            return SandboxTier::AppContainer;
        }
        SandboxTier::Off
    }

    /// One-line human summary for logs / status.
    pub fn summary(&self) -> String {
        let mut avail = vec![];
        if self.tier0_appcontainer { avail.push("Tier 0 (AppContainer)"); }
        if self.tier1_windows_sandbox { avail.push("Tier 1 (Windows Sandbox)"); }
        if self.tier2_hyperv { avail.push("Tier 2 (Hyper-V)"); }
        if self.tier3_firecracker { avail.push("Tier 3 (Firecracker)"); }
        if avail.is_empty() {
            format!("{} — no sandbox tiers available", self.os)
        } else if self.edition.is_empty() {
            format!("{} — {}", self.os, avail.join(", "))
        } else {
            format!("{} {} — {}", self.os, self.edition, avail.join(", "))
        }
    }
}

/// Detect what this machine supports. Cheap (file-existence checks + one
/// registry read); safe to call at startup and on settings render.
pub fn detect() -> SandboxCapabilities {
    #[cfg(windows)]
    {
        detect_windows()
    }
    #[cfg(target_os = "linux")]
    {
        detect_linux()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        SandboxCapabilities {
            os: "other",
            edition: String::new(),
            tier0_appcontainer: false,
            tier1_windows_sandbox: false,
            tier2_hyperv: false,
            wsl2: false,
            tier3_firecracker: false,
        }
    }
}

#[cfg(target_os = "linux")]
fn detect_linux() -> SandboxCapabilities {
    let kvm = std::path::Path::new("/dev/kvm").exists();
    let fc_bin = super::super::tools::toolbox::which("firecracker").is_some();
    SandboxCapabilities {
        os: "linux",
        edition: String::new(),
        tier0_appcontainer: false,
        tier1_windows_sandbox: false,
        tier2_hyperv: false,
        wsl2: false,
        tier3_firecracker: kvm && fc_bin,
    }
}

#[cfg(windows)]
fn detect_windows() -> SandboxCapabilities {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let sys32 = std::path::Path::new(&sys_root).join("System32");
    let has = |name: &str| sys32.join(name).exists();

    SandboxCapabilities {
        os: "windows",
        edition: windows_edition(),
        // AppContainer is a kernel feature present on all supported Windows.
        tier0_appcontainer: true,
        tier1_windows_sandbox: has("WindowsSandbox.exe"),
        tier2_hyperv: has("vmms.exe"),
        wsl2: has("wsl.exe"),
        // Firecracker requires Linux + KVM — never available on Windows.
        tier3_firecracker: false,
    }
}

#[cfg(windows)]
fn windows_edition() -> String {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    hklm.open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .and_then(|k| k.get_value::<String, _>("EditionID"))
        .unwrap_or_else(|_| "Unknown".to_string())
}
