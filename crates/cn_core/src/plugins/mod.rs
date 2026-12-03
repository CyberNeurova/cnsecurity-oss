//! CyberNeurova plugin / tools center — the trust core.
//!
//! Users install external tools the agent needs (scrcpy, adb/platform-tools,
//! nmap, apktool, …) on demand from a curated, **signed** catalog instead of
//! us shipping them in the binary. The security property we enforce here is
//! **"only plugins that provably come from us install"**:
//!
//! 1. The catalog (`catalog.json`) carries a detached Ed25519 signature; we
//!    verify it against the embedded [`verify::PLUGINS_PUBKEY`] before trusting
//!    any entry.
//! 2. Each downloaded artifact's `sha256` must match the catalog AND its
//!    Ed25519 signature (over that sha256) must validate against our key.
//! 3. Installed artifacts are re-verified on every load — a binary tampered
//!    with on disk never runs.

// WIP (P1): this is the foundation (catalog + signature verify + on-disk
// store). Its items are consumed as the remaining pieces land — the
// `ToolRegistry`, the download/install path, and the Tools Center + Verify
// UI pages. Remove this allow once those wire it up.
#![allow(dead_code, unused_imports)]

pub mod catalog;
pub mod install;
pub mod registry;
pub mod store;
pub mod verify;

pub use catalog::{
    current_os_key, current_platform_key, Catalog, PkgHint, PlatformArtifact, ToolEntry,
};
pub use install::{
    bin_on_path, fetch_catalog, install_tool, pkg_install_for, probe_present, run_pkg_install,
    run_pkg_install_raw, uninstall_tool, InstallError, PkgInstall,
};
pub use registry::ToolRegistry;
pub use store::{tools_dir, InstalledTool, LockFile};
pub use verify::{
    sha256_file, sha256_hex, verify_artifact, verify_catalog, VerifyError, PLUGINS_PUBKEY,
};
