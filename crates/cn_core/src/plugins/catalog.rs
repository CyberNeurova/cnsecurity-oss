//! Plugin catalog wire types.
//!
//! The catalog is a JSON document hosted by the server at
//! `https://cyberneurova.ai/tools/catalog.json`, accompanied by a detached
//! Ed25519 signature (`catalog.json.sig`). Parse with [`Catalog::parse`] only
//! AFTER verifying the signature (see [`super::verify::verify_catalog`]).

use std::collections::HashMap;

use serde::Deserialize;

/// Top-level catalog document. Extra/unknown fields are ignored for
/// forward-compat, mirroring the update-manifest convention.
#[derive(Debug, Clone, Deserialize)]
pub struct Catalog {
    /// Wire-format version. Bumped if the shape changes incompatibly.
    #[serde(default)]
    pub schema: u32,
    /// Available tools, in display order.
    #[serde(default)]
    pub tools: Vec<ToolEntry>,
}

impl Catalog {
    /// Parse catalog bytes. The caller MUST have already verified the catalog's
    /// detached signature against [`super::verify::PLUGINS_PUBKEY`] — parsing an
    /// unverified catalog is a trust violation.
    pub fn parse(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }

    /// Look up a tool by its stable `id`.
    pub fn tool(&self, id: &str) -> Option<&ToolEntry> {
        self.tools.iter().find(|t| t.id == id)
    }
}

/// One installable tool, with per-platform artifacts.
#[derive(Debug, Clone, Deserialize)]
pub struct ToolEntry {
    /// Stable identifier, e.g. `"scrcpy"`. Used as the install dir + registry key.
    pub id: String,
    /// Human-facing name.
    pub name: String,
    /// Grouping for the Tools Center UI, e.g. `"mobile"`, `"network"`,
    /// `"reversing"`, `"build"`. Drives the Directory grid's filter/sections.
    #[serde(default)]
    pub category: String,
    /// One-line card subtitle (server's `tagline`). Shorter than
    /// `description`; this is what shows under the name on the grid card.
    #[serde(default)]
    pub tagline: String,
    /// Longer description shown in the detail view.
    #[serde(default)]
    pub description: String,
    /// Card icon — an emoji (v1) or an http(s) URL to an SVG/PNG. The client
    /// reads it as an opaque string; emoji render inline, URLs would need an
    /// image fetch (not wired yet — emoji is the v1 path).
    #[serde(default)]
    pub icon: String,
    /// Upstream project homepage (shown in the detail view).
    #[serde(default)]
    pub homepage: String,
    /// SPDX-ish license string, e.g. `"Apache-2.0"`, `"LGPL-3.0"`.
    #[serde(default)]
    pub license: String,
    /// Prominence rank (1 = most prominent). Used for the "popular" sort.
    /// `0`/absent sorts last.
    #[serde(default)]
    pub popularity: u32,
    /// Optional chip on the card: `"new"`, `"trending"`. Empty = no badge.
    #[serde(default)]
    pub badge: String,
    /// Catalog version of the tool, e.g. `"2.4"`.
    pub version: String,
    /// Per-platform download artifacts, keyed by [`current_platform_key`]
    /// values (`"windows-x64"`, `"linux-x64"`, `"macos-arm64"`, …).
    #[serde(default)]
    pub platforms: HashMap<String, PlatformArtifact>,
}

impl ToolEntry {
    /// The `platforms` entry for the current build, checking the arch-suffixed
    /// key (`windows-x64`, used for hosted artifacts) first, then the OS-only
    /// key (`windows`, used for package-manager hints).
    pub fn platform_entry(&self) -> Option<&PlatformArtifact> {
        self.platforms
            .get(current_platform_key())
            .or_else(|| self.platforms.get(current_os_key()))
    }
    /// The hosted, signed artifact for the current platform — only when one is
    /// actually present (a pkg-hint-only entry returns None here).
    pub fn artifact_for_current_platform(&self) -> Option<&PlatformArtifact> {
        self.platform_entry().filter(|p| p.has_artifact())
    }
    /// The package-manager install hint for the current platform, if the
    /// catalog provides one (winget / brew / apt / pip / …).
    pub fn pkg_for_current_platform(&self) -> Option<&PkgHint> {
        self.platform_entry().and_then(|p| p.pkg.as_ref())
    }
}

/// A per-platform install entry: EITHER a hosted signed artifact (`url` +
/// `sha256` [+ `sig`]) OR a package-manager hint (`pkg`), or both. All artifact
/// fields default so a pkg-only entry (`{"pkg": {...}}`) parses cleanly.
#[derive(Debug, Clone, Deserialize)]
pub struct PlatformArtifact {
    /// HTTPS download URL (immutable, versioned). Empty when this is a pkg-only
    /// entry.
    #[serde(default)]
    pub url: String,
    /// Lowercase hex sha256 of the downloaded bytes. Empty for pkg-only.
    #[serde(default)]
    pub sha256: String,
    /// Base64 Ed25519 signature over the ASCII bytes of `sha256` (lowercase
    /// hex), produced with our private key. `None` only during bring-up before
    /// the catalog is signed; once present, verification is required and
    /// fail-closed.
    #[serde(default)]
    pub sig: Option<String>,
    /// Archive format the client unpacks: `"zip"` (default), `"tar.gz"`
    /// (also `"tgz"`/`"targz"`), or `"exe"` (single binary, copied in under
    /// `entrypoint`). Windows tools are typically `zip`; macOS/Linux `tar.gz`.
    #[serde(default)]
    pub archive: Option<String>,
    /// Binaries to expose to the agent's tool registry once extracted, relative
    /// to the extracted root (e.g. `["scrcpy.exe", "adb.exe"]`).
    #[serde(default)]
    pub bin: Vec<String>,
    /// The primary executable to run, relative to the extracted root.
    #[serde(default)]
    pub entrypoint: Option<String>,
    /// Package-manager install hint — an alternative to a hosted artifact for
    /// big, well-known tools we don't re-host (winget/brew/apt/pip/…).
    #[serde(default)]
    pub pkg: Option<PkgHint>,
}

impl PlatformArtifact {
    /// True when this entry carries a real hosted artifact (vs pkg-hint-only).
    pub fn has_artifact(&self) -> bool {
        !self.url.trim().is_empty() && !self.sha256.trim().is_empty()
    }
}

/// A package-manager install recipe from the catalog: which manager + the
/// package id for it. The desktop runs `<manager> install <id>` (manager-
/// specific flags applied in `install::run_pkg_install_raw`).
#[derive(Debug, Clone, Deserialize)]
pub struct PkgHint {
    /// One of: winget | brew | apt | yum | dnf | pacman | pip | pipx | npm | scoop | choco.
    pub manager: String,
    /// Package id for that manager, e.g. `Insecure.Nmap`, `nmap`, `frida-tools`.
    pub id: String,
}

/// Platform key for the current build: `"<os>-<arch>"`, e.g. `"windows-x64"`.
/// Matches the keys the catalog uses under `platforms`.
pub fn current_platform_key() -> &'static str {
    let os = if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };
    let arch = if cfg!(target_arch = "x86_64") {
        "x64"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86"
    };
    match (os, arch) {
        ("windows", "x64") => "windows-x64",
        ("windows", "arm64") => "windows-arm64",
        ("macos", "x64") => "macos-x64",
        ("macos", "arm64") => "macos-arm64",
        ("linux", "x64") => "linux-x64",
        ("linux", "arm64") => "linux-arm64",
        _ => "unknown",
    }
}

/// OS-only platform key for the current build (`"windows"` / `"macos"` /
/// `"linux"`) — the convention the catalog uses for arch-agnostic
/// package-manager hints.
pub fn current_os_key() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_catalog() {
        let json = br#"{
          "schema": 1,
          "tools": [{
            "id": "scrcpy", "name": "scrcpy", "category": "mobile",
            "description": "Live Android screen mirror.",
            "version": "2.4",
            "platforms": {
              "windows-x64": {
                "url": "https://example.com/scrcpy.zip",
                "sha256": "abc123",
                "sig": "QQ==",
                "archive": "zip",
                "bin": ["scrcpy.exe", "adb.exe"],
                "entrypoint": "scrcpy.exe"
              }
            }
          }],
          "unknown_future_field": 42
        }"#;
        let cat = Catalog::parse(json).unwrap();
        assert_eq!(cat.schema, 1);
        let tool = cat.tool("scrcpy").unwrap();
        assert_eq!(tool.version, "2.4");
        let art = tool.platforms.get("windows-x64").unwrap();
        assert_eq!(art.sha256, "abc123");
        assert_eq!(art.bin, vec!["scrcpy.exe", "adb.exe"]);
        assert_eq!(art.entrypoint.as_deref(), Some("scrcpy.exe"));
    }

    #[test]
    fn platform_key_is_os_arch() {
        let key = current_platform_key();
        assert!(key.contains('-'), "expected <os>-<arch>, got {key}");
    }

    #[test]
    fn parses_pkg_only_platforms() {
        let json = br#"{
          "schema": 1,
          "tools": [{
            "id": "nmap", "name": "Nmap", "category": "network", "version": "7.95",
            "platforms": {
              "linux":   { "pkg": { "id": "nmap", "manager": "apt" } },
              "macos":   { "pkg": { "id": "nmap", "manager": "brew" } },
              "windows": { "pkg": { "id": "Insecure.Nmap", "manager": "winget" } }
            }
          }]
        }"#;
        let cat = Catalog::parse(json).unwrap();
        let tool = cat.tool("nmap").unwrap();
        // pkg-only → no real artifact for any platform.
        let win = tool.platforms.get("windows").unwrap();
        assert!(!win.has_artifact());
        let pkg = win.pkg.as_ref().unwrap();
        assert_eq!(pkg.manager, "winget");
        assert_eq!(pkg.id, "Insecure.Nmap");
    }
}
