//! Desktop auto-update **manifest** client for the public update endpoint.
//!
//!   GET `https://cyberneurova.ai/updates/{platform}/{channel}.json`
//!
//! PUBLIC — **no auth**. The desktop fetches this before the user is even signed
//! in, so unlike the rest of `cn_core::api` there is NO bearer token plumbing
//! here. The wire shape is owned by the chat-app route
//! (the server's API); the fields
//! below mirror the exact body that route returns on a 200:
//!
//!
//! When no release has been published for the requested platform/channel the
//! route returns a **structured 404** (`{ "error": "not_found", "message": … }`).
//! That is the normal "no update info" signal, NOT a crash — [`fetch_update_manifest`]
//! maps it to [`UpdateError::NoManifest`] so the caller can render "you're up to
//! date / no update info" cleanly.
//!
//! ## Invariant
//! Like the rest of `cn_core`, this module is UI-framework-free.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::update_key;


// ---------------------------------------------------------------------------
// Public data type (the parsed manifest)
// ---------------------------------------------------------------------------

/// The parsed update manifest — a 1:1 deserialization of the chat-app route's
/// 200 body. Optional fields (`release_notes_url`, `minimum_supported`) are the
/// ones the route only emits when set, so they're `Option` with serde defaults;
/// everything else is always present on a published release. We keep the wire
/// snake_case field names directly (no rename) since the route emits snake_case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    /// Released version string (e.g. `"1.2.3"`). Compared against the running
    /// app version via [`is_newer`].
    pub version: String,
    /// Release channel slug (`"stable"` / `"beta"`). Echoed from the request.
    #[serde(default)]
    pub channel: String,
    /// Platform slug (`"windows-x64"` …). Echoed from the request.
    #[serde(default)]
    pub platform: String,
    /// Absolute URL of the installer to download (an NSIS `*-setup.exe` on
    /// Windows). The custom downloader streams this with progress.
    pub download_url: String,
    /// Lowercase hex SHA-256 of the installer bytes. The downloader verifies the
    /// downloaded file against this before it's offered for install.
    pub sha256: String,
    /// Total installer size in bytes — drives the progress bar's denominator
    /// (and lets the UI show "X MB / Y MB" before the first chunk arrives).
    #[serde(default)]
    pub size_bytes: u64,
    /// ISO-8601 publish timestamp (string; we don't parse it into a `DateTime`
    /// since the UI just shows the version, not the date).
    #[serde(default)]
    pub published_at: String,
    /// "What's new" page URL — only present when the release set one.
    #[serde(default)]
    pub release_notes_url: Option<String>,
    /// Whether this update is mandatory (the UI then hides skip/dismiss).
    #[serde(default)]
    pub mandatory: bool,
    /// Oldest app version still supported — only present when the release set it.
    /// (Informational here; enforcement is a caller concern.)
    #[serde(default)]
    pub minimum_supported: Option<String>,
    /// Linux `.deb` for installs made with apt/dpkg (the AppImage in
    /// `download_url` can't replace a package install). Optional — absent ⇒ a
    /// .deb install is pointed at the downloads page instead.
    #[serde(default)]
    pub deb_url: Option<String>,
    #[serde(default)]
    pub deb_sha256: Option<String>,
    #[serde(default)]
    pub deb_size_bytes: Option<u64>,
    /// Ed25519 signature (base64) of the installer in `download_url`, made offline
    /// at release time by `scripts/sign-update.ps1`. Optional on the wire: older
    /// manifests have none. What a missing one means is decided by
    /// [`verify_update_signature`] against the key built into the app.
    #[serde(default)]
    pub signature: Option<String>,
    /// The same for the `.deb` in `deb_url`.
    #[serde(default)]
    pub deb_signature: Option<String>,
    /// The same for the `.rpm` in `rpm_url`.
    #[serde(default)]
    pub rpm_signature: Option<String>,
    /// Linux `.rpm` for installs made with dnf/zypper/rpm, like `deb_*`.
    /// Optional: absent ⇒ an rpm install is pointed at the downloads page.
    #[serde(default)]
    pub rpm_url: Option<String>,
    #[serde(default)]
    pub rpm_sha256: Option<String>,
    #[serde(default)]
    pub rpm_size_bytes: Option<u64>,
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors from [`fetch_update_manifest`]. [`UpdateError::NoManifest`] is the
/// *expected* "no release published yet" case (the route's structured 404) — the
/// caller maps it to a clean "no update info" rather than an error banner.
#[derive(Debug)]
pub enum UpdateError {
    /// The route returned a 404 — no release published for this platform/channel
    /// yet. Treated as "no update available", not a failure.
    NoManifest,
    /// Network/transport failure reaching the endpoint.
    Network(String),
    /// A non-404 HTTP error (5xx, unexpected 4xx).
    Server { status: u16, body: String },
    /// The 200 body didn't parse as a manifest.
    Decode(String),
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpdateError::NoManifest => write!(f, "no update manifest published yet"),
            // Shown as is in Settings → Updates; reqwest's text ("error sending
            // request for url …") is in the log instead.
            UpdateError::Network(_) => write!(f, "Couldn't reach the update server. Check your connection and try again."),
            UpdateError::Server { status, body } => {
                if body.is_empty() {
                    write!(f, "server returned {status}")
                } else {
                    let trimmed: String = body.chars().take(160).collect();
                    write!(f, "server {status}: {trimmed}")
                }
            }
            UpdateError::Decode(msg) => write!(f, "could not parse update manifest: {msg}"),
        }
    }
}

impl std::error::Error for UpdateError {}

impl From<reqwest::Error> for UpdateError {
    fn from(err: reqwest::Error) -> Self {
        UpdateError::Network(err.to_string())
    }
}

// ---------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------

fn http_client(allow_loopback: bool) -> Result<reqwest::Client, UpdateError> {
    let user_agent = crate::api::user_agent();
    reqwest::Client::builder()
        .user_agent(user_agent)
        .timeout(Duration::from_secs(15))
        .redirect(update_redirect_policy(allow_loopback))
        .build()
        .map_err(|e| UpdateError::Network(e.to_string()))
}

/// Build the manifest URL for a platform/channel. The route strips the trailing
/// `.json` itself, but the desktop's documented URL shape includes it, so we send
/// `{channel}.json` to match. An env override (`CN_UPDATE_MANIFEST_URL`) is
/// honored by the *caller* (the Tauri command) — this helper always targets the
/// production endpoint. The host is this product's own
/// ([`crate::identity::AppIdentity::update_base`]): CyberNeurova Desktop's
/// manifests are at `cyberneurova.ai`, CN Security's at `cnsecurity.cyberneurova.ai`.
fn manifest_url(platform: &str, channel: &str) -> String {
    manifest_url_for(&crate::identity::identity(), platform, channel)
}

fn manifest_url_for(id: &crate::identity::AppIdentity, platform: &str, channel: &str) -> String {
    format!("{}/updates/{}/{}.json", id.update_base.trim_end_matches('/'), platform, channel)
}

/// GET the public update manifest for `platform`/`channel` (e.g.
/// `"windows-x64"` / `"stable"`). No auth.
///
/// - `200` → `Ok(UpdateManifest)`.
/// - `404` (the route's structured "no release yet") → `Err(UpdateError::NoManifest)`.
/// - anything else → `Err(UpdateError::Server | Network | Decode)`.
pub async fn fetch_update_manifest(
    platform: &str,
    channel: &str,
) -> Result<UpdateManifest, UpdateError> {
    let url = manifest_url(platform, channel);
    fetch_update_manifest_at(&url).await
}

/// Like [`fetch_update_manifest`] but against an explicit URL — lets the Tauri
/// command honor the `CN_UPDATE_MANIFEST_URL` override for local testing while
/// keeping the 404→`NoManifest` mapping in one place.
pub async fn fetch_update_manifest_at(url: &str) -> Result<UpdateManifest, UpdateError> {
    // An explicit URL other than ours is the local-testing override (debug only,
    // see the Tauri command): it may redirect within this machine.
    let client = http_client(is_loopback_url(url))?;
    // A connection that drops for a moment (a VPN reconnecting, Wi-Fi waking, a
    // Cloudflare 52x) used to show the user "network error" on a check that works a
    // second later. Try twice more, a little apart: three requests at most, so a
    // struggling server isn't hammered. A refused redirect is never retried.
    let mut attempt = 0;
    let resp = loop {
        attempt += 1;
        let last = attempt == 3;
        match client.get(url).send().await {
            Ok(r) if r.status().is_server_error() && !last => {
                log::warn!("[updates] manifest {} (attempt {attempt}), retrying", r.status());
            }
            Ok(r) => break r,
            Err(e) if !e.is_redirect() && !last => {
                log::warn!("[updates] manifest fetch failed (attempt {attempt}), retrying: {}", error_chain(&e));
            }
            Err(e) => {
                log::warn!("[updates] manifest fetch failed: {}", error_chain(&e));
                return Err(UpdateError::Network(e.to_string()));
            }
        }
        tokio::time::sleep(Duration::from_secs(if attempt == 1 { 1 } else { 3 })).await;
    };

    let status = resp.status();

    // 404 is the route's "no release published yet" signal — map it to the clean
    // NoManifest variant the caller renders as "no update info / up to date".
    if status.as_u16() == 404 {
        return Err(UpdateError::NoManifest);
    }

    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(UpdateError::Server {
            status: status.as_u16(),
            body,
        });
    }

    resp.json::<UpdateManifest>()
        .await
        .map_err(|e| UpdateError::Decode(e.to_string()))
}

/// An error with its causes: reqwest's own text stops at "error sending request",
/// which says nothing about whether it was DNS, the connection or TLS.
fn error_chain(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut cause = err.source();
    while let Some(c) = cause {
        out.push_str(": ");
        out.push_str(&c.to_string());
        cause = c.source();
    }
    out
}

// ---------------------------------------------------------------------------
// Where an update may come from
// ---------------------------------------------------------------------------

/// CyberNeurova Desktop's download hosts. The manifest lives on `cyberneurova.ai`,
/// which redirects to `chat.cyberneurova.ai`; the installers are mirrored there
/// (`/downloads/…`), because the GitHub release URLs need a login. Other products
/// have their own ([`update_hosts`]).
pub const UPDATE_HOSTS: &[&str] = &["chat.cyberneurova.ai", "cyberneurova.ai"];

/// CyberNeurova Desktop's downloads page; see [`downloads_page`] for this product's.
pub const DOWNLOADS_PAGE: &str = "https://chat.cyberneurova.ai/downloads";

/// The hosts this product's installers may come from, exactly.
pub fn update_hosts() -> &'static [&'static str] {
    crate::identity::identity().update_hosts
}

/// The page a person downloads this product from by hand. Fixed per product, so a
/// tampered manifest can't choose where a refused update sends them.
pub fn downloads_page() -> &'static str {
    crate::identity::identity().downloads_page
}

/// May an update be fetched from here? https, one of this product's
/// [`update_hosts`] exactly, the default port, no user name. Parsed, never
/// prefix-matched, so `https://chat.cyberneurova.ai.evil.com` and
/// `https://chat.cyberneurova.ai@evil.com` are read as the hosts they are.
pub fn is_allowed_update_url(raw: &str) -> bool {
    let Ok(url) = url::Url::parse(raw) else { return false };
    is_allowed_parsed(&url, update_hosts())
}

fn is_allowed_parsed(url: &url::Url, hosts: &[&str]) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url.host_str().is_some_and(|h| hosts.contains(&h))
}

/// A `release_notes_url` worth opening: https on one of our own domains.
pub fn is_our_web_url(raw: &str) -> bool {
    let Ok(url) = url::Url::parse(raw) else { return false };
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.host_str().is_some_and(|h| {
            ["cyberneurova.ai", "cyberneurova.com"].iter().any(|d| h == *d || h.strip_suffix(*d).is_some_and(|rest| rest.ends_with('.')))
        })
}

/// `http://localhost…` / `http://127.0.0.1…` — a test server, only ever reached
/// through the debug-only manifest override.
pub fn is_loopback_url(raw: &str) -> bool {
    url::Url::parse(raw).is_ok_and(|u| is_loopback_parsed(&u))
}

fn is_loopback_parsed(url: &url::Url) -> bool {
    matches!(url.scheme(), "http" | "https") && matches!(url.host_str(), Some("localhost") | Some("127.0.0.1") | Some("[::1]"))
}

/// Every redirect is held to the same rule as the first URL: without this, an
/// allowed host could hand the download to any other.
pub fn update_redirect_policy(allow_loopback: bool) -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        if is_allowed_parsed(attempt.url(), update_hosts()) || (allow_loopback && is_loopback_parsed(attempt.url())) {
            attempt.follow()
        } else {
            log::warn!("[update] refused a redirect to {}", attempt.url().host_str().unwrap_or("?"));
            attempt.stop()
        }
    })
}

// ---------------------------------------------------------------------------
// Signature check
// ---------------------------------------------------------------------------

/// What the app can check an update against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateKey {
    /// A dev build with no key yet: updates behave as they did before signing, with
    /// a warning. `release-gate.ps1`, `tag-release.ps1` and CI refuse to ship this.
    Placeholder,
    /// A real key: a missing or bad signature means no install.
    Real([u8; 32]),
    /// Not the placeholder and not a key. Fails closed like a bad signature.
    Invalid,
}

/// Read a key as written in [`update_key::UPDATE_PUBKEY_HEX`].
pub fn parse_update_key(text: &str) -> UpdateKey {
    if text == update_key::PLACEHOLDER {
        return UpdateKey::Placeholder;
    }
    match hex::decode(text.trim()).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) {
        Some(key) => UpdateKey::Real(key),
        None => UpdateKey::Invalid,
    }
}

/// The key built into this app.
pub fn embedded_update_key() -> UpdateKey {
    parse_update_key(update_key::UPDATE_PUBKEY_HEX)
}

/// The bytes an update signature covers: the installer's SHA-256 (which is how a
/// signature covers a file of 100 MB without holding it in memory, the same scheme
/// as `plugins::verify::verify_artifact`), and the version it claims to be, so a
/// compromised server can't serve an old, signed, known-bad installer as the next
/// release. Prefixed with this product's name (`cyberneurova-update-v1`,
/// `cnsecurity-update-v1`), so a signature can never be mistaken for one over
/// anything else, nor for another product's installer under the same key.
pub fn update_signed_message(version: &str, sha256_hex: &str) -> Vec<u8> {
    update_signed_message_for(&crate::identity::identity().update_signature_prefix(), version, sha256_hex)
}

/// [`update_signed_message`] for a named product's prefix (the offline signing
/// tool signs for the product it is told, not the one it runs as).
pub fn update_signed_message_for(prefix: &str, version: &str, sha256_hex: &str) -> Vec<u8> {
    let version = version.trim().trim_start_matches(['v', 'V']);
    format!("{prefix}\n{version}\n{}", sha256_hex.trim().to_ascii_lowercase()).into_bytes()
}

/// How an update's signature came out, when it didn't fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureCheck {
    /// Checked against the real key.
    Verified,
    /// No key in this build: nothing could be checked.
    NoKeyInThisBuild,
}

/// Check an installer's signature, fail-closed: with a real key, a missing, malformed
/// or wrong signature is an error and the installer must not run. The caller has
/// already compared the file's bytes to `sha256_hex`.
pub fn verify_update_signature(
    key: &UpdateKey,
    version: &str,
    sha256_hex: &str,
    signature: Option<&str>,
) -> Result<SignatureCheck, crate::plugins::verify::VerifyError> {
    verify_update_signature_for(&crate::identity::identity().update_signature_prefix(), key, version, sha256_hex, signature)
}

/// [`verify_update_signature`] for a named product's prefix.
pub fn verify_update_signature_for(
    prefix: &str,
    key: &UpdateKey,
    version: &str,
    sha256_hex: &str,
    signature: Option<&str>,
) -> Result<SignatureCheck, crate::plugins::verify::VerifyError> {
    use crate::plugins::verify::{verify_signature_with, VerifyError};
    match key {
        UpdateKey::Placeholder => Ok(SignatureCheck::NoKeyInThisBuild),
        UpdateKey::Invalid => Err(VerifyError::BadPublicKey),
        UpdateKey::Real(public) => {
            let signature = signature.map(str::trim).filter(|s| !s.is_empty()).ok_or(VerifyError::MissingSignature)?;
            verify_signature_with(&update_signed_message_for(prefix, version, sha256_hex), signature, public)?;
            Ok(SignatureCheck::Verified)
        }
    }
}

// ---------------------------------------------------------------------------
// Version comparison
// ---------------------------------------------------------------------------

/// Parse a version string into its leading numeric `major.minor.patch` triplet,
/// ignoring any pre-release/build suffix (`-beta.1`, `+build7`) and a leading
/// `v`. Missing components default to 0, so `"1.2"` → `(1, 2, 0)`. A component
/// that isn't a number stops the parse there (`"1.x"` → `(1, 0, 0)`).
fn parse_semver(v: &str) -> (u64, u64, u64) {
    let core = v.trim().trim_start_matches(['v', 'V']);
    // Cut off any pre-release (`-`) or build (`+`) metadata before splitting.
    let core = core.split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.');
    let major = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (major, minor, patch)
}

/// True when `manifest_version` is strictly newer than `current_version` by a
/// small semver-ish `major.minor.patch` comparison (pre-release/build metadata
/// ignored). Equal or older ⇒ false. Tolerant of a leading `v` and of missing
/// components. The app version comes from the caller (Tauri passes
/// `app.package_info().version`).
pub fn is_newer(manifest_version: &str, current_version: &str) -> bool {
    parse_semver(manifest_version) > parse_semver(current_version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_newer_basic_ordering() {
        assert!(is_newer("1.0.1", "1.0.0"));
        assert!(is_newer("1.1.0", "1.0.9"));
        assert!(is_newer("2.0.0", "1.9.9"));
        assert!(!is_newer("1.0.0", "1.0.0"));
        assert!(!is_newer("1.0.0", "1.0.1"));
        assert!(!is_newer("0.9.0", "1.0.0"));
    }

    #[test]
    fn is_newer_tolerates_v_prefix_and_partial() {
        assert!(is_newer("v1.2.0", "1.1.0"));
        assert!(is_newer("1.2", "1.1.9")); // "1.2" => (1,2,0)
        assert!(!is_newer("1.2", "1.2.0"));
    }

    #[test]
    fn is_newer_ignores_prerelease_and_build_metadata() {
        // Core triplet equal => not newer regardless of suffix.
        assert!(!is_newer("1.2.3-beta.1", "1.2.3"));
        assert!(!is_newer("1.2.3+build9", "1.2.3"));
        // Higher core still wins even with a suffix.
        assert!(is_newer("1.3.0-rc.1", "1.2.9"));
    }

    #[test]
    fn parse_semver_defaults_missing_components() {
        assert_eq!(parse_semver("1"), (1, 0, 0));
        assert_eq!(parse_semver("1.2"), (1, 2, 0));
        assert_eq!(parse_semver("1.2.3"), (1, 2, 3));
        assert_eq!(parse_semver("v0.1.0"), (0, 1, 0));
        assert_eq!(parse_semver("garbage"), (0, 0, 0));
    }

    #[test]
    fn manifest_deserializes_full_route_body() {
        // The exact 200 shape from the chat-app route, including the optional
        // fields, must round-trip into the public type.
        let json = r#"{
            "version": "1.2.3",
            "channel": "stable",
            "platform": "windows-x64",
            "download_url": "https://cyberneurova.ai/downloads/setup.exe",
            "sha256": "abc123",
            "size_bytes": 48234112,
            "published_at": "2026-06-21T00:00:00.000Z",
            "release_notes_url": "https://cyberneurova.com/changelog/1.2.3",
            "mandatory": true,
            "minimum_supported": "1.0.0"
        }"#;
        let m: UpdateManifest = serde_json::from_str(json).unwrap();
        assert_eq!(m.version, "1.2.3");
        assert_eq!(m.platform, "windows-x64");
        assert_eq!(m.size_bytes, 48234112);
        assert_eq!(
            m.release_notes_url.as_deref(),
            Some("https://cyberneurova.com/changelog/1.2.3")
        );
        assert!(m.mandatory);
        assert_eq!(m.minimum_supported.as_deref(), Some("1.0.0"));
    }

    #[test]
    fn manifest_tolerates_missing_optionals() {
        // The route omits release_notes_url / minimum_supported when unset, and a
        // forward-compatible body may drop other non-critical fields — serde
        // defaults must absorb that without failing the parse.
        let json = r#"{
            "version": "2.0.0",
            "download_url": "https://example/setup.exe",
            "sha256": "deadbeef"
        }"#;
        let m: UpdateManifest = serde_json::from_str(json).unwrap();
        assert_eq!(m.version, "2.0.0");
        assert_eq!(m.size_bytes, 0);
        assert!(m.release_notes_url.is_none());
        assert!(m.minimum_supported.is_none());
        assert!(!m.mandatory);
    }

    #[test]
    fn update_urls_are_parsed_not_prefix_matched() {
        for (url, ok) in [
            ("https://chat.cyberneurova.ai/downloads/a.exe", true),
            ("https://cyberneurova.ai/downloads/a.exe", true),
            ("https://CHAT.CYBERNEUROVA.AI/downloads/a.exe", true), // hosts are case-insensitive
            ("https://chat.cyberneurova.ai:443/downloads/a.exe", true), // the default port
            ("  https://chat.cyberneurova.ai/a.exe", true), // the parser trims, as reqwest would
            // A backslash is a path separator to the parser, and to the client: this
            // goes to our host, with `@evil.com` as a path.
            ("https://chat.cyberneurova.ai\\@evil.com/a.exe", true),
            ("http://chat.cyberneurova.ai/a.exe", false),
            ("https://chat.cyberneurova.ai.evil.com/a.exe", false),
            ("https://x@evil.com/a.exe", false),
            ("https://chat.cyberneurova.ai@evil.com/a.exe", false),
            ("https://x@chat.cyberneurova.ai/a.exe", false),
            ("https://x:y@chat.cyberneurova.ai/a.exe", false),
            ("https://evil.com/chat.cyberneurova.ai/a.exe", false),
            ("https://evil.com/?https://chat.cyberneurova.ai/a.exe", false),
            ("https://evil.com#chat.cyberneurova.ai", false),
            ("https://notcyberneurova.ai/a.exe", false),
            ("https://sub.cyberneurova.ai/a.exe", false),
            ("https://cyberneurova.ai.:443/a.exe", false),
            ("https://chat.cyberneurova.ai:8443/a.exe", false),
            ("https://[::1]/a.exe", false),
            ("https://127.0.0.1/a.exe", false),
            ("ftp://chat.cyberneurova.ai/a.exe", false),
            ("file:///C:/a.exe", false),
            ("//chat.cyberneurova.ai/a.exe", false),
            ("chat.cyberneurova.ai/a.exe", false),
            ("", false),
        ] {
            assert_eq!(is_allowed_update_url(url), ok, "{url:?}");
        }
    }

    #[test]
    fn notes_links_stay_on_our_domains() {
        assert!(is_our_web_url("https://cyberneurova.com/changelog/1.2.3"));
        assert!(is_our_web_url("https://chat.cyberneurova.ai/downloads"));
        assert!(!is_our_web_url("http://cyberneurova.com/x"));
        assert!(!is_our_web_url("https://cyberneurova.com.evil.com/x"));
        assert!(!is_our_web_url("https://notcyberneurova.com/x"));
        assert!(!is_our_web_url("https://cyberneurova.com@evil.com/x"));
    }

    /// A local server that answers each request with the next of `replies` (status
    /// line and body), counting the requests it saw.
    fn serve(replies: Vec<(&'static str, &'static str)>) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/updates/windows-x64/stable.json", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = seen.clone();
        std::thread::spawn(move || {
            for (status, body) in replies {
                let Ok((mut s, _)) = listener.accept() else { return };
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        (url, seen)
    }

    const MANIFEST: &str = r#"{"version":"0.1.71","download_url":"https://chat.cyberneurova.ai/downloads/x.exe","sha256":"ab"}"#;

    #[tokio::test]
    async fn a_brief_server_failure_is_retried_not_shown() {
        crate::test_support::ensure_crypto_provider();
        let (url, seen) = serve(vec![("503 Service Unavailable", ""), ("200 OK", MANIFEST)]);
        let m = fetch_update_manifest_at(&url).await.expect("the second try answers");
        assert_eq!(m.version, "0.1.71");
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_server_that_stays_down_is_asked_three_times_then_reported() {
        crate::test_support::ensure_crypto_provider();
        let (url, seen) = serve(vec![("502 Bad Gateway", ""); 5]);
        let err = fetch_update_manifest_at(&url).await.unwrap_err();
        assert!(matches!(err, UpdateError::Server { status: 502, .. }), "{err}");
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn no_connection_reads_as_plain_words() {
        crate::test_support::ensure_crypto_provider();
        // A port nothing listens on: refused at once, each time.
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let err = fetch_update_manifest_at(&format!("http://127.0.0.1:{port}/x.json")).await.unwrap_err();
        assert!(matches!(err, UpdateError::Network(_)));
        assert_eq!(err.to_string(), "Couldn't reach the update server. Check your connection and try again.");
    }

    mod signature {
        use super::super::*;
        use crate::plugins::verify::VerifyError;
        use base64::Engine as _;
        use ed25519_dalek::{Signer, SigningKey};

        const SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

        fn signed(sk: &SigningKey, version: &str, sha: &str) -> String {
            base64::engine::general_purpose::STANDARD.encode(sk.sign(&update_signed_message(version, sha)).to_bytes())
        }
        fn real_key(sk: &SigningKey) -> UpdateKey {
            UpdateKey::Real(sk.verifying_key().to_bytes())
        }

        #[test]
        fn a_good_signature_verifies() {
            let sk = SigningKey::from_bytes(&[7u8; 32]);
            let sig = signed(&sk, "1.2.3", SHA);
            assert_eq!(verify_update_signature(&real_key(&sk), "1.2.3", SHA, Some(&sig)), Ok(SignatureCheck::Verified));
            // How the version or hash is written doesn't change what was signed.
            assert_eq!(verify_update_signature(&real_key(&sk), "v1.2.3", &SHA.to_uppercase(), Some(&sig)), Ok(SignatureCheck::Verified));
        }

        #[test]
        fn a_tampered_installer_or_version_is_refused() {
            let sk = SigningKey::from_bytes(&[7u8; 32]);
            let sig = signed(&sk, "1.2.3", SHA);
            let other_sha = "00".repeat(32);
            assert_eq!(verify_update_signature(&real_key(&sk), "1.2.3", &other_sha, Some(&sig)), Err(VerifyError::SignatureInvalid));
            // An old signed installer offered as a newer release.
            assert_eq!(verify_update_signature(&real_key(&sk), "9.9.9", SHA, Some(&sig)), Err(VerifyError::SignatureInvalid));
            // Signed by another key: the Tools Center's would land here too.
            let other = SigningKey::from_bytes(&[9u8; 32]);
            let foreign = signed(&other, "1.2.3", SHA);
            assert_eq!(verify_update_signature(&real_key(&sk), "1.2.3", SHA, Some(&foreign)), Err(VerifyError::SignatureInvalid));
            // A signature over the bare hash (the plugin scheme) isn't accepted here.
            let bare = base64::engine::general_purpose::STANDARD.encode(sk.sign(SHA.as_bytes()).to_bytes());
            assert_eq!(verify_update_signature(&real_key(&sk), "1.2.3", SHA, Some(&bare)), Err(VerifyError::SignatureInvalid));
        }

        #[test]
        fn with_a_real_key_a_missing_or_malformed_signature_is_refused() {
            let sk = SigningKey::from_bytes(&[7u8; 32]);
            for missing in [None, Some(""), Some("   ")] {
                assert_eq!(verify_update_signature(&real_key(&sk), "1.2.3", SHA, missing), Err(VerifyError::MissingSignature), "{missing:?}");
            }
            assert_eq!(verify_update_signature(&real_key(&sk), "1.2.3", SHA, Some("not base64!!")), Err(VerifyError::BadSignatureEncoding));
            assert_eq!(verify_update_signature(&real_key(&sk), "1.2.3", SHA, Some("QQ==")), Err(VerifyError::BadSignatureEncoding));
        }

        #[test]
        fn the_placeholder_checks_nothing_and_says_so() {
            assert_eq!(verify_update_signature(&UpdateKey::Placeholder, "1.2.3", SHA, None), Ok(SignatureCheck::NoKeyInThisBuild));
            assert_eq!(verify_update_signature(&UpdateKey::Placeholder, "1.2.3", SHA, Some("junk")), Ok(SignatureCheck::NoKeyInThisBuild));
        }

        #[test]
        fn a_key_that_is_neither_fails_closed() {
            for text in ["", "zz", "abcd", &"00".repeat(31), "PLACEHOLDER", "placeholder-not-a-key"] {
                assert_eq!(parse_update_key(text), UpdateKey::Invalid, "{text:?}");
            }
            assert_eq!(verify_update_signature(&UpdateKey::Invalid, "1.2.3", SHA, None), Err(VerifyError::BadPublicKey));
            // A real one parses, in the case the key script prints or otherwise.
            let sk = SigningKey::from_bytes(&[7u8; 32]);
            let hex_key = hex::encode(sk.verifying_key().to_bytes());
            assert_eq!(parse_update_key(&hex_key), real_key(&sk));
            assert_eq!(parse_update_key(&hex_key.to_uppercase()), real_key(&sk));
            // All-zero bytes are a small-order point: parsed, then refused at verify.
            let zero = parse_update_key(&"00".repeat(32));
            assert!(verify_update_signature(&zero, "1.2.3", SHA, Some(&signed(&sk, "1.2.3", SHA))).is_err());
        }

        #[test]
        fn update_and_plugin_keys_are_separate() {
            assert_ne!(embedded_update_key(), UpdateKey::Real(crate::plugins::verify::PLUGINS_PUBKEY));
        }

        #[test]
        fn the_manifest_carries_signatures_and_stays_optional() {
            let m: UpdateManifest = serde_json::from_str(
                r#"{"version":"2.0.0","download_url":"https://chat.cyberneurova.ai/a.exe","sha256":"aa","signature":"c2ln","deb_signature":"ZGVi","rpm_signature":"cnBt"}"#,
            )
            .unwrap();
            assert_eq!(m.signature.as_deref(), Some("c2ln"));
            assert_eq!(m.deb_signature.as_deref(), Some("ZGVi"));
            assert_eq!(m.rpm_signature.as_deref(), Some("cnBt"));
            let old: UpdateManifest = serde_json::from_str(r#"{"version":"2.0.0","download_url":"x","sha256":"aa"}"#).unwrap();
            assert!(old.signature.is_none());
        }
    }

    #[test]
    fn manifest_url_shape_matches_route() {
        let url = manifest_url_for(&crate::identity::AppIdentity::cyberneurova(), "windows-x64", "stable");
        assert_eq!(url, "https://cyberneurova.ai/updates/windows-x64/stable.json");
    }

    /// A product with its own update host: its manifest, downloads and signatures
    /// are its own. A CyberNeurova Desktop installer signed with the same key is
    /// refused, and so is a download from the desktop's host.
    #[test]
    fn another_product_never_takes_the_desktops_update() {
        use crate::identity::AppIdentity;
        let desktop = AppIdentity::cyberneurova();
        let product = AppIdentity {
            app_id: "cnsecurity",
            update_base: "https://cnsecurity.cyberneurova.ai",
            update_hosts: &["cnsecurity.cyberneurova.ai"],
            downloads_page: "https://cnsecurity.cyberneurova.ai/downloads",
            ..desktop
        };
        assert_eq!(
            manifest_url_for(&product, "windows-x64", "stable"),
            "https://cnsecurity.cyberneurova.ai/updates/windows-x64/stable.json"
        );
        let parse = |u: &str| url::Url::parse(u).unwrap();
        assert!(is_allowed_parsed(&parse("https://cnsecurity.cyberneurova.ai/downloads/x.zip"), product.update_hosts));
        assert!(!is_allowed_parsed(&parse("https://chat.cyberneurova.ai/downloads/x.exe"), product.update_hosts));
        assert!(!is_allowed_parsed(&parse("https://cnsecurity.cyberneurova.ai/x"), desktop.update_hosts));

        use base64::Engine as _;
        use ed25519_dalek::Signer;
        let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let key = UpdateKey::Real(sk.verifying_key().to_bytes());
        let sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let sign = |prefix: &str| {
            base64::engine::general_purpose::STANDARD
                .encode(sk.sign(&update_signed_message_for(prefix, "1.0.0", sha)).to_bytes())
        };
        let (d, p) = (desktop.update_signature_prefix(), product.update_signature_prefix());
        assert_eq!(verify_update_signature_for(&p, &key, "1.0.0", sha, Some(&sign(&p))), Ok(SignatureCheck::Verified));
        assert!(verify_update_signature_for(&p, &key, "1.0.0", sha, Some(&sign(&d))).is_err(), "the desktop's signature");
        assert!(verify_update_signature_for(&d, &key, "1.0.0", sha, Some(&sign(&p))).is_err(), "and the other way");
    }
}
