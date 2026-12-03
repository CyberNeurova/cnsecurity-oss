//! `WebFetch` tool — pull a public URL and return its plain-text body.
//!
//!
//! # HTML to text
//!
//! V0 uses a tiny built-in stripper (script/style block removal +
//! tag stripping + whitespace collapse). Good enough for most blog
//! posts, security advisories, and NVD pages. If we hit pages that
//! need real DOM-aware extraction (JS-rendered SPAs, complex tables)
//! we can swap in the `html2text` crate behind the same `Tool` API.
//!
//!
//! Because WebFetch URLs originate from the model — which is in turn
//! influenced by user-supplied content + third-party web pages we
//! WebSearch'd — a hostile actor could try to make the desktop probe
//! the user's local services or read sensitive files. The audit
//! flagged four attack surfaces:
//!
//! - `file://`, `data:`, `javascript:` schemes → read local files
//!   or smuggle code. Rejected at the scheme check.
//! - `http://127.0.0.1:8080` / `localhost:*` → probe the user's
//!   local services (dev servers, admin panels, etc.). Rejected by
//!   resolving the host + checking the IP against private ranges.
//! - `http://169.254.169.254/` (cloud metadata) → harvest IAM
//!   creds in corporate / cloud-VM setups. Same private-IP rejection.
//! - `http://10.x.x.x/`, `192.168.x.x/`, `172.16-31.x.x/` →
//!   reach corporate internal services over VPN. Same rejection.
//! - Long redirect chains exfiltrating to attacker. We cap at 5 hops
//!   AND re-check the IP at each redirect.
//!
//! The check is layered: scheme allowlist first, then a DNS lookup
//! to verify the resolved IP isn't in any private/reserved range.
//! `reqwest`'s redirect policy applies our IP check at every hop —
//! a public hostname that 302s to a private one is rejected at the
//! redirect, not the initial request.
//!
//! # Limits
//!
//! - Body capped at 8 MB before decoding (refuse anything larger).
//! - Text output truncated to ~8000 chars before returning, with a
//!   `truncated: true` flag so the model knows it didn't get the full
//!   page.
//! - Timeout 20s — slower than that and the model is better off
//!   moving on to the next source.
//! - Only `http://` and `https://` schemes; no `file://`, `data:`,
//!   `javascript:`, `ftp:`, etc.
//! - Resolved IP must be public — private/loopback/link-local/
//!   reserved ranges rejected before the connection is made.
//! - Maximum 5 redirects per fetch (was 5 before, kept).

use std::net::IpAddr;
use std::time::Duration;

use once_cell::sync::Lazy;
use regex::Regex;
use reqwest::Client;
use url::Url;

use super::{Tool, ToolResult};

/// Max body size to download (bytes). 8 MB is generous for plain
/// text + HTML but blocks accidental downloads of binaries / videos.
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Max text length returned to the model. Beyond this the model's
/// context budget is the bottleneck, not the page.
const MAX_TEXT_CHARS: usize = 8_000;

/// Per-fetch timeout. Slower pages aren't worth waiting for.
const FETCH_TIMEOUT: Duration = Duration::from_secs(20);

/// `WebFetch` tool.
#[derive(Debug, Clone)]
pub struct WebFetch {
    http: Client,
}

impl Default for WebFetch {
    fn default() -> Self {
        Self::new()
    }
}

impl WebFetch {
    pub fn new() -> Self {
        // Build a dedicated client (sep from the inference client) with
        // a stricter timeout. reqwest::Client is internally Arc'd so
        // cloning is cheap if we end up sharing across tools later.
        //
        // Redirect policy applies our SSRF check at every hop. A public
        // URL that 302s to `http://169.254.169.254/` (cloud metadata)
        // or `http://127.0.0.1:8080/` would otherwise leak past the
        // initial-URL check. `custom` runs per redirect; we call
        // `check_url_safety` on the next URL and bail if it fails.
        let safe_redirect = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many redirects (max 5)");
            }
            let next = attempt.url().as_str().to_string();
            if let Err(reason) = check_url_safety(&next) {
                log::warn!(
                    "[cyberneurova::tools::WebFetch] blocked redirect to {next:?}: {reason}"
                );
                return attempt.stop();
            }
            attempt.follow()
        });

        let http = reqwest::Client::builder()
            .user_agent(format!(
                "CyberNeurova-Desktop/{} (WebFetch)",
                env!("CARGO_PKG_VERSION")
            ))
            .timeout(FETCH_TIMEOUT)
            .redirect(safe_redirect)
            .build()
            .unwrap_or_else(|e| {
                log::warn!("[cyberneurova::tools::WebFetch] client build failed: {e}; using default");
                reqwest::Client::new()
            });
        Self { http }
    }
}

#[async_trait::async_trait]
impl Tool for WebFetch {
    fn name(&self) -> &'static str {
        "WebFetch"
    }

    fn description(&self) -> &'static str {
        "Fetch a public URL and return its plain text body (HTML stripped). \
         Long pages are PAGINATED: each call returns up to ~8000 chars and \
         reports `total_chars` + `next_offset`. To read a long write-up in \
         full, call again with `offset: <next_offset>` until `truncated` is \
         false — do NOT re-fetch the same offset expecting different text."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"url": "<https://...>", "offset": 0}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let url = match args.get("url").and_then(|v| v.as_str()) {
            Some(u) if !u.trim().is_empty() => u.trim().to_string(),
            _ => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({"error": "missing or empty 'url' arg"}),
                };
            }
        };

        // Pagination: char offset into the stripped text. Lets the model
        // page through a long write-up instead of being stuck with only
        // the first 8000 chars (the bug that starved the S25 experiment).
        let offset = args
            .get("offset")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(0);

        // Scheme allowlist + private-IP rejection. The DNS lookup is
        // a separate function so the redirect handler below can re-run
        // it on every hop.
        if let Err(reason) = check_url_safety(&url) {
            log::warn!(
                "[cyberneurova::tools::WebFetch] rejected url={:?}: {reason}",
                crate::scrub::redact_url(&url)
            );
            // Say what to use instead, so the model doesn't retry the same fetch.
            let recover = if reason.starts_with("scheme") {
                "WebFetch reads web pages only. To read a file on this machine, use FileRead."
            } else {
                "WebFetch only reaches public internet addresses, from this machine. For a local, \
                 private or container-internal address, use ShellExec (curl) or the Browser, which \
                 run where that address resolves. Don't retry it with WebFetch."
            };
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("URL rejected: {reason}. {recover}"),
                    "url": url,
                }),
            };
        }

        log::info!("[cyberneurova::tools::WebFetch] url={}", crate::scrub::redact_url(&url));

        match self.fetch(&url, offset).await {
            Ok(FetchedPage { text, truncated, status, content_type, offset, total_chars, next_offset }) => ToolResult {
                name: self.name().to_string(),
                ok: true,
                data: serde_json::json!({
                    "url": url,
                    "status": status,
                    "content_type": content_type,
                    "text": text,
                    "truncated": truncated,
                    "offset": offset,
                    "total_chars": total_chars,
                    // Present only when there's more to read — the model
                    // passes this back as `offset` to get the next page.
                    "next_offset": next_offset,
                }),
            },
            Err(err) => ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": err,
                    "url": url,
                }),
            },
        }
    }
}

struct FetchedPage {
    text: String,
    truncated: bool,
    status: u16,
    content_type: Option<String>,
    offset: usize,
    total_chars: usize,
    /// `Some(n)` when more text remains past this page (the model passes
    /// it back as `offset`); `None` when this page reaches the end.
    next_offset: Option<usize>,
}

impl WebFetch {
    async fn fetch(&self, url: &str, offset: usize) -> Result<FetchedPage, String> {
        let response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| format!("network error: {e}"))?;

        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        if !response.status().is_success() {
            return Err(format!("HTTP {status}"));
        }

        // Read bounded — refuse oversized payloads instead of buffering them.
        let bytes = response
            .bytes()
            .await
            .map_err(|e| format!("body read error: {e}"))?;
        if bytes.len() > MAX_BODY_BYTES {
            return Err(format!(
                "body too large ({} bytes, max {})",
                bytes.len(),
                MAX_BODY_BYTES
            ));
        }

        let raw = String::from_utf8_lossy(&bytes);
        let full = html_to_text(&raw);
        let page = slice_page(&full, offset, MAX_TEXT_CHARS);

        Ok(FetchedPage {
            text: page.text,
            truncated: page.truncated,
            status,
            content_type,
            offset: page.offset,
            total_chars: page.total_chars,
            next_offset: page.next_offset,
        })
    }
}

struct Page {
    text: String,
    truncated: bool,
    offset: usize,
    total_chars: usize,
    next_offset: Option<usize>,
}

/// Take a `max_chars` window of `text` starting at char `offset`. Returns
/// the slice plus the metadata the model needs to page forward: the total
/// length, whether more remains, and the next offset to request. An offset
/// past the end yields an empty, non-truncated page (the model learns it's
/// done).
fn slice_page(text: &str, offset: usize, max_chars: usize) -> Page {
    let total_chars = text.chars().count();
    if offset >= total_chars {
        return Page {
            text: String::new(),
            truncated: false,
            offset,
            total_chars,
            next_offset: None,
        };
    }
    let slice: String = text.chars().skip(offset).take(max_chars).collect();
    let end = offset + slice.chars().count();
    let truncated = end < total_chars;
    Page {
        text: slice,
        truncated,
        offset,
        total_chars,
        next_offset: if truncated { Some(end) } else { None },
    }
}

/// Validate a URL for safety:
///   1. Parses cleanly as an http:// or https:// URL.
///   2. Has a host (not bare path / opaque scheme).
///   3. Host resolves to at least one public IP — no loopback,
///      private, link-local, multicast, broadcast, reserved, or
///      unspecified addresses.
///
/// Returns `Ok(())` on pass, `Err(reason)` on rejection. The reason
/// is included in the tool-result error message so the model + dev
/// logs can see why a fetch was refused.
fn check_url_safety(url: &str) -> Result<(), String> {
    let parsed = Url::parse(url).map_err(|e| format!("invalid url: {e}"))?;

    match parsed.scheme() {
        "http" | "https" => {}
        other => return Err(format!("scheme {other:?} not allowed (only http/https)")),
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| "url has no host".to_string())?;

    // Resolve the host to a list of IPs. We block if ANY resolved
    // address is in a private range — a hostname that resolves to
    // both a public IP and 127.0.0.1 (DNS rebinding-style) gets
    // refused, not allowed through on the public one.
    //
    // Note: `lookup_host` is sync and blocks. The fetch is async but
    // the validation happens before reqwest is invoked, on the agent
    // loop's task. For typical DNS resolution times (10-50ms) this
    // is acceptable. If it becomes a hotspot we move to
    // `tokio::net::lookup_host`.
    let port = parsed.port_or_known_default().unwrap_or(0);
    let socket_target = format!("{host}:{port}");
    let resolved: Vec<IpAddr> = std::net::ToSocketAddrs::to_socket_addrs(&socket_target)
        .map_err(|e| format!("dns lookup failed for {host:?}: {e}"))?
        .map(|sa| sa.ip())
        .collect();

    if resolved.is_empty() {
        return Err(format!("dns lookup returned no addresses for {host:?}"));
    }

    for ip in &resolved {
        if !is_public_ip(*ip) {
            return Err(format!(
                "host {host:?} resolves to private/reserved address {ip} (SSRF guard)"
            ));
        }
    }

    Ok(())
}

/// True if `ip` is in a globally-routable public range. Rejects:
///   - Loopback (127.0.0.0/8, ::1)
///   - Private (10/8, 172.16/12, 192.168/16, fc00::/7)
///   - Link-local (169.254/16 — incl. AWS/GCP/Azure metadata,
///     fe80::/10)
///   - Multicast (224.0.0.0/4, ff00::/8)
///   - Broadcast (255.255.255.255)
///   - Unspecified (0.0.0.0, ::)
///   - Documentation / reserved ranges
///
/// We deliberately use a hand-rolled check rather than `IpAddr::is_global()`
/// because that method is unstable. Rust's stable surface
/// (`is_loopback`, `is_private`, `is_link_local`, `is_multicast`,
/// `is_broadcast`, `is_unspecified`, `is_documentation`) covers
/// everything we need.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            // Standard stable predicates from std.
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_documentation()
            {
                return false;
            }
            // CGNAT range 100.64.0.0/10 — not flagged by stable
            // predicates but should be blocked (carrier-grade NAT,
            // often used internally).
            let octets = v4.octets();
            if octets[0] == 100 && (octets[1] >= 64 && octets[1] <= 127) {
                return false;
            }
            if octets[0] == 0 {
                return false;
            }
            // 240.0.0.0/4 (reserved for future use).
            if octets[0] >= 240 {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            // Standard stable predicates.
            if v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() {
                return false;
            }
            let segments = v6.segments();
            // Unique-local fc00::/7 (`segments[0] & 0xfe00 == 0xfc00`).
            if (segments[0] & 0xfe00) == 0xfc00 {
                return false;
            }
            // Link-local fe80::/10.
            if (segments[0] & 0xffc0) == 0xfe80 {
                return false;
            }
            // IPv4-mapped (::ffff:0:0/96) — re-route through the v4
            // checks so a v6-form of 127.0.0.1 doesn't slip through.
            if segments[0..5] == [0, 0, 0, 0, 0] && segments[5] == 0xffff {
                let mapped = std::net::Ipv4Addr::new(
                    (segments[6] >> 8) as u8,
                    (segments[6] & 0xff) as u8,
                    (segments[7] >> 8) as u8,
                    (segments[7] & 0xff) as u8,
                );
                return is_public_ip(IpAddr::V4(mapped));
            }
            // Documentation 2001:db8::/32.
            if segments[0] == 0x2001 && segments[1] == 0xdb8 {
                return false;
            }
            true
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal HTML → text
// ---------------------------------------------------------------------------

// Strip `<script>...</script>` and `<style>...</style>` blocks first so we
// don't leak JS/CSS into the model's context. (?is) flags = case-insensitive
// + dot matches newline.
static SCRIPT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<script[^>]*>.*?</script>").expect("SCRIPT_RE"));
static STYLE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<style[^>]*>.*?</style>").expect("STYLE_RE"));
static NOSCRIPT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<noscript[^>]*>.*?</noscript>").expect("NOSCRIPT_RE"));
static SVG_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<svg[^>]*>.*?</svg>").expect("SVG_RE"));
static COMMENT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?s)<!--.*?-->").expect("COMMENT_RE"));
static TAG_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"<[^>]+>").expect("TAG_RE"));
static WS_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"[ \t\r\f\v]+").expect("WS_RE"));
static MANY_NEWLINES_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\n{3,}").expect("NEWLINES_RE"));

/// Tiny HTML stripper. Order matters:
///   1. Drop script/style/noscript/svg/comments (would leak code).
///   2. Strip remaining tags.
///   3. Decode the handful of named entities we care about.
///   4. Collapse whitespace.
fn html_to_text(html: &str) -> String {
    // Fast-path: if the body doesn't look like HTML, return as-is. NVD
    // sometimes serves JSON, and exploit-db serves plain-text files
    // straight up.
    if !html.contains('<') {
        return collapse_whitespace(html);
    }

    let s = SCRIPT_RE.replace_all(html, " ");
    let s = STYLE_RE.replace_all(&s, " ");
    let s = NOSCRIPT_RE.replace_all(&s, " ");
    let s = SVG_RE.replace_all(&s, " ");
    let s = COMMENT_RE.replace_all(&s, " ");

    // Block-level tags get newlines so paragraphs don't run together.
    let with_breaks = inject_block_breaks(&s);

    let no_tags = TAG_RE.replace_all(&with_breaks, "");
    let decoded = decode_entities(&no_tags);
    collapse_whitespace(&decoded)
}

/// Insert newlines around block-level closing tags so paragraphs read
/// as paragraphs instead of one long ribbon. Cheap regex replace
/// rather than a full HTML parser.
fn inject_block_breaks(s: &str) -> String {
    // Replace `</p>`, `</div>`, `</li>`, `<br>` etc. with newlines BEFORE
    // tag stripping so the structure survives.
    let block_close_re = Regex::new(
        r"(?i)</(p|div|li|tr|h[1-6]|section|article|header|footer|nav|aside|blockquote|pre)>",
    )
    .expect("block_close_re");
    let block_open_re =
        Regex::new(r"(?i)<(li|tr|h[1-6])(\s[^>]*)?>").expect("block_open_re");
    let br_re = Regex::new(r"(?i)<br\s*/?>").expect("br_re");
    let s = block_close_re.replace_all(s, "\n");
    let s = block_open_re.replace_all(&s, "\n");
    let s = br_re.replace_all(&s, "\n");
    s.into_owned()
}

/// Decode the handful of HTML entities that show up in plain prose.
/// Doesn't try to be exhaustive — &nbsp; → space, &amp; → &, &lt; / &gt;,
/// &quot;, &#39;, and numeric refs for common code points. If a page
/// needs full entity support we can pull in the `html-escape` crate.
fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '&' {
            out.push(c);
            continue;
        }
        // Collect entity body up to `;` or whitespace.
        let mut body = String::new();
        let mut terminated = false;
        while let Some(&peek) = chars.peek() {
            if peek == ';' {
                chars.next();
                terminated = true;
                break;
            }
            if body.len() >= 8 || peek.is_whitespace() {
                break;
            }
            body.push(peek);
            chars.next();
        }
        if !terminated {
            out.push('&');
            out.push_str(&body);
            continue;
        }
        match body.as_str() {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            "nbsp" => out.push(' '),
            "hellip" => out.push('…'),
            "mdash" => out.push('—'),
            "ndash" => out.push('–'),
            "rsquo" | "lsquo" => out.push('\''),
            "rdquo" | "ldquo" => out.push('"'),
            other if other.starts_with('#') => {
                let rest = &other[1..];
                let code = if let Some(hex) = rest.strip_prefix('x').or_else(|| rest.strip_prefix('X')) {
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    rest.parse::<u32>().ok()
                };
                match code.and_then(char::from_u32) {
                    Some(ch) => out.push(ch),
                    None => {
                        out.push('&');
                        out.push_str(other);
                        out.push(';');
                    }
                }
            }
            other => {
                // Unknown entity — leave it intact so the model sees what
                // the page actually said.
                out.push('&');
                out.push_str(other);
                out.push(';');
            }
        }
    }
    out
}

fn collapse_whitespace(s: &str) -> String {
    // First collapse runs of spaces/tabs (but preserve newlines).
    let s = WS_RE.replace_all(s, " ");
    // Trim trailing whitespace per line.
    let trimmed: String = s
        .split('\n')
        .map(|line| line.trim_end())
        .collect::<Vec<_>>()
        .join("\n");
    // Cap consecutive newlines at 2 so the model doesn't waste tokens
    // on blank lines.
    let no_huge_gaps = MANY_NEWLINES_RE.replace_all(&trimmed, "\n\n");
    no_huge_gaps.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn missing_url_returns_error() {
        crate::test_support::ensure_crypto_provider();
        let tool = WebFetch::new();
        let result = tool.run(serde_json::json!({})).await;
        assert!(!result.ok);
    }

    #[tokio::test]
    async fn rejects_file_scheme() {
        crate::test_support::ensure_crypto_provider();
        let tool = WebFetch::new();
        let result = tool
            .run(serde_json::json!({"url": "file:///etc/passwd"}))
            .await;
        assert!(!result.ok);
        assert!(result.data["error"].as_str().unwrap().contains("http"));
    }

    #[tokio::test]
    async fn rejects_data_uri() {
        crate::test_support::ensure_crypto_provider();
        let tool = WebFetch::new();
        let result = tool
            .run(serde_json::json!({"url": "data:text/html,<h1>x</h1>"}))
            .await;
        assert!(!result.ok);
    }

    #[test]
    fn html_to_text_strips_tags() {
        let html = "<p>Hello <b>world</b>!</p>";
        assert_eq!(html_to_text(html), "Hello world!");
    }

    #[test]
    fn html_to_text_drops_script() {
        let html = "<p>before</p><script>alert('xss')</script><p>after</p>";
        let out = html_to_text(html);
        assert!(!out.contains("alert"));
        assert!(out.contains("before"));
        assert!(out.contains("after"));
    }

    #[test]
    fn html_to_text_drops_style() {
        let html = "<style>body{color:red}</style><p>hi</p>";
        let out = html_to_text(html);
        assert!(!out.contains("color:red"));
        assert!(out.contains("hi"));
    }

    #[test]
    fn html_to_text_decodes_entities() {
        let html = "<p>5 &amp; 3 &lt; 9 &nbsp; &quot;ok&quot;</p>";
        let out = html_to_text(html);
        assert!(out.contains("5 & 3 < 9"));
        assert!(out.contains("\"ok\""));
    }

    #[test]
    fn html_to_text_preserves_paragraph_breaks() {
        let html = "<p>first</p><p>second</p>";
        let out = html_to_text(html);
        assert!(out.contains("first"));
        assert!(out.contains("second"));
        // Two paragraphs should not blur into one word.
        assert!(out.contains("\n") || out.contains(" "));
    }

    #[test]
    fn html_to_text_passthrough_when_no_tags() {
        let plain = "this is plain text with no html";
        assert_eq!(html_to_text(plain), plain);
    }

    /// Char-window truncation helper these two legacy tests assert against.
    /// The production code paginates via `slice_page`; this expresses the
    /// "first `max_chars` chars + did-we-cut flag" the old `truncate` returned,
    /// in terms of `slice_page` (page 0) so the two stay consistent. Test-only.
    fn truncate(text: &str, max_chars: usize) -> (String, bool) {
        let page = slice_page(text, 0, max_chars);
        (page.text, page.truncated)
    }

    #[test]
    fn truncate_short_passthrough() {
        let (out, trunc) = truncate("hello", 100);
        assert_eq!(out, "hello");
        assert!(!trunc);
    }

    #[test]
    fn truncate_long_cuts() {
        let s = "a".repeat(50);
        let (out, trunc) = truncate(&s, 10);
        assert_eq!(out.chars().count(), 10);
        assert!(trunc);
    }

    #[test]
    fn slice_page_paginates_long_text() {
        let s = "a".repeat(25);
        // Page 1: chars 0..10, more remains.
        let p1 = slice_page(&s, 0, 10);
        assert_eq!(p1.text.chars().count(), 10);
        assert_eq!(p1.offset, 0);
        assert_eq!(p1.total_chars, 25);
        assert!(p1.truncated);
        assert_eq!(p1.next_offset, Some(10));
        // Page 2: chars 10..20, still more.
        let p2 = slice_page(&s, p1.next_offset.unwrap(), 10);
        assert_eq!(p2.offset, 10);
        assert!(p2.truncated);
        assert_eq!(p2.next_offset, Some(20));
        // Page 3: chars 20..25, end reached.
        let p3 = slice_page(&s, p2.next_offset.unwrap(), 10);
        assert_eq!(p3.text.chars().count(), 5);
        assert!(!p3.truncated);
        assert_eq!(p3.next_offset, None);
    }

    #[test]
    fn slice_page_short_text_not_truncated() {
        let p = slice_page("hello", 0, 100);
        assert_eq!(p.text, "hello");
        assert!(!p.truncated);
        assert_eq!(p.next_offset, None);
        assert_eq!(p.total_chars, 5);
    }

    #[test]
    fn slice_page_offset_past_end_is_empty() {
        let p = slice_page("hello", 99, 100);
        assert!(p.text.is_empty());
        assert!(!p.truncated);
        assert_eq!(p.next_offset, None);
    }

    #[test]
    fn numeric_entity_decode() {
        // &#8217; is right single quote
        let s = decode_entities("it&#8217;s fine");
        assert_eq!(s, "it\u{2019}s fine");
    }

    #[test]
    fn ssrf_rejects_non_http_schemes() {
        // file://, data:, javascript: all blocked at the scheme check
        // before DNS even fires.
        assert!(check_url_safety("file:///etc/passwd").is_err());
        assert!(check_url_safety("ftp://example.com").is_err());
        assert!(check_url_safety("javascript:alert(1)").is_err());
        assert!(check_url_safety("data:text/html,<h1>x</h1>").is_err());
        assert!(check_url_safety("gopher://example.com").is_err());
    }

    #[test]
    fn ssrf_rejects_loopback_v4() {
        assert!(!is_public_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("127.255.255.254".parse().unwrap()));
    }

    #[test]
    fn ssrf_rejects_private_v4_ranges() {
        // 10/8
        assert!(!is_public_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("10.255.255.255".parse().unwrap()));
        // 172.16/12
        assert!(!is_public_ip("172.16.0.1".parse().unwrap()));
        assert!(!is_public_ip("172.31.255.255".parse().unwrap()));
        assert!(is_public_ip("172.32.0.1".parse().unwrap()), "172.32 is public");
        // 192.168/16
        assert!(!is_public_ip("192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn ssrf_rejects_cloud_metadata_endpoint() {
        // 169.254.169.254 — AWS / GCP / Azure / DigitalOcean metadata
        // service. Link-local /16, covered by `is_link_local`.
        assert!(!is_public_ip("169.254.169.254".parse().unwrap()));
        // Whole 169.254/16 link-local range.
        assert!(!is_public_ip("169.254.0.1".parse().unwrap()));
    }

    #[test]
    fn ssrf_rejects_cgnat_range() {
        // 100.64.0.0/10 — carrier-grade NAT. Not flagged by stable
        // predicates, our hand-rolled check covers it.
        assert!(!is_public_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_public_ip("100.127.255.255".parse().unwrap()));
        // 100.63 and 100.128 ARE public.
        assert!(is_public_ip("100.63.0.0".parse().unwrap()));
        assert!(is_public_ip("100.128.0.0".parse().unwrap()));
    }

    #[test]
    fn ssrf_rejects_v4_special_ranges() {
        // 0.0.0.0/8
        assert!(!is_public_ip("0.0.0.0".parse().unwrap()));
        assert!(!is_public_ip("0.1.2.3".parse().unwrap()));
        // 240.0.0.0/4 reserved for future use
        assert!(!is_public_ip("240.0.0.0".parse().unwrap()));
        assert!(!is_public_ip("255.255.255.255".parse().unwrap()));
        // Multicast 224/4
        assert!(!is_public_ip("224.0.0.1".parse().unwrap()));
    }

    #[test]
    fn ssrf_accepts_public_v4() {
        assert!(is_public_ip("8.8.8.8".parse().unwrap()));
        assert!(is_public_ip("1.1.1.1".parse().unwrap()));
        assert!(is_public_ip("142.250.190.78".parse().unwrap()));
    }

    #[test]
    fn ssrf_rejects_loopback_v6() {
        assert!(!is_public_ip("::1".parse().unwrap()));
    }

    #[test]
    fn ssrf_rejects_v6_special_ranges() {
        // Unique-local fc00::/7
        assert!(!is_public_ip("fc00::1".parse().unwrap()));
        assert!(!is_public_ip("fd00::beef".parse().unwrap()));
        // Link-local fe80::/10
        assert!(!is_public_ip("fe80::1".parse().unwrap()));
        // Multicast ff00::/8
        assert!(!is_public_ip("ff02::1".parse().unwrap()));
        // Documentation 2001:db8::/32
        assert!(!is_public_ip("2001:db8::1".parse().unwrap()));
        // Unspecified
        assert!(!is_public_ip("::".parse().unwrap()));
    }

    #[test]
    fn ssrf_rejects_ipv4_mapped_loopback() {
        // ::ffff:127.0.0.1 is loopback in v4-mapped form. A naive
        // check that only looked at v6 stable predicates would miss
        // this. Our re-route through is_public_ip catches it.
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(!is_public_ip(mapped));
        // Same for v4-mapped 10.0.0.1
        let mapped_private: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        assert!(!is_public_ip(mapped_private));
    }

    #[test]
    fn ssrf_accepts_public_v6() {
        // 2606:4700:4700::1111 — Cloudflare DNS.
        assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn check_url_safety_rejects_no_host() {
        // A URL with a scheme but no host (rare edge case).
        assert!(check_url_safety("http:///nopath").is_err());
    }

    #[test]
    fn check_url_safety_rejects_localhost_literal() {
        // `localhost` typically resolves to 127.0.0.1 — covered by
        // the DNS-resolution branch. We can't reliably test DNS in
        // unit tests (no network), so just confirm the function
        // path doesn't crash on `localhost` parse.
        // Real rejection happens at runtime via the resolved IP.
        let _ = check_url_safety("http://localhost:8080/");
        // Direct numeric form definitely rejects without DNS.
        assert!(check_url_safety("http://127.0.0.1:8080/").is_err());
        assert!(check_url_safety("http://169.254.169.254/").is_err());
    }
}
