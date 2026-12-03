//! # Architecture
//!
//! The `Tool` impl (`WebSearch`) is a thin wrapper around a
//! [`WebSearchClient`] trait object. Two implementations ship:
//!
//! - [`MockSearchClient`] — returns 2-3 canned results matching the
//!   documented response shape. Default in dev/test so the whole
//!   agent-loop pipeline runs offline.
//! - [`OauthSearchClient`] — real HTTP client against the OAuth
//!   proxy. Reads tokens from the keyring per call.
//!
//!
//!
//! The default is now [`HybridSearchClient`]: run the search from the USER'S own
//! machine/network first ([`DeviceSearchClient`], DuckDuckGo's keyless HTML
//! endpoint), falling back to the server SearXNG proxy ([`OauthSearchClient`])
//! when the device can't reach it. Rationale: routing every user's queries
//! through the server's shared SearXNG IP (VPS or residential proxy) trips
//! CAPTCHAs under aggregate load — the "fails at times" problem. A query from the
//! user's own fresh IP behaves exactly like them searching in their own browser
//! and rarely trips anything.
//!
//! **This deliberately RETIRES the older "never DuckDuckGo, ever" stance** (which,
//! in practice, the server path already violated — it falls back to DDG + public
//! SearXNG). On-device DDG is a third-party backend, but it runs on the user's
//! network, not ours. Set `CYBERNEUROVA_WEB_SEARCH_URL=server` to force the old
//! server-only SearXNG behavior, or `=device` for on-device only.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};

use super::{Tool, ToolResult};

// ---------------------------------------------------------------------------
// Public types: SearchResult + error
// ---------------------------------------------------------------------------

/// One result row. Matches the documented response shape exactly so
/// the mock and the real client are interchangeable downstream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SearchResult {
    pub title: String,
    pub url: String,
    pub snippet: String,
    /// 1-based rank from the search backend.
    pub position: u32,
}

/// Errors a [`WebSearchClient`] can surface. Tool wrappers map these
/// to user-facing strings or feed them back to the model as
/// `<tool_result ok="false">`.
#[derive(Debug, Clone, thiserror::Error)]
pub enum SearchClientError {
    #[error("authentication expired")]
    AuthExpired,
    #[error("rate limited (retry in {retry_after_seconds:?}s): {message}")]
    RateLimited {
        message: String,
        retry_after_seconds: Option<u64>,
    },
    #[error("bad request ({status}): {body}")]
    BadRequest { status: u16, body: String },
    #[error("server error ({status}): {body}")]
    ServerError { status: u16, body: String },
    #[error("transport error: {0}")]
    Transport(String),
}

// ---------------------------------------------------------------------------
// WebSearchClient trait
// ---------------------------------------------------------------------------

#[async_trait::async_trait]
pub trait WebSearchClient: Send + Sync + std::fmt::Debug {
    /// Run a search. `limit` is a soft hint; backends may return
    /// fewer results.
    async fn search(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<SearchResult>, SearchClientError>;

    /// Short backend label for the `source` field in tool results and
    /// log lines. e.g. `"mock"`, `"searxng-local"`, `"oauth-proxy"`.
    fn source_label(&self) -> &'static str;
}

// ---------------------------------------------------------------------------
// Env-var-driven factory
// ---------------------------------------------------------------------------

/// Default endpoint for the OAuth web-search proxy. Lives at the
/// production cyberneurova.ai base alongside every other
/// `/api/oauth/v1/*` route. Override via `CYBERNEUROVA_WEB_SEARCH_URL`
/// for staging / dev / mock.
pub const DEFAULT_WEB_SEARCH_URL: &str =
    "https://cyberneurova.ai/api/oauth/v1/web_search";

/// Build the default search client based on `CYBERNEUROVA_WEB_SEARCH_URL`:
///
/// | Value             | Client                                    |
/// |-------------------|-------------------------------------------|
/// | unset / empty     | [`OauthSearchClient`] → production URL    |
/// | `mock` / `stub`   | [`MockSearchClient`] (explicit opt-in)    |
/// | `http(s)://...`   | [`OauthSearchClient`] pointed at URL      |
///
///
/// The explicit `mock` / `stub` values keep the offline-demo path
/// alive for devs (e.g. to render the UI without network access);
/// they log a WARN so production deployments accidentally setting
/// these are obvious.
pub fn default_search_client() -> Box<dyn WebSearchClient> {
    let var = std::env::var("CYBERNEUROVA_WEB_SEARCH_URL").ok();
    match var.as_deref() {
        Some(explicit)
            if explicit.eq_ignore_ascii_case("mock")
                || explicit.eq_ignore_ascii_case("stub") =>
        {
            log::warn!(
                "[cyberneurova::tools::WebSearch] CYBERNEUROVA_WEB_SEARCH_URL={explicit:?} \
                 -> using MockSearchClient with FAKE canned results. Do NOT use in production."
            );
            Box::new(MockSearchClient::default())
        }
        // `device` → search ONLY on the user's own network (no server). `server`
        // → the old server-only SearXNG proxy. Both are for testing / opt-out.
        Some(v) if v.eq_ignore_ascii_case("device") => {
            log::info!("[cyberneurova::tools::WebSearch] using DeviceSearchClient (on-device only)");
            Box::new(DeviceSearchClient::new())
        }
        Some(v) if v.eq_ignore_ascii_case("server") => {
            log::info!(
                "[cyberneurova::tools::WebSearch] using OauthSearchClient -> {DEFAULT_WEB_SEARCH_URL} (server-only)"
            );
            Box::new(OauthSearchClient::new(DEFAULT_WEB_SEARCH_URL.to_string()))
        }
        Some(url) if !url.is_empty() => {
            log::info!(
                "[cyberneurova::tools::WebSearch] using OauthSearchClient -> {url} (overridden)"
            );
            Box::new(OauthSearchClient::new(url.to_string()))
        }
        _ => {
            // DEFAULT: run search on the USER'S network first (their fresh IP, so a
            // single user's volume doesn't share the server's CAPTCHA-prone IP —
            // the "residential fails at times" problem), with the server SearXNG
            // proxy as a fallback when the device path errors or comes up empty.
            log::info!(
                "[cyberneurova::tools::WebSearch] using HybridSearchClient (on-device first, server fallback)"
            );
            Box::new(HybridSearchClient::new())
        }
    }
}

// ---------------------------------------------------------------------------
// DeviceSearchClient — search on the USER'S own network
// ---------------------------------------------------------------------------

/// Runs the search from the user's own machine/network (their IP) instead of
/// funnelling every user's queries through the server's shared SearXNG IP (which
/// gets CAPTCHA'd under aggregate load — the "VPS/residential fails at times"
/// problem). Queries DuckDuckGo's **keyless HTML endpoint** and parses the result
/// list. This is a client-side third-party search backend (a deliberate reversal
/// of the older "never DuckDuckGo" stance — see the module doc): the query runs on
/// the user's network exactly as if they searched in their own browser, and the
/// server SearXNG proxy remains available as the fallback ([`HybridSearchClient`]).
#[derive(Debug, Clone)]
pub struct DeviceSearchClient {
    http: reqwest::Client,
    endpoint: String,
}

impl Default for DeviceSearchClient {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceSearchClient {
    pub fn new() -> Self {
        // A real-browser-ish UA — DuckDuckGo's HTML endpoint serves an empty page
        // to obviously-bot user-agents.
        let http = reqwest::Client::builder()
            .user_agent(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            )
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            endpoint: "https://html.duckduckgo.com/html/".to_string(),
        }
    }
}

#[async_trait::async_trait]
impl WebSearchClient for DeviceSearchClient {
    async fn search(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<SearchResult>, SearchClientError> {
        if query.trim().is_empty() {
            return Ok(Vec::new());
        }
        // DDG's HTML endpoint serves a 202 "challenge" landing page (no results)
        // to requests that don't look browser-enough. reqwest sends far fewer
        // headers than a browser by default, so send the ones DDG keys on.
        let response = self
            .http
            .post(&self.endpoint)
            .header(
                "Accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            )
            .header("Accept-Language", "en-US,en;q=0.9")
            .header("Referer", "https://duckduckgo.com/")
            .header("Origin", "https://duckduckgo.com")
            .form(&[("q", query), ("kl", "us-en"), ("kp", "-2")])
            .send()
            .await
            .map_err(|e| SearchClientError::Transport(e.to_string()))?;
        let status = response.status();
        if status.as_u16() == 429 {
            return Err(SearchClientError::RateLimited {
                message: "duckduckgo rate limited this device".into(),
                retry_after_seconds: None,
            });
        }
        if !status.is_success() {
            return Err(SearchClientError::ServerError {
                status: status.as_u16(),
                body: "duckduckgo html endpoint non-2xx".into(),
            });
        }
        let html = response
            .text()
            .await
            .map_err(|e| SearchClientError::Transport(format!("read body: {e}")))?;
        let results = parse_ddg_html(&html, limit);
        // DDG's own "No results found for …" page is a real answer, not a block.
        if results.is_empty() && html.contains("no-results__message") {
            return Ok(Vec::new());
        }
        // A 0-result page with no result markers is DDG's anomaly/challenge page
        // (it 202s a landing page), not a genuine "no matches". Surface it as a
        // soft error so HybridSearchClient falls back to the server instead of
        // reporting an empty search.
        if results.is_empty() && !html.contains("result__a") {
            return Err(SearchClientError::Transport(
                "duckduckgo returned a challenge/anomaly page (no results markup)".into(),
            ));
        }
        Ok(results)
    }

    fn source_label(&self) -> &'static str {
        "device-ddg"
    }
}

/// Parse DuckDuckGo's HTML results page into [`SearchResult`]s. DDG wraps each hit
/// in `<a class="result__a" href="//duckduckgo.com/l/?uddg=<encoded real url>">`
/// followed by an `<a class="result__snippet">`. We pull the links in order, map
/// each to its snippet by index, decode the `uddg` redirect to the real URL, and
/// strip inline tags/entities from the title + snippet.
fn parse_ddg_html(html: &str, limit: usize) -> Vec<SearchResult> {
    let a_re = Regex::new(r#"(?is)<a[^>]*class="result__a"[^>]*href="([^"]*)"[^>]*>(.*?)</a>"#)
        .expect("DDG result__a regex");
    let snip_re = Regex::new(r#"(?is)<a[^>]*class="result__snippet"[^>]*>(.*?)</a>"#)
        .expect("DDG result__snippet regex");

    let snippets: Vec<String> = snip_re
        .captures_iter(html)
        .map(|c| strip_tags(&c[1]))
        .collect();

    let mut out: Vec<SearchResult> = Vec::new();
    for (i, cap) in a_re.captures_iter(html).enumerate() {
        if out.len() >= limit {
            break;
        }
        let url = decode_ddg_href(&cap[1]);
        let title = strip_tags(&cap[2]);
        if url.is_empty() || title.is_empty() {
            continue;
        }
        let snippet = snippets.get(i).cloned().unwrap_or_default();
        let position = (out.len() + 1) as u32;
        out.push(SearchResult {
            title,
            url,
            snippet,
            position,
        });
    }
    out
}

/// DDG result hrefs are redirect wrappers `//duckduckgo.com/l/?uddg=<pct-encoded
/// target>&rut=…`. Extract + percent-decode the `uddg` target; fall back to the
/// href as-is (protocol-relative → https) if there's no `uddg`.
fn decode_ddg_href(href: &str) -> String {
    let h = html_entity_decode(href);
    if let Some(idx) = h.find("uddg=") {
        let rest = &h[idx + "uddg=".len()..];
        let end = rest.find('&').unwrap_or(rest.len());
        return percent_decode(&rest[..end]);
    }
    if let Some(stripped) = h.strip_prefix("//") {
        format!("https://{stripped}")
    } else {
        h
    }
}

/// Minimal `application/x-www-form-urlencoded`-style percent decoder (`%XX` +
/// `+`→space). Avoids pulling a url/percent-encoding crate for this one use.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let Ok(b) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Strip HTML tags and decode the handful of entities DDG emits, leaving plain
/// text for a title/snippet.
fn strip_tags(s: &str) -> String {
    let tag_re = Regex::new(r"<[^>]+>").expect("tag strip regex");
    html_entity_decode(&tag_re.replace_all(s, ""))
        .trim()
        .to_string()
}

fn html_entity_decode(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

/// The query without exact-phrase quotes or `OR`, so the words can match loosely.
fn relax_query(query: &str) -> String {
    query
        .replace('"', " ")
        .split_whitespace()
        .filter(|w| *w != "OR")
        .collect::<Vec<_>>()
        .join(" ")
}

/// The query's searchable words: lowercase, 3+ chars, not a filler word or operator.
fn query_terms(query: &str) -> Vec<String> {
    const SKIP: &[&str] = &[
        "the", "and", "for", "with", "from", "what", "how", "are", "was", "this", "that",
        "site", "not", "who", "why", "when", "does", "can", "into",
    ];
    query
        .split(|c: char| !c.is_alphanumeric())
        .map(|w| w.to_lowercase())
        .filter(|w| w.chars().count() >= 3 && !SKIP.contains(&w.as_str()))
        .collect()
}

/// Drop results that share no query word in their title, snippet or URL.
fn keep_relevant(query: &str, results: Vec<SearchResult>) -> Vec<SearchResult> {
    let terms = query_terms(query);
    // Scripts written without spaces (CJK, Thai…) don't split into words here, so a
    // whole phrase would have to match verbatim: don't judge those.
    if terms.is_empty() || !query.is_ascii() {
        return results;
    }
    let mut kept: Vec<SearchResult> = results
        .into_iter()
        .filter(|r| {
            let hay = format!("{} {} {}", r.title, r.snippet, r.url).to_lowercase();
            terms.iter().any(|t| hay.contains(t.as_str()))
        })
        .collect();
    for (i, r) in kept.iter_mut().enumerate() {
        r.position = (i + 1) as u32;
    }
    kept
}

// ---------------------------------------------------------------------------
// HybridSearchClient — on-device first, server fallback
// ---------------------------------------------------------------------------

/// The default production client: try [`DeviceSearchClient`] (the user's own
/// network) first; if it errors OR returns no results, fall back to the server's
/// SearXNG proxy ([`OauthSearchClient`]). This gives the reliability of per-user
/// IPs without losing the server path when the device can't reach DDG (offline,
/// corporate proxy, transient block).
#[derive(Debug)]
pub struct HybridSearchClient {
    device: DeviceSearchClient,
    server: OauthSearchClient,
}

impl Default for HybridSearchClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HybridSearchClient {
    pub fn new() -> Self {
        Self {
            device: DeviceSearchClient::new(),
            server: OauthSearchClient::new(DEFAULT_WEB_SEARCH_URL.to_string()),
        }
    }

    /// Pre-configure the server fallback's access token for environments
    /// without a keyring (web/server runs). The on-device path is still tried
    /// first; the server path uses this token instead of the keyring.
    pub fn with_server_token(mut self, token: String) -> Self {
        self.server = self.server.with_token(token);
        self
    }

    /// Like [`Self::with_server_token`], but asks for the token on each search,
    /// so a run that outlives one access token keeps searching.
    pub fn with_server_token_source(mut self, source: TokenSource) -> Self {
        self.server = self.server.with_token_source(source);
        self
    }
}

#[async_trait::async_trait]
impl WebSearchClient for HybridSearchClient {
    async fn search(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<SearchResult>, SearchClientError> {
        let device_ok = match self.device.search(query, limit).await {
            Ok(results) if !results.is_empty() => return Ok(results),
            Ok(_empty) => true,
            Err(e) => {
                log::warn!("[cyberneurova::tools::WebSearch] on-device search failed ({e})");
                false
            }
        };
        // An exact-phrase / OR query that matched nothing: the same words without the
        // operators usually do (seen live: a quoted chemical name → 0, unquoted → 10).
        let relaxed = relax_query(query);
        if device_ok && relaxed != query {
            if let Ok(results) = self.device.search(&relaxed, limit).await {
                if !results.is_empty() {
                    return Ok(results);
                }
            }
        }
        log::info!("[cyberneurova::tools::WebSearch] no on-device results; falling back to server");
        // The server can answer a query it couldn't match with unrelated pages; a
        // page sharing no word with the query is noise the model would act on.
        let results = self.server.search(query, limit).await?;
        Ok(keep_relevant(query, results))
    }

    fn source_label(&self) -> &'static str {
        "hybrid-device-first"
    }
}

// ---------------------------------------------------------------------------
// UnavailableSearchClient
// ---------------------------------------------------------------------------

/// Fail-closed client used in release builds when no
/// `CYBERNEUROVA_WEB_SEARCH_URL` is set. Every call returns
/// [`SearchClientError::Transport`] with a "search endpoint not
/// configured" message. The agent loop then surfaces a
/// `ToolResult { ok: false }` to the model, which sees "search
/// unavailable" and falls back to answering from background
/// knowledge — instead of being fed fabricated mock data passed
/// off as real findings.
#[derive(Debug, Default, Clone)]
pub struct UnavailableSearchClient;

#[async_trait::async_trait]
impl WebSearchClient for UnavailableSearchClient {
    async fn search(
        &self,
        _query: &str,
        _limit: usize,
    ) -> Result<Vec<SearchResult>, SearchClientError> {
        Err(SearchClientError::Transport(
            "WebSearch endpoint not configured. Set CYBERNEUROVA_WEB_SEARCH_URL \
             to the OAuth proxy URL once the server ships `/api/oauth/v1/web_search`."
                .into(),
        ))
    }

    fn source_label(&self) -> &'static str {
        "unavailable"
    }
}

// ---------------------------------------------------------------------------
// MockSearchClient
// ---------------------------------------------------------------------------

/// Returns 2-3 hardcoded results matching the documented OAuth-proxy
/// response shape. Used by the integration test as the deterministic
/// stand-in for the real backend. Behavior:
///
/// - Empty query → empty results (real backend would too).
/// - Query containing `CVE-YYYY-NNNN` → three CVE-shaped results
///   (NVD, VulnCheck, github PoC) so the CVE-triage path is
///   exercised end-to-end.
/// - Anything else → two generic mock results.
#[derive(Debug, Clone, Default)]
pub struct MockSearchClient;

impl MockSearchClient {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait::async_trait]
impl WebSearchClient for MockSearchClient {
    async fn search(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<SearchResult>, SearchClientError> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let results = canned_results(trimmed);
        let take = limit.min(results.len());
        Ok(results.into_iter().take(take).collect())
    }

    fn source_label(&self) -> &'static str {
        "mock"
    }
}

fn canned_results(query: &str) -> Vec<SearchResult> {
    if let Some(cve_id) = extract_cve_id(query) {
        return vec![
            SearchResult {
                position: 1,
                title: format!("NVD - {cve_id}"),
                url: format!("https://nvd.nist.gov/vuln/detail/{cve_id}"),
                snippet: format!(
                    "[MOCK] Mitre/NVD entry for {cve_id}: CVSS, CWE, affected versions, references."
                ),
            },
            SearchResult {
                position: 2,
                title: format!("VulnCheck advisory for {cve_id}"),
                url: format!("https://vulncheck.com/cve/{cve_id}"),
                snippet: "[MOCK] VulnCheck advisory including EPSS score + known-exploited tag."
                    .into(),
            },
            SearchResult {
                position: 3,
                title: format!("{cve_id} PoC repositories - github.com"),
                url: format!("https://github.com/search?q={cve_id}+PoC"),
                snippet: format!("[MOCK] Public exploit / PoC repositories tagged with {cve_id}."),
            },
        ];
    }
    vec![
        SearchResult {
            position: 1,
            title: format!("Mock result 1 for {query}"),
            url: "https://example.invalid/mock/1".into(),
            snippet: format!(
                "[MOCK] Stub WebSearch hit. Real search proxy ships later. Query={query}"
            ),
        },
        SearchResult {
            position: 2,
            title: format!("Mock result 2 for {query}"),
            url: "https://example.invalid/mock/2".into(),
            snippet: "[MOCK] Second canned snippet for offline pipeline tests.".into(),
        },
    ]
}

/// Best-effort CVE id extractor. Looks for `CVE-YYYY-NNNNN` (case
/// insensitive). Returns `None` if no match.
fn extract_cve_id(s: &str) -> Option<String> {
    let upper = s.to_uppercase();
    let upper_bytes = upper.as_bytes();
    let needle = b"CVE-";
    let mut i = 0;
    while i + 4 < upper_bytes.len() {
        if &upper_bytes[i..i + 4] == needle {
            let mut j = i + 4;
            let year_start = j;
            while j < upper_bytes.len() && upper_bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j - year_start == 4 && j < upper_bytes.len() && upper_bytes[j] == b'-' {
                let id_start = j + 1;
                let mut k = id_start;
                while k < upper_bytes.len() && upper_bytes[k].is_ascii_digit() {
                    k += 1;
                }
                if k - id_start >= 4 {
                    return Some(upper[i..k].to_string());
                }
            }
        }
        i += 1;
    }
    None
}

// ---------------------------------------------------------------------------
// OauthSearchClient
// ---------------------------------------------------------------------------

/// - **Scope** (`read:chats` vs `read:web`): the bearer token already
///   carries the scope; we send it as-is. No code change here.
/// - **Rate-limit 429 shape**: parsed in [`parse_error`] — one branch.
/// - **Response field naming**: `results` array of `{title, url,
///   snippet, position}` — one struct, change `#[serde(rename)]` if
///   they pick different keys.
/// A host's way to get a current access token, asked on each search. `None`
/// means the person has no token now (signed out).
#[derive(Clone)]
pub struct TokenSource(Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Option<String>> + Send>> + Send + Sync>);

impl TokenSource {
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<String>> + Send + 'static,
    {
        Self(Arc::new(move || Box::pin(f())))
    }
}

impl std::fmt::Debug for TokenSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenSource")
    }
}

#[derive(Debug, Clone)]
pub struct OauthSearchClient {
    http: reqwest::Client,
    endpoint_url: String,
    /// A pre-configured access token (server/unattended runs that have no keyring).
    token: Option<String>,
    /// Asked for a token on each search; wins over `token`.
    token_source: Option<TokenSource>,
}

impl OauthSearchClient {
    pub fn new(endpoint_url: String) -> Self {
        let http = reqwest::Client::builder()
            .user_agent(format!(
                "CyberNeurova-Desktop/{} (WebSearch)",
                env!("CARGO_PKG_VERSION")
            ))
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap_or_else(|e| {
                log::warn!(
                    "[cyberneurova::tools::OauthSearchClient] client build failed: {e}; \
                     falling back to reqwest::Client::default()"
                );
                reqwest::Client::new()
            });
        Self { http, endpoint_url, token: None, token_source: None }
    }

    /// Supply a pre-configured access token for environments without a keyring
    /// (web/server runs). When set, the keyring path is never tried.
    pub fn with_token(mut self, token: String) -> Self {
        self.token = Some(token);
        self
    }

    /// Ask `source` for the token on each search (no keyring is ever tried).
    pub fn with_token_source(mut self, source: TokenSource) -> Self {
        self.token_source = Some(source);
        self
    }
}

/// Wire shape for the OAuth proxy request body.
#[derive(Debug, Serialize)]
struct SearchRequest<'a> {
    query: &'a str,
    limit: usize,
}

/// Wire shape for the OAuth proxy response. Matches the queued doc:
///
/// ```jsonc
/// { "query": "...", "results": [{title,url,snippet,position}], "source": "searxng-local" }
/// ```
#[derive(Debug, Deserialize)]
struct SearchResponse {
    #[allow(dead_code)]
    query: Option<String>,
    results: Vec<SearchResult>,
    #[allow(dead_code)]
    source: Option<String>,
}

/// Wire shape for a 429 rate-limit body (per the documented shape).
#[derive(Debug, Deserialize)]
struct RateLimitBody {
    #[allow(dead_code)]
    error: Option<String>,
    retry_after_seconds: Option<u64>,
}

#[async_trait::async_trait]
impl WebSearchClient for OauthSearchClient {
    async fn search(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<SearchResult>, SearchClientError> {
        use crate::auth::TokenError;

        // Use a pre-configured token (server/unattended runs) if available;
        // otherwise fall back to the shared keyring cache.
        let access_token = if let Some(source) = &self.token_source {
            (source.0)().await.ok_or(SearchClientError::AuthExpired)?
        } else if let Some(t) = &self.token {
            t.clone()
        } else {
            // The shared token path: the in-memory cache, refreshed when near expiry.
            // Reading the keyring per search prompted a locked Linux keyring every
            // time, and sent an expired token once the hour was up.
            let (_, token) = tokio::task::spawn_blocking(crate::auth::get_fresh_access_token_blocking)
                .await
                .map_err(|e| SearchClientError::Transport(format!("token task: {e}")))?
                .map_err(|e| match e {
                    TokenError::AuthExpired => SearchClientError::AuthExpired,
                    TokenError::Network(m) => SearchClientError::Transport(m),
                })?;
            token
        };

        let body = SearchRequest { query, limit };
        let response = self
            .http
            .post(&self.endpoint_url)
            .bearer_auth(&access_token)
            .json(&body)
            .send()
            .await
            .map_err(|e| SearchClientError::Transport(e.to_string()))?;

        let status = response.status();
        if status.is_success() {
            let parsed: SearchResponse = response
                .json()
                .await
                .map_err(|e| SearchClientError::Transport(format!("decode: {e}")))?;
            return Ok(parsed.results);
        }
        Err(parse_error(status.as_u16(), response).await)
    }

    fn source_label(&self) -> &'static str {
        "oauth-proxy"
    }
}

/// Map a non-2xx response into a typed [`SearchClientError`]. Reads
/// the body once so we can surface diagnostic text for 4xx/5xx and
/// parse the `retry_after_seconds` field for 429.
async fn parse_error(status: u16, response: reqwest::Response) -> SearchClientError {
    let body = response.text().await.unwrap_or_default();
    match status {
        401 => SearchClientError::AuthExpired,
        429 => {
            let parsed: Option<RateLimitBody> = serde_json::from_str(&body).ok();
            let retry_after_seconds = parsed.as_ref().and_then(|p| p.retry_after_seconds);
            SearchClientError::RateLimited {
                message: body,
                retry_after_seconds,
            }
        }
        400..=499 => SearchClientError::BadRequest { status, body },
        500..=599 => SearchClientError::ServerError { status, body },
        _ => SearchClientError::Transport(format!("unexpected status {status}: {body}")),
    }
}

// ---------------------------------------------------------------------------
// WebSearch tool — thin wrapper over a WebSearchClient
// ---------------------------------------------------------------------------

/// `WebSearch` tool. Stateless; one instance per agent-loop run.
pub struct WebSearch {
    client: Box<dyn WebSearchClient>,
}

impl std::fmt::Debug for WebSearch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSearch")
            .field("source", &self.client.source_label())
            .finish()
    }
}

impl Default for WebSearch {
    fn default() -> Self {
        Self::new()
    }
}

impl WebSearch {
    /// Build the tool with the env-var-resolved default client.
    pub fn new() -> Self {
        Self {
            client: default_search_client(),
        }
    }

    /// Build the tool with an explicit client. Used by the agent-loop
    /// integration test to plug in [`MockSearchClient`] regardless of
    /// the env var.
    pub fn with_client(client: Box<dyn WebSearchClient>) -> Self {
        Self { client }
    }
}

#[async_trait::async_trait]
impl Tool for WebSearch {
    fn name(&self) -> &'static str {
        "WebSearch"
    }

    fn description(&self) -> &'static str {
        "Search the web via our self-hosted SearXNG. Returns top results with title, url, snippet, position."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"query": "<search query string, may include site: filters>", "limit": 10}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let query = match args.get("query").and_then(|v| v.as_str()) {
            Some(q) if !q.trim().is_empty() => q.trim().to_string(),
            _ => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({"error": "missing or empty 'query' arg"}),
                };
            }
        };
        let limit = args
            .get("limit")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(10)
            .clamp(1, 25);

        log::info!(
            "[cyberneurova::tools::WebSearch] query={query:?} limit={limit} source={}",
            self.client.source_label()
        );

        match self.client.search(&query, limit).await {
            Ok(results) if results.is_empty() => ToolResult {
                name: self.name().to_string(),
                ok: true,
                data: serde_json::json!({
                    "query": query,
                    "results": [],
                    "note": "No matching pages. Try fewer, broader words, without quotes; \
                             or fetch a known site's own search page with WebFetch.",
                    "source": self.client.source_label(),
                }),
            },
            Ok(results) => ToolResult {
                name: self.name().to_string(),
                ok: true,
                data: serde_json::json!({
                    "query": query,
                    "results": results,
                    "source": self.client.source_label(),
                }),
            },
            Err(err) => {
                log::warn!("[cyberneurova::tools::WebSearch] error: {err}");
                ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": err.to_string(),
                        "query": query,
                        "source": self.client.source_label(),
                    }),
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(title: &str, url: &str, snippet: &str) -> SearchResult {
        SearchResult { title: title.into(), url: url.into(), snippet: snippet.into(), position: 9 }
    }

    #[test]
    fn unrelated_server_results_are_dropped() {
        // Seen live: a quoted chemistry query came back with a YouTube channel and a
        // number fact, which the model then treated as findings.
        let q = r#""benzimidazo[1,2-b]pyrimidine" phenoxy inhibitor protein PDB"#;
        let kept = keep_relevant(q, vec![
            hit("YouTube Korea", "https://www.youtube.com/@YouTubeKorea", "official channel"),
            hit("Imidazo pyrimidine inhibitors", "https://pubs.acs.org/x", "a protein kinase inhibitor"),
            hit("6 (number)", "https://en.wikipedia.org/wiki/6", "smallest integer which is not"),
        ]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].position, 1);
        assert!(kept[0].url.contains("acs.org"));
    }

    #[tokio::test]
    #[ignore = "live: a quoted query DDG can't match exactly still finds related pages"]
    async fn live_quoted_query_relaxes_instead_of_junk() {
        crate::test_support::ensure_crypto_provider();
        let q = r#""benzimidazo[1,2-b]pyrimidine" phenoxy inhibitor protein PDB"#;
        let results = HybridSearchClient::new().search(q, 10).await.unwrap();
        assert!(!results.is_empty());
        let terms = query_terms(q);
        let related = results
            .iter()
            .filter(|r| {
                let hay = format!("{} {} {}", r.title, r.snippet, r.url).to_lowercase();
                terms.iter().any(|t| hay.contains(t.as_str()))
            })
            .count();
        assert!(related * 2 >= results.len(), "mostly unrelated: {results:#?}");
    }

    #[test]
    fn non_latin_queries_are_not_filtered() {
        let kept = keep_relevant("東京 天気", vec![hit("Tokyo weather", "https://x.jp", "")]);
        assert_eq!(kept.len(), 1);
    }

    #[test]
    fn relax_query_drops_quotes_and_or() {
        assert_eq!(relax_query(r#""a b" OR "c" d"#), "a b c d");
        assert_eq!(relax_query("plain words"), "plain words");
    }

    #[test]
    fn ddg_no_results_page_is_an_empty_answer() {
        let html = r#"<div class="no-results__message"><h1>No results found</h1></div>"#;
        assert!(parse_ddg_html(html, 10).is_empty());
        assert!(html.contains("no-results__message"));
    }

    #[tokio::test]
    async fn mock_client_cve_query_returns_three_results() {
        let client = MockSearchClient::new();
        let results = client.search("CVE-2024-12345 details", 10).await.unwrap();
        assert_eq!(results.len(), 3);
        assert_eq!(results[0].position, 1);
        assert!(results[0].url.contains("nvd.nist.gov"));
        assert!(results[1].url.contains("vulncheck"));
        assert!(results[2].url.contains("github.com"));
    }

    #[tokio::test]
    async fn mock_client_generic_query_returns_two_results() {
        let client = MockSearchClient::new();
        let results = client.search("openssl heartbleed", 10).await.unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].position, 1);
        assert_eq!(results[1].position, 2);
    }

    #[tokio::test]
    async fn mock_client_respects_limit() {
        let client = MockSearchClient::new();
        let results = client.search("CVE-2024-12345", 1).await.unwrap();
        assert_eq!(results.len(), 1);
    }

    #[tokio::test]
    async fn mock_client_empty_query_returns_empty() {
        let client = MockSearchClient::new();
        let results = client.search("   ", 10).await.unwrap();
        assert!(results.is_empty());
    }

    #[tokio::test]
    async fn tool_missing_query_returns_error() {
        let tool = WebSearch::with_client(Box::new(MockSearchClient::new()));
        let result = tool.run(serde_json::json!({})).await;
        assert!(!result.ok);
        assert!(result.data["error"].is_string());
    }

    #[tokio::test]
    async fn tool_passes_results_through_with_source_label() {
        let tool = WebSearch::with_client(Box::new(MockSearchClient::new()));
        let result = tool
            .run(serde_json::json!({"query": "CVE-2024-12345"}))
            .await;
        assert!(result.ok);
        assert_eq!(result.data["source"], "mock");
        let results = result.data["results"].as_array().unwrap();
        assert_eq!(results.len(), 3);
        assert_eq!(results[0]["position"], 1);
    }

    #[tokio::test]
    async fn tool_clamps_huge_limit() {
        let tool = WebSearch::with_client(Box::new(MockSearchClient::new()));
        // limit=999 should be clamped to 25 internally; mock has only 3
        // for CVE queries so we just check we got <= 3 with no panic.
        let result = tool
            .run(serde_json::json!({"query": "CVE-2024-12345", "limit": 999}))
            .await;
        assert!(result.ok);
        let results = result.data["results"].as_array().unwrap();
        assert!(results.len() <= 3);
    }

    #[test]
    fn extract_cve_id_basic() {
        assert_eq!(
            extract_cve_id("Look at CVE-2024-12345 today").as_deref(),
            Some("CVE-2024-12345")
        );
    }

    #[test]
    fn extract_cve_id_lowercase() {
        assert_eq!(
            extract_cve_id("cve-2024-12345").as_deref(),
            Some("CVE-2024-12345")
        );
    }

    #[test]
    fn extract_cve_id_none() {
        assert!(extract_cve_id("no vuln id here").is_none());
    }

    #[test]
    fn extract_cve_id_long_suffix() {
        assert_eq!(
            extract_cve_id("CVE-2024-1234567").as_deref(),
            Some("CVE-2024-1234567")
        );
    }

    #[test]
    fn search_result_serializes_to_documented_shape() {
        let r = SearchResult {
            title: "NVD - CVE-2024-XXXX".into(),
            url: "https://nvd.nist.gov/vuln/detail/CVE-2024-XXXX".into(),
            snippet: "An issue was discovered...".into(),
            position: 1,
        };
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["title"], "NVD - CVE-2024-XXXX");
        assert_eq!(json["position"], 1);
        assert_eq!(json["snippet"], "An issue was discovered...");
        assert!(json["url"].as_str().unwrap().starts_with("https://"));
    }

    #[test]
    fn default_factory_unset_picks_hybrid() {
        crate::test_support::ensure_crypto_provider();
        // Skip if the env var is already set in the test process
        // (CI / dev box may have configured it explicitly).
        if std::env::var("CYBERNEUROVA_WEB_SEARCH_URL").is_ok() {
            return;
        }
        // The default now runs on the user's network first (DeviceSearchClient),
        // server SearXNG as fallback → HybridSearchClient.
        let client = default_search_client();
        assert_eq!(client.source_label(), "hybrid-device-first");
    }

    #[test]
    fn parse_ddg_html_extracts_results_and_decodes_urls() {
        // A realistic slice of DuckDuckGo's HTML results page: redirect-wrapped
        // hrefs (`uddg=` percent-encoded), titles + snippets with inline <b> tags
        // and &amp; entities.
        let html = r##"
        <div class="result results_links results_links_deep web-result">
          <a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fdoc.rust-lang.org%2Fbook%2F&amp;rut=abc">The Rust <b>Programming</b> Language</a>
          <a class="result__snippet" href="//duckduckgo.com/l/?uddg=x">Learn Rust &amp; systems programming with the <b>official</b> book.</a>
        </div>
        <div class="result results_links results_links_deep web-result">
          <a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.rust-lang.org%2F&amp;rut=def">rust-lang.org</a>
          <a class="result__snippet">A language empowering everyone.</a>
        </div>
        "##;
        let results = parse_ddg_html(html, 10);
        assert_eq!(results.len(), 2, "should extract both results");
        assert_eq!(results[0].title, "The Rust Programming Language");
        assert_eq!(results[0].url, "https://doc.rust-lang.org/book/");
        assert!(results[0].snippet.contains("official book"));
        assert_eq!(results[0].position, 1);
        assert_eq!(results[1].url, "https://www.rust-lang.org/");
        assert_eq!(results[1].position, 2);
        // limit is honored
        assert_eq!(parse_ddg_html(html, 1).len(), 1);
    }

    #[test]
    fn ddg_href_decode_and_percent_decode() {
        assert_eq!(
            decode_ddg_href("//duckduckgo.com/l/?uddg=https%3A%2F%2Fa.com%2Fx%3Fy%3D1&rut=z"),
            "https://a.com/x?y=1"
        );
        // No uddg wrapper → protocol-relative becomes https.
        assert_eq!(decode_ddg_href("//example.com/path"), "https://example.com/path");
        assert_eq!(percent_decode("a%20b+c"), "a b c");
    }

    #[tokio::test]
    #[ignore = "live: on-device DuckDuckGo search from this machine's own network"]
    async fn live_device_search_ddg() {
        crate::test_support::ensure_crypto_provider();
        let client = DeviceSearchClient::new();
        let results = client
            .search("rust programming language", 5)
            .await
            .expect("device search should succeed");
        eprintln!("=== on-device DDG search: {} result(s) ===", results.len());
        for r in &results {
            eprintln!("  [{}] {}\n      {}\n      {}", r.position, r.title, r.url, r.snippet);
        }
        assert!(!results.is_empty(), "expected results from live DDG");
        assert!(
            results.iter().all(|r| r.url.starts_with("http")),
            "every url should be absolute http(s)"
        );
        assert!(
            results.iter().all(|r| !r.title.is_empty()),
            "every result should have a title"
        );
    }

    /// The path the WebSearch TOOL actually uses: device-first, server-fallback.
    /// Proves the feature still returns results even when DDG challenges the
    /// on-device path (device errors → SearXNG server proxy). Needs a signed-in
    /// keyring token (the server route is OAuth-protected).
    ///   cargo test -p cn_core --lib live_hybrid_search_falls_back -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "live: hybrid web search (device→server fallback), needs login+network"]
    async fn live_hybrid_search_falls_back() {
        crate::test_support::ensure_crypto_provider();
        let client = HybridSearchClient::new();
        let results = client
            .search("rust programming language", 5)
            .await
            .expect("hybrid search should succeed via device or server fallback");
        eprintln!("=== hybrid search: {} result(s) ===", results.len());
        for r in &results {
            eprintln!("  [{}] {}\n      {}", r.position, r.title, r.url);
        }
        assert!(!results.is_empty(), "hybrid search returned no results (device AND server failed)");
        assert!(results.iter().all(|r| r.url.starts_with("http")), "urls should be absolute");
    }

    #[tokio::test]
    async fn a_token_source_is_asked_on_every_search_and_never_the_keyring() {
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n = asked.clone();
        // A signed-out person: no token. The search must say so without a request.
        let client = OauthSearchClient::new("http://127.0.0.1:9/never".into()).with_token_source(TokenSource::new(move || {
            n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { None }
        }));
        for _ in 0..2 {
            assert!(matches!(client.search("q", 1).await, Err(SearchClientError::AuthExpired)));
        }
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn unavailable_client_returns_transport_error() {
        // Direct test of the fail-closed client. Doesn't depend on
        // env vars or the build profile.
        let client = UnavailableSearchClient;
        let result = client.search("anything", 10).await;
        assert!(result.is_err());
        match result {
            Err(SearchClientError::Transport(msg)) => {
                assert!(msg.contains("not configured"), "got: {msg}");
            }
            other => panic!("expected Transport error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn tool_with_unavailable_client_returns_ok_false_with_error_message() {
        // End-to-end: a WebSearch tool backed by UnavailableSearchClient
        // returns ToolResult { ok: false, data: { error: "..." } }.
        // The agent loop forwards this to the model as a synthetic
        // tool_result so it can fall back to background knowledge.
        let tool = WebSearch::with_client(Box::new(UnavailableSearchClient));
        let result = tool
            .run(serde_json::json!({"query": "anything"}))
            .await;
        assert!(!result.ok);
        let err = result.data["error"]
            .as_str()
            .expect("error field present");
        assert!(err.contains("not configured"), "got: {err}");
    }
}
