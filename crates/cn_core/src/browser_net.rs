//! What a browser's pages sent and got back.
//!
//! Each tab's DevTools `Network` events are kept in a log per browser (like
//! the live view, never process-wide): the method, address, headers and type
//! of every request, and the status, headers, type and size of its response.
//! Bodies are read on demand (`getRequestPostData`, `getResponseBody`), only
//! for the request asked about, so the log stays small.
//!
//! This reads what the browser already reports over DevTools; it isn't a
//! proxy and changes nothing the page sends.
//!
//! Text bodies (JSON, HTML, scripts, forms…) are also kept as they arrive, up
//! to [`BODY_KEEP`] each and [`BODY_BUDGET`] per browser, so a host can show
//! the traffic after the browser has closed. A request the agent sent again
//! with changes (`replay`) is marked with the request it came from.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chromiumoxide::cdp::browser_protocol::network::{
    EnableParams, EventLoadingFailed, EventLoadingFinished, EventRequestWillBeSent, EventResponseReceived,
    GetRequestPostDataParams, GetResponseBodyParams,
};
use chromiumoxide::Page;
use futures::StreamExt;

/// Requests kept per browser; the oldest go first.
const KEEP: usize = 1000;
/// Rows a listing shows (the newest).
const LIST_ROWS: usize = 60;
/// The most of a request or response body a detail shows.
const BODY_MAX: usize = 16 * 1024;
/// The most of one body kept as it arrives.
pub const BODY_KEEP: usize = 256 * 1024;
/// The most body text kept per browser; later bodies are read on demand only.
const BODY_BUDGET: usize = 32 * 1024 * 1024;

/// One request and, once it came, its response.
#[derive(Clone)]
pub(crate) struct Entry {
    /// Its number in this browser's log, from 1.
    pub n: u64,
    pub request_id: String,
    pub method: String,
    pub url: String,
    pub request_headers: serde_json::Value,
    pub has_post_data: bool,
    /// Document, XHR, Fetch, Script, Image…
    pub kind: String,
    /// Seconds since the epoch.
    pub started: f64,
    pub status: Option<i64>,
    pub status_text: String,
    pub response_headers: Option<serde_json::Value>,
    pub mime: String,
    pub remote: Option<String>,
    /// Bytes on the wire.
    pub size: Option<f64>,
    pub failed: Option<String>,
    /// Kept text bodies (see the module notes).
    pub request_body: Option<String>,
    pub response_body: Option<String>,
    /// Seconds on the browser's monotonic clock when it was sent, and how long it took.
    pub sent_at: f64,
    pub ms: Option<f64>,
    /// For a request sent again with changes: the number it came from, and the changes.
    pub replay_of: Option<u64>,
    pub edits: Option<serde_json::Value>,
    /// Where to ask for its bodies. `None` in tests.
    tab: Option<Page>,
}

/// An exchange recorded outside the browser, for [`NetLog::push_recorded`].
#[derive(Debug, Clone, Default)]
pub struct Recorded {
    pub method: String,
    pub url: String,
    pub request_headers: Vec<(String, String)>,
    pub request_body: Option<String>,
    /// What sent it: `curl`, `sqlmap`, `nuclei`… (shown as its type).
    pub kind: String,
    /// Seconds since the epoch.
    pub started: f64,
    pub status: Option<i64>,
    pub status_text: String,
    pub response_headers: Vec<(String, String)>,
    pub response_body: Option<String>,
    pub mime: String,
    pub remote: Option<String>,
    pub size: Option<f64>,
    pub failed: Option<String>,
    pub ms: Option<f64>,
}

/// Headers as DevTools gives them: one object, repeated names joined by a
/// line break (as `Set-Cookie` arrives).
fn header_map(pairs: &[(String, String)]) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for (k, v) in pairs {
        match map.get_mut(k) {
            Some(serde_json::Value::String(old)) => {
                old.push('\n');
                old.push_str(v);
            }
            _ => {
                map.insert(k.clone(), serde_json::Value::String(v.clone()));
            }
        }
    }
    serde_json::Value::Object(map)
}

/// A browser's request log.
#[derive(Default)]
pub struct NetLog {
    entries: Mutex<VecDeque<Entry>>,
    next: AtomicU64,
    /// Body bytes kept so far.
    kept: AtomicUsize,
    /// Values typed for someone that nobody may read back: saved passwords and
    /// codes the engine filled, what a person typed while they had the browser.
    secrets: Mutex<Vec<String>>,
    /// What the page's own pop-ups said since they were last read.
    dialogs: Mutex<Vec<String>>,
}

/// What a secret is shown as.
pub const MASK: &str = "••••";

impl NetLog {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn note_dialog(&self, kind: &str, message: &str) {
        let mut list = self.dialogs.lock().unwrap_or_else(|p| p.into_inner());
        // A page can open them without end.
        if list.len() < 10 {
            list.push(format!("{kind}: {}", message.chars().take(300).collect::<String>()));
        }
    }

    /// The pop-ups answered since this was last asked.
    pub(crate) fn take_dialogs(&self) -> Vec<String> {
        std::mem::take(&mut *self.dialogs.lock().unwrap_or_else(|p| p.into_inner()))
    }

    /// Never show `value` again in anything read from this log: each place it
    /// appears (as typed, or encoded as a form or URL sends it) reads [`MASK`].
    /// Values under 4 characters are too common to mask.
    pub fn add_secret(&self, value: &str) {
        if value.chars().count() < 4 {
            return;
        }
        let mut s = self.secrets.lock().unwrap_or_else(|p| p.into_inner());
        let form: String = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
        let json = serde_json::to_string(value).unwrap_or_default();
        let json = json.trim_matches('"').to_string();
        for v in [value.to_string(), form.clone(), form.replace('+', "%20"), json] {
            if !v.is_empty() && !s.contains(&v) {
                s.push(v);
            }
        }
        // Longest first, so a value is masked whole before any part of it.
        s.sort_by_key(|v| std::cmp::Reverse(v.len()));
    }

    /// `text` with every secret masked.
    pub fn mask(&self, text: &str) -> String {
        let s = self.secrets.lock().unwrap_or_else(|p| p.into_inner());
        let mut out = text.to_string();
        for v in s.iter() {
            if out.contains(v.as_str()) {
                out = out.replace(v.as_str(), MASK);
            }
        }
        out
    }

    /// A JSON value with every secret masked in its strings.
    pub fn mask_json(&self, v: serde_json::Value) -> serde_json::Value {
        if self.secrets.lock().unwrap_or_else(|p| p.into_inner()).is_empty() {
            return v;
        }
        match v {
            serde_json::Value::String(s) => serde_json::Value::String(self.mask(&s)),
            serde_json::Value::Array(a) => serde_json::Value::Array(a.into_iter().map(|x| self.mask_json(x)).collect()),
            serde_json::Value::Object(o) => serde_json::Value::Object(o.into_iter().map(|(k, x)| (k, self.mask_json(x))).collect()),
            other => other,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Entry>> {
        self.entries.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn push(&self, mut e: Entry) {
        e.n = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let mut entries = self.lock();
        entries.push_back(e);
        while entries.len() > KEEP {
            entries.pop_front();
        }
    }

    /// The newest entry for a DevTools request id (redirects reuse the id).
    fn update(&self, request_id: &str, f: impl FnOnce(&mut Entry)) {
        if let Some(e) = self.lock().iter_mut().rev().find(|e| e.request_id == request_id) {
            f(e);
        }
    }

    pub fn clear(&self) {
        self.lock().clear();
    }

    /// The newest number given so far (0 when none).
    pub fn last_number(&self) -> u64 {
        self.next.load(Ordering::Relaxed)
    }

    /// Add an exchange recorded elsewhere (the sandbox's recording proxy,
    /// [`crate::sandbox::recording`]). It gets the next number, like a browser
    /// request. Its number.
    pub fn push_recorded(&self, r: Recorded) -> u64 {
        let keep = |body: Option<String>| -> Option<String> {
            let text = clip(&body?, BODY_KEEP);
            if self.kept.fetch_add(text.len(), Ordering::Relaxed) + text.len() > BODY_BUDGET {
                self.kept.fetch_sub(text.len(), Ordering::Relaxed);
                return None;
            }
            Some(text)
        };
        let request_body = keep(r.request_body);
        let response_body = keep(r.response_body);
        let e = Entry {
            n: 0,
            request_id: String::new(),
            method: r.method,
            url: r.url,
            has_post_data: request_body.is_some(),
            request_headers: header_map(&r.request_headers),
            kind: r.kind,
            started: r.started,
            status: r.status,
            status_text: r.status_text,
            response_headers: r.status.map(|_| header_map(&r.response_headers)),
            mime: r.mime,
            remote: r.remote,
            size: r.size,
            failed: r.failed,
            request_body,
            response_body,
            sent_at: r.started,
            ms: r.ms,
            replay_of: None,
            edits: None,
            tab: None,
        };
        let mut entries = self.lock();
        let n = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        entries.push_back(Entry { n, ..e });
        while entries.len() > KEEP {
            entries.pop_front();
        }
        n
    }

    /// One line per exchange numbered after `after`: `#12 GET https://… → 200`.
    pub fn summary_after(&self, after: u64, max: usize) -> Vec<String> {
        let entries = self.lock();
        let new: Vec<&Entry> = entries.iter().filter(|e| e.n > after).collect();
        let mut out: Vec<String> = new
            .iter()
            .take(max)
            .map(|e| {
                let outcome = match (&e.status, &e.failed) {
                    (Some(s), _) => s.to_string(),
                    (None, Some(f)) => format!("failed: {}", clip(f, 80)),
                    (None, None) => "no answer".into(),
                };
                format!("#{} {} {} → {outcome}", e.n, e.method, clip(&e.url, 160))
            })
            .collect();
        if new.len() > max {
            out.push(format!("… and {} more", new.len() - max));
        }
        out
    }

    pub(crate) fn snapshot(&self) -> Vec<Entry> {
        self.lock().iter().cloned().collect()
    }

    pub(crate) fn get(&self, n: u64) -> Option<Entry> {
        self.lock().iter().find(|e| e.n == n).cloned()
    }

    /// Keep `text` as a body of the request with DevTools id `request_id`, if the
    /// budget allows.
    fn keep_body(&self, request_id: &str, response: bool, text: String) {
        let text = clip(&text, BODY_KEEP);
        if self.kept.fetch_add(text.len(), Ordering::Relaxed) + text.len() > BODY_BUDGET {
            self.kept.fetch_sub(text.len(), Ordering::Relaxed);
            return;
        }
        self.update(request_id, |e| if response { e.response_body = Some(text) } else { e.request_body = Some(text) });
    }

    /// Mark the newest request to `url` with `method`, sent at or after `since`
    /// (wall-clock seconds), as `of` sent again with `edits`. Its number.
    pub(crate) fn mark_replay(&self, url: &str, method: &str, since: f64, of: u64, edits: serde_json::Value) -> Option<u64> {
        let mut entries = self.lock();
        let e = entries
            .iter_mut()
            .rev()
            .find(|e| e.url == url && e.method.eq_ignore_ascii_case(method) && e.started >= since && e.replay_of.is_none())?;
        e.replay_of = Some(of);
        e.edits = Some(edits);
        Some(e.n)
    }

    /// How many requests are recorded.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// One row per request, for a host's traffic table: no bodies.
    pub fn rows(&self) -> Vec<serde_json::Value> {
        self.lock().iter().map(row).collect()
    }

    /// One request in full, for a host: headers and the kept bodies.
    pub fn exchange(&self, n: u64) -> Option<serde_json::Value> {
        let e = self.get(n)?;
        let mut v = row(&e);
        v["requestHeaders"] = har_headers(Some(&e.request_headers));
        v["responseHeaders"] = har_headers(e.response_headers.as_ref());
        v["requestBody"] = e.request_body.clone().map_or(serde_json::Value::Null, serde_json::Value::String);
        v["responseBody"] = e.response_body.clone().map_or(serde_json::Value::Null, serde_json::Value::String);
        v["remote"] = e.remote.clone().map_or(serde_json::Value::Null, serde_json::Value::String);
        v["edits"] = e.edits.clone().unwrap_or(serde_json::Value::Null);
        Some(self.mask_json(v))
    }

    /// The whole log as HAR 1.2 from what is kept, with no browser to ask: what
    /// a host saves when the run ends.
    pub fn har_now(&self) -> serde_json::Value {
        self.mask_json(har_from(&self.snapshot()))
    }
}

/// `text` cut to at most `max` bytes on a character boundary.
fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    text[..text.floor_char_boundary(max)].to_string()
}

/// Worth keeping as text: documents, data, scripts and forms, not images or fonts.
fn is_text(mime: &str) -> bool {
    let m = mime.to_ascii_lowercase();
    m.starts_with("text/")
        || ["json", "xml", "javascript", "ecmascript", "x-www-form-urlencoded", "graphql"].iter().any(|k| m.contains(k))
}

fn row(e: &Entry) -> serde_json::Value {
    serde_json::json!({
        "n": e.n,
        "method": e.method,
        "url": e.url,
        "status": e.status,
        "statusText": e.status_text,
        "kind": e.kind,
        "mime": e.mime,
        "size": e.size,
        "ms": e.ms.map(|m| m.round()),
        "failed": e.failed,
        "started": iso_time(e.started),
        "replayOf": e.replay_of,
        "hasBody": e.response_body.is_some(),
    })
}

/// Answer the page's own pop-ups (`alert`, `confirm`, `prompt`, "leave this
/// page?"). Nobody sees them here, and an open one stops the page: every later
/// action timed out, above all on the `alert(1)` that proves an XSS.
pub(crate) async fn answer_dialogs(page: &chromiumoxide::Page, net: &Arc<NetLog>) {
    use chromiumoxide::cdp::browser_protocol::page::{DialogType, EventJavascriptDialogOpening, HandleJavaScriptDialogParams};
    use futures::StreamExt as _;
    let Ok(mut opened) = page.event_listener::<EventJavascriptDialogOpening>().await else { return };
    let (page, net) = (page.clone(), net.clone());
    tokio::spawn(async move {
        while let Some(e) = opened.next().await {
            // A confirm or prompt is declined; the rest only need closing.
            let accept = matches!(e.r#type, DialogType::Alert | DialogType::Beforeunload);
            let kind = match e.r#type {
                DialogType::Alert => "alert",
                DialogType::Confirm => "confirm (declined)",
                DialogType::Prompt => "prompt (declined)",
                DialogType::Beforeunload => "leave-page question",
            };
            net.note_dialog(kind, &e.message);
            let _ = page.execute(HandleJavaScriptDialogParams::new(accept)).await;
        }
    });
}

/// Start recording what `page` sends and receives into `log`. Best-effort: a
/// tab whose events can't be read is simply not logged.
pub(crate) async fn watch(page: &Page, log: &Arc<NetLog>) {
    let _ = page.execute(EnableParams::default()).await;
    if let Ok(mut sent) = page.event_listener::<EventRequestWillBeSent>().await {
        let (log, tab) = (log.clone(), page.clone());
        tokio::spawn(async move {
            while let Some(ev) = sent.next().await {
                let id: String = AsRef::<str>::as_ref(&ev.request_id).to_string();
                // A redirect: the previous hop ends with the redirect's status.
                if let Some(r) = &ev.redirect_response {
                    log.update(&id, |e| {
                        e.status = Some(r.status);
                        e.status_text = r.status_text.clone();
                        e.response_headers = Some(r.headers.inner().clone());
                        e.mime = r.mime_type.clone();
                    });
                }
                let has_post_data = ev.request.has_post_data.unwrap_or(false);
                if has_post_data {
                    let (log, tab, id) = (log.clone(), tab.clone(), id.clone());
                    tokio::spawn(async move {
                        if let Ok(r) = tab.execute(GetRequestPostDataParams::new(id.clone())).await {
                            log.keep_body(&id, false, r.result.post_data);
                        }
                    });
                }
                log.push(Entry {
                    n: 0,
                    request_id: id,
                    method: ev.request.method.clone(),
                    url: ev.request.url.clone(),
                    request_headers: ev.request.headers.inner().clone(),
                    has_post_data: ev.request.has_post_data.unwrap_or(false),
                    kind: ev.r#type.as_ref().map(|t| format!("{t:?}")).unwrap_or_default(),
                    started: *ev.wall_time.inner(),
                    status: None,
                    status_text: String::new(),
                    response_headers: None,
                    mime: String::new(),
                    remote: None,
                    size: None,
                    failed: None,
                    request_body: None,
                    response_body: None,
                    sent_at: *ev.timestamp.inner(),
                    ms: None,
                    replay_of: None,
                    edits: None,
                    tab: Some(tab.clone()),
                });
            }
        });
    }
    if let Ok(mut got) = page.event_listener::<EventResponseReceived>().await {
        let log = log.clone();
        tokio::spawn(async move {
            while let Some(ev) = got.next().await {
                let r = &ev.response;
                log.update(AsRef::<str>::as_ref(&ev.request_id), |e| {
                    e.status = Some(r.status);
                    e.status_text = r.status_text.clone();
                    e.response_headers = Some(r.headers.inner().clone());
                    e.mime = r.mime_type.clone();
                    e.remote = r.remote_ip_address.clone().map(|ip| match r.remote_port {
                        Some(port) => format!("{ip}:{port}"),
                        None => ip,
                    });
                });
            }
        });
    }
    if let Ok(mut done) = page.event_listener::<EventLoadingFinished>().await {
        let (log, tab) = (log.clone(), page.clone());
        tokio::spawn(async move {
            while let Some(ev) = done.next().await {
                let id: String = AsRef::<str>::as_ref(&ev.request_id).to_string();
                let mut text = false;
                log.update(&id, |e| {
                    e.size = Some(ev.encoded_data_length);
                    if e.sent_at > 0.0 {
                        e.ms = Some(((*ev.timestamp.inner() - e.sent_at) * 1000.0).max(0.0));
                    }
                    text = is_text(&e.mime) && ev.encoded_data_length <= BODY_KEEP as f64 * 4.0;
                });
                if text {
                    let (log, tab) = (log.clone(), tab.clone());
                    tokio::spawn(async move {
                        if let Ok(r) = tab.execute(GetResponseBodyParams::new(id.clone())).await {
                            if !r.result.base64_encoded {
                                log.keep_body(&id, true, r.result.body);
                            }
                        }
                    });
                }
            }
        });
    }
    if let Ok(mut failed) = page.event_listener::<EventLoadingFailed>().await {
        let log = log.clone();
        tokio::spawn(async move {
            while let Some(ev) = failed.next().await {
                let why = if ev.canceled == Some(true) { "canceled".to_string() } else { ev.error_text.clone() };
                log.update(AsRef::<str>::as_ref(&ev.request_id), |e| e.failed = Some(why));
            }
        });
    }
}

fn size_label(bytes: f64) -> String {
    if bytes >= 1024.0 * 1024.0 {
        format!("{:.1} MB", bytes / (1024.0 * 1024.0))
    } else if bytes >= 1024.0 {
        format!("{:.1} KB", bytes / 1024.0)
    } else {
        format!("{bytes:.0} B")
    }
}

fn status_label(e: &Entry) -> String {
    match (&e.failed, e.status) {
        (Some(why), _) => format!("failed ({why})"),
        (None, Some(s)) => s.to_string(),
        (None, None) => "pending".into(),
    }
}

/// The log as lines the model reads: the newest [`LIST_ROWS`] requests whose
/// address contains `filter` (any case), oldest first.
pub(crate) fn listing(entries: &[Entry], filter: &str) -> String {
    let f = filter.trim().to_lowercase();
    let matched: Vec<&Entry> = entries.iter().filter(|e| f.is_empty() || e.url.to_lowercase().contains(&f)).collect();
    if matched.is_empty() {
        return if entries.is_empty() {
            "No requests recorded yet. Open a page first; requests are recorded from then on.".into()
        } else {
            format!("No recorded request matches {filter:?} ({} recorded).", entries.len())
        };
    }
    let shown = &matched[matched.len().saturating_sub(LIST_ROWS)..];
    let mut out = format!(
        "{} request{}{}{}. Columns: #, method, status, type, size, URL. Use action \"request\" with `index` = # for headers and bodies.\n",
        matched.len(),
        if matched.len() == 1 { "" } else { "s" },
        if f.is_empty() { String::new() } else { format!(" matching {filter:?}") },
        if shown.len() < matched.len() { format!(" (newest {} shown)", shown.len()) } else { String::new() },
    );
    for e in shown {
        let url: String = if e.url.chars().count() > 160 { e.url.chars().take(160).collect::<String>() + "…" } else { e.url.clone() };
        out.push_str(&format!(
            "#{} {} {} {} {} {}{}\n",
            e.n,
            e.method,
            status_label(e),
            if e.kind.is_empty() { "-" } else { &e.kind },
            e.size.map(size_label).unwrap_or_else(|| "-".into()),
            url,
            e.replay_of.map(|of| format!("  (replay of #{of})")).unwrap_or_default()
        ));
    }
    out
}

fn header_lines(v: Option<&serde_json::Value>) -> String {
    let Some(map) = v.and_then(|v| v.as_object()) else { return "  (none)\n".into() };
    if map.is_empty() {
        return "  (none)\n".into();
    }
    map.iter()
        .map(|(k, v)| format!("  {k}: {}\n", v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())))
        .collect()
}

fn cap(text: &str) -> String {
    if text.len() <= BODY_MAX {
        return text.to_string();
    }
    let end = text.floor_char_boundary(BODY_MAX);
    format!("{}\n… ({} more bytes not shown)", &text[..end], text.len() - end)
}

/// One request in full: what was sent (headers, body) and what came back
/// (status, headers, body). `None` when `n` isn't in the log.
pub(crate) async fn detail(log: &NetLog, n: u64) -> Option<String> {
    detail_unmasked(log, n).await.map(|t| log.mask(&t))
}

async fn detail_unmasked(log: &NetLog, n: u64) -> Option<String> {
    let e = log.get(n)?;
    let mut out = format!("#{} {} {}\nStatus: {} {}\n", e.n, e.method, e.url, status_label(&e), e.status_text);
    if !e.kind.is_empty() {
        out.push_str(&format!("Type: {}{}\n", e.kind, if e.mime.is_empty() { String::new() } else { format!(" ({})", e.mime) }));
    }
    if let Some(remote) = &e.remote {
        out.push_str(&format!("Server: {remote}\n"));
    }
    out.push_str("\nRequest headers:\n");
    out.push_str(&header_lines(Some(&e.request_headers)));
    if e.has_post_data || e.request_body.is_some() {
        let body = match (&e.request_body, &e.tab) {
            (Some(kept), _) => cap(kept),
            (None, Some(tab)) => tab
                .execute(GetRequestPostDataParams::new(e.request_id.clone()))
                .await
                .map(|r| cap(&r.result.post_data))
                .unwrap_or_else(|err| format!("(couldn't read it: {err})")),
            (None, None) => "(not available)".into(),
        };
        out.push_str(&format!("\nRequest body:\n{body}\n"));
    }
    out.push_str("\nResponse headers:\n");
    out.push_str(&header_lines(e.response_headers.as_ref()));
    if let Some(of) = e.replay_of {
        out.push_str(&format!("\nSent again from #{of} with changes: {}\n", e.edits.clone().unwrap_or_default()));
    }
    if e.status.is_some() && e.failed.is_none() {
        let body = match (&e.response_body, &e.tab) {
            (Some(kept), _) if kept.is_empty() => "(empty)".into(),
            (Some(kept), _) => cap(kept),
            (None, Some(tab)) => match tab.execute(GetResponseBodyParams::new(e.request_id.clone())).await {
                Ok(r) if r.result.base64_encoded => format!("(binary, {} bytes base64)", r.result.body.len()),
                Ok(r) if r.result.body.is_empty() => "(empty)".into(),
                Ok(r) => cap(&r.result.body),
                Err(err) => format!("(no longer available: {err})"),
            },
            (None, None) => "(not available)".into(),
        };
        out.push_str(&format!("\nResponse body:\n{body}\n"));
    }
    Some(out)
}

fn har_headers(v: Option<&serde_json::Value>) -> serde_json::Value {
    let list: Vec<serde_json::Value> = v
        .and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .map(|(k, v)| serde_json::json!({ "name": k, "value": v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()) }))
                .collect()
        })
        .unwrap_or_default();
    serde_json::Value::Array(list)
}

fn iso_time(secs: f64) -> String {
    let millis = (secs * 1000.0).round() as i64;
    let (s, ms) = (millis.div_euclid(1000), millis.rem_euclid(1000));
    let days = s.div_euclid(86_400);
    let rem = s.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// The log as HAR 1.2. Bodies are included where they were kept or the
/// browser still has the request's.
pub(crate) async fn har(log: &NetLog) -> serde_json::Value {
    let mut entries = log.snapshot();
    for e in entries.iter_mut().filter(|e| e.has_post_data && e.request_body.is_none()) {
        if let Some(tab) = &e.tab {
            if let Ok(r) = tab.execute(GetRequestPostDataParams::new(e.request_id.clone())).await {
                e.request_body = Some(r.result.post_data);
            }
        }
    }
    log.mask_json(har_from(&entries))
}

fn har_from(entries: &[Entry]) -> serde_json::Value {
    let mut out = Vec::new();
    for e in entries {
        let mut request = serde_json::json!({
            "method": e.method,
            "url": e.url,
            "httpVersion": "",
            "headers": har_headers(Some(&e.request_headers)),
            "queryString": [],
            "cookies": [],
            "headersSize": -1,
            "bodySize": -1,
        });
        if let Some(text) = &e.request_body {
            let mime = e.request_headers.get("Content-Type").or_else(|| e.request_headers.get("content-type"))
                .and_then(|v| v.as_str()).unwrap_or("").to_string();
            request["postData"] = serde_json::json!({ "mimeType": mime, "text": text });
        }
        let mut content = serde_json::json!({ "size": e.size.unwrap_or(-1.0), "mimeType": e.mime });
        if let Some(text) = &e.response_body {
            content["text"] = serde_json::Value::String(text.clone());
        }
        let mut entry = serde_json::json!({
            "startedDateTime": iso_time(e.started),
            "time": e.ms.map(|m| m.round()).unwrap_or(-1.0),
            "request": request,
            "response": {
                "status": e.status.unwrap_or(0),
                "statusText": e.failed.clone().unwrap_or_else(|| e.status_text.clone()),
                "httpVersion": "",
                "headers": har_headers(e.response_headers.as_ref()),
                "cookies": [],
                "content": content,
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": e.size.unwrap_or(-1.0),
            },
            "cache": {},
            "timings": { "send": -1, "wait": -1, "receive": -1 },
            "serverIPAddress": e.remote.as_deref().and_then(|r| r.rsplit_once(':').map(|(ip, _)| ip)).unwrap_or(""),
            "_resourceType": e.kind,
            "_n": e.n,
        });
        if let Some(of) = e.replay_of {
            entry["_replayOf"] = of.into();
            entry["_edits"] = e.edits.clone().unwrap_or_default();
        }
        out.push(entry);
    }
    serde_json::json!({ "log": { "version": "1.2", "creator": { "name": crate::identity::identity().display_name, "version": env!("CARGO_PKG_VERSION") }, "entries": out } })
}

/// A recorded request to send again, with changes.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Replay {
    /// The recorded request it starts from.
    pub index: u64,
    /// Where to send it: required, so the address is always visible to the
    /// checks that run before the browser does anything.
    pub url: String,
    pub method: Option<String>,
    /// Headers to set (a string) or remove (`null`).
    pub headers: Option<serde_json::Map<String, serde_json::Value>>,
    /// The body to send instead; `Some("")` sends none.
    pub body: Option<String>,
}

impl Replay {
    pub fn from_args(args: &serde_json::Value) -> Self {
        let s = |k: &str| args.get(k).and_then(|v| v.as_str()).map(str::to_string);
        Self {
            index: args.get("index").and_then(|v| v.as_u64()).unwrap_or(0),
            url: s("url").unwrap_or_default(),
            method: s("method").filter(|m| !m.trim().is_empty()).map(|m| m.trim().to_uppercase()),
            headers: args.get("headers").and_then(|v| v.as_object()).cloned(),
            body: args.get("body").map(|v| match v {
                serde_json::Value::Null => String::new(),
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            }),
        }
    }
}

/// Headers a page may not set: the browser fills them in (cookies come with
/// the session), or `fetch` refuses them.
fn page_cannot_set(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with(':')
        || n.starts_with("sec-")
        || n.starts_with("proxy-")
        || matches!(
            n.as_str(),
            "accept-charset" | "accept-encoding" | "access-control-request-headers" | "access-control-request-method"
                | "connection" | "content-length" | "cookie" | "cookie2" | "date" | "dnt" | "expect" | "host"
                | "keep-alive" | "origin" | "referer" | "set-cookie" | "te" | "trailer" | "transfer-encoding"
                | "upgrade" | "via" | "user-agent"
        )
}

/// What a replay sends: the original's method, headers and body with the
/// changes applied, minus what a page can't set (named in the third value).
fn replay_request(orig: &Entry, orig_body: Option<String>, r: &Replay) -> (String, serde_json::Map<String, serde_json::Value>, Option<String>, Vec<String>) {
    let method = r.method.clone().unwrap_or_else(|| orig.method.to_uppercase());
    let mut headers = serde_json::Map::new();
    for (k, v) in orig.request_headers.as_object().into_iter().flatten() {
        if !page_cannot_set(k) {
            headers.insert(k.clone(), serde_json::Value::String(v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())));
        }
    }
    let mut dropped = Vec::new();
    for (k, v) in r.headers.iter().flatten() {
        // A change replaces the header whatever its case.
        let existing: Vec<String> = headers.keys().filter(|h| h.eq_ignore_ascii_case(k)).cloned().collect();
        for h in existing {
            headers.remove(&h);
        }
        match v {
            serde_json::Value::Null => {}
            _ if page_cannot_set(k) => dropped.push(k.clone()),
            serde_json::Value::String(s) => {
                headers.insert(k.clone(), serde_json::Value::String(s.clone()));
            }
            other => {
                headers.insert(k.clone(), serde_json::Value::String(other.to_string()));
            }
        }
    }
    let body = match &r.body {
        Some(b) if b.is_empty() => None,
        Some(b) => Some(b.clone()),
        None => orig_body,
    };
    let body = if matches!(method.as_str(), "GET" | "HEAD") { None } else { body };
    (method, headers, body, dropped)
}

const REPLAY_JS: &str = r#"(async (a) => {
  const t0 = performance.now();
  try {
    const r = await fetch(a.url, { method: a.method, headers: a.headers, body: a.body, credentials: 'include', cache: 'no-store', redirect: 'follow' });
    const text = await r.text();
    return { ok: true, status: r.status, statusText: r.statusText, length: text.length, body: text.slice(0, 4096), ms: performance.now() - t0 };
  } catch (e) {
    return { ok: false, error: String(e), ms: performance.now() - t0 };
  }
})"#;

/// Send recorded request `r.index` again from `page`, with `r`'s changes. The
/// page sends it, so the session's cookies go with it, and the log records it
/// (marked as a replay of the original). A plain-text comparison of the two.
pub(crate) async fn replay(page: &Page, log: &NetLog, r: Replay) -> Result<String, String> {
    use chromiumoxide::cdp::js_protocol::runtime::EvaluateParams;
    let orig = log.get(r.index).ok_or_else(|| format!("no request #{} in the log; list them with action \"network\"", r.index))?;
    if r.url.trim().is_empty() {
        return Err(format!(
            "give `url`: the address to send to (\"{}\" to send it to the same place). It is checked like any address the browser opens.",
            orig.url
        ));
    }
    let orig_body = match (&orig.request_body, orig.has_post_data, &orig.tab) {
        (Some(b), _, _) => Some(b.clone()),
        (None, true, Some(tab)) => tab.execute(GetRequestPostDataParams::new(orig.request_id.clone())).await.ok().map(|x| x.result.post_data),
        _ => None,
    };
    let (method, headers, body, dropped) = replay_request(&orig, orig_body.clone(), &r);
    let args = serde_json::json!({ "url": r.url, "method": method, "headers": headers, "body": body });
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0) - 1.0;
    let params = EvaluateParams::builder()
        .expression(format!("{REPLAY_JS}({args})"))
        .await_promise(true)
        .return_by_value(true)
        .build()
        .map_err(|e| format!("replay: {e}"))?;
    let got: serde_json::Value = page
        .evaluate_expression(params)
        .await
        .map_err(|e| format!("replay: {e}"))?
        .into_value()
        .map_err(|e| format!("replay: {e}"))?;

    let mut edits = serde_json::Map::new();
    if method != orig.method.to_uppercase() {
        edits.insert("method".into(), method.clone().into());
    }
    if r.url != orig.url {
        edits.insert("url".into(), r.url.clone().into());
    }
    if let Some(h) = &r.headers {
        edits.insert("headers".into(), serde_json::Value::Object(h.clone()));
    }
    if r.body.is_some() && body != orig_body {
        edits.insert("body".into(), body.clone().map_or(serde_json::Value::Null, serde_json::Value::String));
    }
    // The page's request reaches the log through DevTools events a moment later.
    let mut n = None;
    for _ in 0..20 {
        n = log.mark_replay(&r.url, &method, since, r.index, serde_json::Value::Object(edits.clone()));
        if n.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let mut out = format!(
        "Sent #{} again{}: {} {}\n",
        r.index,
        n.map(|n| format!(" as #{n}")).unwrap_or_default(),
        method,
        r.url
    );
    if edits.is_empty() {
        out.push_str("Changes: none (an identical repeat).\n");
    } else {
        out.push_str(&format!("Changes: {}\n", serde_json::Value::Object(edits)));
    }
    if !dropped.is_empty() {
        out.push_str(&format!(
            "Not sent: {} (a page can't set these; the browser fills them in). Use curl to change them.\n",
            dropped.join(", ")
        ));
    }
    let before = match (orig.status, &orig.failed) {
        (_, Some(f)) => format!("failed ({f})"),
        (Some(s), None) => format!("{s} {}", orig.status_text).trim().to_string(),
        (None, None) => "no response recorded".into(),
    };
    out.push_str(&format!(
        "Original #{}: {}{}\n",
        orig.n,
        before,
        orig.response_body.as_ref().map(|b| format!(", {} chars", b.chars().count())).unwrap_or_default()
    ));
    if got.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let why = got.get("error").and_then(|v| v.as_str()).unwrap_or("no response");
        out.push_str(&format!(
            "This replay: failed ({why}). A page can only read responses from its own site; for another site, use curl.\n"
        ));
        return Ok(out);
    }
    let status = got.get("status").and_then(|v| v.as_i64()).unwrap_or(0);
    let length = got.get("length").and_then(|v| v.as_u64()).unwrap_or(0);
    let ms = got.get("ms").and_then(|v| v.as_f64()).unwrap_or(0.0);
    out.push_str(&format!(
        "This replay: {} {}, {} chars, {:.0} ms\n",
        status,
        got.get("statusText").and_then(|v| v.as_str()).unwrap_or(""),
        length,
        ms
    ));
    let mut differences = Vec::new();
    if orig.status != Some(status) {
        differences.push(format!("status {} → {}", orig.status.map_or("none".into(), |s| s.to_string()), status));
    }
    if let Some(b) = &orig.response_body {
        let before = b.chars().count() as i64;
        if before != length as i64 {
            differences.push(format!("length {before} → {length} ({:+})", length as i64 - before));
        } else if got.get("body").and_then(|v| v.as_str()).is_some_and(|now| !b.starts_with(now)) {
            differences.push("same length, different content".into());
        }
    }
    out.push_str(&if differences.is_empty() {
        "Compared with the original: no difference in status or length.\n".to_string()
    } else {
        format!("Compared with the original: {}.\n", differences.join("; "))
    });
    if let Some(b) = got.get("body").and_then(|v| v.as_str()).filter(|b| !b.is_empty()) {
        out.push_str(&format!("\nResponse body (start):\n{}\n", cap(b)));
    }
    if let Some(n) = n {
        out.push_str(&format!("\nThe full exchange is #{n} (action \"request\", index {n}).\n"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(url: &str, method: &str, status: Option<i64>) -> Entry {
        Entry {
            n: 0,
            request_id: format!("id-{url}"),
            method: method.into(),
            url: url.into(),
            request_headers: serde_json::json!({ "Accept": "*/*" }),
            has_post_data: false,
            kind: "XHR".into(),
            started: 1_795_300_000.5,
            status,
            status_text: "OK".into(),
            response_headers: Some(serde_json::json!({ "Content-Type": "application/json" })),
            mime: "application/json".into(),
            remote: Some("93.184.215.14:443".into()),
            size: Some(2048.0),
            failed: None,
            request_body: None,
            response_body: None,
            sent_at: 0.0,
            ms: None,
            replay_of: None,
            edits: None,
            tab: None,
        }
    }

    #[test]
    fn the_log_keeps_the_newest_and_numbers_them() {
        let log = NetLog::new();
        for i in 0..(KEEP + 5) {
            log.push(entry(&format!("https://x.test/{i}"), "GET", Some(200)));
        }
        let all = log.snapshot();
        assert_eq!(all.len(), KEEP);
        assert_eq!(all[0].n, 6, "the five oldest went first");
        log.update(&format!("id-https://x.test/{}", KEEP + 4), |e| e.status = Some(500));
        assert_eq!(log.snapshot().last().unwrap().status, Some(500));
        log.clear();
        assert!(log.snapshot().is_empty());
    }

    #[test]
    fn a_listing_filters_and_tells_the_agent_how_to_look_closer() {
        let log = NetLog::new();
        log.push(entry("https://shop.test/api/login", "POST", Some(401)));
        log.push(entry("https://shop.test/static/app.js", "GET", Some(200)));
        let mut failed = entry("https://cdn.test/x.png", "GET", None);
        failed.failed = Some("net::ERR_BLOCKED_BY_CLIENT".into());
        log.push(failed);
        let all = log.snapshot();
        let list = listing(&all, "");
        assert!(list.starts_with("3 requests."), "{list}");
        assert!(list.contains("#1 POST 401 XHR 2.0 KB https://shop.test/api/login"), "{list}");
        assert!(list.contains("failed (net::ERR_BLOCKED_BY_CLIENT)"), "{list}");
        assert!(list.contains("\"request\" with `index`"));
        let api = listing(&all, "API/");
        assert!(api.contains("/api/login") && !api.contains("app.js"), "{api}");
        assert!(listing(&all, "nothing-here").starts_with("No recorded request matches"));
        assert!(listing(&[], "").starts_with("No requests recorded yet"));
    }

    #[tokio::test]
    async fn a_detail_shows_both_sides() {
        let log = NetLog::new();
        log.push(entry("https://shop.test/api/me", "GET", Some(200)));
        let d = detail(&log, 1).await.unwrap();
        assert!(d.contains("#1 GET https://shop.test/api/me"), "{d}");
        assert!(d.contains("Status: 200 OK"), "{d}");
        assert!(d.contains("Accept: */*") && d.contains("Content-Type: application/json"), "{d}");
        assert!(d.contains("Server: 93.184.215.14:443"), "{d}");
        assert!(detail(&log, 99).await.is_none());
    }

    #[test]
    fn long_bodies_are_cut_on_a_character_boundary() {
        let body = "é".repeat(BODY_MAX);
        let cut = cap(&body);
        assert!(cut.contains("more bytes not shown"));
        assert!(cut.len() < body.len());
    }

    #[tokio::test]
    async fn har_is_valid_1_2() {
        let log = NetLog::new();
        log.push(entry("https://shop.test/api/me", "GET", Some(200)));
        let h = har(&log).await;
        assert_eq!(h["log"]["version"], "1.2");
        let e = &h["log"]["entries"][0];
        assert_eq!(e["request"]["url"], "https://shop.test/api/me");
        assert_eq!(e["response"]["status"], 200);
        assert_eq!(e["serverIPAddress"], "93.184.215.14");
        assert_eq!(e["startedDateTime"], iso_time(1_795_300_000.5));
        assert!(e["request"]["headers"].as_array().unwrap().iter().any(|h| h["name"] == "Accept"));
    }

    #[test]
    fn kept_bodies_stay_within_their_limits_and_show_after_the_browser() {
        let log = NetLog::new();
        log.push(entry("https://shop.test/api/me", "POST", Some(200)));
        log.keep_body("id-https://shop.test/api/me", false, "{\"a\":1}".into());
        log.keep_body("id-https://shop.test/api/me", true, "é".repeat(BODY_KEEP));
        let ex = log.exchange(1).unwrap();
        assert_eq!(ex["requestBody"], "{\"a\":1}");
        let body = ex["responseBody"].as_str().unwrap();
        assert!(body.len() <= BODY_KEEP && body.chars().all(|c| c == 'é'), "cut on a character boundary");
        assert_eq!(ex["requestHeaders"][0]["name"], "Accept");
        let har = log.har_now();
        assert_eq!(har["log"]["entries"][0]["request"]["postData"]["text"], "{\"a\":1}");
        assert!(har["log"]["entries"][0]["response"]["content"]["text"].is_string());
        // Past the budget, bodies are no longer kept.
        log.kept.store(BODY_BUDGET, Ordering::Relaxed);
        log.push(entry("https://shop.test/b", "GET", Some(200)));
        log.keep_body("id-https://shop.test/b", true, "x".into());
        assert!(log.exchange(2).unwrap()["responseBody"].is_null());
        assert!(is_text("application/json; charset=utf-8") && is_text("text/html") && !is_text("image/png"));
    }

    #[test]
    fn a_replay_is_marked_with_the_request_it_came_from() {
        let log = NetLog::new();
        log.push(entry("https://shop.test/api/order/1", "GET", Some(200)));
        let mut again = entry("https://shop.test/api/order/2", "GET", Some(403));
        again.request_id = "id-replay".into();
        log.push(again);
        let edits = serde_json::json!({ "url": "https://shop.test/api/order/2" });
        assert_eq!(log.mark_replay("https://shop.test/api/order/2", "get", 0.0, 1, edits.clone()), Some(2));
        // Only once, and only for requests sent after the replay began.
        assert_eq!(log.mark_replay("https://shop.test/api/order/2", "GET", 0.0, 1, edits.clone()), None);
        assert_eq!(log.mark_replay("https://shop.test/api/order/1", "GET", 2e9, 1, edits), None);
        let rows = log.rows();
        assert_eq!(rows[1]["replayOf"], 1);
        assert!(rows[0]["replayOf"].is_null());
        let har = log.har_now();
        assert_eq!(har["log"]["entries"][1]["_replayOf"], 1);
        assert_eq!(har["log"]["entries"][1]["_n"], 2);
    }

    #[test]
    fn a_replay_keeps_the_original_and_applies_the_changes() {
        let mut orig = entry("https://shop.test/api/order/1", "post", Some(200));
        orig.request_headers = serde_json::json!({
            ":authority": "shop.test", "Content-Type": "application/json", "Cookie": "sid=1",
            "X-Role": "user", "Authorization": "Bearer a",
        });
        let r = Replay::from_args(&serde_json::json!({
            "action": "replay", "index": 1, "url": "https://shop.test/api/order/2",
            "headers": { "x-role": "admin", "authorization": null, "Cookie": "sid=2", "X-New": 5 },
        }));
        let (method, headers, body, dropped) = replay_request(&orig, Some("{\"q\":1}".into()), &r);
        assert_eq!(method, "POST");
        assert_eq!(body.as_deref(), Some("{\"q\":1}"), "the original body by default");
        assert_eq!(headers.get("x-role").unwrap(), "admin");
        assert!(!headers.contains_key("X-Role"), "a change replaces the header whatever its case");
        assert!(!headers.keys().any(|k| k.eq_ignore_ascii_case("authorization")), "null removes");
        assert_eq!(headers.get("X-New").unwrap(), "5");
        assert!(!headers.contains_key(":authority") && !headers.contains_key("Cookie"));
        assert_eq!(dropped, vec!["Cookie".to_string()]);
        // A GET sends no body; an empty body sends none.
        let get = Replay::from_args(&serde_json::json!({ "index": 1, "url": "https://shop.test/x", "method": "get", "body": "ignored" }));
        assert_eq!(replay_request(&orig, None, &get).2, None);
        let empty = Replay::from_args(&serde_json::json!({ "index": 1, "url": "https://shop.test/x", "body": null }));
        assert_eq!(replay_request(&orig, Some("b".into()), &empty).2, None);
    }

    #[test]
    fn a_typed_secret_never_comes_back_out_of_the_log() {
        let log = NetLog::new();
        log.add_secret("p@ss word!");
        log.add_secret("123"); // too short to mask
        let n = log.push_recorded(Recorded {
            method: "POST".into(),
            url: "https://shop.test/login?next=%2F".into(),
            request_body: Some("user=a%40shop.test&password=p%40ss+word%21".into()),
            response_body: Some("{\"echo\":\"p@ss word!\"}".into()),
            ..Default::default()
        });
        let ex = log.exchange(n).unwrap().to_string();
        let har = log.har_now().to_string();
        for out in [&ex, &har] {
            assert!(!out.contains("p%40ss+word%21") && !out.contains("p@ss word!"), "{out}");
            assert!(out.contains(MASK));
        }
        assert_eq!(log.mask("pin 123"), "pin 123");
    }

    #[test]
    fn times_are_iso_8601() {
        assert_eq!(iso_time(0.0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso_time(951_782_400.25), "2000-02-29T00:00:00.250Z");
    }
}
