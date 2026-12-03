//! Notifications: a person's runs tell their channels when something happens.
//!
//! - **Channels:** Slack or Discord (incoming webhook), Telegram (bot token and
//!   chat id), or any webhook (signed JSON). Each is kept sealed in the key
//!   vault with its settings (`model_keys::SealedChannel`), for that person
//!   only. On a server a webhook address must be public https.
//! - **What is sent:** a run finished, failed or paused; a run waits for an
//!   approval or an answer; a new finding at or above the channel's severity.
//!   A channel can be limited to some of these and to some projects. At most
//!   [`MAX_PER_RUN`] messages per run and channel.
//! - **Webhook body:** `{event, project, run, title, text, severity?, at}`,
//!   with `X-CNSecurity-Signature: sha256=<hex HMAC of the body>` when the
//!   channel has a signing secret.
//!
//! Email needs an outgoing mail server; it isn't here yet.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{err, App, ErrorResp};

type Fail = (StatusCode, Json<ErrorResp>);

/// Messages one run sends one channel, at most.
pub const MAX_PER_RUN: usize = 30;

const EVENTS: &[&str] = &["finished", "failed", "paused", "waiting", "finding"];
const SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];

/// A channel and what it wants to hear about.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Channel {
    /// `slack`, `discord`, `telegram` or `webhook`.
    pub kind: String,
    /// The webhook address (slack, discord, webhook).
    #[serde(default)]
    pub url: Option<String>,
    /// Telegram: the bot token and the chat to write to.
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub chat_id: Option<String>,
    /// Webhook: the secret its body is signed with.
    #[serde(default)]
    pub signing_secret: Option<String>,
    /// Which events (see [`EVENTS`]); empty means all.
    #[serde(default)]
    pub events: Vec<String>,
    /// Findings at or above this severity.
    #[serde(default = "default_severity")]
    pub min_severity: String,
    /// Only these projects; empty means all.
    #[serde(default)]
    pub projects: Vec<String>,
}

fn default_severity() -> String {
    "high".into()
}

fn rank(severity: &str) -> usize {
    SEVERITIES.iter().position(|s| s.eq_ignore_ascii_case(severity.trim())).unwrap_or(0)
}

impl Channel {
    /// Check a channel from the page; `local`: the address may be anywhere.
    pub async fn validate(&self, local: bool) -> Result<(), String> {
        match self.kind.as_str() {
            "slack" | "discord" | "webhook" => {
                let url = self.url.as_deref().map(str::trim).filter(|u| !u.is_empty()).ok_or("give the webhook address")?;
                if self.kind == "slack" && !url.starts_with("https://hooks.slack.com/") {
                    return Err("a Slack webhook starts with https://hooks.slack.com/".into());
                }
                if self.kind == "discord" && !(url.starts_with("https://discord.com/api/webhooks/") || url.starts_with("https://discordapp.com/api/webhooks/")) {
                    return Err("a Discord webhook starts with https://discord.com/api/webhooks/".into());
                }
                crate::model_keys::check_address(url, local).await?;
            }
            "telegram" => {
                let token = self.token.as_deref().unwrap_or("").trim();
                if token.is_empty() || !token.contains(':') || token.chars().any(|c| c.is_whitespace() || c == '/') {
                    return Err("give the bot token Telegram's BotFather gave you".into());
                }
                let chat = self.chat_id.as_deref().unwrap_or("").trim();
                if chat.is_empty() || chat.len() > 64 || chat.chars().any(char::is_whitespace) {
                    return Err("give the chat id to write to".into());
                }
            }
            other => return Err(format!("{other:?} isn't a channel kind (slack, discord, telegram, webhook)")),
        }
        if let Some(e) = self.events.iter().find(|e| !EVENTS.contains(&e.as_str())) {
            return Err(format!("{e:?} isn't an event ({})", EVENTS.join(", ")));
        }
        if !SEVERITIES.contains(&self.min_severity.to_lowercase().as_str()) {
            return Err(format!("severity is one of {}", SEVERITIES.join(", ")));
        }
        Ok(())
    }

    pub fn wants(&self, event: &str, project: &str, severity: Option<&str>) -> bool {
        (self.events.is_empty() || self.events.iter().any(|e| e == event))
            && (self.projects.is_empty() || self.projects.iter().any(|p| p == project))
            && severity.is_none_or(|s| rank(s) >= rank(&self.min_severity))
    }

    /// Where it goes, safe to show: never the secret part.
    pub fn shown_address(&self) -> String {
        match self.kind.as_str() {
            "telegram" => format!("Telegram chat {}", self.chat_id.as_deref().unwrap_or("?")),
            _ => self
                .url
                .as_deref()
                .and_then(|u| url::Url::parse(u).ok())
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| "?".into()),
        }
    }
}

/// One thing to tell.
#[derive(Debug, Clone, Serialize)]
pub struct Note {
    pub event: &'static str,
    pub project: String,
    pub run: String,
    pub title: String,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    pub at: u64,
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        // A webhook's address was checked; where it redirects wasn't.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_default()
}

fn sign(secret: &str, body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    format!("sha256={}", hex::encode(ring::hmac::sign(&key, body).as_ref()))
}

/// Send `note` to `ch`.
pub async fn send(http: &reqwest::Client, ch: &Channel, note: &Note) -> Result<(), String> {
    let line = format!("{}\n{}", note.title, note.text);
    let req = match ch.kind.as_str() {
        "slack" => http.post(ch.url.as_deref().unwrap_or_default()).json(&serde_json::json!({ "text": line })),
        "discord" => http.post(ch.url.as_deref().unwrap_or_default()).json(&serde_json::json!({ "content": line.chars().take(1900).collect::<String>() })),
        "telegram" => http
            .post(format!("https://api.telegram.org/bot{}/sendMessage", ch.token.as_deref().unwrap_or_default().trim()))
            .json(&serde_json::json!({ "chat_id": ch.chat_id, "text": line.chars().take(3900).collect::<String>() })),
        _ => {
            let body = serde_json::to_vec(note).map_err(|e| e.to_string())?;
            let mut r = http.post(ch.url.as_deref().unwrap_or_default()).header("content-type", "application/json");
            if let Some(s) = ch.signing_secret.as_deref().filter(|s| !s.is_empty()) {
                r = r.header("x-cnsecurity-signature", sign(s, &body));
            }
            r.body(body)
        }
    };
    // The error text never carries the address (a webhook URL is a secret).
    let r = req.send().await.map_err(|e| if e.is_timeout() { "no answer in 10 s".to_string() } else { "couldn't reach it".to_string() })?;
    if r.status().is_success() {
        Ok(())
    } else {
        Err(format!("it answered {}", r.status().as_u16()))
    }
}

/// A run event as a note, when it is one.
pub fn note_for(ev: &serde_json::Value, project: &str, run: &str, title: &str, paused: &mut bool) -> Option<Note> {
    let s = |k: &str| ev.get(k).and_then(|v| v.as_str()).unwrap_or_default().to_string();
    let (event, head, text) = match ev.get("type").and_then(|t| t.as_str())? {
        "done" if *paused => return None,
        "done" => ("finished", format!("Run finished: {title}"), "Its report and findings are in CN Security.".to_string()),
        "error" => ("failed", format!("Run stopped on an error: {title}"), s("message")),
        "notice" if s("message").to_lowercase().starts_with("paused") => {
            *paused = true;
            ("paused", format!("Run paused: {title}"), s("message"))
        }
        "approval" => ("waiting", format!("Waiting for you: {title}"), s("summary")),
        _ => return None,
    };
    Some(Note { event, project: project.into(), run: run.into(), title: head, text: text.chars().take(600).collect(), severity: None, at: crate::projects::now() })
}

/// A new finding as a note.
pub fn note_for_finding(f: &serde_json::Value, project: &str, run: &str) -> Note {
    let sev = f.get("severity").and_then(|v| v.as_str()).unwrap_or("info").to_lowercase();
    let title = f.get("title").and_then(|v| v.as_str()).unwrap_or("a finding");
    let target = f.get("target").and_then(|v| v.as_str()).unwrap_or("");
    Note {
        event: "finding",
        project: project.into(),
        run: run.into(),
        title: format!("{} finding in {project}: {}", capitalised(&sev), title.chars().take(200).collect::<String>()),
        text: target.chars().take(300).collect(),
        severity: Some(sev),
        at: crate::projects::now(),
    }
}

fn capitalised(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

/// What one run needs to tell its owner's channels.
pub struct RunWatch {
    pub project: String,
    pub run: String,
    pub title: String,
    pub dir: std::path::PathBuf,
}

/// Follow one run and notify `channels` until it ends.
pub async fn follow(channels: Vec<(Uuid, Channel)>, w: RunWatch, mut rx: tokio::sync::broadcast::Receiver<Arc<str>>) {
    let http = client();
    let mut sent = std::collections::HashMap::<Uuid, usize>::new();
    let mut seen = crate::project_api::findings_count(&w.dir);
    let mut paused = false;
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    let deliver = |note: Note, sent: &mut std::collections::HashMap<Uuid, usize>| {
        let mut jobs = Vec::new();
        for (id, ch) in &channels {
            let n = sent.entry(*id).or_default();
            if *n >= MAX_PER_RUN || !ch.wants(note.event, &note.project, note.severity.as_deref()) {
                continue;
            }
            *n += 1;
            let (http, ch, note) = (http.clone(), ch.clone(), note.clone());
            jobs.push(async move {
                if let Err(e) = send(&http, &ch, &note).await {
                    log::warn!("[notify] {} ({}): {e}", ch.kind, ch.shown_address());
                }
            });
        }
        futures::future::join_all(jobs)
    };
    loop {
        tokio::select! {
            ev = rx.recv() => {
                let raw = match ev {
                    Ok(raw) => raw,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                };
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else { continue };
                let end = matches!(v.get("type").and_then(|t| t.as_str()), Some("done" | "error"));
                if end {
                    // The last findings before the end note.
                    let (_, new) = crate::project_api::findings_since(&w.dir, seen);
                    for f in &new {
                        deliver(note_for_finding(f, &w.project, &w.run), &mut sent).await;
                    }
                }
                if let Some(n) = note_for(&v, &w.project, &w.run, &w.title, &mut paused) {
                    deliver(n, &mut sent).await;
                }
                if end {
                    break;
                }
            }
            _ = tick.tick() => {
                let (now, new) = crate::project_api::findings_since(&w.dir, seen);
                seen = now;
                for f in &new {
                    deliver(note_for_finding(f, &w.project, &w.run), &mut sent).await;
                }
            }
        }
    }
}

/// This person's channels, for a run about to start (none: nothing to do).
pub async fn channels_of(app: &App, user: &crate::auth::AuthUser) -> Vec<(Uuid, Channel)> {
    let Some(keys) = app.keys.as_deref() else { return Vec::new() };
    let who = crate::keys_api::who(app, user).await;
    keys.channels(&who)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter_map(|c| serde_json::from_str::<Channel>(&c.body).ok().map(|ch| (c.id, ch)))
        .collect()
}

// ── handlers ─────────────────────────────────────────────────────────────────

fn keys(app: &App) -> Result<&crate::model_keys::Keys, Fail> {
    app.keys
        .as_deref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "notifications are off on this server: it needs CN_KEYS_KEY"))
}

fn view(id: Uuid, label: &str, ch: &Channel, created: u64) -> serde_json::Value {
    serde_json::json!({
        "id": id, "label": label, "kind": ch.kind, "address": ch.shown_address(),
        "events": ch.events, "min_severity": ch.min_severity, "projects": ch.projects,
        "signed": ch.signing_secret.as_deref().is_some_and(|s| !s.is_empty()), "created": created,
    })
}

/// GET /v1/notifications: this person's channels (never their secrets).
pub async fn list(State(app): State<App>, headers: HeaderMap) -> Result<Json<serde_json::Value>, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let Some(k) = app.keys.as_deref() else {
        return Ok(Json(serde_json::json!({ "enabled": false, "channels": [] })));
    };
    let who = crate::keys_api::who(&app, &user).await;
    let list = k.channels(&who).await.map_err(|e| err(StatusCode::from_u16(e.0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), e.1))?;
    let channels: Vec<_> = list
        .iter()
        .filter_map(|c| serde_json::from_str::<Channel>(&c.body).ok().map(|ch| view(c.id, &c.label, &ch, c.created)))
        .collect();
    Ok(Json(serde_json::json!({ "enabled": true, "channels": channels, "events": EVENTS, "severities": SEVERITIES })))
}

#[derive(Deserialize)]
pub struct AddReq {
    #[serde(default)]
    label: String,
    #[serde(flatten)]
    channel: Channel,
}

/// POST /v1/notifications: add a channel, after a test message reaches it.
pub async fn add(State(app): State<App>, headers: HeaderMap, Json(req): Json<AddReq>) -> Result<Json<serde_json::Value>, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let k = keys(&app)?;
    let mut ch = req.channel;
    ch.min_severity = ch.min_severity.to_lowercase();
    ch.validate(app.local).await.map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    let test = Note {
        event: "test",
        project: String::new(),
        run: String::new(),
        title: "CN Security is connected".into(),
        text: "This channel will hear about your runs.".into(),
        severity: None,
        at: crate::projects::now(),
    };
    send(&client(), &ch, &test).await.map_err(|e| err(StatusCode::BAD_REQUEST, format!("the test message didn't go through: {e}")))?;
    let who = crate::keys_api::who(&app, &user).await;
    let label = if req.label.trim().is_empty() { ch.shown_address() } else { req.label.trim().chars().take(60).collect() };
    let body = serde_json::to_string(&ch).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let id = k
        .put_channel(&who, &ch.kind, &label, &body)
        .await
        .map_err(|e| err(StatusCode::from_u16(e.0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), e.1))?;
    Ok(Json(view(id, &label, &ch, crate::projects::now())))
}

/// DELETE /v1/notifications/:id
pub async fn remove(State(app): State<App>, Path(id): Path<Uuid>, headers: HeaderMap) -> Result<StatusCode, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let k = keys(&app)?;
    let who = crate::keys_api::who(&app, &user).await;
    k.remove_channel(&who, id).await.map_err(|e| err(StatusCode::from_u16(e.0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), e.1))?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn hook(kind: &str, url: &str) -> Channel {
        serde_json::from_value(json!({ "kind": kind, "url": url })).unwrap()
    }

    #[tokio::test]
    async fn channels_are_checked() {
        assert!(hook("slack", "https://hooks.slack.com/services/T/B/X").validate(true).await.is_ok());
        assert!(hook("slack", "https://example.com/x").validate(true).await.is_err());
        assert!(hook("discord", "https://discord.com/api/webhooks/1/abc").validate(true).await.is_ok());
        // A server only posts to public https addresses.
        assert!(hook("webhook", "http://127.0.0.1:9/x").validate(false).await.is_err());
        assert!(hook("webhook", "http://127.0.0.1:9/x").validate(true).await.is_ok());
        let tg: Channel = serde_json::from_value(json!({ "kind": "telegram", "token": "123:abc", "chat_id": "-100" })).unwrap();
        assert!(tg.validate(false).await.is_ok());
        let bad: Channel = serde_json::from_value(json!({ "kind": "telegram", "token": "123:abc/../x", "chat_id": "1" })).unwrap();
        assert!(bad.validate(false).await.is_err());
        let ev: Channel = serde_json::from_value(json!({ "kind": "slack", "url": "https://hooks.slack.com/x", "events": ["everything"] })).unwrap();
        assert!(ev.validate(true).await.is_err());
    }

    #[test]
    fn a_channel_hears_what_it_asked_for() {
        let mut ch = hook("webhook", "https://x.test/h");
        assert!(ch.wants("finished", "shop", None));
        assert!(ch.wants("finding", "shop", Some("critical")) && !ch.wants("finding", "shop", Some("medium")));
        ch.events = vec!["finding".into()];
        ch.projects = vec!["shop".into()];
        assert!(!ch.wants("finished", "shop", None));
        assert!(!ch.wants("finding", "blog", Some("critical")));
        assert_eq!(ch.shown_address(), "x.test", "never the path, which may hold the secret");
    }

    #[test]
    fn run_events_become_notes() {
        let mut paused = false;
        let n = note_for(&json!({"type": "approval", "summary": "Run sqlmap"}), "shop", "r1", "Test the shop", &mut paused).unwrap();
        assert_eq!((n.event, n.text.as_str()), ("waiting", "Run sqlmap"));
        assert!(note_for(&json!({"type": "tool_started"}), "shop", "r1", "t", &mut paused).is_none());
        assert_eq!(note_for(&json!({"type": "notice", "message": "Paused: time is up"}), "shop", "r1", "t", &mut paused).unwrap().event, "paused");
        assert!(note_for(&json!({"type": "done"}), "shop", "r1", "t", &mut paused).is_none(), "a paused run doesn't also say finished");
        let f = note_for_finding(&json!({"severity": "High", "title": "SQLi", "target": "/login"}), "shop", "r1");
        assert_eq!(f.title, "High finding in shop: SQLi");
        assert_eq!(f.severity.as_deref(), Some("high"));
    }

    #[tokio::test]
    async fn a_webhook_gets_signed_json() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let got = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let mut all = Vec::new();
            loop {
                let n = s.read(&mut buf).await.unwrap();
                all.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&all);
                if let Some(i) = text.find("\r\n\r\n") {
                    let len: usize = text.lines().find_map(|l| l.to_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())).unwrap_or(0);
                    if all.len() >= i + 4 + len {
                        break;
                    }
                }
            }
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await.unwrap();
            String::from_utf8_lossy(&all).into_owned()
        });
        let mut ch = hook("webhook", &format!("http://{addr}/hook"));
        ch.signing_secret = Some("s3cret".into());
        let note = note_for_finding(&json!({"severity": "critical", "title": "RCE"}), "shop", "r1");
        send(&client(), &ch, &note).await.unwrap();
        let req = got.await.unwrap();
        let body = req.split("\r\n\r\n").nth(1).unwrap();
        let sig = req.lines().find_map(|l| l.strip_prefix("x-cnsecurity-signature: ")).unwrap();
        assert_eq!(sig, sign("s3cret", body.as_bytes()));
        assert!(body.contains("\"event\":\"finding\"") && body.contains("Critical finding in shop: RCE"));
    }
}
