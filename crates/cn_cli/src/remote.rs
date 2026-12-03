//! The CLI's way to the engine: the same HTTP API the UI uses (`/v1/*`), on
//! this computer or on CN Security's servers..
//!
//! - **Local:** a `cnsecurity serve` already running on 127.0.0.1:7700, else an
//!   engine started inside this process on a free loopback port.
//! - **Cloud:** CN Security's servers, with the account signed in on this
//!   computer (`cnsecurity login`, shared with the Lite app).

use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use futures_util::StreamExt;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

/// Where the CLI's engine is.
#[derive(Debug, Clone, PartialEq)]
pub enum Where {
    /// A `cnsecurity serve` the person started.
    Serve,
    /// An engine this process started; its runs stop when the CLI quits.
    Inside,
    /// CN Security's servers, signed in as this account.
    Cloud { who: String },
}

#[derive(Clone)]
pub struct Api {
    base: String,
    http: reqwest::Client,
    cloud: Option<cn_web::cloud_account::LiteConfig>,
    pub at: Where,
}

const SERVE: &str = "127.0.0.1:7700";

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        // A token must never follow a redirect elsewhere.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_default()
}

/// The cloud settings (`CN_LITE_CLOUD`, `CN_SIGNIN_BASE`, `CN_LITE_CLIENT_ID`).
pub fn cloud_config() -> cn_web::cloud_account::LiteConfig {
    cn_web::cloud_account::LiteConfig::from_env(SERVE.parse().expect("a socket address"))
}

impl Api {
    /// Reach the engine: the cloud when asked, else the local one.
    pub async fn connect(cloud: bool) -> Result<Self> {
        let http = client();
        if cloud {
            let cfg = cloud_config();
            let account = cn_web::cloud_account::account(&cfg).ok_or_else(|| anyhow!("not signed in: run `cnsecurity login` first"))?;
            let who = account.name.clone().or(account.email.clone()).unwrap_or_else(|| "your account".into());
            let api = Self { base: cfg.cloud.clone(), http, cloud: Some(cfg), at: Where::Cloud { who } };
            api.get::<Value>("/health").await.context("CN Security's servers")?;
            return Ok(api);
        }
        // A `serve` already running: use it, so the two never fight over the sandbox.
        let serve = format!("http://{SERVE}");
        if let Ok(r) = http
            .get(format!("{serve}/v1/me"))
            .header(cn_web::local_key::HEADER, cn_web::local_key::key())
            .timeout(Duration::from_secs(2))
            .send()
            .await
        {
            if let Ok(v) = r.json::<Value>().await {
                if v["local"].as_bool() == Some(true) {
                    return Ok(Self { base: serve, http, cloud: None, at: Where::Serve });
                }
            }
        }
        // Else an engine inside this process, on a free loopback port.
        let port = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse()?;
        tokio::spawn(async move {
            if let Err(e) = cn_web::run_with(Some(addr), true).await {
                eprintln!("cnsecurity: the local engine stopped: {e}");
            }
        });
        let api = Self { base: format!("http://{addr}"), http, cloud: None, at: Where::Inside };
        let started = std::time::Instant::now();
        while api.get::<Value>("/health").await.is_err() {
            if started.elapsed() > Duration::from_secs(30) {
                bail!("the local engine didn't start in 30 s");
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        Ok(api)
    }

    async fn request(&self, method: reqwest::Method, path: &str) -> Result<reqwest::RequestBuilder> {
        let mut r = self.http.request(method, format!("{}{path}", self.base));
        if let Some(cfg) = &self.cloud {
            r = r.bearer_auth(cn_web::cloud_account::access_token(cfg).await.map_err(|e| anyhow!(e))?);
        } else {
            r = r.header(cn_web::local_key::HEADER, cn_web::local_key::key());
        }
        Ok(r)
    }

    async fn send(&self, r: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        let resp = r.timeout(Duration::from_secs(120)).send().await.map_err(|e| anyhow!("can't reach the engine: {e}"))?;
        if resp.status().is_success() {
            return Ok(resp);
        }
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        let msg = serde_json::from_str::<Value>(&body).ok().and_then(|v| v["error"].as_str().map(str::to_string)).unwrap_or_else(|| format!("the server answered {status}"));
        if status == reqwest::StatusCode::UNAUTHORIZED && self.cloud.is_some() {
            bail!("{msg} (run `cnsecurity login` again)");
        }
        bail!("{msg}")
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let r = self.request(reqwest::Method::GET, path).await?;
        Ok(self.send(r).await?.json().await?)
    }

    pub async fn text(&self, path: &str) -> Result<String> {
        let r = self.request(reqwest::Method::GET, path).await?;
        Ok(self.send(r).await?.text().await?)
    }

    pub async fn post<T: DeserializeOwned>(&self, path: &str, body: Value) -> Result<T> {
        let r = self.request(reqwest::Method::POST, path).await?.json(&body);
        let resp = self.send(r).await?;
        let text = resp.text().await?;
        Ok(serde_json::from_str(if text.trim().is_empty() { "null" } else { &text })?)
    }

    pub async fn delete(&self, path: &str) -> Result<()> {
        let r = self.request(reqwest::Method::DELETE, path).await?;
        self.send(r).await.map(|_| ())
    }

    pub async fn put<T: DeserializeOwned>(&self, path: &str, body: Value) -> Result<T> {
        let r = self.request(reqwest::Method::PUT, path).await?.json(&body);
        Ok(self.send(r).await?.json().await?)
    }

    /// A run's events: those so far, then live, until the stream ends.
    pub async fn events(&self, run: &str) -> Result<tokio::sync::mpsc::Receiver<Value>> {
        let r = self.request(reqwest::Method::GET, &format!("/v1/jobs/{}/stream", enc(run))).await?;
        let resp = r.header("accept", "text/event-stream").send().await.map_err(|e| anyhow!("can't reach the engine: {e}"))?;
        if !resp.status().is_success() {
            bail!("the run's events aren't available ({})", resp.status());
        }
        let (tx, rx) = tokio::sync::mpsc::channel(256);
        tokio::spawn(async move {
            let mut body = resp.bytes_stream();
            let mut buf: Vec<u8> = Vec::new();
            while let Some(Ok(chunk)) = body.next().await {
                buf.extend_from_slice(&chunk);
                // Whole events only; a multi-byte character may span chunks.
                while let Some(end) = find(&buf, b"\n\n") {
                    let event: Vec<u8> = buf.drain(..end + 2).collect();
                    if let Some(v) = sse_data(&String::from_utf8_lossy(&event)) {
                        if tx.send(v).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        Ok(rx)
    }
}

/// A run's events that survive a dropped connection: the stream is opened
/// again while the run is still going, and the events the server replays
/// (it sends a run's past events first) are skipped, so none shows twice.
pub struct RunStream {
    api: Api,
    run: String,
    /// The run's session, to ask whether the run is still going.
    session: Option<String>,
    rx: tokio::sync::mpsc::Receiver<Value>,
    /// Events shown so far; on a new connection, that many are skipped.
    seen: usize,
    skip: usize,
    finished: bool,
    lost: bool,
}

/// Waits between attempts to reconnect (about a minute in all).
#[cfg(not(test))]
const RETRY: [u64; 7] = [1, 2, 3, 5, 8, 13, 21];
#[cfg(test)]
const RETRY: [u64; 7] = [0, 0, 0, 0, 0, 0, 0];

impl RunStream {
    /// `session`: the session's API path (`/v1/projects/P/sessions/S`).
    pub async fn open(api: &Api, run: &str, session: Option<String>) -> Result<Self> {
        let rx = api.events(run).await?;
        let api = api.clone();
        Ok(Self { api, run: run.to_string(), session, rx, seen: 0, skip: 0, finished: false, lost: false })
    }

    /// The next event; `None` once the run is over and its stream closed, or
    /// the connection can't be made again. Safe to cancel (in `select!`).
    pub async fn next(&mut self) -> Option<Value> {
        loop {
            match self.rx.recv().await {
                Some(v) => {
                    if self.skip > 0 {
                        self.skip -= 1;
                        continue;
                    }
                    self.seen += 1;
                    if matches!(v["type"].as_str(), Some("done") | Some("error")) {
                        self.finished = true;
                    }
                    return Some(v);
                }
                None if self.finished => return None,
                None if !self.lost => {
                    self.lost = true;
                    return Some(json!({ "type": "notice", "message": "Connection lost: reconnecting…" }));
                }
                None => {
                    if !self.reconnect().await {
                        return None;
                    }
                    self.lost = false;
                    return Some(json!({ "type": "notice", "message": "Reconnected." }));
                }
            }
        }
    }

    async fn still_running(&self) -> Option<bool> {
        let path = self.session.as_ref()?;
        let v: Value = self.api.get(path).await.ok()?;
        let turn = v["turns"].as_array()?.iter().find(|t| t["run"].as_str() == Some(self.run.as_str()))?;
        Some(turn["status"] == "running")
    }

    async fn reconnect(&mut self) -> bool {
        for wait in RETRY {
            tokio::time::sleep(Duration::from_secs(wait)).await;
            // Over (or gone) on the server: nothing more to follow.
            if self.still_running().await == Some(false) {
                return false;
            }
            if let Ok(rx) = self.api.events(&self.run).await {
                self.rx = rx;
                self.skip = self.seen;
                return true;
            }
        }
        false
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The JSON in one SSE event's `data:` lines (keep-alive comments give none).
pub fn sse_data(event: &str) -> Option<Value> {
    let data: Vec<&str> = event
        .lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .map(|d| d.strip_prefix(' ').unwrap_or(d))
        .collect();
    if data.is_empty() {
        return None;
    }
    serde_json::from_str(&data.join("\n")).ok()
}

/// A path segment, percent-encoded.
pub fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A server whose first event stream drops after two events; the second
    /// replays them and goes on to the end.
    async fn flaky_server(running: bool) -> String {
        let calls = Arc::new(AtomicUsize::new(0));
        let sse = |evs: &[&str]| evs.iter().map(|e| format!("data: {e}\n\n")).collect::<String>();
        let first = sse(&[r#"{"type":"phase","name":"plan"}"#, r#"{"type":"goal","title":"A"}"#]);
        let second = sse(&[r#"{"type":"phase","name":"plan"}"#, r#"{"type":"goal","title":"A"}"#, r#"{"type":"goal","title":"B"}"#, r#"{"type":"done","reply":"ok"}"#]);
        let status = if running { "running" } else { "done" };
        let app = axum::Router::new()
            .route(
                "/v1/jobs/r1/stream",
                axum::routing::get(move || {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    let body = if n == 0 { first.clone() } else { second.clone() };
                    async move { ([("content-type", "text/event-stream")], body) }
                }),
            )
            .route(
                "/v1/projects/p/sessions/s",
                axum::routing::get(move || async move { axum::Json(json!({ "turns": [{ "run": "r1", "status": status }] })) }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        base
    }

    fn api_at(base: String) -> Api {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        Api { base, http: client(), cloud: None, at: Where::Serve }
    }

    #[tokio::test]
    async fn a_dropped_stream_comes_back_without_repeats() {
        let api = api_at(flaky_server(true).await);
        let mut st = RunStream::open(&api, "r1", Some("/v1/projects/p/sessions/s".into())).await.unwrap();
        let mut seen = Vec::new();
        while let Some(v) = st.next().await {
            seen.push(format!("{}:{}", v["type"].as_str().unwrap(), v["title"].as_str().or(v["message"].as_str()).unwrap_or("")));
        }
        assert_eq!(seen, ["phase:", "goal:A", "notice:Connection lost: reconnecting…", "notice:Reconnected.", "goal:B", "done:"]);
    }

    #[tokio::test]
    async fn a_run_that_ended_is_not_followed_again() {
        let api = api_at(flaky_server(false).await);
        let mut st = RunStream::open(&api, "r1", Some("/v1/projects/p/sessions/s".into())).await.unwrap();
        let mut n = 0;
        while st.next().await.is_some() {
            n += 1;
        }
        assert_eq!(n, 3, "two events and the 'connection lost' notice, then the run is over");
    }

    #[test]
    fn events_are_read_from_their_data_lines() {
        assert_eq!(sse_data("data: {\"type\":\"phase\",\"name\":\"plan\"}\n\n").unwrap()["name"], "plan");
        assert!(sse_data(": keep-alive\n\n").is_none());
        assert_eq!(sse_data("data:{\"a\":\ndata: 1}\n\n").unwrap()["a"], 1);
        assert_eq!(enc("my project/ü"), "my%20project%2F%C3%BC");
    }
}
