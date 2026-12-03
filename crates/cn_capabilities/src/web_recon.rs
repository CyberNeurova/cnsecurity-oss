//! `WebRecon` — HTTP fingerprinting and endpoint discovery.
//!
//! Adapter: httpx JSON output; falls back to `curl -I`. The browser adapter will
//! use the real-browser bridge when available.

use std::time::Duration;

use serde::Deserialize;

use cn_core::tools::{Tool, ToolResult};

use crate::common::{excerpt, now, run, shell_quote};
use crate::observation::{Endpoint, Observation};

#[derive(Debug, Deserialize, Default)]
struct Args {
    url: String,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

pub struct WebRecon;

impl WebRecon {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WebRecon {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Tool for WebRecon {
    fn name(&self) -> &'static str {
        "WebRecon"
    }

    fn description(&self) -> &'static str {
        "HTTP fingerprint a URL: status, title, server and detected technologies \
         (httpx JSON, curl fallback). Returns structured endpoint observations."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"url": "https://example.com", "timeout_secs": 60}"#
    }

    fn tags(&self) -> &'static [&'static str] {
        &["recon"]
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let a: Args = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => return err(&format!("bad args: {e}")),
        };
        if a.url.trim().is_empty() {
            return err("url is required");
        }
        let url = if a.url.starts_with("http://") || a.url.starts_with("https://") {
            a.url.clone()
        } else {
            format!("https://{}", a.url.trim())
        };
        let timeout = Duration::from_secs(a.timeout_secs.unwrap_or(60).clamp(10, 300));
        let started = now();
        let mut observations = Vec::new();
        let mut raw = String::new();

        let cmd = format!(
            "httpx -silent -json -status-code -title -tech-detect -web-server -no-color -u {}",
            shell_quote(&url)
        );
        if let Ok(out) = run(&cmd, timeout).await {
            observations.extend(parse_httpx_json(&out, &url, &cmd, &started));
            raw.push_str(&format!("$ {cmd}\n{out}\n"));
        }

        if observations.is_empty() {
            let cmd = format!(
                "curl -sS -I --max-time 20 {}",
                shell_quote(&url)
            );
            if let Ok(out) = run(&cmd, timeout).await {
                if let Some(obs) = parse_curl_headers(&out, &url, &cmd, &started) {
                    observations.push(obs);
                }
                raw.push_str(&format!("$ {cmd}\n{out}\n"));
            }
        }

        let ok = !observations.is_empty();
        ToolResult {
            name: self.name().to_string(),
            ok,
            data: serde_json::json!({
                "observations": observations,
                "raw": excerpt(&raw),
            }),
        }
    }
}

fn err(message: &str) -> ToolResult {
    ToolResult {
        name: "WebRecon".into(),
        ok: false,
        data: serde_json::json!({ "error": message }),
    }
}

pub(crate) fn parse_httpx_json(
    output: &str,
    fallback_url: &str,
    command: &str,
    started: &str,
) -> Vec<Observation> {
    let mut out = Vec::new();
    for line in output.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let url = v
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or(fallback_url)
            .to_string();
        let status = v
            .get("status_code")
            .or_else(|| v.get("status"))
            .and_then(|v| v.as_u64())
            .map(|n| n as u16);
        let title = v.get("title").and_then(|v| v.as_str()).map(str::to_string);
        let server = v
            .get("webserver")
            .or_else(|| v.get("web_server"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let mut technologies = Vec::new();
        if let Some(t) = v.get("tech") {
            if let Some(arr) = t.as_array() {
                technologies.extend(arr.iter().filter_map(|v| v.as_str()).map(str::to_string));
            } else if let Some(s) = t.as_str() {
                technologies.push(s.to_string());
            }
        }
        out.push(Observation::endpoint(
            fallback_url,
            "web-recon",
            "httpx",
            command,
            started,
            true,
            Endpoint {
                url,
                method: "GET".into(),
                status,
                title,
                server,
                technologies,
            },
        ));
    }
    out
}

pub(crate) fn parse_curl_headers(
    output: &str,
    url: &str,
    command: &str,
    started: &str,
) -> Option<Observation> {
    let mut status = None;
    let mut server = None;
    for line in output.lines() {
        let line = line.trim();
        if line.starts_with("HTTP/") {
            status = line.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok());
        } else if let Some(v) = line.strip_prefix("Server:") {
            server = Some(v.trim().to_string());
        }
    }
    if status.is_none() {
        return None;
    }
    Some(Observation::endpoint(
        url,
        "web-recon",
        "curl",
        command,
        started,
        true,
        Endpoint {
            url: url.to_string(),
            method: "HEAD".into(),
            status,
            title: None,
            server,
            technologies: Vec::new(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_httpx_json_lines() {
        let line = r#"{"url":"https://example.com","status_code":200,"title":"Example","webserver":"nginx","tech":["nginx","React"]}"#;
        let obs = parse_httpx_json(line, "https://example.com", "httpx", "now");
        assert_eq!(obs.len(), 1);
        let e = obs[0].endpoint.as_ref().unwrap();
        assert_eq!(e.status, Some(200));
        assert!(e.technologies.contains(&"React".to_string()));
    }

    #[test]
    fn parses_curl_headers() {
        let out = "HTTP/1.1 301 Moved Permanently\r\nServer: envoy\r\nLocation: https://x\r\n";
        let obs = parse_curl_headers(out, "https://example.com", "curl", "now").unwrap();
        assert_eq!(obs.endpoint.as_ref().unwrap().status, Some(301));
        assert_eq!(obs.endpoint.as_ref().unwrap().server.as_deref(), Some("envoy"));
    }
}
