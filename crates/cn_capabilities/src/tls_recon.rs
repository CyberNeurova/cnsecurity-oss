//! `TlsRecon` — certificate and TLS endpoint observations.

use std::time::Duration;

use serde::Deserialize;

use cn_core::tools::{Tool, ToolResult};

use crate::common::{excerpt, now, run, shell_quote};
use crate::observation::{Observation, TlsInfo};

#[derive(Debug, Deserialize, Default)]
struct Args {
    host: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    servername: Option<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

pub struct TlsRecon;

impl TlsRecon {
    pub fn new() -> Self {
        Self
    }
}

impl Default for TlsRecon {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Tool for TlsRecon {
    fn name(&self) -> &'static str {
        "TlsRecon"
    }

    fn description(&self) -> &'static str {
        "Read a TLS certificate (subject, issuer, validity, SANs) from a host:port \
         with openssl, returning a structured TLS observation."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"host": "example.com", "port": 443, "servername": "example.com", "timeout_secs": 60}"#
    }

    fn tags(&self) -> &'static [&'static str] {
        &["recon"]
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let a: Args = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => return err(&format!("bad args: {e}")),
        };
        if a.host.trim().is_empty() {
            return err("host is required");
        }
        let port = a.port.unwrap_or(443);
        let servername = a.servername.unwrap_or_else(|| a.host.clone());
        let timeout = Duration::from_secs(a.timeout_secs.unwrap_or(60).clamp(10, 300));
        let started = now();
        let cmd = format!(
            "openssl s_client -connect {}:{} -servername {} </dev/null 2>/dev/null | \
             openssl x509 -noout -subject -issuer -dates -ext subjectAltName",
            shell_quote(&a.host),
            port,
            shell_quote(&servername)
        );
        let out = match run(&cmd, timeout).await {
            Ok(out) => out,
            Err(e) => return err(&e),
        };
        let obs = parse_openssl(&out, &a.host, port, &cmd, &started);
        let ok = obs.is_some();
        ToolResult {
            name: self.name().to_string(),
            ok,
            data: serde_json::json!({
                "observations": obs.into_iter().collect::<Vec<_>>(),
                "raw": excerpt(&out),
            }),
        }
    }
}

fn err(message: &str) -> ToolResult {
    ToolResult {
        name: "TlsRecon".into(),
        ok: false,
        data: serde_json::json!({ "error": message }),
    }
}

pub(crate) fn parse_openssl(
    output: &str,
    host: &str,
    port: u16,
    command: &str,
    started: &str,
) -> Option<Observation> {
    let mut subject = None;
    let mut issuer = None;
    let mut not_before = None;
    let mut not_after = None;
    let mut san = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("subject=") {
            subject = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("issuer=") {
            issuer = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("notBefore=") {
            not_before = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("notAfter=") {
            not_after = Some(v.trim().to_string());
        } else if line.starts_with("DNS:") {
            san.extend(
                line.split(',')
                    .filter_map(|s| s.trim().strip_prefix("DNS:"))
                    .map(str::to_string),
            );
        }
    }
    if subject.is_none() && issuer.is_none() && not_after.is_none() {
        return None;
    }
    Some(Observation::tls(
        host,
        "openssl",
        command,
        started,
        TlsInfo {
            host: host.to_string(),
            port,
            subject,
            issuer,
            not_before,
            not_after,
            san,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_openssl_certificate() {
        let out = "subject=CN=example.com\nissuer=C=US, O=Example\nnotBefore=Jan  1 00:00:00 2026 GMT\nnotAfter=Dec 31 23:59:59 2026 GMT\nX509v3 Subject Alternative Name:\n    DNS:example.com, DNS:www.example.com\n";
        let obs = parse_openssl(out, "example.com", 443, "openssl", "now").unwrap();
        let t = obs.tls.as_ref().unwrap();
        assert_eq!(t.port, 443);
        assert_eq!(t.san, vec!["example.com", "www.example.com"]);
    }
}
