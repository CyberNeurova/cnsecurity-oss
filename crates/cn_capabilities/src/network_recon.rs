//! `NetworkRecon` — passive/active network and service discovery.
//!
//! Adapters: subfinder (passive subdomains), dnsx (resolution), nmap (ports and
//! service versions). Returns the shared [`Observation`] schema; it does not
//! decide severity or write findings.

use std::time::Duration;

use serde::Deserialize;

use cn_core::tools::{Tool, ToolResult};

use crate::common::{excerpt, is_ip, now, run, shell_quote, strip_scheme};
use crate::observation::{Observation, Service};

#[derive(Debug, Deserialize, Default)]
struct Args {
    target: String,
    /// passive | active | all (default)
    #[serde(default)]
    mode: Option<String>,
    /// top100 (default) | all
    #[serde(default)]
    ports: Option<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

pub struct NetworkRecon;

impl NetworkRecon {
    pub fn new() -> Self {
        Self
    }
}

impl Default for NetworkRecon {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Tool for NetworkRecon {
    fn name(&self) -> &'static str {
        "NetworkRecon"
    }

    fn description(&self) -> &'static str {
        "Passive/active network discovery for an authorized target: subdomains \
         (subfinder), DNS resolution (dnsx) and open ports/service versions (nmap). \
         Returns structured observations with tool evidence; does not assign severity."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"target": "example.com", "mode": "all", "ports": "top100", "timeout_secs": 180}"#
    }

    fn tags(&self) -> &'static [&'static str] {
        &["recon"]
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let a: Args = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => return err(&format!("bad args: {e}")),
        };
        if a.target.trim().is_empty() {
            return err("target is required");
        }
        let host = strip_scheme(&a.target);
        let mode = a.mode.as_deref().unwrap_or("all");
        let timeout = Duration::from_secs(a.timeout_secs.unwrap_or(180).clamp(30, 600));
        let started = now();
        let is_domain = !is_ip(&host);
        let mut observations = Vec::new();
        let mut commands = Vec::new();
        let mut raw = String::new();

        if is_domain && mode != "active" {
            let cmd = format!("subfinder -d {} -silent", shell_quote(&host));
            commands.push(cmd.clone());
            if let Ok(out) = run(&cmd, timeout).await {
                for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    if line.starts_with('[') || line.contains("command not found") {
                        continue;
                    }
                    observations.push(Observation::asset(
                        &a.target,
                        "network-recon",
                        "subfinder",
                        &cmd,
                        &started,
                        false,
                        "domain",
                        line.to_string(),
                    ));
                }
                raw.push_str(&format!("$ {cmd}\n{out}\n"));
            }
        }

        if is_domain && mode != "active" {
            let cmd = format!("dnsx -silent -a -resp -d {}", shell_quote(&host));
            commands.push(cmd.clone());
            if let Ok(out) = run(&cmd, timeout).await {
                observations.extend(parse_dnsx(&out, &a.target, &cmd, &started));
                raw.push_str(&format!("$ {cmd}\n{out}\n"));
            }
        }

        if mode != "passive" {
            let ports = if a.ports.as_deref() == Some("all") {
                "-p-".to_string()
            } else {
                "--top-ports 100".to_string()
            };
            let cmd = format!(
                "nmap -Pn -sT {} -oG - {}",
                ports,
                shell_quote(&host)
            );
            commands.push(cmd.clone());
            if let Ok(out) = run(&cmd, timeout).await {
                observations.extend(parse_nmap_grepable(&out, &a.target, &cmd, &started));
                raw.push_str(&format!("$ {cmd}\n{out}\n"));
            }
        }

        let data = serde_json::json!({
            "observations": observations,
            "commands": commands,
            "raw": excerpt(&raw),
        });
        ToolResult {
            name: self.name().to_string(),
            ok: observations_count(&data) > 0,
            data,
        }
    }
}

fn observations_count(data: &serde_json::Value) -> usize {
    data.get("observations")
        .and_then(|v| v.as_array())
        .map(|v| v.len())
        .unwrap_or(0)
}

fn err(message: &str) -> ToolResult {
    ToolResult {
        name: "NetworkRecon".into(),
        ok: false,
        data: serde_json::json!({ "error": message }),
    }
}

/// Parse `dnsx -a -resp` lines into DNS asset observations.
pub(crate) fn parse_dnsx(
    output: &str,
    target: &str,
    command: &str,
    started: &str,
) -> Vec<Observation> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('['))
        .map(|line| {
            Observation::asset(
                target,
                "network-recon",
                "dnsx",
                command,
                started,
                false,
                "dns",
                line.to_string(),
            )
        })
        .collect()
}

/// Parse `nmap -oG` output. Example:
/// `Host: 10.0.0.5 (x)\tPorts: 22/open/tcp//ssh//OpenSSH 8.9/`
pub(crate) fn parse_nmap_grepable(
    output: &str,
    target: &str,
    command: &str,
    started: &str,
) -> Vec<Observation> {
    let mut out = Vec::new();
    for line in output.lines() {
        let Some(ports) = line.split("Ports:").nth(1) else {
            continue;
        };
        let host = line
            .split("Host:")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .unwrap_or(target)
            .to_string();
        for item in ports.split(',') {
            let fields: Vec<&str> = item.trim().split('/').collect();
            if fields.len() < 3 {
                continue;
            }
            let Ok(port) = fields[0].parse::<u16>() else {
                continue;
            };
            let state = fields[1].to_string();
            let protocol = fields[2].to_string();
            let product = fields.get(4).filter(|s| !s.is_empty()).map(|s| s.to_string());
            let version = fields.get(5).filter(|s| !s.is_empty()).map(|s| s.to_string());
            out.push(Observation::service(
                target,
                "network-recon",
                "nmap",
                command,
                started,
                true,
                Service {
                    host: host.clone(),
                    port,
                    protocol,
                    state,
                    product,
                    version,
                },
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nmap_grepable_services() {
        let line = "Host: 10.0.0.5 (example)\tPorts: 22/open/tcp//ssh//OpenSSH 8.9p1/, 443/open/tcp//https//nginx 1.24/\n";
        let obs = parse_nmap_grepable(line, "10.0.0.5", "nmap", "now");
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0].service.as_ref().unwrap().port, 22);
        assert_eq!(obs[1].service.as_ref().unwrap().product.as_deref(), Some("https"));
    }
}

#[cfg(test)]
mod dnsx_tests {
    use super::*;

    #[test]
    fn parses_dnsx_lines() {
        let obs = parse_dnsx("api.example.com [A] [10.0.0.5]\n", "example.com", "dnsx", "now");
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].asset.as_ref().unwrap().value, "api.example.com [A] [10.0.0.5]");
    }
}
