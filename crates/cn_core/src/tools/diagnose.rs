//! `Diagnose` — a built-in environment-troubleshooting tool (no external
//! download; it reads our own local state). When the agent hits repeated
//! failures it can call this ONCE to learn *why* the environment is the way
//! it is — "java missing", "offline", "rizin not on PATH" — instead of
//! guessing. Pairs with the self-heal recovery loop + the smart-install flow.
//!
//! Reports: OS / arch / app version; presence + version of common toolchains
//! on PATH; installed Tools-Center tools (from the registry); and reachability
//! of the cyberneurova.ai endpoints. All read-only.

use std::process::Stdio;
use std::time::Duration;

use serde::Deserialize;
use tokio::process::Command;

use super::{Tool, ToolResult};

/// Per-probe timeout. A missing binary returns instantly (spawn NotFound); a
/// present one prints its version fast. The cap guards a hung `--version`.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Toolchains worth probing, with each one's version flag (java + go are the
/// odd ones out). Kept short + high-signal — the toolchains the agent reaches
/// for most.
const TOOLCHAINS: &[(&str, &str)] = &[
    ("git", "--version"),
    ("python", "--version"),
    ("node", "--version"),
    ("cargo", "--version"),
    ("java", "-version"),
    ("go", "version"),
    ("pip", "--version"),
    ("adb", "--version"),
    ("rizin", "-v"),
    ("nmap", "--version"),
];

pub struct Diagnose;
impl Diagnose {
    pub fn new() -> Self {
        Self
    }
}
impl Default for Diagnose {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize, Default)]
struct DiagnoseArgs {
    /// Optional extra toolchains to probe beyond the built-in list, e.g.
    /// `["frida", "jadx"]`. Each is probed with `--version`.
    #[serde(default)]
    also: Vec<String>,
}

/// Probe one toolchain: spawn `<tool> <version_arg>` and report presence +
/// the first non-empty output line (version banner). Version banners land on
/// stdout OR stderr depending on the tool (java/-version → stderr), so we
/// check both.
async fn probe(tool: &str, version_arg: &str) -> serde_json::Value {
    let mut cmd = Command::new(tool);
    cmd.arg(version_arg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let fut = cmd.output();
    match tokio::time::timeout(PROBE_TIMEOUT, fut).await {
        Ok(Ok(out)) => {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let line = combined
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("")
                .to_string();
            serde_json::json!({ "present": true, "version": line })
        }
        // Binary not found on PATH → not installed.
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            serde_json::json!({ "present": false })
        }
        Ok(Err(e)) => serde_json::json!({ "present": false, "error": e.to_string() }),
        Err(_) => serde_json::json!({ "present": "unknown", "error": "version check timed out" }),
    }
}

/// Quick reachability check against the cyberneurova.ai catalog endpoint.
async fn reachability() -> serde_json::Value {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(e) => return serde_json::json!({ "reachable": false, "error": e.to_string() }),
    };
    match client.get("https://cyberneurova.ai/tools/catalog.json").send().await {
        Ok(resp) => serde_json::json!({
            "reachable": true,
            "status": resp.status().as_u16(),
        }),
        Err(e) => serde_json::json!({ "reachable": false, "error": e.to_string() }),
    }
}

/// Server-side half of diagnose: `POST /api/oauth/v1/diagnose` returns the
/// account's tier/entitlements/usage, live model-availability, recent
/// server-side errors, and the canonical endpoint list. We use the two-stage
/// flow — POST an empty body (no `client_blob` echo) and merge the `server`
/// blob into our local report ourselves. Returns `{available:false,error}` when
/// signed out or the call fails, so the local report is still useful offline.
async fn server_diagnose() -> serde_json::Value {
    let unavailable = |e: String| serde_json::json!({ "available": false, "error": e });
    let token = match tokio::task::spawn_blocking(
        crate::auth::get_fresh_access_token_blocking,
    )
    .await
    {
        Ok(Ok((_user_id, tok))) => tok,
        Ok(Err(e)) => return unavailable(format!("auth: {e:?}")),
        Err(e) => return unavailable(format!("join: {e}")),
    };
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
    {
        Ok(c) => c,
        Err(e) => return unavailable(e.to_string()),
    };
    let resp = match client
        .post("https://cyberneurova.ai/api/oauth/v1/diagnose")
        .bearer_auth(token)
        .header("X-Client-Type", "desktop")
        .json(&serde_json::json!({}))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return unavailable(e.to_string()),
    };
    let status = resp.status();
    match resp.json::<serde_json::Value>().await {
        Ok(mut v) => v
            .get_mut("server")
            .map(serde_json::Value::take)
            .unwrap_or_else(|| unavailable(format!("no server key (HTTP {status})"))),
        Err(e) => unavailable(format!("decode: {e}")),
    }
}

#[async_trait::async_trait]
impl Tool for Diagnose {
    fn name(&self) -> &'static str {
        "Diagnose"
    }
    fn description(&self) -> &'static str {
        "Inspect the local environment and return a structured health report: \
         OS/arch + app version, which common toolchains are installed (+ their \
         versions), the Tools Center tools you have installed, and whether \
         cyberneurova.ai is reachable. Read-only. Call this ONCE when you're \
         stuck on repeated tool failures (missing binary, network errors) to \
         learn the actual cause instead of guessing \u{2014} then act \
         (install the missing tool, switch approach). `also`: extra toolchains \
         to probe, e.g. [\"frida\", \"jadx\"]."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"also": ["frida", "jadx"]}"#
    }
    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: DiagnoseArgs = serde_json::from_value(args).unwrap_or_default();

        // Probe the built-in list + any caller-requested extras, concurrently.
        let mut probes: Vec<(String, &str)> = TOOLCHAINS
            .iter()
            .map(|(t, a)| (t.to_string(), *a))
            .collect();
        for extra in &parsed.also {
            if !probes.iter().any(|(t, _)| t == extra) {
                probes.push((extra.clone(), "--version"));
            }
        }
        let futures = probes
            .iter()
            .map(|(tool, arg)| async move { (tool.clone(), probe(tool, arg).await) });
        let results = futures::future::join_all(futures).await;
        let mut toolchains = serde_json::Map::new();
        for (tool, info) in results {
            toolchains.insert(tool, info);
        }

        // Installed Tools Center tools (registry lockfile).
        let installed: Vec<serde_json::Value> =
            crate::plugins::ToolRegistry::load()
                .lock()
                .installed
                .iter()
                .map(|(id, t)| serde_json::json!({ "id": id, "version": t.version }))
                .collect();

        // Reachability + the server-side enrichment blob run concurrently.
        let (net, server) = tokio::join!(reachability(), server_diagnose());

        // A terse human summary so the model gets the headline without parsing.
        let missing: Vec<&str> = TOOLCHAINS
            .iter()
            .filter(|(t, _)| toolchains.get(*t).and_then(|v| v.get("present")) == Some(&serde_json::Value::Bool(false)))
            .map(|(t, _)| *t)
            .collect();
        let reachable = net.get("reachable") == Some(&serde_json::Value::Bool(true));
        let summary = format!(
            "{} on {}/{}; {} Tools-Center tool(s) installed; cyberneurova.ai {}{}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            installed.len(),
            if reachable { "reachable" } else { "UNREACHABLE" },
            if missing.is_empty() {
                String::new()
            } else {
                format!("; not on PATH: {}", missing.join(", "))
            },
        );

        ToolResult {
            name: self.name().to_string(),
            ok: true,
            data: serde_json::json!({
                "summary": summary,
                "app_version": env!("CARGO_PKG_VERSION"),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "toolchains": toolchains,
                "tools_center_installed": installed,
                "network": net,
                "server": server,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn diagnose_returns_ok_with_env_fields() {
        crate::test_support::ensure_crypto_provider();
        // No network assertion (offline-safe): just confirm the shape + that
        // os/arch/version are populated and the probe map has our toolchains.
        let r = Diagnose::new().run(serde_json::json!({})).await;
        assert!(r.ok);
        assert_eq!(r.data["os"], std::env::consts::OS);
        assert_eq!(r.data["arch"], std::env::consts::ARCH);
        assert!(r.data["app_version"].as_str().is_some());
        // Every built-in toolchain has an entry (present true/false).
        let tc = r.data["toolchains"].as_object().expect("toolchains map");
        assert!(tc.contains_key("git"));
        assert!(tc.contains_key("python"));
        assert!(r.data["summary"].as_str().unwrap().contains(std::env::consts::OS));
    }

    #[tokio::test]
    async fn probe_reports_absent_for_bogus_binary() {
        let v = probe("definitely_not_a_real_binary_xyz", "--version").await;
        assert_eq!(v["present"], serde_json::Value::Bool(false));
    }
}
