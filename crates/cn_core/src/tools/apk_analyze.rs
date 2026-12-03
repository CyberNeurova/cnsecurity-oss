//! `ApkAnalyze` tool — extract metadata from an Android APK.
//!
//! v0.0.7 (Capabilities phase 1, Mobile surface) — wraps `aapt2 dump
//! badging` (preferred, ships with modern Android SDK build-tools)
//! with a fallback to legacy `aapt dump badging`. Returns parsed
//! package id, version, target/min SDK, permissions, activities,
//! and launchable activity.
//!
//! For deeper analysis (decompile, smali, resource extraction)
//! the model should use ShellExec with `apktool` or `jadx`. This
//! tool is just the fast metadata sniff.
//!
//! # Threat model
//!
//! Read-only: opens the APK as a zip + parses AndroidManifest.xml.
//! Doesn't execute device code. Safe to run on untrusted APKs.
//!
//! # Prereq
//!
//! `aapt2` (preferred) or `aapt` on PATH. Both ship in
//! `<android-sdk>/build-tools/<ver>/`. Friendly error if neither
//! is installed.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use super::{resolve_bundled_binary, Tool, ToolResult};

const TIMEOUT_SECS: u64 = 30;
const OUTPUT_CAP_BYTES: usize = 256 * 1024;

pub struct ApkAnalyze;

impl ApkAnalyze {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ApkAnalyze {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ApkAnalyzeArgs {
    /// Absolute path to the .apk file.
    path: String,
}

#[async_trait::async_trait]
impl Tool for ApkAnalyze {
    fn name(&self) -> &'static str {
        "ApkAnalyze"
    }

    fn description(&self) -> &'static str {
        "Extract metadata from an Android APK file: package id, version, SDK levels, permissions, activities. Wraps `aapt2 dump badging` (or legacy `aapt dump badging`). Read-only; doesn't execute device code. For deeper decompilation use ShellExec with apktool / jadx."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"path": "/abs/path/to/app.apk"}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: ApkAnalyzeArgs = match serde_json::from_value(args.clone()) {
            Ok(p) => p,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("invalid args: {e}"),
                        "args_received": args,
                    }),
                };
            }
        };

        let path = super::contained::resolve(&parsed.path);
        if !path.exists() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("APK not found: {}", parsed.path),
                }),
            };
        }
        if !path.is_file() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("path is not a file: {}", parsed.path),
                }),
            };
        }

        // In a run with a sandbox the APK is read there, never here.
        let contained = match super::contained::place() {
            Ok(super::contained::Place::Container(c)) => match c.inner_path(&path) {
                Ok(inner) => Some((c, inner)),
                Err(e) => return ToolResult { name: self.name().to_string(), ok: false, data: serde_json::json!({ "error": e }) },
            },
            Ok(super::contained::Place::Here) => None,
            Err(e) => return ToolResult { name: self.name().to_string(), ok: false, data: serde_json::json!({ "error": e }) },
        };

        // Try aapt2 first, fall back to aapt. Both have the same
        // `dump badging <apk>` invocation shape; only the binary
        // name differs.
        for binary in ["aapt2", "aapt"] {
            let dumped = match &contained {
                Some((c, inner)) => dump_badging_contained(c, binary, inner).await,
                None => run_dump_badging(binary, &path).await,
            };
            match dumped {
                Ok(parsed_output) => {
                    return ToolResult {
                        name: self.name().to_string(),
                        ok: true,
                        data: serde_json::json!({
                            "tool_used": binary,
                            "path": parsed.path,
                            "package": parsed_output.package,
                            "version_name": parsed_output.version_name,
                            "version_code": parsed_output.version_code,
                            "sdk_version": parsed_output.sdk_version,
                            "target_sdk_version": parsed_output.target_sdk_version,
                            "permissions": parsed_output.permissions,
                            "launchable_activity": parsed_output.launchable_activity,
                            "application_label": parsed_output.application_label,
                            "raw": parsed_output.raw,
                        }),
                    };
                }
                Err(DumpErr::NotFound) => continue,
                Err(DumpErr::Other(msg)) => {
                    return ToolResult {
                        name: self.name().to_string(),
                        ok: false,
                        data: serde_json::json!({
                            "error": format!("{binary} failed: {msg}"),
                            "path": parsed.path,
                        }),
                    };
                }
            }
        }

        ToolResult {
            name: self.name().to_string(),
            ok: false,
            data: serde_json::json!({
                "error": "aapt2/aapt isn't installed. Install the Android build-tools from the Tools Center in Research \u{2014} or install the Android SDK build-tools (`sdkmanager 'build-tools;34.0.0'`) and add `<sdk>/build-tools/<ver>` to PATH.",
                "path": parsed.path,
            }),
        }
    }
}

struct ParsedBadging {
    package: Option<String>,
    version_name: Option<String>,
    version_code: Option<String>,
    sdk_version: Option<String>,
    target_sdk_version: Option<String>,
    application_label: Option<String>,
    launchable_activity: Option<String>,
    permissions: Vec<String>,
    raw: String,
}

enum DumpErr {
    NotFound,
    Other(String),
}

async fn dump_badging_contained(
    c: &super::contained::Contained,
    binary: &str,
    inner_apk: &str,
) -> Result<ParsedBadging, DumpErr> {
    let out = c
        .run(&[binary, "dump", "badging", inner_apk], Duration::from_secs(TIMEOUT_SECS))
        .await
        .map_err(DumpErr::Other)?;
    if out.exit_code == Some(super::contained::NOT_FOUND) {
        return Err(DumpErr::NotFound);
    }
    if out.timed_out {
        return Err(DumpErr::Other(format!("timed out after {TIMEOUT_SECS}s")));
    }
    if !out.success() {
        return Err(DumpErr::Other(format!("exit {}: {}", out.exit_code.unwrap_or(-1), out.stderr.trim())));
    }
    Ok(parse_badging(&truncate(out.stdout.as_bytes())))
}

async fn run_dump_badging(binary: &str, apk: &PathBuf) -> Result<ParsedBadging, DumpErr> {
    let resolved = resolve_bundled_binary(binary);
    let mut cmd = Command::new(&resolved);
    cmd.arg("dump")
        .arg("badging")
        .arg(apk)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

    // In the app's job, and killed if the wait is dropped (a timeout).
    cmd.kill_on_drop(true);
    crate::agent_job::prepare(&mut cmd);
    let mut child = match cmd.spawn() {
        Ok(c) => {
            crate::agent_job::adopt(&c);
            c
        },
        Err(e) => {
            return if matches!(e.kind(), std::io::ErrorKind::NotFound) {
                Err(DumpErr::NotFound)
            } else {
                Err(DumpErr::Other(format!("spawn: {e}")))
            };
        }
    };

    let stdout_handle = child.stdout.take();
    let stderr_handle = child.stderr.take();

    let exec = async {
        let stdout_task = tokio::spawn(async move {
            if let Some(mut h) = stdout_handle {
                let mut buf = Vec::new();
                let _ = h.read_to_end(&mut buf).await;
                buf
            } else {
                Vec::new()
            }
        });
        let stderr_task = tokio::spawn(async move {
            if let Some(mut h) = stderr_handle {
                let mut buf = Vec::new();
                let _ = h.read_to_end(&mut buf).await;
                buf
            } else {
                Vec::new()
            }
        });
        let status = child.wait().await;
        let stdout = stdout_task.await.unwrap_or_default();
        let stderr = stderr_task.await.unwrap_or_default();
        (status, stdout, stderr)
    };

    let outcome = tokio::time::timeout(Duration::from_secs(TIMEOUT_SECS), exec)
        .await
        .map_err(|_| DumpErr::Other(format!("timed out after {TIMEOUT_SECS}s")))?;

    let (status, stdout_bytes, stderr_bytes) = outcome;
    let status = status.map_err(|e| DumpErr::Other(format!("wait: {e}")))?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(DumpErr::Other(format!(
            "exit {}: {}",
            status.code().unwrap_or(-1),
            stderr.trim()
        )));
    }

    let raw = truncate(&stdout_bytes);
    Ok(parse_badging(&raw))
}

/// Parse the structured-but-not-quite-machine-readable output of
/// `aapt[2] dump badging`. Sample lines:
/// ```text
/// package: name='com.example' versionCode='42' versionName='1.2.3'
/// sdkVersion:'21'
/// targetSdkVersion:'34'
/// uses-permission: name='android.permission.INTERNET'
/// application-label:'My App'
/// launchable-activity: name='com.example.MainActivity'  ...
/// ```
fn parse_badging(raw: &str) -> ParsedBadging {
    let mut p = ParsedBadging {
        package: None,
        version_name: None,
        version_code: None,
        sdk_version: None,
        target_sdk_version: None,
        application_label: None,
        launchable_activity: None,
        permissions: Vec::new(),
        raw: raw.to_string(),
    };

    for line in raw.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("package:") {
            p.package = extract_attr(rest, "name");
            p.version_code = extract_attr(rest, "versionCode");
            p.version_name = extract_attr(rest, "versionName");
        } else if let Some(rest) = line.strip_prefix("sdkVersion:") {
            p.sdk_version = Some(rest.trim().trim_matches('\'').to_string());
        } else if let Some(rest) = line.strip_prefix("targetSdkVersion:") {
            p.target_sdk_version = Some(rest.trim().trim_matches('\'').to_string());
        } else if let Some(rest) = line.strip_prefix("uses-permission:") {
            if let Some(name) = extract_attr(rest, "name") {
                p.permissions.push(name);
            }
        } else if let Some(rest) = line.strip_prefix("application-label:") {
            p.application_label = Some(rest.trim().trim_matches('\'').to_string());
        } else if let Some(rest) = line.strip_prefix("launchable-activity:") {
            p.launchable_activity = extract_attr(rest, "name");
        }
    }

    p
}

/// Extract `attr='value'` from a fragment like `name='com.x' versionCode='42'`.
fn extract_attr(s: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}='");
    let start = s.find(&needle)? + needle.len();
    let rest = &s[start..];
    let end = rest.find('\'')?;
    Some(rest[..end].to_string())
}

fn truncate(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    if s.len() <= OUTPUT_CAP_BYTES {
        return s.into_owned();
    }
    let head = &s[..OUTPUT_CAP_BYTES / 2];
    let tail = &s[s.len() - OUTPUT_CAP_BYTES / 2..];
    format!("{head}\n\n…[badging output truncated]…\n\n{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn with_a_sandbox_the_apk_is_read_there_falling_back_from_aapt2_to_aapt() {
        use crate::sandbox::docker::{with_container, ContainerOutput, ContainerShell};
        use std::sync::{Arc, Mutex};
        struct ApkBox { root: PathBuf, ran: Mutex<Vec<String>> }
        #[async_trait::async_trait]
        impl ContainerShell for ApkBox {
            async fn exec_in_container(&self, cmd: &str, _t: Duration) -> anyhow::Result<ContainerOutput> {
                self.ran.lock().unwrap().push(cmd.into());
                Ok(if cmd.starts_with("'aapt2'") {
                    ContainerOutput { stdout: String::new(), stderr: "not found".into(), exit_code: Some(127), timed_out: false }
                } else {
                    ContainerOutput {
                        stdout: "package: name='com.example' versionCode='4' versionName='1.0'\nuses-permission: name='android.permission.INTERNET'\n".into(),
                        stderr: String::new(), exit_code: Some(0), timed_out: false,
                    }
                })
            }
            fn label(&self) -> String { "box".into() }
            fn mount(&self) -> Option<(PathBuf, String)> { Some((self.root.clone(), "/workspace".into())) }
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("app.apk"), b"PK").unwrap();
        let fake = Arc::new(ApkBox { root: root.clone(), ran: Mutex::new(vec![]) });
        let args = serde_json::json!({ "path": root.join("app.apk") });
        let r = with_container(fake.clone(), async move { ApkAnalyze::new().run(args).await }).await;
        assert!(r.ok, "{}", r.data);
        assert_eq!(r.data["tool_used"], "aapt");
        assert_eq!(r.data["package"], "com.example");
        let ran = fake.ran.lock().unwrap();
        assert_eq!(ran[0], "'aapt2' 'dump' 'badging' '/workspace/app.apk'");
        assert_eq!(ran[1], "'aapt' 'dump' 'badging' '/workspace/app.apk'");
    }

    #[test]
    fn parses_basic_badging() {
        let raw = "package: name='com.example.app' versionCode='42' versionName='1.2.3'
sdkVersion:'21'
targetSdkVersion:'34'
uses-permission: name='android.permission.INTERNET'
uses-permission: name='android.permission.CAMERA'
application-label:'My App'
launchable-activity: name='com.example.app.MainActivity'  label=''  icon=''";
        let p = parse_badging(raw);
        assert_eq!(p.package.as_deref(), Some("com.example.app"));
        assert_eq!(p.version_code.as_deref(), Some("42"));
        assert_eq!(p.version_name.as_deref(), Some("1.2.3"));
        assert_eq!(p.sdk_version.as_deref(), Some("21"));
        assert_eq!(p.target_sdk_version.as_deref(), Some("34"));
        assert_eq!(p.permissions.len(), 2);
        assert!(p.permissions.iter().any(|x| x == "android.permission.INTERNET"));
        assert_eq!(p.application_label.as_deref(), Some("My App"));
        assert_eq!(p.launchable_activity.as_deref(), Some("com.example.app.MainActivity"));
    }
}
