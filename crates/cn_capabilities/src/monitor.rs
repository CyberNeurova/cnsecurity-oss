//! `Monitor` — dynamic behavioral monitoring via Frida (the "what actually gets
//! hit at runtime" lens, so research isn't guesswork).
//!
//! Vendored from samsung_research/tools/recon/monitor (monitor.js +
//! monitor_run.py). Attaches to a LIVE process (e.g. `system_server` while the
//! user connects to wifi / sends a file) or spawns a harness, and streams the
//! flow+memory trace: which entry functions are hit, heap allocations, and any
//! `memcpy`/`memmove` whose length exceeds its destination allocation — a real
//! runtime overflow, with a symbolized backtrace.
//!
//! Pairs with the static lenses: `Recon` finds candidate bugs in the decompiled
//! corpus; `Monitor` confirms which are actually reached and catches overflows
//! with real values. Requires frida (host pip pkg + `frida-server` on device);
//! when absent the tool says how to set it up.

use std::path::PathBuf;
use std::process::Stdio;

use cn_core::tools::{Tool, ToolResult};

const MONITOR_JS: &str = include_str!("monitor_assets/monitor.js");
const MONITOR_RUN_PY: &str = include_str!("monitor_assets/monitor_run.py");

fn materialize() -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join("cyberneurova_monitor");
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir monitor: {e}"))?;
    std::fs::write(dir.join("monitor.js"), MONITOR_JS).map_err(|e| format!("write monitor.js: {e}"))?;
    std::fs::write(dir.join("monitor_run.py"), MONITOR_RUN_PY)
        .map_err(|e| format!("write monitor_run.py: {e}"))?;
    Ok(dir)
}

pub struct RuntimeMonitor;
impl RuntimeMonitor {
    pub fn new() -> Self {
        Self
    }
}
impl Default for RuntimeMonitor {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(serde::Deserialize)]
struct Args {
    /// pid or process name to attach to (e.g. "system_server").
    #[serde(default)]
    attach: Option<String>,
    /// argv to spawn under Frida (binary + args).
    #[serde(default)]
    spawn: Vec<String>,
    /// trace window seconds (attach: window to trigger the action; spawn: run time).
    #[serde(default)]
    seconds: Option<f64>,
    /// optional CONFIG override (which lib/entry funcs/copy wrappers to hook).
    #[serde(default)]
    config: Option<serde_json::Value>,
}

#[async_trait::async_trait]
impl Tool for RuntimeMonitor {
    fn name(&self) -> &'static str {
        "RuntimeMonitor"
    }

    fn tags(&self) -> &'static [&'static str] {
        &["recon"]
    }

    fn description(&self) -> &'static str {
        "Dynamically MONITOR what a target actually hits at runtime via Frida (Android \
         device over USB) — so you analyze the real code path instead of guessing. \
         {attach: \"<pid|process name>\"} watches a LIVE process (e.g. system_server \
         while you connect to wifi or send a file in an app); {spawn: [\"<binary>\", \
         \"<args>\"]} runs a harness. Streams entry functions hit, heap allocations, \
         and any memcpy whose length exceeds its destination (a runtime overflow + \
         backtrace). `seconds` = trace window (attach: window to trigger the action, \
         default 15; spawn default 5). `config` overrides which lib/funcs to hook. \
         Pairs with Recon (static candidates → Monitor confirms what's reached). Needs \
         frida: EnsureTool frida, and frida-server running on the device."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"attach": "system_server", "seconds": 15}  OR  {"spawn": ["/data/local/tmp/decode", "in.bin"], "seconds": 5}"#
    }

    /// The hint shows two alternatives (not one JSON object), so it can't derive a
    /// schema — spell it out.
    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "attach": {"type": "string", "description": "Process name or pid to attach to."},
                "spawn": {"type": "array", "items": {"type": "string"}, "description": "Command + args to launch and watch."},
                "seconds": {"type": "integer", "description": "How long to watch."},
                "config": {"type": "object", "description": "Overrides which lib/funcs to hook."}
            }
        })
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let a: Args = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => return err(&format!("bad args: {e}")),
        };
        if a.attach.is_none() && a.spawn.is_empty() {
            return err("need either {attach: \"<proc>\"} or {spawn: [\"<binary>\", ...]}");
        }
        let res = tokio::task::spawn_blocking(move || run_monitor(&a)).await;
        match res {
            Ok(Ok(out)) => ok(serde_json::json!({
                "trace": out,
                "hint": "Look for OVERFLOW flags (copy length > dest alloc) and the entry functions hit — those are the reached, real code paths to decompile/Recon next.",
            })),
            Ok(Err(e)) => err(&e),
            Err(e) => err(&format!("monitor task failed to join: {e}")),
        }
    }
}

fn run_monitor(a: &Args) -> Result<String, String> {
    use std::process::Command;
    let dir = materialize()?;
    let py = if cfg!(windows) { "python" } else { "python3" };
    let mut cmd = Command::new(py);
    cmd.current_dir(&dir).arg("monitor_run.py");
    if let Some(t) = &a.attach {
        cmd.arg("--attach").arg(t);
    }
    if !a.spawn.is_empty() {
        cmd.arg("--spawn");
        for s in &a.spawn {
            cmd.arg(s);
        }
    }
    if let Some(s) = a.seconds {
        cmd.arg("--seconds").arg(format!("{s}"));
    }
    if let Some(cfg) = &a.config {
        let cfg_path = dir.join("config.json");
        std::fs::write(&cfg_path, serde_json::to_string(cfg).unwrap_or_default())
            .map_err(|e| format!("write config: {e}"))?;
        cmd.arg("--config").arg(&cfg_path);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    // In the app's job: it ends with the app, even on a crash.
    cn_core::agent_job::prepare_std(&mut cmd);
    let out = cmd
        .spawn()
        .and_then(|c| {
            cn_core::agent_job::adopt_std(&c);
            c.wait_with_output()
        })
        .map_err(|e| format!("could not run monitor (python: {e}); is python on PATH?"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Frida missing / no device → python raises; surface a clear setup hint.
    if stdout.trim().is_empty() && !stderr.trim().is_empty() {
        let se = stderr.to_lowercase();
        if se.contains("no module named 'frida'") || se.contains("modulenotfounderror") {
            return Err("frida is not installed on the host. Install it: EnsureTool {\"tool\":\"frida\"} (pip install frida-tools), and run frida-server on the device.".to_string());
        }
        if se.contains("usb") || se.contains("device") || se.contains("timed out") {
            return Err(format!("no Frida device reachable (USB Android device + frida-server required). Detail: {}", stderr.chars().take(400).collect::<String>()));
        }
        return Err(format!("monitor failed: {}", stderr.chars().take(600).collect::<String>()));
    }
    let combined = format!("{stdout}\n{stderr}");
    Ok(combined.chars().take(12_000).collect())
}

fn ok(data: serde_json::Value) -> ToolResult {
    ToolResult { name: "Monitor".to_string(), ok: true, data }
}
fn err(msg: &str) -> ToolResult {
    ToolResult { name: "Monitor".to_string(), ok: false, data: serde_json::json!({ "error": msg }) }
}
