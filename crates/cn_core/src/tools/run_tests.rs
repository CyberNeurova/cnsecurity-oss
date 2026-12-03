//! `RunTests` tool — detect the project's test framework and run it.
//!
//! Slice 68u (Stage 3a) — autonomous "write-test-fix-retest" loops
//! need a structured test runner the model can call without
//! reimplementing detection per project. RunTests:
//!
//! 1. Walks the workdir to detect the framework: Cargo.toml → cargo,
//!    package.json → npm, pytest.ini / pyproject.toml [tool.pytest]
//!    → pytest, go.mod → go test.
//! 2. Invokes the appropriate command (`cargo test`, `npm test`,
//!    `pytest`, `go test ./...`).
//! 3. Captures stdout / stderr / exit code.
//! 4. Returns a structured result: `passed: bool`, `summary: "..."`,
//!    `failures: [...]` so the model can react without re-parsing.
//!
//! Failures are best-effort parsed from each framework's output
//! patterns; raw stdout/stderr is also returned so the model can
//! self-correct on edge cases the parser misses.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use super::{Tool, ToolResult};

const DEFAULT_TIMEOUT_SECS: u64 = 180;
const HARD_TIMEOUT_SECS: u64 = 900;
const OUTPUT_CAP_BYTES: usize = 128 * 1024;

pub struct RunTests;

impl RunTests {
    pub fn new() -> Self {
        Self
    }
}

impl Default for RunTests {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RunTestsArgs {
    /// Optional path override; defaults to the chat's workdir
    /// (`cwd` set to the process cwd at this layer; the agent loop
    /// itself doesn't yet inject workdir here, so the model should
    /// pass it explicitly when running outside cwd).
    #[serde(default)]
    cwd: Option<String>,
    /// Optional explicit framework override. One of: `cargo`, `npm`,
    /// `pytest`, `go`. When omitted, RunTests auto-detects from
    /// project files.
    #[serde(default)]
    framework: Option<String>,
    /// Optional extra args appended after the framework's base
    /// invocation (e.g. `--test foo` for cargo, `path/to/test_*.py`
    /// for pytest).
    #[serde(default)]
    extra_args: Option<Vec<String>>,
    /// Timeout in seconds. Default 180, hard cap 900 (tests can take
    /// a while).
    #[serde(default)]
    timeout_seconds: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framework {
    Cargo,
    Npm,
    Pytest,
    /// Python's stdlib runner. Distinct from [`Framework::Pytest`] because pytest
    /// is a third-party package that may simply not be installed — `unittest`
    /// always is. Chosen for a bare directory of `test_*.py` files that use
    /// `unittest`, where assuming pytest would fail with "No module named pytest".
    Unittest,
    Go,
}

impl Framework {
    fn from_str(s: &str) -> Option<Self> {
        match s {
            "cargo" | "rust" => Some(Framework::Cargo),
            "npm" | "node" | "jest" => Some(Framework::Npm),
            "pytest" => Some(Framework::Pytest),
            "unittest" => Some(Framework::Unittest),
            // Bare "python" stays pytest for backwards compatibility — it is what
            // the arg used to mean, and an explicit `framework` is a deliberate
            // caller choice, unlike auto-detection.
            "python" => Some(Framework::Pytest),
            "go" => Some(Framework::Go),
            _ => None,
        }
    }

    fn command(self) -> (&'static str, Vec<&'static str>) {
        match self {
            Framework::Cargo => ("cargo", vec!["test"]),
            Framework::Npm => ("npm", vec!["test", "--silent"]),
            // Invoke pytest as a MODULE (`python -m pytest`), not the bare
            // `pytest` console script: on Windows (and any env where pytest was
            // `pip install`ed without its Scripts dir on PATH) there is no
            // `pytest.exe`, so spawning `pytest` fails "program not found" even
            // right after install. `python -m pytest` resolves via the same
            // interpreter that has the package. (Verified: the hard codegen
            // benchmark hit exactly this — RunTests failed, the agent fell back to
            // ShellExec `python -m pytest`, which passed.)
            Framework::Pytest => ("python", vec!["-m", "pytest", "--tb=short"]),
            // `discover` walks the start dir for `test*.py` and puts it on
            // sys.path, so a flat project (`test_all.py` importing `mathx`) runs
            // without any config or packaging.
            Framework::Unittest => ("python", vec!["-m", "unittest", "discover", "-v"]),
            Framework::Go => ("go", vec!["test", "./..."]),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Framework::Cargo => "cargo",
            Framework::Npm => "npm",
            Framework::Pytest => "pytest",
            Framework::Unittest => "unittest",
            Framework::Go => "go",
        }
    }
}

/// Auto-detect framework by checking for tell-tale project files.
/// Order matters — first match wins.
fn detect_framework(cwd: &Path) -> Option<Framework> {
    if cwd.join("Cargo.toml").exists() {
        return Some(Framework::Cargo);
    }
    if cwd.join("go.mod").exists() {
        return Some(Framework::Go);
    }
    if cwd.join("package.json").exists() {
        return Some(Framework::Npm);
    }
    if cwd.join("pytest.ini").exists()
        || cwd.join("pyproject.toml").exists()
        || cwd.join("setup.cfg").exists()
        || cwd.join("conftest.py").exists()
    {
        return Some(Framework::Pytest);
    }
    // No project config — but a bare directory of test files is still a testable
    // project. Detection used to stop here, so a folder holding `test_all.py` and
    // nothing else reported "couldn't detect a test framework"; the agent then
    // fell back to raw `ShellExec python -m unittest`, observed live in both `s3`
    // and `s7d`. Routing around our own test tool is a strong signal it failed.
    detect_python_tests(cwd)
}

/// Python test files present with no config: decide between pytest and the stdlib
/// runner by looking at what the tests actually use.
///
/// Deliberately CONTENT-based rather than assuming one or the other. pytest is a
/// third-party package that may not be installed (`python -m pytest` then dies
/// with "No module named pytest"), while `unittest` always ships with Python — so
/// guessing pytest is the riskier default. But pytest-style tests (bare `def
/// test_x()` functions, no `TestCase`) are invisible to `unittest discover`, which
/// would silently report "Ran 0 tests". Reading the files settles it without
/// spawning a probe subprocess.
fn detect_python_tests(cwd: &Path) -> Option<Framework> {
    /// Enough files to be confident without walking a huge tree.
    const MAX_FILES_SCANNED: usize = 20;
    /// Only the head of each file — imports live at the top.
    const MAX_HEAD_BYTES: usize = 4096;

    let entries = std::fs::read_dir(cwd).ok()?;
    let mut test_files: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
        if !name.ends_with(".py") {
            continue;
        }
        if name.starts_with("test_") || name.ends_with("_test.py") || name == "tests.py" {
            test_files.push(path);
        }
    }
    if test_files.is_empty() {
        return None;
    }

    // Any file using unittest means `unittest discover` will find real tests, and
    // it needs nothing installed. Prefer it.
    test_files.sort();
    for path in test_files.iter().take(MAX_FILES_SCANNED) {
        let Ok(body) = std::fs::read(path) else { continue };
        let head = String::from_utf8_lossy(&body[..body.len().min(MAX_HEAD_BYTES)]);
        if head.contains("import unittest") || head.contains("unittest.TestCase") {
            return Some(Framework::Unittest);
        }
    }
    // Test files that are not unittest-shaped — pytest's idiom.
    Some(Framework::Pytest)
}

/// Parse a best-effort list of failing test names from the
/// framework's output. Returns an empty vec when nothing matches
/// — the model still has the raw stdout/stderr to inspect.
fn parse_failures(framework: Framework, stdout: &str, stderr: &str) -> Vec<String> {
    let combined = format!("{stdout}\n{stderr}");
    let mut out = Vec::new();
    match framework {
        Framework::Cargo => {
            // cargo test prints lines like:
            //   test path::to::test_name ... FAILED
            // and at the end:
            //   failures:
            //       path::to::test_name
            for line in combined.lines() {
                if line.trim_start().starts_with("test ") && line.ends_with("FAILED") {
                    if let Some(name) = line.strip_prefix("test ") {
                        if let Some((name, _)) = name.split_once(' ') {
                            out.push(name.to_string());
                        }
                    }
                }
            }
        }
        Framework::Npm => {
            // Jest / Mocha pattern: lines starting with "FAIL "
            // (file path) and lines containing "✕" or "FAIL".
            for line in combined.lines() {
                let t = line.trim();
                if t.starts_with("FAIL ") || t.contains('\u{2715}') {
                    out.push(t.to_string());
                }
            }
        }
        Framework::Unittest => {
            // `unittest -v` prints one line per problem, e.g.
            //   FAIL: test_dedupe_order (test_all.T.test_dedupe_order)
            //   ERROR: test_mean_empty (test_all.T.test_mean_empty)
            // Both count as failures; the name is the first token after the colon.
            for line in combined.lines() {
                let t = line.trim();
                let Some(rest) = t.strip_prefix("FAIL: ").or_else(|| t.strip_prefix("ERROR: "))
                else {
                    continue;
                };
                let name = rest.split_whitespace().next().unwrap_or(rest);
                if !name.is_empty() {
                    out.push(name.to_string());
                }
            }
        }
        Framework::Pytest => {
            // pytest summary section prints lines like:
            //   FAILED tests/test_foo.py::test_bar
            for line in combined.lines() {
                if line.trim_start().starts_with("FAILED ") {
                    out.push(line.trim_start().to_string());
                }
            }
        }
        Framework::Go => {
            // `go test` prints `--- FAIL: TestName (0.00s)` per failure.
            for line in combined.lines() {
                if line.trim_start().starts_with("--- FAIL:") {
                    out.push(line.trim_start().to_string());
                }
            }
        }
    }
    out.truncate(50); // bound list size
    out
}

#[async_trait::async_trait]
impl Tool for RunTests {
    fn name(&self) -> &'static str {
        "RunTests"
    }

    fn description(&self) -> &'static str {
        "Run the project's tests. Auto-detects cargo / npm / pytest / go from project files; pass `framework` to override. Returns structured pass/fail summary so the model can self-correct."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"cwd": "<dir>", "framework": "cargo|npm|pytest|go", "extra_args": ["..."], "timeout_seconds": 180}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: RunTestsArgs = match serde_json::from_value(args.clone()) {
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

        let cwd: PathBuf = match parsed.cwd.as_deref().map(str::trim) {
            Some(c) if !c.is_empty() => PathBuf::from(c),
            // The RUN's workdir when the engine installed one, else the process
            // CWD as before. Without this the desktop app — which deliberately
            // never `set_current_dir`s — ran this in whatever directory the
            // executable was launched from instead of the user's project. See
            // `crate::tool_cwd`.
            _ => crate::tool_cwd::effective(),
        };

        let framework: Framework = match parsed
            .framework
            .as_deref()
            .and_then(Framework::from_str)
            .or_else(|| detect_framework(&cwd))
        {
            Some(f) => f,
            None => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!(
                            "couldn't detect a test framework in {} — looked for Cargo.toml, go.mod, package.json, a pytest config (pytest.ini / pyproject.toml / setup.cfg / conftest.py), and Python test files (test_*.py, *_test.py). Pass 'framework' explicitly: cargo | npm | pytest | unittest | go.",
                            cwd.display()
                        ),
                    }),
                };
            }
        };
        let timeout_secs = parsed
            .timeout_seconds
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
            .min(HARD_TIMEOUT_SECS)
            .max(1);
        let (cmd_name, base_args) = framework.command();
        let mut argv: Vec<String> = base_args.into_iter().map(|s| s.to_string()).collect();
        if let Some(extra) = parsed.extra_args.as_ref() {
            argv.extend(extra.iter().cloned());
        }

        log::info!(
            "[cyberneurova::tools::RunTests] {} {:?} cwd={} timeout={}s",
            cmd_name,
            argv,
            cwd.display(),
            timeout_secs
        );

        let mut cmd = Command::new(cmd_name);
        // Output pipes a server the tests leave running can't pin (see `child_pipes`).
        let pipes = crate::child_pipes::attach(&mut cmd);
        cmd.args(&argv)
            .current_dir(&cwd)
            .stdin(Stdio::null())
            // Backstop against orphaning the test/command process: whichever way
            // this ends (its own 900s cap, or a user Stop that the engine acts on by abandoning this
            // future), dropping the
            // `Child` must take the process with it. Windows `Command` has no
            // kill-on-drop by default, so a dropped future left the process running
            // for the rest of the app's life.
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

        let start = std::time::Instant::now();
        crate::agent_job::prepare(&mut cmd);
        let mut child = match cmd.spawn() {
            // Under the app-lifetime job: a test run (and its workers) dies with
            // the app instead of orphaning (see `agent_job`).
            Ok(c) => {
                crate::agent_job::adopt(&c);
                c
            }
            Err(e) => {
                let hint = if matches!(e.kind(), std::io::ErrorKind::NotFound) {
                    format!(" (is `{cmd_name}` on your PATH?)")
                } else {
                    String::new()
                };
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("spawn failed: {e}{hint}"),
                        "framework": framework.label(),
                        "cwd": cwd.to_string_lossy().to_string(),
                    }),
                };
            }
        };

        drop(cmd); // it holds a copy of each write end
        let (stdout_handle, stderr_handle) = pipes.take(&mut child).await;
        // Read into shared buffers, so the output so far can be taken without
        // waiting for the pipes to end: a server the tests started (and left
        // running) holds them open after the test command exits. Waiting for that
        // ran every such call to its time limit and reported "timed out".
        let (out_buf, err_buf) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
        let mut stdout_task = tokio::spawn(read_capped(stdout_handle, out_buf.clone()));
        let mut stderr_task = tokio::spawn(read_capped(stderr_handle, err_buf.clone()));
        let exec = async {
            let status = child.wait().await;
            let both = async {
                let _ = (&mut stdout_task).await;
                let _ = (&mut stderr_task).await;
            };
            if tokio::time::timeout(Duration::from_secs(2), both).await.is_err() {
                log::info!("[cyberneurova::tools::RunTests] a process the tests started still holds the output pipe; taking what was captured");
            }
            status
        };

        let outcome = tokio::time::timeout(Duration::from_secs(timeout_secs), exec)
            .await
            .map(|status| {
                let take = |b: &Arc<Mutex<Vec<u8>>>| std::mem::take(&mut *b.lock().unwrap_or_else(|p| p.into_inner()));
                (status, take(&out_buf), take(&err_buf))
            });
        stdout_task.abort();
        stderr_task.abort();
        if outcome.is_err() {
            crate::agent_job::kill_tree(&mut child);
        }
        let elapsed_ms = start.elapsed().as_millis() as u64;

        match outcome {
            Ok((Ok(status), stdout_bytes, stderr_bytes)) => {
                let stdout = truncate(&stdout_bytes);
                let stderr = truncate(&stderr_bytes);
                let passed = status.success();
                let failures = if passed {
                    Vec::new()
                } else {
                    parse_failures(framework, &stdout, &stderr)
                };
                let summary = if passed {
                    format!("{} tests passed ({} ms)", framework.label(), elapsed_ms)
                } else {
                    format!(
                        "{} tests FAILED ({} failure(s) parsed, exit code {:?})",
                        framework.label(),
                        failures.len(),
                        status.code()
                    )
                };
                ToolResult {
                    name: self.name().to_string(),
                    ok: passed,
                    data: serde_json::json!({
                        "framework": framework.label(),
                        "passed": passed,
                        "exit_code": status.code(),
                        "elapsed_ms": elapsed_ms,
                        "failures": failures,
                        "summary": summary,
                        "stdout": stdout,
                        "stderr": stderr,
                    }),
                }
            }
            Ok((Err(e), _, _)) => ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("wait failed: {e}"),
                    "framework": framework.label(),
                }),
            },
            Err(_) => ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("timed out after {timeout_secs}s"),
                    "framework": framework.label(),
                }),
            },
        }
    }
}

/// Read a stream into `buf` until it ends, keeping at most 16 MB (more is read
/// and dropped, so the child never blocks on a full pipe).
async fn read_capped(pipe: Option<crate::child_pipes::PipeReader>, buf: Arc<Mutex<Vec<u8>>>) {
    const KEEP: usize = 16 * 1024 * 1024;
    let Some(mut pipe) = pipe else { return };
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        match pipe.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut b = buf.lock().unwrap_or_else(|p| p.into_inner());
                let room = KEEP.saturating_sub(b.len());
                b.extend_from_slice(&chunk[..n.min(room)]);
            }
        }
    }
}

fn truncate(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    if s.len() <= OUTPUT_CAP_BYTES {
        return s.into_owned();
    }
    // UTF-8-safe: a raw byte slice here panics when the cut lands inside a
    // multibyte char, and a panic on this thread freezes the UI (see `crate::text`).
    let head = crate::text::floor_char_boundary(&s, OUTPUT_CAP_BYTES / 2);
    let tail = crate::text::ceil_char_boundary(&s, s.len() - OUTPUT_CAP_BYTES / 2);
    format!("{head}\n\n…[test output truncated]…\n\n{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a temp dir containing the given `name -> contents` files.
    fn dir_with(files: &[(&str, &str)]) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        for (name, body) in files {
            std::fs::write(d.path().join(name), body).unwrap();
        }
        d
    }

    const UNITTEST_FILE: &str = "import unittest\n\nclass T(unittest.TestCase):\n    def test_x(self):\n        self.assertEqual(1, 1)\n";
    const PYTEST_FILE: &str = "from mathx import mean\n\ndef test_mean():\n    assert mean([2, 4]) == 3.0\n";

    /// The reported bug: a flat folder of `test_*.py` and nothing else reported
    /// "couldn't detect a test framework", so the agent fell back to raw shell
    /// (observed live in `s3` and `s7d`).
    #[test]
    fn detects_a_bare_unittest_directory() {
        let d = dir_with(&[("mathx.py", "def mean(xs): return 0"), ("test_all.py", UNITTEST_FILE)]);
        assert_eq!(detect_framework(d.path()), Some(Framework::Unittest));
    }

    /// Test files that are NOT unittest-shaped are pytest's idiom — `unittest
    /// discover` would silently find zero tests in these.
    #[test]
    fn bare_pytest_style_files_choose_pytest() {
        let d = dir_with(&[("test_math.py", PYTEST_FILE)]);
        assert_eq!(detect_framework(d.path()), Some(Framework::Pytest));
    }

    #[test]
    fn recognises_the_usual_test_file_namings() {
        for name in ["test_all.py", "math_test.py", "tests.py"] {
            let d = dir_with(&[(name, UNITTEST_FILE)]);
            assert_eq!(detect_framework(d.path()), Some(Framework::Unittest), "{name}");
        }
    }

    /// An explicit pytest config still wins — it says which runner is intended.
    #[test]
    fn a_pytest_config_outranks_file_contents() {
        let d = dir_with(&[("pytest.ini", "[pytest]\n"), ("test_all.py", UNITTEST_FILE)]);
        assert_eq!(detect_framework(d.path()), Some(Framework::Pytest));
    }

    /// Detection must not fire on a directory with no tests at all.
    #[test]
    fn a_directory_without_tests_detects_nothing() {
        let d = dir_with(&[("main.py", "print('hi')"), ("notes.txt", "hello")]);
        assert_eq!(detect_framework(d.path()), None);
    }

    /// A python file that merely mentions tests is not a test file.
    #[test]
    fn a_non_test_python_file_is_not_a_test_file() {
        let d = dir_with(&[("contest.py", UNITTEST_FILE)]);
        assert_eq!(detect_framework(d.path()), None);
    }

    #[test]
    fn stronger_signals_still_win() {
        let d = dir_with(&[("Cargo.toml", ""), ("test_all.py", UNITTEST_FILE)]);
        assert_eq!(detect_framework(d.path()), Some(Framework::Cargo));
        let d = dir_with(&[("package.json", "{}"), ("test_all.py", UNITTEST_FILE)]);
        assert_eq!(detect_framework(d.path()), Some(Framework::Npm));
    }

    #[test]
    fn unittest_is_selectable_explicitly() {
        assert_eq!(Framework::from_str("unittest"), Some(Framework::Unittest));
        // `python` kept its old meaning so existing callers are unchanged.
        assert_eq!(Framework::from_str("python"), Some(Framework::Pytest));
    }

    #[test]
    fn unittest_runs_via_discover() {
        let (cmd, args) = Framework::Unittest.command();
        assert_eq!(cmd, "python");
        assert_eq!(args, vec!["-m", "unittest", "discover", "-v"]);
    }

    /// Real `python -m unittest discover -v` output, captured from the failing
    /// fixture in `s7`. Both FAIL and ERROR count as failures.
    #[test]
    fn parses_real_unittest_failure_output() {
        let stdout = "\
test_mean (test_all.T.test_mean) ... ok
FAIL: test_dedupe_order (test_all.T.test_dedupe_order)
ERROR: test_mean_empty (test_all.T.test_mean_empty)
";
        let failures = parse_failures(Framework::Unittest, stdout, "");
        assert_eq!(failures, vec!["test_dedupe_order", "test_mean_empty"]);
    }

    #[test]
    fn a_clean_unittest_run_reports_no_failures() {
        let stdout = "test_mean (test_all.T.test_mean) ... ok\n\nOK\n";
        assert!(parse_failures(Framework::Unittest, stdout, "").is_empty());
    }

    /// Tests that leave a process running with the output pipe (a server a
    /// fixture started) must not run the call to its time limit: the pipe never
    /// ends while that process lives. Before, this reported "timed out" though
    /// every test had passed.
    #[tokio::test]
    async fn a_process_the_tests_leave_running_doesnt_stall_the_result() {
        let python = if cfg!(windows) { "python" } else { "python3" };
        if !std::process::Command::new(python).args(["-m", "pytest", "--version"]).output().is_ok_and(|o| o.status.success()) {
            eprintln!("skipped: no pytest here");
            return;
        }
        let d = dir_with(&[(
            "test_leaves_one.py",
            "import subprocess, sys

def test_starts_a_server():
    subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(25)'])
    assert True
",
        )]);
        let started = std::time::Instant::now();
        let r = RunTests
            .run(serde_json::json!({ "cwd": d.path().to_string_lossy(), "framework": "pytest", "timeout_seconds": 20 }))
            .await;
        assert!(r.ok, "{:?}", r.data);
        assert!(started.elapsed() < std::time::Duration::from_secs(15), "took {:?}", started.elapsed());
        assert!(r.data["stdout"].as_str().unwrap_or("").contains("1 passed"), "{:?}", r.data);
    }
}
