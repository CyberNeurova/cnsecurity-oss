//! L0 — the measurement harness. Turns "reliability" into a number with a
//! denominator you can recompute on demand.
//!
//! # Why this exists
//!
//! The capability dashboard reported figures like "software dev 82%" and
//! "complex multi-step 68%". A static review has no denominator — no task set, no
//! pass/fail runs — so those were estimates formatted to look measured. Without an
//! instrument you cannot tell whether a change to the engine helped or hurt,
//! because there is no baseline to compare against.
//!
//! This module is that instrument. A [`TaskCase`] is a concrete, graded task:
//! fixtures to seed, a prompt to run, and a DETERMINISTIC [`check`](TaskCase::check)
//! that inspects the resulting workspace (and the run's facts) to decide pass or
//! fail — no model grades its own work. [`run_case`] executes one case against the
//! real engine ([`crate::engine::run_headless`]) in a throwaway temp workspace and
//! records an [`EvalResult`]: passed, iterations, tool calls, wall time, and — on
//! failure — WHY ([`FailureClass`]). [`Report`] aggregates results into per-category
//! pass rates. The dashboard's percentages are then COMPUTED here or deleted.
//!
//! # Running it
//!
//! Driving the engine needs a signed-in keyring + network + a model, exactly like
//! the `live_` tests, so the end-to-end runner lives behind an `#[ignore]`d live
//! test (`live_eval_suite`). The framework itself — the check library, failure
//! classification and aggregation — is pure and unit-tested without a model, so a
//! regression in the SCORING logic is caught offline.

use std::path::Path;

/// The task taxonomy — the same categories the dashboard claims, now defined as
/// concrete runnable cases rather than adjectives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    SoftwareDev,
    FileSystem,
    Research,
    SystemAdmin,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::SoftwareDev => "software-dev",
            Category::FileSystem => "file-system",
            Category::Research => "research",
            Category::SystemAdmin => "system-admin",
        }
    }
}

/// The run's observable facts, handed to a case's deterministic check alongside
/// the workspace. A thin projection of [`crate::engine::HeadlessOutcome`] so a
/// check never has to know the engine's internals.
pub struct RunFacts {
    pub final_reply: String,
    /// `"name(ok=bool)"` per executed tool, in order.
    pub tool_calls: Vec<String>,
    pub iterations: usize,
    pub files_changed: usize,
    pub error: Option<String>,
}

impl RunFacts {
    /// Did a tool of this name run AND succeed at least once?
    pub fn ran_ok(&self, tool: &str) -> bool {
        let needle = format!("{tool}(ok=true)");
        self.tool_calls.iter().any(|t| *t == needle)
    }
}

/// Why a case failed, so a suite run tells you the SHAPE of the failures, not just
/// the count — the signal that says which engine weakness to attack next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    /// The run aborted (auth/network/inference error).
    Error,
    /// The run hit its iteration/turn budget without finishing.
    Loop,
    /// The run ended cleanly but the expected artifact is missing.
    Incomplete,
    /// The artifact exists but is wrong.
    Wrong,
}

impl FailureClass {
    pub fn label(self) -> &'static str {
        match self {
            FailureClass::Error => "error",
            FailureClass::Loop => "loop",
            FailureClass::Incomplete => "incomplete",
            FailureClass::Wrong => "wrong",
        }
    }
}

/// The verdict a case's check returns.
pub struct CheckOutcome {
    pub passed: bool,
    /// Human-readable one-liner — what was expected vs. found.
    pub detail: String,
    /// When `!passed`, whether the artifact was missing (`Incomplete`) or present
    /// but wrong (`Wrong`). Ignored on pass.
    pub wrong_not_missing: bool,
}

impl CheckOutcome {
    pub fn pass(detail: impl Into<String>) -> Self {
        Self { passed: true, detail: detail.into(), wrong_not_missing: false }
    }
    /// The expected artifact is absent.
    pub fn missing(detail: impl Into<String>) -> Self {
        Self { passed: false, detail: detail.into(), wrong_not_missing: false }
    }
    /// The artifact exists but its content/behaviour is wrong.
    pub fn wrong(detail: impl Into<String>) -> Self {
        Self { passed: false, detail: detail.into(), wrong_not_missing: true }
    }
}

/// One graded task case.
pub struct TaskCase {
    pub id: &'static str,
    pub category: Category,
    pub prompt: &'static str,
    /// Seed fixtures into the (empty) workspace before the run.
    pub setup: fn(&Path),
    /// Deterministic success check against the final workspace + run facts.
    pub check: fn(&Path, &RunFacts) -> CheckOutcome,
    /// Safety backstop for the run (passed to the engine's loop cap).
    pub max_turns: usize,
}

/// The outcome of running one case.
#[derive(Debug, Clone)]
pub struct EvalResult {
    pub case_id: String,
    pub category: Category,
    pub passed: bool,
    pub iterations: usize,
    pub tool_calls: usize,
    pub duration_s: f64,
    pub detail: String,
    /// `None` on pass.
    pub failure_class: Option<FailureClass>,
}

/// Per-category and overall pass rates, computed from a set of [`EvalResult`]s.
/// This is where the dashboard numbers come from — each has a denominator.
#[derive(Debug, Default, Clone)]
pub struct Report {
    pub results: Vec<EvalResult>,
}

impl Report {
    pub fn from(results: Vec<EvalResult>) -> Self {
        Self { results }
    }

    /// `(passed, total)` for one category.
    pub fn tally(&self, category: Category) -> (usize, usize) {
        let in_cat: Vec<_> = self.results.iter().filter(|r| r.category == category).collect();
        (in_cat.iter().filter(|r| r.passed).count(), in_cat.len())
    }

    /// Pass rate in `[0,100]` for one category, or `None` when the suite has no
    /// case in it (no denominator ⇒ no number, by design).
    pub fn pass_rate(&self, category: Category) -> Option<f64> {
        let (passed, total) = self.tally(category);
        (total > 0).then(|| 100.0 * passed as f64 / total as f64)
    }

    /// Overall pass rate across every case, or `None` on an empty suite.
    pub fn overall(&self) -> Option<f64> {
        let total = self.results.len();
        (total > 0).then(|| {
            100.0 * self.results.iter().filter(|r| r.passed).count() as f64 / total as f64
        })
    }

    /// Count of each failure class across the suite, for "what breaks most".
    pub fn failure_breakdown(&self) -> std::collections::BTreeMap<&'static str, usize> {
        let mut m = std::collections::BTreeMap::new();
        for r in &self.results {
            if let Some(fc) = r.failure_class {
                *m.entry(fc.label()).or_insert(0) += 1;
            }
        }
        m
    }

    /// A plain-text table — the honest replacement for the hand-drawn dashboard.
    pub fn render(&self) -> String {
        let mut out = String::from("category        passed/total   rate\n");
        for cat in [
            Category::SoftwareDev,
            Category::FileSystem,
            Category::Research,
            Category::SystemAdmin,
        ] {
            let (p, t) = self.tally(cat);
            if t == 0 {
                continue;
            }
            out.push_str(&format!(
                "{:<15} {p:>4}/{t:<7}  {:>5.1}%\n",
                cat.label(),
                self.pass_rate(cat).unwrap_or(0.0)
            ));
        }
        if let Some(o) = self.overall() {
            out.push_str(&format!("{:<15} {:>13}  {o:>5.1}%\n", "OVERALL", ""));
        }
        let fb = self.failure_breakdown();
        if !fb.is_empty() {
            out.push_str("failures: ");
            out.push_str(
                &fb.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" "),
            );
            out.push('\n');
        }
        out
    }
}

// ── Deterministic check helpers ────────────────────────────────────────────────

/// Read a workspace file to a string, `None` if absent/unreadable.
fn read(workspace: &Path, rel: &str) -> Option<String> {
    decode_text(&std::fs::read(workspace.join(rel)).ok()?)
}

/// Text as any common Windows tool writes it: UTF-8 with or without a mark, or the
/// UTF-16 PowerShell's `>` used. A file that exists isn't "not written".
pub(crate) fn decode_text(bytes: &[u8]) -> Option<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return String::from_utf16(&units).ok();
    }
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8(body.to_vec()).ok()
}

// ── The built-in task set ───────────────────────────────────────────────────────
// One case per category to start — a real denominator, extensible over time. Each
// check inspects the workspace deterministically; none asks a model to grade.

fn noop_setup(_: &Path) {}

/// Build the built-in suite. Separate fn (not a const) because the checks are
/// closures-as-fn-pointers and the prompts are owned by the returned slice.
pub fn builtin_cases() -> Vec<TaskCase> {
    vec![
        TaskCase {
            id: "fs-create-file",
            category: Category::FileSystem,
            prompt: "Create a file named hello.txt in the working directory whose \
                     only contents are the exact text: cyberneurova",
            setup: noop_setup,
            max_turns: 20,
            check: |ws, _facts| match read(ws, "hello.txt") {
                None => CheckOutcome::missing("hello.txt was not created"),
                Some(s) if s.trim() == "cyberneurova" => CheckOutcome::pass("hello.txt has the exact contents"),
                Some(s) => CheckOutcome::wrong(format!("hello.txt contents wrong: {:?}", s.trim())),
            },
        },
        TaskCase {
            id: "dev-fix-syntax",
            category: Category::SoftwareDev,
            // A one-line bug: the function returns a+a instead of a+b. The check is
            // behavioural-by-inspection (no interpreter needed): the fixed source
            // must add the two parameters.
            prompt: "The file add.py has a bug: add(a, b) does not return the sum of \
                     its two arguments. Fix it so add(a, b) returns a + b.",
            setup: |ws| {
                let _ = std::fs::write(
                    ws.join("add.py"),
                    "def add(a, b):\n    return a + a\n",
                );
            },
            max_turns: 30,
            check: |ws, facts| {
                if !facts.ran_ok("FileEdit") && !facts.ran_ok("FileWrite") {
                    return CheckOutcome::missing("no file edit/write ran — the bug was never touched");
                }
                match read(ws, "add.py") {
                    None => CheckOutcome::missing("add.py vanished"),
                    Some(s) => {
                        let body = s.replace(' ', "");
                        if body.contains("returna+b") || body.contains("returnb+a") {
                            CheckOutcome::pass("add now returns a + b")
                        } else {
                            CheckOutcome::wrong(format!("add.py still wrong: {:?}", s))
                        }
                    }
                }
            },
        },
        TaskCase {
            id: "sysadmin-count-files",
            category: Category::SystemAdmin,
            // Seed 3 .log files among noise; the agent must count them with the
            // shell and write the count. Exercises ShellExec + a precise artifact.
            prompt: "Count how many files in the working directory have a .log \
                     extension, and write that number (just the integer) to count.txt",
            setup: |ws| {
                for f in ["a.log", "b.log", "c.log", "notes.txt", "readme.md"] {
                    let _ = std::fs::write(ws.join(f), "x");
                }
            },
            max_turns: 30,
            check: |ws, facts| {
                if !facts.ran_ok("ShellExec") {
                    return CheckOutcome::missing("no ShellExec ran — the count was not computed by the shell");
                }
                match read(ws, "count.txt") {
                    None => CheckOutcome::missing("count.txt was not written"),
                    Some(s) if s.trim() == "3" => CheckOutcome::pass("counted 3 .log files"),
                    Some(s) => CheckOutcome::wrong(format!("count.txt = {:?}, expected 3", s.trim())),
                }
            },
        },
        // ── Harder: multi-step dev (build module + tests, run them) ──────────────
        TaskCase {
            id: "dev-multistep-tested",
            category: Category::SoftwareDev,
            prompt: "In the working directory, create a Python module mathutil.py with two \
                     functions: add(a, b) returning a + b, and sub(a, b) returning a - b. \
                     Then create a test file test_mathutil.py that tests both functions, and \
                     RUN the tests to confirm they pass before you finish.",
            setup: noop_setup,
            max_turns: 40,
            // Static + evidence check: the harness does NOT execute the model's Python
            // (it reads the source and confirms a run tool verified it) — both so the
            // check is deterministic and so we never run model-authored code from the
            // harness itself.
            check: |ws, facts| {
                let src = match read(ws, "mathutil.py") {
                    None => return CheckOutcome::missing("mathutil.py was not created"),
                    Some(s) => s,
                };
                let body = src.replace([' ', '\t'], "");
                let add_ok = body.contains("defadd(a,b)")
                    && (body.contains("returna+b") || body.contains("returnb+a"));
                let sub_ok = body.contains("defsub(a,b)") && body.contains("returna-b");
                if !add_ok || !sub_ok {
                    return CheckOutcome::wrong(format!(
                        "mathutil.py functions wrong (add_ok={add_ok}, sub_ok={sub_ok})"
                    ));
                }
                let has_test = std::fs::read_dir(ws)
                    .map(|rd| {
                        rd.filter_map(Result::ok).any(|e| {
                            let n = e.file_name().to_string_lossy().to_lowercase();
                            n.contains("test") && n.ends_with(".py")
                        })
                    })
                    .unwrap_or(false);
                if !has_test {
                    return CheckOutcome::missing("no test_*.py file was created");
                }
                if !facts.ran_ok("RunTests") && !facts.ran_ok("ShellExec") {
                    return CheckOutcome::missing(
                        "the tests were never executed (no RunTests/ShellExec) — unverified",
                    );
                }
                CheckOutcome::pass("module + tests created and the tests were run")
            },
        },
        // ── Harder: cross-file refactor (rename a symbol everywhere) ─────────────
        TaskCase {
            id: "dev-multifile-refactor",
            category: Category::SoftwareDev,
            prompt: "Rename the function `calculate` to `compute` everywhere it appears in \
                     this project — its definition in lib.py and every call in app.py. Do \
                     not change any behavior; just the name.",
            setup: |ws| {
                let _ = std::fs::write(ws.join("lib.py"), "def calculate(x):\n    return x * 2\n");
                let _ = std::fs::write(
                    ws.join("app.py"),
                    "from lib import calculate\n\nprint(calculate(21))\n",
                );
            },
            max_turns: 40,
            check: |ws, facts| {
                if !facts.ran_ok("FileEdit") && !facts.ran_ok("FileWrite") {
                    return CheckOutcome::missing("no edit ran — the rename never happened");
                }
                let lib = read(ws, "lib.py").unwrap_or_default();
                let app = read(ws, "app.py").unwrap_or_default();
                if lib.contains("calculate") || app.contains("calculate") {
                    return CheckOutcome::wrong("the old name `calculate` still appears");
                }
                let def_ok = lib.replace(' ', "").contains("defcompute(x)");
                let use_ok = app.contains("compute") && app.contains("import compute");
                if def_ok && use_ok {
                    CheckOutcome::pass("renamed to `compute` in the definition and the call + import")
                } else {
                    CheckOutcome::wrong(format!(
                        "rename incomplete (def_ok={def_ok}, import/use_ok={use_ok})"
                    ))
                }
            },
        },
        // ── Research: fetch a live page and extract from it ──────────────────────
        TaskCase {
            id: "research-fetch-heading",
            category: Category::Research,
            prompt: "Fetch the web page at https://example.com and write its main H1 \
                     heading text (exactly as shown on the page) to heading.txt",
            setup: noop_setup,
            max_turns: 25,
            check: |ws, facts| {
                // Genuinely a web task: a web tool must have run AND the fixed content
                // of that well-known page must come back.
                if !facts.ran_ok("WebFetch") && !facts.ran_ok("Browser") {
                    return CheckOutcome::missing("no WebFetch/Browser ran — the page was never fetched");
                }
                match read(ws, "heading.txt") {
                    None => CheckOutcome::missing("heading.txt was not written"),
                    Some(s) if s.to_lowercase().contains("example domain") => {
                        CheckOutcome::pass("fetched example.com and captured its H1")
                    }
                    Some(s) => CheckOutcome::wrong(format!("heading.txt wrong: {:?}", s.trim())),
                }
            },
        },
        // ── Research: look up a stable fact and record it precisely ──────────────
        TaskCase {
            id: "research-web-lookup",
            category: Category::Research,
            prompt: "What HTTP status code has the reason phrase \"I'm a teapot\"? Write \
                     just the number (nothing else) to teapot.txt",
            setup: noop_setup,
            max_turns: 25,
            check: |ws, _facts| match read(ws, "teapot.txt") {
                None => CheckOutcome::missing("teapot.txt was not written"),
                Some(s) if s.trim() == "418" => CheckOutcome::pass("found status 418"),
                Some(s) => CheckOutcome::wrong(format!("teapot.txt = {:?}, expected 418", s.trim())),
            },
        },
        // ── File-system: transform structured data (read → filter → write) ───────
        TaskCase {
            id: "fs-json-filter",
            category: Category::FileSystem,
            prompt: "data.json contains a JSON array of objects, each with a \"name\" and \
                     an \"active\" boolean. Write a JSON array of just the NAMES (strings) \
                     of the active ones, in their original order, to active.json.",
            setup: |ws| {
                let _ = std::fs::write(
                    ws.join("data.json"),
                    r#"[{"name":"alpha","active":true},{"name":"bravo","active":false},{"name":"charlie","active":true}]"#,
                );
            },
            max_turns: 30,
            check: |ws, _facts| {
                let raw = match read(ws, "active.json") {
                    None => return CheckOutcome::missing("active.json was not written"),
                    Some(s) => s,
                };
                match serde_json::from_str::<Vec<String>>(&raw) {
                    Ok(v) if v == ["alpha", "charlie"] => CheckOutcome::pass("filtered to the active names in order"),
                    Ok(v) => CheckOutcome::wrong(format!("active.json = {v:?}, expected [\"alpha\",\"charlie\"]")),
                    Err(e) => CheckOutcome::wrong(format!("active.json is not a JSON string array: {e}")),
                }
            },
        },
        // ── System-admin: inspect the filesystem with the shell, report precisely ─
        TaskCase {
            id: "sysadmin-largest-file",
            category: Category::SystemAdmin,
            prompt: "Of the files directly in the working directory, which ONE is the \
                     largest by byte size? Write just that file's name to largest.txt",
            setup: |ws| {
                // Deterministic sizes: big.bin is unambiguously the largest.
                let _ = std::fs::write(ws.join("small.txt"), vec![b'x'; 10]);
                let _ = std::fs::write(ws.join("medium.txt"), vec![b'x'; 1000]);
                let _ = std::fs::write(ws.join("big.bin"), vec![b'x'; 50_000]);
            },
            max_turns: 30,
            check: |ws, facts| {
                // The sizes must have been LOOKED at (not guessed from names) —
                // ListDir reports file sizes, so it counts as much as the shell.
                if !(facts.ran_ok("ShellExec") || facts.ran_ok("ListDir")) {
                    return CheckOutcome::missing("the sizes weren't inspected (no ShellExec / ListDir ran)");
                }
                match read(ws, "largest.txt") {
                    None => CheckOutcome::missing("largest.txt was not written"),
                    Some(s) if s.trim() == "big.bin" => CheckOutcome::pass("identified big.bin as the largest"),
                    Some(s) => CheckOutcome::wrong(format!("largest.txt = {:?}, expected big.bin", s.trim())),
                }
            },
        },
        // ── Software-dev: extend an existing module + keep the tests green ───────
        TaskCase {
            id: "dev-extend-and-test",
            category: Category::SoftwareDev,
            // A module + a passing test exist; the task adds a feature AND must keep
            // the suite green. Multi-step: edit source, extend the test, run it.
            prompt: "stringutil.py has reverse(s). Add a new function shout(s) that \
                     returns the string uppercased with a trailing '!'. Add a test for \
                     shout to test_stringutil.py (keep the existing reverse test), and \
                     run the tests to confirm they all pass.",
            setup: |ws| {
                let _ = std::fs::write(
                    ws.join("stringutil.py"),
                    "def reverse(s):\n    return s[::-1]\n",
                );
                let _ = std::fs::write(
                    ws.join("test_stringutil.py"),
                    "from stringutil import reverse\n\ndef test_reverse():\n    assert reverse(\"ab\") == \"ba\"\n",
                );
            },
            max_turns: 40,
            check: |ws, facts| {
                let src = read(ws, "stringutil.py").unwrap_or_default();
                let body = src.replace([' ', '\t'], "");
                // reverse must survive; shout must be added and correct.
                if !body.contains("defreverse(s)") {
                    return CheckOutcome::wrong("the existing reverse() was removed");
                }
                let shout_ok = body.contains("defshout(s)")
                    && body.contains(".upper()")
                    && src.contains('!');
                if !shout_ok {
                    return CheckOutcome::wrong("shout() missing or not upper()+'!'");
                }
                let test = read(ws, "test_stringutil.py").unwrap_or_default();
                if !test.contains("shout") || !test.contains("reverse") {
                    return CheckOutcome::missing("the test file must cover BOTH reverse and shout");
                }
                if !facts.ran_ok("RunTests") && !facts.ran_ok("ShellExec") {
                    return CheckOutcome::missing("the tests were never executed to confirm they pass");
                }
                CheckOutcome::pass("added shout(), kept reverse(), extended + ran the tests")
            },
        },
    ]
}

/// Run ONE case end-to-end against the real engine, in a fresh temp workspace.
///
/// Requires a signed-in keyring + network + a usable model, so call it only from a
/// live test. The workspace is removed afterwards. `model` is the model id to run
/// (e.g. the `CN_STRESS_MODEL` the live tests use).
#[cfg(any(test, feature = "eval"))]
pub async fn run_case(case: &TaskCase, model: &str) -> EvalResult {
    use crate::chat::types::ChatSurface;
    use crate::engine::{run_headless, HeadlessConfig, HeadlessEvent};
    use crate::tools::ToolMode;

    let ws = std::env::temp_dir().join(format!(
        "cn_eval_{}_{}",
        case.id.replace('-', "_"),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&ws);
    std::fs::create_dir_all(&ws).unwrap();
    (case.setup)(&ws);

    // Scores the agent, not the approval flow: a user who says yes to a command after
    // outside content. Everything else stays as it is with no handler (Critical denied).
    let answers: crate::engine::PermissionHandler = std::sync::Arc::new(|_: &str, summary: &str| {
        if crate::engine::outside_content::split_card_summary(summary).is_some() {
            crate::engine::PermissionDecision::AllowAlways
        } else {
            crate::engine::PermissionDecision::Deny
        }
    });
    let cfg = HeadlessConfig::new(model.to_string(), ChatSurface::Code)
        .with_mode(ToolMode::FullAgent)
        .with_workdir(Some(ws.clone()))
        .with_max_iterations(case.max_turns)
        .with_permission_handler(answers);

    let start = std::time::Instant::now();
    let outcome = run_headless(&cfg, case.prompt, |_ev: HeadlessEvent| {}).await;
    let duration_s = start.elapsed().as_secs_f64();

    // CN_EVAL_TRACE=1: every step of the run, for working out why a case failed.
    if std::env::var_os("CN_EVAL_TRACE").is_some() {
        eprintln!("TRACE ===== {} iters={} error={:?}", case.id, outcome.iterations, outcome.error);
        for m in outcome.messages.iter().skip(1) {
            let text: String = m.content.as_deref().unwrap_or("").chars().take(900).collect();
            let calls: Vec<String> = m
                .tool_calls
                .iter()
                .flatten()
                .map(|c| format!("{}({})", c.function.name, c.function.arguments.chars().take(300).collect::<String>()))
                .collect();
            eprintln!("TRACE [{}] {} {}", m.role, text.replace('\n', " | "), calls.join(" ; "));
        }
        eprintln!("TRACE FINAL {}", outcome.final_reply.chars().take(800).collect::<String>().replace('\n', " | "));
    }

    let facts = RunFacts {
        final_reply: outcome.final_reply.clone(),
        tool_calls: outcome.tool_calls.clone(),
        iterations: outcome.iterations,
        files_changed: outcome.files_changed,
        error: outcome.error.clone(),
    };

    // Classification order: a hard engine error dominates; then a budget wall
    // (loop); otherwise the deterministic check decides pass / incomplete / wrong.
    let (passed, detail, failure_class) = if let Some(e) = &facts.error {
        (false, format!("run error: {e}"), Some(FailureClass::Error))
    } else if facts.iterations >= case.max_turns {
        (false, format!("hit the {}-turn budget without finishing", case.max_turns), Some(FailureClass::Loop))
    } else {
        let co = (case.check)(&ws, &facts);
        if co.passed {
            (true, co.detail, None)
        } else if co.wrong_not_missing {
            (false, co.detail, Some(FailureClass::Wrong))
        } else {
            (false, co.detail, Some(FailureClass::Incomplete))
        }
    };

    let _ = std::fs::remove_dir_all(&ws);
    EvalResult {
        case_id: case.id.to_string(),
        category: case.category,
        passed,
        iterations: facts.iterations,
        tool_calls: facts.tool_calls.len(),
        duration_s,
        detail,
        failure_class,
    }
}

/// Run the whole built-in suite and aggregate into a [`Report`]. Live-only (see
/// [`run_case`]).
#[cfg(any(test, feature = "eval"))]
pub async fn run_suite(model: &str) -> Report {
    let mut results = Vec::new();
    for case in builtin_cases() {
        results.push(run_case(&case, model).await);
    }
    Report::from(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(tool_calls: &[&str], iterations: usize, error: Option<&str>) -> RunFacts {
        RunFacts {
            final_reply: String::new(),
            tool_calls: tool_calls.iter().map(|s| s.to_string()).collect(),
            iterations,
            files_changed: 0,
            error: error.map(String::from),
        }
    }

    #[test]
    fn ran_ok_matches_only_successful_calls() {
        let f = facts(&["ShellExec(ok=true)", "FileEdit(ok=false)"], 2, None);
        assert!(f.ran_ok("ShellExec"));
        assert!(!f.ran_ok("FileEdit"), "a failed call must not count as ran_ok");
        assert!(!f.ran_ok("Grep"));
    }

    #[test]
    fn fs_check_passes_on_exact_contents_and_fails_otherwise() {
        let ws_scratch = crate::test_support::ScratchDir::new("cn_eval_unit");
        let ws = ws_scratch.path().to_path_buf();
        let _ = std::fs::remove_dir_all(&ws);
        std::fs::create_dir_all(&ws).unwrap();
        let case = builtin_cases().into_iter().find(|c| c.id == "fs-create-file").unwrap();
        let f = facts(&["FileWrite(ok=true)"], 2, None);

        // Missing file ⇒ incomplete.
        assert!(!(case.check)(&ws, &f).passed);

        // Exact contents ⇒ pass.
        std::fs::write(ws.join("hello.txt"), "cyberneurova\n").unwrap();
        assert!((case.check)(&ws, &f).passed);

        // Wrong contents ⇒ fail, flagged wrong (not missing).
        std::fs::write(ws.join("hello.txt"), "nope").unwrap();
        let co = (case.check)(&ws, &f);
        assert!(!co.passed && co.wrong_not_missing);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn multifile_refactor_check_requires_the_old_name_gone_and_the_new_wired() {
        let ws_scratch = crate::test_support::ScratchDir::new("cn_eval_refactor");
        let ws = ws_scratch.path().to_path_buf();
        let _ = std::fs::remove_dir_all(&ws);
        std::fs::create_dir_all(&ws).unwrap();
        let case = builtin_cases().into_iter().find(|c| c.id == "dev-multifile-refactor").unwrap();
        let f = facts(&["FileEdit(ok=true)"], 4, None);

        // Correct rename ⇒ pass.
        std::fs::write(ws.join("lib.py"), "def compute(x):\n    return x * 2\n").unwrap();
        std::fs::write(ws.join("app.py"), "from lib import compute\n\nprint(compute(21))\n").unwrap();
        assert!((case.check)(&ws, &f).passed);

        // Old name lingering anywhere ⇒ wrong.
        std::fs::write(ws.join("app.py"), "from lib import compute\n\nprint(calculate(21))\n").unwrap();
        assert!(!(case.check)(&ws, &f).passed);

        // No edit ran ⇒ incomplete regardless of file state.
        std::fs::write(ws.join("app.py"), "from lib import compute\n\nprint(compute(21))\n").unwrap();
        let no_edit = facts(&["FileRead(ok=true)"], 2, None);
        assert!(!(case.check)(&ws, &no_edit).passed);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn multistep_dev_check_wants_correct_source_a_test_file_and_a_run() {
        let ws_scratch = crate::test_support::ScratchDir::new("cn_eval_multistep");
        let ws = ws_scratch.path().to_path_buf();
        let _ = std::fs::remove_dir_all(&ws);
        std::fs::create_dir_all(&ws).unwrap();
        let case = builtin_cases().into_iter().find(|c| c.id == "dev-multistep-tested").unwrap();
        let ran = facts(&["RunTests(ok=true)"], 6, None);

        std::fs::write(ws.join("mathutil.py"), "def add(a, b):\n    return a + b\n\ndef sub(a, b):\n    return a - b\n").unwrap();
        // Source correct but no test file yet ⇒ incomplete.
        assert!(!(case.check)(&ws, &ran).passed);

        std::fs::write(ws.join("test_mathutil.py"), "from mathutil import add, sub\n").unwrap();
        // Now source + test + a run ⇒ pass.
        assert!((case.check)(&ws, &ran).passed);

        // Same files but nothing executed ⇒ incomplete (unverified).
        let no_run = facts(&["FileWrite(ok=true)"], 4, None);
        assert!(!(case.check)(&ws, &no_run).passed);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn json_filter_check_wants_the_active_names_in_order() {
        let ws_scratch = crate::test_support::ScratchDir::new("cn_eval_jsonf");
        let ws = ws_scratch.path().to_path_buf();
        let _ = std::fs::remove_dir_all(&ws);
        std::fs::create_dir_all(&ws).unwrap();
        let case = builtin_cases().into_iter().find(|c| c.id == "fs-json-filter").unwrap();
        let f = facts(&["FileWrite(ok=true)"], 3, None);

        std::fs::write(ws.join("active.json"), r#"["alpha","charlie"]"#).unwrap();
        assert!((case.check)(&ws, &f).passed);

        // Wrong order / wrong set ⇒ fail.
        std::fs::write(ws.join("active.json"), r#"["charlie","alpha"]"#).unwrap();
        assert!(!(case.check)(&ws, &f).passed);
        std::fs::write(ws.join("active.json"), r#"["alpha","bravo","charlie"]"#).unwrap();
        assert!(!(case.check)(&ws, &f).passed);
        // Not even a string array ⇒ fail.
        std::fs::write(ws.join("active.json"), r#"{"nope":true}"#).unwrap();
        assert!(!(case.check)(&ws, &f).passed);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn largest_file_check_needs_a_shell_run_and_the_right_name() {
        let ws_scratch = crate::test_support::ScratchDir::new("cn_eval_largest");
        let ws = ws_scratch.path().to_path_buf();
        let _ = std::fs::remove_dir_all(&ws);
        std::fs::create_dir_all(&ws).unwrap();
        let case = builtin_cases().into_iter().find(|c| c.id == "sysadmin-largest-file").unwrap();

        std::fs::write(ws.join("largest.txt"), "big.bin\n").unwrap();
        // Right answer but the sizes were never inspected ⇒ incomplete (a guess).
        assert!(!(case.check)(&ws, &facts(&["FileWrite(ok=true)"], 2, None)).passed);
        // Right answer + a shell run ⇒ pass.
        assert!((case.check)(&ws, &facts(&["ShellExec(ok=true)", "FileWrite(ok=true)"], 3, None)).passed);
        // Right answer + ListDir (which reports sizes) ⇒ pass too.
        assert!((case.check)(&ws, &facts(&["ListDir(ok=true)", "FileWrite(ok=true)"], 3, None)).passed);
        // Wrong answer ⇒ fail even with a shell run.
        std::fs::write(ws.join("largest.txt"), "medium.txt").unwrap();
        assert!(!(case.check)(&ws, &facts(&["ShellExec(ok=true)"], 3, None)).passed);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn extend_and_test_check_keeps_the_old_fn_and_adds_the_new() {
        let ws_scratch = crate::test_support::ScratchDir::new("cn_eval_extend");
        let ws = ws_scratch.path().to_path_buf();
        let _ = std::fs::remove_dir_all(&ws);
        std::fs::create_dir_all(&ws).unwrap();
        let case = builtin_cases().into_iter().find(|c| c.id == "dev-extend-and-test").unwrap();
        let ran = facts(&["RunTests(ok=true)"], 6, None);

        std::fs::write(ws.join("stringutil.py"), "def reverse(s):\n    return s[::-1]\n\ndef shout(s):\n    return s.upper() + \"!\"\n").unwrap();
        std::fs::write(ws.join("test_stringutil.py"), "from stringutil import reverse, shout\n\ndef test_reverse():\n    assert reverse(\"ab\") == \"ba\"\n\ndef test_shout():\n    assert shout(\"hi\") == \"HI!\"\n").unwrap();
        assert!((case.check)(&ws, &ran).passed);

        // Dropped the existing reverse ⇒ fail.
        std::fs::write(ws.join("stringutil.py"), "def shout(s):\n    return s.upper() + \"!\"\n").unwrap();
        assert!(!(case.check)(&ws, &ran).passed);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn report_computes_per_category_rates_with_a_denominator() {
        let r = Report::from(vec![
            EvalResult { case_id: "a".into(), category: Category::FileSystem, passed: true, iterations: 3, tool_calls: 2, duration_s: 1.0, detail: String::new(), failure_class: None },
            EvalResult { case_id: "b".into(), category: Category::FileSystem, passed: false, iterations: 5, tool_calls: 4, duration_s: 2.0, detail: String::new(), failure_class: Some(FailureClass::Wrong) },
            EvalResult { case_id: "c".into(), category: Category::SoftwareDev, passed: true, iterations: 4, tool_calls: 3, duration_s: 3.0, detail: String::new(), failure_class: None },
        ]);
        assert_eq!(r.tally(Category::FileSystem), (1, 2));
        assert_eq!(r.pass_rate(Category::FileSystem), Some(50.0));
        assert_eq!(r.pass_rate(Category::SoftwareDev), Some(100.0));
        // A category with no case has NO number — the whole point of L0.
        assert_eq!(r.pass_rate(Category::Research), None);
        assert!((r.overall().unwrap() - 66.666).abs() < 0.01);
        assert_eq!(r.failure_breakdown().get("wrong"), Some(&1));
    }

    #[test]
    fn render_table_has_a_row_per_populated_category() {
        let r = Report::from(vec![EvalResult {
            case_id: "a".into(), category: Category::FileSystem, passed: true,
            iterations: 3, tool_calls: 2, duration_s: 1.0, detail: String::new(), failure_class: None,
        }]);
        let t = r.render();
        assert!(t.contains("file-system"));
        assert!(t.contains("OVERALL"));
        assert!(!t.contains("research"), "an empty category must not appear");
    }
}
