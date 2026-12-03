//! The run's WORK STATE — what the harness knows, shown to the model every step.
//!
//!
//! [`WorkState`] keeps those as data and renders one block, replaced every step at
//! the end of the context (the place a small model reads most closely). It is never
//! folded by compaction (it is re-rendered, not kept) and never saved into the
//! chat's history.
//!
//! It informs; it does not order. The loop guards still act on what they detect —
//! consolidating them onto this state is the next step (review §8 step 5).

use std::collections::VecDeque;

/// What a self-check block starts with (also how the engine finds the old one).
pub(crate) const HEADER: &str = "[awareness] Self-check";

const TASK_CHARS: usize = 1_500;
/// A message this short is a follow-up ("continue", "yes, do it", "the second
/// one"), not a task of its own: the chat's last real task stays the goal.
const FOLLOW_UP_CHARS: usize = 80;
const LATER_CHARS: usize = 300;
const LATER_MAX: usize = 3;
const LEDGER_SHOWN: usize = 8;
const ERRORS_PER_OP: usize = 4;
/// Steps after a check before a single new failure calls for another one.
const AFTER_FAILURE_GAP: usize = 4;
const TOLD_CHARS: usize = 160;
const TOLD_MAX: usize = 6;

/// One operation tried this run: a command shape, a file edited, or a failing call.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Attempt {
    key: String,
    shown: String,
    tries: u32,
    ok: u32,
    last_ok: bool,
    /// Distinct error classes, oldest first.
    errors: Vec<String>,
    last_step: usize,
}

#[derive(Debug, Default)]
pub(crate) struct WorkState {
    /// The last step that moved the task (changed something, opened something
    /// new, closed a plan item).
    last_progress: usize,
    task: String,
    /// The chat's task from an earlier run, kept while this run's message is only
    /// a short follow-up (else "continue" was the whole goal after a resume).
    goal: String,
    later: Vec<String>,
    ledger: Vec<Attempt>,
    told: VecDeque<String>,
    check: CheckState,
}

#[derive(Debug, Default)]
struct CheckState {
    /// When to ask (from the served protocol); `None` = the built-in defaults.
    triggers: Option<crate::agent_protocol::Triggers>,
    /// The task needs doing (not a question): ask for a check once work starts.
    wanted_at_start: bool,
    /// Step of the last `Assess` call.
    last: Option<usize>,
    /// A call failed after the last check.
    failed_since: bool,
    /// The last check's next step and its blockers ("what → route").
    next: String,
    blockers: Vec<String>,
    /// Shortcuts taken this run: confirmed genuine before finishing.
    shortcuts: Vec<String>,
    /// Blockers the agent judged not to stop the task: route around, don't revisit.
    skipped: Vec<String>,
    /// The last test run failed (cleared by a passing one).
    tests_failing: bool,
    /// Test files weakened while tests were failing: the automatic half of "is
    /// this shortcut genuine?" (assertions removed, a skip added, a rewrite).
    suspect_test_edits: Vec<String>,
    /// A suspect edit came in since the last `Assess`: ask for a check.
    suspect_since: bool,
}

/// A command that runs a test suite.
fn is_test_command(cmd: &str) -> bool {
    let c = cmd.to_lowercase();
    [
        "cargo test", "cargo nextest", "pytest", "python -m unittest", "go test", "npm test", "npm run test",
        "pnpm test", "pnpm run test", "yarn test", "npx jest", "jest", "vitest", "mocha", "rspec",
        "phpunit", "dotnet test", "mvn test", "gradle test", "./gradlew test", "ctest", "deno test", "bun test",
    ]
    .iter()
    .any(|t| c.contains(t))
}

/// A path that holds tests.
fn is_test_path(path: &str) -> bool {
    // A leading "/" so a relative `tests/x.rs` matches like an absolute path.
    let p = format!("/{}", path.replace('\\', "/").to_lowercase());
    let name = p.rsplit('/').next().unwrap_or(&p);
    p.contains("/tests/") || p.contains("/test/") || p.contains("/__tests__/") || p.contains("/spec/")
        || name.starts_with("test_") || name.contains("_test.") || name.contains(".test.")
        || name.contains(".spec.") || name.ends_with("_spec.rb") || name.ends_with("tests.rs")
}

const ASSERTS: &[&str] = &[
    "assert", "expect(", ".should", "tobe(", "toequal(", "t.error", "t.fatal", "require.", "verify(",
];
const SKIPS: &[&str] = &[
    ".skip(", "xit(", "xdescribe(", "xtest(", "it.todo(", "test.todo(", "@pytest.mark.skip", "pytest.skip(",
    "@pytest.mark.xfail", "#[ignore]", "@ignore", "@disabled", "t.skip(", "unittest.skip", "return; // skip",
];

fn count_any(s: &str, needles: &[&str]) -> usize {
    let l = s.to_lowercase();
    needles.iter().map(|n| l.matches(n).count()).sum()
}

/// What an edit to a test file did that would hide a failure, if anything.
fn weakening(tu: &crate::tools::ToolUse) -> Option<String> {
    let arg = |k: &str| tu.args.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    match tu.name.as_str() {
        "FileEdit" => {
            let (old, new) = (arg("old_string"), arg("new_string"));
            let removed = count_any(&old, ASSERTS).saturating_sub(count_any(&new, ASSERTS));
            let skipped = count_any(&new, SKIPS) > count_any(&old, SKIPS);
            // The commonest fake pass: the expected value edited to what the code
            // returns (`== 5` → `== 4`). The assertion lines themselves changed.
            let assert_lines = |s: &str| -> Vec<String> {
                s.lines().map(str::trim).filter(|l| count_any(l, ASSERTS) > 0).map(str::to_string).collect()
            };
            let changed = assert_lines(&old) != assert_lines(&new);
            match (removed, skipped) {
                (0, false) if changed => Some("changed an assertion".into()),
                (0, false) => None,
                (0, true) => Some("added a skip".into()),
                (n, false) => Some(format!("removed {n} assertion{}", if n == 1 { "" } else { "s" })),
                (n, true) => Some(format!("removed {n} assertion{} and added a skip", if n == 1 { "" } else { "s" })),
            }
        }
        "FileWrite" if count_any(&arg("content"), SKIPS) > 0 => Some("rewrote it with a skip in it".into()),
        "FileWrite" => Some("rewrote it".into()),
        _ => None,
    }
}

const CHECK_LIST_MAX: usize = 6;

fn push_capped(list: &mut Vec<String>, item: String) {
    if list.contains(&item) {
        return;
    }
    list.push(item);
    if list.len() > CHECK_LIST_MAX {
        list.remove(0);
    }
}

fn cut(s: &str, max: usize) -> String {
    let one: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() <= max {
        one
    } else {
        format!("{}\u{2026}", one.chars().take(max).collect::<String>())
    }
}

/// `cargo build -p app 2>&1 | tail -20` and the same with another number are one
/// operation: digits folded, whitespace collapsed.
fn command_shape(cmd: &str) -> String {
    let mut out = String::with_capacity(cmd.len());
    let mut last_digit = false;
    for c in cmd.split_whitespace().collect::<Vec<_>>().join(" ").chars() {
        if c.is_ascii_digit() {
            if !last_digit {
                out.push('#');
            }
            last_digit = true;
        } else {
            out.push(c);
            last_digit = false;
        }
    }
    out.chars().take(120).collect()
}

/// The first sentence (or line) of a reply: what a later step must not say again.
fn gist(reply: &str) -> Option<String> {
    let t = reply.trim();
    let mut lines = t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("```"));
    // A heading alone ("## Verdict") says little: prefer the first line of prose.
    let line = lines.clone().find(|l| !l.starts_with('#')).or_else(|| lines.next())?;
    let line = line.trim_start_matches(|c: char| c == '#' || c == '*' || c == '-' || c == ' ');
    let end = line
        .char_indices()
        .find(|(i, c)| matches!(c, '.' | '!' | '?') && line[i + c.len_utf8()..].starts_with(' '))
        .map_or(line.len(), |(i, c)| i + c.len_utf8());
    let g = cut(&line[..end], TOLD_CHARS);
    (!g.is_empty()).then_some(g)
}

impl WorkState {
    /// `user_msg` is the request that started the run; `earlier_replies` are the
    /// chat's previous answers (newest last) — what the user saw before this run.
    pub fn new(user_msg: &str, earlier_replies: &[&str]) -> Self {
        let mut s = WorkState { task: cut(user_msg, TASK_CHARS), ..Default::default() };
        for r in earlier_replies {
            s.note_told(r);
        }
        s
    }

    /// `earlier` is the chat's last real task (the host's per-chat loop memory).
    /// Returns the task to remember for the next run: this message when it is a
    /// task of its own, else the earlier one, which then shows as the GOAL.
    pub fn carry_goal(&mut self, earlier: Option<&str>) -> String {
        match earlier.map(str::trim).filter(|g| !g.is_empty()) {
            Some(g) if self.task.chars().count() <= FOLLOW_UP_CHARS && g != self.task => {
                self.goal = g.to_string();
                self.goal.clone()
            }
            _ => self.task.clone(),
        }
    }

    /// This run is doing a task (not answering a question): ask for a check once
    /// work starts, if the agent hasn't done one by then.
    pub fn want_start_check(&mut self) {
        self.check.wanted_at_start = true;
    }

    /// When to ask for the check (the served protocol's triggers).
    pub fn set_check_triggers(&mut self, t: crate::agent_protocol::Triggers) {
        self.check.triggers = Some(t);
    }

    /// The agent's `Assess` note at `step`.
    pub fn note_assessment(&mut self, step: usize, note: &crate::tools::assess::Note) {
        let c = &mut self.check;
        c.last = Some(step);
        c.failed_since = false;
        c.suspect_since = false;
        c.next = cut(&note.next, 160);
        c.blockers = note
            .blockers
            .iter()
            .map(|b| format!("{} \u{2192} {} (stops the task: {})", cut(&b.what, 90), b.route, b.affects_task))
            .collect();
        for b in &note.blockers {
            match b.route.as_str() {
                "shortcut" => {
                    let how = if b.how.is_empty() { String::new() } else { format!(": {}", cut(&b.how, 90)) };
                    push_capped(&mut c.shortcuts, format!("{}{how}", cut(&b.what, 90)));
                }
                "skip" if b.affects_task != "yes" => push_capped(&mut c.skipped, cut(&b.what, 90)),
                _ => {}
            }
        }
    }

    /// When the check is due, and why (`None`: not due). Due at the start of work,
    /// after a failure, after repeated failures, and after a stall, but never
    /// twice for the same reason in a row.
    fn check_due(&self, step: usize, consecutive_failed: usize) -> Option<String> {
        let c = &self.check;
        let t = c.triggers.clone().unwrap_or_else(|| crate::agent_protocol::Protocol::builtin().triggers);
        let since = c.last.unwrap_or(0);
        if c.suspect_since {
            return Some("you changed a test while tests were failing".into());
        }
        if consecutive_failed >= t.repeated_failures && step > since + 1 {
            return Some(format!("your last {consecutive_failed} steps failed"));
        }
        if c.failed_since && t.after_failure && (c.last.is_none() || step >= since + AFTER_FAILURE_GAP) {
            let what = self
                .ledger
                .iter()
                .filter(|a| !a.last_ok && a.last_step > since)
                .max_by_key(|a| a.last_step)
                .map(|a| match a.errors.last() {
                    Some(e) => format!("{} failed ({e})", a.shown),
                    None => format!("{} failed", a.shown),
                })
                .unwrap_or_else(|| "a step failed".into());
            return Some(what);
        }
        let idle = step.saturating_sub(self.last_progress.max(1));
        if idle >= t.no_progress_steps && step.saturating_sub(since) >= t.no_progress_steps {
            return Some(format!("no progress for {idle} steps"));
        }
        if c.wanted_at_start && t.start && c.last.is_none() && step >= 2 {
            return Some("you've started the task and haven't checked it yet".into());
        }
        None
    }

    /// A request the user sent mid-run (their words, not the framing).
    pub fn note_request(&mut self, text: &str) {
        let t = cut(text, LATER_CHARS);
        if t.is_empty() {
            return;
        }
        self.later.push(t);
        if self.later.len() > LATER_MAX {
            self.later.remove(0);
        }
    }

    /// Step `step` moved the task.
    pub fn note_progress(&mut self, step: usize) {
        self.last_progress = step;
    }

    /// A reply the user saw.
    pub fn note_told(&mut self, reply: &str) {
        let Some(g) = gist(reply) else { return };
        if self.told.iter().any(|t| t == &g) {
            return;
        }
        if self.told.len() >= TOLD_MAX {
            self.told.pop_front();
        }
        self.told.push_back(g);
    }

    /// A tool call finished. `failure` is its error text (an error, or a command's
    /// output when it exited non-zero); `None` when it worked.
    pub fn note_call(&mut self, tu: &crate::tools::ToolUse, failure: Option<&str>, step: usize) {
        let arg = |k: &str| tu.args.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        // The shortcut watch: a failing test run, then a test file weakened.
        let is_test_run = tu.name == "RunTests" || (tu.name == "ShellExec" && is_test_command(&arg("command")));
        if is_test_run {
            self.check.tests_failing = failure.is_some();
        } else if self.check.tests_failing && failure.is_none() && is_test_path(&arg("path")) {
            if let Some(what) = weakening(tu) {
                push_capped(&mut self.check.suspect_test_edits, format!("{} ({what})", cut(&arg("path"), 80)));
                self.check.suspect_since = true;
            }
        }
        let (key, shown) = match tu.name.as_str() {
            "ShellExec" | "RunTests" => {
                let cmd = if tu.name == "RunTests" { format!("tests {}", arg("framework")) } else { arg("command") };
                let shape = command_shape(&cmd);
                (format!("run:{shape}"), format!("ran `{}`", cut(&cmd, 70)))
            }
            "FileWrite" | "FileEdit" | "PatchBinary" => {
                let p = arg("path");
                (format!("edit:{p}"), format!("edited {}", cut(&p, 80)))
            }
            // Reads and searches that work are not operations worth a ledger line;
            // one that fails is (a missing file read five times is the loop).
            _ if failure.is_none() => return,
            _ => {
                let target = super::tool_target_hint(tu).unwrap_or_default();
                (format!("tool:{}:{target}", tu.name), format!("{} {}", tu.name, cut(&target, 60)).trim().to_string())
            }
        };
        let idx = match self.ledger.iter().position(|a| a.key == key) {
            Some(i) => {
                self.ledger[i].shown = shown; // the latest spelling of the operation
                i
            }
            None => {
                self.ledger.push(Attempt { key, shown, tries: 0, ok: 0, last_ok: false, errors: Vec::new(), last_step: step });
                self.ledger.len() - 1
            }
        };
        if failure.is_some() {
            self.check.failed_since = true;
        }
        let a = &mut self.ledger[idx];
        a.tries += 1;
        a.last_step = step;
        a.last_ok = failure.is_none();
        match failure {
            None => a.ok += 1,
            Some(text) => {
                let class = super::failure_class(text).unwrap_or_else(|| cut(text.lines().next().unwrap_or(""), 100));
                if !class.is_empty() && !a.errors.contains(&class) {
                    a.errors.push(class);
                    if a.errors.len() > ERRORS_PER_OP {
                        a.errors.remove(0);
                    }
                }
            }
        }
    }

    /// The block for step `step`. `plan` is the open plan; `recent` the last few
    /// actions ("Tool target ✓/✗"); the streaks are the engine's stuck signals.
    pub fn render(
        &self,
        step: usize,
        plan: Option<&str>,
        recent: &VecDeque<String>,
        blocked_streak: usize,
        consecutive_failed: usize,
    ) -> String {
        let mut s = format!("{HEADER} \u{2014} step {step}. Your working memory for this run, kept by the app (not a message from the user).\n");

        if !self.goal.is_empty() {
            s.push_str(&format!(
                "\nGOAL (the user's earlier task in this chat, still the aim unless the latest message changes it): {}\n",
                self.goal
            ));
            s.push_str(&format!("LATEST MESSAGE: {}\n", self.task));
        } else if !self.task.is_empty() {
            s.push_str(&format!("\nTASK (the user's words): {}\n", self.task));
        }
        if !self.later.is_empty() {
            s.push_str("Later requests, newest last:\n");
            for l in &self.later {
                s.push_str(&format!("- {l}\n"));
            }
        }

        match plan {
            Some(p) if !p.trim().is_empty() => {
                s.push_str("\nPLAN (open items):\n");
                s.push_str(p.trim());
                s.push('\n');
            }
            _ => s.push_str("\nPLAN: no task list set.\n"),
        }

        let mut ops: Vec<&Attempt> = self.ledger.iter().collect();
        ops.sort_by_key(|a| std::cmp::Reverse(a.last_step));
        if !ops.is_empty() {
            s.push_str("\nATTEMPTS this run (most recent first):\n");
            for a in ops.iter().take(LEDGER_SHOWN) {
                let state = if a.last_ok { "last worked" } else { "last FAILED" };
                s.push_str(&format!("- {} \u{2014} {} tr{}, {} ok, {state}", a.shown, a.tries, if a.tries == 1 { "y" } else { "ies" }, a.ok));
                if !a.errors.is_empty() {
                    s.push_str(&format!("; distinct errors: {}", a.errors.join(" | ")));
                }
                s.push('\n');
            }
            if ops.iter().any(|a| a.tries >= 3 && a.ok == 0) {
                s.push_str(
                    "An operation tried 3+ times that never worked is not converging: before trying \
                     it again, say what is different this time — or change approach, or ask.\n",
                );
            }
        }

        if !self.told.is_empty() {
            s.push_str("\nALREADY TOLD THE USER (don't say these again; add only what's new):\n");
            for t in &self.told {
                s.push_str(&format!("- \"{t}\"\n"));
            }
        }

        // The one progress signal: information, not an order.
        let idle = step.saturating_sub(self.last_progress.max(1));
        if idle >= 3 {
            s.push_str(&format!(
                "\nNO PROGRESS for {idle} steps: nothing changed, nothing new was opened, no plan item closed. \
                 Decide now: a genuinely different approach, ask the user, or report what you have.\n"
            ));
        }

        if !recent.is_empty() {
            s.push_str("\nRecent steps (most recent last): ");
            s.push_str(&recent.iter().cloned().collect::<Vec<_>>().join(" \u{00b7} "));
            s.push_str(".\n");
        }

        // Stuck signals — only when there's something to flag.
        if blocked_streak >= 6 {
            s.push_str(&format!(
                "\u{26a0}\u{26a0} BLOCKED {blocked_streak} steps in a row. Do NOT write prose about this. \
                 You MUST either: (a) call AskUser explaining what is blocking you and what you need, or \
                 (b) write a concise summary of what you tried and why it failed, then stop. \
                 Do NOT call the same failing tool again.\n"
            ));
        } else if blocked_streak >= 2 {
            s.push_str(&format!(
                "\u{26a0} The last {blocked_streak} steps produced no mutations (no file written, nothing changed). \
                 Switch approach \u{2014} do not explain the situation, just act differently.\n"
            ));
        }
        if consecutive_failed >= 2 {
            s.push_str(&format!(
                "\u{26a0} Your last {consecutive_failed} steps FAILED. Switch method or call AskUser \u{2014} don't repeat the failing approach.\n"
            ));
        }

        let c = &self.check;
        if let Some(at) = c.last {
            s.push_str(&format!("\nLAST CHECK (step {at}): next \u{2014} {}\n", if c.next.is_empty() { "(none given)" } else { &c.next }));
            for b in &c.blockers {
                s.push_str(&format!("- {b}\n"));
            }
        }
        if !c.skipped.is_empty() {
            s.push_str(&format!("SKIPPED (you judged they don't stop the task; route around them): {}\n", c.skipped.join("; ")));
        }
        if !c.shortcuts.is_empty() {
            s.push_str(&format!(
                "SHORTCUTS TAKEN: {}. Before you finish, confirm the result is real \u{2014} not: {}.\n",
                c.shortcuts.join("; "),
                crate::tools::assess::NOT_A_SHORTCUT
            ));
        }
        if !c.suspect_test_edits.is_empty() {
            s.push_str(&format!(
                "SHORTCUT CHECK (automatic): while tests were failing you changed {}. Changing a failing test is \
                 fair ONLY when the test itself is wrong \u{2014} then say in your reply which test and why. If the \
                 code is wrong, put the test back and fix the code. Never finish by weakening tests.\n",
                c.suspect_test_edits.join("; ")
            ));
        }
        if let Some(why) = self.check_due(step, consecutive_failed) {
            s.push_str(&format!(
                "\nSTOP AND CHECK ({why}). Call Assess in the SAME reply as your next action (Assess, then the call \
                 it leads to; a reply with only Assess wastes a whole step): what are you doing and do \
                 you understand it; what's blocking you; does that actually stop the TASK; and your route \u{2014} \
                 solve it, a fair shortcut, skip it (only if it doesn't stop the task), or ask the owner.\n"
            ));
        }

        s.push_str(
            "\nYou are in charge of this run. Each step, check it against the TASK: is this going as planned, and did it produce a NEW result? If you hit an issue \u{2014} can you solve it (mind the effect/risk of the fix)? If it's a real blocker you can't clear, stop retrying and tell the owner what's blocked, what you tried, and what you need (AskUser for a decision). If you have other tasks, finish those first and mark the blocked one `fail`. Don't loop on the same thing.",
        );
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::ToolUse;

    /// "continue" after a resume kept only "continue" as the task: the chat's
    /// real task now stays the goal, and a new task replaces it.
    #[test]
    fn a_short_follow_up_keeps_the_earlier_task_as_the_goal() {
        let empty = VecDeque::new();
        let mut w = WorkState::new("continue", &[]);
        let kept = w.carry_goal(Some("Port the parser to Rust and keep every test passing"));
        assert_eq!(kept, "Port the parser to Rust and keep every test passing");
        let r = w.render(1, None, &empty, 0, 0);
        assert!(r.contains("GOAL (the user's earlier task in this chat"), "{r}");
        assert!(r.contains("LATEST MESSAGE: continue"), "{r}");

        let long = "Now write the release notes for the parser port, with a section per module and the benchmark numbers";
        let mut w = WorkState::new(long, &[]);
        assert_eq!(w.carry_goal(Some("Port the parser to Rust")), long, "a real task becomes the new goal");
        assert!(w.render(1, None, &empty, 0, 0).contains("TASK (the user's words)"));

        let mut first = WorkState::new("hi", &[]);
        assert_eq!(first.carry_goal(None), "hi");
        assert!(!first.render(1, None, &empty, 0, 0).contains("GOAL"));
    }

    fn note(args: serde_json::Value) -> crate::tools::assess::Note {
        crate::tools::assess::parse(&args)
    }

    /// The check is asked for at the start of work, after a failure and after a
    /// stall; doing it clears the request until something new happens.
    #[test]
    fn the_check_is_due_at_the_moments_that_matter() {
        let mut w = WorkState::new("fix the build", &[]);
        let empty = VecDeque::new();
        assert!(!w.render(2, None, &empty, 0, 0).contains("STOP AND CHECK"), "a question run isn't asked");
        w.want_start_check();
        assert!(!w.render(1, None, &empty, 0, 0).contains("STOP AND CHECK"), "not before work starts");
        assert!(w.render(2, None, &empty, 0, 0).contains("STOP AND CHECK (you've started the task"));

        w.note_assessment(2, &note(serde_json::json!({"doing": "build", "understood": true, "next": "run cargo"})));
        w.note_progress(2);
        assert!(!w.render(3, None, &empty, 0, 0).contains("STOP AND CHECK"), "just checked");

        w.note_call(&sh("cargo build"), Some("error[E0425]: cannot find value"), 3);
        // A single failure right after a check doesn't stop a fix loop every step…
        let r = w.render(4, None, &empty, 0, 1);
        assert!(!r.contains("STOP AND CHECK"), "{r}");
        // …but is checked once the last check is a few steps old.
        let r = w.render(6, None, &empty, 0, 1);
        assert!(r.contains("STOP AND CHECK (ran `cargo build` failed"), "{r}");
        assert!(r.contains("SAME reply as your next action"), "{r}");

        w.note_assessment(6, &note(serde_json::json!({"doing": "x", "understood": true, "next": "y"})));
        assert!(!w.render(7, None, &empty, 0, 0).contains("STOP AND CHECK"));
        assert!(w.render(10, None, &empty, 0, 0).contains("STOP AND CHECK (no progress for"), "a stall");
    }

    /// What the agent decided stays in view: shortcuts to verify, skips to leave.
    #[test]
    fn shortcuts_and_skips_stay_in_view() {
        let mut w = WorkState::new("t", &[]);
        w.note_assessment(3, &note(serde_json::json!({"doing": "d", "understood": true, "next": "n",
            "blockers": [
                {"what": "flaky API", "affects_task": "partly", "route": "shortcut", "how": "use the cached dump"},
                {"what": "lint noise", "affects_task": "no", "route": "skip"},
                {"what": "needs the GPU", "affects_task": "yes", "route": "skip"}
            ]})));
        let r = w.render(4, None, &VecDeque::new(), 0, 0);
        assert!(r.contains("SHORTCUTS TAKEN: flaky API: use the cached dump"));
        assert!(r.contains("SKIPPED (you judged they don't stop the task; route around them): lint noise"));
        assert!(!r.contains("SKIPPED (you judged they don't stop the task; route around them): lint noise; needs the GPU"), "a blocker that stops the task isn't a skip");
        assert!(r.contains("LAST CHECK (step 3)"));
    }

    fn sh(cmd: &str) -> ToolUse {
        ToolUse { name: "ShellExec".into(), args: serde_json::json!({ "command": cmd }) }
    }

    fn edit(path: &str, old: &str, new: &str) -> ToolUse {
        ToolUse { name: "FileEdit".into(), args: serde_json::json!({ "path": path, "old_string": old, "new_string": new }) }
    }

    /// The automatic shortcut check: a test weakened while tests fail is flagged
    /// and asks for a check; fixing code, or editing tests while they pass, is not.
    #[test]
    fn weakening_a_failing_test_is_flagged() {
        let empty = VecDeque::new();
        let mut w = WorkState::new("make the tests pass", &[]);
        // Tests pass: editing a test is ordinary work.
        w.note_call(&sh("cargo test -p app"), None, 1);
        w.note_call(&edit("src/tests.rs", "assert_eq!(a, 1);", ""), None, 2);
        assert!(!w.render(3, None, &empty, 0, 0).contains("SHORTCUT CHECK"));

        // Now a failure, then a fix to the CODE: fine.
        w.note_call(&sh("cargo test -p app"), Some("test result: FAILED. 1 failed"), 3);
        w.note_call(&edit("src/lib.rs", "a - 1", "a + 1"), None, 4);
        assert!(!w.render(5, None, &empty, 0, 0).contains("SHORTCUT CHECK"));

        // Removing the assertion that fails: flagged, and a check is asked for.
        w.note_call(&edit("tests/math_test.rs", "assert_eq!(add(1, 1), 2);\nassert!(ok);", "// fine"), None, 5);
        let r = w.render(6, None, &empty, 0, 0);
        assert!(r.contains("SHORTCUT CHECK (automatic)") && r.contains("tests/math_test.rs (removed 2 assertions)"), "{r}");
        assert!(r.contains("STOP AND CHECK (you changed a test while tests were failing)"), "{r}");

        // Checking clears the request; the flag stays until the run ends.
        w.note_assessment(6, &note(serde_json::json!({"doing": "d", "understood": true, "next": "n"})));
        let r = w.render(7, None, &empty, 0, 0);
        assert!(r.contains("SHORTCUT CHECK") && !r.contains("you changed a test"), "{r}");
    }

    #[test]
    fn skips_and_test_paths_are_recognised() {
        assert_eq!(weakening(&edit("a.test.ts", "it('x', () => {", "it.skip('x', () => {")).as_deref(), Some("added a skip"));
        assert_eq!(weakening(&edit("t.py", "def test_x():", "@pytest.mark.skip\ndef test_x():")).as_deref(), Some("added a skip"));
        assert_eq!(weakening(&edit("t.rs", "#[test]\nfn x() {", "#[test]\n#[ignore]\nfn x() {")).as_deref(), Some("added a skip"));
        assert_eq!(weakening(&edit("t.rs", "let a = 1;", "let a = 2;")), None);
        assert_eq!(weakening(&edit("t.py", "assert add(2, 2) == 5", "assert add(2, 2) == 4")).as_deref(), Some("changed an assertion"));
        assert_eq!(weakening(&edit("t.py", "x = 1\nassert x", "x = 2\nassert x")), None, "the assertion itself is unchanged");
        for p in ["src/__tests__/a.ts", "pkg/foo_test.go", "tests/x.rs", "test_api.py", "user.spec.ts", "C:\\repo\\test\\a.js"] {
            assert!(is_test_path(p), "{p}");
        }
        for p in ["src/lib.rs", "src/contest.ts", "README.md"] {
            assert!(!is_test_path(p), "{p}");
        }
        assert!(is_test_command("pnpm test -- --run") && is_test_command("python -m pytest -q") && !is_test_command("cargo build"));
    }

    /// The H8/H16 case: one build retried with edits in between. The ledger shows
    /// it as ONE operation with its distinct errors, and flags it as not converging.
    #[test]
    fn a_retried_build_is_one_operation_with_its_distinct_errors() {
        let mut w = WorkState::new("Build the PHP extension", &[]);
        w.note_call(&sh("make -j8 2>&1 | tail -40"), Some("error: 'op_1' undeclared (first use in this function)"), 2);
        w.note_call(&ToolUse { name: "FileEdit".into(), args: serde_json::json!({"path": "zend_vm.c"}) }, None, 3);
        w.note_call(&sh("make -j4 2>&1 | tail -40"), Some("error: label 'ZEND_NOP_LABEL' used but not defined"), 4);
        w.note_call(&sh("make -j4 2>&1 | tail -40"), Some("error: 'op_1' undeclared (first use in this function)"), 6);
        let r = w.render(7, None, &VecDeque::new(), 0, 0);
        assert!(r.starts_with(HEADER));
        assert!(r.contains("TASK (the user's words): Build the PHP extension"));
        assert!(r.contains("ran `make -j4 2>&1 | tail -40` \u{2014} 3 tries, 0 ok, last FAILED"), "{r}");
        assert_eq!(r.matches("distinct errors:").count(), 1, "the edit has none: {r}");
        assert!(r.contains("edited zend_vm.c \u{2014} 1 try, 1 ok"), "{r}");
        assert!(r.contains("not converging"), "{r}");
        assert!(!r.contains("of up to"), "no meaningless step budget");
    }

    /// Successful reads aren't operations; a failing one is.
    #[test]
    fn only_operations_and_failures_make_the_ledger() {
        let mut w = WorkState::new("review", &[]);
        let read = |p: &str| ToolUse { name: "FileRead".into(), args: serde_json::json!({ "path": p }) };
        w.note_call(&read("a.rs"), None, 1);
        assert!(!w.render(2, None, &VecDeque::new(), 0, 0).contains("ATTEMPTS"));
        w.note_call(&read("missing.rs"), Some("File not found: missing.rs"), 2);
        assert!(w.render(3, None, &VecDeque::new(), 0, 0).contains("FileRead missing.rs"));
    }

    /// What the user saw — earlier turns and this run — is listed once each, as
    /// its first sentence.
    #[test]
    fn what_the_user_was_told_is_listed_once() {
        let mut w = WorkState::new("what is the issue?", &["## Verdict\nIt's a control-flow misread, not a double free. The second release is on another path."]);
        w.note_told("It's a control-flow misread, not a double free. More detail follows.");
        w.note_told("I notice I've been looping, let me read the function directly.");
        let r = w.render(2, None, &VecDeque::new(), 0, 0);
        assert_eq!(r.matches("control-flow misread").count(), 1, "{r}");
        assert!(r.contains("\"It's a control-flow misread, not a double free.\""), "{r}");
        assert!(r.contains("I notice I've been looping"), "{r}");
    }

    /// Steps without progress are shown as one plain line once there are 3.
    #[test]
    fn no_progress_is_shown_once_it_lasts() {
        let mut w = WorkState::new("task", &[]);
        w.note_progress(4);
        assert!(!w.render(6, None, &VecDeque::new(), 0, 0).contains("NO PROGRESS"));
        let r = w.render(8, None, &VecDeque::new(), 0, 0);
        assert!(r.contains("NO PROGRESS for 4 steps"), "{r}");
        w.note_progress(8);
        assert!(!w.render(9, None, &VecDeque::new(), 0, 0).contains("NO PROGRESS"));
    }

    #[test]
    fn a_long_task_is_kept_far_past_the_old_300_char_cut() {
        let brief = "Requirement: zoomable map tiles. ".repeat(30);
        let w = WorkState::new(&brief, &[]);
        let r = w.render(1, None, &VecDeque::new(), 0, 0);
        assert!(r.contains(&brief.trim()[..900]));
    }
}
