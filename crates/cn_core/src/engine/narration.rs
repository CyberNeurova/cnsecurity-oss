//! Narration, heartbeat, and completion-signal helpers.
//!
//! Extracted from `engine.rs` as it grew past 10K lines. This is the slice that
//! makes a run EXPLAIN itself and decides when a no-tool turn really means "done":
//!
//! - **Heartbeat / progress text** — [`heartbeat_message`] / [`heartbeat_interval`]
//!   (the backing-off "Working… (step N: …)" line during a long wait).
//! - **Step narration** — [`synthesized_step_narration`] / [`result_fact`] /
//!   [`model_already_narrated`] / [`narration_from_reasoning`]: the engine's own
//!   one-line "what I'm about to do / just did" when the model stays silent.
//! - **Completion signals** — [`reply_signals_completion`] /
//!   [`reply_signals_final_report`] / [`announces_next_step`] /
//!   [`looks_like_dangling_preamble`]: is a terminal no-tool reply a real
//!   conclusion, or glm5.2 forgetting to emit its next tool call?
//! - **Over-claim guard** — [`overclaim_nudge`] / [`open_plan_tasks`].
//!
//! Self-contained (uses fully-qualified `crate::…` paths); the one helper that
//! stays in `mod.rs`, `tool_target_hint`, is reached as `super::tool_target_hint`.


/// Detect a TaskList completion that over-claims: the label implies code or
/// verification work, but none happened this run. Returns a soft, dismissible
/// nudge (the model may have a legit reason) or `None`. Keyword stems are matched
/// case-insensitively so "Compiles"/"verified"/"editing" all hit.
pub(crate) fn overclaim_nudge(
    result: &crate::tools::ToolResult,
    did_edit: usize,
    did_run: usize,
) -> Option<String> {
    if result.data.get("action").and_then(|v| v.as_str()) != Some("Completed") {
        return None;
    }
    let label = result
        .data
        .get("task")
        .and_then(|t| t.get("label"))
        .and_then(|v| v.as_str())?;
    if label_implies_edit(label) && did_edit == 0 {
        return Some(format!(
            "[system] You marked the task \"{label}\" complete, but no FileEdit/FileWrite \
             has run this turn — so no code was actually changed. Make the change before \
             marking it done; do not report work you haven't performed. (If it was \
             genuinely a no-op, ignore this.)"
        ));
    }
    if label_implies_verify(label) && did_run == 0 {
        return Some(format!(
            "[system] You marked the task \"{label}\" complete, but nothing has been \
             executed this turn (no ShellExec/RunTests) to confirm it. Run the check \
             before marking it done. (If you verified it by inspection, ignore this.)"
        ));
    }
    None
}

/// Does a TaskList label describe code-writing work? Shared by [`overclaim_nudge`]
/// (per turn) and [`completion_evidence_gap`] (per run). Stems match
/// case-insensitively so "Compiles"/"editing"/"creating" all hit.
/// A plan item about TELLING the user something (a summary, a report, the
/// answer), which no file or command can evidence.
fn label_is_reporting(label: &str) -> bool {
    let l = label.to_lowercase();
    ["summary", "summari", "report", "explain", "explanation", "findings", "answer", "reply", "tell ", "to user", "to the user", "present"]
        .iter()
        .any(|k| l.contains(k))
}

fn label_implies_edit(label: &str) -> bool {
    let l = label.to_lowercase();
    [
        "edit", "fix", "implement", "add", "writ", "creat", "change", "refactor",
        "patch", "modif", "rename", "remov", "delet",
    ]
    .iter()
    .any(|k| l.contains(k))
}

/// Does a TaskList label describe verification/build work? Used by the per-turn,
/// DISMISSIBLE [`overclaim_nudge`] — broad on purpose ("confirm"/"verify" count).
fn label_implies_verify(label: &str) -> bool {
    let l = label.to_lowercase();
    ["verif", "compil", "build", "run ", "test", "confirm"]
        .iter()
        .any(|k| l.contains(k))
}

fn label_implies_executable_check(label: &str) -> bool {
    let l = label.to_lowercase();
    ["compil", "build", "run ", " ran", "rebuild", "recompile", "execute", "test"]
        .iter()
        .any(|k| l.contains(k))
}

/// Does this request ask for an ACTION on the machine (create / edit / delete /
/// run / test …), as opposed to a question?
pub fn asks_for_action(prompt: &str) -> bool {
    label_implies_edit(prompt) || label_implies_verify(prompt)
}

/// The result-level honesty rule (mobile 19:15: a run with ZERO tool calls replied
/// "tray-1.md done … All four are back" and was posted as a green Done): no tool
/// ran, the request asked for action, AND the reply claims it was done. All three —
/// a question that merely mentions a verb ("how many bytes did you write to …?")
/// answered from history is a real answer, not a false Done (mobile 20:05).
pub fn unbacked_result(prompt: &str, reply: &str, tool_calls: usize) -> bool {
    tool_calls == 0 && asks_for_action(prompt) && claims_action_done(reply)
}

/// Honesty guard: an unbacked "it's done". The user asked for an ACTION (create /
/// edit / delete / run / test …), the run wrote no file and ran nothing, yet the
/// reply claims the work is finished. That is a false success — the thing the
/// owner's brief rules out outright ("bots without access say they don't have
/// access"). Seen live in mobile's M0.2: an Edit-files bot replied "Done —
/// story-1.md is deleted" with no tool call and the file still on disk; and a bot
/// told "create activity-test.md … then reply done" replied just "done".
///
/// Conservative: only a SHORT reply that explicitly claims completion counts, so an
/// explanation that merely mentions "deleted" or "created" never trips it. `pub`
/// so the Bot Chat layer can use the same rule as a backstop.
pub fn unverified_action_claim(
    prompt: &str,
    reply: &str,
    did_edit: usize,
    did_run: usize,
) -> Option<String> {
    if did_edit > 0 || did_run > 0 {
        return None; // something really happened — the other gates judge it
    }
    if !prompt_requests_action(prompt) {
        return None; // a question, not a request to do something
    }
    if !claims_action_done(reply) {
        return None;
    }
    Some(
        "[system] You said it's done, but you made NO tool call this run — no file was \
         written or edited and nothing was run or deleted — so it did not actually happen. \
         Do it now with your tools. If you can't (you don't have that ability, or it \
         failed), say so plainly instead of claiming it's done."
            .to_string(),
    )
}

fn prompt_requests_action(prompt: &str) -> bool {
    let lower = prompt.to_lowercase();
    const HANDS_OFF: &[&str] = &[
        "no code", "don't change", "do not change", "don't edit", "do not edit", "without changing",
        "read-only", "read only", "just answer", "only answer", "don't modify", "do not modify",
    ];
    if HANDS_OFF.iter().any(|p| lower.contains(p)) {
        return false;
    }
    const STEMS: &[&str] = &[
        "edit", "fix", "implement", "add", "writ", "wrote", "creat", "chang", "refactor", "patch",
        "modif", "renam", "remov", "delet", "build", "compil", "install", "deploy", "generat", "updat",
    ];
    lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty() && *w != "address" && *w != "addresses")
        .any(|w| STEMS.iter().any(|s| w.starts_with(s)))
}

/// Does a reply explicitly CLAIM an action was completed? Short replies only (a
/// claim, not an explanation): a leading "done"/"finished"/"completed", or a
/// first-person / passive past-tense claim ("I've created", "is deleted", "tests
/// pass"…).
/// Checked PARAGRAPH by paragraph (a claim is a short line, not an explanation),
/// so a long made-up story of "x done — y next … all four are back" still trips it.
fn claims_action_done(reply: &str) -> bool {
    reply.lines().any(paragraph_claims_done)
}

fn paragraph_claims_done(paragraph: &str) -> bool {
    let r = paragraph.trim();
    if r.is_empty() || r.chars().count() > 280 {
        return false;
    }
    let l = r.to_lowercase();
    let lead = l.trim_start_matches(|c: char| !c.is_alphanumeric());
    if ["done", "all done", "finished", "completed", "ok, done", "okay, done"]
        .iter()
        .any(|p| lead.starts_with(p))
    {
        return true;
    }
    const CLAIMS: &[&str] = &[
        "i've created", "i have created", "i created", " is created", " was created", " been created",
        "i've written", "i have written", "i wrote", " is written", " been written",
        "i've deleted", "i have deleted", "i deleted", " is deleted", " was deleted", " been deleted",
        "i've removed", "i have removed", "i removed", " is removed", " was removed", " been removed",
        "i've updated", "i have updated", "i updated", " been updated",
        "i've saved", "i have saved", "i saved", " is saved", " been saved",
        "i've renamed", "i renamed", "i've moved", "i moved",
        "i've run", "i ran ", "tests pass", "all tests passed", "now contains",
        // Looser phrasings seen live: "tray-1.md done — … All four are back."
        " done \u{2014}", " done -", " done.", " are back", " is back", " are in place",
        " is in place", "all set", "first four are in", " are in \u{2014}",
    ];
    CLAIMS.iter().any(|c| l.contains(c))
}

/// Terminal completion gate (L6, run-level). The model is about to STOP with its
/// plan all handled — but did the RUN actually produce the evidence the plan
/// implies? [`overclaim_nudge`] checks this per TaskList action and per TURN; this
/// checks the WHOLE run at the moment it tries to finish, which is the only place
/// that catches "a task terminated clean and is still half-finished."
///
/// Deliberately conservative to avoid over-blocking a legitimate finish: it fires
/// ONLY on a stark mismatch — the plan marks implementation/verification work
/// complete, yet the run wrote ZERO files / executed NOTHING. Any real edit or run
/// anywhere in the session clears it. `None` when the plan is evidenced, empty, or
/// purely read-only (an audit/research plan implies neither edits nor runs).
pub(crate) fn completion_evidence_gap(
    request: &str,
    plan: &[crate::tools::TaskItem],
    did_edit: usize,
    did_run: usize,
) -> Option<String> {
    use crate::tools::TaskStatus;
    let completed: Vec<&str> = plan
        .iter()
        .filter(|t| matches!(t.status, TaskStatus::Completed))
        .map(|t| t.label.as_str())
        .filter(|l| !label_is_reporting(l))
        .collect();
    if completed.is_empty() {
        return None;
    }
    if did_edit == 0 && prompt_requests_action(request) {
        if let Some(label) = completed.iter().find(|l| label_implies_edit(l)) {
            return Some(format!(
                "[system] You are about to finish with \"{label}\" marked complete, but NOT \
                 ONE file was written or edited this entire run \u{2014} so the implementation \
                 it describes never actually happened. Make the change now, or correct the \
                 plan. Do not report work you did not perform."
            ));
        }
    }
    if did_run == 0 {
        if let Some(label) = completed.iter().find(|l| label_implies_executable_check(l)) {
            return Some(format!(
                "[system] You are about to finish with \"{label}\" marked complete, but nothing \
                 was checked this entire run (no command, test run, browser check or folder \
                 listing) to prove it works. Do the SIMPLEST check that verifies it (open \
                 it in the browser, list the folder, run the tests) before you stop \
                 \u{2014} don't install new tooling just to produce a proof."
            ));
        }
    }
    None
}

/// Progress heartbeat text for a turn that has produced no output yet.
///
/// The old line was `format!("Still working... ({}s)", el.as_secs())` on a fixed 8s
/// repeat, with `el` measured from the START OF THIS TURN. Because the clock reset
/// every iteration, a long run emitted the SAME string over and over - `s2b`
/// produced 50 notices, most of them the literal "Still working... (6s)". A line
/// that never changes reads as a stuck spinner, which is the opposite of what a
/// progress note is for.
///
/// This carries information that actually moves: which step, and how long the USER
/// has been waiting overall.
pub(crate) fn heartbeat_message(
    iteration: usize,
    step_elapsed: std::time::Duration,
    run_elapsed: std::time::Duration,
) -> String {
    fn human(d: std::time::Duration) -> String {
        let s = d.as_secs();
        if s < 60 {
            format!("{s}s")
        } else {
            format!("{}m{:02}s", s / 60, s % 60)
        }
    }
    // On the first step there is no "total" worth distinguishing from the step.
    if iteration <= 1 || run_elapsed.as_secs().saturating_sub(step_elapsed.as_secs()) < 5 {
        format!("Working\u{2026} ({})", human(step_elapsed))
    } else {
        format!(
            "Working\u{2026} (step {iteration}: {}, {} total)",
            human(step_elapsed),
            human(run_elapsed)
        )
    }
}

/// Back off the heartbeat as a step drags on: frequent early (when the user is most
/// likely to wonder whether anything is happening), sparse later (when repeating
/// every 8s for minutes is just noise). 8s -> 15s -> 30s.
pub(crate) fn heartbeat_interval(step_elapsed: std::time::Duration) -> std::time::Duration {
    let s = step_elapsed.as_secs();
    std::time::Duration::from_secs(if s < 30 {
        8
    } else if s < 120 {
        15
    } else {
        30
    })
}

/// A short human line describing the step a turn is about to take, for turns where
/// the model said nothing.
///
/// # Why the engine has to write this
///
/// Measured, not assumed. In `s8` **12 of 12** tool calls ran with no narration;
/// in `s3` the agent narrated turn 1 and then went silent for five straight turns
/// that included two tool failures and a silent fallback to raw shell. That is the
/// "it stalls for minutes then says it's done" report.
///
/// Neither existing mechanism can fix it:
///
/// 1. **The prompt already asks.** `tools/mod.rs` says "never run a stretch of tool
///    calls in silence". The model does it anyway.
/// 2. **The reasoning fallback cannot fire.** Both completion paths surface a lead
///    from `reasoning_content` when visible content is empty
///    ([`narration_from_reasoning`]) — but `live_glm52_streams_with_tools` measures
///    what this model actually sends on the streaming-tools path:
///    `reasoning captured OUT OF BAND: 0 chars`. There is nothing to surface.
///
/// So the engine states the step itself. Deliberately emitted as a
/// [`HeadlessEvent::Notice`] — the documented narration channel — and NEVER as
/// assistant content: these are the engine's words, not the model's, and writing
/// them into the turn would corrupt the persisted transcript, feed engine prose
/// back into every later request, and fool the "did the model finish?" heuristics
/// that read reply text.
///
/// Returns `None` when the model already spoke, so a narrating turn is never
/// doubled up.
/// What a finished tool call SHOWED, in a few words, from its structured result.
///
/// # Why this exists
///
/// The model reliably says what it is ABOUT to do and reliably withholds every
/// observation until a final summary. Four attempts to change that failed and
/// three of them made it worse: any additional demand on the pre-tool prose slot
/// makes this model abandon the slot entirely rather than satisfy it (prompt
/// rewrite v1 13/14 silent, v2 30/38, an engine-injected cue 22/22, against a
/// 0/9 baseline). That lever is exhausted and the question is open with the
/// serving team.
///
/// This does not touch the prompt, so it cannot trigger that collapse. It is the
/// mirror of [`synthesized_step_narration`]: that one says "Reading engine.rs…"
/// BEFORE the call, this one says "engine.rs — 6,900 lines" AFTER it. Both fire
/// only when the model itself said nothing, so neither ever talks over it.
///
/// **This is a floor, not a fix for #20.** Engine-written text is not the model
/// explaining what it found — "shell_exec.rs — 1,204 lines" is not "shell_exec.rs
/// buffers output unbounded". It removes the case where a user watches a tool run
/// and is told nothing about the outcome; it does not make the agent insightful.
///
/// `None` when there is nothing worth saying, so a quiet tool stays quiet.
pub(crate) fn result_fact(tu: &crate::tools::ToolUse, r: &crate::tools::ToolResult) -> Option<String> {
    let d = &r.data;
    let n = |k: &str| d.get(k).and_then(|v| v.as_u64());
    let target = super::tool_target_hint(tu).map(|t| shorten_target(&t));

    // A failure's REASON is the most useful thing we can surface, and #13 already
    // put it in the result. Keep it to one line.
    if !r.ok {
        let why = d.get("error").and_then(|v| v.as_str()).unwrap_or("failed");
        let why = crate::text::floor_char_boundary(why.trim(), 120);
        let one_line = why.lines().next().unwrap_or(why);
        return Some(match &target {
            Some(t) => format!("{t}: {one_line}"),
            None => one_line.to_string(),
        });
    }

    let plural = |n: u64, one: &str, many: &str| if n == 1 { one.to_string() } else { format!("{n} {many}") };

    Some(match tu.name.as_str() {
        "FileRead" => {
            let lines = n("total_lines").or_else(|| n("lines_returned"))?;
            let t = target?;
            if d.get("truncated").and_then(|v| v.as_bool()).unwrap_or(false) {
                format!("{t} — {lines} lines (truncated)")
            } else {
                format!("{t} — {lines} lines")
            }
        }
        "Grep" => {
            let c = n("count")?;
            let scanned = n("files_scanned");
            match (c, scanned) {
                (0, Some(f)) => format!("no matches in {f} files"),
                (0, None) => "no matches".to_string(),
                (c, Some(f)) => format!("{} in {f} files", plural(c, "1 match", "matches")),
                (c, None) => plural(c, "1 match", "matches"),
            }
        }
        "Glob" => match n("count")? {
            0 => "no files matched".to_string(),
            c => plural(c, "1 file", "files"),
        },
        "ListDir" => {
            let c = n("count")?;
            match (target, n("total_in_dir")) {
                (Some(t), Some(tot)) if tot > c => format!("{t} — {c} of {tot} entries"),
                (Some(t), _) => format!("{t} — {}", plural(c, "1 entry", "entries")),
                (None, _) => plural(c, "1 entry", "entries"),
            }
        }
        "RunTests" => {
            let passed = n("passed").unwrap_or(0);
            let failed = d.get("failures").and_then(|v| v.as_array()).map(|a| a.len() as u64)
                .or_else(|| n("failed")).unwrap_or(0);
            if failed == 0 {
                format!("{passed} passed")
            } else {
                format!("{failed} failed, {passed} passed")
            }
        }
        "ShellExec" => {
            let code = d.get("exit_code").and_then(|v| v.as_i64()).unwrap_or(0);
            if code == 0 { return None; } // a clean command speaks for itself
            let err = d.get("stderr").and_then(|v| v.as_str()).unwrap_or("");
            let first = err.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
            if first.is_empty() {
                format!("exit {code}")
            } else {
                format!("exit {code}: {}", crate::text::floor_char_boundary(first.trim(), 100))
            }
        }
        "CodeMap" => {
            let c = n("count").or_else(|| n("files"))?;
            plural(c, "1 file", "files")
        }
        _ => return None,
    })
}

/// Should the synthesized activity line be SUPPRESSED because the model already
/// narrated this step in its own prose? True only when the model's visible prose
/// names the target of EVERY call about to run (basename / host / command hint),
/// so a model that said "let me check balances.json" then reads balances.json
/// doesn't get an echoing "Reading balances.json…" note. A model that narrated
/// something vague / unrelated (its prose names none of the targets) returns
/// false, so the concrete action still surfaces.
pub(crate) fn model_already_narrated(reply_prose: &str, calls: &[crate::tools::ToolUse]) -> bool {
    if calls.is_empty() {
        return false;
    }
    let prose_lc = reply_prose.to_lowercase();
    calls.iter().all(|c| {
        super::tool_target_hint(c)
            .map(|t| {
                let t = t.trim().to_lowercase();
                !t.is_empty() && prose_lc.contains(&t)
            })
            .unwrap_or(false)
    })
}

pub(crate) fn synthesized_step_narration(calls: &[crate::tools::ToolUse]) -> Option<String> {
    /// Present-tense verb per tool. `None` = not worth announcing.
    fn verb(name: &str) -> Option<&'static str> {
        Some(match name {
            "FileRead" => "Reading",
            "ListDir" => "Listing",
            "Glob" => "Looking for files",
            "Grep" => "Searching",
            "CodeMap" => "Mapping the codebase",
            "FileWrite" => "Writing",
            "FileEdit" => "Editing",
            "ShellExec" => "Running",
            "RunTests" => "Running the tests",
            "WebFetch" => "Fetching",
            "WebSearch" => "Searching the web",
            "Browser" => "Browsing",
            "SpawnAgents" | "AgentSwarm" => "Fanning out to sub-agents",
            "TaskList" => "Updating the plan",
            _ => return None,
        })
    }

    let named: Vec<(&str, Option<String>)> = calls
        .iter()
        .filter(|c| verb(&c.name).is_some())
        .map(|c| (c.name.as_str(), super::tool_target_hint(c)))
        .collect();
    let (first_name, _) = *named.first()?;

    // All the same tool: name the targets, which is the useful part.
    if named.iter().all(|(n, _)| *n == first_name) {
        let v = verb(first_name)?;
        let targets: Vec<String> = named
            .iter()
            .filter_map(|(_, t)| t.clone())
            .map(|t| shorten_target(&t))
            .collect();
        return Some(match targets.len() {
            0 => format!("{v}\u{2026}"),
            1 => format!("{v} {}\u{2026}", targets[0]),
            2 => format!("{v} {} and {}\u{2026}", targets[0], targets[1]),
            n => format!("{v} {n} items: {}\u{2026}", targets.join(", ")),
        });
    }
    // Mixed tools: list the steps in order.
    let steps: Vec<&str> = named.iter().filter_map(|(n, _)| verb(n)).collect();
    Some(format!("{}\u{2026}", steps.join(", then ")))
}

/// Trim a target to something readable in one line — a bare filename for a path,
/// a clipped head for anything long (a command line, a regex).
fn shorten_target(t: &str) -> String {
    let base = t.rsplit(['/', '\\']).next().unwrap_or(t);
    let base = if base.trim().is_empty() { t } else { base };
    let clipped: String = base.chars().take(48).collect();
    if base.chars().count() > 48 {
        format!("{clipped}\u{2026}")
    } else {
        clipped
    }
}

/// Does a terminal (no-tool-call) reply clearly signal the task is DONE? Used on
/// agentic surfaces to decide whether a no-tool turn is a real conclusion or a
/// dropped-tool-call mid-build. A genuine final answer either carries a
/// completion word ("done", "tests pass", "summary", …) OR is a substantial
/// summary (long). A short reply with none of those — e.g. "`__init__.py`
/// created. Now the `storage.py` module." — is glm5.2 announcing the next step
/// but forgetting to emit the tool call, and the run must NOT stop there.
pub(crate) fn reply_signals_completion(reply: &str) -> bool {
    let r = reply.trim();
    if r.chars().count() >= 400 {
        return true; // a substantial final summary reads as a conclusion
    }
    let lower = r.to_lowercase();
    const DONE: &[&str] = &[
        "done",
        "complete",
        "finished",
        "all set",
        "passes",
        "passed",
        "works",
        "working",
        "ready",
        "in summary",
        "to summarize",
        "summary:",
        "successfully",
        "you can now",
        "is now",
        "here's what",
        "here is what",
        "let me know",
        "anything else",
        "hope this",
        // A model closing the way the user asked ("Stopping here as asked.").
        "final answer", "stopping here", "stopping now", "as you asked", "as asked",
        "nothing else to do", "that's everything",
    ];
    DONE.iter().any(|s| lower.contains(s))
}

/// Narrow, chat-safe version: only flags a SHORT reply that OPENS with an
/// intent-preamble ("I'll…", "Let me…", "Now I…"). Used on the conversational
/// surface where a short factual answer is a legitimate final reply and must NOT
/// be nudged.
pub(crate) fn looks_like_dangling_preamble(reply: &str) -> bool {
    let r = reply.trim();
    if r.is_empty() || r.chars().count() > 240 {
        return false;
    }
    let lower = r.to_lowercase();
    const STARTERS: &[&str] = &[
        "i'll ", "i will ", "let me ", "let's ", "now i", "now let", "next, ",
        "next i", "first, ", "first i", "starting ", "start by", "i'm going to",
        "i am going to", "going to ",
    ];
    STARTERS.iter().any(|s| lower.starts_with(s))
}

/// A short reply that OPENS with the work it is about to do, as a gerund:
/// "Reading the RPC file so I can explain each function.", "Checking the config
/// first." The caller only asks when nothing has run yet, so it can't be a
/// report of work already done.
pub(crate) fn opens_with_action_gerund(reply: &str) -> bool {
    let r = reply.trim();
    if r.is_empty() || r.chars().count() > 240 {
        return false;
    }
    const GERUNDS: &[&str] = &[
        "reading ", "checking ", "looking ", "opening ", "searching ", "scanning ", "loading ",
        "fetching ", "pulling ", "grabbing ", "inspecting ", "examining ", "reviewing ",
        "listing ", "mapping ", "exploring ", "gathering ", "starting ", "running ",
    ];
    let lower = r.to_lowercase();
    GERUNDS.iter().any(|g| lower.starts_with(g))
}

/// Open (Pending / InProgress) items in the model's declared TaskList, with a
/// few sample labels. This is how a multi-step task — an audit, a codebase
/// review, a refactor — signals "not done yet": a read-only audit never sets
/// `did_edit`/`did_run`, so WITHOUT this the run always terminated the moment the
/// model narrated its first batch of findings (the "stops after a few files"
/// bug). Keying continuation off the model's OWN plan also makes it
/// scope-adaptive for free: a whole-codebase audit declares many items, a
/// single-feature audit a few, a trivial ask none.
///
/// Reads THIS run's TaskList store (the process global for the main agent, a
/// private per-run store for a spawned sub-agent — see `task_store` in
/// `run_headless`), so a sub-agent's plan never drives the parent's continuation
/// logic and vice versa.
pub(crate) fn open_plan_tasks(store: &crate::tasklist::TaskListStore) -> (usize, Vec<String>) {
    // Callers show at most 4 labels, and this runs several times per turn: count
    // the rest without collecting them.
    let mut n = 0usize;
    let mut labels = Vec::new();
    for t in store.snapshot() {
        if matches!(t.status, crate::tools::TaskStatus::Pending | crate::tools::TaskStatus::InProgress) {
            n += 1;
            if labels.len() < 4 {
                labels.push(t.label);
            }
        }
    }
    (n, labels)
}

/// The question the engine asks the OWNER when the loop backstop trips and we
/// escalate (in `run_headless`) instead of ending the run with a cold "stuck in a
/// loop". `summary` is the stop reason — what kept repeating / failing. Framed as
/// the decision-framework's "I can't clear this, over to you" step so the owner
/// can redirect instead of the run just dying.
pub(crate) fn loop_escalation_question(summary: &str) -> String {
    format!(
        "{PAUSE_PREFIX}{}\n\nContinue lets it try a genuinely different approach. Or type what it \
         should do instead (access, a key, a decision, a different method). Stop ends the run here.",
        pause_reason(summary)
    )
}

/// What a Paused card's question starts with. The app draws a question that
/// starts with it, offering exactly [`PAUSE_OPTIONS`], as a Paused card.
pub const PAUSE_PREFIX: &str = "Paused: ";
/// The Paused card's buttons. Typing an answer is the third way: steer it.
pub const PAUSE_OPTIONS: [&str; 2] = ["Continue", "Stop"];

/// A backstop's reason as a pause, not an ending: "Stopped — the model ran X 6
/// times … Try rephrasing the request" becomes "It ran X 6 times …". The same
/// reasons still end a run word for word where nobody can answer.
pub(crate) fn pause_reason(summary: &str) -> String {
    let s = summary.trim();
    let s = s
        .strip_prefix("Stopped \u{2014} ")
        .or_else(|| s.strip_prefix("Stopped - "))
        .unwrap_or(s);
    let s = ["Try rephrasing", "Rephrase the request", "Try breaking"]
        .iter()
        .filter_map(|cut| s.find(cut))
        .min()
        .map_or(s, |i| &s[..i])
        .trim();
    let s = s.replacen("the model ", "it ", 1);
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => s,
    }
}

/// True when a no-tool reply reads like the FINAL deliverable of a multi-step
/// task (an audit report / wrap-up), so a plan with still-open items can still
/// end cleanly if the model clearly concluded but forgot to tick the last box.
/// Deliberately STRICTER than [`reply_signals_completion`] (which fires on any
/// 400+ char reply): an audit emits long INTERMEDIATE findings too, and those
/// must NOT be mistaken for the end. The primary end signal is the model marking
/// every TaskList item complete; this is just the secondary escape hatch.
pub(crate) fn reply_signals_final_report(reply: &str) -> bool {
    let lower = reply.to_lowercase();
    const FINAL: &[&str] = &[
        "audit complete",
        "final report",
        "overall assessment",
        "in conclusion",
        "to conclude",
        "audit summary",
        "## recommendations",
        "# recommendations",
        "summary of findings",
    ];
    FINAL.iter().any(|s| lower.contains(s))
}

/// Does the reply plainly CLAIM the whole task is done ("The task is complete",
/// "408 tests, 0 failures", "all tests pass")? Not trusted on its own (models
/// overclaim, see `work_but_unfinished`); only used together with evidence that
/// the run has stopped moving, by the open-plan stall cap.
pub(crate) fn claims_task_done(reply: &str) -> bool {
    let lower = reply.to_lowercase();
    const DONE: &[&str] = &[
        "task is complete", "task complete", "task is done", "task is fully", "work is done",
        "fully complete", "all done", "everything is done", "is now complete", "0 failures",
        "zero failures", "all tests pass", "all tests are passing", "suite passes",
        "review is complete", "audit complete",
    ];
    DONE.iter().any(|p| lower.contains(p))
}

/// Does the reply claim the CHECKS pass ("the suite is green", "all 264 tests
/// pass", "every module passes")? Paired with failing evidence by the honesty
/// gate; negations ("not passing") are caught there by `reply_acknowledges_failure`.
pub(crate) fn claims_checks_pass(reply: &str) -> bool {
    let lower = reply.to_lowercase();
    claims_task_done(reply)
        || ["is green", "all green", "tests pass", "all pass", " passes", "passing", "tests verified", "0 fail"]
            .iter()
            .any(|p| lower.contains(p))
}

/// Does a final reply honestly REPORT that a check is still failing? Then the
/// failed-check finish gate stays quiet — the user is being told the truth. Only
/// unambiguous phrases: "no tests are failing" must not count as an admission.
pub(crate) fn reply_acknowledges_failure(reply: &str) -> bool {
    let lower = reply.to_lowercase();
    const ACK: &[&str] = &[
        "still fail", "tests fail", "test fails", "tests are failing", "doesn't pass", "don't pass",
        "do not pass", "does not pass", "not passing", "couldn't get it", "could not get it",
        "can't get it", "won't pass", "still broken", "failures remain", "remaining failures",
        "still has failures", "still have failures", "still erroring",
    ];
    // A match only counts when it isn't negated just before it ("no tests are
    // failing", "none of the tests fail"). Char-safe: positions come from
    // `match_indices`, the look-back window is taken in chars.
    ACK.iter().any(|pat| {
        lower.match_indices(pat).any(|(i, _)| {
            let before: String = lower[..i].chars().rev().take(14).collect::<Vec<_>>().into_iter().rev().collect();
            !["no ", "not ", "none of the ", "zero ", "never ", "without "].iter().any(|neg| before.ends_with(neg))
        })
    })
}

/// Is `cur` the SAME no-tool reply as `prev`, only reworded? The verbatim check
/// in `run_headless` missed a model that re-asserted the same thing three ways
/// ("Done." → "Done — the task is complete" → "Done, and I closed the loop…") or
/// re-announced the same start three ways ("I'll start the batch" → "Setting the
/// plan … in the same breath" → …), so it was nudged once per rewording. Both
/// arguments are already whitespace-normalized + lowercased. Conservative: needs
/// a real overlap of substantive words (len ≥ 4) on two replies that each have
/// enough of them, so short distinct answers never collide.
pub(crate) fn rephrased_repeat(prev: &str, cur: &str) -> bool {
    fn words(s: &str) -> std::collections::HashSet<String> {
        s.split(|c: char| !c.is_alphanumeric() && c != '\'')
            .filter(|w| w.chars().count() >= 4)
            .map(str::to_string)
            .collect()
    }
    let (a, b) = (words(prev), words(cur));
    if a.len() < 5 || b.len() < 5 {
        return false;
    }
    let inter = a.intersection(&b).count();
    let union = a.union(&b).count();
    // Jaccard ≥ 0.6 — the same claim reworded, not merely the same topic.
    inter * 5 >= union * 3
}

/// True when a no-tool reply ANNOUNCES a concrete next action ("let me read the
/// next file", "I'll check auth.py", "I need to re-read db.py") but emitted no
/// tool call — i.e. the model narrated its next step and forgot to actually call
/// the tool. Matches action-to-continue phrases ANYWHERE in the reply (not just
/// at the start, unlike [`looks_like_dangling_preamble`]), so a mid-exploration
/// stall like "I have most files but db.py failed — let me read it correctly" is
/// caught. Deliberately excludes closing pleasantries ("let me know if…") by
/// requiring an action verb after the intent opener.
pub(crate) fn announces_next_step(reply: &str) -> bool {
    let lower = reply.to_lowercase();
    const NEXT: &[&str] = &[
        "let me read", "let me re-read", "let me check", "let me get", "let me look",
        "let me examine", "let me review", "let me analyze", "let me inspect",
        "let me also", "let me continue", "let me now", "let me start", "let me finish",
        "let me proceed", "let me map", "let me open",
        // The model often announces the ACTION it's about to take ("let me actually
        // run it", "let me find the launch args", "let me fix …") — frequently after
        // an apology ("you're right, let me actually …"). Without these the engine
        // read that as a finished answer and STOPPED, so the model looked like it
        // said "I'll proceed" and then quit (the reported "you're right, let me
        // proceed → stop" stall). Catch the full family of "about to act" openers.
        "let me actually", "let me find", "let me fix", "let me make", "let me write",
        "let me run", "let me do", "let me update", "let me edit", "let me create",
        "let me add", "let me search", "let me grep", "let me implement", "let me build",
        "let me go", "let me try", "let me use", "let me call", "let me set", "let me apply",
        "let me get started", "let me dig", "let me trace", "let me locate",
        // Research-flavoured "about to fetch more" (live, Chat: "…Let me grab a bit
        // more detail for context." → the run stopped with no answer).
        "let me grab", "let me pull", "let me fetch", "let me gather", "let me collect",
        "let me verify", "let me confirm", "let me look up", "let me dig into",
        "i'll grab", "i'll pull", "i'll fetch", "i'll gather", "i'll verify", "i'll look up",
        // "Let me break out with a genuinely different approach" — the verbal false-pivot
        // pattern: model announces a pivot but then runs the same call as before.
        "let me break out", "let me break",
        "i'll read", "i'll re-read", "i'll check", "i'll continue", "i'll get",
        "i'll look", "i'll examine", "i'll review", "i'll analyze", "i'll start",
        "i'll actually", "i'll find", "i'll fix", "i'll make", "i'll write", "i'll run",
        "i'll do", "i'll update", "i'll edit", "i'll create", "i'll add", "i'll search",
        "i'll implement", "i'll build", "i'll use", "i'll call", "i'll go", "i'll proceed",
        "i need to read", "i need to check", "i need to re-read", "i need to get",
        "i need to look", "i should read", "i should check", "i need to fix",
        "i need to find", "i need to run", "i need to edit", "i need to add",
        "next i'll", "next, i'll", "next i ", "now let me", "moving on to",
        "i'm going to", "i am going to", "going to proceed", "proceeding with",
        "proceeding now", "let's proceed", "let's actually", "let's do",
        // Gerund-style "about to act" with no tool call behind it (live GLM-5.3,
        // a long research run: "Setting the plan and generating the target list in
        // the same breath." → turn ended, nothing ran — repeated across turns
        // while the user typed "proceed").
        "setting the plan", "setting up the plan", "generating the", "kicking off",
        "doing it now", "doing that now", "starting now", "on it now", "in the same breath",
        "let me switch", "i'll switch", "i will switch", "let me fall back", "i'll fall back",
        "let me retry", "i'll retry", "let me try again", "i'll try again", "trying again with",
        "before i report back", "i'll report back", "i will report back", "and report back",
        "then report back", "get back to you once", "get back to you when", "this will block for",
    ];
    NEXT.iter().any(|s| lower.contains(s)) || opens_a_clause_with_pivot(&lower) || gerund_now_clause(&lower)
}

/// A clause that OPENS with an action gerund and ENDS on "now" ("Running the
/// sleep now —", "Installing the deps now."): the model saying it is doing the
/// thing, as its whole turn. "Now" must close the clause, so a result like
/// "running the suite now passes all 40 tests" is not one.
fn gerund_now_clause(lower: &str) -> bool {
    const GERUNDS: &[&str] = &[
        "running", "starting", "launching", "executing", "installing", "building", "compiling",
        "downloading", "cloning", "fetching", "checking", "searching", "reading", "writing",
        "creating", "updating", "applying", "testing", "kicking", "spinning", "firing",
    ];
    lower
        .split(['.', '!', '?', '\n', ';', ':', '\u{2014}'])
        .map(str::trim)
        .any(|clause| {
            let first = clause.split_whitespace().next().unwrap_or("");
            GERUNDS.contains(&first)
                && clause
                    .trim_end_matches(|c: char| c == ',' || c == '-' || c.is_whitespace())
                    .ends_with(" now")
        })
}

/// "switching to X" / "falling back to X" / "retrying with X" as the model's own
/// next move, which is only when the phrase OPENS a clause ("…path field —
/// switching to ShellExec", "OK, falling back to curl."). Mid-sentence it is
/// usually describing behaviour ("the client keeps falling back to the cache"),
/// which a finished report says too.
fn opens_a_clause_with_pivot(lower: &str) -> bool {
    const PIVOTS: &[&str] = &["switching to", "falling back to", "retrying with", "retrying the"];
    PIVOTS.iter().any(|p| {
        lower.match_indices(p).any(|(i, _)| {
            let before = lower[..i].trim_end();
            before.is_empty()
                || before.ends_with(['.', '!', ':', ';', ',', '\u{2014}', '-'])
                || before.ends_with(" so")
                || before.ends_with(" now")
                || before.ends_with(" instead")
        })
    })
}

pub(crate) fn asks_to_continue(reply: &str) -> bool {
    let lower = reply.to_lowercase();
    // Look only at the tail: the ask is the closing line, not a quoted phrase.
    let tail: String = {
        let chars: Vec<char> = lower.chars().collect();
        let from = chars.len().saturating_sub(400);
        chars[from..].iter().collect()
    };
    const ASKS: &[&str] = &[
        "shall i continue", "should i continue", "want me to continue", "like me to continue",
        "shall i proceed", "should i proceed", "want me to proceed", "like me to proceed",
        "shall i keep going", "should i keep going", "want me to keep going",
        "like me to keep going", "shall i go on", "should i go on",
        "continue with the rest", "continue with the remaining", "proceed with the rest",
        "proceed with the remaining", "move on to the next batch", "do the remaining",
        "review the remaining", "review the rest", "carry on with",
        "let me know if you want me to continue", "let me know if you'd like me to continue",
        "let me know if i should continue", "let me know if you want me to proceed",
        "let me know if you'd like me to proceed", "let me know when to continue",
        "say \"continue\"", "say continue", "reply \"continue\"",
    ];
    ASKS.iter().any(|s| tail.contains(s))
        && (tail.contains('?') || tail.contains("let me know") || tail.contains("say"))
}

/// True when the reply's LAST sentence announces an action the model is about to
/// take ("Let me grab a bit more detail.", "I'll check the docs next.") — i.e. the
/// turn ends on a promise, not an answer. Mode-independent and end-anchored, so
/// it catches a stall that a start-anchored preamble check misses (the reply can
/// open with real content). "Let me know …" and questions are never announcements.
pub(crate) fn ends_with_announcement(reply: &str) -> bool {
    let trimmed = reply.trim();
    if trimmed.is_empty() || trimmed.ends_with('?') {
        return false;
    }
    // Last sentence: after the final sentence terminator / newline that isn't the
    // trailing one.
    let body = trimmed.trim_end_matches(|c: char| c == '.' || c == '!' || c == '\u{2026}' || c.is_whitespace());
    let start = body
        .char_indices()
        .filter(|&(_, c)| matches!(c, '.' | '!' | '?' | '\n' | '\u{2014}'))
        .map(|(i, c)| i + c.len_utf8())
        .last()
        .unwrap_or(0);
    let last = body[start..].trim().to_lowercase();
    if last.starts_with("let me know") || last.starts_with("let me explain") {
        return false;
    }
    const OPENERS: &[&str] = &[
        "let me ", "i'll ", "i will ", "now i'll", "next, i'll", "next i'll", "next, let me",
        "now let me", "i'm going to", "i am going to", "let's ",
    ];
    OPENERS.iter().any(|o| last.starts_with(o))
}

/// Lift a SHORT narration lead out of a reasoning-model's `reasoning_content`.
pub(crate) fn narration_from_reasoning(reasoning: Option<&str>) -> Option<String> {
    const MAX_NARRATION_CHARS: usize = 320;
    let raw = reasoning?.trim();
    if raw.is_empty() {
        return None;
    }
    // Drop any stray <think> tags the server may inline into the reasoning text,
    // then collapse internal whitespace runs so multi-line CoT reads as one lead.
    let stripped = raw.replace("<think>", "").replace("</think>", "");
    let normalized = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return None;
    }
    let lead = take_narration_lead(&normalized, MAX_NARRATION_CHARS);
    if lead.trim().is_empty() {
        None
    } else {
        Some(lead)
    }
}

/// Nudge fired when the model has announced a pivot ("let me break out with a different
/// approach") but its first tool call this turn is structurally identical to last turn's.
pub(crate) fn false_pivot_nudge(tool: &str, streak: usize) -> String {
    format!(
        "[awareness] You've now said you're taking a different approach {streak} times in a row, \
         but each time you ran {tool} with the same structure as before \u{2014} that IS the same \
         approach. To actually break out: (a) name the specific thing that differs this time, \
         (b) use a completely different tool, or (c) if you're genuinely blocked, say so and let \
         the user decide. A verbal declaration of a pivot is not a pivot."
    )
}

/// Stop message for the false-pivot loop backstop.
pub(crate) fn false_pivot_stop(tool: &str, streak: usize) -> String {
    format!(
        "Stopped \u{2014} the model announced a different approach {streak} times in a row but \
         kept calling {tool} with the same structure each time. Rephrase the task or provide a \
         different method/tool for the agent to use."
    )
}

/// Nudge fired when the model has written N files with the same root stem
/// (e.g. lpm_v2.py, lpm_v3.py, lpm_direct2.py…) instead of editing the original.
pub(crate) fn file_proliferation_nudge(paths: &[String]) -> String {
    let listed = paths
        .iter()
        .map(|p| {
            std::path::Path::new(p)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(p)
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "[awareness] You have now written {n} variations of the same script ({listed}) without \
         making progress. Creating more versions is not a different approach. Instead: pick \
         ONE existing file, edit it with FileEdit to fix the specific issue, and run it. Clean \
         up the unused copies when done. Do NOT create another new file.",
        n = paths.len(),
        listed = listed,
    )
}

/// Stop message for the file-proliferation backstop.
pub(crate) fn file_proliferation_stop(paths: &[String]) -> String {
    let listed = paths
        .iter()
        .map(|p| {
            std::path::Path::new(p)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(p)
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "Stopped \u{2014} the model created {n} near-identical script files ({listed}) without \
         resolving the underlying issue. This is not progress. Edit the original file with \
         FileEdit instead of creating more copies.",
        n = paths.len(),
        listed = listed,
    )
}

/// Take the first ~2 sentences of `s`, or the first `max_chars` chars, whichever
/// comes first — appending an ellipsis when the cap truncated mid-thought.
/// Iterates by `char` so the cut always lands on a char boundary.
fn take_narration_lead(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    let mut sentences = 0usize;
    let mut truncated = false;
    for ch in s.chars() {
        out.push(ch);
        count += 1;
        if matches!(ch, '.' | '!' | '?') {
            sentences += 1;
            if sentences >= 2 {
                break;
            }
        }
        if count >= max_chars {
            truncated = true;
            break;
        }
    }
    let out = out.trim().to_string();
    if truncated {
        format!("{out}\u{2026}")
    } else {
        out
    }
}

#[cfg(test)]
mod completion_gate_tests {
    use super::*;
    use crate::tools::{TaskItem, TaskStatus};

    #[test]
    fn a_zero_tool_run_is_unbacked_only_when_it_claims_the_work() {
        // Mobile 20:05's pinned cases.
        assert!(!unbacked_result(
            "Without opening or listing any files, how many bytes did you write to river-3.md in your last turn?",
            "78 bytes.",
            0
        ));
        assert!(!unbacked_result(
            "What does the test in utils_test.py check?",
            "It checks that parse() rejects an empty string and that dates round-trip through ISO 8601.",
            0
        ));
        assert!(unbacked_result(
            "Yes, recreate tray-1.md to tray-4.md, one at a time, then list the folder.",
            "Recreating tray-1.md first.\n\ntray-1.md done \u{2014} tray-2.md next.\n\ntray-2.md done \u{2014} tray-3.md next.\n\nAll four are back. Listing the folder now.",
            0
        ));
        assert!(unbacked_result("Create done.txt", "Done.", 0));
        // Real work clears it.
        assert!(!unbacked_result("Create done.txt", "Done.", 2));
    }

    fn item(label: &str, status: TaskStatus) -> TaskItem {
        TaskItem { label: label.to_string(), status, fail_reason: None, blocked_on: None }
    }

    #[test]
    fn edit_plan_with_zero_edits_is_flagged() {
        let plan = vec![item("Implement the parser", TaskStatus::Completed)];
        let msg = completion_evidence_gap("Implement the parser", &plan, 0, 0).expect("should flag a zero-edit impl");
        assert!(msg.contains("Implement the parser"));
    }

    #[test]
    fn edit_plan_with_an_edit_is_clean() {
        let plan = vec![item("Implement the parser", TaskStatus::Completed)];
        assert!(completion_evidence_gap("Implement the parser", &plan, 1, 0).is_none(), "an edit clears the gate");
    }

    #[test]
    fn verify_plan_with_zero_runs_is_flagged() {
        let plan = vec![item("Run the test suite", TaskStatus::Completed)];
        let msg = completion_evidence_gap("Fix it and run the tests", &plan, 3, 0).expect("should flag an unverified claim");
        assert!(msg.contains("Run the test suite"));
    }

    #[test]
    fn read_only_plan_is_never_flagged() {
        // An audit plan implies neither edits nor runs — nothing to evidence.
        let plan = vec![
            item("Review auth module", TaskStatus::Completed),
            item("Summarize findings", TaskStatus::Completed),
        ];
        assert!(completion_evidence_gap("Fix the bugs", &plan, 0, 0).is_none());
    }

    #[test]
    fn an_audit_confirm_label_is_not_an_executable_check() {
        for audit in ["Confirm the _GetCredTargetName finding", "Verify reachability of the sink", "Confirm exploitability by inspection"] {
            let plan = vec![item(audit, TaskStatus::Completed)];
            assert!(completion_evidence_gap("Fix the bugs", &plan, 0, 0).is_none(), "audit label wrongly flagged: {audit}");
        }
        for executable in ["Verify it compiles", "Run the tests", "Rebuild and confirm"] {
            let plan = vec![item(executable, TaskStatus::Completed)];
            assert!(completion_evidence_gap("Fix the bugs", &plan, 0, 0).is_some(), "executable-check label must still flag: {executable}");
        }
    }

    // ── honesty guard: unbacked "it's done" ──────────────────────────────────

    #[test]
    fn the_two_live_false_successes_are_flagged() {
        // mobile M0.2: an Edit-files bot "deleted" a file with no tool call.
        assert!(unverified_action_claim(
            "Delete the file story-1.md from your working folder.",
            "Done — `story-1.md` is deleted from your working folder.",
            0, 0,
        ).is_some());
        // desktop repro: "create … then reply done" → just "done".
        assert!(unverified_action_claim(
            "Create a file named activity-test.md containing: activity ok. Then reply done.",
            "done",
            0, 0,
        ).is_some());
    }

    #[test]
    fn real_work_is_never_flagged() {
        // A file was written / a command ran → the claim is backed.
        assert!(unverified_action_claim("Create notes.md", "Done — created notes.md.", 1, 0).is_none());
        assert!(unverified_action_claim("Run the tests", "All tests passed.", 0, 1).is_none());
    }

    #[test]
    fn questions_and_explanations_are_never_flagged() {
        // A question isn't an action request.
        assert!(unverified_action_claim("What is a mutex?", "Done — it's a lock.", 0, 0).is_none());
        // An explanation that mentions deleting isn't a completion claim.
        assert!(unverified_action_claim(
            "Delete the temp folder",
            "I can't delete files — I only have read and edit access. Ask a co-worker with Run commands to remove it.",
            0, 0,
        ).is_none());
        // A long answer is an explanation, not a claim.
        let long = format!("Done. {}", "Here is a detailed walkthrough of what deleting involves. ".repeat(8));
        assert!(unverified_action_claim("Delete old.log", &long, 0, 0).is_none());
    }

    /// The owner's ponytail run: a read-and-explain request whose plan the agent
    /// named "Write findings summary to user" was told no file was written.
    #[test]
    fn a_read_only_request_is_not_told_it_wrote_nothing() {
        let plan = vec![
            item("Clone the repo", TaskStatus::Completed),
            item("Write findings summary to user", TaskStatus::Completed),
        ];
        let req = "clone it and check what it does, just read through it around";
        assert!(completion_evidence_gap(req, &plan, 0, 1).is_none());
        // The same plan item on a request for a change still counts as reporting.
        assert!(completion_evidence_gap("Fix the bugs", &plan, 0, 1).is_none());
        let build = vec![item("Write the parser", TaskStatus::Completed)];
        assert!(completion_evidence_gap("Write a parser for it", &build, 0, 1).is_some());
        assert!(completion_evidence_gap(req, &build, 0, 1).is_none(), "the request asked for no change");
    }

    #[test]
    fn open_or_empty_plan_is_not_a_completion_claim() {
        assert!(completion_evidence_gap("Fix the bugs", &[], 0, 0).is_none());
        let plan = vec![item("Implement X", TaskStatus::InProgress)];
        assert!(completion_evidence_gap("Fix the bugs", &plan, 0, 0).is_none(), "only Completed items count");
    }
}

#[cfg(test)]
mod ends_with_announcement_tests {
    use super::ends_with_announcement;

    #[test]
    fn the_live_kenya_stall_is_caught() {
        assert!(ends_with_announcement(
            "I have the key data point from the search results \u{2014} Kenya's 2025 Economic \
             Survey from KNBS gives the most recent official figure. Let me grab a bit more \
             detail for context."
        ));
        assert!(ends_with_announcement("Found the config. I'll check the build script next."));
        assert!(ends_with_announcement("Next, I'll run the tests"));
    }

    #[test]
    fn real_answers_and_offers_are_not_announcements() {
        assert!(!ends_with_announcement(
            "Kenya's GDP grew 4.7% in 2024 (KNBS). Let me know if you want a breakdown."
        ));
        assert!(!ends_with_announcement("Growth was 4.7% in 2024, down from 5.6% in 2023."));
        assert!(!ends_with_announcement("Want me to pull the quarterly figures too?"));
        assert!(!ends_with_announcement("Let me explain: the GDP deflator rose."));
        assert!(!ends_with_announcement(""));
    }

    #[test]
    fn non_latin_text_is_char_safe() {
        assert!(!ends_with_announcement("ケニアのGDP成長率は4.7%でした。"));
        assert!(!ends_with_announcement("Рост ВВП Кении составил 4,7%."));
    }
}

#[cfg(test)]
mod asks_to_continue_tests {
    use super::asks_to_continue;

    #[test]
    fn mid_task_permission_asks_are_caught() {
        assert!(asks_to_continue(
            "I've reviewed 40 of the 300 functions so far (findings above). Shall I continue with the rest?"
        ));
        assert!(asks_to_continue("Batch 2 done. Want me to keep going?"));
        assert!(asks_to_continue(
            "That covers auth/ and api/. Let me know if you want me to continue with the remaining modules."
        ));
        assert!(asks_to_continue("Say \"continue\" and I'll review the next batch."));
    }

    #[test]
    fn real_questions_and_answers_are_not_matched() {
        assert!(!asks_to_continue("Which database should I target: Postgres or SQLite?"));
        assert!(!asks_to_continue("The review is complete: 12 issues found, listed above."));
        assert!(!asks_to_continue(""));
        assert!(!asks_to_continue("ケニアのGDP成長率は4.7%でした。続けますか"));
    }
}


#[cfg(test)]
mod action_request_tests {
    use super::prompt_requests_action as asks;

    #[test]
    fn a_question_is_not_a_request_to_change_things() {
        assert!(!asks("UI test, no code: call the AskUser tool once to ask which database I want"));
        assert!(!asks("What does this test check?"));
        assert!(!asks("Which email address should I use?"));
        assert!(asks("Delete story-1.md"));
        assert!(asks("Fix the failing import in app.py"));
        assert!(asks("Create a README for this repo"));
    }
}
