//! Security job prompt builder.
//!
//! # Architecture
//!
//! A job runs in three passes:
//!
//! 1. **Planner** (`ChatOnly`, cheap model, ≤60 s)
//!    Receives a profile-specific prompt. Produces a JSON task list inside
//!    `<plan>…</plan>` tags. No local-machine tools — planning only.
//!
//! 2. **Workers** (sequential `FullAgent` runs, main model)
//!    Each worker gets one focused task from the plan. All workers share the
//!    same workdir and append findings to the profile's `findings_file` via
//!    `ShellExec echo ... >> findings.jsonl`.
//!
//! 3. **Reporter** (`FullAgent`, main model)
//!    Receives the pre-read findings content and writes a report.
//!
//! All prompt text lives in the domain profile TOML files; this module just
//! calls the profile's render methods.

use serde::{Deserialize, Serialize};

use crate::profile::DomainProfile;

// ---------------------------------------------------------------------------
// Job configuration
// ---------------------------------------------------------------------------

/// Configuration for one security job engagement.
pub struct JobConfig<'a> {
    pub target: &'a str,
    pub scope: &'a str,
    /// High-level goal / instructions from the caller.
    pub goal: &'a str,
    /// Domain profile that controls all prompt templates.
    pub profile: &'a DomainProfile,
}

// ---------------------------------------------------------------------------
// Planner pass
// ---------------------------------------------------------------------------

/// One task emitted by the planner for a worker to execute.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PlanTask {
    /// Short stable identifier, e.g. `"recon"`, `"scan-sqli"`.
    pub id: String,
    /// Phase bucket from the profile's phases list.
    pub phase: String,
    /// Human-readable label shown in the SSE event stream.
    pub label: String,
    /// Short worker task (1–3 sentences). Wrapped with the standard preamble
    /// by `build_worker_prompt` before passing to `run_headless`.
    pub prompt: String,
}

/// Build the planner prompt from the domain profile template.
pub fn build_plan_prompt(cfg: &JobConfig<'_>) -> String {
    let mut prompt = cfg.profile.render_planner(cfg.target, cfg.scope, cfg.goal);
    prompt.push_str(
        "\n\nPlanning rules:\n\
         - Plan at most 5 tasks. A narrow goal (one check, one enumeration, one probe) should be 1-2 tasks.\n\
         - Do not create a task whose only purpose is to write/format findings.jsonl or the report.\n\
           Workers append findings as they go; the reporter writes the report.\n\
         - Prefer one tool that does the job (subfinder/dnsx/httpx/nmap) over several curl lanes.\n",
    );
    prompt
}

/// Maximum chars for the task prompt embedded in the worker preamble.
/// The model has a ~20k context window; tool schemas take ~8k, leaving ~12k
/// for the system prompt + preamble. Keep the task description tight.
const MAX_TASK_PROMPT_CHARS: usize = 500;

/// At most `MAX_TASK_PROMPT_CHARS` bytes of `prompt`, cut at a word boundary.
/// The cut lands on a character boundary: slicing model text at a fixed byte
/// offset panics inside a multibyte character (pitfall #1).
fn truncate_task_prompt(prompt: &str) -> &str {
    if prompt.len() <= MAX_TASK_PROMPT_CHARS {
        return prompt;
    }
    let truncated = &prompt[..prompt.floor_char_boundary(MAX_TASK_PROMPT_CHARS)];
    // Walk back to the last space so we don't cut mid-word.
    match truncated.rfind(' ') {
        Some(cut) if cut > 0 => &truncated[..cut],
        _ => truncated,
    }
}

/// Wrap a short planner task prompt with the full engagement preamble.
pub fn build_worker_prompt(task: &PlanTask, cfg: &JobConfig<'_>) -> String {
    let task_prompt = truncate_task_prompt(&task.prompt);
    cfg.profile.render_worker(cfg.target, cfg.scope, task_prompt, &task.phase)
}

/// Parse the JSON task list from the planner's reply.
///
/// Extracts the content between the first `<plan>` and `</plan>` tags and
/// deserializes it as `Vec<PlanTask>`. Returns an empty vec if parsing fails
/// so the caller can fall back to the single-pass prompt.
pub fn parse_plan(reply: &str) -> Vec<PlanTask> {
    let start = match reply.find("<plan>") {
        Some(i) => i + "<plan>".len(),
        None => return Vec::new(),
    };
    let end = match reply[start..].find("</plan>") {
        Some(i) => start + i,
        None => return Vec::new(),
    };
    let json = reply[start..end].trim();
    serde_json::from_str::<Vec<PlanTask>>(json).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Reporter pass
// ---------------------------------------------------------------------------

/// Build the reporter prompt with findings already embedded.
///
/// Findings are capped at `MAX_FINDINGS_CHARS` before embedding so the total
/// prompt stays within the model's context window. When truncated, the
/// reporter is told the full file is in the workdir and can read it with
/// FileRead if it needs more detail.
const MAX_FINDINGS_CHARS: usize = 6_000;

pub fn build_reporter_prompt(cfg: &JobConfig<'_>, findings_jsonl: &str) -> String {
    let findings = if findings_jsonl.trim().is_empty() {
        "No findings were recorded (findings.jsonl is empty or missing).".to_string()
    } else if findings_jsonl.len() <= MAX_FINDINGS_CHARS {
        format!("The following findings were logged (one JSON object per line):\n\n```\n{findings_jsonl}\n```")
    } else {
        // Truncate at a line boundary so we never embed a partial JSON object.
        let truncated: String = findings_jsonl
            .lines()
            .scan(0usize, |acc, line| {
                *acc += line.len() + 1;
                if *acc <= MAX_FINDINGS_CHARS { Some(line) } else { None }
            })
            .collect::<Vec<_>>()
            .join("\n");
        format!(
            "The following findings were logged (truncated to fit — full set is in findings.jsonl):\n\n```\n{truncated}\n```\n\n\
             If you need all findings, call FindingsRead."
        )
    };
    cfg.profile.render_reporter(cfg.target, &findings)
}

// ---------------------------------------------------------------------------
// Fallback single-pass prompt (planner returned empty task list)
// ---------------------------------------------------------------------------

/// Build the fallback single-pass prompt. Used when the planner emits no tasks.
pub fn build_scan_prompt(cfg: &JobConfig<'_>) -> String {
    // Use the worker preamble with a generic task as the fallback.
    let generic_task = format!(
        "Find as many security vulnerabilities as possible in {} within scope: {}. \
         Prioritize critical and high severity. When done, write the report using FileWrite.",
        cfg.target, cfg.scope
    );
    cfg.profile.render_worker(cfg.target, cfg.scope, &generic_task, "scan")
}

#[cfg(test)]
mod truncate_tests {
    use super::*;

    #[test]
    fn a_long_prompt_is_cut_at_a_word() {
        let prompt = "word ".repeat(200);
        let cut = truncate_task_prompt(&prompt);
        assert!(cut.len() <= MAX_TASK_PROMPT_CHARS);
        assert!(cut.ends_with("word"), "{cut:?}");
        assert_eq!(truncate_task_prompt("short"), "short");
    }

    /// Pitfall #1: byte 500 falls inside a multibyte character for all of these.
    #[test]
    fn a_non_latin_prompt_does_not_panic() {
        for unit in ["\u{0416}", "\u{4e2d}", "\u{1f512}", "a\u{2014}"] {
            for pad in 0..4 {
                let prompt = format!("{}{}", "x".repeat(pad), unit.repeat(400));
                let cut = truncate_task_prompt(&prompt);
                assert!(cut.len() <= MAX_TASK_PROMPT_CHARS, "{unit:?} pad {pad}");
                assert!(!cut.is_empty());
                assert!(prompt.starts_with(cut));
            }
        }
    }
}
