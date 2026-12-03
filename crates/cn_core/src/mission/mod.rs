//! A durable, goal-driven mission harness.
//!
//! `run_headless` runs ONE agent turn. A mission is a whole piece of work: an
//! objective broken into **goals**, worked through one at a time, each verified
//! before the next starts, until the objective itself is met. Keeping that in
//! `cn_core` means every host runs the same harness instead of reimplementing
//! planner/worker/reporter.
//!
//! What "done" means here is the objective, not a number of steps:
//!
//! - **Plan**: the objective becomes ordered goals, each with what achieving it
//!   looks like and, where possible, an objective check.
//! - **Work a goal**: execute it (splitting it when it needs a sub-plan), then
//!   verify it. A later goal is told what the earlier ones settled.
//! - **Recover**: a task that fails, reports itself blocked, or is rejected is
//!   not simply run again. A diagnosis step finds the cause and picks what to
//!   change: another approach, a fix that has to happen first, a split, or a
//!   clear statement of what is in the way.
//! - **Review**: when the goals are settled, the harness asks whether the
//!   objective is met. What is missing becomes new goals.
//! - **Report**: written from the recorded results, always.
//!
//! Things that are nobody's failure do not fail the mission. A stop request,
//! the time budget, the runaway backstop and an unavailable model service all
//! **pause** it; the next [`run_mission`] continues from the saved state.
//!
//! State lives at `<workdir>/<project dir>/mission.json`, written atomically
//! after every transition. A host resumes by calling [`run_mission`] again with
//! the same [`MissionSpec::id`]. A finished (`Done`) or failed (`Failed`)
//! mission is returned as-is; [`MissionStore::reopen`] gives a failed one
//! another go, [`MissionStore::clear`] starts over.
//!
//! The agent is a trait ([`MissionAgent`]) so tests drive the whole state
//! machine with a script, and so a host can plug a different model client, a
//! remote engine, or a replay. [`HeadlessAgent`] is the `run_headless`-backed
//! implementation.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::chat::types::ChatSurface;
use crate::engine::{run_headless, HeadlessConfig, HeadlessEvent};
use crate::tasklist::TaskListStore;
use crate::tools::ToolMode;

mod checks;
mod prompts;
pub use prompts::status_digest;
use prompts::{
    decompose_prompt, diagnose_prompt, execute_prompt, direct_prompt, parse_answer, parse_route, parse_checks, talk_prompt, Route, parse_diagnosis, parse_plan,
    adapt_prompt, parse_plan_change, parse_review, parse_verdict, plan_prompt, report_prompt, review_prompt, truncate_chars,
    verify_prompt, Diagnosis, PlanChange, PlanTaskWire, RecoveryAction,
};

const STATE_VERSION: u32 = 3;
/// Older state this build still reads (new fields take their defaults).
const OLDEST_STATE_VERSION: u32 = 2;
const STATE_FILE: &str = "mission.json";
const REPORT_FILE: &str = "report.md";
/// A single plan never creates more than this many tasks, whatever the cap says.
pub(super) const MAX_PLAN_TASKS: usize = 12;

// ---------------------------------------------------------------------------
// Mission profile
// ---------------------------------------------------------------------------

/// The pack seam: role/rules plus per-phase guidance. The core knows no
/// security; `cn_security` is one implementation of this trait.
pub trait MissionProfile: Send + Sync {
    /// Stable id; must equal `MissionSpec::pack` and the persisted state's pack.
    fn pack(&self) -> String;

    /// Role and non-negotiable rules, prepended to every phase prompt.
    fn preamble(&self, _spec: &MissionSpec) -> String {
        String::new()
    }
    fn plan_guidance(&self, _spec: &MissionSpec) -> String {
        String::new()
    }
    fn decompose_guidance(&self, _spec: &MissionSpec, _task: &MissionTask) -> String {
        String::new()
    }
    fn execute_guidance(&self, _spec: &MissionSpec, _task: &MissionTask) -> String {
        String::new()
    }
    fn adapt_guidance(&self, _spec: &MissionSpec) -> String {
        String::new()
    }
    fn verify_guidance(&self, _spec: &MissionSpec, _task: &MissionTask) -> String {
        String::new()
    }
    fn report_guidance(&self, _spec: &MissionSpec, _state: &MissionState) -> String {
        String::new()
    }

    /// Capability tags this pack may use. `None` = the full toolset (the
    /// desktop/CLI default); `Some(empty)` = generic, untagged tools only.
    fn tool_tags(&self) -> Option<Vec<String>> {
        None
    }

    /// Pack-provided tools (e.g. the findings log). The core owns no security
    /// tools; a pack supplies its own and the engine appends them.
    fn extra_tools(&self) -> Vec<Arc<dyn crate::tools::Tool>> {
        Vec::new()
    }

    /// The folder (in the workdir) this pack's agent must write its files to.
    fn output_dir(&self, _spec: &MissionSpec) -> Option<String> {
        None
    }

    /// Pack/host policy checked before every tool call (scope, authorization).
    fn tool_guard(&self, _spec: &MissionSpec) -> Option<Arc<dyn crate::tools::ToolGuard>> {
        None
    }
}

/// The harness's own pack: proves the loop without a product layer.
pub struct GeneralistProfile;

impl MissionProfile for GeneralistProfile {
    fn pack(&self) -> String {
        "generalist".into()
    }

    fn preamble(&self, _spec: &MissionSpec) -> String {
        "You are an autonomous agent. Solve the task in the workdir, verify the result, \
         and report honestly. Never claim a check passed unless it actually did."
            .into()
    }

    fn tool_tags(&self) -> Option<Vec<String>> {
        // Generic capabilities, but no product-specific (`security`) tools.
        Some(vec![
            "binary".into(),
            "mobile".into(),
            "browser".into(),
            "recon".into(),
        ])
    }
}

/// One objective check the verifier runs before asking a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Check {
    FileExists {
        path: String,
    },
    FileContains {
        path: String,
        needle: String,
    },
    /// A command in the workdir. Disabled unless `allow_command_checks`.
    Command {
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        expect_exit: Option<i32>,
        #[serde(default)]
        expect_stdout: Option<String>,
    },
}

// ---------------------------------------------------------------------------
// Spec and limits
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct MissionLimits {
    /// Total tasks including decomposed children and tasks added by recovery.
    pub max_tasks: usize,
    /// Subtasks of one goal executed concurrently. Goals themselves run in order.
    pub max_parallel: usize,
    /// How many times one task may be executed, across retries and repairs.
    pub max_attempts: u32,
    /// Decomposition depth; `0` disables decomposition.
    pub max_depth: u8,
    /// Runaway backstop: agent calls in ONE run. Reaching it pauses the mission
    /// (resumable); it is not how progress is judged.
    pub max_steps: usize,
    /// A rejected/unverified task fails the mission instead of only the report.
    pub require_verified: bool,
    /// How many times a REJECTED task may be reworked.
    pub max_verify_repairs: u32,
    /// Run `Check::Command` (host opt-in; a command is arbitrary code).
    pub allow_command_checks: bool,
    /// Ask a diagnosis step why a task failed before trying again. Off, a
    /// failure is retried with the error text only.
    pub diagnose_failures: bool,
    /// How many times the settled goals are checked against the objective, and
    /// missing work added as new goals. `0` skips the review.
    pub max_review_rounds: u32,
    /// How many times the remaining plan is reconsidered after a goal, from
    /// what that goal found. `0` keeps the plan as made.
    pub max_adapt_rounds: u32,
    /// How often a call is repeated when the model service is briefly
    /// unavailable, before the mission pauses.
    pub max_transient_retries: u32,
    /// Wait before the first such repeat; doubled each time.
    pub transient_backoff: std::time::Duration,
}

impl Default for MissionLimits {
    fn default() -> Self {
        Self {
            max_tasks: 30,
            max_parallel: 2,
            max_attempts: 3,
            max_depth: 1,
            max_steps: 400,
            require_verified: false,
            max_verify_repairs: 2,
            allow_command_checks: false,
            diagnose_failures: true,
            max_review_rounds: 2,
            max_adapt_rounds: 12,
            max_transient_retries: 3,
            transient_backoff: std::time::Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MissionSpec {
    pub id: String,
    /// Pack id; the profile passed to `run_mission` must match it.
    pub pack: String,
    pub objective: String,
    /// Files, URLs, questions or constraints handed to the agent.
    pub inputs: Vec<String>,
    pub workdir: PathBuf,
    pub limits: MissionLimits,
    /// Wall-clock budget for ONE run. Reaching it pauses the mission.
    pub time_budget: Option<std::time::Duration>,
    /// Set by the host to stop the run; the mission pauses and can resume.
    pub cancel: Option<Arc<AtomicBool>>,
    /// Stop after planning until the host approves the plan
    /// ([`MissionStore::approve_plan`]). This is a host's "plan" mode.
    pub plan_approval: bool,
    /// Notes the user sends while the mission runs ([`MissionNotes`]).
    pub notes: Option<Arc<MissionNotes>>,
    /// What the person typed, alone (`objective` may hold more). A short one is
    /// first asked about: conversation, or work? Only work is planned.
    pub message: Option<String>,
}

/// Notes the user sends while a mission runs: corrections and additions for
/// the whole job ("skip /admin", "the API key is in .env", "slower please").
///
/// Every step that starts afterwards sees them all in its prompt, steps
/// already running get each one once as a note (never as a stop or a
/// question), and they are kept in `mission.json`, so a resumed mission still
/// has them. A question about the run doesn't belong here: the host answers it
/// from [`status_digest`] without touching the run.
#[derive(Debug, Default)]
pub struct MissionNotes {
    all: std::sync::Mutex<Vec<String>>,
}

/// At most this many notes, each at most this long.
const MAX_NOTES: usize = 50;
const MAX_NOTE_CHARS: usize = 2000;

impl MissionNotes {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.all.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Add a note. `Err` when it is empty or the mission has too many.
    pub fn push(&self, text: &str) -> Result<usize, String> {
        let text: String = text.trim().chars().take(MAX_NOTE_CHARS).collect();
        if text.is_empty() {
            return Err("the note is empty".into());
        }
        let mut all = self.lock();
        if all.len() >= MAX_NOTES {
            return Err(format!("this run already has {MAX_NOTES} notes"));
        }
        all.push(text);
        Ok(all.len())
    }

    pub fn all(&self) -> Vec<String> {
        self.lock().clone()
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The notes after the first `n`.
    pub fn since(&self, n: usize) -> Vec<String> {
        self.lock().iter().skip(n).cloned().collect()
    }

    /// Put a resumed mission's saved notes first (once).
    fn adopt(&self, saved: &[String]) {
        let mut all = self.lock();
        if saved.is_empty() || all.starts_with(saved) {
            return;
        }
        let mut merged = saved.to_vec();
        merged.extend(all.drain(..).filter(|n| !saved.contains(n)));
        *all = merged;
    }
}

impl MissionSpec {
    pub fn new(objective: impl Into<String>, workdir: impl Into<PathBuf>) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            pack: "generalist".into(),
            objective: objective.into(),
            inputs: Vec::new(),
            workdir: workdir.into(),
            limits: MissionLimits::default(),
            time_budget: None,
            cancel: None,
            plan_approval: false,
            notes: None,
            message: None,
        }
    }

    /// What the person typed, alone ([`MissionSpec::message`]).
    pub fn with_message(mut self, message: Option<String>) -> Self {
        self.message = message.map(|m| m.trim().to_string()).filter(|m| !m.is_empty());
        self
    }

    /// Take the user's notes while it runs ([`MissionNotes`]).
    pub fn with_notes(mut self, notes: Arc<MissionNotes>) -> Self {
        self.notes = Some(notes);
        self
    }

    /// A flag the host sets to stop the run. The mission pauses where it is.
    pub fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Pause after planning until the plan is approved.
    pub fn with_plan_approval(mut self, on: bool) -> Self {
        self.plan_approval = on;
        self
    }

    /// Resume an existing mission. Without this the constructor makes a new id,
    /// which [`run_mission`] refuses against an existing workdir.
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = id.into();
        self
    }

    pub fn with_pack(mut self, pack: impl Into<String>) -> Self {
        self.pack = pack.into();
        self
    }

    pub fn with_inputs<I, S>(mut self, inputs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.inputs = inputs.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_limits(mut self, limits: MissionLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn with_time_budget(mut self, budget: std::time::Duration) -> Self {
        self.time_budget = Some(budget);
        self
    }

    fn validate(&self) -> Result<(), String> {
        if self.objective.trim().is_empty() {
            return Err("mission objective is empty".into());
        }
        if self.workdir.as_os_str().is_empty() {
            return Err("mission workdir is empty".into());
        }
        if self.limits.max_tasks == 0 {
            return Err("max_tasks must be at least 1".into());
        }
        if self.limits.max_parallel == 0 {
            return Err("max_parallel must be at least 1".into());
        }
        if self.limits.max_attempts == 0 {
            return Err("max_attempts must be at least 1".into());
        }
        if self.limits.max_steps == 0 {
            return Err("max_steps must be at least 1".into());
        }
        if self.limits.max_depth > 4 {
            return Err("max_depth must be 0..=4".into());
        }
        if self.limits.max_verify_repairs > 10 {
            return Err("max_verify_repairs must be 0..=10".into());
        }
        if self.pack.trim().is_empty() {
            return Err("mission pack id is empty".into());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Plan,
    Execute,
    Verify,
    /// Checking the settled goals against the objective.
    Review,
    Report,
    /// Stopped where it can continue from: see [`MissionState::stop`].
    Paused,
    Done,
    Failed,
}

/// Why a mission is paused. None of these is the work failing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// The host asked it to stop.
    Cancelled,
    /// This run's wall-clock budget is used up.
    TimeBudget,
    /// This run reached its agent-call backstop.
    StepBudget,
    /// The model service is unavailable, or needs the user (sign-in, quota).
    Unavailable,
    /// The plan is ready and waits for approval.
    AwaitingApproval,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stop {
    pub reason: StopReason,
    pub detail: String,
}

/// One execution of a task that did not hold, and what was decided about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempt {
    /// Which execution this was (1-based).
    pub n: u32,
    /// `true`: the work was done but rejected by a check. `false`: it failed.
    pub rejected: bool,
    pub detail: String,
    /// The diagnosed cause, when a diagnosis ran.
    #[serde(default)]
    pub cause: Option<String>,
    /// What the harness did next (`retry`, `prerequisite`, `split`, `give_up`).
    #[serde(default)]
    pub action: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Pending,
    Running,
    Decomposed,
    Done,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    Unverified,
    Verified,
    Rejected(String),
}

impl Default for Verification {
    fn default() -> Self {
        Self::Unverified
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissionTask {
    pub id: String,
    /// Parent task id when this was produced by decomposition.
    pub parent: Option<String>,
    pub depth: u8,
    pub title: String,
    pub prompt: String,
    /// What achieving this looks like: the observable result, in the plan's words.
    #[serde(default)]
    pub outcome: String,
    /// The plan's phase label, free-form.
    pub phase: String,
    /// Tasks that must finish before this one runs (set by a recovery that
    /// has to clear a blocker first).
    #[serde(default)]
    pub after: Vec<String>,
    /// Every execution that failed or was rejected, with its diagnosis.
    #[serde(default)]
    pub history: Vec<Attempt>,
    /// Recoveries applied to this task so far.
    #[serde(default)]
    pub recoveries: u32,
    /// Verification was tried for the current result (it may still be
    /// unverified, when the verifier itself could not run).
    #[serde(default)]
    pub verify_attempted: bool,
    /// Plan hint: decompose this task before executing it.
    #[serde(default)]
    pub decompose: bool,
    /// Objective checks; when present the verifier does not ask a model.
    #[serde(default)]
    pub checks: Vec<Check>,
    /// Verification repairs already used for this task.
    #[serde(default)]
    pub repairs: u32,
    /// What the next attempt must do differently (the diagnosis, or failing
    /// that the previous failure).
    #[serde(default)]
    pub repair_note: Option<String>,
    /// What the checks observed (or the model verifier's evidence).
    #[serde(default)]
    pub verification_detail: Option<String>,
    pub status: TaskStatus,
    /// Model calls actually made for this task.
    pub attempts: u32,
    pub result: Option<String>,
    pub error: Option<String>,
    pub verification: Verification,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
}

impl MissionTask {
    fn status_str(&self) -> &'static str {
        match self.status {
            TaskStatus::Pending => "pending",
            TaskStatus::Running => "running",
            TaskStatus::Decomposed => "decomposed",
            TaskStatus::Done => "done",
            TaskStatus::Failed => "failed",
        }
    }

    fn new(
        id: String,
        parent: Option<String>,
        depth: u8,
        title: String,
        prompt: String,
        phase: String,
    ) -> Self {
        Self {
            id,
            parent,
            depth,
            title,
            prompt,
            outcome: String::new(),
            phase,
            after: Vec::new(),
            history: Vec::new(),
            recoveries: 0,
            verify_attempted: false,
            decompose: false,
            checks: Vec::new(),
            repairs: 0,
            repair_note: None,
            verification_detail: None,
            status: TaskStatus::Pending,
            attempts: 0,
            result: None,
            error: None,
            verification: Verification::Unverified,
            started_at: None,
            finished_at: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DroppedGoal {
    pub id: String,
    pub title: String,
    pub why: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissionState {
    pub version: u32,
    pub id: String,
    /// Pack that produced this mission; a resume must use the same profile.
    pub pack: String,
    pub objective: String,
    pub inputs: Vec<String>,
    pub phase: Phase,
    pub tasks: Vec<MissionTask>,
    pub report_path: Option<PathBuf>,
    /// The report covers the work done before time ran out; a resumed run
    /// writes the final one.
    #[serde(default)]
    pub report_partial: bool,
    pub error: Option<String>,
    /// Why the mission is paused, when it is.
    #[serde(default)]
    pub stop: Option<Stop>,
    /// The host approved the plan (see [`MissionSpec::plan_approval`]).
    #[serde(default)]
    pub plan_approved: bool,
    /// Objective reviews done so far.
    #[serde(default)]
    pub review_rounds: u32,
    #[serde(default)]
    pub adapt_rounds: u32,
    /// Goals taken off the plan, and why: the report says so.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped: Vec<DroppedGoal>,
    /// Agent calls spent so far, across resumes (a measure, not a limit).
    pub steps: usize,
    /// The user's notes sent while it ran ([`MissionNotes`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// The planner answered the objective directly: it needed no work, so
    /// there is no plan and no report, only this reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl MissionState {
    fn new(spec: &MissionSpec) -> Self {
        let now = Utc::now();
        Self {
            version: STATE_VERSION,
            id: spec.id.clone(),
            pack: spec.pack.clone(),
            objective: spec.objective.clone(),
            inputs: spec.inputs.clone(),
            phase: Phase::Plan,
            tasks: Vec::new(),
            report_path: None,
            report_partial: false,
            error: None,
            stop: None,
            plan_approved: false,
            review_rounds: 0,
            adapt_rounds: 0,
            dropped: Vec::new(),
            steps: 0,
            notes: Vec::new(),
            answer: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn touch(&mut self) {
        self.updated_at = Utc::now();
    }

    fn failed_task_count(&self) -> usize {
        // Count leaves only: a decomposed parent is failed because a child is.
        self.tasks
            .iter()
            .filter(|t| {
                t.status == TaskStatus::Failed
                    && !self.tasks.iter().any(|c| c.parent.as_deref() == Some(t.id.as_str()))
            })
            .count()
    }

    fn unverified_leaf_count(&self) -> usize {
        self.tasks
            .iter()
            .filter(|t| {
                t.status == TaskStatus::Done
                    && !self.tasks.iter().any(|c| c.parent.as_deref() == Some(t.id.as_str()))
            })
            .filter(|t| !matches!(t.verification, Verification::Verified))
            .count()
    }
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// Atomic JSON persistence: one mission per workdir.
#[derive(Debug, Clone)]
pub struct MissionStore {
    workdir: PathBuf,
    state_path: PathBuf,
    report_path: PathBuf,
}

impl MissionStore {
    pub fn new(workdir: impl Into<PathBuf>) -> Self {
        let workdir = workdir.into();
        let state_path = workdir
            .join(crate::identity::identity().project_dir)
            .join(STATE_FILE);
        let report_path = workdir.join(REPORT_FILE);
        Self { workdir, state_path, report_path }
    }

    /// A store whose state and report live where the host says, not at the
    /// folder's defaults. Several missions can then work in one folder at once
    /// (two sessions of one project), each with its own state and report,
    /// where [`new`](Self::new) allows one mission per folder (pitfall #24).
    pub fn with_paths(workdir: impl Into<PathBuf>, state_path: impl Into<PathBuf>, report_path: impl Into<PathBuf>) -> Self {
        Self { workdir: workdir.into(), state_path: state_path.into(), report_path: report_path.into() }
    }

    pub fn workdir(&self) -> &Path {
        &self.workdir
    }

    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    pub fn report_path(&self) -> &Path {
        &self.report_path
    }

    pub fn load(&self) -> Result<Option<MissionState>, String> {
        match std::fs::read_to_string(&self.state_path) {
            Ok(raw) => {
                let mut state: MissionState = serde_json::from_str(&raw).map_err(|e| {
                    format!("mission state {} is corrupt: {e}", self.state_path.display())
                })?;
                // A run that died mid-task left `Running` behind. It is not
                // evidence of progress, so hand it back to the executor.
                for task in &mut state.tasks {
                    if task.status == TaskStatus::Running {
                        task.status = TaskStatus::Pending;
                    }
                }
                if !(OLDEST_STATE_VERSION..=STATE_VERSION).contains(&state.version) {
                    return Err(format!(
                        "mission state version {} is not supported (this build writes {STATE_VERSION})",
                        state.version
                    ));
                }
                state.version = STATE_VERSION;
                Ok(Some(state))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("read mission state {}: {e}", self.state_path.display())),
        }
    }

    pub fn save(&self, state: &mut MissionState) -> Result<(), String> {
        state.touch();
        let json = serde_json::to_string_pretty(state)
            .map_err(|e| format!("serialize mission state: {e}"))?;
        atomic_write(&self.state_path, &json)
    }

    pub fn write_report(&self, report: &str) -> Result<PathBuf, String> {
        atomic_write(&self.report_path, report)?;
        Ok(self.report_path.clone())
    }

    /// Move an existing report file out of the way, so writing this mission's
    /// report does not destroy a file it did not write. Returns the new name.
    pub fn set_aside_report(&self) -> Result<Option<PathBuf>, String> {
        if !self.report_path.exists() {
            return Ok(None);
        }
        let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
        let stem = self.report_path.file_stem().and_then(|s| s.to_str()).unwrap_or("report");
        let ext = self.report_path.extension().and_then(|s| s.to_str()).unwrap_or("md");
        let mut kept = self.report_path.with_file_name(format!("{stem}.{stamp}.{ext}"));
        let mut n = 1;
        while kept.exists() {
            n += 1;
            kept = self.report_path.with_file_name(format!("{stem}.{stamp}-{n}.{ext}"));
        }
        std::fs::rename(&self.report_path, &kept)
            .map_err(|e| format!("keep the existing {}: {e}", self.report_path.display()))?;
        Ok(Some(kept))
    }

    /// Approve the plan of a mission that is waiting for it
    /// ([`MissionSpec::plan_approval`]). The next `run_mission` starts the work.
    pub fn approve_plan(&self) -> Result<(), String> {
        let mut state = self.load()?.ok_or("there is no mission in this workdir")?;
        state.plan_approved = true;
        self.save(&mut state)
    }

    /// Give a `Failed` mission another go: every task that could not be
    /// completed becomes pending again with a fresh budget (its history is
    /// kept, so the next attempt knows what was tried). Returns how many.
    /// Nothing that was achieved is redone.
    pub fn reopen(&self) -> Result<usize, String> {
        let mut state = self.load()?.ok_or("there is no mission in this workdir")?;
        if state.phase != Phase::Failed {
            return Ok(0);
        }
        let mut reopened = 0;
        for i in 0..state.tasks.len() {
            let leaf = !state.tasks.iter().any(|c| c.parent.as_deref() == Some(state.tasks[i].id.as_str()));
            let task = &mut state.tasks[i];
            let rejected = matches!(task.verification, Verification::Rejected(_));
            if !leaf || !(task.status == TaskStatus::Failed || (task.status == TaskStatus::Done && rejected)) {
                continue;
            }
            let why = match &task.verification {
                Verification::Rejected(reason) => reason.clone(),
                _ => task.error.clone().unwrap_or_default(),
            };
            task.status = TaskStatus::Pending;
            task.verification = Verification::Unverified;
            task.verify_attempted = false;
            task.attempts = 0;
            task.repairs = 0;
            task.repair_note = Some(why).filter(|w| !w.trim().is_empty());
            task.finished_at = None;
            reopened += 1;
        }
        state.phase = Phase::Execute;
        state.error = None;
        state.stop = None;
        state.review_rounds = 0;
        // The old report describes the failed run; the next one replaces it.
        state.report_path = None;
        self.save(&mut state)?;
        Ok(reopened)
    }

    pub fn clear(&self) -> Result<(), String> {
        match std::fs::remove_file(&self.state_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("remove mission state {}: {e}", self.state_path.display())),
        }
    }
}

fn atomic_write(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("write {}: {e}", path.display())
        })
}

// ---------------------------------------------------------------------------
// Agent
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StepKind {
    Plan,
    /// A request handled in the conversation, with every tool.
    Talk,
    Decompose,
    Execute,
    Verify,
    /// Work out WHY a task failed or was rejected, and what to change.
    Diagnose,
    /// Judge whether the objective itself is met, and name what is missing.
    Review,
    /// Change the remaining plan to fit what a goal found. Decides only: no tools.
    Adapt,
    Report,
}

impl StepKind {
    fn label(self) -> &'static str {
        match self {
            StepKind::Plan => "plan",
            StepKind::Talk => "talk",
            StepKind::Decompose => "decompose",
            StepKind::Execute => "execute",
            StepKind::Verify => "verify",
            StepKind::Diagnose => "diagnose",
            StepKind::Review => "review",
            StepKind::Adapt => "adapt",
            StepKind::Report => "report",
        }
    }

    fn article(self) -> &'static str {
        if self.label().starts_with(['a', 'e', 'i', 'o', 'u']) { "an" } else { "a" }
    }
}

/// What a pack allows for one step, plus what the harness knows about it.
#[derive(Clone, Default)]
pub struct StepPolicy {
    pub tool_tags: Option<Vec<String>>,
    pub extra_tools: Vec<Arc<dyn crate::tools::Tool>>,
    pub tool_guard: Option<Arc<dyn crate::tools::ToolGuard>>,
    /// Time left in the mission's budget, so a step can size its work to it.
    pub time_left: Option<std::time::Duration>,
    /// The mission's stop request. Set on the step's engine config, so a stop
    /// ends the step in progress, not only the next one.
    pub cancel: Option<Arc<AtomicBool>>,
    /// The user's notes: a step gets the ones sent after it started, as they come.
    pub notes: Option<Arc<MissionNotes>>,
}

/// The model-facing side of a mission. Tests implement this with a script.
///
/// `Err` means the step itself could not be completed. The harness sorts the
/// error: a service that is briefly unavailable is retried, one that needs the
/// user (sign-in, quota) pauses the mission, anything else is treated as the
/// task failing and goes to diagnosis.
#[async_trait]
pub trait MissionAgent: Send + Sync {
    async fn step(&self, kind: StepKind, prompt: &str, workdir: &Path) -> Result<String, String>;

    /// Same as `step`, with the pack's policy. Default ignores it, so a test
    /// agent only implements `step`.
    async fn step_with(
        &self,
        kind: StepKind,
        prompt: &str,
        workdir: &Path,
        _policy: &StepPolicy,
    ) -> Result<String, String> {
        self.step(kind, prompt, workdir).await
    }
}

/// Receives every engine event of every step, so a host can show a mission
/// live (tool calls, progress, output) instead of only its phase changes.
pub type StepEventSink = Arc<dyn for<'a> Fn(StepKind, &HeadlessEvent<'a>) + Send + Sync>;

/// A step's steer handler: each note sent after the step started, once, as a
/// note (never a stop or a question; see `SteerMessage::note`).
pub fn note_steer(notes: Arc<MissionNotes>) -> crate::engine::SteerHandler {
    let seen = AtomicUsize::new(notes.len());
    Arc::new(move || {
        let from = seen.load(Ordering::Relaxed);
        let new = notes.since(from);
        if new.is_empty() {
            return None;
        }
        seen.store(from + new.len(), Ordering::Relaxed);
        Some(crate::engine::SteerMessage {
            text: format!(
                "A note from the user for this whole job (it applies to what you are doing now and after): {}",
                new.join(" / ")
            ),
            images: Vec::new(),
            note: true,
        })
    })
}

/// The real agent: one `run_headless` call per step.
pub struct HeadlessAgent {
    base: HeadlessConfig,
    events: Option<StepEventSink>,
}

impl HeadlessAgent {
    pub fn new(base: HeadlessConfig) -> Self {
        Self { base, events: None }
    }

    /// Forward each step's engine events to the host.
    pub fn with_events(mut self, sink: StepEventSink) -> Self {
        self.events = Some(sink);
        self
    }
}

impl HeadlessAgent {
    async fn run(&self, kind: StepKind, prompt: &str, workdir: &Path, policy: &StepPolicy) -> Result<String, String> {
        let mut cfg = self.base.clone();
        cfg.workdir = Some(workdir.to_path_buf());
        // Parallel leaf tasks must not race on the process CWD.
        cfg.set_process_cwd = false;
        cfg.task_store = Some(Arc::new(TaskListStore::new()));
        cfg.seed_messages = None;
        if let Some(tags) = &policy.tool_tags {
            cfg.tool_tags = Some(tags.iter().cloned().collect());
        }
        cfg.extra_tools.extend(policy.extra_tools.iter().cloned());
        // The pack's policy when it has one; otherwise the host's stays. A pack
        // with no guard must not erase the one the host configured.
        if policy.tool_guard.is_some() {
            cfg.tool_guard = policy.tool_guard.clone();
        }
        if policy.time_left.is_some() {
            cfg.time_budget = policy.time_left;
        }
        if policy.cancel.is_some() {
            cfg.cancel = policy.cancel.clone();
        }
        // Notes sent after this step started reach it as they come, as notes.
        if let Some(notes) = &policy.notes {
            cfg.steer = Some(note_steer(notes.clone()));
        }
        match kind {
            StepKind::Plan | StepKind::Decompose | StepKind::Adapt => {
                cfg.surface = ChatSurface::Chat;
                cfg.mode = ToolMode::ChatOnly;
                cfg.allow_spawn = false;
                // Pack tools belong to execution, not planning.
                cfg.extra_tools.clear();
            }
            StepKind::Execute | StepKind::Talk => {}
            // These look at what is there; they may read and run checks, but
            // they do not fan out.
            StepKind::Verify | StepKind::Diagnose | StepKind::Review | StepKind::Report => {
                cfg.mode = ToolMode::FullAgent;
                cfg.allow_spawn = false;
            }
        }
        let sink = self.events.clone();
        let outcome = run_headless(&cfg, prompt, |event| {
            if let Some(sink) = &sink {
                sink(kind, &event);
            }
        })
        .await;
        match outcome.error {
            Some(e) => Err(e),
            None => Ok(outcome.final_reply),
        }
    }
}

#[async_trait]
impl MissionAgent for HeadlessAgent {
    async fn step(&self, kind: StepKind, prompt: &str, workdir: &Path) -> Result<String, String> {
        self.run(kind, prompt, workdir, &StepPolicy::default()).await
    }

    async fn step_with(
        &self,
        kind: StepKind,
        prompt: &str,
        workdir: &Path,
        policy: &StepPolicy,
    ) -> Result<String, String> {
        self.run(kind, prompt, workdir, policy).await
    }
}

// ---------------------------------------------------------------------------
// Events and outcome
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum MissionEvent {
    Phase(Phase),
    /// The harness moved on to this goal (a top-level task), `index` of `total`.
    /// `phase`: the goal's stage label from the plan ("recon", "test"…), may be empty.
    Goal { id: String, title: String, index: usize, total: usize, phase: String },
    TaskStarted { id: String, title: String, depth: u8 },
    TaskFinished { id: String, ok: bool },
    /// A task failed or was rejected; this is why, and what happens next.
    Diagnosis { id: String, cause: String, action: String },
    /// The mission stopped in a state it can continue from.
    Paused { reason: StopReason, detail: String },
    Notice(String),
}

#[derive(Debug, Clone)]
pub struct MissionOutcome {
    pub state: MissionState,
    pub report_path: Option<PathBuf>,
    /// Set when the mission ended `Failed`. A paused mission is not an error.
    pub error: Option<String>,
    /// Set when the mission is `Paused`: why, and that it can be resumed.
    pub stop: Option<Stop>,
}

impl MissionOutcome {
    fn of(state: MissionState) -> Self {
        Self {
            report_path: state.report_path.clone(),
            error: if state.phase == Phase::Failed { state.error.clone() } else { None },
            stop: state.stop.clone(),
            state,
        }
    }
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

/// Why the run loop stopped before the mission finished.
enum Halt {
    /// Stop here and keep everything: the next `run_mission` continues.
    Pause(StopReason, String),
    /// The mission cannot go on (its own state could not be saved, …).
    Fatal(String),
}

impl From<String> for Halt {
    fn from(error: String) -> Self {
        Halt::Fatal(error)
    }
}

/// How one agent call ended, when it did not return a reply.
enum CallError {
    Halt(Halt),
    /// The step failed in a way that is about the TASK, not the service.
    Step(String),
}

impl From<Halt> for CallError {
    fn from(halt: Halt) -> Self {
        CallError::Halt(halt)
    }
}

/// What set off a recovery.
enum Trigger {
    /// The attempt did not complete (an error, or the worker said it is blocked).
    Failed(String),
    /// The work was checked and found wanting.
    Rejected(String),
}

/// One run of the harness over a mission: everything that does not change.
struct Run<'a> {
    spec: &'a MissionSpec,
    profile: &'a dyn MissionProfile,
    policy: StepPolicy,
    agent: &'a dyn MissionAgent,
    store: &'a MissionStore,
    started: std::time::Instant,
    /// Agent calls made by THIS run. The backstop is per run, so a mission
    /// paused on it can be resumed.
    steps: AtomicUsize,
    /// `MissionState::steps` when this run began.
    steps_before: usize,
}

impl Run<'_> {
    /// Save, with the notes the user sent so far.
    fn save(&self, state: &mut MissionState) -> Result<(), String> {
        if let Some(notes) = &self.spec.notes {
            state.notes = notes.all();
        }
        self.store.save(state)
    }

    fn cancelled(&self) -> bool {
        self.spec.cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed))
    }

    fn check_stop(&self) -> Result<(), Halt> {
        if self.cancelled() {
            return Err(Halt::Pause(StopReason::Cancelled, "stopped on request".into()));
        }
        self.time_left().map(|_| ())
    }

    fn time_left(&self) -> Result<Option<std::time::Duration>, Halt> {
        self.time_left_for(false)
    }

    /// Time left for a step. The work stops a reserve early, so the report
    /// that closes the run always has time to be written.
    fn time_left_for(&self, report: bool) -> Result<Option<std::time::Duration>, Halt> {
        match self.spec.time_budget {
            None => Ok(None),
            Some(full) => match (if report { full } else { full.saturating_sub(report_reserve(full)) })
                .checked_sub(self.started.elapsed())
            {
                Some(left) if !left.is_zero() => Ok(Some(left)),
                _ => Err(Halt::Pause(
                    StopReason::TimeBudget,
                    format!("the time budget for this run ({full:?}) is used up"),
                )),
            },
        }
    }

    fn sync_steps(&self, state: &mut MissionState) {
        state.steps = self.steps_before + self.steps.load(Ordering::SeqCst);
    }

    /// One agent call, with everything that is not the task's fault handled
    /// here: a stop request, the time budget, the runaway backstop, and a model
    /// service that is briefly unavailable (retried, then the mission pauses).
    async fn call(&self, kind: StepKind, prompt: &str) -> Result<String, CallError> {
        let limits = &self.spec.limits;
        let mut waited = 0u32;
        loop {
            if self.cancelled() {
                return Err(Halt::Pause(StopReason::Cancelled, "stopped on request".into()).into());
            }
            let left = self.time_left_for(kind == StepKind::Report)?;
            if self.steps.fetch_add(1, Ordering::SeqCst) >= limits.max_steps {
                self.steps.fetch_sub(1, Ordering::SeqCst);
                return Err(Halt::Pause(
                    StopReason::StepBudget,
                    format!(
                        "this run made {} agent calls, its safety limit; resume to continue",
                        limits.max_steps
                    ),
                )
                .into());
            }
            let mut policy = self.policy.clone();
            policy.time_left = left;
            let step = self.agent.step_with(kind, prompt, &self.spec.workdir, &policy);
            let result = match left {
                Some(left) => match tokio::time::timeout(left, step).await {
                    Ok(result) => result,
                    Err(_) => {
                        return Err(Halt::Pause(
                            StopReason::TimeBudget,
                            format!("the time budget ran out during {} {} step", kind.article(), kind.label()),
                        )
                        .into())
                    }
                },
                None => step.await,
            };
            let error = match result {
                Ok(reply) => return Ok(reply),
                Err(error) => error,
            };
            if self.cancelled() {
                return Err(Halt::Pause(StopReason::Cancelled, "stopped on request".into()).into());
            }
            match classify_error(&error) {
                ErrorKind::NeedsUser => {
                    return Err(Halt::Pause(StopReason::Unavailable, error).into());
                }
                ErrorKind::Transient if waited < limits.max_transient_retries => {
                    let wait = limits.transient_backoff.saturating_mul(1 << waited.min(6));
                    waited += 1;
                    if !wait.is_zero() {
                        tokio::time::sleep(wait).await;
                    }
                }
                ErrorKind::Transient => {
                    return Err(Halt::Pause(
                        StopReason::Unavailable,
                        format!("the model service kept failing ({error})"),
                    )
                    .into());
                }
                ErrorKind::Task => return Err(CallError::Step(error)),
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ErrorKind {
    /// The service hiccuped: wait and call again. Not the task's fault.
    Transient,
    /// Nothing will work until a person acts (sign in, add quota).
    NeedsUser,
    /// The step itself failed: a matter for diagnosis.
    Task,
}

fn classify_error(error: &str) -> ErrorKind {
    let e = error.to_lowercase();
    const NEEDS_USER: &[&str] = &[
        "auth_expired", "unauthorized", "invalid api key", "api key", "401", "403",
        "forbidden", "quota", "exhausted", "payment", "billing", "insufficient",
        "sign in", "signed out",
    ];
    const TRANSIENT: &[&str] = &[
        "429", "rate limit", "rate-limit", "too many requests", "overloaded",
        "timed out", "timeout", "connection", "network", "temporarily unavailable",
        "service unavailable", "bad gateway", "gateway timeout", "502", "503", "504",
        "internal server error", "reset by peer", "broken pipe", "dns", "stream ended",
    ];
    if NEEDS_USER.iter().any(|k| e.contains(k)) {
        ErrorKind::NeedsUser
    } else if TRANSIENT.iter().any(|k| e.contains(k)) {
        ErrorKind::Transient
    } else {
        ErrorKind::Task
    }
}

pub async fn run_mission(
    spec: MissionSpec,
    profile: &dyn MissionProfile,
    agent: &dyn MissionAgent,
    store: &MissionStore,
    on_event: &mut (dyn FnMut(MissionEvent) + Send),
) -> MissionOutcome {
    // Refusals that are about the CALL, not the mission: nothing is persisted,
    // so a mistaken call cannot turn a healthy mission into a failed one.
    let refuse = |error: String| {
        let mut s = MissionState::new(&spec);
        s.phase = Phase::Failed;
        s.error = Some(error);
        MissionOutcome::of(s)
    };
    if store.workdir() != spec.workdir {
        return refuse(format!(
            "mission store workdir {} does not match spec workdir {}",
            store.workdir().display(),
            spec.workdir.display()
        ));
    }
    if profile.pack() != spec.pack {
        return refuse(format!(
            "profile pack {:?} does not match spec pack {:?}",
            profile.pack(),
            spec.pack
        ));
    }
    if let Err(e) = spec.validate() {
        return refuse(e);
    }
    let mut state = match load_or_create(&spec, store) {
        Ok(s) => s,
        Err(e) => return refuse(e),
    };
    if let Some(notes) = &spec.notes {
        notes.adopt(&state.notes);
        state.notes = notes.all();
    }
    match state.phase {
        Phase::Done | Phase::Failed => return MissionOutcome::of(state),
        Phase::Paused => {
            let waiting_for_approval = state
                .stop
                .as_ref()
                .is_some_and(|s| s.reason == StopReason::AwaitingApproval);
            // Only an approval starts the work: resuming with the flag left
            // off must not turn "waiting for approval" into "go".
            if waiting_for_approval && !state.plan_approved {
                return MissionOutcome::of(state);
            }
            state.stop = None;
            state.phase = if state.tasks.is_empty() { Phase::Plan } else { Phase::Execute };
        }
        _ => {}
    }

    let run = Run {
        spec: &spec,
        profile,
        policy: StepPolicy {
            tool_tags: profile.tool_tags(),
            extra_tools: profile.extra_tools(),
            tool_guard: profile.tool_guard(&spec),
            time_left: None,
            cancel: spec.cancel.clone(),
            notes: spec.notes.clone(),
        },
        agent,
        store,
        started: std::time::Instant::now(),
        steps: AtomicUsize::new(0),
        steps_before: state.steps,
    };
    let result = drive(&run, &mut state, on_event).await;
    run.sync_steps(&mut state);
    // Nothing is running any more, whatever stopped the loop.
    for task in &mut state.tasks {
        if task.status == TaskStatus::Running {
            task.status = TaskStatus::Pending;
        }
    }

    match result {
        Ok(()) => {
            let failed = state.failed_task_count();
            let unverified = state.unverified_leaf_count();
            state.stop = None;
            if failed > 0 {
                state.phase = Phase::Failed;
                state.error = Some(format!("{failed} task(s) could not be completed"));
            } else if spec.limits.require_verified && unverified > 0 {
                state.phase = Phase::Failed;
                state.error = Some(format!("{unverified} task(s) were not verified"));
            } else {
                state.phase = Phase::Done;
                state.error = None;
            }
        }
        Err(Halt::Pause(reason, detail)) => {
            // Announced, not just set: the page decides "paused" vs "complete"
            // from the last phase it was told.
            set_phase(&mut state, Phase::Paused, on_event);
            state.error = None;
            state.stop = Some(Stop { reason, detail: detail.clone() });
            on_event(MissionEvent::Paused { reason, detail });
        }
        Err(Halt::Fatal(e)) => {
            state.phase = Phase::Failed;
            state.stop = None;
            state.error = Some(e);
        }
    }
    if let Some(notes) = &spec.notes {
        state.notes = notes.all();
    }
    if let Err(e) = store.save(&mut state) {
        state.error.get_or_insert(e);
    }
    MissionOutcome::of(state)
}

fn load_or_create(spec: &MissionSpec, store: &MissionStore) -> Result<MissionState, String> {
    match store.load()? {
        Some(state) => {
            if state.id != spec.id {
                return Err(format!(
                    "workdir already holds mission {}; this spec is {}. Use another workdir or clear the store",
                    state.id, spec.id
                ));
            }
            if state.objective != spec.objective
                || state.pack != spec.pack
                || state.inputs != spec.inputs
            {
                return Err(
                    "mission state does not match this spec (pack/objective/inputs changed); \
                     clear the store to start a new mission"
                        .into(),
                );
            }
            Ok(state)
        }
        None => {
            std::fs::create_dir_all(&spec.workdir)
                .map_err(|e| format!("create workdir {}: {e}", spec.workdir.display()))?;
            let mut state = MissionState::new(spec);
            store.save(&mut state)?;
            Ok(state)
        }
    }
}

/// The work, from wherever its state says it is. Nothing here trusts
/// `state.phase` to know what is left: that is read off the tasks, so a run
/// that was paused, crashed or reopened continues correctly.
async fn work(
    run: &Run<'_>,
    state: &mut MissionState,
    on_event: &mut (dyn FnMut(MissionEvent) + Send),
) -> Result<(), Halt> {
    if state.tasks.is_empty() && state.answer.is_none() {
        plan(run, state, on_event).await?;
    }
    if state.answer.is_some() {
        return Ok(());
    }
    if run.spec.plan_approval && !state.plan_approved {
        return Err(Halt::Pause(
            StopReason::AwaitingApproval,
            format!("the plan has {} goal(s); approve it to start the work", root_count(state)),
        ));
    }
    loop {
        work_goals(run, state, on_event).await?;
        if !review(run, state, on_event).await? {
            break;
        }
    }
    set_phase(state, Phase::Report, on_event);
    report(run, state, on_event).await
}

/// The time a run keeps for its report: a sixth of the budget, at most five minutes.
fn report_reserve(budget: std::time::Duration) -> std::time::Duration {
    (budget / 6).min(std::time::Duration::from_secs(300))
}

/// The whole mission. When the work runs out of time, the reserve still
/// writes a report of what was done, and the run pauses so it can be resumed.
async fn drive(
    run: &Run<'_>,
    state: &mut MissionState,
    on_event: &mut (dyn FnMut(MissionEvent) + Send),
) -> Result<(), Halt> {
    match work(run, state, on_event).await {
        Err(Halt::Pause(StopReason::TimeBudget, detail)) if !state.tasks.is_empty() => {
            on_event(MissionEvent::Notice("time is nearly up; writing a report of the work so far".into()));
            set_phase(state, Phase::Report, on_event);
            report(run, state, on_event).await?;
            state.report_partial = true;
            run.save(state)?;
            Err(Halt::Pause(StopReason::TimeBudget, detail))
        }
        other => other,
    }
}

/// A longer message is a brief: it is planned.
const TALK_CHARS: usize = 4_000;

/// One request, done by one agent that answers in the conversation: no goals,
/// no separate verifier, no report.
async fn direct(
    run: &Run<'_>,
    state: &mut MissionState,
    message: &str,
    on_event: &mut (dyn FnMut(MissionEvent) + Send),
) -> Result<(), Halt> {
    set_phase(state, Phase::Execute, on_event);
    let reply = run.call(StepKind::Talk, &direct_prompt(run.spec, run.profile, message)).await;
    run.sync_steps(state);
    let answer = match reply {
        Ok(reply) => reply,
        Err(CallError::Halt(halt)) => {
            // A resume starts here again, not at a half-done plan.
            state.phase = Phase::Plan;
            return Err(halt);
        }
        Err(CallError::Step(e)) => format!("I couldn't finish that: {e}"),
    };
    state.answer = Some(answer.trim().to_string()).filter(|a| !a.is_empty()).or_else(|| Some("Done.".into()));
    run.save(state)?;
    Ok(())
}

async fn plan(
    run: &Run<'_>,
    state: &mut MissionState,
    on_event: &mut (dyn FnMut(MissionEvent) + Send),
) -> Result<(), Halt> {
    let spec = run.spec;
    set_phase(state, Phase::Plan, on_event);
    if let Some(message) = spec.message.as_deref().filter(|m| m.chars().count() <= TALK_CHARS) {
        match run.call(StepKind::Plan, &talk_prompt(spec, message)).await {
            Ok(reply) => {
                run.sync_steps(state);
                match parse_route(&reply) {
                    Route::Answer(answer) => {
                        state.answer = Some(answer);
                        run.save(state)?;
                        return Ok(());
                    }
                    // "Plan only" shows a plan before anything is done.
                    Route::Direct if !spec.plan_approval => return direct(run, state, message, on_event).await,
                    _ => {}
                }
            }
            Err(CallError::Halt(halt)) => {
                run.sync_steps(state);
                return Err(halt);
            }
            // Unsure: plan it, as before.
            Err(CallError::Step(_)) => run.sync_steps(state),
        }
    }
    let prompt = plan_prompt(spec, run.profile);
    let reply = match run.call(StepKind::Plan, &prompt).await {
        Ok(reply) => reply,
        Err(CallError::Halt(halt)) => {
            run.sync_steps(state);
            return Err(halt);
        }
        Err(CallError::Step(e)) => {
            on_event(MissionEvent::Notice(format!("the planner failed ({e})")));
            String::new()
        }
    };
    run.sync_steps(state);
    let mut wire = parse_plan(&reply);
    if wire.is_empty() {
        if let Some(answer) = parse_answer(&reply) {
            state.answer = Some(answer);
            run.save(state)?;
            return Ok(());
        }
    }
    if wire.is_empty() {
        on_event(MissionEvent::Notice(
            "no usable plan; treating the objective as one goal".into(),
        ));
        wire.push(PlanTaskWire {
            title: spec.objective.clone(),
            prompt: spec.objective.clone(),
            outcome: String::new(),
            phase: "work".into(),
            decompose: false,
            checks: Vec::new(),
        });
    }
    wire.truncate(spec.limits.max_tasks.min(MAX_PLAN_TASKS));
    state.tasks = wire
        .into_iter()
        .enumerate()
        .map(|(i, t)| task_from_wire(format!("t{}", i + 1), None, 0, t, &spec.limits))
        .collect();
    run.save(state)?;
    Ok(())
}

fn task_from_wire(
    id: String,
    parent: Option<String>,
    depth: u8,
    wire: PlanTaskWire,
    limits: &MissionLimits,
) -> MissionTask {
    let mut task = MissionTask::new(id, parent, depth, wire.title, wire.prompt, wire.phase);
    task.outcome = wire.outcome;
    task.decompose = wire.decompose;
    // A command check this host has not allowed can never pass. Keeping it
    // would reject sound work and send it round the repair loop for nothing.
    task.checks = parse_checks(&wire.checks)
        .into_iter()
        .filter(|c| limits.allow_command_checks || !matches!(c, Check::Command { .. }))
        .collect();
    task
}

/// Work through the goals in order, one at a time: execute a goal, verify it,
/// recover it if it failed, and only then move on to the next.
async fn work_goals(
    run: &Run<'_>,
    state: &mut MissionState,
    on_event: &mut (dyn FnMut(MissionEvent) + Send),
) -> Result<(), Halt> {
    let mut announced: Option<String> = None;
    // Every pass either finishes work or spends an attempt/repair, all bounded;
    // this cap only turns a logic error into a clean failure, not a hang.
    let limits = &run.spec.limits;
    let per_task = (limits.max_attempts + limits.max_verify_repairs + 3) as usize;
    let mut passes = limits.max_tasks.max(state.tasks.len()) * per_task + 16;
    while let Some(root) = open_root(state) {
        passes = passes
            .checked_sub(1)
            .ok_or_else(|| Halt::Fatal("the mission stopped making progress".to_string()))?;
        let root_id = state.tasks[root].id.clone();
        if announced.as_deref() != Some(root_id.as_str()) {
            let roots: Vec<&MissionTask> = state.tasks.iter().filter(|t| t.depth == 0).collect();
            on_event(MissionEvent::Goal {
                id: root_id.clone(),
                title: state.tasks[root].title.clone(),
                index: roots.iter().position(|t| t.id == root_id).unwrap_or(0) + 1,
                total: roots.len(),
                phase: state.tasks[root].phase.clone(),
            });
            announced = Some(root_id.clone());
        }
        set_phase(state, Phase::Execute, on_event);
        execute_goal(run, state, &root_id, on_event).await?;
        complete_parents(state);
        run.save(state)?;

        set_phase(state, Phase::Verify, on_event);
        verify_goal(run, state, &root_id, on_event).await?;
        complete_parents(state);
        run.save(state)?;

        let still_open = open_root(state).is_some_and(|i| state.tasks[i].id == root_id);
        if !still_open {
            adapt(run, state, &root_id, on_event).await?;
        }
    }
    Ok(())
}

/// A goal is settled: does what it found change the goals still to come?
async fn adapt(
    run: &Run<'_>,
    state: &mut MissionState,
    root_id: &str,
    on_event: &mut (dyn FnMut(MissionEvent) + Send),
) -> Result<(), Halt> {
    let limits = &run.spec.limits;
    let fix = index_of(state, root_id).is_none_or(|i| state.tasks[i].phase == "fix");
    // A plan a person approved is theirs to change.
    if fix || run.spec.plan_approval || state.adapt_rounds >= limits.max_adapt_rounds {
        return Ok(());
    }
    let room = limits.max_tasks.saturating_sub(state.tasks.len() + state.dropped.len()).min(MAX_ADDED);
    let waiting = untouched_goals(state);
    if room == 0 && waiting.is_empty() {
        return Ok(());
    }
    let may_drop = can_drop(state, waiting.len());
    let prompt = adapt_prompt(run.spec, run.profile, state, root_id, &waiting, room, may_drop);
    let reply = run.call(StepKind::Adapt, &prompt).await;
    run.sync_steps(state);
    let reply = match reply {
        Ok(reply) => Some(reply),
        Err(CallError::Halt(halt)) => return Err(halt),
        Err(CallError::Step(e)) => {
            on_event(MissionEvent::Notice(format!("the plan could not be reconsidered ({e}); carrying on with it")));
            None
        }
    };
    state.adapt_rounds += 1;
    if let Some(change) = reply.as_deref().and_then(parse_plan_change) {
        for note in apply_plan_change(state, root_id, change, room, may_drop, limits) {
            on_event(MissionEvent::Notice(note));
        }
    }
    run.save(state)?;
    Ok(())
}

/// The most goals one reconsideration may add.
const MAX_ADDED: usize = 3;

/// Top-level goals nothing has happened to yet: only these may move or go.
fn untouched_goals(state: &MissionState) -> Vec<usize> {
    (0..state.tasks.len())
        .filter(|&i| {
            let t = &state.tasks[i];
            t.parent.is_none()
                && t.status == TaskStatus::Pending
                && t.attempts == 0
                && t.after.is_empty()
                && is_leaf(state, i)
                && !state.tasks.iter().any(|o| o.after.contains(&t.id))
        })
        .collect()
}

/// What a target shows must not talk a run out of its work: at most a third of
/// the plan may go, never its last goal, and none once the person sent notes.
fn can_drop(state: &MissionState, waiting: usize) -> bool {
    waiting > 1 && state.notes.is_empty() && (state.dropped.len() + 1) * 3 <= root_count(state) + state.dropped.len()
}

/// Apply a change to the untouched goals; returns what to tell the person.
fn apply_plan_change(
    state: &mut MissionState,
    after: &str,
    change: PlanChange,
    room: usize,
    may_drop: bool,
    limits: &MissionLimits,
) -> Vec<String> {
    let mut said = Vec::new();
    let why = truncate_chars(change.why.trim(), 300);
    if may_drop {
        if let Some(drop) = change.drop.filter(|d| !d.why.trim().is_empty()) {
            if let Some(i) = untouched_goals(state).into_iter().find(|&i| state.tasks[i].id == drop.id) {
                let t = state.tasks.remove(i);
                let reason = truncate_chars(drop.why.trim(), 300);
                said.push(format!("took a goal off the plan: {} ({reason})", t.title));
                state.dropped.push(DroppedGoal { id: t.id, title: t.title, why: reason });
            }
        }
    }
    let known = |state: &MissionState, title: &str| {
        let t = title.trim().to_lowercase();
        state.tasks.iter().any(|x| x.title.trim().to_lowercase() == t) || state.dropped.iter().any(|x| x.title.trim().to_lowercase() == t)
    };
    let mut first = Vec::new();
    for wire in change.add.into_iter().take(room.min(MAX_ADDED)) {
        if known(state, &wire.title) {
            continue;
        }
        let id = format!("t{}", next_root_number(state));
        said.push(format!("added a goal: {}{}", wire.title, if why.is_empty() { String::new() } else { format!(" ({why})") }));
        state.tasks.push(task_from_wire(id.clone(), None, 0, wire, limits));
        first.push(id);
    }
    // What a goal just found is followed up next, unless the order says otherwise.
    let order: Vec<String> = if change.order.is_empty() { first } else { change.order.into_iter().chain(first).collect() };
    let before: Vec<String> = state.tasks.iter().map(|t| t.id.clone()).collect();
    let slots: Vec<usize> = untouched_goals(state);
    let mut goals: Vec<MissionTask> = slots.iter().map(|&i| state.tasks[i].clone()).collect();
    goals.sort_by_key(|t| order.iter().position(|id| *id == t.id).unwrap_or(order.len()));
    for (slot, goal) in slots.into_iter().zip(goals) {
        state.tasks[slot] = goal;
    }
    if said.is_empty() && before != state.tasks.iter().map(|t| t.id.clone()).collect::<Vec<_>>() {
        said.push(format!("changed the order of the goals after {after}{}", if why.is_empty() { String::new() } else { format!(" ({why})") }));
    }
    said
}

async fn execute_goal(
    run: &Run<'_>,
    state: &mut MissionState,
    root_id: &str,
    on_event: &mut (dyn FnMut(MissionEvent) + Send),
) -> Result<(), Halt> {
    let spec = run.spec;
    loop {
        // One decomposition at a time: planning is sequential, execution is not.
        if let Some(idx) = in_goal(state, root_id).into_iter().find(|&i| {
            let t = &state.tasks[i];
            t.status == TaskStatus::Pending
                && t.decompose
                && t.depth < spec.limits.max_depth
                && state.tasks.len() < spec.limits.max_tasks
        }) {
            if expand(run, state, idx, on_event).await? {
                continue;
            }
        }

        let pending: Vec<usize> = in_goal(state, root_id)
            .into_iter()
            .filter(|&i| state.tasks[i].status == TaskStatus::Pending && is_leaf(state, i))
            .collect();
        if pending.is_empty() {
            break;
        }
        let mut batch: Vec<usize> = pending
            .iter()
            .copied()
            .filter(|&i| deps_finished(state, i))
            .take(spec.limits.max_parallel.max(1))
            .collect();
        if batch.is_empty() {
            // Everything left here waits on something. If that something is in
            // ANOTHER goal (a fix that has to happen first), step back so the
            // goal loop runs it; this goal is picked up again afterwards.
            let waits_outside = pending.iter().any(|&i| {
                state.tasks[i].after.iter().any(|id| {
                    index_of(state, id).is_some_and(|d| {
                        root_id_of(state, d) != root_id
                            && !matches!(state.tasks[d].status, TaskStatus::Done | TaskStatus::Failed)
                    })
                })
            });
            if waits_outside {
                break;
            }
            // Tasks waiting on each other: run the first rather than stall.
            batch.push(pending[0]);
        }
        run.check_stop()?;

        let prompts: Vec<String> = batch
            .iter()
            .map(|&i| execute_prompt(spec, run.profile, &state.tasks[i], &progress_digest(state, i)))
            .collect();
        let ids: Vec<String> = batch.iter().map(|&i| state.tasks[i].id.clone()).collect();
        for &i in &batch {
            let task = &mut state.tasks[i];
            task.status = TaskStatus::Running;
            task.attempts += 1;
            task.started_at.get_or_insert_with(Utc::now);
            on_event(MissionEvent::TaskStarted {
                id: task.id.clone(),
                title: task.title.clone(),
                depth: task.depth,
            });
        }
        run.save(state)?;

        let calls = prompts.iter().map(|prompt| run.call(StepKind::Execute, prompt));
        let results = futures::future::join_all(calls).await;
        run.sync_steps(state);

        let mut halt = None;
        let mut failed: Vec<(String, String)> = Vec::new();
        for (id, result) in ids.iter().zip(results) {
            let Some(i) = index_of(state, id) else { continue };
            let task = &mut state.tasks[i];
            match result {
                Ok(reply) => match reported_blocker(&reply) {
                    // The worker itself says it could not do it. That is a
                    // failure to recover from, not a finished task.
                    Some(blocker) => {
                        task.result = Some(reply);
                        failed.push((id.clone(), blocker));
                    }
                    None => {
                        task.result = Some(reply);
                        task.status = TaskStatus::Done;
                        task.error = None;
                        task.repair_note = None;
                        task.verify_attempted = false;
                        task.finished_at = Some(Utc::now());
                        on_event(MissionEvent::TaskFinished { id: id.clone(), ok: true });
                    }
                },
                Err(CallError::Step(e)) => failed.push((id.clone(), e)),
                Err(CallError::Halt(h)) => {
                    // The attempt never really happened: hand it back untouched.
                    task.status = TaskStatus::Pending;
                    task.attempts = task.attempts.saturating_sub(1);
                    halt.get_or_insert(h);
                }
            }
        }
        run.save(state)?;
        if let Some(halt) = halt {
            return Err(halt);
        }
        for (id, why) in failed {
            recover(run, state, &id, Trigger::Failed(why), on_event).await?;
            run.save(state)?;
        }
    }
    Ok(())
}

/// Expand one task into children. Returns whether it decomposed.
async fn expand(
    run: &Run<'_>,
    state: &mut MissionState,
    idx: usize,
    on_event: &mut (dyn FnMut(MissionEvent) + Send),
) -> Result<bool, Halt> {
    let spec = run.spec;
    let parent = state.tasks[idx].clone();
    let room = spec.limits.max_tasks.saturating_sub(state.tasks.len());
    if room == 0 {
        return Ok(false);
    }
    let prompt = decompose_prompt(spec, run.profile, &parent, room.min(MAX_PLAN_TASKS));
    let reply = run.call(StepKind::Decompose, &prompt).await;
    run.sync_steps(state);
    let children = match reply {
        Ok(reply) => parse_plan(&reply),
        Err(CallError::Halt(halt)) => return Err(halt),
        Err(CallError::Step(e)) => {
            on_event(MissionEvent::Notice(format!(
                "{} could not be decomposed ({e}); running it as one task",
                parent.id
            )));
            Vec::new()
        }
    };
    if children.is_empty() {
        // Not a decomposition: clear the hint so the next pass executes it.
        state.tasks[idx].decompose = false;
        run.save(state)?;
        return Ok(false);
    }
    let take = add_children(state, idx, children, room, &spec.limits);
    on_event(MissionEvent::Notice(format!("{} split into {take} subtask(s)", parent.id)));
    run.save(state)?;
    Ok(true)
}

/// Replace the task at `idx` with children. Returns how many were added.
fn add_children(
    state: &mut MissionState,
    idx: usize,
    children: Vec<PlanTaskWire>,
    room: usize,
    limits: &MissionLimits,
) -> usize {
    let parent_id = state.tasks[idx].id.clone();
    let depth = state.tasks[idx].depth + 1;
    let take = children.len().min(room).min(MAX_PLAN_TASKS);
    // Children of an earlier split keep their ids: number on from them.
    let existing = state.tasks.iter().filter(|t| t.parent.as_deref() == Some(parent_id.as_str())).count();
    for (n, child) in children.into_iter().take(take).enumerate() {
        let id = format!("{parent_id}.{}", existing + n + 1);
        let task = task_from_wire(id, Some(parent_id.clone()), depth, child, limits);
        state.tasks.insert(idx + 1 + n, task);
    }
    let task = &mut state.tasks[idx];
    task.status = TaskStatus::Decomposed;
    task.decompose = false;
    task.result = Some(format!("split into {take} subtask(s)"));
    task.finished_at = Some(Utc::now());
    take
}

async fn verify_goal(
    run: &Run<'_>,
    state: &mut MissionState,
    root_id: &str,
    on_event: &mut (dyn FnMut(MissionEvent) + Send),
) -> Result<(), Halt> {
    let spec = run.spec;
    let mut rejected: Vec<(String, String)> = Vec::new();

    // Objective checks first: deterministic, no model, no argument.
    let checkable: Vec<usize> = in_goal(state, root_id)
        .into_iter()
        .filter(|&i| needs_verify(state, i) && !state.tasks[i].checks.is_empty())
        .collect();
    for idx in checkable {
        run.check_stop()?;
        let task_checks = state.tasks[idx].checks.clone();
        let mut ok = true;
        let mut detail = String::new();
        for check in &task_checks {
            let outcome = checks::run(&checks::placed(check, &spec.workdir, run.profile.output_dir(spec).as_deref()), &spec.workdir, &spec.limits).await;
            detail.push_str(&format!(
                "{}: {}\n",
                if outcome.ok { "pass" } else { "fail" },
                outcome.detail
            ));
            if !outcome.ok {
                ok = false;
                break;
            }
        }
        let task = &mut state.tasks[idx];
        task.verify_attempted = true;
        task.verification_detail = Some(detail.clone());
        if ok {
            task.verification = Verification::Verified;
        } else {
            task.verification = Verification::Rejected(detail.clone());
            rejected.push((task.id.clone(), detail));
        }
        on_event(MissionEvent::Notice(format!("{} verification: {:?}", task.id, task.verification)));
    }
    run.save(state)?;

    // A model verifier only for tasks no objective check can express.
    loop {
        let batch: Vec<usize> = in_goal(state, root_id)
            .into_iter()
            .filter(|&i| needs_verify(state, i) && state.tasks[i].checks.is_empty())
            .take(spec.limits.max_parallel.max(1))
            .collect();
        if batch.is_empty() {
            break;
        }
        let prompts: Vec<String> = batch
            .iter()
            .map(|&i| verify_prompt(spec, run.profile, &state.tasks[i]))
            .collect();
        let calls = prompts.iter().map(|prompt| run.call(StepKind::Verify, prompt));
        let results = futures::future::join_all(calls).await;
        run.sync_steps(state);

        let mut halt = None;
        for (&i, result) in batch.iter().zip(results) {
            let task = &mut state.tasks[i];
            match result {
                Ok(reply) => {
                    task.verify_attempted = true;
                    task.verification = parse_verdict(&reply);
                    match &task.verification {
                        Verification::Rejected(reason) => {
                            task.verification_detail = Some(reason.clone());
                            rejected.push((task.id.clone(), reason.clone()));
                        }
                        Verification::Verified => {
                            task.verification_detail = Some(truncate_chars(reply.trim(), 600));
                        }
                        Verification::Unverified => {}
                    }
                }
                // The verifier failing says nothing about the work. It stays
                // unverified, and is not sent back to be redone.
                Err(CallError::Step(e)) => {
                    task.verify_attempted = true;
                    task.verification_detail = Some(format!("the verifier could not run: {e}"));
                }
                Err(CallError::Halt(h)) => {
                    halt.get_or_insert(h);
                    continue;
                }
            }
            on_event(MissionEvent::Notice(format!("{} verification: {:?}", task.id, task.verification)));
        }
        run.save(state)?;
        if let Some(halt) = halt {
            return Err(halt);
        }
    }

    for (id, why) in rejected {
        recover(run, state, &id, Trigger::Rejected(why), on_event).await?;
        run.save(state)?;
    }
    Ok(())
}

/// A task failed or was rejected. Find out why, then change something: retry
/// with a different approach, clear the blocker first, split the task, or stop
/// and say exactly what is in the way. Re-running the same prompt and hoping is
/// not one of the options.
async fn recover(
    run: &Run<'_>,
    state: &mut MissionState,
    id: &str,
    trigger: Trigger,
    on_event: &mut (dyn FnMut(MissionEvent) + Send),
) -> Result<(), Halt> {
    let limits = &run.spec.limits;
    let Some(idx) = index_of(state, id) else { return Ok(()) };
    let (rejected, detail) = match &trigger {
        Trigger::Failed(d) => (false, d.clone()),
        Trigger::Rejected(d) => (true, d.clone()),
    };
    let same_as_before = state.tasks[idx]
        .history
        .last()
        .is_some_and(|a| signature(&a.detail) == signature(&detail));
    {
        let task = &mut state.tasks[idx];
        task.history.push(Attempt {
            n: task.attempts,
            rejected,
            detail: truncate_chars(&detail, 2_000),
            cause: None,
            action: None,
        });
        task.error = Some(detail.clone());
        task.finished_at = Some(Utc::now());
    }

    // Out of budget: the task stops here, with the reason kept.
    let out_of_budget = if rejected {
        state.tasks[idx].repairs >= limits.max_verify_repairs
    } else {
        state.tasks[idx].attempts >= limits.max_attempts
    };
    if out_of_budget {
        if !rejected {
            give_up(state, idx, format!("still failing after {} attempt(s): {detail}", state.tasks[idx].attempts), on_event);
        }
        // A rejected task stays done-but-rejected; the report says so.
        return Ok(());
    }

    let decision = if limits.diagnose_failures {
        let can_split = state.tasks[idx].depth < limits.max_depth;
        let room = limits.max_tasks.saturating_sub(state.tasks.len());
        let prompt = diagnose_prompt(
            run.spec,
            run.profile,
            &state.tasks[idx],
            rejected,
            same_as_before,
            can_split && room > 0,
            room > 0,
        );
        // Keep the task runnable while we ask: a pause here resumes it.
        state.tasks[idx].status = TaskStatus::Pending;
        let reply = run.call(StepKind::Diagnose, &prompt).await;
        run.sync_steps(state);
        match reply {
            Ok(reply) => parse_diagnosis(&reply),
            Err(CallError::Halt(halt)) => return Err(halt),
            Err(CallError::Step(e)) => {
                on_event(MissionEvent::Notice(format!("{id}: could not diagnose the failure ({e})")));
                None
            }
        }
    } else {
        None
    };
    // No diagnosis: the plain fallback is one more try, told what went wrong.
    let decision = decision.unwrap_or(Diagnosis {
        cause: String::new(),
        action: RecoveryAction::Retry,
        guidance: String::new(),
        tasks: Vec::new(),
    });

    let Some(idx) = index_of(state, id) else { return Ok(()) };
    let room = limits.max_tasks.saturating_sub(state.tasks.len());
    let note = recovery_note(&decision, &detail);
    let mut action = decision.action;
    // An action the limits leave no room for falls back to a retry.
    if matches!(action, RecoveryAction::Split | RecoveryAction::Prerequisite) && (room == 0 || decision.tasks.is_empty()) {
        action = RecoveryAction::Retry;
    }
    if action == RecoveryAction::Split && state.tasks[idx].depth >= limits.max_depth {
        action = RecoveryAction::Retry;
    }

    {
        let task = &mut state.tasks[idx];
        task.recoveries += 1;
        if rejected {
            task.repairs += 1;
        }
        if let Some(last) = task.history.last_mut() {
            last.cause = Some(decision.cause.clone()).filter(|c| !c.is_empty());
            last.action = Some(action.label().to_string());
        }
    }
    on_event(MissionEvent::Diagnosis {
        id: id.to_string(),
        cause: if decision.cause.is_empty() { truncate_chars(&detail, 300) } else { decision.cause.clone() },
        action: action.label().to_string(),
    });

    match action {
        RecoveryAction::GiveUp => {
            if rejected {
                // The work exists but does not pass: keep it, marked as such.
                state.tasks[idx].verification_detail = Some(note);
            } else {
                give_up(state, idx, note, on_event);
            }
        }
        RecoveryAction::Retry => reopen_task(&mut state.tasks[idx], note),
        RecoveryAction::Split => {
            reopen_task(&mut state.tasks[idx], note);
            add_children(state, idx, decision.tasks, room, limits);
        }
        RecoveryAction::Prerequisite => {
            let (parent, depth, round) = {
                let t = &state.tasks[idx];
                (t.parent.clone(), t.depth, t.recoveries)
            };
            let take = decision.tasks.len().min(room).min(3);
            let mut first = Vec::new();
            for (n, wire) in decision.tasks.into_iter().take(take).enumerate() {
                let fix_id = format!("{id}-fix{round}.{}", n + 1);
                let mut fix = task_from_wire(fix_id.clone(), parent.clone(), depth, wire, limits);
                fix.phase = "fix".into();
                state.tasks.insert(idx + n, fix);
                first.push(fix_id);
            }
            if let Some(idx) = index_of(state, id) {
                reopen_task(&mut state.tasks[idx], note);
                state.tasks[idx].after.extend(first);
            }
        }
    }
    Ok(())
}

fn reopen_task(task: &mut MissionTask, note: String) {
    task.status = TaskStatus::Pending;
    task.verification = Verification::Unverified;
    task.verify_attempted = false;
    task.repair_note = Some(note);
    task.finished_at = None;
}

fn give_up(state: &mut MissionState, idx: usize, why: String, on_event: &mut (dyn FnMut(MissionEvent) + Send)) {
    let task = &mut state.tasks[idx];
    task.status = TaskStatus::Failed;
    task.error = Some(why);
    task.finished_at = Some(Utc::now());
    on_event(MissionEvent::TaskFinished { id: task.id.clone(), ok: false });
}

fn recovery_note(decision: &Diagnosis, detail: &str) -> String {
    let mut note = String::new();
    if !decision.cause.trim().is_empty() {
        note.push_str(&format!("Cause: {}\n", decision.cause.trim()));
    }
    if !decision.guidance.trim().is_empty() {
        note.push_str(&format!("Do this instead: {}\n", decision.guidance.trim()));
    }
    if note.is_empty() {
        note.push_str(&truncate_chars(detail.trim(), 1_200));
    }
    note.trim_end().to_string()
}

/// Two failures are "the same" when their text matches once numbers, case and
/// spacing are ignored (ids, counters and timings vary between runs).
fn signature(detail: &str) -> String {
    detail
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_ascii_digit() && !c.is_whitespace())
        .take(240)
        .collect()
}

/// When every goal is settled, ask the one question that matters: is the
/// OBJECTIVE met? If not, what is missing becomes new goals. Returns whether
/// it added any.
async fn review(
    run: &Run<'_>,
    state: &mut MissionState,
    on_event: &mut (dyn FnMut(MissionEvent) + Send),
) -> Result<bool, Halt> {
    let limits = &run.spec.limits;
    if state.review_rounds >= limits.max_review_rounds {
        return Ok(false);
    }
    set_phase(state, Phase::Review, on_event);
    let prompt = review_prompt(run.spec, run.profile, state);
    let reply = run.call(StepKind::Review, &prompt).await;
    run.sync_steps(state);
    let reply = match reply {
        Ok(reply) => reply,
        Err(CallError::Halt(halt)) => return Err(halt),
        Err(CallError::Step(e)) => {
            on_event(MissionEvent::Notice(format!("the objective review could not run ({e})")));
            state.review_rounds += 1;
            run.save(state)?;
            return Ok(false);
        }
    };
    state.review_rounds += 1;
    let Some(verdict) = parse_review(&reply) else {
        run.save(state)?;
        return Ok(false);
    };
    let room = limits.max_tasks.saturating_sub(state.tasks.len());
    if verdict.met || verdict.missing.is_empty() || room == 0 {
        if !verdict.met && !verdict.note.trim().is_empty() {
            on_event(MissionEvent::Notice(format!("objective not fully met: {}", verdict.note.trim())));
        }
        run.save(state)?;
        return Ok(false);
    }
    let mut next = next_root_number(state);
    let take = verdict.missing.len().min(room).min(MAX_PLAN_TASKS);
    for wire in verdict.missing.into_iter().take(take) {
        state.tasks.push(task_from_wire(format!("t{next}"), None, 0, wire, limits));
        next += 1;
    }
    on_event(MissionEvent::Notice(format!(
        "the objective is not met yet; added {take} goal(s){}",
        if verdict.note.trim().is_empty() { String::new() } else { format!(": {}", verdict.note.trim()) }
    )));
    run.save(state)?;
    Ok(true)
}

async fn report(
    run: &Run<'_>,
    state: &mut MissionState,
    on_event: &mut (dyn FnMut(MissionEvent) + Send),
) -> Result<(), Halt> {
    let store = run.store;
    // Resume: THIS mission already wrote its report and recorded it. A report
    // file that merely exists is not that: it may be a previous mission's, a
    // file a task wrote, or the user's own (the CLI's default workdir is the
    // current folder). Adopting it delivered a report that left out this
    // mission's failed and unverified work.
    // A partial report (time ran out) is replaced by the final one.
    if !state.report_partial && state.report_path.as_deref().is_some_and(|p| p.exists()) {
        return Ok(());
    }
    let prompt = report_prompt(run.spec, run.profile, state);
    let reply = run.call(StepKind::Report, &prompt).await;
    run.sync_steps(state);
    let text = match reply {
        Ok(reply) if !reply.trim().is_empty() => reply,
        Err(CallError::Halt(halt)) => return Err(halt),
        // The work is done and recorded: a reporter that fails must not lose
        // it. The harness writes the facts it has.
        Ok(_) => {
            on_event(MissionEvent::Notice("the reporter returned nothing; writing a plain summary".into()));
            plain_report(run.spec, state)
        }
        Err(CallError::Step(e)) => {
            on_event(MissionEvent::Notice(format!("the reporter failed ({e}); writing a plain summary")));
            plain_report(run.spec, state)
        }
    };
    // Whatever is there now is not ours: keep it, under another name.
    if let Some(kept) = store.set_aside_report()? {
        on_event(MissionEvent::Notice(format!(
            "an existing {} was kept as {}",
            REPORT_FILE,
            kept.display()
        )));
    }
    let path = store.write_report(&text)?;
    state.report_path = Some(path);
    state.report_partial = false;
    store.save(state)?;
    on_event(MissionEvent::Notice(format!(
        "report written to {}",
        store.report_path().display()
    )));
    Ok(())
}

fn set_phase(state: &mut MissionState, phase: Phase, on_event: &mut (dyn FnMut(MissionEvent) + Send)) {
    if state.phase == phase {
        return;
    }
    state.phase = phase;
    on_event(MissionEvent::Phase(phase));
}

// ---------------------------------------------------------------------------
// Task-tree helpers
// ---------------------------------------------------------------------------

fn index_of(state: &MissionState, id: &str) -> Option<usize> {
    state.tasks.iter().position(|t| t.id == id)
}

fn children_of(state: &MissionState, parent: &str) -> Vec<usize> {
    state
        .tasks
        .iter()
        .enumerate()
        .filter(|(_, t)| t.parent.as_deref() == Some(parent))
        .map(|(i, _)| i)
        .collect()
}

fn has_children(state: &MissionState, id: &str) -> bool {
    state.tasks.iter().any(|t| t.parent.as_deref() == Some(id))
}

fn is_leaf(state: &MissionState, idx: usize) -> bool {
    !has_children(state, &state.tasks[idx].id)
}

fn root_count(state: &MissionState) -> usize {
    state.tasks.iter().filter(|t| t.parent.is_none()).count()
}

/// The id of the goal (top-level task) a task belongs to.
fn root_id_of(state: &MissionState, idx: usize) -> &str {
    let mut at = idx;
    // Depth is bounded (`max_depth` ≤ 4); the cap guards a corrupt state file.
    for _ in 0..8 {
        match state.tasks[at].parent.as_deref().and_then(|p| index_of(state, p)) {
            Some(parent) => at = parent,
            None => break,
        }
    }
    &state.tasks[at].id
}

/// Every task of one goal, in order.
fn in_goal(state: &MissionState, root_id: &str) -> Vec<usize> {
    (0..state.tasks.len()).filter(|&i| root_id_of(state, i) == root_id).collect()
}

fn needs_verify(state: &MissionState, idx: usize) -> bool {
    let t = &state.tasks[idx];
    t.status == TaskStatus::Done
        && matches!(t.verification, Verification::Unverified)
        && !t.verify_attempted
        && is_leaf(state, idx)
}

/// The first goal, in order, that still has something to do.
fn open_root(state: &MissionState) -> Option<usize> {
    let open = |i: usize| {
        let t = &state.tasks[i];
        (is_leaf(state, i) && matches!(t.status, TaskStatus::Pending | TaskStatus::Running))
            || needs_verify(state, i)
    };
    (0..state.tasks.len())
        .filter(|&i| state.tasks[i].parent.is_none())
        .find(|&root| in_goal(state, &state.tasks[root].id).into_iter().any(open))
}

/// Whether everything this task waits on has finished (either way).
fn deps_finished(state: &MissionState, idx: usize) -> bool {
    state.tasks[idx].after.iter().all(|id| {
        index_of(state, id)
            .is_none_or(|i| matches!(state.tasks[i].status, TaskStatus::Done | TaskStatus::Failed))
    })
}

fn next_root_number(state: &MissionState) -> usize {
    state
        .tasks
        .iter()
        .filter(|t| t.parent.is_none())
        .map(|t| t.id.as_str())
        .chain(state.dropped.iter().map(|d| d.id.as_str()))
        .filter_map(|id| id.strip_prefix('t').and_then(|n| n.parse::<usize>().ok()))
        .max()
        .unwrap_or(0)
        + 1
}

/// What has been settled so far, for a worker that must build on it.
fn progress_digest(state: &MissionState, current: usize) -> String {
    let lines: Vec<String> = (0..state.tasks.len())
        .filter(|&i| i != current && is_leaf(state, i))
        .filter_map(|i| {
            let t = &state.tasks[i];
            let label = match t.status {
                TaskStatus::Done => match t.verification {
                    Verification::Verified => "done, verified",
                    Verification::Rejected(_) => "done, but did not pass its check",
                    Verification::Unverified => "done",
                },
                TaskStatus::Failed => "NOT done (blocked)",
                _ => return None,
            };
            let what = match t.status {
                TaskStatus::Failed => t.error.as_deref().unwrap_or(""),
                _ => t.result.as_deref().unwrap_or(""),
            };
            Some(format!("- {} [{label}]: {}", t.title, truncate_chars(what.trim(), 300)))
        })
        .collect();
    let skip = lines.len().saturating_sub(10);
    lines[skip..].join("\n")
}

/// The worker's own closing line says it could not do the task.
fn reported_blocker(reply: &str) -> Option<String> {
    for line in reply.lines().rev().filter(|l| !l.trim().is_empty()).take(6) {
        let clean = line.trim().trim_start_matches(['*', '#', '`', '>', '-', ' ']).trim_end_matches(['*', '`']);
        let Some(rest) = strip_prefix_ci(clean, "result:") else { continue };
        let rest = rest.trim().trim_start_matches(['*', '`', ' ']);
        return strip_prefix_ci(rest, "blocked").map(|why| {
            let why = why.trim_start_matches([' ', ':', '-', '\u{2014}', '\u{2013}', '.', '*']).trim();
            if why.is_empty() {
                "the worker reported that it is blocked".to_string()
            } else {
                why.to_string()
            }
        });
    }
    None
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &text[prefix.len()..])
}

/// The report the harness can always write: the recorded facts, no model.
fn plain_report(spec: &MissionSpec, state: &MissionState) -> String {
    let mut out = format!("# Mission report\n\n**Objective:** {}\n\n## Goals\n\n", spec.objective);
    for (i, task) in state.tasks.iter().enumerate() {
        if !is_leaf(state, i) {
            continue;
        }
        let verdict = match (&task.status, &task.verification) {
            (TaskStatus::Failed, _) => "not completed".to_string(),
            (_, Verification::Verified) => "done, verified".to_string(),
            (_, Verification::Rejected(why)) => format!("done, not accepted: {}", truncate_chars(why.trim(), 200)),
            (TaskStatus::Done, _) => "done, not verified".to_string(),
            _ => "not run".to_string(),
        };
        out.push_str(&format!("### {}\n\n- Status: {verdict}\n", task.title));
        if let Some(result) = task.result.as_deref().filter(|r| !r.trim().is_empty()) {
            out.push_str(&format!("- Result: {}\n", truncate_chars(result.trim(), 1_500)));
        }
        if task.status == TaskStatus::Failed {
            if let Some(error) = &task.error {
                out.push_str(&format!("- What stopped it: {}\n", truncate_chars(error.trim(), 800)));
            }
        }
        out.push('\n');
    }
    for d in &state.dropped {
        out.push_str(&format!("### {}\n\n- Status: taken off the plan, not done\n- Why: {}\n\n", d.title, d.why));
    }
    out
}

fn complete_parents(state: &mut MissionState) {
    for idx in (0..state.tasks.len()).rev() {
        let id = state.tasks[idx].id.clone();
        let kids = children_of(state, &id);
        if kids.is_empty() {
            continue;
        }
        let any_active = kids.iter().any(|k| {
            matches!(
                state.tasks[*k].status,
                TaskStatus::Pending | TaskStatus::Running | TaskStatus::Decomposed
            )
        });
        let any_failed = kids
            .iter()
            .any(|k| state.tasks[*k].status == TaskStatus::Failed);
        if any_active {
            state.tasks[idx].status = TaskStatus::Decomposed;
            state.tasks[idx].verification = Verification::Unverified;
        } else if any_failed {
            state.tasks[idx].status = TaskStatus::Failed;
            state.tasks[idx].error = Some("a subtask could not be completed".into());
        } else if kids
            .iter()
            .all(|k| state.tasks[*k].status == TaskStatus::Done)
        {
            let all_verified = kids
                .iter()
                .all(|k| matches!(state.tasks[*k].verification, Verification::Verified));
            state.tasks[idx].status = TaskStatus::Done;
            state.tasks[idx].verification = if all_verified {
                Verification::Verified
            } else {
                Verification::Unverified
            };
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests;
