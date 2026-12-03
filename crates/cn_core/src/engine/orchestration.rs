//! Multi-agent orchestration (Pillar B).

use super::*;

// ===========================================================================
// Multi-agent orchestration (Pillar B)
// ===========================================================================
//
// Run many agent tasks through a BOUNDED pool of concurrent agents, returning
// results in INPUT ORDER (task 1,2,3,4,5 → results 1,2,3,4,5) regardless of
// which finishes first. User-stoppable (shared cancel flag, checked at each
// agent's iteration boundary). Each agent stays isolated: its own workdir +
// `set_process_cwd=false` (the global CWD is shared, so orchestrated agents
// rely on the workdir block's absolute-path instruction instead of CWD).
// Cap is clamped to ≤10 so a big fan-out can't overwhelm the machine.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// One unit of orchestrated work: a labelled prompt + its (isolated) config.
pub struct OrchTask {
    pub label: String,
    pub config: HeadlessConfig,
    pub prompt: String,
    /// Optional wall-clock cap for THIS child's whole run. On elapse the child is
    /// marked failed (timed out) WITHOUT aborting the batch. `None` = no cap
    /// (SpawnAgents / Workflow). `AgentSwarm` sets it so one stuck item can't hang
    /// the swarm.
    pub timeout: Option<std::time::Duration>,
}

/// Live orchestration events (which agent started/progressed/finished), so the
/// UI/CLI can SHOW what each agent is doing.
#[derive(Debug, Clone)]
pub enum OrchEvent {
    /// `group`: the fan-out this agent belongs to (its first agent's id), so the
    /// UI can show one batch together where it was launched. `task`: what it was
    /// asked to do (a char-safe lead of its prompt).
    Started { index: usize, label: String, running: usize, group: usize, task: String },
    Progress { index: usize, label: String, note: String },
    /// `summary`: a char-safe lead of what it reported back. `stopped`: the user
    /// stopped this one agent (see [`stop_agent`]); `ok` is false then too.
    /// `outcome`: how it ended ([`child_status`]), so the UI can tell finished from
    /// timed out, cut short, failed or stopped, not just ok or not.
    Finished { index: usize, label: String, ok: bool, stopped: bool, iterations: usize, summary: String, outcome: &'static str },
}

fn lead(s: &str, max: usize) -> String {
    let t = s.trim();
    let mut out: String = t.chars().take(max).collect();
    if t.chars().count() > max {
        out.push('…');
    }
    out
}

/// Project one [`OrchEvent`] onto a [`HeadlessEvent::SubAgent`] so a sub-agent's
/// live progress reaches the UI sink. `Started` carries the running-agent count
/// as the note; `Progress` carries its note verbatim; `Finished` sets `ok` and
/// folds the iteration count into the note. Owned `String`s → `'static`.
pub(crate) fn orch_to_headless(e: OrchEvent) -> HeadlessEvent<'static> {
    match e {
        OrchEvent::Started { index, label, running, group, task } => HeadlessEvent::SubAgent {
            index,
            label,
            phase: SubAgentPhase::Started,
            note: Some(format!("{running} running")),
            ok: None,
            group: Some(group),
            detail: Some(task),
            outcome: None,
        },
        OrchEvent::Progress { index, label, note } => HeadlessEvent::SubAgent {
            index,
            label,
            phase: SubAgentPhase::Progress,
            note: Some(note),
            ok: None,
            group: None,
            detail: None,
            outcome: None,
        },
        OrchEvent::Finished { index, label, ok, stopped, iterations, summary, outcome } => HeadlessEvent::SubAgent {
            index,
            label,
            phase: SubAgentPhase::Finished,
            note: Some(format!("{iterations} iterations")),
            // No verdict: it didn't fail, and the UI shows "stopped" for this.
            ok: if stopped { None } else { Some(ok) },
            group: None,
            detail: Some(summary).filter(|s| !s.is_empty()),
            outcome: Some(outcome),
        },
    }
}

/// The event sink for one child run: forwards its tool steps (with the target
/// it touched, for the Activity card) and iterations as `OrchEvent::Progress`.
fn child_sink(
    ev: Arc<dyn Fn(OrchEvent) + Send + Sync>,
    index: usize,
    label: String,
) -> impl FnMut(HeadlessEvent) + Send {
    let mut last_target: Option<String> = None;
    let mut last_wait_note: Option<std::time::Instant> = None;
    // A child streaming one long report showed the same "iter 7" on its card for
    // 3 minutes (stress round 6: 191 s with nothing new on screen). Say it's
    // writing, and how much, at most every 10 s.
    let mut streamed = 0usize;
    let mut last_write_note: Option<std::time::Instant> = None;
    let mut write_note_due = move || {
        let due = last_write_note.map_or(true, |t| t.elapsed() >= std::time::Duration::from_secs(10));
        if due {
            last_write_note = Some(std::time::Instant::now());
        }
        due
    };
    move |e| match e {
        HeadlessEvent::AssistantDelta { text } => {
            streamed += text.len();
            if streamed >= 2_048 && write_note_due() {
                ev(OrchEvent::Progress {
                    index,
                    label: label.clone(),
                    note: format!("writing its report\u{2026} {} KB", streamed / 1024),
                });
            }
        }
        HeadlessEvent::ToolPreparing { name, bytes, .. } => {
            if bytes >= 2_048 && write_note_due() {
                ev(OrchEvent::Progress { index, label: label.clone(), note: format!("preparing {name} \u{b7} {} KB", bytes / 1024) });
            }
        }
        HeadlessEvent::Notice { message } => {
            const WAITS: &[&str] = &[
                "slow to respond", "Retrying", "free slot", "Still waiting", "Couldn't reach", "stalled",
            ];
            if WAITS.iter().any(|w| message.contains(w))
                && last_wait_note.map_or(true, |t| t.elapsed() >= std::time::Duration::from_secs(10))
            {
                last_wait_note = Some(std::time::Instant::now());
                ev(OrchEvent::Progress { index, label: label.clone(), note: lead(message, 120) });
            }
        }
        HeadlessEvent::ToolStarted { target, .. } => {
            last_target = target.clone().map(|t| t.chars().take(120).collect());
        }
        // The private problem-solving check isn't a step of the sub-agent's work.
        HeadlessEvent::ToolResult { name, .. } if name == crate::tools::assess::NAME => {}
        HeadlessEvent::ToolResult { name, ok, .. } => ev(OrchEvent::Progress {
            index,
            label: label.clone(),
            note: match last_target.take() {
                Some(t) if !t.is_empty() => format!("{name} {t}:{}", if ok { "ok" } else { "ERR" }),
                _ => format!("{name}:{}", if ok { "ok" } else { "ERR" }),
            },
        }),
        HeadlessEvent::Iteration { n } => {
            streamed = 0;
            ev(OrchEvent::Progress {
                index,
                label: label.clone(),
                note: format!("iter {n}"),
            })
        }
        _ => {}
    }
}

/// Restart a failed child once? Only a REAL failure: not a Stop/cancel, not a
/// timeout (the batch's own budget), not a usage limit (a retry can't help).
pub(crate) fn should_restart_child(o: &HeadlessOutcome, cancelled: bool) -> bool {
    let Some(err) = o.error.as_deref() else { return false };
    !cancelled
        && o.limit.is_none()
        && err != "cancelled"
        && !err.starts_with("timed out")
        && !server_trouble(o)
}

pub(crate) fn server_trouble(o: &HeadlessOutcome) -> bool {
    matches!(o.error_code.as_deref(), Some(super::SERVER_UNAVAILABLE) | Some("model_unavailable"))
        || o.error.as_deref() == Some("connection_lost")
}

/// How many times a child the server failed is resumed, and how long it waits
/// first (each wait longer than the last).
const SERVER_RESUMES: u32 = 2;
const SERVER_RESUME_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// The prompt that resumes a child from its own history.
const SERVER_RESUME_PROMPT: &str = "[The server dropped your last request — nothing you did caused it. Continue the task from where you left off: don't redo finished steps, and finish it.]";

/// The fresh agent's brief: the original task + what the failed attempt hit and
/// got done (char-safe leads), so it takes a different approach.
pub(crate) fn restart_prompt(task: &str, failed: &HeadlessOutcome) -> String {
    format!(
        "{task}\n\n[A previous attempt at this exact task failed: {}. What it got done before failing: {}. \
         Start fresh: check the current state first, don't repeat what failed, take a different \
         approach, and finish the task.]",
        lead(failed.error.as_deref().unwrap_or(""), 300),
        if failed.final_reply.trim().is_empty() { "nothing reported".to_string() } else { lead(&failed.final_reply, 600) },
    )
}

fn cancelled_outcome() -> HeadlessOutcome {
    HeadlessOutcome {
        final_reply: String::new(),
        turn_text: String::new(),
        tool_calls: vec![],
        iterations: 0,
        lines_added: 0,
        lines_removed: 0,
        files_changed: 0,
        messages: vec![],
        error: Some("cancelled".to_string()),
        context_tokens: None,
        error_code: None,
        limit: None,
        unread_steer: None,
        stopped_early: None,
        steer_marks: Vec::new(),
    }
}

fn timed_out_outcome(dur: std::time::Duration) -> HeadlessOutcome {
    HeadlessOutcome {
        final_reply: String::new(),
        turn_text: String::new(),
        tool_calls: vec![],
        iterations: 0,
        lines_added: 0,
        lines_removed: 0,
        files_changed: 0,
        messages: vec![],
        error: Some(format!("timed out after {}s", dur.as_secs())),
        context_tokens: None,
        error_code: None,
        limit: None,
        unread_steer: None,
        stopped_early: None,
        steer_marks: Vec::new(),
    }
}

/// How long a timed-out child gets to stop and hand back what it did before it
/// is dropped (it normally takes a second or two: the run checks its stop flag
/// every 150 ms).
const TIMEOUT_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

/// When the server last asked us to slow down, the moment that ends (ms since
/// the epoch). Set by any run that hits a burst rate limit.
static RATE_LIMITED_UNTIL_MS: AtomicU64 = AtomicU64::new(0);

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// The server asked for `wait` before the next request (a burst limit).
pub(crate) fn note_rate_limit(wait: std::time::Duration) {
    RATE_LIMITED_UNTIL_MS.fetch_max(now_ms() + wait.as_millis() as u64, Ordering::Relaxed);
}

/// Before a sub-agent starts: wait out a rate limit another agent just hit. A
/// batch kept starting agents while the server was refusing them, so each new
/// one failed its first request and added to the pressure (13 of 50 agents
/// rate-limited in the owner's audit). Returns early on Stop.
async fn wait_out_rate_limit(cancel: &AtomicBool) {
    loop {
        let until = RATE_LIMITED_UNTIL_MS.load(Ordering::Relaxed);
        let now = now_ms();
        if until <= now || cancel.load(Ordering::Relaxed) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis((until - now).min(250))).await;
    }
}

/// App-wide cap on SUB-AGENT model calls in flight, across every fan-out and
/// every chat. The chats the user is reading never wait on it.
const GATE_START: usize = 4;
const GATE_MIN: usize = 2;
const GATE_MAX: usize = 4;
/// Good answers in a row before a closed slot reopens.
const GATE_REOPEN_AFTER: usize = 8;

struct LoadGate {
    sem: tokio::sync::Semaphore,
    /// Slots that exist now (open + in use).
    limit: AtomicUsize,
    /// Slots to close as soon as their holder lets go.
    debt: AtomicUsize,
    ok_streak: AtomicUsize,
}

fn load_gate() -> &'static LoadGate {
    static GATE: std::sync::OnceLock<LoadGate> = std::sync::OnceLock::new();
    GATE.get_or_init(|| LoadGate {
        sem: tokio::sync::Semaphore::new(GATE_START),
        limit: AtomicUsize::new(GATE_START),
        debt: AtomicUsize::new(0),
        ok_streak: AtomicUsize::new(0),
    })
}

/// A sub-agent's slot for one model call.
///
/// Two variants:
/// - `Global`: from the process-wide adaptive LoadGate (desktop/CLI). Drop logic
///   handles shrinking: if the gate is shedding capacity, the slot is *closed*
///   instead of released (permit forgotten, limit decremented).
/// - `PerRun`: from a per-run `Arc<Semaphore>` passed via `HeadlessConfig`. Simple
///   release on drop — no adaptive shrinking. Used by multi-tenant web hosts so
///   one user's sub-agents can't block another user's.
pub(crate) enum AgentCallSlot {
    Global(Option<tokio::sync::SemaphorePermit<'static>>),
    // The permit is intentionally held (Drop releases it); the field is not read.
    #[allow(dead_code)]
    PerRun(tokio::sync::OwnedSemaphorePermit),
}

impl Drop for AgentCallSlot {
    fn drop(&mut self) {
        match self {
            AgentCallSlot::Global(ref mut opt) => {
                let Some(p) = opt.take() else { return };
                let g = load_gate();
                let closed = g
                    .debt
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |d| d.checked_sub(1))
                    .is_ok();
                if closed {
                    g.limit.fetch_sub(1, Ordering::AcqRel);
                    p.forget();
                }
                // Not closed: permit drops and releases back to the semaphore.
            }
            AgentCallSlot::PerRun(_) => {
                // OwnedSemaphorePermit releases back to its Arc<Semaphore> on drop.
            }
        }
    }
}

/// Wait for a slot. `on_wait` runs every 20 s while waiting; returns `None` on Stop.
///
/// `per_run`: when `Some`, use this per-run semaphore instead of the global adaptive
/// LoadGate. Pass `cfg.subcall_sem.as_ref()` from the sub-agent's `HeadlessConfig`.
/// Each company/user then has its own concurrency limit and cannot block other users.
pub(crate) async fn agent_call_slot(
    cancel: Option<&AtomicBool>,
    per_run: Option<&std::sync::Arc<tokio::sync::Semaphore>>,
    mut on_wait: impl FnMut(u64),
) -> Option<AgentCallSlot> {
    if let Some(sem) = per_run {
        // Per-run path: each user has their own semaphore — no global contention.
        let sem = sem.clone();
        let start = std::time::Instant::now();
        let mut next_note = std::time::Duration::from_secs(20);
        loop {
            if let Ok(p) = sem.clone().try_acquire_owned() {
                return Some(AgentCallSlot::PerRun(p));
            }
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return None;
            }
            if start.elapsed() >= next_note {
                next_note += std::time::Duration::from_secs(20);
                on_wait(start.elapsed().as_secs());
            }
            match tokio::time::timeout(
                std::time::Duration::from_millis(250),
                sem.clone().acquire_owned(),
            )
            .await
            {
                Ok(Ok(p)) => return Some(AgentCallSlot::PerRun(p)),
                Ok(Err(_)) => return None, // semaphore closed
                Err(_) => continue,
            }
        }
    } else {
        // Global gate path: existing adaptive single-user logic.
        let g = load_gate();
        let start = std::time::Instant::now();
        let mut next_note = std::time::Duration::from_secs(20);
        loop {
            if let Ok(p) = g.sem.try_acquire() {
                return Some(AgentCallSlot::Global(Some(p)));
            }
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return None;
            }
            if start.elapsed() >= next_note {
                next_note += std::time::Duration::from_secs(20);
                on_wait(start.elapsed().as_secs());
            }
            match tokio::time::timeout(std::time::Duration::from_millis(250), g.sem.acquire())
                .await
            {
                Ok(Ok(p)) => return Some(AgentCallSlot::Global(Some(p))),
                _ => continue,
            }
        }
    }
}

/// The server answered a sub-agent's call with an overload error: close a slot.
pub(crate) fn agent_calls_overloaded() {
    let g = load_gate();
    g.ok_streak.store(0, Ordering::Relaxed);
    let limit = g.limit.load(Ordering::Acquire);
    let debt = g.debt.load(Ordering::Acquire);
    if limit.saturating_sub(debt) <= GATE_MIN {
        return;
    }
    match g.sem.try_acquire() {
        Ok(p) => {
            p.forget();
            g.limit.fetch_sub(1, Ordering::AcqRel);
        }
        Err(_) => {
            g.debt.fetch_add(1, Ordering::AcqRel);
        }
    }
    log::info!("[orchestrate] server overloaded: sub-agent calls now capped at {}", limit - 1 - debt);
}

/// A sub-agent's call succeeded: after a run of these, reopen a closed slot.
pub(crate) fn agent_call_ok() {
    let g = load_gate();
    let n = g.ok_streak.fetch_add(1, Ordering::Relaxed) + 1;
    if n % GATE_REOPEN_AFTER != 0 {
        return;
    }
    if g.debt.load(Ordering::Acquire) > 0 {
        g.debt.fetch_sub(1, Ordering::AcqRel);
        return;
    }
    if g.limit.load(Ordering::Acquire) < GATE_MAX {
        g.limit.fetch_add(1, Ordering::AcqRel);
        g.sem.add_permits(1);
    }
}

const CHILD_STALL: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// Run one child, stopping it at `timeout` the way a user Stop does.
///
/// A timeout used to DROP the run: everything the child had read, found or
/// written was lost, and it couldn't be resumed (its history was gone too). Now
/// the child's own stop flag trips at the deadline, so it ends at its next check
/// and returns its partial outcome, marked "timed out". The batch's Stop reaches
/// it through the same flag, and so does `user_stop` (the user stopping this agent
/// alone), so everything the child started hears it: its current tool, the shell
/// commands it is running, its background jobs.
async fn run_child(
    config: &HeadlessConfig,
    prompt: &str,
    timeout: Option<std::time::Duration>,
    batch_cancel: &Arc<AtomicBool>,
    user_stop: &Arc<AtomicBool>,
    mut sink: impl FnMut(HeadlessEvent) + Send,
) -> HeadlessOutcome {
    // Every child is watched for a STALL, even a run-to-completion one (SpawnAgents
    // passes `timeout: None`). "Run to completion" means no fixed deadline, not
    // "hang forever on silence": a SpawnAgents child on a wedged tool or a flapping
    // server had nothing watching it at all. The wall-clock deadline only applies
    // when `timeout` is Some (AgentSwarm's per-child cap).
    let own = Arc::new(AtomicBool::new(batch_cancel.load(Ordering::Relaxed) || user_stop.load(Ordering::Relaxed)));
    let mut cfg = config.clone();
    cfg.cancel = Some(own.clone());
    let timed_out = Arc::new(AtomicBool::new(false));
    let stalled = Arc::new(AtomicBool::new(false));
    // Time spent waiting on the SERVER (a free slot, a slow first token) doesn't
    // count against the deadline: in a big swarm on a slow server the last agents
    // timed out having barely worked (W5). Measured from the engine's wait notices,
    // which beat every few seconds while it waits.
    let waited_ms = Arc::new(AtomicU64::new(0));
    // Last time the child emitted ANY event (ms on a shared monotonic clock). The
    // sink below bumps it; the watcher reads it to catch a silent child.
    let epoch = std::time::Instant::now();
    let last_event = Arc::new(AtomicU64::new(0));
    let watcher = {
        let (own, batch, stop, timed_out, stalled, last_event, waited_ms) = (
            own.clone(),
            batch_cancel.clone(),
            user_stop.clone(),
            timed_out.clone(),
            stalled.clone(),
            last_event.clone(),
            waited_ms.clone(),
        );
        tokio::spawn(async move {
            let deadline = timeout.map(|d| tokio::time::Instant::now() + d);
            loop {
                if batch.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed) {
                    own.store(true, Ordering::Relaxed);
                    return;
                }
                let paused =std::time::Duration::from_millis(waited_ms.load(Ordering::Relaxed));
                if deadline.is_some_and(|d| tokio::time::Instant::now() >= d + paused) {
                    timed_out.store(true, Ordering::Relaxed);
                    own.store(true, Ordering::Relaxed);
                    return;
                }
                let silent_ms = (epoch.elapsed().as_millis() as u64).saturating_sub(last_event.load(Ordering::Relaxed));
                if silent_ms >= CHILD_STALL.as_millis() as u64 {
                    stalled.store(true, Ordering::Relaxed);
                    own.store(true, Ordering::Relaxed);
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
        })
    };
    let tap = {
        let (last_event, waited_ms) = (last_event.clone(), waited_ms.clone());
        move |e: HeadlessEvent| {
            let now = epoch.elapsed().as_millis() as u64;
            let prev = last_event.swap(now, Ordering::Relaxed);
            if let HeadlessEvent::Notice { message } = &e {
                if is_server_wait_notice(message) {
                    waited_ms.fetch_add(now.saturating_sub(prev), Ordering::Relaxed);
                }
            }
            sink(e);
        }
    };
    // With a deadline, a hard tokio abort backstops the cooperative stop (`dur +
    // grace`). WITHOUT one (run-to-completion), there is NO hard cap: a productive
    // child runs as long as it keeps emitting; only going silent (the stall
    // watcher setting `own`) stops it, cooperatively, keeping its partial work.
    // The hard abort only backstops the cooperative stop, so it allows for the
    // pauses above (a child may legitimately run well past `dur` while waiting).
    let run = async {
        match timeout {
            Some(dur) => tokio::time::timeout(dur * 3 + TIMEOUT_GRACE, child_run(&cfg, prompt, tap))
                .await
                .map_err(|_| ()),
            None => Ok(child_run(&cfg, prompt, tap).await),
        }
    };
    // Stopping one agent is bounded however deaf its current step is: its parent and
    // its siblings may be waiting on it, with nobody watching a clock. Dropping the
    // run loses its report, not what it started (its stop flag stays set).
    let out = tokio::select! {
        out = run => out,
        _ = user_stop_grace_over(user_stop) => {
            log::warn!("[orchestrate] a stopped agent didn't end within {}s; dropping it", USER_STOP_GRACE.as_secs());
            own.store(true, Ordering::Relaxed);
            Ok(cancelled_outcome())
        }
    };
    watcher.abort();
    match out {
        Ok(mut o) => {
            if batch_cancel.load(Ordering::Relaxed) || user_stop.load(Ordering::Relaxed) {
                // A Stop, not a timeout: leave its own error.
            } else if stalled.load(Ordering::Relaxed) {
                o.error = Some(format!("stalled — no activity for {}s", CHILD_STALL.as_secs()));
            } else if timed_out.load(Ordering::Relaxed) {
                o.error = Some(format!("timed out after {}s", timeout.map_or(0, |d| d.as_secs())));
            }
            o
        }
        // Only reachable with a deadline (the None arm is infallible).
        Err(()) => timed_out_outcome(timeout.unwrap_or(CHILD_STALL)),
    }
}

/// How long a stopped agent gets to end by itself before it is dropped. It normally
/// takes under a second: the run checks its flag every 150 ms and a shell command is
/// killed on the next check.
const USER_STOP_GRACE: std::time::Duration =
    if cfg!(test) { std::time::Duration::from_millis(600) } else { std::time::Duration::from_secs(15) };

/// Returns once `user_stop` has been set for [`USER_STOP_GRACE`].
async fn user_stop_grace_over(user_stop: &AtomicBool) {
    while !user_stop.load(Ordering::Relaxed) {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    tokio::time::sleep(USER_STOP_GRACE).await;
}

/// What a child does: [`run_headless`], or in a unit test a stand-in (the loop has no
/// seam for a fake model, see the note at the end of `engine/mod.rs`).
async fn child_run(cfg: &HeadlessConfig, prompt: &str, sink: impl FnMut(HeadlessEvent) + Send) -> HeadlessOutcome {
    #[cfg(test)]
    if let Some(fake) = stop_tests::fake_child(cfg, prompt).await {
        return fake;
    }
    run_headless(cfg, prompt, sink).await
}

/// A sub-agent's error once the USER stopped it alone. What the model reads, in the
/// result it gets for that agent.
pub(crate) const USER_STOPPED: &str =
    "stopped by the user. Don't run this agent again or redo its work unless the user asks; carry on without it and say so in your answer";

/// The stop flag of every sub-agent now running, by the id the UI knows it by (the
/// `index` of its events, unique per process).
fn agent_stops() -> &'static std::sync::Mutex<std::collections::HashMap<usize, Arc<AtomicBool>>> {
    static STOPS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<usize, Arc<AtomicBool>>>> = std::sync::OnceLock::new();
    STOPS.get_or_init(Default::default)
}

/// Keeps one agent stoppable while it lives.
struct StoppableAgent(usize);

impl StoppableAgent {
    fn register(id: usize, stop: Arc<AtomicBool>) -> Self {
        agent_stops().lock().unwrap_or_else(|p| p.into_inner()).insert(id, stop);
        Self(id)
    }
}

impl Drop for StoppableAgent {
    fn drop(&mut self) {
        agent_stops().lock().unwrap_or_else(|p| p.into_inner()).remove(&self.0);
    }
}

/// The stop flag a run gives its fan-outs. It follows the run's own flag (with the
/// app's reason, when the app stopped it) and trips by itself when the run ends,
/// however it ends: an error ended runs while background agents worked on, unseen,
/// with nowhere left to report to.
pub(crate) struct FanoutStop {
    flag: Arc<AtomicBool>,
    parent: Option<Arc<AtomicBool>>,
}

impl FanoutStop {
    pub(crate) fn new(parent: Option<Arc<AtomicBool>>) -> Self {
        let flag = Arc::new(AtomicBool::new(false));
        if let Some(parent) = parent.clone() {
            let f = flag.clone();
            tokio::spawn(async move {
                while !f.load(Ordering::SeqCst) {
                    if parent.load(Ordering::SeqCst) {
                        follow(&parent, &f);
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                }
            });
        }
        Self { flag, parent }
    }

    pub(crate) fn flag(&self) -> Arc<AtomicBool> {
        self.flag.clone()
    }
}

/// Trip `flag` the way `parent` was tripped: with the app's reason, or plainly.
fn follow(parent: &Arc<AtomicBool>, flag: &Arc<AtomicBool>) {
    match crate::cancel::reason_of(parent) {
        Some(why) => crate::cancel::stop_because(flag, why),
        None => flag.store(true, Ordering::SeqCst),
    }
}

impl Drop for FanoutStop {
    fn drop(&mut self) {
        if self.flag.load(Ordering::SeqCst) {
            return;
        }
        match &self.parent {
            Some(p) if p.load(Ordering::SeqCst) => follow(p, &self.flag),
            _ => crate::cancel::stop_because(&self.flag, "the chat's run had ended"),
        }
    }
}

/// The user stops ONE sub-agent: its parent run and the other agents go on, and the
/// parent gets [`USER_STOPPED`] as this agent's result. `true` if it was running and
/// is now stopping; `false` for an agent that has ended or never existed here.
pub fn stop_agent(id: usize) -> bool {
    let stop = agent_stops().lock().unwrap_or_else(|p| p.into_inner()).get(&id).cloned();
    stop.is_some_and(|s| {
        log::info!("[orchestrate] the user stopped agent {id}");
        s.store(true, Ordering::SeqCst);
        true
    })
}

/// The engine's notices while it waits on the server rather than working: a free
/// slot, a slow first token, a retry back-off.
fn is_server_wait_notice(message: &str) -> bool {
    ["Waiting for a free slot", "slow to respond", "Retrying"].iter().any(|w| message.contains(w))
}

/// What a failed or stopped child got done, for its result row: its last reply,
/// else everything it said along the way. Empty when it said nothing.
pub(crate) fn partial_work(o: &HeadlessOutcome) -> String {
    let said = if o.final_reply.trim().is_empty() { &o.turn_text } else { &o.final_reply };
    cap_chars(said.trim(), 4000)
}

/// One word for how a child ended, the same in every fan-out tool's result.
pub(crate) fn child_status(o: &HeadlessOutcome) -> &'static str {
    match o.error.as_deref() {
        None if o.stopped_early.is_some() => "partial",
        None => "completed",
        Some("cancelled") => "stopped",
        Some(USER_STOPPED) => "stopped_by_user",
        Some(e) if e.starts_with("timed out") => "timed_out",
        Some(e) if e.starts_with("stalled") => "timed_out",
        Some(_) => "failed",
    }
}

/// Added to a fan-out's note after the count of agents the user stopped.
const USER_STOPPED_NOTE: &str =
    "stopped by the USER on purpose (status `stopped_by_user`): don't run them again or redo their work unless the user asks; say so in your answer.";

/// Appended to every sub-agent's task: where its result goes.
/// "Unless this task explicitly asks for a file" read, to a sub-agent told to fix
/// or build something, as "don't edit": it reported a plan instead of doing the
/// work. The scope and blocker lines are for the agents that did their own thing.
pub(crate) const CHILD_REPLY_RULE: &str = "\n\n[You are a sub-agent with ONE task: do all of it, and only it. \
Your final reply is your result (the agent that started you collects it), so put what you found or changed \
there, plainly. Change files when the task is to change them; never write extra files of your own (notes, \
reports, copies of your answer), never download anything the task didn't ask for, and never use a browser \
to save a file. If something blocks you, stop and say what blocked you and what you tried, rather than \
working around the task.]";

/// Run `tasks` through ≤`max_agents` concurrent agents; return outcomes indexed
/// by INPUT position. `cancel` stops everything at the next iteration boundary.
/// `on_event` is shared across agents (so it must be `Send + Sync`).
pub async fn orchestrate(
    tasks: Vec<OrchTask>,
    max_agents: usize,
    cancel: Arc<AtomicBool>,
    on_event: Arc<dyn Fn(OrchEvent) + Send + Sync>,
) -> Vec<HeadlessOutcome> {
    let cap = max_agents.clamp(1, 10);
    let sem = Arc::new(tokio::sync::Semaphore::new(cap));
    let running = Arc::new(AtomicUsize::new(0));
    let n = tasks.len();
    // The UI keys its sub-agent cards by the EVENT index. Numbering from 0 on
    // every call made a second fan-out (or each AgentSwarm wave) overwrite the
    // first one's cards, so ten agents looked like one or two. Event ids are
    // unique per process; results are still slotted by input position.
    // They also start from the launch time: chats keep their cards keyed by these
    // ids, so numbering from 0 after a restart put a new fan-out's cards on an old
    // message that had used the same numbers. Seconds x 1000 stays far below the
    // 2^53 a JS number holds exactly.
    static NEXT_AGENT_ID: std::sync::LazyLock<AtomicUsize> = std::sync::LazyLock::new(|| {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as usize)
            .unwrap_or(0);
        AtomicUsize::new(secs.saturating_mul(1000))
    });
    let id_base = NEXT_AGENT_ID.fetch_add(n, Ordering::Relaxed);

    let mut handles = Vec::with_capacity(n);
    for (index, mut task) in tasks.into_iter().enumerate() {
        // Orchestrated agents never touch the global CWD + share the cancel flag,
        // and CANNOT fan out further (one level of orchestration only).
        task.config.set_process_cwd = false;
        task.config.cancel = Some(cancel.clone());
        task.config.allow_spawn = false;
        // Each sub-agent gets its OWN TaskList store so a parallel fan-out doesn't
        // write into (and clobber) the process-global store that backs the main
        // agent's plan + the desktop UI's task tracker.
        task.config.task_store = Some(Arc::new(crate::tasklist::TaskListStore::new()));
        task.prompt.push_str(CHILD_REPLY_RULE);
        let sem = sem.clone();
        let running = running.clone();
        let on_event = on_event.clone();
        let cancel_t = cancel.clone();
        // The container is task-local: carry it, or the child's commands run on the host.
        handles.push(tokio::spawn(crate::sandbox::docker::carry_container(async move {
            // Graceful instead of expect(): if the semaphore were ever closed we'd
            // rather treat this child as cancelled than panic the spawned task.
            let Ok(_permit) = sem.acquire().await else {
                return (index, cancelled_outcome());
            };
            wait_out_rate_limit(&cancel_t).await;
            if cancel_t.load(Ordering::Relaxed) {
                return (index, cancelled_outcome());
            }
            let r = running.fetch_add(1, Ordering::Relaxed) + 1;
            let label = task.label.clone();
            let slot = index;
            let index = id_base + slot;
            // Its own stop, from before the UI hears of it (see `stop_agent`).
            let user_stop = Arc::new(AtomicBool::new(false));
            let _stoppable = StoppableAgent::register(index, user_stop.clone());
            let halted = || cancel_t.load(Ordering::Relaxed) || user_stop.load(Ordering::Relaxed);
            on_event(OrchEvent::Started {
                index,
                label: label.clone(),
                running: r,
                group: id_base,
                task: lead(&task.prompt, 280),
            });

            // A per-task timeout fails only THIS child (the batch keeps going);
            // no timeout = run to completion (SpawnAgents / Workflow behavior).
            let mut outcome = run_child(&task.config, &task.prompt, task.timeout, &cancel_t, &user_stop, child_sink(on_event.clone(), index, label.clone())).await;
            // The server couldn't answer: wait, then resume the SAME agent from its
            // own history (its reads and edits are kept), a bounded number of times.
            let mut resumes = 0u32;
            while server_trouble(&outcome) && resumes < SERVER_RESUMES && !halted() {
                resumes += 1;
                let wait = SERVER_RESUME_WAIT * resumes;
                on_event(OrchEvent::Progress {
                    index,
                    label: label.clone(),
                    note: format!("waiting on the server · resuming in {}s ({resumes}/{SERVER_RESUMES})", wait.as_secs()),
                });
                let until = tokio::time::Instant::now() + wait;
                while tokio::time::Instant::now() < until && !halted() {
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                }
                if halted() {
                    break;
                }
                let mut cfg = task.config.clone();
                let resume_prompt = if outcome.messages.is_empty() {
                    task.prompt.clone() // it never got going: start it again
                } else {
                    cfg.seed_messages = Some(std::mem::take(&mut outcome.messages));
                    SERVER_RESUME_PROMPT.to_string()
                };
                outcome = run_child(&cfg, &resume_prompt, task.timeout, &cancel_t, &user_stop, child_sink(on_event.clone(), index, label.clone())).await;
            }
            if should_restart_child(&outcome, halted()) {
                on_event(OrchEvent::Progress {
                    index,
                    label: label.clone(),
                    note: "restarting after a failure (fresh agent)".to_string(),
                });
                let retry_prompt = restart_prompt(&task.prompt, &outcome);
                outcome = run_child(&task.config, &retry_prompt, task.timeout, &cancel_t, &user_stop, child_sink(on_event.clone(), index, label.clone())).await;
            }

            // Stopped by the user alone, and it didn't finish first: say so plainly,
            // as the result the parent reads. A whole-run Stop stays "cancelled".
            let stopped = outcome.error.is_some() && user_stop.load(Ordering::Relaxed) && !cancel_t.load(Ordering::Relaxed);
            if stopped {
                outcome.error = Some(USER_STOPPED.to_string());
                outcome.error_code = None;
            }
            running.fetch_sub(1, Ordering::Relaxed);
            on_event(OrchEvent::Finished {
                index,
                label,
                ok: outcome.error.is_none() && outcome.stopped_early.is_none(),
                stopped,
                iterations: outcome.iterations,
                summary: lead(outcome.error.as_deref().unwrap_or(&outcome.final_reply), 400),
                outcome: child_status(&outcome),
            });
            (slot, outcome)
        })));
    }

    // Aggregate by INPUT index — ordered results regardless of finish order.
    let mut slots: Vec<Option<HeadlessOutcome>> = (0..n).map(|_| None).collect();
    for h in handles {
        if let Ok((index, outcome)) = h.await {
            slots[index] = Some(outcome);
        }
    }
    slots
        .into_iter()
        .map(|o| {
            o.unwrap_or_else(|| HeadlessOutcome {
                final_reply: String::new(),
                turn_text: String::new(),
                tool_calls: vec![],
                iterations: 0,
                lines_added: 0,
                lines_removed: 0,
                files_changed: 0,
                messages: vec![],
                error: Some("agent task panicked".to_string()),
                context_tokens: None,
                error_code: None,
                limit: None,
                unread_steer: None,
                stopped_early: None,
                steer_marks: Vec::new(),
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// SpawnAgents — fan a parent agent's task out to parallel sub-agents.
// ---------------------------------------------------------------------------
//
// Shared by BOTH the interactive desktop loop and `run_headless`, so the way a
// parent agent spawns sub-agents is identical in-app and headless. The desktop
// passes an `on_event` that drives the live per-agent UI + the chat's cancel
// flag; headless passes one that logs progress. One level deep only (the
// sub-agent configs have `allow_spawn=false`, enforced in `orchestrate`).

/// Hard cap on the NUMBER of sub-tasks one `SpawnAgents` call may queue.
/// Concurrency is separately capped at 10 inside [`orchestrate`]; this bounds
/// the backlog so a confused model can't queue hundreds. Extra tasks are
/// dropped with a note (never silently).
pub const MAX_SPAWN_TASKS: usize = 20;

/// The parent context a fan-out inherits: sub-agents run the same model +
/// surface + working directory as the agent that spawned them.
pub struct SpawnParams {
    pub model: String,
    pub surface: ChatSurface,
    pub workdir: Option<PathBuf>,
    /// Max agents running at once (clamped to ≤10 by [`orchestrate`]).
    pub max_agents: usize,
    pub permission: PermissionMode,
    pub permission_handler: Option<PermissionHandler>,
    /// Who answers a site card on the user's signed-in browser. Under Bypass the
    /// handler above is gone and this is what asks; without it every browser
    /// call from a sub-agent was refused as "nobody is here to approve".
    pub site_approval: Option<PermissionHandler>,
    pub confine_to_workdir: bool,
    /// A child of a turn from another device waits out a lost network too.
    pub wait_for_network: bool,
    /// A sub-agent's edits are the chat's edits, for `/rewind`.
    pub edit_ledger: Option<crate::rewind::EditLedger>,
    /// What the parent's history has read: each child gets its own copy.
    pub outside_content: super::outside_content::OutsideContent,
    /// Parent's model completer. Propagated to every child so the web host's
    /// injected client reaches sub-agents (no keyring on a server).
    pub completer: Option<std::sync::Arc<dyn super::super::tools::completer::Completer>>,
    /// Parent's per-run semaphore. Propagated to every child so they count against
    /// the same user's concurrency quota instead of the global LoadGate.
    pub subcall_sem: Option<std::sync::Arc<tokio::sync::Semaphore>>,
    /// The parent's host/pack policy. A child is the same run acting through
    /// another agent: without this it could do what its parent is refused.
    pub tool_guard: Option<std::sync::Arc<dyn crate::tools::ToolGuard>>,
    /// The parent's tool observer: a child's tool calls are the run's too.
    pub tool_observer: Option<super::ToolObserver>,
    /// The parent's methods library: the child works for the same person.
    pub methods_dir: Option<std::path::PathBuf>,
    /// The parent's capability filter, so a child sees no more tools than it.
    pub tool_tags: Option<std::collections::HashSet<String>>,
    /// The parent's host/pack tools, so a child can use what its parent can.
    pub extra_tools: Vec<std::sync::Arc<dyn crate::tools::Tool>>,
    /// The parent's host versions of built-in tools.
    pub tool_overrides: Vec<std::sync::Arc<dyn crate::tools::Tool>>,
    /// The parent's run mode flags: a child of a manual-edit or plan run is
    /// bound by the same mode.
    pub edits_ask: bool,
    /// The parent's "these edits ask first": the child edits the same files.
    pub edit_asks_for: Option<super::EditAsks>,
    /// The parent's before-edit hook: the host keeps every patch.
    pub before_edit: Option<super::EditAsks>,
    pub read_only: bool,
    pub live_mode: Option<super::LiveMode>,
    /// The parent's sandbox install rule ([`HeadlessConfig::unattended_installs`]).
    pub unattended_installs: bool,
}

impl SpawnParams {
    /// The parent's model/surface/folder + its approval gate.
    pub(crate) fn from_parent(cfg: &HeadlessConfig, max_agents: usize) -> Self {
        Self {
            model: cfg.model.clone(),
            surface: cfg.surface,
            workdir: cfg.workdir.clone(),
            max_agents,
            permission: cfg.permission.clone(),
            permission_handler: cfg.permission_handler.clone(),
            site_approval: cfg.site_approval.clone(),
            confine_to_workdir: cfg.confine_to_workdir,
            wait_for_network: cfg.wait_for_network,
            edit_ledger: cfg.edit_ledger.clone(),
            outside_content: cfg.outside_content.clone(),
            completer: cfg.completer.clone(),
            subcall_sem: cfg.subcall_sem.clone(),
            tool_guard: cfg.tool_guard.clone(),
            tool_observer: cfg.tool_observer.clone(),
            methods_dir: cfg.methods_dir.clone(),
            tool_tags: cfg.tool_tags.clone(),
            extra_tools: cfg.extra_tools.clone(),
            tool_overrides: cfg.tool_overrides.clone(),
            edits_ask: cfg.edits_ask,
            edit_asks_for: cfg.edit_asks_for.clone(),
            before_edit: cfg.before_edit.clone(),
            read_only: cfg.read_only,
            live_mode: cfg.live_mode.clone(),
            unattended_installs: cfg.unattended_installs,
        }
    }

    /// Apply the inherited approval gate to a child's config. Called once per child:
    /// each gets its own outside-content flag, as it gets its own task store.
    pub(crate) fn gate(&self, mut c: HeadlessConfig) -> HeadlessConfig {
        c.permission = self.permission.clone();
        c.permission_handler = self.permission_handler.clone();
        c.site_approval = self.site_approval.clone();
        c.confine_to_workdir = self.confine_to_workdir;
        c.wait_for_network = self.wait_for_network;
        c.edit_ledger = self.edit_ledger.clone();
        c.outside_content = self.outside_content.child();
        // Multi-tenant: sub-agents must share the parent's model client so the
        // web host's injected completer reaches every child (no keyring on a server).
        c.completer = self.completer.clone();
        // Per-run concurrency gate: sub-agents count against the same user's quota.
        c.subcall_sem = self.subcall_sem.clone();
        // Host/pack policy, capability filter and tools: the child is bound by
        // the same rules as its parent, and has the same tools to work with.
        c.tool_guard = self.tool_guard.clone();
        c.tool_observer = self.tool_observer.clone();
        c.methods_dir = self.methods_dir.clone();
        c.tool_tags = self.tool_tags.clone();
        c.extra_tools = self.extra_tools.clone();
        c.tool_overrides = self.tool_overrides.clone();
        c.edits_ask = self.edits_ask;
        c.edit_asks_for = self.edit_asks_for.clone();
        c.before_edit = self.before_edit.clone();
        c.read_only = self.read_only;
        c.live_mode = self.live_mode.clone();
        c.unattended_installs = self.unattended_installs;
        c
    }
}

/// Parse a `SpawnAgents` tool call's `args`, fan the subtasks out through
/// [`orchestrate`], and format the ordered outcomes into a [`ToolResult`] the
/// parent reads to synthesize its answer. `cancel` is the parent's cancel flag
/// (so the user's Stop kills every sub-agent); `on_event` streams live progress.
///
/// Returns a boxed `Send` future on purpose: `run_headless` (which orchestrate
/// drives) intercepts `SpawnAgents` and calls back here, forming a
/// run_headless → run_spawn_agents → orchestrate → run_headless cycle the
/// compiler can't prove `Send`/sized as plain `async fn`s. The explicit
/// `Pin<Box<dyn Future + Send>>` return is the asserted-`Send` `dyn` leaf that
/// breaks the cycle (the same trick `#[async_recursion]` applies). At runtime
/// the cycle never executes — orchestrated sub-agents have `allow_spawn=false`.
/// Pull the sub-task list out of `SpawnAgents` args, tolerating the shapes models
/// actually emit rather than only the documented one.
///
/// Measured live (`s7`): the model failed this call **4 times in a row**, then
/// switched to `AgentSwarm` and failed **4 more**, before giving up on parallelism
/// and doing the work itself — 8 wasted calls and ~130s. The strict parser
/// accepted only `{"tasks": [ … ]}` and rejected everything else with a message
/// that did not even echo what was sent.
///
/// This mirrors the precedent already in this codebase: `Glob`'s
/// `PatternsOrSingle` exists for exactly this reason ("models often emit the
/// single-string form even though our hint shows an array"). Accepts:
///   - the canonical `tasks`, plus the aliases models reach for
///   - a single object instead of a list (one sub-agent)
///   - a bare array at the top level
///
/// Item-level tolerance lives in [`spawn_task_prompt`].
pub(crate) fn spawn_task_list(args: &serde_json::Value) -> Option<Vec<serde_json::Value>> {
    const KEYS: &[&str] = &["tasks", "agents", "subtasks", "sub_tasks", "items", "prompts"];
    // A bare array passed as the whole argument object.
    if let Some(a) = args.as_array() {
        return (!a.is_empty()).then(|| a.clone());
    }
    // DOUBLE-ENCODED list. Observed live (`s7e`), the model sent:
    //
    //   {"agents": "[{\"prompt\": \"…\"}, {\"prompt\": \"…\"}, …]"}
    //
    // — the array JSON-encoded as a STRING. OpenAI-style tool calls already
    // stringify `arguments`, so a nested array getting stringified a second time
    // is a routine model slip. Treating that string as one prompt is the WORST
    // outcome: it silently turns a 4-way fan-out into a single sub-agent that
    // receives all four instructions concatenated, and the caller is told
    // "1/1 succeeded". Decode it before anything else can misread it.
    for k in KEYS {
        if let Some(raw) = args.get(k).and_then(|v| v.as_str()) {
            let t = raw.trim();
            if t.starts_with('[') || t.starts_with('{') {
                if let Ok(decoded) = serde_json::from_str::<serde_json::Value>(t) {
                    if let Some(inner) = spawn_task_list(&decoded) {
                        return Some(inner);
                    }
                    // A lone decoded task object.
                    if spawn_task_prompt(&decoded).is_some() {
                        return Some(vec![decoded]);
                    }
                }
            }
        }
    }
    for k in KEYS {
        match args.get(k) {
            Some(serde_json::Value::Array(a)) if !a.is_empty() => return Some(a.clone()),
            // An object here is either ONE unwrapped task, or a MAP of tasks
            // (`{"a": {...}, "b": {...}}`). Collapsing a map to one task would
            // silently turn a 4-way fan-out into a 1-way one — worse than
            // failing, because the caller believes it parallelized. Distinguish
            // by whether the object itself looks like a task.
            Some(serde_json::Value::Object(o)) => {
                let v = serde_json::Value::Object(o.clone());
                if spawn_task_prompt(&v).is_some() {
                    return Some(vec![v]);
                }
                let expanded: Vec<serde_json::Value> = o
                    .values()
                    .filter(|inner| spawn_task_prompt(inner).is_some())
                    .cloned()
                    .collect();
                if !expanded.is_empty() {
                    return Some(expanded);
                }
            }
            Some(v @ serde_json::Value::String(_)) => return Some(vec![v.clone()]),
            _ => {}
        }
    }
    None
}

/// The prompt for one sub-task, accepting a plain string item or any of the
/// field names models use for "the instruction".
///
/// The strict version read only `prompt` on an object and silently `continue`d
/// otherwise — so a list of plain strings parsed as zero runnable tasks and
/// surfaced as the misleading "every `tasks` item needs a non-empty `prompt`".
pub(crate) fn spawn_task_prompt(t: &serde_json::Value) -> Option<String> {
    const KEYS: &[&str] = &["prompt", "task", "instruction", "description", "goal"];
    if let Some(s) = t.as_str() {
        let s = s.trim();
        return (!s.is_empty()).then(|| s.to_string());
    }
    for k in KEYS {
        if let Some(s) = t.get(k).and_then(|v| v.as_str()) {
            let s = s.trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

pub fn run_spawn_agents<'a>(
    parent: &'a SpawnParams,
    args: &'a serde_json::Value,
    cancel: Arc<AtomicBool>,
    on_event: Arc<dyn Fn(OrchEvent) + Send + Sync>,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = crate::tools::ToolResult> + Send + 'a>,
> {
    use crate::tools::ToolResult;

    Box::pin(async move {
    let err = |msg: &str| ToolResult {
        name: "SpawnAgents".to_string(),
        ok: false,
        data: serde_json::json!({ "error": msg }),
    };

    // Parse `tasks: [{ label?, prompt }]` — TOLERANTLY. See `spawn_task_list`.
    let Some(raw_tasks) = spawn_task_list(args) else {
        return err(&format!(
            "SpawnAgents needs a `tasks` array, each item `{{\"label\": \"...\", \"prompt\": \"...\"}}`. Received: {}",
            serde_json::to_string(args).unwrap_or_else(|_| "<unserializable>".into())
                .chars().take(400).collect::<String>()
        ));
    };
    log::info!(
        "[SpawnAgents] raw args: {}",
        serde_json::to_string(args).unwrap_or_default().chars().take(1200).collect::<String>()
    );
    let mut tasks: Vec<OrchTask> = Vec::new();
    let mut dropped = 0usize;
    // Items we could not read a prompt out of. These used to vanish silently: a
    // 4-task call where 3 items were unreadable ran ONE sub-agent and reported
    // "1/1 succeeded", so the caller believed it had fanned out. Counted and
    // surfaced instead — a fan-out that quietly became a single agent is a
    // correctness problem, not a cosmetic one.
    let mut unreadable = 0usize;
    for (i, t) in raw_tasks.iter().enumerate() {
        let prompt = spawn_task_prompt(t);
        let Some(prompt) = prompt.as_deref() else {
            unreadable += 1;
            log::warn!(
                "[SpawnAgents] task {i} has no readable prompt; shape: {}",
                serde_json::to_string(t).unwrap_or_default().chars().take(200).collect::<String>()
            );
            continue;
        };
        if tasks.len() >= MAX_SPAWN_TASKS {
            dropped += 1;
            continue;
        }
        let label = t
            .get("label")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("agent {}", i + 1));
        let config = parent.gate(HeadlessConfig::new(parent.model.clone(), parent.surface)
            .with_mode(ToolMode::FullAgent)
            .with_workdir(parent.workdir.clone())
            .without_process_cwd());
        let prompt = format!(
            "{prompt}\n\n[Check everything yourself with your tools \u{2014} if this brief states an \
             expected value or answer, treat it as a guess to verify, not a fact to repeat.]"
        );
        tasks.push(OrchTask { label, config, prompt, timeout: None });
    }

    if tasks.is_empty() {
        return err("No runnable sub-tasks: every `tasks` item needs a non-empty `prompt`.");
    }
    let labels: Vec<String> = tasks.iter().map(|t| t.label.clone()).collect();
    let n = tasks.len();
    log::info!(
        "[SpawnAgents] parsed {n} runnable task(s) from {} item(s); {unreadable} unreadable, {dropped} over cap",
        raw_tasks.len()
    );

    let outcomes = orchestrate(tasks, parent.max_agents, cancel, on_event).await;

    // Format ordered results so the parent can synthesize. Each sub-agent's
    // final natural-language reply is the payload it returns to the parent.
    let agents: Vec<serde_json::Value> = outcomes
        .iter()
        .enumerate()
        .map(|(i, o)| {
            serde_json::json!({
                "index": i + 1,
                "label": labels.get(i).cloned().unwrap_or_default(),
                "status": child_status(o),
                "ok": o.error.is_none() && o.stopped_early.is_none(),
                // A failed child's partial work too, not just its error.
                "result": if o.error.is_none() { o.final_reply.clone() } else { partial_work(o) },
                "error": o.error.clone().or_else(|| o.stopped_early.as_ref().map(|w| format!("stopped early: {w}"))),
                "iterations": o.iterations,
                "files_changed": o.files_changed,
                "lines_added": o.lines_added,
                "lines_removed": o.lines_removed,
            })
        })
        .collect();
    let succeeded = outcomes.iter().filter(|o| child_status(o) == "completed").count();
    let partial = outcomes.iter().filter(|o| child_status(o) == "partial").count();
    let by_user = outcomes.iter().filter(|o| child_status(o) == "stopped_by_user").count();

    let mut note = format!(
        "{succeeded}/{n} sub-agents completed{}. Read each result below and \
         SYNTHESIZE them into your own reply — summarize what was done, reconcile \
         any conflicts, and surface failures. Do NOT just relay them verbatim.",
        if partial > 0 { format!(" ({partial} more stopped early: their result is what they finished)") } else { String::new() }
    );
    if by_user > 0 {
        note.push_str(&format!(" {by_user} {USER_STOPPED_NOTE}"));
    }
    if dropped > 0 {
        note.push_str(&format!(
            " NOTE: {dropped} extra task(s) over the {MAX_SPAWN_TASKS}-task cap were not run."
        ));
    }
    // Tell the model its fan-out silently shrank, so it can retry the missing
    // pieces or say so — rather than reporting a parallel run that never happened.
    if unreadable > 0 {
        note.push_str(&format!(
            " WARNING: {unreadable} of the {} task(s) you sent had no readable `prompt` and were NOT run, so this fan-out was narrower than you asked for. Each task must be an object with a non-empty `prompt` string (or a plain string). Re-send the missing ones if their work still matters.",
            raw_tasks.len()
        ));
    }

    ToolResult {
        name: "SpawnAgents".to_string(),
        // Not a success when nothing came back (every child failed or stopped). An
        // agent the user stopped isn't a failure to work around.
        ok: succeeded + partial + by_user > 0,
        data: serde_json::json!({ "agents": agents, "note": note }),
    }
    }) // end Box::pin(async move { ... })
}

// ---------------------------------------------------------------------------
// AgentSwarm — map ONE prompt template over a LIST of items (one sub-agent each).
// ---------------------------------------------------------------------------
//
// SpawnAgents takes N hand-written prompts; AgentSwarm takes one template with a
// `{{item}}` placeholder + an `items[]` list and renders one sub-agent per item.
// It reuses `orchestrate` (capped fan-out) and adds: templating/validation
// (`tools::agent_swarm::build_swarm_specs`), a per-child model override, a
// per-task timeout, and the `<agent_swarm_result>` envelope with per-item
// agent_ids. `resume_agent_ids` re-runs a stored child seeded with its history
// (Phase 2, via the process-global SUBAGENT_STORE below).

pub const SWARM_CONCURRENCY: usize = 10;

/// Per-child wall-clock cap (the CLI's default subagent timeout). One stuck item
/// fails alone; the rest of the swarm keeps going.
const SWARM_TASK_TIMEOUT_SECS: u64 = 30 * 60;

// --- Session sub-agent store (for AgentSwarm resume) --------------------------
//
// A swarm child's history dies when its `run_headless` returns, so to RESUME one
// in a LATER turn (a fresh `run_headless`) we stash each child's `messages` +
// `item` under its `agent_id` here. Process-global = in-session (cleared on app
// restart; "not durable across restarts" is the v1 contract). Bounded FIFO so a
// long session can't grow it without limit.

/// Max stored sub-agents. Old entries evict FIFO once exceeded.
/// Per-process cap on stored resumable sub-agent states.
/// 256 was designed for a single desktop user. 65_536 supports 10k+ concurrent
/// users each running ~6 sub-agents before the oldest states start evicting.
pub(crate) const SUBAGENT_STORE_CAP: usize = 65_536;

#[derive(Clone)]
pub(crate) struct StoredSubagent {
    pub(crate) item: Option<String>,
    pub(crate) messages: Vec<ChatMessage>,
}

struct SubagentStoreInner {
    map: std::collections::HashMap<String, StoredSubagent>,
    order: std::collections::VecDeque<String>,
}

fn subagent_store() -> &'static std::sync::Mutex<SubagentStoreInner> {
    static STORE: std::sync::OnceLock<std::sync::Mutex<SubagentStoreInner>> =
        std::sync::OnceLock::new();
    STORE.get_or_init(|| {
        std::sync::Mutex::new(SubagentStoreInner {
            map: std::collections::HashMap::new(),
            order: std::collections::VecDeque::new(),
        })
    })
}

/// Stash (or update) a sub-agent's resumable state by id. New ids evict the
/// oldest once the cap is exceeded; updating an existing id keeps its position.
pub(crate) fn store_subagent(id: &str, item: Option<String>, messages: Vec<ChatMessage>) {
    if messages.is_empty() {
        return; // nothing to resume from (never-started / empty run)
    }
    let mut s = subagent_store().lock().unwrap();
    if !s.map.contains_key(id) {
        s.order.push_back(id.to_string());
        while s.order.len() > SUBAGENT_STORE_CAP {
            if let Some(old) = s.order.pop_front() {
                s.map.remove(&old);
            }
        }
    }
    s.map.insert(id.to_string(), StoredSubagent { item, messages });
}

/// Look up a stored sub-agent by id (clones it out).
pub(crate) fn get_subagent(id: &str) -> Option<StoredSubagent> {
    subagent_store().lock().unwrap().map.get(id).cloned()
}

/// Map a swarm's `subagent_type` hint to a tool profile (allowlist). A few
/// well-known explore/review roles get a READ-ONLY toolset — no write / edit /
/// shell — so an audit or review swarm physically can't mutate the tree; every
/// other type (incl. none) gets the full FullAgent toolset. Advisory: an unknown
/// type just means "full".
pub(crate) fn swarm_profile_allowlist(subagent_type: Option<&str>) -> Option<std::collections::HashSet<String>> {
    let t = subagent_type?.to_lowercase();
    const READ_ONLY: &[&str] = &[
        "explore", "research", "read", "readonly", "read-only", "audit", "review",
        "inspect", "analyz", "analys", "scout",
    ];
    if READ_ONLY.iter().any(|k| t.contains(k)) {
        Some(
            ["FileRead", "ListDir", "Glob", "Grep", "CodeMap", "WebSearch", "WebFetch", "Chart", "Diagnose"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        )
    } else {
        None
    }
}

/// Appended to a read-only child's task, so it knows its limits up front.
const READ_ONLY_NOTE: &str = "\n\n[You have READ-ONLY tools (read, search, map, web). You cannot write or edit files: put your whole result in your final reply — the agent that started you collects it.]";

/// Does a task ask for a file to be written (a deliverable on disk, not an
/// answer)? A write/save/create/edit verb AND something file-like: a file
/// extension or the word "file".
pub(crate) fn task_writes_files(prompt: &str) -> bool {
    let p = prompt.to_lowercase();
    let words: Vec<&str> = p.split(|c: char| !c.is_alphanumeric() && c != '.' && c != '_' && c != '-').filter(|w| !w.is_empty()).collect();
    const VERBS: &[&str] = &["write", "writes", "save", "create", "append", "edit", "patch", "modify", "update", "fix", "generate"];
    let verb = words.iter().any(|w| VERBS.contains(w));
    let file_like = p.contains(" file") || words.iter().any(|w| {
        w.rsplit_once('.').is_some_and(|(stem, ext)| !stem.is_empty() && (1..=5).contains(&ext.len()) && ext.chars().all(|c| c.is_ascii_alphabetic()))
    });
    verb && file_like
}

const TERSE_SUMMARY_CHARS: usize = 200;

fn is_contentless_handoff(reply: &str) -> bool {
    const FILLER: &[&str] = &[
        "done", "completed", "complete", "finished", "ok", "okay", "task", "the", "is", "it", "all",
        "success", "successfully", "i", "have", "has", "been", "see", "above", "result", "results",
        "here", "are", "my", "work", "now", "and", "as", "requested", "this", "was",
    ];
    reply
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .all(|w| FILLER.contains(&w.to_lowercase().as_str()))
}
const TERSE_EXPAND_PROMPT: &str =
    "Your handoff was very brief. In 2-4 sentences, expand it for the coordinator: \
     what did you actually find or do, the concrete specifics (files / functions / \
     values), and anything they should watch for. Don't just repeat your last line \
     \u{2014} give the substance. Just the summary, no tool calls.";

/// Parse + validate an `AgentSwarm` call, fan the rendered items out through
/// [`orchestrate`] (capped, per-task timeout), and format the per-item
/// `<agent_swarm_result>` envelope. Boxed `Send` future for the same reason as
/// [`run_spawn_agents`].
pub fn run_agent_swarm<'a>(
    parent: &'a SpawnParams,
    args: &'a serde_json::Value,
    cancel: Arc<AtomicBool>,
    on_event: Arc<dyn Fn(OrchEvent) + Send + Sync>,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = crate::tools::ToolResult> + Send + 'a>,
> {
    use crate::tools::agent_swarm::{build_swarm_specs, format_swarm_envelope, SwarmChildResult};
    use crate::tools::ToolResult;

    Box::pin(async move {
        // What the model sent, so a rejection can be diagnosed from the log
        // (the owner's audit could not be: only SpawnAgents logged its args).
        log::info!(
            "[AgentSwarm] raw args: {}",
            serde_json::to_string(args).unwrap_or_default().chars().take(1500).collect::<String>()
        );
        let plan = match build_swarm_specs(args, || {
            format!(
                "sw-{}",
                uuid::Uuid::new_v4().simple().to_string().chars().take(8).collect::<String>()
            )
        }) {
            Ok(p) => p,
            Err(msg) => {
                return ToolResult {
                    name: "AgentSwarm".to_string(),
                    ok: false,
                    data: serde_json::json!({ "error": msg }),
                };
            }
        };

        // Per-child model: the swarm's override, else inherit the parent's model.
        let child_model = plan.model.clone().unwrap_or_else(|| parent.model.clone());
        let timeout = std::time::Duration::from_secs(SWARM_TASK_TIMEOUT_SECS);
        // subagent_type → tool profile: explore/review roles run READ-ONLY.
        let profile = swarm_profile_allowlist(plan.subagent_type.as_deref());
        let build_config = |seed: Option<Vec<ChatMessage>>, allow: Option<&std::collections::HashSet<String>>| {
            let mut c = parent.gate(HeadlessConfig::new(child_model.clone(), parent.surface)
                .with_mode(ToolMode::FullAgent)
                .with_workdir(parent.workdir.clone())
                .without_process_cwd());
            if let Some(allow) = allow {
                c = c.with_tool_allowlist(allow.clone());
            }
            if let Some(msgs) = seed {
                c = c.with_seed_messages(msgs);
            }
            c
        };

        // Ordered task list: RESUMES first (seeded with each stored child's
        // history), then NEW items. `meta` runs parallel to `tasks` so we can map
        // outcomes back to (agent_id, item) for storing + the envelope. A resume
        // id that isn't in the store can't run → recorded as a failed row.
        let mut tasks: Vec<OrchTask> = Vec::new();
        let mut meta: Vec<(String, Option<String>)> = Vec::new();
        let mut unknown_resumes: Vec<String> = Vec::new();

        for r in &plan.resumes {
            match get_subagent(&r.agent_id) {
                Some(stored) => {
                    let label = stored.item.clone().unwrap_or_else(|| r.agent_id.clone());
                    tasks.push(OrchTask {
                        label,
                        config: build_config(Some(stored.messages.clone()), profile.as_ref()),
                        prompt: r.prompt.clone(),
                        timeout: Some(timeout),
                    });
                    meta.push((r.agent_id.clone(), stored.item.clone()));
                }
                None => unknown_resumes.push(r.agent_id.clone()),
            }
        }
        for spec in &plan.specs {
            let label = spec.item.clone().unwrap_or_else(|| spec.agent_id.clone());
            let (allow, prompt) = match profile.as_ref() {
                Some(_) if task_writes_files(&spec.prompt) => {
                    log::info!("[AgentSwarm] {label}: task asks to write a file — giving it write tools despite the read-only type");
                    (None, spec.prompt.clone())
                }
                Some(p) => (Some(p), format!("{}{READ_ONLY_NOTE}", spec.prompt)),
                None => (None, spec.prompt.clone()),
            };
            tasks.push(OrchTask {
                label,
                config: build_config(None, allow),
                prompt,
                timeout: Some(timeout),
            });
            meta.push((spec.agent_id.clone(), spec.item.clone()));
        }

        let mut outcomes =
            orchestrate(tasks, SWARM_CONCURRENCY, cancel.clone(), on_event.clone()).await;

        // Terse-summary expansion: a child that DID work (used tools) but handed
        // back < TERSE_SUMMARY_CHARS gets ONE follow-up turn to expand — so a
        // swarm doesn't lose substance to a curt "done". Bounded to one extra
        // turn, only for terse tool-using completions (a short no-tool reply is
        // likely a genuine short answer, left alone). The expansion is ChatOnly
        // (summarize its own history; no more tools), and only REPLACES the reply
        // if it actually came back longer.
        let terse: Vec<usize> = outcomes
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                o.error.is_none()
                    && !o.tool_calls.is_empty()
                    && o.final_reply.chars().count() < TERSE_SUMMARY_CHARS
                    && is_contentless_handoff(&o.final_reply)
            })
            .map(|(i, _)| i)
            .collect();
        if !terse.is_empty() {
            let expand_tasks: Vec<OrchTask> = terse
                .iter()
                .map(|&i| {
                    let label = format!(
                        "{} (expand)",
                        meta[i].1.clone().unwrap_or_else(|| meta[i].0.clone())
                    );
                    // The child's workdir too: a Code/Research run without one is
                    // refused at start, so on those surfaces every expansion failed
                    // (and was restarted, and failed again).
                    let config = HeadlessConfig::new(child_model.clone(), parent.surface)
                        .with_mode(ToolMode::ChatOnly)
                        .with_workdir(parent.workdir.clone())
                        .with_seed_messages(outcomes[i].messages.clone())
                        .without_process_cwd();
                    OrchTask { label, config, prompt: TERSE_EXPAND_PROMPT.to_string(), timeout: Some(timeout) }
                })
                .collect();
            let expanded =
                orchestrate(expand_tasks, SWARM_CONCURRENCY, cancel.clone(), on_event.clone()).await;
            for (&slot, exp) in terse.iter().zip(expanded.into_iter()) {
                if exp.error.is_none()
                    && exp.final_reply.chars().count() > outcomes[slot].final_reply.chars().count()
                {
                    outcomes[slot].final_reply = exp.final_reply;
                    outcomes[slot].messages = exp.messages;
                }
            }
        }

        // Map outcomes back by index (orchestrate preserves input order), persist
        // each child's history for a future resume, and build the envelope rows.
        let mut results: Vec<SwarmChildResult> =
            Vec::with_capacity(meta.len() + unknown_resumes.len());
        for ((agent_id, item), o) in meta.iter().zip(outcomes.iter()) {
            let state = if o.iterations == 0 { "not_started" } else { "started" };
            let outcome = child_status(o);
            // A child that failed, stopped or timed out still did work: hand it
            // back with the reason, so the merge can use it.
            let body = match (&o.error, &o.stopped_early) {
                (None, None) => o.final_reply.clone(),
                (None, Some(why)) => format!("[stopped early: {why}]\n{}", o.final_reply),
                (Some(err), _) => {
                    let done = partial_work(o);
                    if done.is_empty() { err.clone() } else { format!("{err}. What it had done:\n{done}") }
                }
            };
            // Stash so this child (by id) can be resumed next turn.
            store_subagent(agent_id, item.clone(), o.messages.clone());
            results.push(SwarmChildResult {
                agent_id: agent_id.clone(),
                item: item.clone(),
                outcome,
                state,
                body,
            });
        }
        for id in &unknown_resumes {
            results.push(SwarmChildResult {
                agent_id: id.clone(),
                item: None,
                outcome: "failed",
                state: "not_started",
                body: "no such agent_id to resume (it may have expired from the session, or never ran)"
                    .to_string(),
            });
        }

        let envelope = format_swarm_envelope(&plan.description, &results);
        let succeeded = results.iter().filter(|r| r.outcome == "completed").count();
        let partial = results.iter().filter(|r| r.outcome == "partial").count();
        let by_user = results.iter().filter(|r| r.outcome == "stopped_by_user").count();
        let n = results.len();
        ToolResult {
            name: "AgentSwarm".to_string(),
            ok: succeeded + partial + by_user > 0,
            data: serde_json::json!({
                "result": envelope,
                "note": format!(
                    "{succeeded}/{n} sub-agents completed{}. Read the per-item results in `result` and \
                     SYNTHESIZE them — reconcile findings and surface failures; don't relay verbatim. \
                     Your answer must account for EVERY item: say which ones failed or are partial.{}{}",
                    if partial > 0 { format!(" ({partial} more stopped early: their result is what they finished)") } else { String::new() },
                    if by_user > 0 { format!(" {by_user} {USER_STOPPED_NOTE}") } else { String::new() },
                    if plan.notes.is_empty() {
                        String::new()
                    } else {
                        format!(" Read your call leniently: {}. Send that shape next time.", plan.notes.join("; "))
                    }
                ),
            }),
        }
    })
}

// ---------------------------------------------------------------------------
// Workflow — deterministic multi-STAGE pipeline over sub-agents.
// ---------------------------------------------------------------------------
//
// Where SpawnAgents is a single flat fan-out, a Workflow runs ORDERED stages
// where each stage's outputs feed the next: fanout (run each prompt in parallel),
// map (one agent per prior output, {input}-substituted), reduce (one agent over
// all prior outputs joined). The engine sequences the stages deterministically;
// each stage is one `orchestrate` fan-out (so still one level deep). Intercepted
// in the loop exactly like SpawnAgents.

/// One valid call, shown in every Workflow error.
pub(crate) const WORKFLOW_EXAMPLE: &str = r#"{"goal": "Audit the parser", "stages": [{"name": "read", "kind": "fanout", "tasks": ["Review C:/proj/a.rs", "Review C:/proj/b.rs"]}, {"name": "combine", "kind": "reduce", "prompt": "Merge these reviews into one list."}]}"#;

/// A list that may have come as a JSON array, a JSON array sent as a STRING, or
/// one entry per line.
fn lenient_list(v: &serde_json::Value) -> Vec<serde_json::Value> {
    match v {
        serde_json::Value::Array(a) => a.clone(),
        serde_json::Value::String(s) => match serde_json::from_str::<serde_json::Value>(s.trim()) {
            Ok(serde_json::Value::Array(a)) => a,
            _ => s.lines().map(str::trim).filter(|l| !l.is_empty()).map(|l| serde_json::Value::String(l.to_string())).collect(),
        },
        _ => Vec::new(),
    }
}

/// The Workflow's stages, read leniently (a stringified `stages`, `steps` /
/// `pipeline` / `phases` for `stages`, a stage's tasks as objects with a
/// `prompt` / `task`) and checked as a WHOLE before any agent runs. A fanout
/// stage comes back with `tasks` as an array of prompt strings, a map/reduce
/// stage with its `prompt`. All problems are reported together, with
/// [`WORKFLOW_EXAMPLE`].
pub(crate) fn normalize_workflow_stages(args: &serde_json::Value) -> Result<Vec<serde_json::Value>, String> {
    let raw = ["stages", "steps", "pipeline", "phases"]
        .iter()
        .find_map(|k| args.get(*k).map(lenient_list).filter(|l| !l.is_empty()))
        .unwrap_or_default();
    let mut errors: Vec<String> = Vec::new();
    if raw.is_empty() {
        errors.push(if args.as_object().is_none_or(|o| o.is_empty()) {
            "It got no arguments at all: a long call is often CUT OFF at the output limit before its fields arrive. Send fewer or shorter tasks per call.".to_string()
        } else {
            "It got no `stages`: give a list of stages, each with a `kind` (fanout | map | reduce). A long call may have been CUT OFF at the output limit.".to_string()
        });
    }
    let mut out = Vec::with_capacity(raw.len());
    for (i, stage) in raw.iter().enumerate() {
        let name = stage
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("stage {}", i + 1));
        let kind = stage.get("kind").and_then(|v| v.as_str()).map(|s| s.trim().to_lowercase()).unwrap_or_else(|| "fanout".into());
        let prompt = ["prompt", "template", "instruction"]
            .iter()
            .find_map(|k| stage.get(*k).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()).map(String::from));
        match kind.as_str() {
            "fanout" | "parallel" | "fan_out" => {
                let tasks: Vec<String> = ["tasks", "prompts", "items", "agents"]
                    .iter()
                    .find_map(|k| stage.get(*k).map(lenient_list).filter(|l| !l.is_empty()))
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|t| match t {
                        serde_json::Value::String(s) => Some(s.trim().to_string()),
                        serde_json::Value::Object(o) => ["prompt", "task", "instruction", "description"]
                            .iter()
                            .find_map(|k| o.get(*k).and_then(|v| v.as_str()).map(|s| s.trim().to_string())),
                        _ => None,
                    })
                    .filter(|s| !s.is_empty())
                    .collect();
                if tasks.is_empty() {
                    errors.push(format!("stage '{name}' (fanout) needs `tasks`: a list of prompts, one agent each."));
                }
                out.push(serde_json::json!({ "name": name, "kind": "fanout", "tasks": tasks }));
            }
            "map" | "reduce" => {
                if prompt.is_none() {
                    errors.push(format!("stage '{name}' ({kind}) needs a `prompt`."));
                }
                if i == 0 {
                    errors.push(format!("stage '{name}' ({kind}) can't be first: it works on the previous stage's outputs."));
                }
                out.push(serde_json::json!({ "name": name, "kind": kind, "prompt": prompt.unwrap_or_default() }));
            }
            other => errors.push(format!("stage '{name}' has unknown kind '{other}': use fanout, map or reduce.")),
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(format!("Workflow can't run this call. {} A valid call: {WORKFLOW_EXAMPLE}", errors.join(" ")))
    }
}

pub(crate) fn cap_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Join stage outputs into a numbered block, each output capped so threading a
/// stage's results into the next stage's prompt can't blow the context window.
pub(crate) fn join_stage_outputs(outs: &[String]) -> String {
    outs.iter()
        .enumerate()
        .map(|(i, o)| format!("[{}] {}", i + 1, cap_chars(o.trim(), 6000)))
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// More than `max` stages sent (by any of the names `normalize_workflow_stages` reads).
fn stages_len_over(args: &serde_json::Value, max: usize) -> bool {
    ["stages", "steps", "pipeline", "phases"]
        .iter()
        .filter_map(|k| args.get(*k))
        .any(|v| lenient_list(v).len() > max)
}

/// Parse a `Workflow` tool call and run its stages in order, threading each
/// stage's outputs into the next. Returns a boxed `Send` future for the same
/// reason as [`run_spawn_agents`]. One level deep (each stage's agents have
/// `allow_spawn=false` via `orchestrate`).
pub fn run_workflow<'a>(
    parent: &'a SpawnParams,
    args: &'a serde_json::Value,
    cancel: Arc<AtomicBool>,
    on_event: Arc<dyn Fn(OrchEvent) + Send + Sync>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = crate::tools::ToolResult> + Send + 'a>> {
    use crate::tools::ToolResult;

    Box::pin(async move {
        let err = |msg: String| ToolResult {
            name: "Workflow".to_string(),
            ok: false,
            data: serde_json::json!({ "error": msg }),
        };

        const MAX_STAGES: usize = 8;
        // Same as SpawnAgents' cap; at most 10 of them run at once either way.
        const MAX_STAGE_AGENTS: usize = MAX_SPAWN_TASKS;
        // What didn't run, said in the result: these were dropped silently, and
        // the merged answer read as complete.
        let mut not_run: Vec<String> = Vec::new();
        if stages_len_over(args, MAX_STAGES) {
            not_run.push(format!("only the first {MAX_STAGES} stages ran"));
        }

        let goal = args.get("goal").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let goal_block = if goal.is_empty() { String::new() } else { format!("Overall goal: {goal}\n\n") };

        log::info!(
            "[Workflow] raw args: {}",
            serde_json::to_string(args).unwrap_or_default().chars().take(1500).collect::<String>()
        );
        // Read leniently and check EVERY stage before any agent runs: a bad stage
        // 3 used to be found after stages 1 and 2 had already run (their work
        // thrown away), and only one problem was reported per attempt.
        let stages = match normalize_workflow_stages(args) {
            Ok(s) => s,
            Err(msg) => return err(msg),
        };
        let stages = &stages;

        let mut prev_outputs: Vec<String> = Vec::new();
        let mut stage_summaries: Vec<serde_json::Value> = Vec::new();
        let mut total_agents = 0usize;

        for (si, stage) in stages.iter().take(MAX_STAGES).enumerate() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let stage_name = stage
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| format!("stage {}", si + 1));
            let kind = stage.get("kind").and_then(|v| v.as_str()).unwrap_or("fanout");

            // Build this stage's agent prompts from its kind + the prior outputs.
            let mut prompts: Vec<String> = Vec::new();
            match kind {
                "fanout" => {
                    let Some(tasks) = stage.get("tasks").and_then(|v| v.as_array()) else {
                        return err(format!("stage '{stage_name}' (fanout) needs a `tasks` array of prompts."));
                    };
                    let prior = if prev_outputs.is_empty() {
                        String::new()
                    } else {
                        format!("Context from the previous stage:\n{}\n\n", join_stage_outputs(&prev_outputs))
                    };
                    for t in tasks {
                        if let Some(p) = t.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            prompts.push(format!("{goal_block}{prior}{p}"));
                        }
                    }
                }
                "map" => {
                    let Some(tmpl) = stage.get("prompt").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
                        return err(format!("stage '{stage_name}' (map) needs a `prompt`."));
                    };
                    if prev_outputs.is_empty() {
                        return err(format!("stage '{stage_name}' (map) has no previous-stage outputs to map over."));
                    }
                    for out in &prev_outputs {
                        let capped = cap_chars(out.trim(), 6000);
                        let p = if tmpl.contains("{input}") {
                            tmpl.replace("{input}", &capped)
                        } else {
                            format!("{tmpl}\n\nInput:\n{capped}")
                        };
                        prompts.push(format!("{goal_block}{p}"));
                    }
                }
                "reduce" => {
                    let Some(tmpl) = stage.get("prompt").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
                        return err(format!("stage '{stage_name}' (reduce) needs a `prompt`."));
                    };
                    if prev_outputs.is_empty() {
                        return err(format!("stage '{stage_name}' (reduce) has no previous-stage outputs to combine."));
                    }
                    prompts.push(format!(
                        "{goal_block}Inputs from the previous stage:\n{}\n\n{tmpl}",
                        join_stage_outputs(&prev_outputs)
                    ));
                }
                other => {
                    return err(format!("stage '{stage_name}' has unknown kind '{other}' — use fanout | map | reduce."));
                }
            }

            // This stage's prompts hold the last stage's outputs, and so what it read.
            parent.outside_content.absorb_children();
            if prompts.len() > MAX_STAGE_AGENTS {
                not_run.push(format!(
                    "stage '{stage_name}' had {} tasks; the last {} did not run (at most {MAX_STAGE_AGENTS} per stage)",
                    prompts.len(),
                    prompts.len() - MAX_STAGE_AGENTS
                ));
                prompts.truncate(MAX_STAGE_AGENTS);
            }
            if prompts.is_empty() {
                return err(format!("stage '{stage_name}' produced no runnable tasks."));
            }

            let tasks: Vec<OrchTask> = prompts
                .into_iter()
                .enumerate()
                .map(|(i, prompt)| {
                    let config = parent.gate(HeadlessConfig::new(parent.model.clone(), parent.surface)
                        .with_mode(ToolMode::FullAgent)
                        .with_workdir(parent.workdir.clone())
                        .without_process_cwd());
                    OrchTask { label: format!("{stage_name} · {}", i + 1), config, prompt, timeout: None }
                })
                .collect();
            total_agents += tasks.len();

            let outcomes = orchestrate(tasks, parent.max_agents, cancel.clone(), on_event.clone()).await;
            let completed = outcomes.iter().filter(|o| child_status(o) == "completed").count();
            let errors: Vec<String> = outcomes.iter().filter_map(|o| o.error.clone()).collect();
            // A failed agent's output still feeds the next stage, labelled: an
            // empty string there made a reduce merge "N inputs" with gaps in it.
            let outputs: Vec<String> = outcomes
                .iter()
                .map(|o| match &o.error {
                    None => o.final_reply.clone(),
                    Some(e) => {
                        let done = partial_work(o);
                        if done.is_empty() { format!("[this agent {}: {e}]", child_status(o)) } else { format!("[this agent {}: {e}; what it had done:]\n{done}", child_status(o)) }
                    }
                })
                .collect();
            stage_summaries.push(serde_json::json!({
                "stage": stage_name,
                "kind": kind,
                "agents": outputs.len(),
                "completed": completed,
                "errors": errors,
            }));
            prev_outputs = outputs;
        }

        if prev_outputs.iter().all(|o| o.trim().is_empty()) {
            return ToolResult {
                name: "Workflow".to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": "Workflow produced no output (cancelled, or every stage came back empty).",
                    "stages": stage_summaries,
                }),
            };
        }

        ToolResult {
            name: "Workflow".to_string(),
            ok: true,
            data: serde_json::json!({
                "stages": stage_summaries,
                "total_agents": total_agents,
                "final": join_stage_outputs(&prev_outputs),
                "note": if not_run.is_empty() {
                    "This is the FINAL stage's output. Read it and write your OWN reply — synthesize, don't relay verbatim.".to_string()
                } else {
                    format!(
                        "This is the FINAL stage's output. Read it and write your OWN reply — synthesize, don't relay verbatim. NOT RUN: {}. Say so in your answer, or run the rest.",
                        not_run.join("; ")
                    )
                },
            }),
        }
    })
}

// ---------------------------------------------------------------------------
// Background fan-outs — sub-agents that work WHILE the parent keeps going.
// ---------------------------------------------------------------------------

/// One finished background job.
pub(crate) struct BgDone {
    pub job: usize,
    pub kind: &'static str,
    pub result: crate::tools::ToolResult,
}

/// Was this call asked to run in the background?
pub(crate) fn wants_background(args: &serde_json::Value) -> bool {
    args.get("background").and_then(|v| v.as_bool()).unwrap_or(false)
}

/// Start a fan-out on its own task and return the immediate "started" result.
pub(crate) fn start_background(
    kind: &'static str,
    job: usize,
    params: SpawnParams,
    args: serde_json::Value,
    cancel: Arc<AtomicBool>,
    events: tokio::sync::mpsc::UnboundedSender<OrchEvent>,
    done: tokio::sync::mpsc::UnboundedSender<BgDone>,
) -> crate::tools::ToolResult {
    let agents = args
        .get(if kind == "AgentSwarm" { "items" } else { "tasks" })
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let on_orch: Arc<dyn Fn(OrchEvent) + Send + Sync> = Arc::new(move |e: OrchEvent| {
        let _ = events.send(e);
    });
    tokio::spawn(crate::sandbox::docker::carry_container(async move {
        let result = if kind == "AgentSwarm" {
            run_agent_swarm(&params, &args, cancel, on_orch).await
        } else {
            run_spawn_agents(&params, &args, cancel, on_orch).await
        };
        let _ = done.send(BgDone { job, kind, result });
    }));
    crate::tools::ToolResult {
        name: kind.to_string(),
        ok: true,
        data: serde_json::json!({
            "background_job": job,
            "status": "started",
            "agents": agents,
            "note": "Running in the BACKGROUND. Keep working on the other parts of the task now \u{2014} don't wait and don't redo their work. Their results arrive automatically as a BackgroundAgents message when they finish. If nothing else is left, call Wait; you can't finish before they report back.",
        }),
    }
}

/// How much of the chat's last reply a user's task carries along (see
/// [`subtask_args`]).
const SUBTASK_CONTEXT_CHARS: usize = 2_000;

/// The chat's most recent reply, if any: what a task handed over mid-chat is likely
/// to be talking about.
pub(crate) fn last_reply(messages: &[ChatMessage]) -> Option<&str> {
    messages
        .iter()
        .rev()
        .filter(|m| m.role == "assistant")
        .find_map(|m| m.content.as_deref().map(str::trim).filter(|c| !c.is_empty()))
}

/// A `SpawnAgents` call for one task the user handed over with `/subtask`. A
/// sub-agent starts with no history, and the person typing the task can see the chat,
/// so "fix what you just found" would mean nothing to it without the last reply.
pub(crate) fn subtask_args(task: &str, context: Option<&str>) -> serde_json::Value {
    let task = task.trim();
    let prompt = match context {
        Some(c) => {
            let head: String = c.chars().take(SUBTASK_CONTEXT_CHARS).collect();
            format!(
                "{task}\n\n[The chat that handed you this last said the following. It may explain the task; \
                 the task above is what to do.]\n{head}"
            )
        }
        None => task.to_string(),
    };
    serde_json::json!({
        "background": true,
        "tasks": [{ "label": lead(task, 60), "prompt": prompt }],
    })
}

/// What the parent is told when a user's task started.
pub(crate) fn subtask_started(job: usize, task: &str) -> crate::tools::ToolResult {
    crate::tools::ToolResult {
        name: "UserSubtask".to_string(),
        ok: true,
        data: serde_json::json!({
            "background_job": job,
            "status": "started",
            "task": task,
            "note": "The user handed this task to a background sub-agent themselves, and the app has started it. \
                     Don't do it yourself and don't start it again. If nothing else is waiting on you, tell the user \
                     in one line that it's running. Its result arrives on its own as a BackgroundAgents message: \
                     then tell the user what it found or changed, and anything that failed.",
        }),
    }
}

/// What the parent is told when a user's task can't start here.
pub(crate) fn subtask_refused(task: &str) -> crate::tools::ToolResult {
    crate::tools::ToolResult {
        name: "UserSubtask".to_string(),
        ok: false,
        data: serde_json::json!({
            "status": "not_started",
            "task": task,
            "error": "this task can't run as a sub-agent: it writes into .neurova/, which is reserved app state, or this run can't start sub-agents",
            "note": "Tell the user in one line that it didn't start and why, and ask where the output should go instead.",
        }),
    }
}

#[derive(Default)]
pub(crate) struct BgAgents {
    agents: std::collections::BTreeMap<usize, (String, Option<bool>)>,
    /// Agents launched in the background so far, including ones still waiting
    /// for a slot (only a started agent has an entry above).
    planned: usize,
    /// Those the user stopped (not failures, so not listed as failed).
    stopped: std::collections::BTreeSet<usize>,
}

/// How many agents a fan-out call asks for.
pub(crate) fn fanout_size(kind: &str, args: &serde_json::Value) -> usize {
    args.get(if kind == "AgentSwarm" { "items" } else { "tasks" })
        .and_then(|v| v.as_array())
        .map_or(0, |a| a.len())
}

impl BgAgents {
    /// Take over what another tracker saw (a foreground fan-out moving to the
    /// background brings the agents it already watched start).
    pub(crate) fn absorb(&mut self, other: BgAgents) {
        self.agents.extend(other.agents);
        self.stopped.extend(other.stopped);
    }

    /// A background fan-out of `n` agents was launched.
    pub(crate) fn launched(&mut self, n: usize) {
        self.planned += n;
    }

    pub(crate) fn note(&mut self, e: &OrchEvent) {
        match e {
            OrchEvent::Started { index, label, .. } => {
                self.agents.insert(*index, (label.clone(), None));
            }
            OrchEvent::Finished { index, label, ok, stopped, .. } => {
                self.agents.insert(*index, (label.clone(), Some(*ok)));
                if *stopped {
                    self.stopped.insert(*index);
                }
            }
            OrchEvent::Progress { .. } => {}
        }
    }

    /// Finished / failed / running counts, with the labels, for a tool result.
    pub(crate) fn status(&self) -> serde_json::Value {
        let pick = |want: Option<bool>| -> Vec<&str> {
            self.agents
                .iter()
                .filter(|(i, (_, s))| *s == want && !self.stopped.contains(i))
                .map(|(_, (l, _))| l.as_str())
                .collect()
        };
        let (done, failed, running) = (pick(Some(true)), pick(Some(false)), pick(None));
        let stopped: Vec<&str> = self.stopped.iter().filter_map(|i| self.agents.get(i)).map(|(l, _)| l.as_str()).collect();
        serde_json::json!({
            "total": self.planned.max(self.agents.len()),
            "finished": done.len(),
            "failed": failed.len(),
            "stopped_by_user": stopped.len(),
            "running": running.len(),
            "waiting_for_a_slot": self.planned.saturating_sub(self.agents.len()),
            "finished_agents": done,
            "failed_agents": failed,
            "stopped_agents": stopped,
            "running_agents": running,
        })
    }

    /// "3 of 13 agents finished, 10 still running", for the activity line.
    pub(crate) fn line(&self) -> Option<String> {
        if self.agents.is_empty() {
            return None;
        }
        let total = self.planned.max(self.agents.len());
        let done = self.agents.values().filter(|(_, s)| s.is_some()).count();
        let running = self.agents.len() - done;
        let queued = total - self.agents.len();
        Some(if queued > 0 {
            format!("{done} of {total} agents finished, {running} running, {queued} waiting for a slot")
        } else {
            format!("{done} of {total} agents finished, {running} still running")
        })
    }
}

/// Start a fan-out as its own task, for a caller that waits on it in the
/// foreground but may hand it to the background (see [`detach_fanout`]).
pub(crate) fn spawn_fanout(
    kind: &'static str,
    params: SpawnParams,
    args: serde_json::Value,
    cancel: Arc<AtomicBool>,
    on_orch: Arc<dyn Fn(OrchEvent) + Send + Sync>,
) -> tokio::task::JoinHandle<crate::tools::ToolResult> {
    tokio::spawn(crate::sandbox::docker::carry_container(async move {
        match kind {
            "AgentSwarm" => run_agent_swarm(&params, &args, cancel, on_orch).await,
            "Workflow" => run_workflow(&params, &args, cancel, on_orch).await,
            _ => run_spawn_agents(&params, &args, cancel, on_orch).await,
        }
    }))
}

pub(crate) fn detach_fanout(
    kind: &'static str,
    job: usize,
    handle: tokio::task::JoinHandle<crate::tools::ToolResult>,
    mut events_in: tokio::sync::mpsc::UnboundedReceiver<OrchEvent>,
    events: tokio::sync::mpsc::UnboundedSender<OrchEvent>,
    done: tokio::sync::mpsc::UnboundedSender<BgDone>,
) -> crate::tools::ToolResult {
    tokio::spawn(async move {
        while let Some(e) = events_in.recv().await {
            if events.send(e).is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        let result = handle.await.unwrap_or_else(|e| crate::tools::ToolResult {
            name: kind.to_string(),
            ok: false,
            data: serde_json::json!({ "error": format!("the agents' task failed: {e}") }),
        });
        let _ = done.send(BgDone { job, kind, result });
    });
    crate::tools::ToolResult {
        name: kind.to_string(),
        ok: true,
        data: serde_json::json!({
            "background_job": job,
            "status": "moved_to_background",
            "note": "The user sent you a message while the agents were running, so they now run in the BACKGROUND \u{2014} nothing was lost. Answer the user now. The agents' results arrive on their own as a BackgroundAgents message when they finish; don't start them again.",
        }),
    }
}

/// The message that hands a finished job's result back to the parent.
pub(crate) fn background_result(d: &BgDone, still_running: usize) -> crate::tools::ToolResult {
    crate::tools::ToolResult {
        name: "BackgroundAgents".to_string(),
        ok: d.result.ok,
        data: serde_json::json!({
            "background_job": d.job,
            "kind": d.kind,
            "result": d.result.data,
            "still_running": still_running,
            "note": background_result_note(d.result.ok, d.result.data.get("status").and_then(|s| s.as_str()), still_running),
        }),
    }
}

fn background_result_note(ok: bool, status: Option<&str>, still_running: usize) -> String {
    let others = if still_running > 0 { " Other jobs are still running." } else { "" };
    match (ok, status) {
        (false, Some("stalled")) => format!(
            "This job did NOT finish: it printed nothing for its stall_secs, so the app stopped it as stalled. \
             A command whose output goes to a file prints nothing while it works. If it was making progress, \
             start it again without stall_secs.{others}"
        ),
        (false, _) => format!("This job FAILED (see its result). Deal with that before relying on what it should have produced.{others}"),
        (true, _) if still_running > 0 => {
            "A background job finished. Fold its results into your work and carry on; other jobs are still running.".to_string()
        }
        (true, _) => "All background jobs are done. Merge their results and finish the task.".to_string(),
    }
}

#[cfg(test)]
mod background_note_tests {
    use super::background_result_note;

    /// A job the app stopped, or one that failed, is never "done, finish the task".
    #[test]
    fn a_stalled_or_failed_job_is_not_reported_as_done() {
        let stalled = background_result_note(false, Some("stalled"), 0);
        assert!(stalled.contains("did NOT finish") && !stalled.contains("finish the task"), "{stalled}");
        let failed = background_result_note(false, Some("failed"), 2);
        assert!(failed.contains("FAILED") && failed.contains("Other jobs"), "{failed}");
        assert!(background_result_note(true, Some("exited"), 0).contains("All background jobs are done"));
        assert!(background_result_note(true, Some("exited"), 1).contains("other jobs are still running"));
    }
}

/// Stopping one agent, through the real [`orchestrate`] and real shell commands. The
/// children are stand-ins (no model): a stand-in does what a child's run does with
/// its flag, which is hand it to the tool it is running.
#[cfg(test)]
mod stop_tests {
    use super::*;
    use std::sync::Mutex;

    #[tokio::test]
    async fn fanouts_stop_when_their_run_ends_and_say_why() {
        // The run ended (an error, say) with its own flag never set.
        let parent = Arc::new(AtomicBool::new(false));
        let stop = FanoutStop::new(Some(parent.clone()));
        let flag = stop.flag();
        assert!(!flag.load(Ordering::SeqCst));
        drop(stop);
        assert!(flag.load(Ordering::SeqCst), "agents left running stop with the run");
        assert_eq!(crate::cancel::stop_phrase_for(Some(&flag)), "stopped by the app (the chat's run had ended)");

        // The person pressed Stop: the agents follow, as stopped by the user.
        let parent = Arc::new(AtomicBool::new(false));
        let stop = FanoutStop::new(Some(parent.clone()));
        let flag = stop.flag();
        parent.store(true, Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        assert!(flag.load(Ordering::SeqCst), "a Stop reaches the agents");
        drop(stop);
        assert_eq!(crate::cancel::stop_phrase_for(Some(&flag)), "stopped by the user");

        // The app stopped the run (an update): the agents carry its reason, even
        // when the run ends before the follower looked.
        let parent = Arc::new(AtomicBool::new(false));
        let stop = FanoutStop::new(Some(parent.clone()));
        let flag = stop.flag();
        crate::cancel::stop_because(&parent, "the app was updating");
        drop(stop);
        assert_eq!(crate::cancel::stop_phrase_for(Some(&flag)), "stopped by the app (the app was updating)");
    }

    const RUN: &str = "[fake-child: run] ";
    const DEAF: &str = "[fake-child: deaf]";

    /// A long command, a short one.
    fn long_cmd() -> &'static str {
        if cfg!(windows) { "Start-Sleep -Seconds 60" } else { "sleep 60" }
    }
    fn short_cmd() -> &'static str {
        if cfg!(windows) { "Start-Sleep -Seconds 4; Write-Output sibling-finished" } else { "sleep 4; echo sibling-finished" }
    }

    /// The stand-in for a child whose prompt asks for one. Anything else is a real run.
    pub(super) async fn fake_child(cfg: &HeadlessConfig, prompt: &str) -> Option<HeadlessOutcome> {
        let flag = cfg.cancel.clone().expect("a child always has its own flag");
        if prompt.starts_with(DEAF) {
            // A step that never looks at the flag.
            tokio::time::sleep(std::time::Duration::from_secs(300)).await;
            return Some(cancelled_outcome());
        }
        let cmd = prompt.strip_prefix(RUN)?;
        let cmd = cmd.split('\n').next().unwrap_or("").to_string();
        let store = cfg.task_store.clone().expect("a child has its own plan");
        assert!(!std::ptr::eq(store.as_ref(), crate::tasklist::TaskListStore::get()));
        store.set_tasks(vec![crate::tools::TaskItem {
            label: cmd.clone(),
            status: crate::tools::TaskStatus::InProgress,
            fail_reason: None,
            blocked_on: None,
        }]);
        let args = serde_json::json!({ "command": cmd, "timeout_seconds": 120 });
        let got = run_tool_cancellable(
            &crate::tools::shell_exec::ShellExec::new(),
            &args,
            Some(&flag),
            None,
            None,
            None::<fn(std::time::Duration, &crate::activity::OutputTail)>,
        )
        .await;
        store.reset_running_to_pending();
        Some(match got {
            Some(r) if r.ok => {
                let mut o = cancelled_outcome();
                o.error = None;
                o.final_reply = r.data["stdout"].as_str().unwrap_or("").trim().to_string();
                o
            }
            _ => cancelled_outcome(),
        })
    }

    fn params() -> SpawnParams {
        SpawnParams {
            model: "unused".to_string(),
            surface: ChatSurface::Code,
            workdir: None,
            max_agents: 4,
            permission: PermissionMode::default(),
            permission_handler: None,
            site_approval: None,
            confine_to_workdir: false,
            wait_for_network: false,
            edit_ledger: None,
            outside_content: Default::default(),
            completer: None,
            subcall_sem: None,
            tool_guard: None,
            tool_observer: None,
            methods_dir: None,
            tool_tags: None,
            extra_tools: Vec::new(),
            tool_overrides: Vec::new(),
            edits_ask: false,
            edit_asks_for: None,
            before_edit: None,
            read_only: false,
            live_mode: None,
            unattended_installs: false,
        }
    }

    struct RefuseAll;
    impl crate::tools::ToolGuard for RefuseAll {
        fn check(&self, _tool: &str, _args: &serde_json::Value) -> Result<(), String> {
            Err("refused".into())
        }
    }

    struct Added;
    #[async_trait::async_trait]
    impl crate::tools::Tool for Added {
        fn name(&self) -> &'static str { "Added" }
        fn description(&self) -> &'static str { "" }
        fn args_hint(&self) -> &'static str { "{}" }
        async fn run(&self, _args: serde_json::Value) -> crate::tools::ToolResult {
            crate::tools::ToolResult { name: "Added".into(), ok: true, data: serde_json::json!({}) }
        }
    }

    /// A sub-agent is the same run acting through another agent. It must be
    /// bound by the parent's host policy, see no more tools than the parent, and
    /// have the tools the host gave the parent.
    #[test]
    fn a_child_inherits_the_parents_policy_filter_and_tools() {
        let parent = HeadlessConfig::new("unused", ChatSurface::Code)
            .with_tool_guard(Arc::new(RefuseAll))
            .with_tool_tags(["binary"])
            .with_extra_tools(vec![Arc::new(Added)]);
        let child = SpawnParams::from_parent(&parent, 4).gate(HeadlessConfig::new("unused", ChatSurface::Code));

        let guard = child.tool_guard.as_ref().expect("the child runs with no host policy");
        assert!(guard.check("ShellExec", &serde_json::json!({})).is_err());
        assert_eq!(child.tool_tags, parent.tool_tags, "the child's tool filter is wider than its parent's");
        assert_eq!(child.extra_tools.iter().map(|t| t.name()).collect::<Vec<_>>(), ["Added"]);
    }

    /// A host that watches the run's tool calls sees its sub-agents' too.
    #[test]
    fn a_child_reports_its_tool_calls_to_the_parents_observer() {
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let log = seen.clone();
        let parent = HeadlessConfig::new("unused", ChatSurface::Code)
            .with_tool_observer(Arc::new(move |name: &str, _d: Option<&super::super::ToolDetail>| log.lock().unwrap().push(name.to_string())));
        let child = SpawnParams::from_parent(&parent, 4).gate(HeadlessConfig::new("unused", ChatSurface::Code));
        (child.tool_observer.as_ref().expect("the child has no observer"))("ShellExec", None);
        assert_eq!(*seen.lock().unwrap(), ["ShellExec"]);
    }

    /// Calls `stop` with the id of the agent labelled `victim` once it has started.
    fn stopping_sink(victim: &'static str, log: Arc<Mutex<Vec<OrchEvent>>>) -> Arc<dyn Fn(OrchEvent) + Send + Sync> {
        Arc::new(move |e: OrchEvent| {
            if let OrchEvent::Started { index, label, .. } = &e {
                if label == victim {
                    let id = *index;
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
                        assert!(stop_agent(id), "it was running");
                    });
                }
            }
            log.lock().unwrap().push(e);
        })
    }

    fn finished(log: &Mutex<Vec<OrchEvent>>, who: &str) -> (bool, bool, String) {
        log.lock()
            .unwrap()
            .iter()
            .find_map(|e| match e {
                OrchEvent::Finished { label, ok, stopped, summary, .. } if label == who => Some((*ok, *stopped, summary.clone())),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{who} never reported"))
    }

    /// The whole promise: the stopped agent's command dies at once, the sibling runs
    /// to the end, the parent's flag is untouched, its result says who stopped what,
    /// and no agent wrote in anyone else's plan.
    #[tokio::test]
    async fn stopping_one_agent_leaves_the_rest_and_tells_the_parent() {
        let log: Arc<Mutex<Vec<OrchEvent>>> = Default::default();
        let cancel = Arc::new(AtomicBool::new(false));
        let args = serde_json::json!({ "tasks": [
            { "label": "victim", "prompt": format!("{RUN}{}", long_cmd()) },
            { "label": "sibling", "prompt": format!("{RUN}{}", short_cmd()) },
        ] });
        let start = std::time::Instant::now();
        let r = run_spawn_agents(&params(), &args, cancel.clone(), stopping_sink("victim", log.clone())).await;
        let took = start.elapsed();

        assert!(took < std::time::Duration::from_secs(40), "nobody waited out the 60 s command: {took:?}");
        assert!(!cancel.load(Ordering::SeqCst), "the parent run wasn't stopped");

        let (ok, stopped, summary) = finished(&log, "victim");
        assert!(!ok && stopped, "reported as stopped");
        assert!(summary.starts_with("stopped by the user"), "{summary}");
        let (ok, stopped, _) = finished(&log, "sibling");
        assert!(ok && !stopped, "the sibling finished normally");

        assert!(r.ok, "a user's stop isn't a failed fan-out");
        let agents = r.data["agents"].as_array().unwrap();
        assert_eq!(agents[0]["status"], "stopped_by_user");
        assert!(agents[0]["error"].as_str().unwrap().contains("Don't run this agent again"));
        assert_eq!(agents[1]["status"], "completed");
        assert!(agents[1]["result"].as_str().unwrap().contains("sibling-finished"));
        assert!(r.data["note"].as_str().unwrap().contains("stopped by the USER"), "{}", r.data["note"]);
    }

    /// A background batch delivers its result once the stopped one and the rest are
    /// done, so a run waiting on it goes on; its last agent stopped still reports.
    #[tokio::test]
    async fn a_stopped_background_batch_still_reports_to_the_run() {
        let (evt_tx, mut evt_rx) = tokio::sync::mpsc::unbounded_channel();
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();
        let args = serde_json::json!({ "tasks": [{ "label": "only-one", "prompt": format!("{RUN}{}", long_cmd()) }] });
        let started = start_background("SpawnAgents", 7, params(), args, Arc::new(AtomicBool::new(false)), evt_tx, done_tx);
        assert_eq!(started.data["status"], "started");

        let mut seen = BgAgents::default();
        seen.launched(1);
        let done = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            loop {
                tokio::select! {
                    d = done_rx.recv() => break d.expect("the batch reports"),
                    Some(e) = evt_rx.recv() => {
                        seen.note(&e);
                        if let OrchEvent::Started { index, .. } = e {
                            assert!(stop_agent(index));
                        }
                    }
                }
            }
        })
        .await
        .expect("a stopped agent doesn't hold its batch up");
        while let Ok(e) = evt_rx.try_recv() {
            seen.note(&e);
        }
        assert_eq!(done.job, 7);
        assert_eq!(done.result.data["agents"][0]["status"], "stopped_by_user");
        let status = seen.status();
        assert_eq!(status["stopped_by_user"], 1);
        assert_eq!(status["failed"], 0, "not listed as a failure");
        assert_eq!(status["running"], 0);
        assert_eq!(status["stopped_agents"][0], "only-one");
    }

    /// A step that ignores its flag can't hold a stop up: it's dropped after the grace.
    #[tokio::test]
    async fn a_deaf_agent_is_dropped_after_the_grace() {
        let log: Arc<Mutex<Vec<OrchEvent>>> = Default::default();
        let tasks = vec![OrchTask {
            label: "deaf".to_string(),
            config: HeadlessConfig::new("unused", ChatSurface::Code),
            prompt: DEAF.to_string(),
            timeout: None,
        }];
        let start = std::time::Instant::now();
        let out = orchestrate(tasks, 2, Arc::new(AtomicBool::new(false)), stopping_sink("deaf", log.clone())).await;
        assert!(start.elapsed() < std::time::Duration::from_secs(20), "bounded: {:?}", start.elapsed());
        assert_eq!(child_status(&out[0]), "stopped_by_user");
        assert!(finished(&log, "deaf").1);
    }

    /// A whole-run Stop stays what it was, not "the user stopped this one".
    #[tokio::test]
    async fn a_run_stop_is_still_a_run_stop() {
        let cancel = Arc::new(AtomicBool::new(false));
        let log: Arc<Mutex<Vec<OrchEvent>>> = Default::default();
        let tasks = vec![OrchTask {
            label: "any".to_string(),
            config: HeadlessConfig::new("unused", ChatSurface::Code),
            prompt: format!("{RUN}{}", long_cmd()),
            timeout: None,
        }];
        let c = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            c.store(true, Ordering::SeqCst);
        });
        let l = log.clone();
        let sink: Arc<dyn Fn(OrchEvent) + Send + Sync> = Arc::new(move |e| l.lock().unwrap().push(e));
        let out = orchestrate(tasks, 2, cancel, sink).await;
        assert_eq!(child_status(&out[0]), "stopped");
        assert!(!finished(&log, "any").1);
    }

    #[test]
    fn stopping_an_agent_that_is_not_running_is_a_no() {
        assert!(!stop_agent(usize::MAX));
    }

    #[test]
    fn the_ending_reason_reaches_the_ui() {
        for outcome in ["completed", "partial", "timed_out", "failed", "stopped", "stopped_by_user"] {
            let e = OrchEvent::Finished { index: 1, label: "a".into(), ok: false, stopped: false, iterations: 1, summary: String::new(), outcome };
            assert!(matches!(orch_to_headless(e), HeadlessEvent::SubAgent { outcome: Some(o), .. } if o == outcome));
        }
        let e = OrchEvent::Started { index: 1, label: "a".into(), running: 1, group: 1, task: String::new() };
        assert!(matches!(orch_to_headless(e), HeadlessEvent::SubAgent { outcome: None, .. }));
    }

    /// The UI shows a stopped agent as stopped, not failed: no verdict on the event.
    #[test]
    fn a_stopped_agent_has_no_verdict_on_its_event() {
        let e = OrchEvent::Finished { index: 1, label: "a".into(), ok: false, stopped: true, iterations: 1, summary: String::new(), outcome: "stopped_by_user" };
        assert!(matches!(orch_to_headless(e), HeadlessEvent::SubAgent { ok: None, .. }));
        let e = OrchEvent::Finished { index: 1, label: "a".into(), ok: false, stopped: false, iterations: 1, summary: String::new(), outcome: "stopped_by_user" };
        assert!(matches!(orch_to_headless(e), HeadlessEvent::SubAgent { ok: Some(false), .. }));
    }
}

#[cfg(test)]
mod subtask_tests {
    use super::*;

    /// One agent, in the background, with the words as typed. The chat's last reply
    /// rides along, cut by characters, and the label is cut by characters too.
    #[test]
    fn a_users_task_becomes_one_background_agent() {
        let task = "\u{6D4B}".repeat(100);
        let reply = "\u{7ED3}".repeat(5_000);
        let args = subtask_args(&task, Some(&reply));
        assert!(wants_background(&args));
        assert_eq!(fanout_size("SpawnAgents", &args), 1);
        let t = &args["tasks"][0];
        assert_eq!(t["label"].as_str().unwrap().chars().count(), 61, "60 and an ellipsis");
        let prompt = t["prompt"].as_str().unwrap();
        assert!(prompt.starts_with(&task));
        assert!(prompt.matches('\u{7ED3}').count() == SUBTASK_CONTEXT_CHARS);
        assert_eq!(subtask_args("look at it", None)["tasks"][0]["prompt"], "look at it");
    }

    /// The same parser the model's own calls go through reads it.
    #[test]
    fn a_users_task_parses_like_any_other_fan_out() {
        let args = subtask_args("run the tests", None);
        let list = spawn_task_list(&args).expect("a task list");
        assert_eq!(spawn_task_prompt(&list[0]).as_deref(), Some("run the tests"));
    }

    #[test]
    fn the_last_reply_skips_tool_turns_with_no_text() {
        let mut call = ChatMessage::assistant("");
        call.tool_calls = Some(vec![]);
        let msgs = vec![ChatMessage::system("s"), ChatMessage::assistant("found the bug"), ChatMessage::user("thanks"), call];
        assert_eq!(last_reply(&msgs), Some("found the bug"));
        assert_eq!(last_reply(&[ChatMessage::user("hi")]), None);
    }

    #[test]
    fn a_task_writing_into_app_state_is_caught() {
        assert!(crate::engine::fanout_writes_into_app_state(&subtask_args("write the notes into .neurova/notes.md", None)));
        assert!(!crate::engine::fanout_writes_into_app_state(&subtask_args("write the notes into docs/notes.md", None)));
    }
}

#[cfg(test)]
mod handoff_tests {
    /// Only a reply with nothing in it gets the expansion turn.
    #[test]
    fn only_a_contentless_reply_is_expanded() {
        for r in ["Done.", "Task completed successfully.", "I have finished the work as requested.", "OK", ""] {
            assert!(super::is_contentless_handoff(r), "{r:?}");
        }
        for r in ["The code for unit 3 is K1111.", "verdict: safe, bounds checked", "LOW: off-by-one in parse_args"] {
            assert!(!super::is_contentless_handoff(r), "{r:?}");
        }
    }
}

#[cfg(test)]
mod workflow_shape_tests {
    use super::normalize_workflow_stages;

    /// Shapes models send (a stringified `stages`, `steps`, task objects) run.
    #[test]
    fn workflow_stages_in_the_shapes_models_send_are_read() {
        let shapes = [
            serde_json::json!({ "stages": [{ "kind": "fanout", "tasks": ["a", "b"] }, { "kind": "reduce", "prompt": "merge" }] }),
            serde_json::json!({ "stages": "[{\"kind\": \"fanout\", \"tasks\": [\"a\", \"b\"]}, {\"kind\": \"reduce\", \"prompt\": \"merge\"}]" }),
            serde_json::json!({ "steps": [{ "tasks": [{"prompt": "a"}, {"task": "b"}] }, { "kind": "Reduce", "prompt": "merge" }] }),
        ];
        for args in shapes {
            let s = normalize_workflow_stages(&args).unwrap_or_else(|e| panic!("{args}: {e}"));
            assert_eq!(s[0]["tasks"], serde_json::json!(["a", "b"]), "{args}");
            assert_eq!(s[1]["kind"], "reduce");
        }
    }

    /// Every problem in every stage, in ONE error, before any agent runs.
    #[test]
    fn every_stage_is_checked_before_anything_runs() {
        let e = normalize_workflow_stages(&serde_json::json!({ "stages": [
            { "kind": "map", "prompt": "x" },
            { "kind": "fanout" },
            { "kind": "sideways" },
        ] }))
        .unwrap_err();
        assert!(e.contains("can't be first") && e.contains("needs `tasks`") && e.contains("unknown kind"), "{e}");
        assert!(e.contains("\"stages\": ["), "shows a valid call: {e}");
        assert!(normalize_workflow_stages(&serde_json::json!({})).unwrap_err().contains("CUT OFF"));
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    fn outcome_with(error: Option<&str>) -> HeadlessOutcome {
        let mut o = cancelled_outcome();
        o.error = error.map(String::from);
        o
    }

    /// An agent about to start waits out a rate limit another one just hit, and
    /// Stop cuts the wait short.
    #[tokio::test]
    async fn a_new_agent_waits_out_a_rate_limit() {
        note_rate_limit(std::time::Duration::from_millis(400));
        let t = std::time::Instant::now();
        wait_out_rate_limit(&AtomicBool::new(false)).await;
        assert!(t.elapsed() >= std::time::Duration::from_millis(300), "didn't wait: {:?}", t.elapsed());
        note_rate_limit(std::time::Duration::from_secs(30));
        let t = std::time::Instant::now();
        wait_out_rate_limit(&AtomicBool::new(true)).await;
        assert!(t.elapsed() < std::time::Duration::from_millis(100), "Stop didn't cut it short");
        RATE_LIMITED_UNTIL_MS.store(0, Ordering::Relaxed);
    }

    /// Every fan-out tool names a child's ending the same way, and a child that
    /// stopped early or failed still hands back what it did.
    #[test]
    fn a_childs_ending_is_named_once_and_its_work_kept() {
        assert_eq!(child_status(&outcome_with(None)), "completed");
        assert_eq!(child_status(&outcome_with(Some("cancelled"))), "stopped");
        assert_eq!(child_status(&outcome_with(Some("timed out after 1800s"))), "timed_out");
        assert_eq!(child_status(&outcome_with(Some("stalled — no activity for 300s"))), "timed_out");
        assert_eq!(child_status(&outcome_with(Some("model error"))), "failed");
        let mut looped = outcome_with(None);
        looped.stopped_early = Some("the same search kept coming back empty".into());
        assert_eq!(child_status(&looped), "partial", "a loop-guard wrap-up is not a completion");

        let mut timed = outcome_with(Some("timed out after 1800s"));
        timed.turn_text = "Read a.rs and b.rs. Found 2 bugs so far.".into();
        assert_eq!(partial_work(&timed), "Read a.rs and b.rs. Found 2 bugs so far.");
        timed.final_reply = "Found 2 bugs.".into();
        assert_eq!(partial_work(&timed), "Found 2 bugs.", "the last reply wins over the running text");
        assert!(partial_work(&outcome_with(Some("x"))).is_empty());
    }

    /// The last-resort restart: only a REAL failure, never Stop/timeout/limit.
    #[test]
    fn failed_children_restart_once_only_on_real_failures() {
        assert!(should_restart_child(&outcome_with(Some("Stopped — the last 5 steps failed")), false));
        assert!(!should_restart_child(&outcome_with(None), false), "a success never restarts");
        assert!(!should_restart_child(&outcome_with(Some("cancelled")), false));
        assert!(!should_restart_child(&outcome_with(Some("boom")), true), "after Stop: never");
        assert!(!should_restart_child(&outcome_with(Some("timed out after 600s")), false));
        let mut limited = outcome_with(Some("usage limit"));
        limited.limit = Some(crate::auth::inference::LimitNotice {
            code: "session_exhausted".into(),
            window: None,
            reset_at: None,
            can_buy_extra: false,
            next_plan: None,
        });
        assert!(!should_restart_child(&limited, false), "a usage limit can't be retried away");
    }

    /// The read-only profile is a guess from the type name; a task that asks for a
    /// file gets write tools (the stress run's 8 lost agents).
    #[test]
    fn a_task_that_writes_a_file_is_told_from_one_that_answers() {
        for writes in [
            "Write your section of EXPLAINED.md for packages/kaos",
            "Fix the null check in src/auth.rs",
            "Create a file listing every exported function",
            "save the verdict to verdicts/ppc_mul.md",
        ] {
            assert!(task_writes_files(writes), "{writes}");
        }
        for answers in [
            "Review apps/vis and report the architecture in your reply",
            "Audit packages/oauth for injection bugs; don't change any files",
            "Explain how the address parser works",
        ] {
            assert!(!task_writes_files(answers), "{answers}");
        }
    }

    /// A child the SERVER failed is resumed, not restarted with "a different
    /// approach" (W4); an agent failure still gets the fresh restart.
    #[test]
    fn server_failures_resume_and_agent_failures_restart() {
        let mut down = outcome_with(Some("The server didn't respond in time."));
        down.error_code = Some(super::super::SERVER_UNAVAILABLE.to_string());
        assert!(server_trouble(&down));
        assert!(!should_restart_child(&down, false), "no fresh restart for a slow server");
        assert!(server_trouble(&outcome_with(Some("connection_lost"))));
        let mut model_down = outcome_with(Some("This model is temporarily unavailable."));
        model_down.error_code = Some("model_unavailable".into());
        assert!(server_trouble(&model_down), "a swarm waits out a model outage too");
        let looped = outcome_with(Some("Stopped — the model repeated the same Grep call 6 times"));
        assert!(!server_trouble(&looped));
        assert!(should_restart_child(&looped, false));
    }

    /// Only the engine's waiting notices pause a child's deadline (W5).
    #[test]
    fn waiting_on_the_server_is_told_from_working() {
        assert!(is_server_wait_notice("Waiting for a free slot — the server is busy (40s)"));
        assert!(is_server_wait_notice("The server is slow to respond — still waiting (30s). Will retry if it stalls…"));
        assert!(is_server_wait_notice("Server error 502. Retrying (2/8)…"));
        assert!(!is_server_wait_notice("Working on the next step · 5s"));
        assert!(!is_server_wait_notice("Summarizing earlier context to keep going…"));
    }

    #[test]
    fn restart_brief_is_char_safe_and_says_what_failed() {
        let mut o = outcome_with(Some(&"ошибка ".repeat(200)));
        o.final_reply = "完成了一半 ".repeat(300);
        let p = restart_prompt("Review api/", &o);
        assert!(p.starts_with("Review api/"));
        assert!(p.contains("previous attempt") && p.contains("different approach"));
    }

    #[test]
    fn children_inherit_the_parents_approval_gate() {
        let handler: PermissionHandler = Arc::new(|_: &str, _: &str| PermissionDecision::Allow);
        for parent in [
            HeadlessConfig::new("m", ChatSurface::Code).with_permission(handler.clone()),
            HeadlessConfig::new("m", ChatSurface::Code).with_permission_bypass(),
            HeadlessConfig::new("m", ChatSurface::Code).with_permission_bypass().with_site_approval(handler.clone()),
            HeadlessConfig::new("m", ChatSurface::Code)
                .with_permission_handler(handler.clone())
                .with_confine_to_workdir(true),
        ] {
            let p = SpawnParams::from_parent(&parent, 10);
            let child = p.gate(HeadlessConfig::new("m", ChatSurface::Code));
            assert_eq!(child.permission, parent.permission);
            assert_eq!(child.permission_handler.is_some(), parent.permission_handler.is_some());
            // Under Bypass a sub-agent still asks before using the signed-in browser.
            assert_eq!(super::super::site_gate::gate_handler(&child).is_some(), super::super::site_gate::gate_handler(&parent).is_some());
            assert_eq!(child.confine_to_workdir, parent.confine_to_workdir);
        }
    }

    /// A child starts with what its parent has read, keeps its own apart from its
    /// siblings', and shares the chat's "Allow in this chat".
    #[test]
    fn children_inherit_the_parents_outside_content_flag() {
        let site = || crate::engine::outside_content::source_of_result(
            "WebFetch",
            &serde_json::json!({"url": "https://example.com"}),
            true,
            &serde_json::Value::Null,
        )
        .unwrap();
        let clean = HeadlessConfig::new("m", ChatSurface::Code);
        let p = SpawnParams::from_parent(&clean, 10);
        let (a, b) = (
            p.gate(HeadlessConfig::new("m", ChatSurface::Code)),
            p.gate(HeadlessConfig::new("m", ChatSurface::Code)),
        );
        assert!(!a.outside_content.is_flagged());
        a.outside_content.note(site());
        assert!(!b.outside_content.is_flagged(), "a sibling's read isn't in this one's history");
        assert!(!clean.outside_content.is_flagged(), "not until its result comes back");
        clean.outside_content.absorb_children();
        assert!(clean.outside_content.is_flagged());

        // Now flagged, a new child inherits it.
        let child = SpawnParams::from_parent(&clean, 10).gate(HeadlessConfig::new("m", ChatSurface::Code));
        assert!(child.outside_content.is_flagged());
        child.outside_content.allow_in_chat();
        assert!(clean.outside_content.allowed_in_chat());
    }

    #[test]
    fn children_wait_out_a_lost_network_like_their_parent() {
        for on in [true, false] {
            let parent = HeadlessConfig::new("m", ChatSurface::Code).with_wait_for_network(on);
            let child = SpawnParams::from_parent(&parent, 10).gate(HeadlessConfig::new("m", ChatSurface::Code));
            assert_eq!(child.wait_for_network, on);
        }
    }
}

#[cfg(test)]
mod load_gate_tests {
    use super::*;

    fn capacity() -> usize {
        let g = load_gate();
        g.limit.load(Ordering::Acquire) - g.debt.load(Ordering::Acquire)
    }

    /// Overload answers close slots down to the floor; good answers reopen them up
    /// to the ceiling; a slot held while the gate shrinks closes when released.
    #[tokio::test]
    async fn the_agent_call_gate_shrinks_on_overload_and_recovers() {
        assert_eq!(capacity(), GATE_START);
        let held = agent_call_slot(None, None, |_| {}).await.expect("a slot");
        for _ in 0..20 {
            agent_calls_overloaded();
        }
        assert_eq!(capacity(), GATE_MIN, "never below the floor");
        drop(held);
        assert_eq!(capacity(), GATE_MIN);
        for _ in 0..(GATE_REOPEN_AFTER * 40) {
            agent_call_ok();
        }
        assert_eq!(capacity(), GATE_MAX, "back up to the ceiling once the server is healthy");
        assert_eq!(load_gate().sem.available_permits(), GATE_MAX);
    }
}

#[cfg(test)]
mod bg_agents_tests {
    use super::*;

    /// The status reflects only what the events said: started agents count as
    /// running until their Finished arrives, failures are kept apart.
    #[test]
    fn background_agent_status_comes_from_the_events() {
        let mut b = BgAgents::default();
        assert!(b.line().is_none());
        for (i, l) in ["oauth", "server", "cli-a"].iter().enumerate() {
            b.note(&OrchEvent::Started { index: i, label: l.to_string(), running: i + 1, group: 0, task: String::new() });
        }
        b.note(&OrchEvent::Finished { index: 0, label: "oauth".into(), ok: true, stopped: false, iterations: 4, summary: String::new(), outcome: "completed" });
        b.note(&OrchEvent::Finished { index: 2, label: "cli-a".into(), ok: false, stopped: false, iterations: 9, summary: String::new(), outcome: "failed" });
        let s = b.status();
        assert_eq!(s["finished"], 1);
        assert_eq!(s["failed"], 1);
        assert_eq!(s["running"], 1);
        assert_eq!(s["running_agents"][0], "server");
        assert_eq!(b.line().unwrap(), "2 of 3 agents finished, 1 still running");
    }
}

#[cfg(test)]
mod bg_agents_queue_tests {
    use super::*;

    /// Agents waiting for a slot count toward the total, not as running.
    #[test]
    fn queued_agents_are_counted_as_waiting() {
        let mut b = BgAgents::default();
        b.launched(12);
        for i in 0..10 {
            b.note(&OrchEvent::Started { index: i, label: format!("a{i}"), running: i + 1, group: 0, task: String::new() });
        }
        assert_eq!(b.line().unwrap(), "0 of 12 agents finished, 10 running, 2 waiting for a slot");
        assert_eq!(b.status()["waiting_for_a_slot"], 2);
    }
}
