//! Activity phases — a coarse "what is the agent doing right now" bucket.
//!
//! One place that answers a question the UI keeps asking: given the tool that is
//! running (or the fact that we're waiting on the model), what KIND of work is
//! this, in a word the interface can animate? The engine stamps every
//! [`HeadlessEvent::ToolProgress`](crate::engine::HeadlessEvent::ToolProgress)
//! and `ToolStarted` with one of these, and the desktop maps the tag to a
//! distinct animation (a shell cursor for `Running`, a pen for `Writing`, a globe
//! for `Browsing`, …) instead of one undifferentiated spinner.
//!
//! It lives in its own module — not buried in `engine.rs` — because both the
//! engine and the host DTO layer read it, and because "which tool means which
//! activity" is a self-contained fact that will keep growing as tools are added.
//! Keeping the mapping here is the first of several extractions pulling cohesive
//! logic out of the oversized `engine.rs`.

/// A coarse activity bucket. The `tag()` is the stable wire string the host and
/// frontend switch on; keep the set in sync with the frontend's `ActivityPhase`
/// union in `ipc.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityPhase {
    /// Waiting on the model to produce its next step (inference / streaming).
    Thinking,
    /// Reading or analysing existing material — files, symbols, a binary, a repo.
    Reading,
    /// Writing or editing code / files.
    Writing,
    /// Executing a command, test suite, or live process (the thing that blocks
    /// longest — a build, an install, a download kicked off through the shell).
    Running,
    /// Reaching the web or driving a browser.
    Browsing,
    /// Deliberately parked, waiting out a known-duration background job before
    /// re-checking it (the `Wait` tool). Distinct from `Running` so the UI can
    /// show a calm "waiting" state rather than an active-work one.
    Waiting,
    /// Producing something to look at — a chart, an artifact, a panel/file view.
    Visualizing,
    /// Fanning work out to sub-agents / a workflow.
    Delegating,
}

impl ActivityPhase {
    /// The stable string the host serialises and the frontend switches on.
    pub fn tag(self) -> &'static str {
        match self {
            ActivityPhase::Thinking => "thinking",
            ActivityPhase::Reading => "reading",
            ActivityPhase::Writing => "writing",
            ActivityPhase::Running => "running",
            ActivityPhase::Browsing => "browsing",
            ActivityPhase::Waiting => "waiting",
            ActivityPhase::Visualizing => "visualizing",
            ActivityPhase::Delegating => "delegating",
        }
    }
}

/// The activity a given tool represents while it runs.
///
/// Unknown / cold-called tools fall back to `Running` — the honest default for
/// "a tool is doing something" when we can't say more specifically, and the
/// bucket whose animation reads as generic work rather than a specific claim.
pub fn tool_phase(name: &str) -> ActivityPhase {
    // Native browser tools are namespaced `mcp__browser__*`.
    if name.starts_with("mcp__browser__") {
        return ActivityPhase::Browsing;
    }
    match name {
        // Reading / analysing
        "FileRead" | "ListDir" | "Glob" | "Grep" | "CodeMap" | "FindRefs" | "Diagnose"
        | "BinaryInfo" | "BinaryStrings" | "FunctionTable" | "DecompileFunction"
        | "GhidraDecompile" | "ApkAnalyze" | "Recon" => ActivityPhase::Reading,
        // Writing
        "FileWrite" | "FileEdit" | "PatchBinary" => ActivityPhase::Writing,
        // Executing a command / process
        "ShellExec" | "RunTests" | "Monitor" | "Scrcpy" | "AdbShell" | "EnsureTool" => {
            ActivityPhase::Running
        }
        // Reaching off the machine
        "WebSearch" | "WebFetch" | "Browser" => ActivityPhase::Browsing,
        // Parked, waiting out a background job
        "Wait" => ActivityPhase::Waiting,
        // Producing something to look at
        "Chart" | "Artifact" | "ShowInApp" | "AppPanel" | "Diagram" | "Table" => ActivityPhase::Visualizing,
        // Fanning out
        "SpawnAgents" | "AgentSwarm" | "Workflow" => ActivityPhase::Delegating,
        // Unknown tool — generic "doing work".
        _ => ActivityPhase::Running,
    }
}

#[derive(Debug)]
pub struct OutputTail {
    started: std::time::Instant,
    last: std::sync::Mutex<Option<(String, std::time::Instant)>>,
    /// Bumped on every line, so a beat can tell new output from old.
    seq: std::sync::atomic::AtomicU64,
    /// Where the raw output goes for the Background card, when this call is (or may
    /// become) a background job.
    log: Option<std::sync::Arc<crate::job_log::JobLog>>,
}

impl Default for OutputTail {
    fn default() -> Self {
        Self { started: std::time::Instant::now(), last: std::sync::Mutex::new(None), seq: Default::default(), log: None }
    }
}

impl OutputTail {
    /// A slot that also feeds `log`.
    pub fn with_log(log: std::sync::Arc<crate::job_log::JobLog>) -> Self {
        Self { log: Some(log), ..Self::default() }
    }

    pub fn log(&self) -> Option<std::sync::Arc<crate::job_log::JobLog>> {
        self.log.clone()
    }

    /// Record a line of output (blank lines don't count). Kept short: a chip line.
    pub fn note(&self, line: &str) {
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        let short: String = line.chars().take(200).collect();
        if let Ok(mut g) = self.last.lock() {
            *g = Some((short, std::time::Instant::now()));
        }
        self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// The latest line, if any.
    pub fn latest(&self) -> Option<String> {
        self.last.lock().ok().and_then(|g| g.as_ref().map(|(l, _)| l.clone()))
    }

    /// How long since the last output (since the call started, if none yet).
    pub fn quiet_for(&self) -> std::time::Duration {
        let at = self.last.lock().ok().and_then(|g| g.as_ref().map(|(_, t)| *t)).unwrap_or(self.started);
        at.elapsed()
    }

    /// A counter that moves with each new line.
    pub fn seq(&self) -> u64 {
        self.seq.load(std::sync::atomic::Ordering::Relaxed)
    }
}

tokio::task_local! {
    static TOOL_OUTPUT: std::sync::Arc<OutputTail>;
}

/// Run `fut` (one tool call) with `tail` as its output slot.
pub async fn with_output_tail<F: std::future::Future>(tail: std::sync::Arc<OutputTail>, fut: F) -> F::Output {
    TOOL_OUTPUT.scope(tail, fut).await
}

/// The current tool call's output slot, to hand to the tasks that read its
/// output (task locals don't cross `tokio::spawn`). `None` outside the engine.
pub fn output_tail() -> Option<std::sync::Arc<OutputTail>> {
    TOOL_OUTPUT.try_with(std::sync::Arc::clone).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_tools_bucket_sensibly() {
        assert_eq!(tool_phase("ShellExec"), ActivityPhase::Running);
        assert_eq!(tool_phase("FileEdit"), ActivityPhase::Writing);
        assert_eq!(tool_phase("FileRead"), ActivityPhase::Reading);
        assert_eq!(tool_phase("WebFetch"), ActivityPhase::Browsing);
        assert_eq!(tool_phase("Wait"), ActivityPhase::Waiting);
        assert_eq!(tool_phase("Chart"), ActivityPhase::Visualizing);
        assert_eq!(tool_phase("SpawnAgents"), ActivityPhase::Delegating);
        assert_eq!(tool_phase("mcp__browser__navigate"), ActivityPhase::Browsing);
    }

    #[test]
    fn unknown_tool_is_running_not_a_panic() {
        assert_eq!(tool_phase("SomethingBrandNew"), ActivityPhase::Running);
    }

    #[test]
    fn tags_are_stable_strings() {
        // The frontend switches on these exact strings — a rename is a breaking
        // change that must be made on both sides at once.
        assert_eq!(ActivityPhase::Thinking.tag(), "thinking");
        assert_eq!(ActivityPhase::Waiting.tag(), "waiting");
        assert_eq!(ActivityPhase::Delegating.tag(), "delegating");
    }
}
