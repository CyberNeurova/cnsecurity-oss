//! Live generic mission against the CyberNeurova gateway.
//!
//! Ignored by default. Run with a service key in the environment:
//!
//! ```text
//! CN_API_KEY=sk-cnor-... cargo test -p cn_core --test live_mission -- --ignored --nocapture
//! ```
//!
//! This exercises the whole harness on a non-security task: plan, execute with
//! native tools, verify (objective checks if the planner emits one), report, and
//! the durable state file. It costs a few model calls.

use std::sync::Arc;
use std::time::Duration;

use cn_core::auth::inference::ChatCompletionsClient;
use cn_core::chat::types::ChatSurface;
use cn_core::engine::HeadlessConfig;
use cn_core::mission::{
    run_mission, GeneralistProfile, HeadlessAgent, MissionAgent, MissionEvent, MissionLimits,
    MissionSpec, MissionStore, Phase, StepKind, StepPolicy,
};
use cn_core::models::{record_model_spec, LearnedModelSpec};
use cn_core::tools::completer::ApiKeyCompleter;
use cn_core::tools::ToolMode;

#[tokio::test]
#[ignore = "live: needs CN_API_KEY"]
async fn live_generic_mission_creates_and_reports_a_file() {
    let key = std::env::var("CN_API_KEY").expect("set CN_API_KEY for the live mission test");
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    // What GET /v1/models reports for this model; the web host records the same.
    record_model_spec(
        "cyberneurova/glm5.3",
        LearnedModelSpec {
            context_tokens: Some(256_000),
            served_context_tokens: Some(256_000),
            max_output_tokens: Some(16_384),
            ..Default::default()
        },
    );

    let client = Arc::new(
        ChatCompletionsClient::with_completions_url(
            "https://openroute.cyberneurova.com/v1/chat/completions".to_string(),
        )
        .expect("build gateway client"),
    );
    let completer = Arc::new(
        ApiKeyCompleter::new(client, "cyberneurova/glm5.3".into(), key).with_max_tokens(2048),
    );

    let workdir = tempfile::tempdir().expect("temp workdir");
    let spec = MissionSpec::new(
        "Create a file named hello.txt in the workdir whose exact content is the word hello \
         (no extra lines), then finish.",
        workdir.path(),
    )
    .with_pack("generalist")
    .with_inputs(["The workdir is empty; the only deliverable is hello.txt."])
    .with_limits(MissionLimits {
        max_tasks: 3,
        max_parallel: 1,
        max_attempts: 1,
        max_depth: 0,
        max_steps: 12,
        require_verified: true,
        max_verify_repairs: 1,
        allow_command_checks: true,
        ..MissionLimits::default()
    })
    .with_time_budget(Duration::from_secs(300));

    let base = HeadlessConfig::new("cyberneurova/glm5.3", ChatSurface::Code)
        .with_mode(ToolMode::FullAgent)
        .with_completer(completer)
        .with_work_alone(true)
        .with_time_budget(Duration::from_secs(240))
        .without_process_cwd();
    let agent = HeadlessAgent::new(base);
    let store = MissionStore::new(workdir.path());

    let mut events = Vec::new();
    let outcome = run_mission(spec, &GeneralistProfile, &agent, &store, &mut |e| {
        if let MissionEvent::Phase(phase) = &e {
            eprintln!("[live_mission] phase {phase:?}");
        }
        events.push(e);
    })
    .await;

    let hello = workdir.path().join("hello.txt");
    let body = std::fs::read_to_string(&hello).unwrap_or_default();
    eprintln!(
        "[live_mission] phase={:?} error={:?} hello={:?} report={:?}",
        outcome.state.phase,
        outcome.error,
        body.trim(),
        outcome.report_path
    );

    assert!(
        outcome.error.is_none(),
        "mission failed: {:?} (state: {:?})",
        outcome.error,
        outcome.state.phase
    );
    assert_eq!(body.trim(), "hello", "the task's deliverable is the evidence");
    assert!(outcome.report_path.as_ref().is_some_and(|p| p.exists()));
    assert!(store.state_path().exists(), "durable state must be written");
}

/// The real agent, except that the FIRST execute step is made to fail with a
/// task-level error. A live model cannot be relied on to fail on cue, and the
/// point is to see the real model do the diagnosis and the recovery.
struct FailsOnce {
    inner: HeadlessAgent,
    failed: std::sync::atomic::AtomicBool,
    calls: std::sync::Mutex<Vec<StepKind>>,
}

#[async_trait::async_trait]
impl MissionAgent for FailsOnce {
    async fn step(&self, kind: StepKind, prompt: &str, workdir: &std::path::Path) -> Result<String, String> {
        self.step_with(kind, prompt, workdir, &StepPolicy::default()).await
    }

    async fn step_with(
        &self,
        kind: StepKind,
        prompt: &str,
        workdir: &std::path::Path,
        policy: &StepPolicy,
    ) -> Result<String, String> {
        self.calls.lock().unwrap().push(kind);
        if kind == StepKind::Execute && !self.failed.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Err(
                "the worker wrote numbers.txt into /nonexistent/output instead of the workdir, \
                 and the write was refused: No such file or directory"
                    .into(),
            );
        }
        let started = std::time::Instant::now();
        let reply = self.inner.step_with(kind, prompt, workdir, policy).await;
        eprintln!(
            "[live] {kind:?} step took {:.1}s -> {}",
            started.elapsed().as_secs_f32(),
            match &reply {
                Ok(r) => format!("{} chars, ends {:?}", r.len(), r.trim().lines().last().unwrap_or("")),
                Err(e) => format!("ERROR {e}"),
            }
        );
        reply
    }
}

/// The goal-driven loop against a real model: two goals where the second
/// builds on the first, a failure that has to be diagnosed and recovered from,
/// the objective review, and the report.
#[tokio::test]
#[ignore = "live: needs CN_API_KEY"]
async fn live_mission_recovers_and_builds_on_goals() {
    let key = std::env::var("CN_API_KEY").expect("set CN_API_KEY for the live mission test");
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let home = tempfile::tempdir().expect("temp home");
    std::env::set_var("CN_HOME", home.path());
    record_model_spec(
        "cyberneurova/glm5.3",
        LearnedModelSpec {
            context_tokens: Some(256_000),
            served_context_tokens: Some(256_000),
            max_output_tokens: Some(16_384),
            ..Default::default()
        },
    );
    let client = Arc::new(
        ChatCompletionsClient::with_completions_url(
            "https://openroute.cyberneurova.com/v1/chat/completions".to_string(),
        )
        .expect("build gateway client"),
    );
    let completer = Arc::new(
        ApiKeyCompleter::new(client, "cyberneurova/glm5.3".into(), key).with_max_tokens(2048),
    );

    let workdir = tempfile::tempdir().expect("temp workdir");
    let spec = MissionSpec::new(
        "First create numbers.txt containing the integers 1 to 5, one per line. Then create \
         sum.txt containing only the sum of the numbers in numbers.txt.",
        workdir.path(),
    )
    .with_pack("generalist")
    .with_inputs(["The workdir is empty. The deliverables are numbers.txt and sum.txt."])
    .with_limits(MissionLimits {
        max_tasks: 8,
        max_parallel: 1,
        max_depth: 0,
        max_steps: 30,
        ..MissionLimits::default()
    })
    .with_time_budget(Duration::from_secs(600));

    let base = HeadlessConfig::new("cyberneurova/glm5.3", ChatSurface::Code)
        .with_mode(ToolMode::FullAgent)
        .with_completer(completer)
        .with_work_alone(true)
        .without_process_cwd();
    let agent = FailsOnce {
        inner: HeadlessAgent::new(base),
        failed: Default::default(),
        calls: Default::default(),
    };
    let store = MissionStore::new(workdir.path());

    let outcome = run_mission(spec, &GeneralistProfile, &agent, &store, &mut |e| match e {
        MissionEvent::Phase(phase) => eprintln!("[live] phase {phase:?}"),
        MissionEvent::Goal { title, index, total, .. } => eprintln!("[live] goal {index}/{total}: {title}"),
        MissionEvent::TaskStarted { id, title, .. } => eprintln!("[live] start {id}: {title}"),
        MissionEvent::TaskFinished { id, ok } => eprintln!("[live] finish {id}: ok={ok}"),
        MissionEvent::Diagnosis { id, cause, action } => eprintln!("[live] DIAGNOSIS {id}: {cause} -> {action}"),
        MissionEvent::Paused { reason, detail } => eprintln!("[live] PAUSED {reason:?}: {detail}"),
        MissionEvent::Notice(n) => eprintln!("[live] note: {n}"),
    })
    .await;

    let calls = agent.calls.lock().unwrap().clone();
    eprintln!("[live] calls ({}): {calls:?}", calls.len());
    for task in &outcome.state.tasks {
        eprintln!(
            "[live] task {} {:?} attempts={} verification={:?} outcome={:?}",
            task.id, task.status, task.attempts, task.verification, task.outcome
        );
        for attempt in &task.history {
            eprintln!("[live]   history: {attempt:?}");
        }
    }
    let numbers = std::fs::read_to_string(workdir.path().join("numbers.txt")).unwrap_or_default();
    let sum = std::fs::read_to_string(workdir.path().join("sum.txt")).unwrap_or_default();
    eprintln!(
        "[live] phase={:?} error={:?} stop={:?} numbers={:?} sum={:?}",
        outcome.state.phase, outcome.error, outcome.stop, numbers, sum
    );
    if let Some(report) = outcome.report_path.as_ref().and_then(|p| std::fs::read_to_string(p).ok()) {
        eprintln!("[live] report:\n{report}");
    }

    assert_eq!(outcome.state.phase, Phase::Done, "error={:?} stop={:?}", outcome.error, outcome.stop);
    assert_eq!(numbers.split_whitespace().collect::<Vec<_>>(), ["1", "2", "3", "4", "5"]);
    assert_eq!(sum.trim(), "15", "the second goal builds on the first");
    assert!(calls.contains(&StepKind::Diagnose), "the injected failure was never diagnosed");
    let recovered = outcome.state.tasks.iter().find(|t| !t.history.is_empty()).expect("a task with history");
    assert!(recovered.history[0].cause.is_some(), "the live diagnosis did not parse: {:?}", recovered.history);
    assert!(calls.contains(&StepKind::Review), "the objective was never reviewed");
    assert!(outcome.report_path.as_ref().is_some_and(|p| p.exists()));
}

