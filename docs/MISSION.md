# Missions

A **mission** is one whole piece of work, driven from start to finish by the
harness: an objective broken into goals, worked one goal at a time, each
verified, failures diagnosed and recovered, until the objective itself is met.
It is durable across a restart. It lives in `cn_core::mission` and is
deliberately **domain-agnostic**: a security engagement is a mission with a
security pack profile.

Progress is judged by the **objective**, not by a number of steps.

## The loop

```
Plan ──► for each goal, in order:
            Execute ──► Verify ──► (failed or rejected?) ──► Diagnose ──► recover
         ──► Review: is the OBJECTIVE met?  ── no ──► new goals ──► back to the goals
         ──► Report
```

| Step | What happens |
|---|---|
| Plan | One call turns the objective into ordered **goals**. Each has a prompt, an `outcome` (what is true when it is achieved) and, where possible, an objective check. Unparseable output falls back to one goal: the objective. |
| Execute | The current goal runs. A goal marked `decompose` gets its own sub-plan first; its subtasks may run in parallel (`max_parallel`). Goals themselves run **one at a time**, and each is told what the earlier ones settled. |
| Verify | Objective checks first (`file_exists`, `file_contains`, opt-in `command`); a model verifier only when no check can express the requirement. The goal is verified before the next one starts. |
| Diagnose | A task that failed, said it was blocked, or was rejected goes to a diagnosis step that investigates the **cause** and picks what changes (below). |
| Review | When every goal is settled, the harness asks whether the objective is met. What is missing becomes new goals (`max_review_rounds`). |
| Report | Written to `<workdir>/report.md`. If the reporter fails, the harness writes a plain summary from the recorded results, so finished work is never lost. |

## Recovering from failure

A failed task is **not** simply run again with the same prompt. The worker ends
every task with `RESULT: done` or `RESULT: blocked - <what stops it>`; a blocked
result, an error, a failed check and a verifier rejection all go the same way:

1. The attempt is recorded in the task's `history` (what happened, the
   diagnosed cause, what was decided).
2. A **diagnosis** step looks at the workdir and names the root cause. If this
   is the same failure as last time, it is told so: the assumed cause was wrong.
3. It picks one action:

| Action | Effect |
|---|---|
| `retry` | Try again, differently. The next attempt gets the cause and concrete guidance. |
| `prerequisite` | Something has to be true first (a missing tool, broken setup). A fix task is put in front; the blocked task waits for it. |
| `split` | The task is too big or mixes problems. Smaller tasks replace it. |
| `give_up` | It cannot be done from here. The task records exactly what is in the way; the mission carries on with the rest and reports it. |

Budgets bound this (`max_attempts`, `max_verify_repairs`, `max_tasks`), so
recovery cannot loop. With no usable diagnosis the fallback is one more try
that is told what went wrong.

## Pauses are not failures

Some stops are nobody's failure. They **pause** the mission
(`Phase::Paused`, `MissionState::stop`); calling `run_mission` again continues
from the saved state.

| `StopReason` | When |
|---|---|
| `Cancelled` | The host set `MissionSpec::cancel` (a Stop button, Ctrl-C). |
| `TimeBudget` | This run's `time_budget` is used up. |
| `StepBudget` | This run reached `max_steps`, the runaway backstop. It counts calls per run, so a resume has room again. |
| `Unavailable` | The model service kept failing (after `max_transient_retries` with backoff), or it needs the user (sign-in, quota). No attempt is charged to the task. |
| `AwaitingApproval` | `MissionSpec::plan_approval` is on and the plan has not been approved (`MissionStore::approve_plan`). This is a host's **plan mode**. |

`Phase::Failed` is kept for a mission that finished with goals it could not
complete (the report says which, and why) or that could not run at all.
`MissionStore::reopen()` gives a failed mission another go: only the
uncompleted tasks become pending again, with their history kept.

## What it guarantees

- **Durable state.** `<workdir>/.neurova/mission.json` (`.cnsecurity/…` for CN
  Security), written atomically after every transition. State from the
  previous format still loads.
- **Resumable.** Same `MissionSpec::id`: finished and verified work is kept.
- **Verified, then repaired.** A task is not done because the model said so,
  and a verifier that cannot run does not condemn the work.
- **Bounded.** `max_tasks`, `max_depth`, `max_parallel`, `max_attempts`,
  `max_verify_repairs`, `max_review_rounds`, and the per-run `max_steps`.
- **Reported.** Always, from the recorded results.

## Using it

```rust
use cn_core::chat::types::ChatSurface;
use cn_core::engine::{HeadlessConfig, RunMode};
use cn_core::mission::{
    run_mission, GeneralistProfile, HeadlessAgent, MissionSpec, MissionStore,
};

let spec = MissionSpec::new("Fix the failing test", "/tmp/work")
    .with_pack("generalist")
    .with_inputs(["tests/parser.rs"])
    .with_cancel(stop_flag.clone());

let base = HeadlessConfig::new(model, ChatSurface::Code)
    .with_completer(client)
    .with_cancel(stop_flag)
    .with_run_mode(RunMode::Auto)
    .with_permission_handler(ask_the_user);
let agent = HeadlessAgent::new(base).with_events(live_event_sink);
let store = MissionStore::new("/tmp/work");
let outcome = run_mission(spec, &GeneralistProfile, &agent, &store, &mut |event| {
    println!("{event:?}");
})
.await;
// outcome.stop is Some(..) when paused; outcome.error only when it failed.
```

Security work adds the pack layer:

```rust
use cn_security::{Domain, Mode, SecurityProfile};

let profile = SecurityProfile::new(Mode::Research, Domain::Code);
let spec = profile.spec("Review this repository for auth bugs", "/tmp/engagement");
let outcome = run_mission(spec, &profile, &agent, &store, &mut |e| println!("{e:?}")).await;
```

`MissionAgent` is the seam: implement it with a script for tests, a different
model client, or a remote engine. `HeadlessAgent` is one `run_headless` call per
step. `HeadlessAgent::with_events` forwards every step's engine events (tool
calls, progress, output), so a host can show a mission live.

## Talking to a running mission

- **Notes** (`MissionSpec::with_notes`, `MissionNotes::push`): a correction
  or addition for the whole job. Steps already running get it at once, as a
  note (`SteerMessage::note`): never a stop and never "answer now", so "stop
  brute-forcing /login?" doesn't end the step. Every later step has all notes
  in its instructions. They are saved in `mission.json` (`notes`), so a
  resumed mission keeps them. At most 50 per mission, 2,000 characters each.
- **Side questions:** `status_digest(&state)` gives a plain account of the
  mission: objective, phase, tasks with results, notes. A host answers a
  question from it (and its recent events) with one model call that has no
  tools, and the run never sees it. The web host does this at
  `POST /v1/projects/:name/runs/:run/ask`, and takes notes at `…/notes` and
  from the phone's "steer" command.

## Run modes

How much a run may do without asking is the engine's `RunMode`
(`HeadlessConfig::with_run_mode`); the host supplies the handler that asks.

| Mode | Reads | File edits | Commands | Destructive actions |
|---|---|---|---|---|
| `Plan` | free | refused | read-only ones only | refused |
| `Ask` | free | ask | ask | ask |
| `ManualEdit` | free | ask, every time | free | ask |
| `Auto` | free | free | free | ask |
| `Bypass` | free | free | free | free |

For a mission, **plan mode** is `MissionSpec::with_plan_approval(true)`: the
plan is made and the mission waits for approval before any goal runs. A host
policy (`tool_guard`, e.g. scope) is checked in every mode, `Bypass` included:
the mode decides what is asked, never what is allowed. Sub-agents inherit the
mode.

## Events

`MissionEvent`: `Phase`, `Goal { index, total }`, `TaskStarted`,
`TaskFinished`, `Diagnosis { cause, action }`, `Paused { reason, detail }`,
`Notice`.

## Command checks

`Check::Command` runs arbitrary code, so it is **disabled by default**
(`MissionLimits::allow_command_checks`). When it is off the planner is not told
about it, and a command check that appears anyway is dropped rather than left
to fail. A host that enables it is responsible for the environment: today the
command runs on the host, in the workdir, not in the sandbox.
