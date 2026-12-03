//! `SpawnAgents` tool — fan a task out to a bounded pool of parallel
//! sub-agents and get their results back in order.
//!
//! Like [`AskUser`](super::ask_user), the real work happens OUTSIDE this
//! registry `Tool`: both the interactive desktop loop (`ChatModel`) and the
//! headless engine (`engine::run_headless`) INTERCEPT a `SpawnAgents` call
//! before the generic tool path and route it through
//! `engine::run_spawn_agents`,
//! which drives `engine::orchestrate` (a ≤10-wide pool, results in input
//! order, the parent's cancel flag shared so a user Stop kills every agent).
//! The desktop additionally shows each sub-agent live in the bubble.
//!
//! This registry entry exists so the tool appears in the catalog and the
//! tool-lookup never reports it "unknown". Its [`run`](Tool::run) is a pure
//! fallback — reached only if a caller forgot to intercept — and just tells
//! the model the capability wasn't wired in that context.

use super::{Tool, ToolResult};

pub struct SpawnAgents;

impl SpawnAgents {
    pub fn new() -> Self {
        Self
    }
}

impl Default for SpawnAgents {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Tool for SpawnAgents {
    fn name(&self) -> &'static str {
        "SpawnAgents"
    }

    fn description(&self) -> &'static str {
        "Fan an INDEPENDENTLY-parallelizable task out to several sub-agents that run at the same time (bounded pool, results returned in order). Use when the work splits cleanly into pieces that don't depend on each other — e.g. explore N modules, implement N independent files, audit N areas. Each sub-agent gets its own focused `prompt` and inherits your model + working directory. Give each one the TASK, not your guess at the answer (a sub-agent told \"it should be 3\" may just echo it). After they finish, SYNTHESIZE their results into your reply. Set `background: true` to keep working (or launch more agents) while they run — their results are delivered to you automatically when they finish. Don't poll: after a background fan-out, never list folders or re-read files to check on them. Do other work; their results arrive on their own as a message, and if nothing else is left, call Wait ONCE (it returns as soon as they report). Don't use it for sequential/dependent steps or trivial work you can do in one pass. \
         Running a campaign (many waves over a large target): (1) GOAL — if the user set a number, track it and report progress against it (\"155 of the 500 you asked for\"). Exhausting the easy/high-value set is a RECOMMENDATION to stop, never permission — say \"continue into the rest, or is this enough?\" and let them decide; never silently redefine \"done\". (2) COUNTS — report coverage from the state/coverage tool VERBATIM; if the new total isn't prior + this wave's reads, flag the gap, don't quietly reconcile it. (3) CONFIRMED vs LATENT — call a finding CONFIRMED only with a PoC (a crash / wrong output) or a clean attacker-input→sink trace; code that merely looks suspicious is LATENT. Never write \"CONFIRMED\" and \"needs a PoC\" about the same finding."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"tasks": [{"label": "short name", "prompt": "the full self-contained instruction for this sub-agent"}]}"#
    }

    /// A real schema: the old hint ended in `...` (not JSON), so the model was
    /// sent an EMPTY schema and never saw `tasks` — its fan-outs failed.
    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "tasks": {
                    "type": "array",
                    "description": "One entry per sub-agent (2-10 run at once; up to 20).",
                    "items": {
                        "type": "object",
                        "properties": {
                            "label": {"type": "string", "description": "Short name shown in the UI."},
                            "prompt": {"type": "string", "description": "The full, self-contained instruction for this sub-agent."}
                        },
                        "required": ["prompt"]
                    }
                },
                "background": {"type": "boolean", "description": "true = return at once and keep working while they run; their results are delivered to you when they finish."}
            },
            "required": ["tasks"]
        })
    }

    async fn run(&self, _args: serde_json::Value) -> ToolResult {
        // Fallback only — the desktop loop and run_headless intercept SpawnAgents
        // before this is reached (they have the parent context + cancel flag this
        // stateless tool doesn't).
        ToolResult {
            name: "SpawnAgents".to_string(),
            ok: false,
            data: serde_json::json!({
                "error": "sub-agent orchestration is not available in this run",
                "note": "Continue the task yourself in this single agent loop."
            }),
        }
    }
}
