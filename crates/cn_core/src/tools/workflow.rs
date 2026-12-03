//! `Workflow` tool — DETERMINISTIC multi-STAGE, multi-agent orchestration.
//!
//! Where [`super::spawn_agents::SpawnAgents`] is a single flat parallel fan-out
//! (≤N agents, one level, all at once), a Workflow runs an ORDERED PIPELINE of
//! stages where each stage's outputs feed the next:
//!
//! - **fanout** — run each listed task prompt as a parallel agent (the classic
//!   "explore from N angles").
//! - **map** — run ONE agent per output from the previous stage, substituting it
//!   for `{input}` in the stage prompt (the "verify/transform each finding" step).
//! - **reduce** — run ONE agent over ALL previous outputs joined (the "synthesize
//!   into one report" step).
//!
//! Composing these gives fan-out → verify → synthesize and similar patterns with
//! DETERMINISTIC control flow (the engine sequences the stages), not left to the
//! model to coordinate turn-by-turn. Like `SpawnAgents`, the engine intercepts
//! this tool and runs it via `run_workflow`; this registry entry catalogs it +
//! is the "no orchestration wired" fallback, and it's one level deep (a
//! sub-agent, `allow_spawn=false`, can't start a workflow).

use serde::Deserialize;

use super::{Tool, ToolResult};

// These mirror the parse in `engine::run_workflow`; kept here so the schema and
// the docs stay next to the tool.
#[derive(Debug, Clone, Deserialize)]
struct WorkflowArgs {
    #[serde(default)]
    stages: Vec<serde_json::Value>,
}

pub struct Workflow;

impl Workflow {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Workflow {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Tool for Workflow {
    fn name(&self) -> &'static str {
        "Workflow"
    }

    fn description(&self) -> &'static str {
        "Run a DETERMINISTIC multi-stage, multi-agent pipeline. Provide ordered \
         `stages`; each stage's outputs feed the next. Stage `kind`: \"fanout\" \
         (run each prompt in `tasks` as a parallel agent), \"map\" (run one agent \
         per PREVIOUS-stage output, substituting it for {input} in `prompt`), or \
         \"reduce\" (one agent over ALL previous outputs joined, via `prompt`). \
         Use for fan-out → verify → synthesize patterns instead of coordinating \
         SpawnAgents by hand. Then read the final stage's output and answer."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"goal": "audit the auth module", "stages": [{"name": "Find", "kind": "fanout", "tasks": ["look for authz bugs", "look for input-validation bugs"]}, {"name": "Verify", "kind": "map", "prompt": "Adversarially verify this finding — is it real? {input}"}, {"name": "Report", "kind": "reduce", "prompt": "Combine the verified findings into a ranked report."}]}"#
    }

    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "goal": {"type": "string", "description": "Shared context handed to every stage."},
                "stages": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string"},
                            "kind": {"type": "string", "enum": ["fanout", "map", "reduce"]},
                            "tasks": {"type": "array", "items": {"type": "string"}},
                            "prompt": {"type": "string"}
                        },
                        "required": ["kind"]
                    }
                }
            },
            "required": ["stages"],
            "additionalProperties": true
        })
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        // The desktop loop + run_headless intercept `Workflow` and run it via
        // `engine::run_workflow` (which needs the parent's model/surface/workdir +
        // cancel flag + live event sink). This registry path is only hit when
        // there's no orchestration context (e.g. a direct unit call) — validate
        // shape and report that.
        let parsed: Result<WorkflowArgs, _> = serde_json::from_value(args);
        match parsed {
            Ok(w) if !w.stages.is_empty() => ToolResult {
                name: "Workflow".to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": "Workflow must be run by the agent engine (it orchestrates sub-agents); it can't run standalone."
                }),
            },
            _ => ToolResult {
                name: "Workflow".to_string(),
                ok: false,
                data: serde_json::json!({ "error": "Workflow needs a non-empty `stages` array." }),
            },
        }
    }
}
