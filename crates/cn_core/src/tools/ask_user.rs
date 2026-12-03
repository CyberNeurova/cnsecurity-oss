//! `AskUser` tool — lets the agent PAUSE mid-task to ask the user for a
//! clarification, or a decision only the user can make, optionally offering a
//! short list of options to pick from (the user can also type a custom answer).
//!
//! The actual prompting happens in the ENGINE: `engine::run_headless` intercepts
//! this call and invokes the caller-supplied **ask handler** (stdin in
//! `cn_agent`, a dialog in the desktop app). This registry `Tool` is the
//! FALLBACK used when no interactive handler is wired — orchestrated sub-agents
//! (which run in parallel and can't prompt), headless/cron runs, or the UI loop
//! before its dialog is built. In that case it tells the model to proceed with
//! its best judgment and state its assumption, so a non-interactive run never
//! blocks forever waiting for an answer that can't come.

use super::{Tool, ToolResult};

pub struct AskUser;

impl AskUser {
    pub fn new() -> Self {
        Self
    }
}

impl Default for AskUser {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Tool for AskUser {
    fn name(&self) -> &'static str {
        "AskUser"
    }

    fn description(&self) -> &'static str {
        "Pause and ask the USER a question when you are genuinely blocked on an ambiguous requirement, or on a decision only they can make (e.g. which of several valid approaches to take). Provide a clear `question` and 2-4 concrete `options`, each a `label` plus a one-line `description` when the label alone doesn't make the trade-off clear; the user picks one OR types a custom answer, which comes back to you as `answer`. For several related things, send `questions` instead (at most 8, each with `header`, `question`, `options`, `multi_select`): they show as one form and the answer has a line per header. Use SPARINGLY — never for things you can decide yourself, look up, or default sensibly (state your assumption and continue instead), and never for trivial confirmations. NEVER ask whether to continue or \"keep going\" on a task you were given \u{2014} the user may be away for hours; finish it. Asking costs the user's time, so ask only when a wrong guess would waste real work. Never ask the user to paste a password, API key, token or other secret into the chat (it is saved with the conversation and synced): offer to have them put it where the tool reads it (an env variable, a credentials file, the tool's own login) and tell you when it's done."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"question": "<the specific question>", "options": [{"label": "option A", "description": "<what picking it means>"}, {"label": "option B"}], "multi_select": false}"#
    }

    /// Explicit, because an option is an object (`label` + optional `description`,
    /// shown under the label on the user's card) and the derived schema would type
    /// the array from a string example. The engine still accepts a bare string
    /// option (`parse_ask_spec`), so a model that sends one isn't broken.
    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "question": {"type": "string"},
                "options": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "label": {"type": "string"},
                            "description": {"type": "string"}
                        },
                        "required": ["label"]
                    }
                },
                "multi_select": {"type": "boolean"},
                "questions": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "header": {"type": "string"},
                            "question": {"type": "string"},
                            "options": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "label": {"type": "string"},
                                        "description": {"type": "string"}
                                    },
                                    "required": ["label"]
                                }
                            },
                            "multi_select": {"type": "boolean"}
                        },
                        "required": ["question"]
                    }
                }
            }
        })
    }

    async fn run(&self, _args: serde_json::Value) -> ToolResult {
        // Fallback path only — the engine intercepts AskUser whenever an
        // interactive handler is present. Reaching here means no user can
        // answer, so unblock the model rather than stalling.
        ToolResult {
            name: "AskUser".to_string(),
            ok: true,
            data: serde_json::json!({
                "note": "No interactive user is available in this run, so your question could not be delivered. Proceed with your best judgment and clearly STATE the assumption you are making. Do not call AskUser again in this run."
            }),
        }
    }
}
