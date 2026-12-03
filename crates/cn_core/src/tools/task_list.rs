//! `TaskList` tool — the model declares a plan and updates progress.
//!
//! Slice 68t (Stage 2a) — the autonomous-codebase generation flow
//! needs the model to track structured progress, not just narrate.
//! This tool gives it a typed channel:
//!
//!
//! The actual list state lives in a process-singleton store (
//! [`crate::tasklist::TaskListStore`]) so the
//! Research workbench's preview pane can render it live — Stage 2b
//! wires that.
//!
//! # Threat model
//!
//! TaskList is **read/write to local app state only**. No filesystem,
//! no network, no shell. Safe to expose on every surface that has
//! agent tools. Worst case: the model spams updates and the preview
//! pane re-renders. We cap declared task count at 100 to bound list
//! growth.

use serde::{Deserialize, Serialize};

use super::{Tool, ToolResult};
// TaskItem/TaskStatus moved to cn_core::tools (the result store re-exports them);
// re-export here so `tools::task_list::{TaskItem, TaskStatus}` paths still work.
pub use crate::tools::{TaskItem, TaskStatus};

const MAX_TASKS: usize = 100;
const MAX_LABEL_LEN: usize = 200;

pub struct TaskList;

impl TaskList {
    pub fn new() -> Self {
        Self
    }
}

impl Default for TaskList {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TaskListArgs {
    /// One of: `set` / `start` / `complete` / `fail` / `get`.
    action: String,
    /// For `set`: the new task labels in execution order.
    #[serde(default)]
    tasks: Option<Vec<String>>,
    /// For `start` / `complete` / `fail`: 0-based index into the list.
    #[serde(default, deserialize_with = "super::lenient::opt_usize")]
    index: Option<usize>,
    /// For `fail` / `block`: short human-readable reason (rendered in the chip).
    #[serde(default)]
    reason: Option<String>,
    /// For `block`: who can clear it — `self` | `agent` | `user`.
    #[serde(default)]
    who: Option<String>,
}
#[async_trait::async_trait]
impl Tool for TaskList {
    fn name(&self) -> &'static str {
        "TaskList"
    }

    fn description(&self) -> &'static str {
        // The batching sentence is here, in the tool's own description, on purpose:
        // a native FullAgent run does NOT receive the text `TOOL_CATALOG` (see
        // `build_system_prompt_for` — the structured schemas replace it), so guidance
        // written only there never reaches the model the desktop actually runs.
        // Measured live (`s7f`): the model alternated TaskList / work / TaskList,
        // spending 5 of 9 turns on bookkeeping alone — ~142s of a 269s run.
        "Declare and update a structured task list for the current goal. Renders visibly in the preview pane.          Actions: set (declare), start, complete, fail, block, get. `block` (with `reason` and `who`: self | agent | user) is for a task that can't go on until something changes; `who: user` only when just the user can clear it (a key, a decision, access, hardware) and it shows them as \"needs you\". `index` is 0-BASED: the first task is index 0. Every update returns the whole plan with what is still open.          IMPORTANT: send TaskList updates in the SAME turn as the work they describe — mark the finished item          complete, mark the next one started, AND make the next real tool call together in one message.          A turn containing only TaskList costs a full round-trip and moves nothing forward.          Only the first `set` is worth a turn of its own."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"action": "set|start|complete|fail|block|get", "tasks": ["..."], "index": 0, "reason": "...", "who": "self|agent|user"}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        // The registry-level tool operates on the PROCESS-GLOBAL store (the one
        // the desktop UI's `get_tasks` reads). The engine intercepts `TaskList`
        // for sub-agent runs and calls [`apply_tasklist_action`] with a private
        // per-run store instead — see `engine.rs`.
        apply_tasklist_action(crate::tasklist::TaskListStore::get(), &args)
    }
}

/// Core TaskList dispatch, decoupled from the [`Tool`] trait so the engine can
/// route the call to a specific store. The main agent uses the process-global
/// store (so the UI task tracker sees its plan); each spawned sub-agent gets its
/// own store so a parallel fan-out doesn't stomp the main agent's list or each
/// other's.
pub fn apply_tasklist_action(
    store: &crate::tasklist::TaskListStore,
    args: &serde_json::Value,
) -> ToolResult {
    const NAME: &str = "TaskList";
    let parsed: TaskListArgs = match serde_json::from_value(args.clone()) {
        Ok(p) => p,
        Err(e) => {
            return ToolResult {
                name: NAME.to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("invalid args: {e}"),
                    "args_received": args,
                }),
            };
        }
    };

    match parsed.action.as_str() {
        "set" => {
            let raw_tasks = parsed.tasks.unwrap_or_default();
            if raw_tasks.is_empty() {
                return ToolResult {
                    name: NAME.to_string(),
                    ok: false,
                    data: serde_json::json!({"error": "'set' needs at least one task"}),
                };
            }
            if raw_tasks.len() > MAX_TASKS {
                return ToolResult {
                    name: NAME.to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("too many tasks ({} > {MAX_TASKS})", raw_tasks.len()),
                    }),
                };
            }
            let items: Vec<TaskItem> = raw_tasks
                .into_iter()
                .map(|label| TaskItem {
                    label: label.chars().take(MAX_LABEL_LEN).collect(),
                    status: TaskStatus::Pending,
                    fail_reason: None,
                    blocked_on: None,
                })
                .collect();
            store.set_tasks(items.clone());
            ToolResult {
                name: NAME.to_string(),
                ok: true,
                data: serde_json::json!({
                    "action": "set",
                    "count": items.len(),
                    "tasks": items,
                }),
            }
        }
        "start" => update_status(store, parsed.index, TaskStatus::InProgress, None, NAME),
        "complete" => update_status(store, parsed.index, TaskStatus::Completed, None, NAME),
        "fail" => update_status(store, parsed.index, TaskStatus::Failed, parsed.reason, NAME),
        "block" => block(store, parsed.index, parsed.reason, parsed.who.as_deref(), NAME),
        "get" => {
            let snapshot = store.snapshot();
            ToolResult {
                name: NAME.to_string(),
                ok: true,
                data: serde_json::json!({
                    "action": "get",
                    "count": snapshot.len(),
                    "tasks": snapshot,
                }),
            }
        }
        other => ToolResult {
            name: NAME.to_string(),
            ok: false,
            data: serde_json::json!({
                "error": format!("unknown action '{other}' (expected set / start / complete / fail / block / get)"),
            }),
        },
    }
}

/// What to do about a blocker, by who can clear it.
fn blocker_guidance(who: &str) -> &'static str {
    match who {
        "user" => "Noted as waiting on the user; it shows as \"needs you\" in their plan. Keep doing every task it \
                   doesn't block. If it stops the whole task, ask now with AskUser (what you need, why, and what \
                   you tried); otherwise list it at the end with exactly what they need to do.",
        "agent" => "A sub-agent could clear this: if it's a separate piece of work, hand it to one (SpawnAgents) \
                    and carry on with the rest meanwhile.",
        _ => "You're clearing this yourself: change something real each try. If two more tries don't move it, \
              decide who can clear it and mark it again with that `who`.",
    }
}

fn block(
    store: &crate::tasklist::TaskListStore,
    index: Option<usize>,
    reason: Option<String>,
    who: Option<&str>,
    tool_name: &'static str,
) -> ToolResult {
    let fail = |msg: String| ToolResult { name: tool_name.to_string(), ok: false, data: serde_json::json!({ "error": msg }) };
    let Some(idx) = index else {
        return fail("'index' is required for block".into());
    };
    let Some(reason) = reason.map(|r| r.trim().chars().take(MAX_LABEL_LEN).collect::<String>()).filter(|r| !r.is_empty()) else {
        return fail("'reason' is required for block: say what stops the task".into());
    };
    let who = match who.map(|w| w.trim().to_lowercase()).as_deref() {
        Some("user" | "owner" | "you") => "user",
        Some("agent" | "subagent" | "sub-agent") => "agent",
        _ => "self",
    };
    match store.block(idx, reason, who) {
        Ok(item) => ToolResult {
            name: tool_name.to_string(),
            ok: true,
            data: serde_json::json!({
                "action": "Blocked",
                "index": idx,
                "task": item.label,
                "who": who,
                "next": blocker_guidance(who),
            }),
        },
        Err(msg) => fail(format!("{msg}. Indexes are 0-based: the first task is 0.")),
    }
}

fn update_status(
    store: &crate::tasklist::TaskListStore,
    index: Option<usize>,
    new_status: TaskStatus,
    reason: Option<String>,
    tool_name: &'static str,
) -> ToolResult {
    let Some(idx) = index else {
        return ToolResult {
            name: tool_name.to_string(),
            ok: false,
            data: serde_json::json!({"error": "'index' is required for start/complete/fail"}),
        };
    };
    let plan = |store: &crate::tasklist::TaskListStore| {
        let items = store.snapshot();
        let open: Vec<serde_json::Value> = items
            .iter()
            .enumerate()
            .filter(|(_, t)| !matches!(t.status, TaskStatus::Completed | TaskStatus::Failed | TaskStatus::Blocked))
            .map(|(i, t)| serde_json::json!({ "index": i, "label": t.label }))
            .collect();
        (items, open)
    };
    match store.update(idx, new_status, reason) {
        Ok(item) => {
            // A success shows only what is still open (enough to see an
            // off-by-one: item 0 stays listed), not the whole plan again. Echoing
            // every item on every update put N copies of the plan in the
            // transcript (owner's harness log: 7 copies for a 5-item plan).
            let (_, open) = plan(store);
            let open_count = open.len();
            let shown: Vec<serde_json::Value> = open.into_iter().take(10).collect();
            ToolResult {
                name: tool_name.to_string(),
                ok: true,
                data: serde_json::json!({
                    "action": format!("{:?}", new_status),
                    "index": idx,
                    "task": item.label,
                    "open_count": open_count,
                    "still_open": shown,
                }),
            }
        }
        Err(msg) => {
            let (items, open) = plan(store);
            ToolResult {
                name: tool_name.to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("{msg}. Indexes are 0-based: the first task is 0."),
                    "index": idx,
                    "still_open": open,
                    "plan": items,
                }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasklist::TaskListStore;

    fn set(store: &TaskListStore, labels: &[&str]) -> ToolResult {
        apply_tasklist_action(
            store,
            &serde_json::json!({ "action": "set", "tasks": labels }),
        )
    }

    #[test]
    fn apply_action_targets_the_given_store_not_the_global() {
        // Two independent per-run stores (what each spawned sub-agent gets).
        let a = TaskListStore::new();
        let b = TaskListStore::new();
        assert!(set(&a, &["a1", "a2", "a3"]).ok);
        assert!(set(&b, &["b1"]).ok);

        // Each store holds ONLY its own plan — no cross-contamination.
        let sa = a.snapshot();
        let sb = b.snapshot();
        assert_eq!(sa.len(), 3);
        assert_eq!(sb.len(), 1);
        assert_eq!(sa[0].label, "a1");
        assert_eq!(sb[0].label, "b1");

        // Mutating one (mark a1 complete) leaves the other untouched.
        assert!(apply_tasklist_action(
            &a,
            &serde_json::json!({ "action": "complete", "index": 0 })
        )
        .ok);
        assert_eq!(a.snapshot()[0].status, TaskStatus::Completed);
        assert_eq!(b.snapshot()[0].status, TaskStatus::Pending);
    }

    /// The off-by-one that kept a finished build "unfinished" for 40 iterations:
    /// counting from 1 leaves item 0 open — every result now says so.
    #[test]
    fn every_update_shows_what_is_still_open() {
        let s = TaskListStore::new();
        assert!(set(&s, &["write tests", "run suite", "fix failures", "report"]).ok);
        let mut last = None;
        for i in 1..=3 {
            last = Some(apply_tasklist_action(&s, &serde_json::json!({ "action": "complete", "index": i })));
        }
        let r = last.unwrap();
        assert!(r.ok);
        let open = r.data["still_open"].as_array().unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0]["index"], 0);
        assert_eq!(open[0]["label"], "write tests");
        // A 1-based "4" is out of range: the error names the base and the plan.
        let bad = apply_tasklist_action(&s, &serde_json::json!({ "action": "complete", "index": 4 }));
        assert!(!bad.ok);
        assert!(bad.data["error"].as_str().unwrap().contains("0-based"));
        assert_eq!(bad.data["still_open"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn set_rejects_empty_and_oversized_lists() {
        let s = TaskListStore::new();
        assert!(!apply_tasklist_action(&s, &serde_json::json!({ "action": "set", "tasks": [] })).ok);
        let too_many: Vec<String> = (0..MAX_TASKS + 1).map(|i| i.to_string()).collect();
        assert!(
            !apply_tasklist_action(&s, &serde_json::json!({ "action": "set", "tasks": too_many }))
                .ok
        );
        assert!(s.is_empty(), "a rejected set must not mutate the store");
    }

    /// A blocked task says who can clear it; only the user's ones are "needs you",
    /// and blocked work isn't counted as still open.
    #[test]
    fn a_blocked_task_says_who_can_clear_it() {
        let s = TaskListStore::new();
        assert!(set(&s, &["Deploy", "Write docs"]).ok);
        let r = apply_tasklist_action(
            &s,
            &serde_json::json!({"action": "block", "index": 0, "reason": "needs the AWS key", "who": "owner"}),
        );
        assert!(r.ok, "{:?}", r.data);
        assert_eq!(r.data["who"], "user");
        assert!(r.data["next"].as_str().unwrap().contains("needs you"));
        let snap = s.snapshot();
        assert_eq!(snap[0].status, TaskStatus::Blocked);
        assert_eq!(snap[0].blocked_on.as_deref(), Some("user"));
        assert_eq!(s.waiting_on_user(), vec![("Deploy".to_string(), "needs the AWS key".to_string())]);
        // Completing the next task lists only it as open.
        let done = apply_tasklist_action(&s, &serde_json::json!({"action": "start", "index": 1}));
        assert_eq!(done.data["open_count"], 1);
        // A reason is required, and the default `who` is the agent itself.
        assert!(!apply_tasklist_action(&s, &serde_json::json!({"action": "block", "index": 1})).ok);
        let me = apply_tasklist_action(&s, &serde_json::json!({"action": "block", "index": 1, "reason": "flaky test"}));
        assert_eq!(me.data["who"], "self");
        // Any later status clears who it was blocked on.
        assert!(apply_tasklist_action(&s, &serde_json::json!({"action": "complete", "index": 0})).ok);
        assert_eq!(s.snapshot()[0].blocked_on, None);
    }
}
