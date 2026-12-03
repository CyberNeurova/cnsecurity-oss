//! `Team`: an agent gathers several of the user's co-workers into a group that
//! agrees a plan, does the work and reports back. The four member tools are how
//! each of them answers the host while the team runs.
//!
//! The host (`src-tauri/src/commands/team.rs`) owns the team and picks who runs.
//! What the engine does here is small and can't be argued with by a model:
//! - `Team` asks the user for every group, in every mode, Bypass included (like the
//!   signed-in browser), and is refused when nobody can answer.
//! - A run gets one member tool at most, through its allowlist, so "agree before you
//!   write" is what the run can call, not something it's told.
//! - A member call the host accepts ends the run, so a team has no chatter after an
//!   answer and the host always knows where it stands.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::{Tool, ToolResult};
use crate::engine::{PermissionDecision, PermissionHandler, DEFERRED_NOTE};

pub const NAME: &str = "Team";
pub const PLAN: &str = "TeamPlan";
pub const AGREE: &str = "TeamAgree";
pub const TASK: &str = "TeamTask";
pub const FINISH: &str = "TeamFinish";

/// Co-workers in one team, the manager included.
pub const MIN_MEMBERS: usize = 2;
pub const MAX_MEMBERS: usize = 6;

type HostFuture<T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send>>;

/// Host side of `Team`.
#[derive(Clone)]
pub struct TeamHook {
    /// Check a call before anyone is asked: the approval card's text, or a plain
    /// refusal for the model. Creates nothing.
    pub prepare: Arc<dyn Fn(serde_json::Value) -> HostFuture<String> + Send + Sync>,
    /// The user said yes: make the group and start it. Returns at once.
    pub start: Arc<dyn Fn(serde_json::Value) -> HostFuture<serde_json::Value> + Send + Sync>,
}

/// Host side of the member tools: `(tool, args)` gives the line the run ends on, or
/// an error for the model to fix within its turn.
pub type TeamMemberHook = Arc<dyn Fn(&str, &serde_json::Value) -> Result<String, String> + Send + Sync>;

pub fn is_member_tool(name: &str) -> bool {
    matches!(name, PLAN | AGREE | TASK | FINISH)
}

/// What a run may look with while a plan is being agreed: nothing here writes, runs a
/// command or asks the user. Only what the co-worker was granted anyway.
pub const LOOK_TOOLS: &[&str] =
    &["FileRead", "ListDir", "Glob", "Grep", "CodeMap", "WebSearch", "WebFetch", "Diagnose", "Assess"];

/// Changing the folder mid-team would move the work out from under the plan.
const NEVER_IN_A_TEAM: &[&str] = &["SetWorkdir", "FindFolders", NAME];
/// The manager checks; if it's wrong the work reopens. A shell stays, since checking
/// usually means running something.
const NOT_WHILE_REVIEWING: &[&str] = &["FileWrite", "FileEdit", "PatchBinary", "Memory", "TaskList"];

/// A run while the plan is being agreed: look, then answer with `member_tool`.
pub fn agreeing_tools(granted: &HashSet<String>, member_tool: &str) -> HashSet<String> {
    LOOK_TOOLS
        .iter()
        .filter(|t| granted.contains(**t))
        .map(|t| t.to_string())
        .chain(std::iter::once(member_tool.to_string()))
        .collect()
}

/// A run doing its assignment: everything the co-worker has, plus `TeamTask`.
pub fn working_tools(granted: &HashSet<String>) -> HashSet<String> {
    let mut set: HashSet<String> = granted.iter().filter(|t| !NEVER_IN_A_TEAM.contains(&t.as_str())).cloned().collect();
    set.insert(TASK.to_string());
    set
}

/// The manager's check: as a working run, minus the tools that change files.
pub fn review_tools(granted: &HashSet<String>) -> HashSet<String> {
    let mut set: HashSet<String> = granted
        .iter()
        .filter(|t| !NEVER_IN_A_TEAM.contains(&t.as_str()) && !NOT_WHILE_REVIEWING.contains(&t.as_str()))
        .cloned()
        .collect();
    set.insert(FINISH.to_string());
    set
}

/// These tools exist only where the host wired them: no hook, no tool.
pub fn retain_for_run(registry: &mut Vec<Box<dyn Tool>>, has_team: bool, has_member: bool) {
    registry.retain(|t| match t.name() {
        NAME => has_team,
        n if is_member_tool(n) => has_member,
        _ => true,
    });
}

fn result(name: &str, ok: bool, data: serde_json::Value) -> ToolResult {
    ToolResult { name: name.into(), ok, data }
}

/// How a `Team` call went, for the run's record of who was asked.
#[derive(Debug, Clone, PartialEq)]
pub enum TeamVerdict {
    Started,
    Refused,
    Declined(String),
    Deferred(String),
}

/// The whole of a `Team` call: check it, ask, start. `handler` blocks on the user, so
/// it runs off the async workers. `declined` holds the cards already refused in this
/// run; `owner_away` means a request is already waiting, so nothing else is asked.
pub async fn gated_run(
    args: &serde_json::Value,
    hook: Option<&TeamHook>,
    handler: Option<PermissionHandler>,
    declined: &HashSet<String>,
    owner_away: bool,
) -> (ToolResult, TeamVerdict) {
    let Some(hook) = hook else {
        return (result(NAME, false, serde_json::json!({ "error": "teams aren't available here" })), TeamVerdict::Refused);
    };
    let card = match (hook.prepare)(args.clone()).await {
        Ok(card) => card,
        Err(e) => return (result(NAME, false, serde_json::json!({ "error": e })), TeamVerdict::Refused),
    };
    let denied = |card: String| {
        let note = "The user DECLINED this team, so nothing was created. Don't gather these co-workers another way, and don't ask again unless the user does. Carry on with any part of the task that doesn't need them.";
        (result(NAME, false, serde_json::json!({ "error": "denied by user", "note": note })), TeamVerdict::Declined(card))
    };
    if declined.contains(&card) {
        return denied(card);
    }
    let waiting = |card: String| {
        (result(NAME, false, serde_json::json!({ "error": "waiting on the user", "note": DEFERRED_NOTE })), TeamVerdict::Deferred(card))
    };
    if owner_away {
        return waiting(card);
    }
    let nobody = || {
        let note = "This run has nobody to answer an approval, so no team was created. Say in your reply that this needs the user.";
        (result(NAME, false, serde_json::json!({ "error": "denied: nobody is here to approve a team", "note": note })), TeamVerdict::Refused)
    };
    let Some(handler) = handler else {
        return nobody();
    };
    let shown = card.clone();
    let decision = tokio::task::spawn_blocking(move || handler(NAME, &shown)).await.unwrap_or(PermissionDecision::Deny);
    match decision {
        // Per group: "always" is taken as yes to this one.
        PermissionDecision::Allow | PermissionDecision::AllowAlways => {}
        PermissionDecision::Deny => return denied(card),
        PermissionDecision::Refused => return nobody(),
        PermissionDecision::Deferred => return waiting(card),
    }
    match (hook.start)(args.clone()).await {
        Ok(data) => (result(NAME, true, data), TeamVerdict::Started),
        Err(e) => (result(NAME, false, serde_json::json!({ "error": e })), TeamVerdict::Refused),
    }
}

/// A member tool's call: `(result, the line the run ends on)` when the host took it.
pub fn run_member(name: &str, args: &serde_json::Value, hook: Option<&TeamMemberHook>) -> (ToolResult, Option<String>) {
    let Some(hook) = hook else {
        return (result(name, false, serde_json::json!({ "error": "there's no team in this run" })), None);
    };
    match hook(name, args) {
        Ok(line) => (result(name, true, serde_json::json!({ "recorded": true, "note": "Recorded. Your turn ends here." })), Some(line)),
        Err(e) => (result(name, false, serde_json::json!({ "error": e })), None),
    }
}

/// Registry entry (dispatch is intercepted by the engine, like `Chats`).
pub struct Team;

#[async_trait::async_trait]
impl Tool for Team {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Gather the user's co-workers into a new group to do something together: they agree a plan, do the work one at a \
         time, check it, and the outcome comes back here as a message. `members` are co-worker names. In a co-worker's own \
         chat you lead and they join you; elsewhere the first name leads. Use it only when the user wants co-workers on \
         this. The user approves every team. It returns at once: don't wait or poll."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"name": "Checkout rewrite", "members": ["Ada", "Bob"], "goal": "Move checkout to the new payments API, with its tests passing"}"#
    }
    async fn run(&self, _args: serde_json::Value) -> ToolResult {
        result(NAME, false, serde_json::json!({ "error": "teams aren't available here" }))
    }
}

macro_rules! member_tool {
    ($ty:ident, $name:expr, $desc:expr, $hint:expr) => {
        /// Registry entry; the engine intercepts the call and the host answers it.
        pub struct $ty;

        #[async_trait::async_trait]
        impl Tool for $ty {
            fn name(&self) -> &'static str {
                $name
            }
            fn description(&self) -> &'static str {
                $desc
            }
            fn args_hint(&self) -> &'static str {
                $hint
            }
            async fn run(&self, _args: serde_json::Value) -> ToolResult {
                result($name, false, serde_json::json!({ "error": "there's no team in this run" }))
            }
        }
    };
}

member_tool!(
    TeamPlan,
    PLAN,
    "Propose the team's plan: the goal, what done means (checks anyone could verify), and who does what. Everyone but you \
     needs an assignment. Ends your turn; your team then accepts or objects.",
    r#"{"goal": "Checkout uses the new API", "done_means": ["The checkout tests pass"], "assignments": [{"who": "Bob", "title": "Move the API calls", "detail": "src/checkout only"}]}"#
);
member_tool!(
    TeamAgree,
    AGREE,
    "Accept the plan, or object and say what has to change in `note`. Ends your turn.",
    r#"{"accept": true, "note": "Fine by me"}"#
);
member_tool!(
    TeamTask,
    TASK,
    "Report your assignment: `status` is done or blocked, `note` says what changed and what you checked, or what stops you. \
     Ends your turn.",
    r#"{"status": "done", "note": "Moved the calls; ran the checkout tests, 12 passed"}"#
);
member_tool!(
    TeamFinish,
    FINISH,
    "Report your check of the finished work. One entry in `checks` per point of what done means, by number, with the \
     evidence you saw. For anything unmet, say in `reopen` which assignment, by number, has to change and why. `summary` \
     goes to the user. Ends your turn.",
    r#"{"checks": [{"criterion": 1, "met": true, "evidence": "ran the tests, 12 passed"}], "reopen": [{"assignment": 1, "why": "the refund path still calls the old API"}], "summary": "Checkout is on the new API"}"#
);

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn hook(started: Arc<AtomicUsize>) -> TeamHook {
        TeamHook {
            prepare: Arc::new(|args| {
                Box::pin(async move {
                    if args["members"].as_array().is_some_and(|m| m.iter().any(|n| n == "Server bot")) {
                        Err("Server bot can't join a team".to_string())
                    } else {
                        Ok("Start team X?".to_string())
                    }
                })
            }),
            start: Arc::new(move |_| {
                let started = started.clone();
                Box::pin(async move {
                    started.fetch_add(1, Ordering::SeqCst);
                    Ok(json!({ "room": "r1" }))
                })
            }),
        }
    }
    fn answers(d: PermissionDecision, asked: Arc<AtomicUsize>) -> PermissionHandler {
        Arc::new(move |tool: &str, card: &str| {
            assert_eq!((tool, card), (NAME, "Start team X?"));
            asked.fetch_add(1, Ordering::SeqCst);
            d
        })
    }

    #[tokio::test]
    async fn a_team_starts_only_after_a_yes() {
        let (started, asked) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let args = json!({ "members": ["Ada", "Bob"] });
        let h = hook(started.clone());

        let (r, v) = gated_run(&args, Some(&h), Some(answers(PermissionDecision::Deny, asked.clone())), &HashSet::new(), false).await;
        assert!(!r.ok && v == TeamVerdict::Declined("Start team X?".into()), "{r:?}");
        assert_eq!(started.load(Ordering::SeqCst), 0, "a decline creates nothing");

        let (r, v) = gated_run(&args, Some(&h), Some(answers(PermissionDecision::AllowAlways, asked.clone())), &HashSet::new(), false).await;
        assert!(r.ok && v == TeamVerdict::Started);
        assert_eq!(started.load(Ordering::SeqCst), 1);
        assert_eq!(asked.load(Ordering::SeqCst), 2, "asked each time, whatever the last answer was");
    }

    #[tokio::test]
    async fn nobody_to_ask_means_no_team() {
        let started = Arc::new(AtomicUsize::new(0));
        let h = hook(started.clone());
        let (r, _) = gated_run(&json!({ "members": ["Ada"] }), Some(&h), None, &HashSet::new(), false).await;
        assert!(!r.ok && r.data["error"].as_str().unwrap().contains("nobody is here"));
        assert_eq!(started.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_refusal_comes_before_the_card() {
        let (started, asked) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let h = hook(started.clone());
        let args = json!({ "members": ["Server bot"] });
        let (r, v) = gated_run(&args, Some(&h), Some(answers(PermissionDecision::Allow, asked.clone())), &HashSet::new(), false).await;
        assert!(!r.ok && v == TeamVerdict::Refused && r.data["error"].as_str().unwrap().contains("Server bot"));
        assert_eq!(asked.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_declined_card_or_a_waiting_owner_asks_nothing_more() {
        let (started, asked) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let h = hook(started.clone());
        let args = json!({ "members": ["Ada"] });
        let handler = || Some(answers(PermissionDecision::Allow, asked.clone()));
        let declined: HashSet<String> = ["Start team X?".to_string()].into();
        let (r, v) = gated_run(&args, Some(&h), handler(), &declined, false).await;
        assert!(!r.ok && matches!(v, TeamVerdict::Declined(_)));
        let (r, v) = gated_run(&args, Some(&h), handler(), &HashSet::new(), true).await;
        assert!(!r.ok && matches!(v, TeamVerdict::Deferred(_)));
        assert_eq!((asked.load(Ordering::SeqCst), started.load(Ordering::SeqCst)), (0, 0));
    }

    #[test]
    fn a_member_call_ends_the_run_only_when_the_host_takes_it() {
        let h: TeamMemberHook = Arc::new(|tool, args| {
            assert_eq!(tool, TASK);
            if args["note"].as_str().is_some_and(|n| !n.is_empty()) { Ok("Done.".to_string()) } else { Err("`note` is required".to_string()) }
        });
        let (r, end) = run_member(TASK, &json!({ "status": "done" }), Some(&h));
        assert!(!r.ok && end.is_none(), "the model can fix it within its turn");
        let (r, end) = run_member(TASK, &json!({ "status": "done", "note": "x" }), Some(&h));
        assert!(r.ok && end.as_deref() == Some("Done."));
        let (r, end) = run_member(TASK, &json!({}), None);
        assert!(!r.ok && end.is_none());
    }

    fn registry() -> Vec<Box<dyn Tool>> {
        crate::test_support::ensure_crypto_provider();
        let mut reg = crate::tools::agent_loop::registry_for_mode(crate::tools::ToolMode::FullAgent);
        reg.push(Box::new(crate::tools::memory_tool::MemoryTool::new(Some(std::env::temp_dir()))));
        reg
    }
    /// A co-worker granted everything the capabilities can give.
    fn everything() -> HashSet<String> {
        registry().iter().map(|t| t.name().to_string()).filter(|n| !is_member_tool(n)).collect()
    }

    /// The core of "agree before you write": what's left after the allowlist.
    #[test]
    fn while_agreeing_a_run_cannot_change_anything() {
        for answer in [PLAN, AGREE] {
            let allow = agreeing_tools(&everything(), answer);
            let mut reg = registry();
            reg.retain(|t| allow.contains(t.name()));
            let names: Vec<&str> = reg.iter().map(|t| t.name()).collect();
            for tool in ["FileWrite", "FileEdit", "ShellExec", "RunTests", "Memory", "SaveSkill", "PatchBinary", "SpawnAgents", "LoadTools", "AskUser", "TaskList", "Team", TASK, FINISH] {
                assert!(!names.contains(&tool), "{tool} exists while agreeing");
            }
            assert!(names.contains(&answer) && names.contains(&"FileRead"));
            for n in &names {
                assert!(crate::engine::risk_is_safe(n, &json!({})), "{n} isn't a read-only tool");
            }
        }
    }

    #[test]
    fn agreeing_grants_nothing_the_coworker_lacks() {
        let granted: HashSet<String> = ["FileRead".to_string()].into();
        let allow = agreeing_tools(&granted, AGREE);
        assert_eq!(allow, [String::from("FileRead"), AGREE.to_string()].into());
    }

    #[test]
    fn working_and_reviewing_have_their_own_answer_and_no_way_out_of_the_team() {
        let all = everything();
        let work = working_tools(&all);
        assert!(work.contains("FileWrite") && work.contains(TASK));
        let review = review_tools(&all);
        assert!(review.contains(FINISH) && review.contains("ShellExec"));
        assert!(!review.contains("FileWrite") && !review.contains("FileEdit"));
        for set in [&work, &review] {
            assert!(!set.contains("SetWorkdir") && !set.contains(NAME), "a team can't move folder or start a team");
            assert!(!set.contains(PLAN) && !set.contains(AGREE));
        }
    }

    #[test]
    fn without_a_hook_these_tools_do_not_exist() {
        let mut reg = registry();
        retain_for_run(&mut reg, false, false);
        for t in reg.iter() {
            assert!(t.name() != NAME && !is_member_tool(t.name()), "{} stayed", t.name());
        }
        let mut reg = registry();
        retain_for_run(&mut reg, true, false);
        assert!(reg.iter().any(|t| t.name() == NAME));
        let mut reg = registry();
        retain_for_run(&mut reg, false, true);
        assert!(reg.iter().any(|t| t.name() == TASK) && !reg.iter().any(|t| t.name() == NAME));
    }

    /// Every one of them is core, so a run that has it gets its schema with no
    /// `LoadTools` (a team run doesn't have `LoadTools`).
    #[test]
    fn a_team_run_is_sent_its_tool() {
        for name in [NAME, PLAN, AGREE, TASK, FINISH] {
            assert!(crate::tools::disclosure::is_core(name), "{name} isn't core");
        }
    }
}
