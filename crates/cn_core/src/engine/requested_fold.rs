//! `/compact`: a fold the user asks for, between turns.
//!
//! The desktop rebuilds the model's history before every send (`load_history_seed`
//! in the host), so a summary only counts if that rebuild finds it. It finds it in
//! the chat's local transcript: `reconcile` lines the saved messages up with the
//! cloud's user turns, and everything before them stays folded into the summary at
//! index 1. So this module's job ends at a new message list, and the host saves that
//! as the transcript. The cloud's copy, and the thread on screen, aren't touched.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::auth::inference::ChatMessage;
use crate::tools::compaction;

/// The summary is a long request on a big chat (88 s measured); the same bound the
/// run's own fold has.
const FOLD_DEADLINE: Duration = Duration::from_secs(240);

/// A finished `/compact`. `removed == 0`: nothing changed, and `messages` is empty.
#[derive(Debug, Clone, Default)]
pub struct RequestedFold {
    pub messages: Vec<ChatMessage>,
    pub removed: usize,
    pub saved_tokens: usize,
    /// The conversation's estimated size afterwards, for the context meter.
    pub context_tokens: usize,
}

/// Why a `/compact` didn't finish. Nothing was changed either way.
#[derive(Debug, Clone, PartialEq)]
pub enum FoldStopped {
    Cancelled,
    TimedOut,
}

/// Fold `messages` (a chat's seed), watching `cancel` while the summary is written.
pub async fn fold_on_request(
    messages: &[ChatMessage],
    model: &str,
    plan: Option<&crate::tasklist::TaskListStore>,
    focus: Option<&str>,
    cancel: Arc<AtomicBool>,
    completer: &dyn crate::tools::Completer,
) -> Result<RequestedFold, FoldStopped> {
    fold_within(messages, model, plan, focus, cancel, completer, FOLD_DEADLINE).await
}

async fn fold_within(
    messages: &[ChatMessage],
    model: &str,
    plan: Option<&crate::tasklist::TaskListStore>,
    focus: Option<&str>,
    cancel: Arc<AtomicBool>,
    completer: &dyn crate::tools::Completer,
    deadline: Duration,
) -> Result<RequestedFold, FoldStopped> {
    let config = compaction::config_for_model(model, true);
    let pinned = plan.and_then(super::tool_detail::pinned_plan);
    let result = {
        let fold = compaction::compact_on_request(messages, config, completer, pinned.as_deref(), focus);
        tokio::pin!(fold);
        let started = std::time::Instant::now();
        let mut tick = tokio::time::interval(Duration::from_millis(150));
        loop {
            tokio::select! {
                res = &mut fold => break res,
                _ = tick.tick() => {
                    if cancel.load(Ordering::SeqCst) {
                        return Err(FoldStopped::Cancelled);
                    }
                    if started.elapsed() >= deadline {
                        log::warn!("[compact] the requested fold ran past {}s; nothing changed", deadline.as_secs());
                        return Err(FoldStopped::TimedOut);
                    }
                }
            }
        }
    };
    if result.removed == 0 {
        return Ok(RequestedFold::default());
    }
    let cpt = config.chars_per_token;
    let before = compaction::estimate_total_tokens_cpt(messages, cpt);
    let after = compaction::estimate_total_tokens_cpt(&result.compacted, cpt);
    Ok(RequestedFold {
        removed: result.removed,
        saved_tokens: before.saturating_sub(after),
        context_tokens: after,
        messages: result.compacted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::inference::InferenceError;

    /// Never answers.
    struct Stuck;
    #[async_trait::async_trait]
    impl crate::tools::Completer for Stuck {
        async fn complete(&self, _: &[ChatMessage]) -> Result<String, InferenceError> {
            std::future::pending().await
        }
    }

    struct Answers;
    #[async_trait::async_trait]
    impl crate::tools::Completer for Answers {
        async fn complete(&self, _: &[ChatMessage]) -> Result<String, InferenceError> {
            Ok("- Goal: FOLDED".to_string())
        }
    }

    fn chat() -> Vec<ChatMessage> {
        let mut m = vec![ChatMessage::system("sys")];
        for k in 0..8 {
            m.push(ChatMessage::user(format!("ask {k} {}", "detail ".repeat(60))));
            m.push(ChatMessage::assistant(format!("answer {k} {}", "finding ".repeat(60))));
        }
        m
    }

    #[tokio::test]
    async fn stop_ends_a_summary_that_never_comes() {
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            flag.store(true, Ordering::SeqCst);
        });
        let msgs = chat();
        let got = tokio::time::timeout(Duration::from_secs(5), fold_on_request(&msgs, "glm5.3", None, None, cancel, &Stuck)).await;
        assert_eq!(got.expect("Stop must end it").unwrap_err(), FoldStopped::Cancelled);
    }

    #[tokio::test]
    async fn a_summary_past_its_deadline_gives_up_and_changes_nothing() {
        let msgs = chat();
        let got = fold_within(&msgs, "glm5.3", None, None, Arc::new(AtomicBool::new(false)), &Stuck, Duration::from_millis(50)).await;
        assert_eq!(got.unwrap_err(), FoldStopped::TimedOut);
    }

    #[tokio::test]
    async fn a_fold_reports_what_it_saved_and_carries_the_plan() {
        let msgs = chat();
        let plan = crate::tasklist::TaskListStore::new();
        plan.set_tasks(vec![crate::tools::TaskItem {
            label: "Finish the parser".into(),
            status: crate::tools::TaskStatus::InProgress,
            fail_reason: None,
            blocked_on: None,
        }]);
        let done = fold_on_request(&msgs, "glm5.3", Some(&plan), None, Arc::new(AtomicBool::new(false)), &Answers).await.unwrap();
        assert!(done.removed > 0);
        assert!(done.saved_tokens > 0);
        assert!(done.context_tokens > 0);
        let summary = done.messages[1].content.as_deref().unwrap();
        assert!(summary.contains("FOLDED"));
        assert!(summary.contains("Finish the parser"), "the open plan survives the fold");
    }
}
