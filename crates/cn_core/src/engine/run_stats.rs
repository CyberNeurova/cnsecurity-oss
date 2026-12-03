//! Per-run measurements: which guards fired, how often the history was folded,
//! and why the run ended — one `[run]` summary line per run at info level, plus
//! one `[guard]` line per firing.
//!
//! The loop/finish machinery in `run_headless` had no record of what it did: the
//! guards logged at debug (off in release) and nothing said why a run ended, so
//! "it loops almost every time" could not be measured, only argued about
//!. This is observation only — nothing
//! here changes what the run does.

use std::collections::BTreeMap;

use super::HeadlessOutcome;

const TARGET: &str = "cyberneurova::engine::run";

#[derive(Debug, Default)]
pub(crate) struct RunStats {
    /// Firings per guard key (`detected:norm_loop`, `refused:duplicate`, …).
    counts: BTreeMap<String, u32>,
    /// History folds that ran (normal + stall + context-length recovery).
    pub folds: u32,
    /// Inference attempts that failed and were retried.
    pub retries: u32,
}

impl RunStats {
    /// Count one firing of `key` at iteration `i` and log it. `detail` is a short
    /// human hint (a tool name, a reason); keep it short, it goes to the log.
    pub fn note(&mut self, key: &str, i: usize, detail: &str) {
        *self.counts.entry(key.to_string()).or_insert(0) += 1;
        if detail.is_empty() {
            log::info!(target: TARGET, "[guard] iter {i}: {key}");
        } else {
            let d = crate::text::floor_char_boundary(detail, 160);
            log::info!(target: TARGET, "[guard] iter {i}: {key} ({d})");
        }
    }

    #[cfg(test)]
    pub fn count(&self, key: &str) -> u32 {
        self.counts.get(key).copied().unwrap_or(0)
    }

    /// Why the run ended, as one word, from its outcome.
    pub fn end_reason(o: &HeadlessOutcome) -> &'static str {
        match o.error.as_deref() {
            Some("cancelled") => "stopped",
            Some("connection_lost") => "connection_lost",
            Some(_) if o.limit.is_some() => "usage_limit",
            Some(e) if e.starts_with("Stopped") => "loop_stop",
            Some(e) if e.starts_with("timed out") || e.starts_with("stalled") => "timed_out",
            Some(_) => "error",
            None if o.stopped_early.is_some() => "wrapped_up",
            None if o.final_reply.trim().is_empty() => "no_reply",
            None => "finished",
        }
    }

    /// The one-line summary for the end of a run.
    pub fn summary(&self, o: &HeadlessOutcome, secs: u64, sub_agent: bool) -> String {
        let guards = if self.counts.is_empty() {
            "none".to_string()
        } else {
            self.counts.iter().map(|(k, n)| format!("{k}={n}")).collect::<Vec<_>>().join(",")
        };
        let mut fails: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
        for c in &o.tool_calls {
            if let Some(name) = c.strip_suffix("(ok=false)") {
                *fails.entry(name).or_default() += 1;
            }
        }
        let fails = if fails.is_empty() {
            "none".to_string()
        } else {
            fails.iter().map(|(k, n)| format!("{k}={n}")).collect::<Vec<_>>().join(",")
        };
        format!(
            "[run] end={} {}iterations={} tool_calls={} failed_calls={} folds={} retries={} secs={} guards={}",
            Self::end_reason(o),
            if sub_agent { "sub_agent " } else { "" },
            o.iterations,
            o.tool_calls.len(),
            fails,
            self.folds,
            self.retries,
            secs,
            guards,
        )
    }

    pub fn log_summary(&self, o: &HeadlessOutcome, secs: u64, sub_agent: bool) {
        log::info!(target: TARGET, "{}", self.summary(o, secs, sub_agent));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(error: Option<&str>, reply: &str) -> HeadlessOutcome {
        HeadlessOutcome {
            final_reply: reply.into(),
            turn_text: String::new(),
            tool_calls: vec!["FileRead".into(), "Grep".into()],
            iterations: 7,
            lines_added: 0,
            lines_removed: 0,
            files_changed: 0,
            messages: vec![],
            error: error.map(str::to_string),
            context_tokens: None,
            error_code: None,
            limit: None,
            unread_steer: None,
            stopped_early: None,
            steer_marks: Vec::new(),
        }
    }

    #[test]
    fn the_summary_names_the_end_and_every_guard() {
        let mut s = RunStats::default();
        s.note("detected:norm_loop", 3, "FileRead");
        s.note("detected:norm_loop", 4, "");
        s.note("delivered:norm_loop", 4, "");
        s.folds = 2;
        let line = s.summary(&outcome(None, "done"), 42, false);
        assert_eq!(
            line,
            "[run] end=finished iterations=7 tool_calls=2 failed_calls=none folds=2 retries=0 secs=42 \
             guards=delivered:norm_loop=1,detected:norm_loop=2"
        );
        assert_eq!(s.count("detected:norm_loop"), 2);
        // Failed calls are counted by tool.
        let mut o = outcome(None, "done");
        o.tool_calls = vec!["ShellExec(ok=false)".into(), "FileEdit(ok=true)".into(), "ShellExec(ok=false)".into(), "FileEdit(ok=false)".into()];
        assert!(s.summary(&o, 1, false).contains("failed_calls=FileEdit=1,ShellExec=2"));
    }

    #[test]
    fn end_reasons_are_told_apart() {
        let r = |e: Option<&str>, reply: &str| RunStats::end_reason(&outcome(e, reply));
        assert_eq!(r(Some("cancelled"), ""), "stopped");
        assert_eq!(r(Some("connection_lost"), "x"), "connection_lost");
        assert_eq!(r(Some("Stopped — the model repeated the same Grep call 6 times"), ""), "loop_stop");
        assert_eq!(r(Some("stalled — no activity for 300s"), ""), "timed_out");
        assert_eq!(r(Some("The server returned 524"), ""), "error");
        assert_eq!(r(None, "  "), "no_reply");
        assert_eq!(r(None, "answer"), "finished");
    }
}
