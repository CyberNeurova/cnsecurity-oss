//! Model failover and usage metering.
//!
//! - [`FailoverCompleter`]: an ordered chain of model clients. A call goes to
//!   the first healthy one; when it fails for a reason that is the service's,
//!   not the request's (down, overloaded, rate-limited, a refused key, a
//!   network error) the next one gets it. Only before anything was streamed:
//!   a reply already half shown is never restarted on another model. Each link
//!   has a circuit breaker: after [`TRIP_AFTER`] failures in a row it is
//!   skipped for [`COOL_DOWN`], then tried again once.
//! - [`Meter`] and [`MeteredCompleter`]: calls and tokens per model. Output
//!   tokens are the provider's count when it reports one (streams), else
//!   estimated from the text, like input tokens (`models::estimate_tokens`).
//!   Estimates are marked as such in [`Usage`].

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::auth::inference::{ChatMessage, InferenceError, StreamSidechannel, Tool};
use crate::tools::completer::{Completer, CompletionOutput};

/// Failures in a row that open a link's breaker.
pub const TRIP_AFTER: u32 = 3;
/// How long an open breaker skips its link.
pub const COOL_DOWN: Duration = Duration::from_secs(60);

/// Is this failure the service's (so another model may answer) rather than
/// the request's (which would fail anywhere: too long, refused content)?
pub fn worth_failing_over(e: &InferenceError) -> bool {
    match e {
        InferenceError::ModelUnavailable { .. }
        | InferenceError::ServerError { .. }
        | InferenceError::RateLimited(_)
        | InferenceError::Transport(_)
        | InferenceError::KeyRejected
        | InferenceError::AuthExpired
        | InferenceError::TierInsufficient { .. } => true,
        // 404 (no such model for this key), 408 and 409: the model or the
        // moment, not the request.
        InferenceError::BadRequest { status, .. } => matches!(status, 404 | 408 | 409),
        InferenceError::ContextLengthExceeded { .. } => false,
    }
}

#[derive(Default)]
struct Breaker {
    fails: AtomicU32,
    /// Monotonic millis (since `epoch`) until which the link is skipped.
    open_until: AtomicU64,
}

/// One model in a chain.
pub struct Link {
    /// What to call it in records and messages (a model key, never a secret).
    pub label: String,
    pub completer: Arc<dyn Completer>,
    breaker: Breaker,
}

impl Link {
    pub fn new(label: impl Into<String>, completer: Arc<dyn Completer>) -> Self {
        Self { label: label.into(), completer, breaker: Breaker::default() }
    }
}

/// An ordered chain of models with circuit breakers (see the module notes).
pub struct FailoverCompleter {
    links: Vec<Link>,
    epoch: Instant,
    meter: Option<Arc<Meter>>,
    /// The engine asked for a tool on the next call; given to whichever link answers.
    want_tool: AtomicBool,
}

impl FailoverCompleter {
    /// `links` in order of preference; at least one.
    pub fn new(links: Vec<Link>) -> Self {
        assert!(!links.is_empty(), "a failover chain needs at least one model");
        Self { links, epoch: Instant::now(), meter: None, want_tool: AtomicBool::new(false) }
    }

    /// Count each switch to another model in `meter`.
    pub fn with_meter(mut self, meter: Arc<Meter>) -> Self {
        self.meter = Some(meter);
        self
    }

    pub fn labels(&self) -> Vec<&str> {
        self.links.iter().map(|l| l.label.as_str()).collect()
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// The order to try now: closed breakers first (in preference order), then
    /// open ones whose cool-down is over (one trial each); a chain whose links
    /// are all open still tries them, soonest-to-close first, rather than fail
    /// without asking anyone.
    fn order(&self) -> Vec<usize> {
        let now = self.now_ms();
        let (mut ready, mut cooling): (Vec<usize>, Vec<usize>) =
            (0..self.links.len()).partition(|&i| self.links[i].breaker.open_until.load(Ordering::Relaxed) <= now);
        cooling.sort_by_key(|&i| self.links[i].breaker.open_until.load(Ordering::Relaxed));
        ready.extend(cooling);
        ready
    }

    fn succeeded(&self, i: usize) {
        let b = &self.links[i].breaker;
        b.fails.store(0, Ordering::Relaxed);
        b.open_until.store(0, Ordering::Relaxed);
    }

    fn failed(&self, i: usize, e: &InferenceError) {
        let b = &self.links[i].breaker;
        let n = b.fails.fetch_add(1, Ordering::Relaxed) + 1;
        // A refused key or a missing model won't fix itself in a minute.
        let trip = matches!(e, InferenceError::KeyRejected | InferenceError::BadRequest { status: 404, .. }) || n >= TRIP_AFTER;
        if trip {
            b.open_until.store(self.now_ms() + COOL_DOWN.as_millis() as u64, Ordering::Relaxed);
        }
        log::warn!("[failover] {} failed ({n} in a row{}): {e}", self.links[i].label, if trip { ", skipped for a while" } else { "" });
    }

    fn switched(&self, from: usize, to: usize) {
        log::info!("[failover] {} → {}", self.links[from].label, self.links[to].label);
        if let Some(m) = &self.meter {
            m.failovers.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn arm(&self, i: usize) {
        if self.want_tool.swap(false, Ordering::Relaxed) {
            self.links[i].completer.require_tool_next();
        }
    }
}

/// Run `call` down the chain: the first success, or the last failure.
macro_rules! down_the_chain {
    ($self:ident, $i:ident, $emitted:expr, $call:expr) => {{
        let order = $self.order();
        let mut last: Option<InferenceError> = None;
        let mut prev: Option<usize> = None;
        for $i in order {
            if let Some(p) = prev {
                $self.switched(p, $i);
            }
            $self.arm($i);
            match $call {
                Ok(v) => {
                    $self.succeeded($i);
                    return Ok(v);
                }
                Err(e) => {
                    $self.failed($i, &e);
                    let stop = !worth_failing_over(&e) || $emitted;
                    last = Some(e);
                    if stop {
                        break;
                    }
                    prev = Some($i);
                }
            }
        }
        Err(last.unwrap_or_else(|| InferenceError::Transport("no model to call".into())))
    }};
}

#[async_trait::async_trait]
impl Completer for FailoverCompleter {
    async fn complete(&self, messages: &[ChatMessage]) -> Result<String, InferenceError> {
        down_the_chain!(self, i, false, self.links[i].completer.complete(messages).await)
    }

    async fn complete_streaming(
        &self,
        messages: &[ChatMessage],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
    ) -> Result<String, InferenceError> {
        let emitted = AtomicBool::new(false);
        let mut relay = |t: &str| {
            if !t.is_empty() {
                emitted.store(true, Ordering::Relaxed);
            }
            on_token(t)
        };
        down_the_chain!(
            self,
            i,
            emitted.load(Ordering::Relaxed),
            self.links[i].completer.complete_streaming(messages, &mut relay).await
        )
    }

    async fn complete_native(&self, messages: &[ChatMessage], tools: &[Tool]) -> Result<CompletionOutput, InferenceError> {
        down_the_chain!(self, i, false, self.links[i].completer.complete_native(messages, tools).await)
    }

    async fn complete_streaming_tools(
        &self,
        messages: &[ChatMessage],
        tools: &[Tool],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
        side: StreamSidechannel,
    ) -> Result<String, InferenceError> {
        let emitted = AtomicBool::new(false);
        let mut relay = |t: &str| {
            if !t.is_empty() {
                emitted.store(true, Ordering::Relaxed);
            }
            on_token(t)
        };
        // A tool call being generated counts as output already under way.
        let started = |s: &StreamSidechannel| emitted.load(Ordering::Relaxed) || s.preparing().is_some();
        down_the_chain!(
            self,
            i,
            started(&side),
            self.links[i].completer.complete_streaming_tools(messages, tools, &mut relay, side.clone()).await
        )
    }

    fn require_tool_next(&self) {
        self.want_tool.store(true, Ordering::Relaxed);
    }
}

// ── metering ─────────────────────────────────────────────────────────────────

/// Calls and tokens of one model.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelUse {
    pub calls: u64,
    pub failed: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// A run's model use (see [`Meter::usage`]).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    pub calls: u64,
    pub failed: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// Times a call moved to the next model in the chain.
    pub failovers: u64,
    /// Per model (its key: `provider:model`, or a CyberNeurova model id).
    pub models: BTreeMap<String, ModelUse>,
    /// Some counts are estimated from text length rather than reported.
    pub estimated: bool,
}

impl Usage {
    /// Add another run's use to this one.
    pub fn add(&mut self, o: &Usage) {
        self.calls += o.calls;
        self.failed += o.failed;
        self.input_tokens += o.input_tokens;
        self.output_tokens += o.output_tokens;
        self.failovers += o.failovers;
        self.estimated |= o.estimated;
        for (k, v) in &o.models {
            let m = self.models.entry(k.clone()).or_default();
            m.calls += v.calls;
            m.failed += v.failed;
            m.input_tokens += v.input_tokens;
            m.output_tokens += v.output_tokens;
        }
    }
}

/// Counts a run's model use, across every model it calls.
#[derive(Default)]
pub struct Meter {
    models: Mutex<BTreeMap<String, ModelUse>>,
    failovers: AtomicU64,
    estimated: AtomicBool,
}

impl Meter {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn record(&self, model: &str, input: u64, output: u64, ok: bool, estimated: bool) {
        if estimated {
            self.estimated.store(true, Ordering::Relaxed);
        }
        let mut m = self.models.lock().unwrap_or_else(|p| p.into_inner());
        let e = m.entry(model.to_string()).or_default();
        e.calls += 1;
        e.input_tokens += input;
        e.output_tokens += output;
        if !ok {
            e.failed += 1;
        }
    }

    pub fn usage(&self) -> Usage {
        let models = self.models.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let mut u = Usage {
            failovers: self.failovers.load(Ordering::Relaxed),
            estimated: self.estimated.load(Ordering::Relaxed),
            ..Default::default()
        };
        for v in models.values() {
            u.calls += v.calls;
            u.failed += v.failed;
            u.input_tokens += v.input_tokens;
            u.output_tokens += v.output_tokens;
        }
        u.models = models;
        u
    }
}

/// Text characters a message list sends.
fn chars_in(messages: &[ChatMessage]) -> usize {
    messages
        .iter()
        .map(|m| {
            m.content.as_deref().map_or(0, |c| c.chars().count())
                + m.tool_calls.as_ref().map_or(0, |t| t.iter().map(|c| format!("{c:?}").len()).sum())
        })
        .sum()
}

/// A model client whose calls are counted in a [`Meter`] under `model`.
pub struct MeteredCompleter {
    inner: Arc<dyn Completer>,
    model: String,
    meter: Arc<Meter>,
}

impl MeteredCompleter {
    pub fn new(inner: Arc<dyn Completer>, model: impl Into<String>, meter: Arc<Meter>) -> Self {
        Self { inner, model: model.into(), meter }
    }

    fn tokens(&self, chars: usize) -> u64 {
        crate::models::estimate_tokens(&self.model, chars) as u64
    }

    /// Input tokens are always estimated (no provider reports them on every
    /// path); output tokens are the provider's count when a stream gave one.
    fn count<T>(&self, messages: &[ChatMessage], out: &Result<T, InferenceError>, reply_chars: usize, reported: Option<u32>) {
        let input = self.tokens(chars_in(messages));
        let output = reported.filter(|n| *n > 0).map(u64::from).unwrap_or_else(|| self.tokens(reply_chars));
        self.meter.record(&self.model, input, if out.is_ok() { output } else { 0 }, out.is_ok(), true);
    }
}

#[async_trait::async_trait]
impl Completer for MeteredCompleter {
    async fn complete(&self, messages: &[ChatMessage]) -> Result<String, InferenceError> {
        let out = self.inner.complete(messages).await;
        let n = out.as_ref().map_or(0, |s| s.chars().count());
        self.count(messages, &out, n, None);
        out
    }

    async fn complete_streaming(
        &self,
        messages: &[ChatMessage],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
    ) -> Result<String, InferenceError> {
        let out = self.inner.complete_streaming(messages, on_token).await;
        let n = out.as_ref().map_or(0, |s| s.chars().count());
        self.count(messages, &out, n, None);
        out
    }

    async fn complete_native(&self, messages: &[ChatMessage], tools: &[Tool]) -> Result<CompletionOutput, InferenceError> {
        let out = self.inner.complete_native(messages, tools).await;
        let n = out.as_ref().map_or(0, |o| {
            o.content.chars().count()
                + o.reasoning.as_deref().map_or(0, |r| r.chars().count())
                + o.tool_calls.iter().map(|c| format!("{c:?}").len()).sum::<usize>()
        });
        self.count(messages, &out, n, None);
        out
    }

    async fn complete_streaming_tools(
        &self,
        messages: &[ChatMessage],
        tools: &[Tool],
        on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
        side: StreamSidechannel,
    ) -> Result<String, InferenceError> {
        let reported = side.completion_tokens.clone();
        let before = reported.load(Ordering::Relaxed);
        let out = self.inner.complete_streaming_tools(messages, tools, on_token, side).await;
        let n = out.as_ref().map_or(0, |s| s.chars().count());
        let now = reported.load(Ordering::Relaxed);
        self.count(messages, &out, n, (now != before).then_some(now));
        out
    }

    fn require_tool_next(&self) {
        self.inner.require_tool_next();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// Fails `fails` times with `err`, then answers `reply`.
    struct Flaky {
        fails: AtomicUsize,
        err: fn() -> InferenceError,
        reply: &'static str,
        calls: AtomicUsize,
        stream_first: bool,
    }

    impl Flaky {
        fn new(fails: usize, err: fn() -> InferenceError, reply: &'static str) -> Arc<Self> {
            Arc::new(Self { fails: AtomicUsize::new(fails), err, reply, calls: AtomicUsize::new(0), stream_first: false })
        }
    }

    #[async_trait::async_trait]
    impl Completer for Flaky {
        async fn complete(&self, _m: &[ChatMessage]) -> Result<String, InferenceError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.fails.load(Ordering::Relaxed) > 0 {
                self.fails.fetch_sub(1, Ordering::Relaxed);
                return Err((self.err)());
            }
            Ok(self.reply.to_string())
        }

        async fn complete_streaming(
            &self,
            m: &[ChatMessage],
            on_token: &mut (dyn for<'b> FnMut(&'b str) + Send),
        ) -> Result<String, InferenceError> {
            if self.stream_first {
                on_token("half a reply");
            }
            let r = self.complete(m).await?;
            on_token(&r);
            Ok(r)
        }
    }

    fn down() -> InferenceError {
        InferenceError::ModelUnavailable { message: "down".into() }
    }
    fn too_long() -> InferenceError {
        InferenceError::ContextLengthExceeded { message: "too long".into() }
    }
    fn msgs() -> Vec<ChatMessage> {
        vec![ChatMessage::user("hello there")]
    }

    #[tokio::test]
    async fn a_failing_model_hands_over_and_is_skipped_once_tripped() {
        let a = Flaky::new(100, down, "a");
        let b = Flaky::new(0, down, "b");
        let meter = Meter::new();
        let chain = FailoverCompleter::new(vec![Link::new("a", a.clone()), Link::new("b", b.clone())]).with_meter(meter.clone());
        for _ in 0..TRIP_AFTER {
            assert_eq!(chain.complete(&msgs()).await.unwrap(), "b");
        }
        assert_eq!(a.calls.load(Ordering::Relaxed), TRIP_AFTER as usize);
        // Tripped: the next calls go straight to b.
        chain.complete(&msgs()).await.unwrap();
        chain.complete(&msgs()).await.unwrap();
        assert_eq!(a.calls.load(Ordering::Relaxed), TRIP_AFTER as usize);
        assert_eq!(meter.usage().failovers, TRIP_AFTER as u64);
    }

    #[tokio::test]
    async fn a_request_error_is_not_retried_elsewhere() {
        let a = Flaky::new(1, too_long, "a");
        let b = Flaky::new(0, down, "b");
        let chain = FailoverCompleter::new(vec![Link::new("a", a), Link::new("b", b.clone())]);
        assert!(matches!(chain.complete(&msgs()).await, Err(InferenceError::ContextLengthExceeded { .. })));
        assert_eq!(b.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn a_reply_already_streaming_is_never_restarted() {
        let a = Arc::new(Flaky { fails: AtomicUsize::new(1), err: down, reply: "a", calls: AtomicUsize::new(0), stream_first: true });
        let b = Flaky::new(0, down, "b");
        let chain = FailoverCompleter::new(vec![Link::new("a", a), Link::new("b", b.clone())]);
        let mut seen = String::new();
        let out = chain.complete_streaming(&msgs(), &mut |t: &str| seen.push_str(t)).await;
        assert!(out.is_err());
        assert_eq!(b.calls.load(Ordering::Relaxed), 0, "b would have repeated a half-shown reply");
    }

    #[tokio::test]
    async fn a_chain_of_tripped_models_still_tries() {
        let a = Flaky::new(1, || InferenceError::KeyRejected, "a");
        let chain = FailoverCompleter::new(vec![Link::new("a", a.clone())]);
        assert!(chain.complete(&msgs()).await.is_err());
        // Open, but the only one: tried anyway, and it answers now.
        assert_eq!(chain.complete(&msgs()).await.unwrap(), "a");
    }

    #[tokio::test]
    async fn use_is_counted_per_model() {
        let meter = Meter::new();
        let a: Arc<dyn Completer> = Arc::new(MeteredCompleter::new(Flaky::new(1, down, "a reply of some length"), "x:a", meter.clone()));
        let b: Arc<dyn Completer> = Arc::new(MeteredCompleter::new(Flaky::new(0, down, "b"), "x:b", meter.clone()));
        let chain = FailoverCompleter::new(vec![Link::new("x:a", a), Link::new("x:b", b)]).with_meter(meter.clone());
        chain.complete(&msgs()).await.unwrap();
        chain.complete(&msgs()).await.unwrap();
        let u = meter.usage();
        assert_eq!(u.calls, 3);
        assert_eq!(u.failed, 1);
        assert_eq!(u.models["x:a"].calls, 2);
        assert_eq!(u.models["x:b"].calls, 1);
        assert!(u.input_tokens > 0 && u.output_tokens > 0 && u.estimated);
        let mut total = Usage::default();
        total.add(&u);
        total.add(&u);
        assert_eq!(total.models["x:a"].calls, 4);
    }
}
