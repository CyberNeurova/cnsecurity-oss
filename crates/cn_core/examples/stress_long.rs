//! Long-run stress test against the REAL engine on the signed-in account, set up
//! the way the desktop app runs a chat: Code surface, FullAgent, token streaming,
//! a per-chat task store, background jobs, mid-run messages, AskUser, and each
//! turn seeded with the previous turn's conversation (what the app does).
//!
//! Several sessions run AT ONCE on one big codebase (like several chats open in
//! the app), each over several turns, long enough to compact. Everything the user
//! would see is timed, so "it hangs / it's slow / it answers late / the updates
//! repeat" become numbers:
//!
//!   - visible gap: longest stretch with nothing new on screen (text, a tool
//!     starting or finishing, a notice, a sub-agent update). A liveness beat with
//!     no text ("only the animation") does NOT count as visible.
//!   - first visible: send → first thing on screen.
//!   - steer latency: a mid-run message delivered → the first reply text after it.
//!   - repeats: replies in a turn that say again what an earlier one said, and
//!     progress lines that differ only in their numbers ("read 3 of 10…").
//!
//!   CN_STRESS_DIR=C:\stress\cli_review CN_STRESS_OUT=C:\stress\runs\r1 \
//!   RUST_LOG=info cargo run -p cn_core --example stress_long 2> engine.log
//!
//! CN_STRESS_SESSIONS=review,arch,chat picks sessions (default: all three).
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cn_core::chat::types::ChatSurface;
use cn_core::engine::{
    run_headless, BackgroundJobs, HeadlessConfig, HeadlessEvent, SteerHandler, SteerMessage, SubAgentPhase,
};
use cn_core::tools::ToolMode;
use serde_json::json;

/// A turn is cut off (Stop) after this long, so the run always ends.
const TURN_CAP: Duration = Duration::from_secs(90 * 60);
/// No event of ANY kind for this long is logged as a suspected hang.
const HANG_AFTER: Duration = Duration::from_secs(8 * 60);

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

struct Turn {
    prompt: String,
    /// (seconds into the turn, message) — sent mid-run, like a user typing.
    steers: Vec<(u64, String)>,
}

fn t(prompt: &str) -> Turn {
    Turn { prompt: prompt.to_string(), steers: Vec::new() }
}

fn t_steer(prompt: &str, steers: &[(u64, &str)]) -> Turn {
    Turn {
        prompt: prompt.to_string(),
        steers: steers.iter().map(|(s, m)| (*s, m.to_string())).collect(),
    }
}

/// The largest source files under `dir/packages`, for the long-chat questions.
fn biggest_files(dir: &Path, n: usize) -> Vec<String> {
    let mut found: Vec<(u64, String)> = Vec::new();
    let mut stack = vec![dir.join("packages")];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            if p.is_dir() {
                if !matches!(name.as_str(), "node_modules" | "dist" | "build" | "test" | "tests" | "__tests__") {
                    stack.push(p);
                }
            } else if (name.ends_with(".ts") || name.ends_with(".tsx"))
                && !name.ends_with(".d.ts")
                && !name.contains(".test.")
                && !name.contains(".spec.")
            {
                let len = e.metadata().map(|m| m.len()).unwrap_or(0);
                if let Ok(rel) = p.strip_prefix(dir) {
                    found.push((len, rel.to_string_lossy().replace('\\', "/")));
                }
            }
        }
    }
    found.sort_by(|a, b| b.0.cmp(&a.0));
    // Big but not enormous: a 3,000-line generated file is a different test.
    found.into_iter().filter(|(l, _)| *l < 60_000).take(n).map(|(_, f)| f).collect()
}

fn scenarios(dir: &Path) -> Vec<(&'static str, Vec<Turn>)> {
    let review = vec![
        t_steer(
            "Review this codebase and explain how every function works. It's big (hundreds of files), \
             so split the work up with sub-agents to get it done. Write the explanation into \
             EXPLAINED.md: one section per package/app, and under it each exported function or class \
             \u{2014} what it does, its inputs and outputs, and how it fits the overall flow. Don't \
             change any source files.",
            &[
                (8 * 60, "how far are you?"),
                (25 * 60, "quick question \u{2014} where does the CLI decide which model to call? just tell me the file"),
            ],
        ),
        t("ok, carry on and finish EXPLAINED.md"),
        t("Now explain how a request flows end-to-end, from the CLI entry point to the model call, \
           citing the functions involved (file:line)."),
        t("Earlier I asked you where the CLI decides which model to call \u{2014} what did you tell me? \
           Then check EXPLAINED.md against the actual folders: is any package or app missing? Fill \
           the gaps."),
    ];
    let arch = vec![
        t_steer(
            "Explain the architecture of everything under apps/ \u{2014} each app, its entry point, its \
             main functions, and which packages/ it depends on. Use sub-agents, one per app. Don't \
             change any files; answer here.",
            &[(6 * 60, "are you stuck?")],
        ),
        t("Explain the plugin system (plugins/ and wherever plugins get loaded) in detail, function \
           by function."),
    ];
    let mut chat: Vec<Turn> = biggest_files(dir, 12)
        .into_iter()
        .map(|f| t(&format!("Explain {f} function by function \u{2014} what each one does and how they connect. Don't change it.")))
        .collect();
    chat.push(t("Without re-reading anything: which file did I ask about first, and what was its main function?"));
    chat.push(t("Of the files we've discussed, which has the most complex logic? Back it with specifics."));
    vec![("review", review), ("arch", arch), ("chat", chat)]
}

/// Word 3-grams, lowercased, punctuation dropped.
fn trigrams(s: &str) -> HashSet<String> {
    let w: Vec<String> = s
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| w.to_lowercase())
        .collect();
    w.windows(3).map(|w| w.join(" ")).collect()
}

fn repeats(a: &str, earlier: &[String]) -> bool {
    let n = trigrams(a);
    if n.len() < 12 {
        return false;
    }
    earlier.iter().any(|o| {
        let o = trigrams(o);
        n.iter().filter(|g| o.contains(*g)).count() * 10 >= n.len() * 7
    })
}

/// A reply's first line with every number removed: "read 3 of 10" and "read 4 of
/// 10" come out the same.
fn shape(s: &str) -> String {
    let line = s.trim().lines().next().unwrap_or("").to_lowercase();
    line.chars().filter(|c| !c.is_ascii_digit()).collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ")
}

struct Rec {
    session: &'static str,
    turn: usize,
    start: Instant,
    log: Arc<Mutex<std::fs::File>>,
    last_visible: Instant,
    last_any: Instant,
    max_visible_gap: Duration,
    max_any_gap: Duration,
    visible_gaps_over_60s: usize,
    visible_gaps_over_120s: usize,
    first_visible_ms: Option<u64>,
    replies: Vec<String>,
    repeats: usize,
    same_shape_lines: usize,
    steer_at: Option<Instant>,
    steer_latency_ms: Vec<u64>,
    iterations: usize,
    compactions: usize,
    retracts: usize,
    tools: BTreeMap<String, usize>,
    notices: Vec<String>,
    agents_started: usize,
    agents_ok: usize,
    agents_failed: usize,
    agent_notes: Vec<String>,
    max_ctx: usize,
    delta_chars: usize,
    step_text_logged: bool,
    preparing_logged: bool,
    heartbeat: Arc<AtomicU64>,
}

impl Rec {
    fn write(&self, kind: &str, detail: serde_json::Value) {
        let line = json!({
            "s": self.session, "turn": self.turn,
            "t": self.start.elapsed().as_millis() as u64,
            "k": kind, "d": detail,
        });
        if let Ok(mut f) = self.log.lock() {
            let _ = writeln!(f, "{line}");
        }
    }

    fn seen(&mut self, visible: bool) {
        let now = Instant::now();
        self.heartbeat.store(now_ms(), Ordering::Relaxed);
        self.max_any_gap = self.max_any_gap.max(now - self.last_any);
        self.last_any = now;
        if visible {
            let gap = now - self.last_visible;
            if gap > self.max_visible_gap {
                self.max_visible_gap = gap;
            }
            if gap > Duration::from_secs(60) {
                self.visible_gaps_over_60s += 1;
                self.write("visible_gap", json!({ "secs": gap.as_secs() }));
            }
            if gap > Duration::from_secs(120) {
                self.visible_gaps_over_120s += 1;
            }
            self.last_visible = now;
            if self.first_visible_ms.is_none() {
                self.first_visible_ms = Some(self.start.elapsed().as_millis() as u64);
            }
        }
    }

    fn on(&mut self, e: &HeadlessEvent) {
        match e {
            HeadlessEvent::Iteration { n } => {
                self.iterations = *n;
                self.step_text_logged = false;
                self.preparing_logged = false;
                self.write("iteration", json!({ "n": n }));
                self.seen(false);
            }
            HeadlessEvent::ToolPreparing { name, bytes, .. } => {
                // The UI shows "Writing X · 4 KB": visible.
                if !self.preparing_logged {
                    self.preparing_logged = true;
                    self.write("preparing", json!({ "name": name, "bytes": bytes }));
                }
                self.seen(true);
            }
            HeadlessEvent::AssistantDelta { text } => {
                if !self.step_text_logged && !text.trim().is_empty() {
                    self.step_text_logged = true;
                    self.write("first_text", json!({ "iteration": self.iterations }));
                }
                self.delta_chars += text.len();
                if let Some(at) = self.steer_at.take() {
                    let ms = at.elapsed().as_millis() as u64;
                    self.steer_latency_ms.push(ms);
                    self.write("steer_answered", json!({ "ms": ms }));
                }
                self.seen(!text.trim().is_empty());
            }
            HeadlessEvent::AssistantReply { preview } => {
                let p = preview.trim();
                if !p.is_empty() {
                    // Tool markup isn't prose; compare what the user reads.
                    let prose: String = p.split("<tool_use").next().unwrap_or(p).trim().to_string();
                    if !prose.is_empty() {
                        if repeats(&prose, &self.replies) {
                            self.repeats += 1;
                            self.write("repeat_reply", json!({ "text": cut(&prose, 300) }));
                        }
                        if let Some(prev) = self.replies.last() {
                            let (a, b) = (shape(prev), shape(&prose));
                            if a.len() > 12 && a == b {
                                self.same_shape_lines += 1;
                                self.write("same_shape_line", json!({ "line": cut(&b, 160) }));
                            }
                        }
                        self.write("reply", json!({ "text": cut(&prose, 600), "len": prose.len(), "raw_len": p.len(), "markup": p.contains("<tool_use") }));
                        self.replies.push(prose);
                    }
                }
                self.seen(false);
            }
            HeadlessEvent::ReplyRetract { text } => {
                self.retracts += 1;
                self.write("retract", json!({ "text": cut(text, 200) }));
                self.seen(true);
            }
            HeadlessEvent::ToolStarted { name, target, .. } => {
                *self.tools.entry(name.clone()).or_default() += 1;
                self.write("tool", json!({ "name": name, "target": target.as_deref().map(|t| cut(t, 120)) }));
                self.seen(true);
            }
            HeadlessEvent::ToolResult { name, ok, .. } => {
                if !ok {
                    self.write("tool_failed", json!({ "name": name }));
                }
                self.seen(true);
            }
            HeadlessEvent::Notice { message } => {
                self.notices.push(cut(message, 200));
                self.write("notice", json!({ "text": message }));
                self.seen(true);
            }
            HeadlessEvent::ToolProgress { output, .. } => {
                // A beat is proof of life; it's only VISIBLE when it carries a line.
                self.seen(output.is_some_and(|o| !o.trim().is_empty()));
            }
            HeadlessEvent::SubAgent { label, phase, ok, detail, note, .. } => {
                match phase {
                    SubAgentPhase::Started => self.agents_started += 1,
                    SubAgentPhase::Finished => {
                        if ok == &Some(true) {
                            self.agents_ok += 1;
                        } else {
                            self.agents_failed += 1;
                            let why = detail.as_deref().or(note.as_deref()).unwrap_or("");
                            self.agent_notes.push(format!("{label}: {}", cut(why, 160)));
                        }
                        self.write("agent_done", json!({ "label": label, "ok": ok, "detail": detail.as_deref().map(|d| cut(d, 200)) }));
                    }
                    SubAgentPhase::Progress => {}
                }
                self.seen(true);
            }
            HeadlessEvent::Compaction { removed, saved_tokens } => {
                self.compactions += 1;
                self.write("compaction", json!({ "removed": removed, "saved": saved_tokens }));
                self.seen(true);
            }
            HeadlessEvent::Usage { context_tokens } => {
                self.max_ctx = self.max_ctx.max(*context_tokens);
                self.seen(false);
            }
            HeadlessEvent::SteerApplied => {
                self.steer_at = Some(Instant::now());
                self.write("steer_applied", json!({}));
                self.seen(false);
            }
            _ => self.seen(false),
        }
    }
}

fn cut(s: &str, n: usize) -> String {
    let c: String = s.chars().take(n).collect();
    if c.len() < s.len() { format!("{c}\u{2026}") } else { c }
}

/// One turn on a saved conversation (see CN_STRESS_REPLAY).
async fn run_seeded(
    name: &'static str,
    seed: Vec<cn_core::auth::inference::ChatMessage>,
    prompt: String,
    model: String,
    dir: PathBuf,
    out: PathBuf,
    log: Arc<Mutex<std::fs::File>>,
) {
    run_session_from(name, vec![t(&prompt)], model, dir, out, log, Some(seed)).await
}

async fn run_session(
    name: &'static str,
    turns: Vec<Turn>,
    model: String,
    dir: PathBuf,
    out: PathBuf,
    log: Arc<Mutex<std::fs::File>>,
) {
    run_session_from(name, turns, model, dir, out, log, None).await
}

async fn run_session_from(
    name: &'static str,
    turns: Vec<Turn>,
    model: String,
    dir: PathBuf,
    out: PathBuf,
    log: Arc<Mutex<std::fs::File>>,
    first_seed: Option<Vec<cn_core::auth::inference::ChatMessage>>,
) {
    let store = Arc::new(cn_core::tasklist::TaskListStore::new());
    let mut seed: Option<Vec<cn_core::auth::inference::ChatMessage>> = first_seed;
    let heartbeat = Arc::new(AtomicU64::new(now_ms()));
    let mut transcript = String::new();
    for (ti, turn) in turns.into_iter().enumerate() {
        let n = ti + 1;
        let cancel = Arc::new(AtomicBool::new(false));
        let started = Instant::now();
        // The user's mid-run messages, each once, at its time.
        let pending = Arc::new(Mutex::new(turn.steers.clone()));
        let steer: SteerHandler = {
            let pending = pending.clone();
            Arc::new(move || {
                let mut p = pending.lock().ok()?;
                let due = p.iter().position(|(s, _)| started.elapsed() >= Duration::from_secs(*s))?;
                let (_, text) = p.remove(due);
                eprintln!("[stress] {name} t{n}: user sends mid-run: {text}");
                Some(SteerMessage { text, images: Vec::new(), note: false })
            })
        };
        let asks = Arc::new(Mutex::new(Vec::<String>::new()));
        let ask: cn_core::engine::AskHandler = {
            let asks = asks.clone();
            Arc::new(move |q: &str, _opts: &[String]| {
                if let Ok(mut a) = asks.lock() {
                    a.push(q.to_string());
                }
                eprintln!("[stress] {name} t{n}: agent ASKS: {}", cut(q, 300));
                // A present but busy user: answers after a short while.
                std::thread::sleep(Duration::from_secs(15));
                Some("Your call \u{2014} do what's best and keep going; tell me at the end.".to_string())
            })
        };
        let mut cfg = HeadlessConfig::new(model.clone(), ChatSurface::Code)
            .with_mode(ToolMode::FullAgent)
            .with_cancel(cancel.clone())
            .with_workdir(Some(dir.clone()))
            .without_process_cwd()
            .with_token_streaming(true)
            .with_permission_bypass()
            .with_ask(ask)
            .with_background_jobs(BackgroundJobs::new())
            .with_steer(steer);
        cfg.task_store = Some(store.clone());
        if let Some(s) = seed.take() {
            cfg = cfg.with_seed_messages(s);
        }
        let mut rec = Rec {
            session: name,
            turn: n,
            start: started,
            log: log.clone(),
            last_visible: started,
            last_any: started,
            max_visible_gap: Duration::ZERO,
            max_any_gap: Duration::ZERO,
            visible_gaps_over_60s: 0,
            visible_gaps_over_120s: 0,
            first_visible_ms: None,
            replies: Vec::new(),
            repeats: 0,
            same_shape_lines: 0,
            steer_at: None,
            steer_latency_ms: Vec::new(),
            iterations: 0,
            compactions: 0,
            retracts: 0,
            tools: BTreeMap::new(),
            notices: Vec::new(),
            agents_started: 0,
            agents_ok: 0,
            agents_failed: 0,
            agent_notes: Vec::new(),
            max_ctx: 0,
            delta_chars: 0,
            step_text_logged: false,
            preparing_logged: false,
            heartbeat: heartbeat.clone(),
        };
        rec.write("send", json!({ "prompt": cut(&turn.prompt, 300) }));
        eprintln!("[stress] {name} t{n}: SEND {}", cut(&turn.prompt, 120));
        // Watchdog: a suspected hang is logged; the turn cap stops the turn.
        let watch = {
            let (hb, cancel, log) = (heartbeat.clone(), cancel.clone(), log.clone());
            tokio::spawn(async move {
                let mut flagged = false;
                loop {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                    let silent = now_ms().saturating_sub(hb.load(Ordering::Relaxed));
                    if silent >= HANG_AFTER.as_millis() as u64 && !flagged {
                        flagged = true;
                        eprintln!("[stress] {name} t{n}: HANG? no event for {}s", silent / 1000);
                        if let Ok(mut f) = log.lock() {
                            let _ = writeln!(f, "{}", json!({ "s": name, "turn": n, "t": started.elapsed().as_millis() as u64, "k": "hang", "d": { "silent_secs": silent / 1000 } }));
                        }
                    } else if silent < HANG_AFTER.as_millis() as u64 {
                        flagged = false;
                    }
                    if started.elapsed() >= TURN_CAP {
                        eprintln!("[stress] {name} t{n}: turn cap reached, stopping");
                        cancel.store(true, Ordering::Relaxed);
                        return;
                    }
                }
            })
        };
        heartbeat.store(now_ms(), Ordering::Relaxed);
        let outcome = run_headless(&cfg, &turn.prompt, |e| rec.on(&e)).await;
        watch.abort();
        let secs = started.elapsed().as_secs();
        let asked = asks.lock().map(|a| a.clone()).unwrap_or_default();
        let undelivered = pending.lock().map(|p| p.len()).unwrap_or(0);
        let summary = json!({
            "session": name, "turn": n, "secs": secs,
            "iterations": outcome.iterations,
            "first_visible_ms": rec.first_visible_ms,
            "max_visible_gap_s": rec.max_visible_gap.as_secs(),
            "max_any_gap_s": rec.max_any_gap.as_secs(),
            "visible_gaps_over_60s": rec.visible_gaps_over_60s,
            "visible_gaps_over_120s": rec.visible_gaps_over_120s,
            "steer_latency_ms": rec.steer_latency_ms,
            "steers_undelivered": undelivered,
            "replies": rec.replies.len(),
            "repeat_replies": rec.repeats,
            "same_shape_lines": rec.same_shape_lines,
            "retracts": rec.retracts,
            "compactions": rec.compactions,
            "max_context_tokens": rec.max_ctx,
            "tools": rec.tools,
            "agents": { "started": rec.agents_started, "ok": rec.agents_ok, "failed": rec.agents_failed, "failures": rec.agent_notes },
            "asks": asked,
            "notices": rec.notices,
            "error": outcome.error,
            "stopped_early": outcome.stopped_early,
            "cancelled_by_cap": cancel.load(Ordering::Relaxed),
            "final_reply_chars": outcome.final_reply.len(),
            "turn_text_chars": outcome.turn_text.len(),
        });
        rec.write("turn_summary", summary.clone());
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(out.join("summary.jsonl")) {
            let _ = writeln!(f, "{summary}");
        }
        eprintln!(
            "[stress] {name} t{n}: DONE {secs}s it={} gap={}s first={:?}ms steer={:?} repeats={} shape={} compactions={} agents={}/{}/{} err={:?} early={:?}",
            outcome.iterations,
            rec.max_visible_gap.as_secs(),
            rec.first_visible_ms,
            rec.steer_latency_ms,
            rec.repeats,
            rec.same_shape_lines,
            rec.compactions,
            rec.agents_started,
            rec.agents_ok,
            rec.agents_failed,
            outcome.error,
            outcome.stopped_early.as_deref().map(|s| cut(s, 100)),
        );
        transcript.push_str(&format!(
            "\n\n==================== {name} · turn {n} ({secs}s) ====================\n>>> USER: {}\n\n{}\n",
            turn.prompt, outcome.turn_text
        ));
        let _ = std::fs::write(out.join(format!("{name}.transcript.md")), &transcript);
        // The whole conversation after this turn, so a turn that went wrong can be
        // replayed on its own (CN_STRESS_REPLAY).
        if let Ok(j) = serde_json::to_string(&outcome.messages) {
            let _ = std::fs::write(out.join(format!("{name}.t{n}.messages.json")), j);
        }
        seed = Some(outcome.messages);
    }
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_timestamp_millis()
        .try_init();
    // Real model ids from the account first (else the offline fallback window
    // trims the toolset).
    let _ = cn_core::api::chats::fetch_models().await;
    let model = std::env::var("CN_STRESS_MODEL").unwrap_or_else(|_| "glm5.3".into());
    let dir = PathBuf::from(std::env::var("CN_STRESS_DIR").unwrap_or_else(|_| r"C:\stress\cli_review".into()));
    let out = PathBuf::from(std::env::var("CN_STRESS_OUT").unwrap_or_else(|_| r"C:\stress\runs\latest".into()));
    std::fs::create_dir_all(&out).expect("output dir");
    let pick: Option<Vec<String>> = std::env::var("CN_STRESS_SESSIONS")
        .ok()
        .map(|s| s.split(',').map(|x| x.trim().to_string()).collect());
    let log = Arc::new(Mutex::new(std::fs::File::create(out.join("events.jsonl")).expect("events log")));
    eprintln!("[stress] model={model} dir={} out={}", dir.display(), out.display());
    // Replay ONE turn on a saved conversation:
    //   CN_STRESS_REPLAY=<messages.json> CN_STRESS_PROMPT="..." [CN_STRESS_REPEAT=3]
    if let Ok(seed_file) = std::env::var("CN_STRESS_REPLAY") {
        let seed: Vec<cn_core::auth::inference::ChatMessage> =
            serde_json::from_str(&std::fs::read_to_string(&seed_file).expect("seed file")).expect("seed json");
        let prompt = std::env::var("CN_STRESS_PROMPT").expect("CN_STRESS_PROMPT");
        let repeat: usize = std::env::var("CN_STRESS_REPEAT").ok().and_then(|r| r.parse().ok()).unwrap_or(1);
        eprintln!("[stress] replay {} messages from {seed_file}, {repeat}x", seed.len());
        let mut hs = Vec::new();
        for k in 0..repeat {
            let name: &'static str = Box::leak(format!("replay{k}").into_boxed_str());
            hs.push(tokio::spawn(run_seeded(name, seed.clone(), prompt.clone(), model.clone(), dir.clone(), out.clone(), log.clone())));
        }
        for h in hs {
            let _ = h.await;
        }
        eprintln!("[stress] ALL DONE");
        return;
    }
    let mut handles = Vec::new();
    for (name, turns) in scenarios(&dir) {
        if pick.as_ref().is_some_and(|p| !p.iter().any(|x| x == name)) {
            continue;
        }
        eprintln!("[stress] session {name}: {} turns", turns.len());
        handles.push(tokio::spawn(run_session(name, turns, model.clone(), dir.clone(), out.clone(), log.clone())));
    }
    for h in handles {
        let _ = h.await;
    }
    eprintln!("[stress] ALL DONE");
}
