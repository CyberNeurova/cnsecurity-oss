//! Headless benchmark runner: one task, one folder, the real engine, run to the end.
//!
//! Benchmarks (Terminal-Bench via Harbor, SWE-bench, Aider Polyglot…) launch an agent
//! with an instruction and a place to work, then score what it leaves behind. This is
//! that agent: the engine set up the way the app runs a Code chat (FullAgent, Bypass,
//! "Work on your own"), on the signed-in account (keyring), with nobody to answer.
//!
//! The folder can be a local path or an environment URI. For a container the engine
//! stays here with the sign-in token, and only the tools' work runs inside:
//!
//!   cargo run -p cn_core --example cn_bench --release -- \
//!     --workdir docker://<container>/app --instruction-file task.md --out runs/t1
//!
//! Writes into `--out`: `events.jsonl` (tool calls, notices, timings), `summary.json`
//! (iterations, tool calls, final reply, error, seconds) and `messages.json` (the whole
//! conversation, for reading a failure back). Exit code 0 when the run ended on its
//! own, 2 when it errored, 3 when it hit `--timeout-secs`.
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cn_core::chat::types::ChatSurface;
use cn_core::engine::{run_headless, BackgroundJobs, HeadlessConfig, HeadlessEvent};
use cn_core::tools::ToolMode;
use serde_json::json;

struct Args {
    workdir: String,
    instruction: String,
    out: PathBuf,
    model: String,
    timeout: Duration,
    /// Tell the model it has this long (`--time-budget-secs`); off when absent.
    budget: Option<Duration>,
}

fn usage() -> ! {
    eprintln!(
        "usage: cn_bench --workdir <path|docker://c/dir> (--instruction <text> | --instruction-file <f>) \
         --out <dir> [--model glm5.3] [--timeout-secs 3600] [--time-budget-secs N]"
    );
    std::process::exit(64);
}

fn parse() -> Args {
    let mut a = std::env::args().skip(1);
    let (mut workdir, mut instruction, mut out, mut model, mut timeout) = (None, None, None, None, 3600u64);
    let mut budget = None;
    while let Some(k) = a.next() {
        let v = a.next().unwrap_or_else(|| usage());
        match k.as_str() {
            "--workdir" => workdir = Some(v),
            "--instruction" => instruction = Some(v),
            "--instruction-file" => {
                instruction = Some(std::fs::read_to_string(&v).unwrap_or_else(|e| {
                    eprintln!("cn_bench: can't read {v}: {e}");
                    std::process::exit(66)
                }))
            }
            "--out" => out = Some(PathBuf::from(v)),
            "--model" => model = Some(v),
            "--timeout-secs" => timeout = v.parse().unwrap_or_else(|_| usage()),
            "--time-budget-secs" => budget = Some(Duration::from_secs(v.parse().unwrap_or_else(|_| usage()))),
            _ => usage(),
        }
    }
    Args {
        workdir: workdir.unwrap_or_else(|| usage()),
        instruction: instruction.unwrap_or_else(|| usage()),
        out: out.unwrap_or_else(|| usage()),
        model: model.or_else(|| std::env::var("CN_BENCH_MODEL").ok()).unwrap_or_else(|| "glm5.3".into()),
        timeout: Duration::from_secs(timeout),
        budget,
    }
}

fn cut(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn,cn_core::engine=info"))
        .format_timestamp_millis()
        .try_init();
    let args = parse();
    std::fs::create_dir_all(&args.out).expect("output dir");
    // Real model ids first, else the offline fallback window trims the toolset.
    let _ = cn_core::api::chats::fetch_models().await;

    let start = Instant::now();
    let log = Arc::new(Mutex::new(std::fs::File::create(args.out.join("events.jsonl")).expect("events log")));
    let write = {
        let log = log.clone();
        move |kind: &str, d: serde_json::Value| {
            let line = json!({ "t": start.elapsed().as_millis() as u64, "k": kind, "d": d });
            if let Ok(mut f) = log.lock() {
                let _ = writeln!(f, "{line}");
            }
        }
    };

    // Nobody is there to answer. "Work on your own" answers the first question per
    // topic; anything past that gets the same answer here, and is counted.
    let asks = Arc::new(Mutex::new(Vec::<String>::new()));
    let ask: cn_core::engine::AskHandler = {
        let asks = asks.clone();
        Arc::new(move |q: &str, _opts: &[String]| {
            if let Ok(mut a) = asks.lock() {
                a.push(cut(q, 500));
            }
            Some(
                "Nobody is available to answer. Decide for yourself, carry on, and say what you assumed."
                    .to_string(),
            )
        })
    };

    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cfg = HeadlessConfig::new(args.model.clone(), ChatSurface::Code)
        .with_mode(ToolMode::FullAgent)
        .with_cancel(cancel.clone())
        .with_workdir(Some(PathBuf::from(&args.workdir)))
        .without_process_cwd()
        .with_permission_bypass()
        .with_work_alone(true)
        .with_ask(ask)
        .with_background_jobs(BackgroundJobs::new());
    let cfg = match args.budget {
        Some(b) => cfg.with_time_budget(b),
        None => cfg,
    };

    let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Stops at `--timeout-secs`, or as soon as a file named STOP appears in `--out`:
    // a harness that is about to kill this process touches it first, so the run ends
    // like a Stop and still writes its transcript.
    let watch = {
        let (cancel, timed_out, limit) = (cancel.clone(), timed_out.clone(), args.timeout);
        let stop_file = args.out.join("STOP");
        tokio::spawn(async move {
            let began = Instant::now();
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if stop_file.exists() || began.elapsed() >= limit {
                    break;
                }
            }
            timed_out.store(true, std::sync::atomic::Ordering::SeqCst);
            cancel.store(true, std::sync::atomic::Ordering::SeqCst);
        })
    };

    eprintln!("[cn_bench] model={} workdir={}", args.model, args.workdir);
    let outcome = run_headless(&cfg, &args.instruction, |e| match e {
        HeadlessEvent::Iteration { n } => write("iter", json!({ "n": n })),
        HeadlessEvent::ToolStarted { name, target, .. } => {
            eprintln!("[cn_bench] {:>5}s {name} {}", start.elapsed().as_secs(), cut(target.as_deref().unwrap_or(""), 120));
            write("tool", json!({ "name": name, "target": target }))
        }
        HeadlessEvent::ToolResult { name, ok, .. } => write("result", json!({ "name": name, "ok": ok })),
        HeadlessEvent::Notice { message } => write("notice", json!({ "m": cut(message, 400) })),
        HeadlessEvent::Compaction { removed, saved_tokens } => {
            write("compaction", json!({ "removed": removed, "saved": saved_tokens }))
        }
        HeadlessEvent::Usage { context_tokens } => write("usage", json!({ "ctx": context_tokens })),
        _ => {}
    })
    .await;
    watch.abort();
    if args.workdir.starts_with("docker://") {
        cn_core::environment::release_container_jobs();
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }

    let secs = start.elapsed().as_secs();
    let timed_out = timed_out.load(std::sync::atomic::Ordering::SeqCst);
    let asked = asks.lock().map(|a| a.clone()).unwrap_or_default();
    let summary = json!({
        "model": args.model,
        "workdir": args.workdir,
        "secs": secs,
        "timed_out": timed_out,
        "iterations": outcome.iterations,
        "tool_calls": outcome.tool_calls,
        "files_changed": outcome.files_changed,
        "asks": asked,
        "error": outcome.error,
        "error_code": outcome.error_code,
        "final_reply": outcome.final_reply,
    });
    let _ = std::fs::write(args.out.join("summary.json"), serde_json::to_string_pretty(&summary).unwrap_or_default());
    let _ = std::fs::write(
        args.out.join("messages.json"),
        serde_json::to_string(&outcome.messages).unwrap_or_default(),
    );
    eprintln!(
        "[cn_bench] done in {secs}s, {} iterations, {} tool calls{}{}",
        outcome.iterations,
        outcome.tool_calls.len(),
        if timed_out { ", TIMED OUT" } else { "" },
        outcome.error.as_deref().map(|e| format!(", error: {e}")).unwrap_or_default()
    );
    std::process::exit(if timed_out {
        3
    } else if outcome.error.is_some() {
        2
    } else {
        0
    });
}
