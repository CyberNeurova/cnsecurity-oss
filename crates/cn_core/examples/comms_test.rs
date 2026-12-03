//! Watches HOW the engine communicates during a real coding task — the exact
//! event stream the desktop UI renders. Two questions:
//!   1. Does it TALK to the user up front (say what it's about to do) before
//!      diving into tools?
//!   2. Does it narrate WHILE it works — say what each step does, and stream the
//!      code/prose as it writes — rather than going silent?
//!
//!   cargo run -p cn_core --example comms_test [model-id]
//!
//! Token streaming is ON (as in the shipping app), so AssistantDelta = the live
//! prose the user sees typing out, and Notice = the activity line under it.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use cn_core::chat::types::ChatSurface;
use cn_core::engine::{run_headless, HeadlessConfig, HeadlessEvent, PermissionMode};
use cn_core::tools::ToolMode;

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let model = std::env::args().nth(1).unwrap_or_else(|| "qwen3.8-flash".into());

    // A fresh temp project (engine refuses to run in its own repo). A small,
    // real CLI so the task below is genuine coding work, not a toy.
    let cwd = std::env::temp_dir().join("cn-comms-proj");
    let _ = std::fs::remove_dir_all(&cwd);
    let _ = std::fs::create_dir_all(&cwd);
    std::fs::write(
        cwd.join("wordcount.py"),
        "import sys\n\n\ndef main():\n    text = sys.stdin.read()\n    print(len(text.split()))\n\n\nif __name__ == '__main__':\n    main()\n",
    )
    .unwrap();
    std::fs::write(cwd.join("README.md"), "# wordcount\nReads stdin, prints the number of words.\n").unwrap();

    let mut cfg = HeadlessConfig::new(model.clone(), ChatSurface::Code);
    cfg.mode = ToolMode::FullAgent;
    cfg.workdir = Some(cwd.clone());
    cfg.permission = PermissionMode::Bypass; // no prompts — we're watching comms, not gating
    let cfg = cfg.with_token_streaming(true);

    println!("=== COMMS TEST · model {model} · cwd {} ===", cwd.display());
    println!("TASK: Add a --chars flag to wordcount.py so it also prints the character count, and update the README.\n");

    let t0 = Instant::now();
    let ts = || format!("{:>6.2}s", t0.elapsed().as_secs_f32());

    // Track ordering: did any prose/notice arrive BEFORE the first tool ran?
    let spoke_before_tool = Arc::new(AtomicBool::new(false));
    let first_tool_seen = Arc::new(AtomicBool::new(false));
    // Track whether prose/notice arrived AFTER a tool started (narration during work).
    let narrated_during = Arc::new(AtomicBool::new(false));
    let sbt = spoke_before_tool.clone();
    let fts = first_tool_seen.clone();
    let nd = narrated_during.clone();

    // Streaming deltas arrive char-by-char; buffer them into whole lines so the
    // transcript stays readable instead of one word per row.
    let line_buf = std::cell::RefCell::new(String::new());
    let flush = |buf: &std::cell::RefCell<String>, ts: &dyn Fn() -> String| {
        let mut b = buf.borrow_mut();
        let s = b.trim_end();
        if !s.is_empty() {
            println!("[{}] 💬 SAY   | {}", ts(), s.replace('\n', " ⏎ "));
        }
        b.clear();
    };

    let outcome = run_headless(&cfg, "Add a --chars flag to wordcount.py so that, when passed, it also prints the character count on its own line. Update the README to document it.", |ev| match ev {
        HeadlessEvent::Iteration { n } => {
            flush(&line_buf, &ts);
            println!("[{}] ── iteration {n} ──", ts());
        }
        HeadlessEvent::AssistantDelta { text } => {
            if fts.load(Ordering::SeqCst) { nd.store(true, Ordering::SeqCst); }
            else { sbt.store(true, Ordering::SeqCst); }
            let mut b = line_buf.borrow_mut();
            b.push_str(&text);
            // Flush on newline so multi-line prose prints as it completes.
            if b.contains('\n') {
                let whole = b.clone();
                b.clear();
                drop(b);
                for line in whole.lines() {
                    if !line.trim().is_empty() {
                        println!("[{}] 💬 SAY   | {}", ts(), line);
                    }
                }
            }
        }
        HeadlessEvent::Notice { message } => {
            flush(&line_buf, &ts);
            if fts.load(Ordering::SeqCst) { nd.store(true, Ordering::SeqCst); }
            else { sbt.store(true, Ordering::SeqCst); }
            println!("[{}] 📣 ACT   | {message}", ts());
        }
        HeadlessEvent::ToolStarted { name, target, .. } => {
            flush(&line_buf, &ts);
            fts.store(true, Ordering::SeqCst);
            let tgt = target.map(|t| format!(" → {t}")).unwrap_or_default();
            println!("[{}] 🔧 TOOL  | {name}{tgt}  (running…)", ts());
        }
        HeadlessEvent::ToolResult { name, ok, lines_added, lines_removed, .. } => {
            let diff = if lines_added + lines_removed > 0 { format!("  (+{lines_added} -{lines_removed})") } else { String::new() };
            println!("[{}] ✅ DONE  | {name} ok={ok}{diff}", ts());
        }
        _ => {}
    }).await;
    flush(&line_buf, &ts);

    println!("\n=== FINAL REPLY ===\n{}\n", outcome.final_reply.trim());
    println!("=== HOW IT COMMUNICATED ===");
    println!("  iterations                    : {}", outcome.iterations);
    println!("  files changed                 : {}  (+{} -{})", outcome.files_changed, outcome.lines_added, outcome.lines_removed);
    println!("  spoke/narrated BEFORE 1st tool : {}", spoke_before_tool.load(Ordering::SeqCst));
    println!("  narrated DURING the work       : {}", narrated_during.load(Ordering::SeqCst));
    if let Some(e) = &outcome.error { println!("  error                         : {e}"); }

    // Show the actual edited file so we can confirm the work was real.
    if let Ok(src) = std::fs::read_to_string(cwd.join("wordcount.py")) {
        println!("\n=== wordcount.py (after) ===\n{src}");
    }
}
