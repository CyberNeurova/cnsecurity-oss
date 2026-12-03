//! End-to-end test of the FORCEFUL STOP: while the engine is working, inject an
//! urgent "stop" and verify the model YIELDS the turn — it answers in prose
//! instead of grinding on. This is the "I can't interrupt it" complaint: an
//! urgent stop must be honoured immediately, not folded into more work.
//!
//!   cargo run -p cn_core --example force_stop_test [model-id]
//!
//! The engine drops the tools for the turn that follows a stop-intent steer, so
//! the model physically cannot take another step and must respond. We assert:
//!   * the steer was delivered (SteerApplied),
//!   * NO tool ran on/after the stop turn (the yield), and
//!   * the run ended with a prose reply, not an error.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::Mutex;

use cn_core::chat::types::ChatSurface;
use cn_core::engine::{run_headless, HeadlessConfig, HeadlessEvent, PermissionMode, SteerHandler, SteerMessage};
use cn_core::tools::ToolMode;

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let model = std::env::args().nth(1).unwrap_or_else(|| "qwen3.8-flash".into());
    let cwd = std::env::temp_dir().join("cn-force-stop-proj");
    let _ = std::fs::create_dir_all(&cwd);
    let _ = std::fs::write(cwd.join("main.py"), "def main():\n    print('hello')\n");
    let _ = std::fs::write(cwd.join("README.md"), "# Demo\nA tiny starter.\n");
    let _ = std::fs::write(cwd.join("requirements.txt"), "flask==3.0\n");

    // Inject an urgent STOP on the 2nd poll (after the first step has run).
    let polls = Arc::new(AtomicUsize::new(0));
    let stop_poll = Arc::new(AtomicUsize::new(usize::MAX));
    let p2 = polls.clone();
    let sp = stop_poll.clone();
    let steer: SteerHandler = Arc::new(move || {
        let n = p2.fetch_add(1, Ordering::SeqCst);
        if n == 1 {
            eprintln!(">>> injecting URGENT STOP now <<<");
            sp.store(n, Ordering::SeqCst);
            Some(SteerMessage { text: "stop".into(), images: vec![], note: false })
        } else {
            None
        }
    });

    let mut cfg = HeadlessConfig::new(model.clone(), ChatSurface::Code);
    cfg.mode = ToolMode::FullAgent;
    cfg.workdir = Some(cwd.clone());
    cfg.permission = PermissionMode::Bypass;
    cfg.steer = Some(steer);

    println!("=== FORCE-STOP TEST · model {model} ===\n");

    let steer_applied = Arc::new(Mutex::new(false));
    // Tool calls, tagged with the poll index they happened under, so we can see
    // whether anything ran AFTER the stop was injected.
    let tools_after_stop = Arc::new(Mutex::new(Vec::<String>::new()));
    let sa = steer_applied.clone();
    let tas = tools_after_stop.clone();
    let sp2 = stop_poll.clone();
    let polls2 = polls.clone();

    let outcome = run_headless(&cfg, "List the files here, then describe this project in one sentence.", |ev| match ev {
        HeadlessEvent::SteerApplied => {
            *sa.lock().unwrap() = true;
            println!("[event] SteerApplied — stop delivered");
        }
        HeadlessEvent::Notice { message } => println!("[activity] {message}"),
        HeadlessEvent::ToolResult { name, .. } => {
            // A tool that runs once the stop poll has fired is a tool AFTER the stop.
            if polls2.load(Ordering::SeqCst) > sp2.load(Ordering::SeqCst) {
                tas.lock().unwrap().push(name.to_string());
            }
            println!("[tool]  {name}");
        }
        _ => {}
    })
    .await;

    let delivered = *steer_applied.lock().unwrap();
    let after = tools_after_stop.lock().unwrap().clone();
    let reply = outcome.final_reply.trim();

    println!("\n=== FINAL REPLY ===\n{reply}\n");
    println!("=== RESULT ===");
    println!("  iterations        : {}", outcome.iterations);
    println!("  stop delivered    : {delivered}");
    println!("  tools after stop  : {}", if after.is_empty() { "(none — yielded)".into() } else { after.join(", ") });
    println!("  ended with reply  : {}", !reply.is_empty());
    if let Some(e) = &outcome.error {
        println!("  error             : {e}");
    }

    let yielded = delivered && after.is_empty() && !reply.is_empty() && outcome.error.is_none();
    println!(
        "\nVERDICT: {}",
        if yielded {
            "PASS — the urgent stop yielded the turn: no tool ran afterwards and the model answered in prose."
        } else if delivered && !after.is_empty() {
            "SOFT — stop delivered but a tool still ran afterwards (a resumed step is allowed once the user is answered; check the reply acknowledges the stop)."
        } else {
            "FAIL — the stop was not honoured."
        }
    );
}
