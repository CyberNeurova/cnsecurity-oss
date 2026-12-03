//! End-to-end test of mid-run steering: give the engine a real task, inject a
//! message WHILE it works, and verify it (a) delivers the message and (b) the
//! model answers it — the "does it carry new messages and answer them" question.
//!
//!   cargo run -p cn_core --example steer_test [model-id]
//!
//! The injected message is an unmistakable arithmetic question (17×23 = 391); if
//! the final reply contains 391, the mid-run message was carried AND answered.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use cn_core::chat::types::ChatSurface;
use cn_core::engine::{run_headless, HeadlessConfig, HeadlessEvent, PermissionMode, SteerHandler, SteerMessage};
use cn_core::tools::ToolMode;

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let model = std::env::args().nth(1).unwrap_or_else(|| "qwen3.8-flash".into());
    // A SEPARATE project dir (the engine refuses to run in its own repo). Made
    // fresh with a couple of files so ListDir/FileRead have something to do.
    let cwd = std::env::args()
        .nth(2)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("cn-steer-test-proj"));
    let _ = std::fs::create_dir_all(&cwd);
    let _ = std::fs::write(cwd.join("main.py"), "def main():\n    print('hello')\n\nif __name__ == '__main__':\n    main()\n");
    let _ = std::fs::write(cwd.join("requirements.txt"), "flask==3.0\nrequests\n");
    let _ = std::fs::write(cwd.join("README.md"), "# Demo\nA tiny Flask starter.\n");

    // Poll counter: on the 2nd poll (the model has already taken its first step),
    // inject the mid-run question, then nothing more.
    let polls = Arc::new(AtomicUsize::new(0));
    let p2 = polls.clone();
    let steer: SteerHandler = Arc::new(move || {
        if p2.fetch_add(1, Ordering::SeqCst) == 1 {
            eprintln!(">>> injecting mid-run message now <<<");
            Some(SteerMessage {
                text: "While you finish that, ALSO answer this right now: what is 17 multiplied by 23? Give the number.".into(),
                images: vec![],
                note: false,
            })
        } else {
            None
        }
    });

    let mut cfg = HeadlessConfig::new(model.clone(), ChatSurface::Code);
    cfg.mode = ToolMode::FullAgent;
    cfg.workdir = Some(cwd.clone());
    cfg.permission = PermissionMode::Bypass; // run tools without prompts in the test
    cfg.steer = Some(steer);

    println!("=== STEER TEST · model {model} · cwd {} ===\n", cwd.display());

    let mut steer_applied = false;
    let mut notices = 0usize;
    let mut tools: Vec<String> = Vec::new();
    let outcome = run_headless(
        &cfg,
        "List the files in this directory, then in ONE sentence say what kind of project this is.",
        |ev| match ev {
            HeadlessEvent::SteerApplied => {
                steer_applied = true;
                println!("[event] SteerApplied — mid-run message delivered into the conversation");
            }
            HeadlessEvent::Notice { message } => {
                println!("[activity] {message}");
                notices += 1;
            }
            HeadlessEvent::ToolResult { name, ok, .. } => {
                println!("[tool]  {name} (ok={ok})");
                tools.push(name.to_string());
            }
            _ => {}
        },
    )
    .await;

    println!("\n=== FINAL REPLY ===\n{}\n", outcome.final_reply.trim());
    let answered = outcome.final_reply.contains("391");
    println!("=== RESULT ===");
    println!("  iterations           : {}", outcome.iterations);
    println!("  tools run            : {}", if tools.is_empty() { "(none)".into() } else { tools.join(", ") });
    println!("  activity lines shown : {notices}   (narration fix — should be > 0)");
    println!("  steer delivered      : {steer_applied}");
    println!("  answered 17x23=391   : {answered}");
    if let Some(e) = &outcome.error {
        println!("  error                : {e}");
    }
    println!(
        "\nVERDICT: {}",
        if steer_applied && answered {
            "PASS — engine carried the mid-run message AND the model answered it."
        } else if steer_applied {
            "PARTIAL — message WAS delivered mid-run, but the model didn't answer it (weak model ignoring the interjection — matches the 'it doesn't respond' report)."
        } else {
            "FAIL — the steer was never delivered."
        }
    );
}
