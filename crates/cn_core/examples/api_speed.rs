//! Measure the REAL API latency the desktop app sees, to separate "the API is
//! slow" from "the app is slow to render/queue". Uses the app's own OAuth client
//! + keyring token + endpoint, so it's the same round trip a chat send makes.
//!
//!   cargo run -p cn_core --example api_speed                # first available model
//!   cargo run -p cn_core --example api_speed <model-id>     # a specific model
//!
//! Reports, per run: time-to-first-token (TTFT — the number that decides whether
//! a chat "feels" slow) and total completion time, plus tokens/sec.
use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cn_core::auth::inference::{ChatCompletionsClient, ChatMessage};
use cn_core::tools::completer::{Completer, OauthCompleter};

/// Print a step label + flush, so we SEE where it hangs even if the next await
/// blocks forever.
fn step(msg: &str) {
    eprint!("{msg} … ");
    let _ = std::io::stderr().flush();
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Which model to probe: arg, else the first model the server lists for us.
    let arg = std::env::args().nth(1);
    let model = match arg {
        Some(m) => m,
        None => {
            step("[1] fetch_models (auth GET /v1/models)");
            let t = Instant::now();
            let r = tokio::time::timeout(Duration::from_secs(20), cn_core::api::chats::fetch_models()).await;
            eprintln!("{} ms", t.elapsed().as_millis());
            match r {
                Err(_) => { eprintln!("TIMED OUT after 20s — auth or /models is the hang"); std::process::exit(2); }
                Ok(inner) => match inner {
                    Ok(list) => {
                        eprintln!(
                            "available: {}",
                            list.iter().map(|m| m.id.clone()).collect::<Vec<_>>().join(", ")
                        );
                        list.into_iter()
                            .find(|m| m.available)
                            .map(|m| m.id)
                            .unwrap_or_else(|| "cyberneurova-qwen3.8-lite".to_string())
                    }
                    Err(e) => {
                        eprintln!("could not list models ({e:?}); defaulting");
                        "cyberneurova-qwen3.8-lite".to_string()
                    }
                },
            }
        }
    };
    println!("\n=== API latency probe · model: {model} ===");

    let client = Arc::new(match ChatCompletionsClient::new() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("client build failed: {e}");
            std::process::exit(1);
        }
    });
    let completer = match OauthCompleter::from_keyring(client, model.clone()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("auth failed (are you signed in?): {e:?}");
            std::process::exit(1);
        }
    };

    // A trivial prompt so we measure the PIPE, not the model's thinking on a hard
    // task. This isolates network + server queue + first-token latency.
    let messages = vec![
        ChatMessage::system("You are a terse assistant. Answer in one short sentence."),
        ChatMessage::user("Say hello and name one cybersecurity best practice."),
    ];

    // Warm-up (excluded): pays the one-time DNS/TLS/connection-pool cost so the
    // measured runs reflect steady-state latency, like the 2nd message in a chat.
    step("[2] warm-up completion");
    let wt = Instant::now();
    match tokio::time::timeout(Duration::from_secs(60), completer.complete(&messages)).await {
        Err(_) => { eprintln!("TIMED OUT after 60s — the COMPLETION endpoint is the hang"); std::process::exit(3); }
        Ok(Err(e)) => { eprintln!("error: {e:?}"); std::process::exit(3); }
        Ok(Ok(_)) => eprintln!("{} ms\n", wt.elapsed().as_millis()),
    }

    let mut ttfts = Vec::new();
    let mut totals = Vec::new();
    for i in 1..=3 {
        let start = Instant::now();
        let mut first: Option<u128> = None;
        let mut chars = 0usize;
        let out = match tokio::time::timeout(
            Duration::from_secs(60),
            completer.complete_streaming(&messages, &mut |tok: &str| {
                if first.is_none() {
                    first = Some(start.elapsed().as_millis());
                }
                chars += tok.chars().count();
            }),
        )
        .await
        {
            Err(_) => { println!("run {i}: TIMED OUT (>60s)"); continue; }
            Ok(r) => r,
        };
        let total = start.elapsed().as_millis();
        match out {
            Ok(_reply) => {
                let ttft = first.unwrap_or(total);
                let toks = (chars as f64 / 4.0).max(1.0); // rough tokens
                let tps = toks / (total as f64 / 1000.0).max(0.001);
                ttfts.push(ttft);
                totals.push(total);
                println!(
                    "run {i}: TTFT {ttft:>5} ms   total {total:>6} ms   ~{chars} chars   ~{tps:.0} tok/s"
                );
            }
            Err(e) => println!("run {i}: ERROR {e:?}"),
        }
    }

    if !ttfts.is_empty() {
        let avg = |v: &[u128]| v.iter().sum::<u128>() / v.len() as u128;
        println!(
            "\naverage: TTFT {} ms   total {} ms",
            avg(&ttfts),
            avg(&totals)
        );
        println!(
            "\nReading it: if TTFT is small (a few hundred ms) but the app still feels slow to\n\
             start replying, the delay is app-side (rendering/queue). If TTFT is seconds, it's\n\
             the API/model or the network."
        );
    }
}
