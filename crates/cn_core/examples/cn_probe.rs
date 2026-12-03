//! `cn_probe` — drive the agent loop from a terminal and measure how it behaves.
//!
//! The engine is testable headlessly (`run_headless` takes a prompt and an event
//! sink), but until now nothing exercised it interactively: the `live_*` tests each
//! assert one property of one turn. Questions like "does it explain itself before
//! it acts", "how often does a tool call fail", "does it recover or just retry the
//! same thing", "does it give up early on a big job" have no answer from a pass/fail
//! test — they need a TRACE.
//!
//! This binary runs one task and reports:
//!
//!   * **narration before action** — characters of visible prose emitted before
//!     each tool call, and whether it opened the turn by explaining at all
//!   * **tool usage** — every call in order, `ok`/failed, target, duration
//!   * **recovery** — after a failed call, did the next call CHANGE approach
//!     (different tool or different target) or repeat the same thing
//!   * **repetition** — exact duplicate calls, the loop signature
//!   * **retries / stalls / compaction** — the engine's own notices
//!   * **shape** — iterations, wall time, time to first token, reply length
//!
//! Usage:
//! ```text
//! cargo run -p cn_core --example cn_probe -- --task "..." [--workdir DIR]
//!     [--surface code|research|chat] [--model ID] [--max-iterations N]
//!     [--chat-only] [--lean] [--tools A,B,C] [--image FILE] [--json REPORT.json] [--quiet]
//!     [--then "follow-up"]...   # extra turns in the SAME conversation
//!     [--browser]               # attach to real browsers (debug host build)
//!     [--browser-send KIND [--payload JSON] [--target BROWSER]]  # one raw command, no model
//! ```
//!
//! An EXAMPLE rather than a `[[bin]]` on purpose: it needs the `rustls` provider,
//! which is a dev-dependency, and cn_core's runtime dependency list is kept
//! deliberately lean (see the invariant at the top of its Cargo.toml). Examples get
//! dev-dependencies; bins do not.
//!
//! Mirrors the DESKTOP's configuration by default (token streaming on, process CWD
//! left alone, full agent toolset) so what it measures is what the app does — not a
//! cleaner path that happens to pass.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use cn_core::chat::types::ChatSurface;
use cn_core::engine::{run_headless, HeadlessConfig, HeadlessEvent};
use cn_core::tools::ToolMode;

/// One tool call, with the context needed to judge whether it was a sensible move.
struct ToolRec {
    iter: usize,
    name: String,
    target: Option<String>,
    /// Rendered args, when the event carries enough to reconstruct them. The loop
    /// brake keys on `name + args`, so a "repeated identical call" is only
    /// diagnosable with these.
    args: Option<String>,
    ok: bool,
    /// Visible prose emitted since the previous tool call — the "explained itself
    /// before acting" measurement.
    narration_before: usize,
    at_ms: u128,
}

#[derive(Default)]
struct Probe {
    iterations: usize,
    tools: Vec<ToolRec>,
    notices: Vec<String>,
    compactions: usize,
    reply_resets: usize,
    /// Prose accumulated since the last tool call.
    pending_narration: usize,
    first_token_ms: Option<u128>,
    /// Full visible transcript, for eyeballing tone and interactivity.
    transcript: String,
    sub_agents: usize,
    /// Questions the agent actually asked via `AskUser`, with what we answered.
    questions: Vec<(String, Vec<String>, Option<String>)>,
    /// Failed tool calls with the reason the engine reported.
    failures: Vec<(String, String)>,
    /// Engine-synthesized "here's the step" lines (the silent-turn safety net).
    synth_notices: usize,
    /// Visible prose per iteration, and the tool targets that iteration acted on.
    /// Together these answer "is it EXPLAINING, or just announcing?" — narration
    /// that names something from the PREVIOUS turn's results is reporting a
    /// finding; narration that only names what comes next is a tool caller
    /// talking to itself.
    turn_prose: std::collections::BTreeMap<usize, String>,
    turn_targets: std::collections::BTreeMap<usize, Vec<String>>,
}

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    let i = args.iter().position(|a| a == name)?;
    args.get(i + 1).cloned()
}

fn flag(name: &str) -> bool {
    std::env::args().any(|a| a == name)
}

/// Every value passed for a repeatable flag, in order.
///
/// Backs `--then`: a CONVERSATION is not a sequence of independent prompts, and
/// the failures worth catching only appear on turn 2+. Asking "what is CSRF?"
/// then "what is XSS?" in one thread is the case where a model anchors on its
/// first answer and quietly answers the wrong question — which a single-turn
/// probe can never see, because every run starts clean.
fn args_all(name: &str) -> Vec<String> {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .enumerate()
        .filter(|(_, a)| a.as_str() == name)
        .filter_map(|(i, _)| args.get(i + 1).cloned())
        .collect()
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let Some(task) = arg("--task") else {
        eprintln!(
            "usage: cn_probe --task \"...\" [--workdir DIR] [--surface code|research|chat]\n\
             \x20               [--model ID] [--max-iterations N] [--chat-only]\n\
             \x20               [--json REPORT.json] [--quiet]"
        );
        std::process::exit(2);
    };
    let model = arg("--model").unwrap_or_else(|| "cyberneurova-glm5.2".into());
    let surface = match arg("--surface").as_deref() {
        Some("research") => ChatSurface::Research,
        Some("chat") => ChatSurface::Chat,
        Some("cowork") => ChatSurface::Cowork,
        _ => ChatSurface::Code,
    };
    let mode = if flag("--chat-only") { ToolMode::ChatOnly } else { ToolMode::FullAgent };
    let workdir = arg("--workdir").map(std::path::PathBuf::from);
    let max_iterations: usize = arg("--max-iterations")
        .and_then(|s| s.parse().ok())
        .unwrap_or(250);
    let quiet = flag("--quiet");

    // Honour RUST_LOG so the engine's own `log::` lines (e.g. the RAW tool args a
    // model sent) are visible — diagnosing a mis-parsed tool call needs them.
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("warn"),
    )
    .format_timestamp(None)
    .init();

    // Install the TLS provider the Tauri host installs at startup. Without it the
    // first HTTPS request panics with "No provider set" deep inside reqwest.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Learn the models' real context windows the way the app does at startup
    // (`/v1/models` records each spec). Without it every model looks like the
    // small default window and the engine trims the toolset to 12 core tools —
    // dropping the browser tools — which the app never does.
    let _ = cn_core::api::chats::fetch_models().await;

    // `--whoami`: the signed-in account's tier and which models it can run.
    if flag("--whoami") {
        match cn_core::api::account::fetch_me().await {
            Ok(a) => println!(
                "[probe] account: {} | tier {} | active tier {} | entitlements {:?}",
                a.email.as_deref().unwrap_or("?"), a.tier.as_deref().unwrap_or("?"), a.active_tier.as_deref().unwrap_or("?"), a.entitlements
            ),
            Err(e) => println!("[probe] account: error {e:?}"),
        }
        match cn_core::api::chats::fetch_models().await {
            Ok(models) => {
                for m in models {
                    println!(
                        "[probe] model {:<34} available={:<5} min_tier={:<9} ctx={:>7} default={}",
                        m.id, m.available, m.min_tier, m.context_tokens, m.is_default
                    );
                }
            }
            Err(e) => println!("[probe] models: error {e:?}"),
        }
        return;
    }

    // `--browser`: attach to the user's real browsers the way the app does (the
    // native-host discovery), so the agent gets the `mcp__browser__*` tools. Needs a
    // DEBUG desktop build registered as the host (a debug host trusts exes from its
    // own target dir; a release host only trusts the app).
    if flag("--browser") {
        tokio::spawn(cn_core::browser_bridge::run_discovery());
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        while !cn_core::browser_bridge::is_connected() && Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        let browsers = cn_core::browser_bridge::browsers();
        eprintln!("[probe] browsers attached: {}", serde_json::to_string(&browsers).unwrap_or_default());
        if browsers.is_empty() {
            eprintln!("[probe] no browser attached — is a browser with the extension open, and is the registered host a debug build?");
        }
        // `--browser-send KIND [--payload JSON] [--target BROWSER]`: send one raw
        // bridge command (no model involved) and print the result, then exit.
        if let Some(kind) = arg("--browser-send") {
            let payload: serde_json::Value = arg("--payload").and_then(|p| serde_json::from_str(&p).ok()).unwrap_or_else(|| serde_json::json!({}));
            let target = arg("--target");
            let t = Instant::now();
            let res = cn_core::browser_bridge::send_to(target.as_deref(), &kind, payload, std::time::Duration::from_secs(arg("--timeout").and_then(|s| s.parse().ok()).unwrap_or(20))).await;
            match res {
                Ok(r) => println!("[probe] {kind} ok in {}ms: {}", t.elapsed().as_millis(), serde_json::to_string(&r.data).unwrap_or_default()),
                Err(e) => println!("[probe] {kind} failed in {}ms: {e}", t.elapsed().as_millis()),
            }
            return;
        }
    }

    let probe = Arc::new(Mutex::new(Probe::default()));
    let start = Instant::now();
    // Reserved for a future --timeout; the engine takes a cancel flag either way.
    let cancel = Arc::new(AtomicBool::new(false));

    let mut cfg = HeadlessConfig::new(model.clone(), surface)
        .with_mode(mode)
        .with_cancel(cancel.clone())
        // Match the desktop: stream tokens, and DON'T mutate the process CWD (the
        // app injects an absolute-path workdir block instead).
        .with_token_streaming(true)
        .without_process_cwd();
    cfg.max_iterations = max_iterations;
    if let Some(dir) = workdir.clone() {
        cfg = cfg.with_workdir(Some(dir));
    }

    // `--lean` replaces the ~26.5K-char system prompt with a compact one, holding
    // EVERYTHING ELSE fixed (same tools, same task, same workdir). Prompt size is
    // the remaining untested candidate for the desktop-vs-CLI gap: the engine's own
    // comments say the CLI does better with "native tools + a lean prompt", and
    // toolset size was tested and refuted (register #25).
    //
    // Implemented via seed_messages, whose element 0 IS the system message, so the
    // engine takes the same path it does for any resumed chat.
    if flag("--lean") {
        use cn_core::auth::inference::ChatMessage;
        let mut lean = String::from(
            "You are CyberNeurova, a coding agent working in a real repository.

             Work by calling tools. Before a tool call, say in ONE short line what              you're about to do and why; after it, say what you found or what              changed. Never run a stretch of tool calls in silence.

             Use ABSOLUTE paths. Read before you edit. Make the smallest change that              does the job. When the task is done, write your final answer and stop.
",
        );
        if let Some(dir) = workdir.as_ref() {
            cn_core::tools::append_workdir_context(&mut lean, dir, surface, &model);
        }
        eprintln!("[probe] LEAN system prompt: {} chars", lean.chars().count());
        cfg = cfg.with_seed_messages(vec![ChatMessage::system(lean)]);
    } else {
        // Report the real prompt size so both arms are on the record.
        let full = cn_core::tools::build_system_prompt_for(surface, mode, &model);
        let mut full_wd = full.clone();
        if let Some(dir) = workdir.as_ref() {
            cn_core::tools::append_workdir_context(&mut full_wd, dir, surface, &model);
        }
        eprintln!("[probe] FULL system prompt: {} chars", full_wd.chars().count());
    }

    // `--tools A,B,C` restricts the registry to those tools via the engine's
    // device-enforced allowlist. Exists to test whether TOOL COUNT itself degrades
    // behaviour: the server's note states that their probe with ONE tool
    // got clean output while our ~33-tool production traffic does not, and the
    // engine's own comments note the CLI does better with "native tools + a lean
    // prompt". This makes that testable instead of arguable.
    if let Some(list) = arg("--tools") {
        let set: std::collections::HashSet<String> = list
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        eprintln!("[probe] tool allowlist: {} tools -> {:?}", set.len(), {
            let mut v: Vec<&String> = set.iter().collect();
            v.sort();
            v
        });
        cfg.tool_allowlist = Some(set);
    }

    // `--image PATH` attaches a local image to the user turn as a data: URL, the
    // shape `ChatMessage::user_with_images` sends. Repeatable. Vision had no live
    // coverage at all before this, so it could not be confirmed or denied.
    let images: Vec<String> = std::env::args()
        .collect::<Vec<_>>()
        .windows(2)
        .filter(|w| w[0] == "--image")
        .filter_map(|w| {
            let path = std::path::Path::new(&w[1]);
            let bytes = std::fs::read(path)
                .map_err(|e| eprintln!("[probe] cannot read {}: {e}", path.display()))
                .ok()?;
            let mime = match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
                "png" => "image/png",
                "jpg" | "jpeg" => "image/jpeg",
                "webp" => "image/webp",
                "gif" => "image/gif",
                other => {
                    eprintln!("[probe] unsupported image extension: {other:?}");
                    return None;
                }
            };
            use base64::Engine as _;
            let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            eprintln!("[probe] attached {} ({} KB, {mime})", path.display(), bytes.len() / 1024);
            Some(format!("data:{mime};base64,{b64}"))
        })
        .collect();
    if !images.is_empty() {
        cfg = cfg.with_user_images(images);
    }

    // `--answer TEXT` wires a real AskHandler that answers every AskUser with TEXT;
    // `--answer-none` wires one that declines. Without either, `cfg.ask` stays None
    // — which is what the desktop's main chat did before this was fixed, and what
    // makes the model say "no interactive user is available".
    //
    // This is the ONLY way to exercise the real ask round-trip: the engine calls the
    // handler from `spawn_blocking` and feeds its return value back as the AskUser
    // tool result, so what the model does next is genuine model behavior rather than
    // a scripted UI mock.
    let canned = arg("--answer");
    let answer_none = flag("--answer-none");
    if canned.is_some() || answer_none {
        let sink = probe.clone();
        let canned = canned.clone();
        cfg = cfg.with_ask(std::sync::Arc::new(move |q: &str, opts: &[String]| {
            let reply = canned.clone();
            eprintln!(
                "\n   ?? AskUser FIRED\n      question : {q}\n      options  : {opts:?}\n      answering: {}\n",
                reply.as_deref().unwrap_or("(declining - no answer)")
            );
            sink.lock().unwrap().questions.push((q.to_string(), opts.to_vec(), reply.clone()));
            reply
        }));
    }

    eprintln!(
        "── probe ─────────────────────────────────────────────\n\
         model     : {model}\n\
         surface   : {surface:?}   mode: {mode:?}   max_iter: {max_iterations}\n\
         workdir   : {}\n\
         task      : {task}\n\
         ──────────────────────────────────────────────────────\n",
        workdir.as_ref().map(|d| d.display().to_string()).unwrap_or_else(|| "(none)".into())
    );

    // Follow-up turns share ONE conversation: each run is seeded with the real
    // user/assistant pairs that came before it, which is what the app does.
    let follow_ups = args_all("--then");

    let sink = probe.clone();
    let outcome = run_headless(&cfg, &task, move |ev| {
        let mut p = sink.lock().unwrap();
        let at = start.elapsed().as_millis();
        match ev {
            HeadlessEvent::Iteration { n } => {
                p.iterations = n;
                if !quiet {
                    eprintln!("\n── iter {n} ─────────────────────────────");
                }
            }
            HeadlessEvent::AssistantDelta { text } => {
                if p.first_token_ms.is_none() {
                    p.first_token_ms = Some(at);
                }
                p.pending_narration += text.chars().count();
                let it = p.iterations;
                p.turn_prose.entry(it).or_default().push_str(&text);
                p.transcript.push_str(&text);
                if !quiet {
                    eprint!("{text}");
                }
            }
            HeadlessEvent::ReplyReset => {
                p.reply_resets += 1;
                p.pending_narration = 0;
                if !quiet {
                    eprintln!("\n   [reply reset — retrying inference]");
                }
            }
            HeadlessEvent::ToolStarted { name, target, .. } => {
                let narration_before = p.pending_narration;
                p.pending_narration = 0;
                let iter = p.iterations;
                if let Some(t) = target.clone() {
                    p.turn_targets.entry(iter).or_default().push(t);
                }
                p.tools.push(ToolRec {
                    iter,
                    name: name.clone(),
                    target: target.clone(),
                    args: None,
                    ok: false, // filled in by ToolResult
                    narration_before,
                    at_ms: at,
                });
                if !quiet {
                    eprintln!(
                        "\n   ▶ {name}{}  [{narration_before} chars explained first]",
                        target.as_deref().map(|t| format!(" {t}")).unwrap_or_default()
                    );
                }
            }
            HeadlessEvent::ToolResult { name, ok, lines_added, lines_removed, detail } => {
                // Surface the failure REASON. Before `ToolDetail::Error` existed
                // the event carried `ok:false` and nothing else, so a failing tool
                // was undiagnosable from out here — see issue #13 in
                if !ok {
                    if let Some(cn_core::engine::ToolDetail::Error { message }) = &detail {
                        p.failures.push((name.to_string(), message.clone()));
                        if !quiet {
                            eprintln!("   x {name}: {}", message.lines().take(4).collect::<Vec<_>>().join(" / "));
                        }
                    }
                }
                if let Some(last) = p.tools.iter_mut().rev().find(|t| t.name == name) {
                    last.ok = ok;
                }
                if !quiet {
                    let diff = if lines_added + lines_removed > 0 {
                        format!("  +{lines_added} -{lines_removed}")
                    } else {
                        String::new()
                    };
                    if ok || !matches!(detail, Some(cn_core::engine::ToolDetail::Error { .. })) {
                        eprintln!("   {} {name}{diff}", if ok { "✓" } else { "✗" });
                    }
                }
            }
            HeadlessEvent::Notice { message } => {
                // The engine's silent-turn narration comes through the Notice
                // channel; count it separately from retry/progress notes.
                if !message.starts_with("Still working") && message.ends_with('…') {
                    p.synth_notices += 1;
                }
                p.notices.push(message.to_string());
                if !quiet {
                    eprintln!("   ! {message}");
                }
            }
            HeadlessEvent::Compaction { removed, saved_tokens } => {
                p.compactions += 1;
                if !quiet {
                    eprintln!("   ~ compaction: {removed} messages, ~{saved_tokens} tokens reclaimed");
                }
            }
            HeadlessEvent::SubAgent { index, label, .. } => {
                p.sub_agents = p.sub_agents.max(index + 1);
                if !quiet {
                    eprintln!("   ⤷ sub-agent {index} {label}");
                }
            }
            // A tool call still streaming its arguments — the progress the UI shows
            // as "Writing <file> · N KB" during an otherwise silent generation.
            HeadlessEvent::ToolPreparing { name, target, bytes } => {
                if !quiet {
                    eprintln!("   … preparing {name} {} · {bytes} B", target.unwrap_or_default());
                }
            }
            _ => {}
        }
    })
    .await;

    let elapsed = start.elapsed();
    {
        let p = probe.lock().unwrap();
        report(&p, &outcome, elapsed, &model, &task);
        if let Some(path) = arg("--json") {
            write_json(&path, &p, &outcome, elapsed, &model, &task);
        }
    }
    let first_error = outcome.error.is_some();

    // ── Follow-up turns, in the SAME conversation ──────────────────────────
    //
    // Carry the real user/assistant pair forward, exactly as the app does, and
    // re-run. Each turn gets its own fresh Probe + report, so per-turn numbers
    // stay comparable with a single-turn run.
    // Resume from `outcome.messages`, NOT a hand-built user/assistant list.
    // `seed_messages` REPLACES the prompt build ("the seed already carries the
    // system prompt + history; we don't rebuild it"), so seeding bare turns runs
    // every follow-up with NO system prompt. That measured as replies growing
    // 3.1K -> 8.1K -> 11.0K chars and looked like conversational drift; it was
    // the missing prompt. `outcome.messages` is the documented resume path and
    // carries the system message.
    let mut history = outcome.messages.clone();
    let mut any_error = first_error;

    for (n, follow) in follow_ups.iter().enumerate() {
        let turn = n + 2;
        eprintln!("

════ TURN {turn} (same conversation) ════════════════");
        eprintln!("task      : {follow}");

        let fp = Arc::new(Mutex::new(Probe::default()));
        let fstart = Instant::now();
        // Seeded history is the ONLY difference from turn 1 — same surface, same
        // mode, same tools — so a difference in the answer is the conversation's
        // doing and not the configuration's.
        let fcfg = cfg.clone().with_seed_messages(history.clone());
        let fsink = fp.clone();
        let fout = run_headless(&fcfg, follow, move |ev| {
            let mut p = fsink.lock().unwrap();
            let at = fstart.elapsed().as_millis();
            match ev {
                HeadlessEvent::AssistantDelta { text } => {
                    if p.first_token_ms.is_none() {
                        p.first_token_ms = Some(at);
                    }
                    p.transcript.push_str(&text);
                    if !quiet {
                        eprint!("{text}");
                    }
                }
                HeadlessEvent::Iteration { n } => p.iterations = n,
                _ => {}
            }
        })
        .await;
        let felapsed = fstart.elapsed();
        {
            let p = fp.lock().unwrap();
            report(&p, &fout, felapsed, &model, follow);
            if let Some(base) = arg("--json") {
                let path = base.replace(".json", &format!(".turn{turn}.json"));
                write_json(&path, &p, &fout, felapsed, &model, follow);
            }
        }
        any_error |= fout.error.is_some();
        history = fout.messages.clone();
    }

    if any_error {
        std::process::exit(1);
    }
}

/// Exact-duplicate signature for a call: same tool, same target.
fn sig(t: &ToolRec) -> String {
    format!("{}\u{1}{}", t.name, t.target.as_deref().unwrap_or(""))
}

fn report(
    p: &Probe,
    outcome: &cn_core::engine::HeadlessOutcome,
    elapsed: std::time::Duration,
    model: &str,
    task: &str,
) {
    let total = p.tools.len();
    let failed = p.tools.iter().filter(|t| !t.ok).count();

    // Recovery: for each failure, did the NEXT call change approach (different tool
    // or different target)? Repeating the identical call after it failed is the
    // signature of a stuck agent rather than a recovering one.
    let (mut recovered, mut repeated) = (0usize, 0usize);
    for i in 0..p.tools.len().saturating_sub(1) {
        if p.tools[i].ok {
            continue;
        }
        if sig(&p.tools[i]) == sig(&p.tools[i + 1]) {
            repeated += 1;
        } else {
            recovered += 1;
        }
    }

    // Repetition across the whole run, regardless of failure.
    let mut counts: std::collections::HashMap<String, usize> = Default::default();
    for t in &p.tools {
        *counts.entry(sig(t)).or_default() += 1;
    }
    let mut dupes: Vec<(String, usize)> =
        counts.into_iter().filter(|(_, n)| *n > 1).collect();
    dupes.sort_by(|a, b| b.1.cmp(&a.1));

    // Distinguish BATCHED calls from real silence. When a model emits parallel
    // tool calls in one assistant turn, only the FIRST can have narration before
    // it — the rest are silent by construction, not by choice. Counting them
    // together (as this report first did) overstates the problem badly: a run
    // reported as "10/24 silent" turned out to have exactly ONE genuinely silent
    // turn. Only the first call of each turn measures whether the agent spoke.
    let mut first_of_turn: std::collections::BTreeMap<usize, &ToolRec> = Default::default();
    let mut batched = 0usize;
    for t in &p.tools {
        if first_of_turn.contains_key(&t.iter) {
            if t.narration_before == 0 {
                batched += 1;
            }
        } else {
            first_of_turn.insert(t.iter, t);
        }
    }
    let silent_turns = first_of_turn.values().filter(|t| t.narration_before == 0).count();
    let turns_with_tools = first_of_turn.len();
    let silent_calls = p.tools.iter().filter(|t| t.narration_before == 0).count();
    let opening = p.tools.first().map(|t| t.narration_before).unwrap_or(0);

    eprintln!("\n\n╔══ REPORT ═══════════════════════════════════════════");
    eprintln!("║ model      : {model}");
    eprintln!("║ task       : {}", task.chars().take(70).collect::<String>());
    eprintln!("╟─────────────────────────────────────────────────────");
    eprintln!("║ outcome    : {}", match outcome.error.as_deref() {
        None => "completed".to_string(),
        Some(e) => format!("ERROR: {e}"),
    });
    eprintln!("║ iterations : {}", outcome.iterations);
    eprintln!("║ wall time  : {:.1}s   first token: {}",
        elapsed.as_secs_f64(),
        p.first_token_ms.map(|m| format!("{:.1}s", m as f64 / 1000.0)).unwrap_or_else(|| "never".into()));
    eprintln!("║ reply      : {} chars   context: ~{} tokens",
        outcome.final_reply.chars().count(),
        outcome.context_tokens.map(|t| t.to_string()).unwrap_or_else(|| "?".into()));
    eprintln!("╟── interactivity ─────────────────────────────────────");
    eprintln!("║ explained before FIRST tool : {opening} chars {}",
        if opening == 0 { "  ← dove straight in" } else { "" });
    eprintln!("║ SILENT TURNS (no prose before the turn's first tool): {silent_turns}/{turns_with_tools}");
    eprintln!("║ (calls with no narration: {silent_calls}/{total} — {batched} of those are batched, i.e. structural)");
    eprintln!("║ engine-synthesized step lines: {}", p.synth_notices);

    // Is the narration EXPLAINING or just ANNOUNCING?
    //
    // "0 silent turns" only proves the agent said something. Measured on `s15`,
    // every line was forward-looking ("Let me look at the sandbox code") and not
    // one reported what the previous read had shown — it found five real bugs and
    // mentioned none of them until the final report. This counts the difference.
    //
    // A turn is BACKWARD-REFERENCING when its prose names a target the PREVIOUS
    // turn acted on (a file it just read, a command it just ran) — the concrete
    // signature of reporting a result rather than announcing an intention.
    let mut back_ref = 0usize;
    let mut narrating_turns = 0usize;
    let mut lens: Vec<usize> = Vec::new();
    let iters: Vec<usize> = p.turn_prose.keys().copied().collect();
    for w in iters.windows(2) {
        let (prev, cur) = (w[0], w[1]);
        let prose = p.turn_prose.get(&cur).map(String::as_str).unwrap_or("");
        if prose.trim().is_empty() {
            continue;
        }
        narrating_turns += 1;
        lens.push(prose.chars().count());
        let lower = prose.to_lowercase();
        if let Some(prev_targets) = p.turn_targets.get(&prev) {
            let hit = prev_targets.iter().any(|t| {
                let base = t.rsplit(['/', '\\']).next().unwrap_or(t).to_lowercase();
                !base.is_empty() && base.len() > 3 && lower.contains(&base)
            });
            if hit {
                back_ref += 1;
            }
        }
    }
    lens.sort_unstable();
    let median = lens.get(lens.len() / 2).copied().unwrap_or(0);
    eprintln!(
        "║ EXPLAINS a prior result: {back_ref}/{narrating_turns} narrating turns   median prose: {median} chars"
    );
    eprintln!("║ AskUser fired: {} time(s)", p.questions.len());
    for (q, opts, a) in &p.questions {
        eprintln!("║    Q: {}", q.chars().take(90).collect::<String>());
        if !opts.is_empty() {
            eprintln!("║    options: {opts:?}");
        }
        eprintln!("║    A: {}", a.as_deref().unwrap_or("(declined)"));
    }
    eprintln!("╟── tool use ──────────────────────────────────────────");
    eprintln!("║ total calls: {total}   failed: {failed}");
    eprintln!("║ after a failure — changed approach: {recovered}, repeated identically: {repeated}");
    if dupes.is_empty() {
        eprintln!("║ repeated calls: none");
    } else {
        eprintln!("║ repeated calls:");
        for (s, n) in dupes.iter().take(8) {
            eprintln!("║    {n}× {}", s.replace('\u{1}', " "));
        }
    }
    if !p.failures.is_empty() {
        eprintln!("╟── failure reasons ───────────────────────────────────");
        let mut seen: std::collections::HashSet<String> = Default::default();
        for (name, msg) in &p.failures {
            let one = msg.lines().collect::<Vec<_>>().join(" ");
            if seen.insert(format!("{name}|{one}")) {
                eprintln!("║ {name}: {}", one.chars().take(150).collect::<String>());
            }
        }
    }
    eprintln!("╟── engine notices ────────────────────────────────────");
    eprintln!("║ notices: {}   reply resets: {}   compactions: {}   sub-agents: {}",
        p.notices.len(), p.reply_resets, p.compactions, p.sub_agents);
    for n in p.notices.iter().take(10) {
        eprintln!("║    · {}", n.chars().take(80).collect::<String>());
    }
    eprintln!("╟── sequence ──────────────────────────────────────────");
    for t in &p.tools {
        eprintln!(
            "║ i{:<3} {:>6.1}s  {} {:<14} {:<34} ({} chars first)",
            t.iter,
            t.at_ms as f64 / 1000.0,
            if t.ok { "✓" } else { "✗" },
            t.name,
            t.target.as_deref().unwrap_or("").chars().take(34).collect::<String>(),
            t.narration_before,
        );
    }
    eprintln!("╚═════════════════════════════════════════════════════\n");
}

fn write_json(
    path: &str,
    p: &Probe,
    outcome: &cn_core::engine::HeadlessOutcome,
    elapsed: std::time::Duration,
    model: &str,
    task: &str,
) {
    let tools: Vec<serde_json::Value> = p
        .tools
        .iter()
        .map(|t| {
            serde_json::json!({
                "iter": t.iter, "name": t.name, "target": t.target, "args": t.args,
                "ok": t.ok, "narration_before": t.narration_before, "at_ms": t.at_ms,
            })
        })
        .collect();
    let doc = serde_json::json!({
        "model": model,
        "task": task,
        "error": outcome.error,
        "iterations": outcome.iterations,
        "wall_secs": elapsed.as_secs_f64(),
        "first_token_ms": p.first_token_ms,
        "reply_chars": outcome.final_reply.chars().count(),
        "context_tokens": outcome.context_tokens,
        "tool_calls": tools,
        "notices": p.notices,
        "reply_resets": p.reply_resets,
        "compactions": p.compactions,
        "final_reply": outcome.final_reply,
    });
    if let Err(e) = std::fs::write(path, serde_json::to_vec_pretty(&doc).unwrap_or_default()) {
        eprintln!("[probe] could not write {path}: {e}");
    } else {
        eprintln!("[probe] wrote {path}");
    }
}
