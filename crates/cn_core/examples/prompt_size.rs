//! What the fixed per-request cost of a run ACTUALLY is, per surface.
//!
//! Prompt tokens are paid on every single iteration of the agent loop, so a
//! block that is 3K tokens is 3K x however many turns the task takes. This
//! prints the real built prompt so the number is measured, not estimated.
use cn_core::chat::types::ChatSurface;
use cn_core::tools::agent_loop::registry_for_mode;
use cn_core::tools::{build_system_prompt_for, tools_for_registry, ToolMode};

fn tok(s: &str) -> usize {
    // Same rough 4-chars-per-token rule used elsewhere in the engine.
    s.chars().count() / 4
}

fn main() {
    timing();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let model = "cyberneurova-glm5.2"; // native tools
    for (name, surface, mode) in [
        ("Chat  / ChatOnly ", ChatSurface::Chat, ToolMode::ChatOnly),
        ("Code  / FullAgent", ChatSurface::Code, ToolMode::FullAgent),
        ("Resrch/ FullAgent", ChatSurface::Research, ToolMode::FullAgent),
        ("Cowork/ FullAgent", ChatSurface::Cowork, ToolMode::FullAgent),
    ] {
        let p = build_system_prompt_for(surface, mode, model);
        let reg = registry_for_mode(mode);
        let all = if matches!(mode, ToolMode::FullAgent) {
            serde_json::to_string(&tools_for_registry(&reg)).map(|s| tok(&s)).unwrap_or(0)
        } else { 0 };
        let schemas = if matches!(mode, ToolMode::FullAgent) {
            serde_json::to_string(&cn_core::tools::disclosure::core_specs(&reg))
                .map(|s| tok(&s)).unwrap_or(0)
        } else { 0 };
        let cat = if matches!(mode, ToolMode::FullAgent) {
            tok(&cn_core::tools::disclosure::catalog_block(&reg))
        } else { 0 };
        println!(
            "{name}  prompt {:>5} +cat {:>4}   schemas {:>5} (was {:>5})   FIXED {:>6} tok",
            tok(&p), cat, schemas, all, tok(&p) + cat + schemas
        );
    }
    // The browser blocks are added per run, so the lines above don't show them.
    let (connected, not_connected) = cn_core::engine::browser_prompt_tokens();
    println!("Browser blocks  extension connected {connected} tok   not connected {not_connected} tok");

    // A co-worker's prompt is written from its allowlist, so its cost goes by
    // capability. Same lists as the host's `capabilities_to_toolset`. The persona,
    // team and folder blocks come on top.
    let base = [
        "FileRead", "ListDir", "Glob", "Grep", "CodeMap", "WebSearch", "WebFetch", "Chart", "Artifact", "Diagnose",
        "FindFolders", "SetWorkdir", "TaskList", "Assess", "AskUser", "Memory",
    ];
    for (name, extra) in [
        ("Co-worker, read only   ", &[][..]),
        ("Co-worker, Edit files  ", &["FileWrite", "FileEdit"][..]),
        ("Co-worker, Run commands", &["FileWrite", "FileEdit", "ShellExec", "RunTests", "Wait"][..]),
    ] {
        let allow: std::collections::HashSet<String> = base.iter().chain(extra).map(|s| s.to_string()).collect();
        let p = cn_core::tools::coworker_prompt::build_coworker_prompt(model, &allow);
        let mut reg = registry_for_mode(ToolMode::FullAgent);
        reg.retain(|t| allow.contains(t.name()));
        let schemas = serde_json::to_string(&cn_core::tools::disclosure::core_specs(&reg)).map(|s| tok(&s)).unwrap_or(0);
        let cat = tok(&cn_core::tools::disclosure::catalog_block(&reg));
        println!("{name}  prompt {:>5} +cat {:>4}   schemas {:>5}   FIXED {:>6} tok", tok(&p), cat, schemas, tok(&p) + cat + schemas);
    }
}

// Appended: how long BUILDING the prompt takes. It is not free — the workdir
// block probes PATH for every known external tool, reads the instruction files,
// the memory index and the skills directory.

fn timing() {
    let wd = std::env::current_dir().unwrap();
    for label in ["cold", "warm"] {
        let t0 = std::time::Instant::now();
        let mut p = build_system_prompt_for(
            ChatSurface::Code,
            ToolMode::FullAgent,
            "cyberneurova-glm5.2",
        );
        cn_core::tools::append_workdir_context(
            &mut p,
            &wd,
            ChatSurface::Code,
            "cyberneurova-glm5.2",
        );
        let whole = t0.elapsed();
        let t1 = std::time::Instant::now();
        let probe = cn_core::tools::toolbox::available_tools_block();
        let probe_t = t1.elapsed();
        println!("  build ({label}): {whole:?} total, of which PATH-probing external tools: {probe_t:?}  ({} chars)", p.chars().count() + probe.len()*0);
    }
}
