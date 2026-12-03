//! Per-tool schema cost. The `tools` array is re-sent on EVERY iteration, so a
//! verbose description is not paid once — it is paid per turn, per run.
use cn_core::tools::agent_loop::registry_for_mode;
use cn_core::tools::{tools_for_registry, ToolMode};

fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let tools = tools_for_registry(&registry_for_mode(ToolMode::FullAgent));
    let mut rows: Vec<(usize, usize, usize, String)> = tools
        .iter()
        .map(|t| {
            let whole = serde_json::to_string(t).map(|s| s.chars().count()).unwrap_or(0);
            let desc = t.function.description.as_deref().unwrap_or("").chars().count();
            let params = serde_json::to_string(&t.function.parameters)
                .map(|s| s.chars().count())
                .unwrap_or(0);
            (whole, desc, params, t.function.name.clone())
        })
        .collect();
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    let mut tot = 0;
    for (whole, desc, params, name) in &rows {
        println!("{:>6} tok  (desc {:>5} / params {:>5})  {name}", whole / 4, desc / 4, params / 4);
        tot += whole;
    }
    println!("{:>6} tok  TOTAL across {} tools", tot / 4, rows.len());
}
