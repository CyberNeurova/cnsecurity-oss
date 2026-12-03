//!   cargo run -p cn_core --example models_check
#[tokio::main]
async fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    match cn_core::api::chats::fetch_models().await {
        Err(e) => eprintln!("fetch_models failed: {e:?}"),
        Ok(list) => {
            println!("{:<28} {:>6} {:>12} {:>12} {:>14} {:>7}", "model", "avail", "advertised", "served", "fold trigger", "vision");
            for m in list {
                let adv = cn_core::models::context_tokens_for(&m.id);
                let served = cn_core::models::served_context_tokens_for(&m.id);
                let fold = cn_core::tools::compaction::config_for_model(&m.id, false).max_estimated_tokens;
                println!("{:<28} {:>6} {:>12} {:>12} {:>14} {:>7} max_out={:?}", m.id, m.available, adv, served, fold, format!("{:?}", cn_core::models::model_capability(&m.id, "vision")), cn_core::models::max_output_tokens_for(&m.id));
            }
        }
    }
}
