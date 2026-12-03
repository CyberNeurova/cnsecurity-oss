//! Does a long NON-streaming completion survive? Sub-agents use the buffered
//! path, which sends nothing until the whole reply is generated; a proxy that
//! cuts a silent connection (Cloudflare answers 524 after ~100 s) would fail
//! every long sub-agent step no matter how idle the server is.
//!
//!   cargo run -p cn_core --example long_buffered [model-id] [words]
use std::time::Instant;

use cn_core::auth::inference::{ChatCompletionsClient, ChatMessage};
use cn_core::tools::completer::{Completer, OauthCompleter};

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let _ = cn_core::api::chats::fetch_models().await;
    let model = std::env::args().nth(1).unwrap_or_else(|| "glm5.3".into());
    let words: usize = std::env::args().nth(2).and_then(|w| w.parse().ok()).unwrap_or(5000);
    let client = ChatCompletionsClient::new().expect("client");
    let completer = OauthCompleter::from_keyring(std::sync::Arc::new(client), model.clone()).expect("signed in");
    let messages = vec![
        ChatMessage::system("You write long, plain technical prose."),
        ChatMessage::user(format!(
            "Write about {words} words explaining how an HTTP/1.1 request travels from a browser to a \
             server and back. No headings, just paragraphs. Do not stop early."
        )),
    ];
    for (name, streaming) in [("buffered", false), ("streaming", true)] {
        let t = Instant::now();
        let r = if streaming {
            let mut n = 0usize;
            completer.complete_streaming(&messages, &mut |tok: &str| n += tok.len()).await.map(|s| s.len().max(n))
        } else {
            completer.complete(&messages).await.map(|s| s.len())
        };
        match r {
            Ok(chars) => println!("{name}: OK {chars} chars in {:.1}s", t.elapsed().as_secs_f64()),
            Err(e) => println!("{name}: ERROR after {:.1}s: {}", t.elapsed().as_secs_f64(), format!("{e:?}").chars().take(160).collect::<String>()),
        }
    }
}
