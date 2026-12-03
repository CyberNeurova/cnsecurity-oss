//! A model server that answers with nothing (headers, then no text, reasoning,
//! tool call or finish reason) is retried twice, then the run ends with an
//! honest error instead of "finished" (CyberNeurova Desktop `3b951c4e`).
//!
//! This goes through the real OpenAI-compatible client over HTTP to a local
//! fake server, so it covers the stream parsing as well as the engine loop.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use cn_core::chat::types::ChatSurface;
use cn_core::engine::{run_headless, HeadlessConfig, EMPTY_COMPLETIONS_ERROR};
use cn_core::providers::{completer, ProviderConfig};

/// Serve every request with an event stream that carries nothing.
fn empty_server() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let posts = Arc::new(AtomicUsize::new(0));
    let seen = posts.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            if reader.read_line(&mut first).is_err() {
                continue;
            }
            let mut length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0; length];
            let _ = reader.read_exact(&mut body);
            if first.starts_with("POST") {
                seen.fetch_add(1, Ordering::SeqCst);
                let events = "data: {\"id\":\"x\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{}}]}\n\ndata: [DONE]\n\n";
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{events}",
                    events.len()
                );
            } else {
                let _ = write!(stream, "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            }
        }
    });
    (format!("http://{addr}/v1"), posts)
}

#[tokio::test]
async fn empty_server_answers_are_retried_twice_then_the_run_fails() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let home = tempfile::tempdir().expect("temp home");
    std::env::set_var("CN_HOME", home.path());
    let work = tempfile::tempdir().expect("workdir");

    let (base, posts) = empty_server();
    let client = completer(&ProviderConfig::new("openai", "test-key").with_base_url(base), "fake-model").unwrap();
    let cfg = HeadlessConfig::new("fake-model", ChatSurface::Chat)
        .with_completer(client)
        .with_workdir(Some(work.path().to_path_buf()))
        .without_process_cwd();

    let started = std::time::Instant::now();
    let outcome = run_headless(&cfg, "List the files here.", |_| {}).await;

    assert_eq!(outcome.error.as_deref(), Some(EMPTY_COMPLETIONS_ERROR), "{outcome:?}");
    assert_eq!(posts.load(Ordering::SeqCst), 3, "the first request and two retries");
    assert!(started.elapsed() >= std::time::Duration::from_secs(8), "waits 2 s, then 6 s");
}
