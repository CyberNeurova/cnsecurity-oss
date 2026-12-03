//! Test-only support helpers for `cn_core`.
//!
//! This module is compiled **only** under `#[cfg(test)]`, so it never affects
//! the production build of `cn_core` or anything that depends on it.

/// Install the rustls crypto provider exactly once for the test process.
///
/// The workspace pins `reqwest` to the `rustls-tls-native-roots-no-provider`
/// feature, which deliberately ships **no** built-in TLS crypto provider — the
/// host binary is expected to install one process-wide at startup (the Tauri
/// binary does this in `run()`).
///
/// Tests don't run either entry point, so any test that builds a `reqwest`
/// client would panic `No provider set`. Call this at the top of such a test to
/// install the `aws_lc_rs` provider first.
///
/// Idempotent and cheap to call from many tests: a [`std::sync::Once`] guards
/// the install so it runs at most once per process, and the `Result` is ignored
/// because a redundant install (e.g. if the binary path also ran) is harmless.
pub(crate) fn ensure_crypto_provider() {
    use std::sync::Once;
    static O: Once = Once::new();
    O.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}


/// A test's scratch folder under the system temp dir, created fresh and REMOVED
/// when the guard drops, which happens even when the test fails or panics. Tests
/// that removed their folder only at the end left `%TEMP%\cn_*` behind on every
/// failure.
pub(crate) struct ScratchDir(std::path::PathBuf);

impl ScratchDir {
    /// `<temp>/<prefix>_<pid>_<n>`, empty.
    pub(crate) fn new(prefix: &str) -> Self {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("{prefix}_{}_{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create scratch dir");
        ScratchDir(p)
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A one-request HTTP server on 127.0.0.1 for client tests: it answers the
/// first request with `response` (a full raw HTTP response) and hands back the
/// raw request it read (headers and body) through the join handle.
pub(crate) async fn one_shot_http(response: String) -> (String, tokio::task::JoinHandle<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        // Read the headers, then exactly Content-Length bytes of body.
        loop {
            let n = sock.read(&mut chunk).await.expect("read");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&buf);
            if let Some(end) = text.find("\r\n\r\n") {
                let len = text[..end]
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    break;
                }
            }
        }
        sock.write_all(response.as_bytes()).await.expect("write");
        let _ = sock.shutdown().await;
        String::from_utf8_lossy(&buf).into_owned()
    });
    (url, task)
}

/// A raw HTTP response with a JSON (or any) body.
pub(crate) fn http_response(status: u16, content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} X\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}
