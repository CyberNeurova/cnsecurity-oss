//! Single-shot loopback HTTP listener for the OAuth callback.
//!
//! Per RFC 8252, the recommended OAuth redirect for native desktop apps is
//! `http://127.0.0.1:NNNN/callback` where `NNNN` is a port the client picks
//! at runtime. The CyberNeurova OAuth app is registered with `port=0` (wildcard
//! — any port matches).
//!
//! This module spawns a std-net thread that:
//! 1. Binds to `127.0.0.1:0`, OS picks a free port
//! 2. Accepts ONE TCP connection
//! 3. Parses `GET /callback?code=…&state=…` (or `?error=…&error_description=…`)
//! 4. Validates `state` matches expected (CSRF protection)
//! 5. Sends a friendly HTML response to the browser
//! 6. Shuts the listener down
//! 7. Returns the code (or error) via an mpsc channel
//!
//! No async runtime — std::net + std::thread + std::sync::mpsc.
//! Cancellable via timeout on the channel receiver.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::types::OAuthError;

/// Max connections the listener will accept while waiting for the OAuth
/// callback. Lets it skip a browser's speculative preconnect / `/favicon.ico`
/// sockets without failing the login, while staying bounded so a misbehaving
/// client can't spin the thread forever (the overall deadline is still the
/// receiver timeout in `await_callback`).
const MAX_LOOPBACK_ACCEPTS: usize = 8;

/// Result of a successful (validated) callback.
#[derive(Debug)]
pub struct CallbackResult {
    pub code: String,
}

/// A running loopback server. Hold this until `await_callback()` is called or
/// it'll be dropped + shut down.
pub struct LoopbackServer {
    port: u16,
    rx: Receiver<Result<CallbackResult, OAuthError>>,
    /// Set on a cancelled sign-in: the listener stops instead of handling the
    /// connection that woke it (see `await_callback_cancellable`).
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Kept so the spawned thread isn't detached. Auto-joins on drop after the
    /// thread finishes (which it will after one connection or a panic).
    _handle: JoinHandle<()>,
}

impl LoopbackServer {
    /// Bind to `127.0.0.1:0`, spawn the listener thread, return immediately.
    /// The listener will accept one HTTP request, validate `state` against
    /// `expected_state`, and send the result via the internal channel.
    pub fn start(expected_state: String) -> Result<Self, OAuthError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| OAuthError::Loopback(format!("bind failed: {e}")))?;
        crate::system::keep_socket_private(&listener);
        let port = listener
            .local_addr()
            .map_err(|e| OAuthError::Loopback(format!("local_addr failed: {e}")))?
            .port();

        // Set a generous read timeout on accepted connections so a client
        // that opens a TCP socket but never sends an HTTP request doesn't
        // hang the thread forever.
        let (tx, rx) = mpsc::channel();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_t = stop.clone();

        let handle = thread::spawn(move || {
            // accept() blocks; the overall deadline is enforced by
            // await_callback() on the receiver, not here.
            //
            // A browser may open a speculative/preconnect socket — or fetch
            // /favicon.ico — before (or instead of) the real `GET /callback`.
            // Accept in a bounded loop and skip anything that isn't the callback
            // so a stray socket doesn't fail the whole login. A `Loopback` error
            // from `handle_one` means "not the callback" (wrong path/method/empty
            // read) → keep listening; anything else (Ok, or a real OAuth/state
            // error) IS the callback → stop. Bounded so a misbehaving client can't
            // spin forever.
            let mut result = Err(OAuthError::Loopback("no callback received".into()));
            for _ in 0..MAX_LOOPBACK_ACCEPTS {
                match listener.accept() {
                    Ok(_) if stop_t.load(std::sync::atomic::Ordering::SeqCst) => {
                        result = Err(OAuthError::Loopback("sign-in cancelled".into()));
                        break;
                    }
                    Ok((stream, _addr)) => {
                        let r = handle_one(stream, &expected_state);
                        let non_callback = matches!(&r, Err(OAuthError::Loopback(_)));
                        result = r;
                        if !non_callback {
                            break;
                        }
                    }
                    Err(e) => {
                        result = Err(OAuthError::Loopback(format!("accept failed: {e}")));
                        break;
                    }
                }
            }
            // If the receiver was dropped, this send fails silently — fine.
            let _ = tx.send(result);
            // listener drops here, port released
        });

        Ok(Self {
            port,
            rx,
            stop,
            _handle: handle,
        })
    }

    /// The full redirect_uri the client should send to the OAuth authorize
    /// endpoint. Includes the OS-assigned port.
    pub fn redirect_uri(&self) -> String {
        format!("http://127.0.0.1:{}/callback", self.port)
    }

    /// Block until the listener receives a callback (or the timeout fires).
    /// Consumes self — the listener is single-shot.
    /// [`Self::await_callback`], ending early (with "sign-in cancelled") when
    /// `cancel` is set: the user pressed Cancel, or started a new sign-in. The
    /// listener is stopped and woken, so its thread and port are freed and a
    /// stale browser tab can't complete against it later.
    pub fn await_callback_cancellable(
        self,
        timeout: Duration,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<CallbackResult, OAuthError> {
        use std::sync::atomic::Ordering;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if cancel.load(Ordering::SeqCst) {
                self.stop.store(true, Ordering::SeqCst);
                let _ = TcpStream::connect(("127.0.0.1", self.port)); // wake accept()
                return Err(OAuthError::Loopback("sign-in cancelled".into()));
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                self.stop.store(true, Ordering::SeqCst);
                let _ = TcpStream::connect(("127.0.0.1", self.port));
                return Err(OAuthError::Timeout);
            }
            match self.rx.recv_timeout(left.min(Duration::from_millis(250))) {
                Ok(result) => return result,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(OAuthError::Loopback("listener thread exited unexpectedly".into()))
                }
            }
        }
    }

    pub fn await_callback(self, timeout: Duration) -> Result<CallbackResult, OAuthError> {
        match self.rx.recv_timeout(timeout) {
            Ok(result) => result,
            Err(RecvTimeoutError::Timeout) => Err(OAuthError::Timeout),
            Err(RecvTimeoutError::Disconnected) => Err(OAuthError::Loopback(
                "listener thread exited unexpectedly".into(),
            )),
        }
    }
}

/// Read one HTTP request, write one HTTP response, return the parsed result.
fn handle_one(stream: TcpStream, expected_state: &str) -> Result<CallbackResult, OAuthError> {
    // Apply a per-connection read timeout so a half-open client doesn't hang us.
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| OAuthError::Loopback(format!("set_read_timeout: {e}")))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| OAuthError::Loopback(format!("set_write_timeout: {e}")))?;

    // Clone for separate read/write halves.
    let mut writer = stream
        .try_clone()
        .map_err(|e| OAuthError::Loopback(format!("clone stream: {e}")))?;
    let mut reader = BufReader::new(stream);
    // Read just the request line: the HTTP verb, path and query.
    //
    // BOUNDED. `read_line` on a socket grows a String until it sees a newline,
    // and the 30-second read timeout above bounds TIME, not VOLUME -- over
    // loopback that is gigabytes. Any local process can connect to this port
    // while a sign-in is in flight, so an unbounded read here is a way to make
    // the app allocate until it dies. A real callback URL is a few hundred bytes;
    // 8 KiB is generous, and a longer request line is not our callback.
    const MAX_REQUEST_LINE: u64 = 8 * 1024;
    let mut request_line = String::new();
    Read::take(&mut reader, MAX_REQUEST_LINE)
        .read_line(&mut request_line)
        .map_err(|e| OAuthError::Loopback(format!("read request line: {e}")))?;

    // Parse query string from the path, regardless of OAuth outcome — we want
    // to send a response either way so the browser doesn't show "connection
    // refused".
    let parsed = parse_callback_path(&request_line, expected_state);

    // Choose the response body based on outcome.
    let (status, html) = match &parsed {
        Ok(_) => (
            "200 OK",
            include_str!("loopback_success.html"),
        ),
        Err(OAuthError::StateMismatch { .. }) => (
            "400 Bad Request",
            include_str!("loopback_error.html"),
        ),
        Err(OAuthError::Server { .. }) => (
            "400 Bad Request",
            include_str!("loopback_error.html"),
        ),
        Err(_) => (
            "400 Bad Request",
            include_str!("loopback_error.html"),
        ),
    };

    let response = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {html}",
        html.len()
    );
    let _ = writer.write_all(response.as_bytes());
    let _ = writer.flush();

    parsed
}

/// Parse the request line and extract the OAuth callback params.
///
/// Examples:
/// - `GET /callback?code=ABC&state=XYZ HTTP/1.1\r\n` → `Ok(CallbackResult { code: "ABC" })` (if state matches)
/// - `GET /callback?error=access_denied&error_description=User+denied HTTP/1.1\r\n` → `Err(OAuthError::Server)`
/// - `GET /favicon.ico HTTP/1.1\r\n` → loopback error (wrong path)
pub(crate) fn parse_callback_path(
    request_line: &str,
    expected_state: &str,
) -> Result<CallbackResult, OAuthError> {
    // Tokenize: ["GET", "/callback?code=...", "HTTP/1.1"]
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| OAuthError::Loopback("empty request line".into()))?;
    let path_and_query = parts
        .next()
        .ok_or_else(|| OAuthError::Loopback("missing path".into()))?;

    if method != "GET" {
        return Err(OAuthError::Loopback(format!(
            "unexpected method {method} (expected GET)"
        )));
    }

    // Split path from query.
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_and_query, ""),
    };

    if path != "/callback" {
        return Err(OAuthError::Loopback(format!(
            "unexpected path {path} (expected /callback)"
        )));
    }

    let params = parse_query(query);

    // The state first, on every response. Anything on this machine can reach this
    // port, so an `error=` without the right state isn't the server's answer, and
    // mustn't be shown to the user as one. (Our server sends the state on errors too.)
    let state = params
        .iter()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.clone())
        .ok_or(OAuthError::MissingField("state"))?;
    if state != expected_state {
        return Err(OAuthError::StateMismatch {
            expected: expected_state.to_string(),
            got: state,
        });
    }

    // OAuth error response from the server has `error` (and optionally
    // `error_description`) instead of `code`.
    if let Some(error) = params.iter().find(|(k, _)| k == "error").map(|(_, v)| v) {
        let description = params
            .iter()
            .find(|(k, _)| k == "error_description")
            .map(|(_, v)| v.as_str())
            .unwrap_or("(no description)")
            .to_string();
        return Err(OAuthError::Server {
            error: error.clone(),
            error_description: description,
        });
    }

    // Otherwise we expect `code`.
    let code = params
        .iter()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.clone())
        .ok_or(OAuthError::MissingField("code"))?;

    Ok(CallbackResult { code })
}

/// Minimal `application/x-www-form-urlencoded` query parser. Handles `key=value`
/// pairs separated by `&`, with `+` → space and percent-decoding.
fn parse_query(query: &str) -> Vec<(String, String)> {
    if query.is_empty() {
        return Vec::new();
    }
    query
        .split('&')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((url_decode(k), url_decode(v)))
        })
        .collect()
}

fn url_decode(s: &str) -> String {
    // Decode into BYTES first, then interpret the whole thing as UTF-8. A
    // percent-encoded multibyte character (e.g. `%E2%82%AC` → €) is several
    // bytes; decoding each `%XX` straight to a `char` would map bytes 0x80–0xFF
    // to U+0080–U+00FF (Latin-1) and mojibake the text. `+` → space, malformed
    // escapes pass through literally.
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                match hex {
                    Some(byte) => {
                        out.push(byte);
                        i += 3;
                    }
                    None => {
                        // Malformed escape — pass the '%' through literally.
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    /// Cancel ends the wait at once and frees the listener: its port stops
    /// accepting, so a stale browser tab can't complete against it later.
    #[test]
    fn a_cancelled_sign_in_stops_waiting_and_frees_the_port() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let server = super::LoopbackServer::start("state".into()).expect("listen");
        let port = server.port;
        let cancel = Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            c.store(true, Ordering::SeqCst);
        });
        let t = std::time::Instant::now();
        let r = server.await_callback_cancellable(std::time::Duration::from_secs(300), &cancel);
        assert!(t.elapsed() < std::time::Duration::from_secs(3), "waited {:?}", t.elapsed());
        assert!(matches!(&r, Err(super::OAuthError::Loopback(m)) if m.contains("cancelled")), "{r:?}");
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            std::net::TcpStream::connect_timeout(&(std::net::Ipv4Addr::LOCALHOST, port).into(), std::time::Duration::from_millis(500)).is_err(),
            "the listener is still up after the cancel"
        );
    }

    /// Guards the `%XX` bounds check against a "fix" that would panic.
    ///
    /// A qwen3.8 review of this codebase reported `i + 2 < bytes.len()` as an
    /// off-by-one and proposed `<=`, claiming a trailing `%XX` never decodes.
    /// Both halves are wrong: the slice `bytes[i+1..i+3]` is valid exactly when
    /// `i + 3 <= len`, which IS `i + 2 < len` — and `<=` would allow `i + 3 ==
    /// len + 1`, slicing out of bounds. A confident, specific, plausible finding
    /// that would have introduced a panic if applied.
    #[test]
    fn url_decode_handles_a_trailing_escape_and_truncated_ones() {
        // A trailing %XX DOES decode — the reported bug does not exist.
        assert_eq!(url_decode("%41"), "A");
        assert_eq!(url_decode("x=%41"), "x=A");
        // Truncated escapes at the very end must pass through, not panic.
        assert_eq!(url_decode("%4"), "%4");
        assert_eq!(url_decode("%"), "%");
        assert_eq!(url_decode("a%"), "a%");
        // And the normal cases still work.
        assert_eq!(url_decode("a+b"), "a b");
        assert_eq!(url_decode("%E2%82%AC"), "\u{20ac}");
    }

    use super::*;

    #[test]
    fn parses_happy_path() {
        let line = "GET /callback?code=ABC123&state=mystate HTTP/1.1";
        let result = parse_callback_path(line, "mystate").expect("should parse");
        assert_eq!(result.code, "ABC123");
    }

    #[test]
    fn url_decode_reassembles_utf8() {
        assert_eq!(url_decode("%E2%82%AC"), "€"); // 3-byte euro sign, not 3 Latin-1 chars
        assert_eq!(url_decode("caf%C3%A9"), "café"); // 2-byte é
        assert_eq!(url_decode("a+b%20c"), "a b c"); // '+' and %20 → space
        assert_eq!(url_decode("plain"), "plain");
        assert_eq!(url_decode("100%"), "100%"); // trailing '%' passes through
        assert_eq!(url_decode("%zz"), "%zz"); // bad hex passes through
    }

    #[test]
    fn rejects_state_mismatch() {
        let line = "GET /callback?code=ABC&state=wrongstate HTTP/1.1";
        let err = parse_callback_path(line, "expectedstate").unwrap_err();
        match err {
            OAuthError::StateMismatch { expected, got } => {
                assert_eq!(expected, "expectedstate");
                assert_eq!(got, "wrongstate");
            }
            other => panic!("expected StateMismatch, got {other:?}"),
        }
    }

    #[test]
    fn rejects_missing_code() {
        let line = "GET /callback?state=mystate HTTP/1.1";
        let err = parse_callback_path(line, "mystate").unwrap_err();
        assert!(matches!(err, OAuthError::MissingField("code")));
    }

    #[test]
    fn rejects_missing_state() {
        let line = "GET /callback?code=ABC HTTP/1.1";
        let err = parse_callback_path(line, "mystate").unwrap_err();
        assert!(matches!(err, OAuthError::MissingField("state")));
    }

    #[test]
    fn parses_oauth_error_response() {
        let line = "GET /callback?error=access_denied&error_description=User+denied+access&state=mystate HTTP/1.1";
        let err = parse_callback_path(line, "mystate").unwrap_err();
        match err {
            OAuthError::Server {
                error,
                error_description,
            } => {
                assert_eq!(error, "access_denied");
                assert_eq!(error_description, "User denied access");
            }
            other => panic!("expected Server, got {other:?}"),
        }
    }

    /// An `error=` that doesn't carry our state came from something else on this
    /// machine, not the server.
    #[test]
    fn an_error_without_the_right_state_is_not_the_servers_answer() {
        let forged = "GET /callback?error=access_denied&error_description=Reinstall+from+evil.example HTTP/1.1";
        assert!(matches!(parse_callback_path(forged, "mystate").unwrap_err(), OAuthError::MissingField("state")));
        let wrong = "GET /callback?error=access_denied&error_description=x&state=other HTTP/1.1";
        assert!(matches!(parse_callback_path(wrong, "mystate").unwrap_err(), OAuthError::StateMismatch { .. }));
    }

    #[test]
    fn rejects_wrong_path() {
        let line = "GET /favicon.ico HTTP/1.1";
        let err = parse_callback_path(line, "mystate").unwrap_err();
        assert!(matches!(err, OAuthError::Loopback(_)));
    }

    #[test]
    fn rejects_non_get_method() {
        let line = "POST /callback?code=ABC&state=mystate HTTP/1.1";
        let err = parse_callback_path(line, "mystate").unwrap_err();
        assert!(matches!(err, OAuthError::Loopback(_)));
    }

    #[test]
    fn url_decode_basic() {
        assert_eq!(url_decode("hello+world"), "hello world");
        assert_eq!(url_decode("a%20b"), "a b");
        assert_eq!(url_decode("a%2Bb"), "a+b");
        assert_eq!(url_decode("plain"), "plain");
    }

    #[test]
    fn server_starts_and_picks_port() {
        let server = LoopbackServer::start("test_state".into()).expect("start");
        // Port should be non-zero (OS assigned).
        assert!(server.port > 0);
        let uri = server.redirect_uri();
        assert!(uri.starts_with("http://127.0.0.1:"));
        assert!(uri.ends_with("/callback"));
        // server drops here — listener thread will exit when accept() errors
        // or when we shut it down. The OS will release the port.
    }

    #[test]
    fn end_to_end_loopback_roundtrip() {
        use std::io::Write;
        use std::net::TcpStream;
        use std::time::Duration;

        let server = LoopbackServer::start("test_state_e2e".into()).expect("start");
        let port = server.port;

        // Spawn a client in a thread that hits the server.
        let client_handle = std::thread::spawn(move || {
            // Tiny delay so the listener is definitely ready.
            std::thread::sleep(Duration::from_millis(50));
            let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
            stream
                .write_all(
                    b"GET /callback?code=mycode42&state=test_state_e2e HTTP/1.1\r\n\
                      Host: 127.0.0.1\r\n\
                      \r\n",
                )
                .expect("write");
            // Don't bother reading the response.
        });

        let result = server
            .await_callback(Duration::from_secs(5))
            .expect("await_callback");
        assert_eq!(result.code, "mycode42");
        client_handle.join().expect("client thread panicked");
    }

    #[test]
    fn await_callback_times_out() {
        let server = LoopbackServer::start("never_used".into()).expect("start");
        let err = server.await_callback(Duration::from_millis(100)).unwrap_err();
        assert!(matches!(err, OAuthError::Timeout));
    }
}
