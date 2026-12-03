//! `signin_check` — find out WHY sign-in fails on a machine, without a build of
//! the whole app.
//!
//! # Why this exists
//!
//! A user's VM could reach the sign-in page in a browser, complete it, and then
//! fail. Their log narrowed it to one span:
//!
//! ```text
//! [INFO] cyberneurova::oauth: Opening browser for OAuth login: redirect_uri=http://127.0.0.1:64891/callback
//! [INFO] cyberneurova::oauth: Exchanging authorization code for tokens
//! (no "OAuth login succeeded for user")
//! ```
//!
//! So the loopback listener bound, the browser opened, the callback came back
//! with a valid code and matching state — and it died in the app's OWN first
//! HTTPS request. The packaged build logs no error there, and DevTools is
//! disabled in release, so the reason was unavailable on the one machine that
//! reproduces it.
//!
//! `Invoke-WebRequest` returning `401 Unauthorized` proved the server is
//! reachable and its certificate validates — but PowerShell speaks through
//! schannel, which can fetch a missing root certificate on demand. This app
//! speaks through **rustls with `native-roots`**, which reads only what is
//! ALREADY in the Windows store. That is a real difference on a fresh VM, and
//! PowerShell cannot test it. This binary does, because it builds the client
//! exactly the way `auth::token_client` does.
//!
//! It performs no login and needs no credentials: it makes the same *kind* of
//! request and reports precisely what happens. A `401` here is a PASS — it means
//! the transport worked and only the (absent) token was rejected.
//!
//! ```text
//! cargo run -p cn_core --example signin_check --release
//! ```

/// Print to the console AND collect the same text, so the result survives even
/// when the window closes. Double-clicking a console app on Windows closes it
/// the instant it exits — the owner hit exactly that — so a diagnostic that only
/// writes to stdout can be unreadable on the machine it was written for.
macro_rules! out {
    ($buf:expr, $($arg:tt)*) => {{
        let line = format!($($arg)*);
        println!("{line}");
        $buf.push_str(&line);
        $buf.push_str("
");
    }};
}

fn main() {
    let mut report = String::new();
    // The app installs this at startup; without it every TLS request fails with
    // "no process-level CryptoProvider available", so a check that skipped it
    // would report a failure the real app never has.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    out!(report, "CyberNeurova sign-in transport check");
    out!(report, "=====================================");
    out!(report, "os      : {}", std::env::consts::OS);
    out!(report, "time    : {:?}", std::time::SystemTime::now());
    out!(report, "");

    // Byte-for-byte the client `auth::token_client::http_client` builds.
    let client = match reqwest::blocking::Client::builder()
        .user_agent("CyberNeurova-Desktop/signin-check")
        .timeout(std::time::Duration::from_secs(30))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            out!(report, "FAIL  could not build the HTTPS client: {e}");
            out!(report, "      (this is the rustls/TLS setup itself, before any network)");
            finish(&report);
            return;
        }
    };

    // Two probes: the token endpoint the failing step calls, and a plain GET.
    // Both go through the same TLS path; using two makes it obvious whether a
    // failure is transport-wide or specific to one endpoint.
    for (label, url) in [
        ("token endpoint (the failing step)", "https://cyberneurova.ai/api/oauth/v1/token"),
        ("models endpoint (plain GET)", "https://cyberneurova.ai/api/oauth/v1/models"),
    ] {

        match client.get(url).send() {
            Ok(r) => {
                let status = r.status();
                out!(report, "{label:<36} HTTP {status}");
                // ANY HTTP status is a transport PASS: the TLS handshake
                // completed and the server replied. 401/404/405 are all expected
                // here — this sends an unauthenticated GET, and the token
                // endpoint only accepts POST. What matters is that we got a
                // status at all rather than a connection error.
                out!(report, "{:36} PASS  transport works (the server answered; status is expected here)", "");
            }
            Err(e) => {
                // The whole chain — the useful part is usually the innermost
                // cause ("invalid peer certificate: UnknownIssuer", a DNS
                // failure, a proxy refusal).
                out!(report, "{label:<36} FAILED");
                out!(report, "{:36} error : {e}", "");
                let mut src = std::error::Error::source(&e);
                let mut depth = 1;
                while let Some(s) = src {
                    out!(report, "{:36} cause{depth}: {s}", "");
                    src = std::error::Error::source(s);
                    depth += 1;
                }
                if e.is_connect() {
                    out!(report, "{:36} => could not establish the connection (TLS trust, proxy, or firewall)", "");
                } else if e.is_timeout() {
                    out!(report, "{:36} => timed out", "");
                }
            }
        }
    }

    out!(report, "");
    out!(report, "READ IT LIKE THIS:");
    out!(report, "  Both lines PASS  -> TLS and the network are fine. The sign-in failure is");
    out!(report, "                      in the token exchange itself, not the transport.");
    out!(report, "  Either FAILED    -> the app cannot reach the server the way it needs to;");
    out!(report, "                      the cause line names it (certificate, proxy, DNS).");

    // ---- the decisive step -------------------------------------------------
    //
    // Transport passing narrows it but does not name the bug. The owner's log
    // stops between "Exchanging authorization code for tokens" and "OAuth login
    // succeeded", so the failure is INSIDE the exchange or the userinfo fetch —
    // and the packaged build writes no error there.
    //
    // So run the real thing. `begin_login` is the exact function the app calls,
    // and its error is the answer: a rejected grant, an unparseable response, a
    // keyring write, whatever it is, printed in full instead of collapsed into
    // "Sign-in failed or was cancelled".
    //
    // Opt-in, because it opens a browser and really does sign in — on success the
    // session is saved and the app will be signed in too, which is a fine outcome.
    out!(report, "");
    out!(report, "-------------------------------------------------------------");
    out!(report, "Transport is only half the picture. Run a REAL sign-in to get");
    out!(report, "the exact error? It opens your browser; on success you end up");
    out!(report, "signed in for real.");
    print!("Run it? [y/N]: ");
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let mut answer = String::new();
    let _ = std::io::stdin().read_line(&mut answer);
    if !answer.trim().eq_ignore_ascii_case("y") {
        out!(report, "(skipped)");
        finish(&report);
        return;
    }

    out!(report, "");
    out!(report, "running the real sign-in flow...");
    match cn_core::auth::begin_login() {
        Ok(success) => {
            out!(report, "SUCCESS  signed in as {}", success.user.sub);
            out!(report, "         The session is saved; the app should now start signed in.");
        }
        Err(e) => {
            out!(report, "FAILED   {e}");
            // The Debug form keeps the structure (which variant, nested cause)
            // that Display flattens away.
            out!(report, "debug    {e:?}");
            let mut src = std::error::Error::source(&e);
            let mut depth = 1;
            while let Some(c) = src {
                out!(report, "cause{depth}   {c}");
                src = std::error::Error::source(c);
                depth += 1;
            }
        }
    }

    finish(&report);
}

/// Save the report next to the executable and hold the window open.
///
/// Both matter on Windows: a double-clicked console app closes instantly (so the
/// on-screen copy is unreadable), and a user who cannot read it also cannot copy
/// it — so the file is the thing they can actually send.
fn finish(report: &str) {
    let path = std::env::current_exe()
        .map(|p| p.with_file_name("signin_check-output.txt"))
        .unwrap_or_else(|_| std::path::PathBuf::from("signin_check-output.txt"));
    match std::fs::write(&path, report) {
        Ok(()) => println!("
Saved to: {}", path.display()),
        Err(e) => println!("
(could not save a copy: {e})"),
    }
    println!("
Press Enter to close...");
    let mut _s = String::new();
    let _ = std::io::stdin().read_line(&mut _s);
}
