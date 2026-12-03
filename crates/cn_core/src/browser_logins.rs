//! Signing the agent's browser in with saved logins, without the model ever
//! seeing a secret.
//!
//! A host keeps the logins ([`Logins`]): which accounts a run may use, their
//! secrets, and the sessions saved after signing in. The model names an
//! account (`Browser` action `login`, or `type` with `secret`); the engine
//! fetches the values from the host and puts them in the page itself, through
//! actions the model's arguments can't reach. The model never types into a
//! password field ([`crate::browser_cdp`] refuses that) and no result, event or
//! log line carries a secret.
//!
//! After a sign-in, the session (cookies, and the site's local storage) is
//! handed back to the host, which keeps it for later runs; the next `login`
//! restores it first and only signs in again when it no longer works.

use chromiumoxide::cdp::browser_protocol::network::{CookieParam, SetCookiesParams};
use chromiumoxide::cdp::browser_protocol::storage::GetCookiesParams;
use chromiumoxide::Page;

/// What signing in to an account needs. `Debug` never shows the secrets.
#[derive(Clone)]
pub struct Credentials {
    /// The page to sign in on.
    pub login_url: String,
    pub username: String,
    pub password: String,
    /// A TOTP secret (base32), for sites that ask for a one-time code.
    pub otp_secret: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("login_url", &self.login_url)
            .field("username", &self.username)
            .field("password", &"[hidden]")
            .field("otp_secret", &self.otp_secret.as_ref().map(|_| "[hidden]"))
            .finish()
    }
}

/// A signed-in session: the site's cookies and its local storage.
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct SavedSession {
    /// The site's origin (`https://shop.test`).
    pub origin: String,
    /// DevTools cookies, as `Network.getAllCookies` gives them.
    pub cookies: serde_json::Value,
    /// `[[key, value], …]` from the origin's `localStorage`.
    pub storage: serde_json::Value,
}

impl std::fmt::Debug for SavedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = |v: &serde_json::Value| v.as_array().map_or(0, Vec::len);
        write!(f, "SavedSession({}, {} cookies, {} stored items)", self.origin, n(&self.cookies), n(&self.storage))
    }
}

/// An account a run may sign in with, as the model may know it: no secrets.
#[derive(Clone, Debug, serde::Serialize)]
pub struct AccountInfo {
    pub name: String,
    pub site: String,
    pub username: String,
    pub has_session: bool,
}

/// The host's saved logins, as one run sees them.
pub trait Logins: Send + Sync {
    /// The accounts this run may use.
    fn accounts(&self) -> Vec<AccountInfo>;
    /// An account's values, or why this run can't use it.
    fn credentials(&self, account: &str) -> Result<Credentials, String>;
    /// The account's saved session, if any.
    fn session(&self, account: &str) -> Option<SavedSession>;
    /// Keep the account's session after signing in.
    fn save_session(&self, account: &str, session: SavedSession);
    /// Whether the last check found the account signed in (`how`: restored, signed_in, failed).
    fn checked(&self, account: &str, signed_in: bool, how: &str);
}

/// Sessions a host keeps for a run's project: per site, put back when the
/// run's browser starts and kept as it works. The host decides where they
/// live (never inside the run's sandbox) and which sites are in scope.
pub trait SessionStore: Send + Sync {
    /// The project's saved sessions, one per site.
    fn load(&self) -> Vec<SavedSession>;
    /// Keep one site's latest session.
    fn save(&self, session: SavedSession);
    /// Whether the run's scope covers `url`: only those sessions are kept or put back.
    fn allows(&self, url: &str) -> bool;
}

// ── one-time codes ───────────────────────────────────────────────────────────

fn base32_decode(text: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits = 0u64;
    let mut n = 0u32;
    let mut out = Vec::new();
    for c in text.bytes().filter(|c| !matches!(c, b' ' | b'-' | b'=')) {
        let v = ALPHABET.iter().position(|a| *a == c.to_ascii_uppercase())? as u64;
        bits = (bits << 5) | v;
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// The 6-digit TOTP code (RFC 6238: SHA-1, 30 seconds) for `secret` at `unix` seconds.
pub fn totp(secret: &str, unix: u64) -> Option<String> {
    let key = base32_decode(secret)?;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key);
    let tag = ring::hmac::sign(&key, &(unix / 30).to_be_bytes());
    let mac = tag.as_ref();
    let off = (mac[mac.len() - 1] & 0x0f) as usize;
    let code = (u32::from_be_bytes([mac[off], mac[off + 1], mac[off + 2], mac[off + 3]]) & 0x7fff_ffff) % 1_000_000;
    Some(format!("{code:06}"))
}

// ── in the page ──────────────────────────────────────────────────────────────

/// Finds the sign-in form's fields, fills what it was given and submits.
/// Returns `{password, username, otp, submitted}`: which fields it found.
const FILL_JS: &str = r#"(async (a) => {
  const visible = (el) => !!el && el.offsetParent !== null && !el.disabled && el.type !== 'hidden';
  // Every input: the page's, inside open shadow roots, and in same-origin frames.
  const deep = (root, out = [], depth = 0) => {
    if (!root || depth > 6) return out;
    for (const el of root.querySelectorAll('*')) {
      if (el.tagName === 'INPUT') out.push(el);
      if (el.shadowRoot) deep(el.shadowRoot, out, depth + 1);
      if (el.tagName === 'IFRAME') { try { deep(el.contentDocument, out, depth + 1); } catch (e) {} }
    }
    return out;
  };
  const inputs = deep(document).filter(visible);
  const set = (el, v) => {
    el.focus();
    const d = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value');
    if (d && d.set) d.set.call(el, v); else el.value = v;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  const pw = inputs.find((el) => el.type === 'password');
  const named = (el, re) => re.test([el.name, el.id, el.autocomplete, el.placeholder, el.getAttribute('aria-label')].join(' '));
  const otp = inputs.find((el) => el.autocomplete === 'one-time-code' || named(el, /\b(otp|totp|2fa|mfa|one.?time|verification.?code|auth.?code)\b/i));
  const home = pw || otp;
  const scope = home?.form || (home ? home.getRootNode() : null);
  const fields = scope && scope.querySelectorAll ? [...scope.querySelectorAll('input')].filter(visible) : inputs;
  const user = fields.find((el) => el.autocomplete === 'username' || el.autocomplete === 'email')
    || fields.find((el) => ['email', 'text', 'tel'].includes(el.type) && named(el, /user|email|login|account|name|phone/i))
    || (pw ? fields.filter((el) => ['email', 'text', 'tel'].includes(el.type)).find((el) => el.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING) : null);
  const found = { password: false, username: false, otp: false, submitted: false };
  if (otp && a.otp) { set(otp, a.otp); found.otp = true; }
  if (user && a.username && user !== otp) { set(user, a.username); found.username = true; }
  if (pw && a.password) { set(pw, a.password); found.password = true; }
  if (!found.password && !found.username && !found.otp) return found;
  const field = pw || user || otp;
  const form = field.form;
  const where = form || field.getRootNode() || document;
  const button = where.querySelector('button[type=submit], input[type=submit]')
    || [...where.querySelectorAll('button, [role=button]')].find((b) => /log ?in|sign ?in|continue|next|submit|verify/i.test(b.textContent || b.value || ''));
  // Submit after this script has returned: the page leaving while the script
  // is still being waited on loses its answer.
  if (button) { setTimeout(() => button.click(), 30); found.submitted = true; }
  else if (form) { setTimeout(() => (form.requestSubmit ? form.requestSubmit() : form.submit()), 30); found.submitted = true; }
  return found;
})"#;

/// Whether the page still asks to sign in: a visible password or code field,
/// in the page, an open shadow root or a same-origin frame.
const STILL_ASKS_JS: &str = r#"(() => {
  const visible = (el) => el.offsetParent !== null && el.type !== 'hidden';
  const deep = (root, depth = 0) => {
    if (!root || depth > 6) return false;
    for (const el of root.querySelectorAll('*')) {
      if (el.tagName === 'INPUT' && visible(el) && (el.type === 'password' || el.autocomplete === 'one-time-code')) return true;
      if (el.shadowRoot && deep(el.shadowRoot, depth + 1)) return true;
      if (el.tagName === 'IFRAME') { try { if (deep(el.contentDocument, depth + 1)) return true; } catch (e) {} }
    }
    return false;
  };
  return deep(document);
})()"#;

/// Whether a sign-in form is on the page yet: a visible password, code, or
/// username-looking field (pages that draw their form with JavaScript).
const FORM_READY_JS: &str = r#"(() => {
  const visible = (el) => el.offsetParent !== null && !el.disabled && el.type !== 'hidden';
  const looks = (el) => el.type === 'password' || el.autocomplete === 'one-time-code' || el.autocomplete === 'username'
    || el.type === 'email' || /user|email|login|account/i.test([el.name, el.id, el.placeholder].join(' '));
  const deep = (root, depth = 0) => {
    if (!root || depth > 6) return false;
    for (const el of root.querySelectorAll('*')) {
      if (el.tagName === 'INPUT' && visible(el) && looks(el)) return true;
      if (el.shadowRoot && deep(el.shadowRoot, depth + 1)) return true;
      if (el.tagName === 'IFRAME') { try { if (deep(el.contentDocument, depth + 1)) return true; } catch (e) {} }
    }
    return false;
  };
  return deep(document);
})()"#;

/// How long a sign-in waits for its form to be drawn.
const FORM_WAIT_MS: u64 = 10_000;

/// [`eval_once`], tried again when a redirect replaced the page while it ran
/// ("Cannot find context", "context was destroyed").
async fn eval_json(page: &Page, js: String) -> Result<serde_json::Value, String> {
    let mut last = String::new();
    for attempt in 0..3 {
        match eval_once(page, js.clone()).await {
            Ok(v) => return Ok(v),
            Err(e) if e.contains("Cannot find context") || e.contains("context was destroyed") || e.contains("Execution context") => {
                last = e;
                tokio::time::sleep(std::time::Duration::from_millis(400 * (attempt + 1))).await;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

async fn eval_once(page: &Page, js: String) -> Result<serde_json::Value, String> {
    use chromiumoxide::cdp::js_protocol::runtime::EvaluateParams;
    let params = EvaluateParams::builder()
        .expression(js)
        .await_promise(true)
        .return_by_value(true)
        .build()
        .map_err(|e| e.to_string())?;
    page.evaluate_expression(params).await.map_err(|e| e.to_string())?.into_value().map_err(|e| e.to_string())
}

/// Fill and submit the page's sign-in form; a username-only first step
/// ("Next") is followed by the password step. Which fields it filled.
pub(crate) async fn fill_login(page: &Page, c: &Credentials, settle: impl Fn() -> futures::future::BoxFuture<'static, ()>) -> Result<serde_json::Value, String> {
    let otp = c.otp_secret.as_deref().and_then(|s| totp(s, std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)));
    let args = serde_json::json!({ "username": c.username, "password": c.password, "otp": otp });
    // Pages that draw their form with JavaScript: wait for it, up to 10 s.
    let started = std::time::Instant::now();
    while started.elapsed() < std::time::Duration::from_millis(FORM_WAIT_MS) {
        if eval_json(page, FORM_READY_JS.to_string()).await.ok().and_then(|v| v.as_bool()).unwrap_or(false) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    }
    let mut found = eval_json(page, format!("{FILL_JS}({args})")).await?;
    let filled = |f: &serde_json::Value, k: &str| f.get(k).and_then(|v| v.as_bool()) == Some(true);
    if !filled(&found, "password") && !filled(&found, "username") && !filled(&found, "otp") {
        let at = page.url().await.ok().flatten().unwrap_or_default();
        return Err(format!(
            "no sign-in form appeared within {} s at {at}: check the account's sign-in page address, or the page needs a step first (a cookie banner, a \"Sign in\" button)",
            FORM_WAIT_MS / 1000
        ));
    }
    settle().await;
    // A two-step form: the username went first; now the password (or the code).
    for _ in 0..2 {
        if !eval_json(page, STILL_ASKS_JS.to_string()).await?.as_bool().unwrap_or(false) {
            break;
        }
        let next = eval_json(page, format!("{FILL_JS}({})", serde_json::json!({ "password": c.password, "otp": otp }))).await?;
        if !filled(&next, "password") && !filled(&next, "otp") {
            break;
        }
        for k in ["password", "otp"] {
            if filled(&next, k) {
                found[k] = true.into();
            }
        }
        settle().await;
    }
    Ok(found)
}

/// Whether a sign-in form shows up within `ms` (a page may draw it late).
pub(crate) async fn form_appears(page: &Page, ms: u64) -> bool {
    let started = std::time::Instant::now();
    loop {
        if eval_json(page, FORM_READY_JS.to_string()).await.ok().and_then(|v| v.as_bool()).unwrap_or(false) {
            return true;
        }
        if started.elapsed() >= std::time::Duration::from_millis(ms) {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

/// Whether the page asks for a password or a code again within `ms` after a
/// submit (a refused login that redraws its form).
pub(crate) async fn asks_within(page: &Page, ms: u64) -> bool {
    let started = std::time::Instant::now();
    loop {
        if still_asks(page).await {
            return true;
        }
        if started.elapsed() >= std::time::Duration::from_millis(ms) {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

/// Whether the page still asks for a password or a code.
pub(crate) async fn still_asks(page: &Page) -> bool {
    eval_json(page, STILL_ASKS_JS.to_string()).await.ok().and_then(|v| v.as_bool()).unwrap_or(true)
}

/// Put `value` in the field `selector` matches: a saved login's secret, which
/// the model asked for by name.
pub(crate) async fn fill_field(page: &Page, selector: &str, value: &str) -> Result<(), String> {
    let js = format!(
        "(() => {{ const el = document.querySelector({sel}); if (!el) return 'NO_MATCH'; el.focus(); \
         const d = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value'); \
         if (d && d.set) d.set.call(el, {v}); else el.value = {v}; \
         el.dispatchEvent(new Event('input', {{bubbles:true}})); el.dispatchEvent(new Event('change', {{bubbles:true}})); return 'ok'; }})()",
        sel = serde_json::Value::from(selector),
        v = serde_json::Value::from(value)
    );
    match eval_json(page, js).await?.as_str() {
        Some("ok") => Ok(()),
        Some("NO_MATCH") => Err(format!("no element matched {selector:?}")),
        _ => Err(format!("couldn't fill {selector:?}")),
    }
}

/// The host part of an origin, and the site it belongs to (`a.shop.test` → `shop.test`).
fn site_of(origin: &str) -> String {
    let host = url::Url::parse(origin).ok().and_then(|u| u.host_str().map(str::to_lowercase)).unwrap_or_default();
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 2 && host.parse::<std::net::IpAddr>().is_err() {
        parts[parts.len() - 2..].join(".")
    } else {
        host
    }
}

/// The session `page` holds for `origin`'s site: its cookies, and the origin's local storage.
pub(crate) async fn session_of(page: &Page, origin: &str) -> Result<SavedSession, String> {
    let site = site_of(origin);
    // Every cookie the browser holds (Storage.getCookies), then this site's.
    let all = page.execute(GetCookiesParams::default()).await.map_err(|e| e.to_string())?;
    let cookies: Vec<serde_json::Value> = all
        .result
        .cookies
        .iter()
        .filter(|c| {
            let d = c.domain.trim_start_matches('.').to_lowercase();
            d == site || d.ends_with(&format!(".{site}"))
        })
        .filter_map(|c| serde_json::to_value(c).ok())
        .collect();
    let storage = eval_json(page, "(() => { try { return Object.entries(localStorage); } catch { return []; } })()".into())
        .await
        .unwrap_or_default();
    Ok(SavedSession { origin: origin.to_string(), cookies: serde_json::Value::Array(cookies), storage })
}

/// Put a saved session back: its cookies, then (on its origin) its local storage.
pub(crate) async fn restore_session(page: &Page, s: &SavedSession) -> Result<(), String> {
    let cookies: Vec<CookieParam> = s
        .cookies
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let mut c = c.clone();
            let obj = c.as_object_mut()?;
            // A session cookie (-1) has no expiry to set; the rest is what DevTools wants back.
            if obj.get("expires").and_then(|v| v.as_f64()).is_some_and(|e| e < 0.0) {
                obj.remove("expires");
            }
            for k in ["size", "session", "partitionKey", "partitionKeyOpaque", "sourcePort"] {
                obj.remove(k);
            }
            serde_json::from_value::<CookieParam>(c).ok()
        })
        .collect();
    if !cookies.is_empty() {
        page.execute(SetCookiesParams::new(cookies)).await.map_err(|e| e.to_string())?;
    }
    if s.storage.as_array().is_some_and(|a| !a.is_empty()) && page.url().await.ok().flatten().is_some_and(|u| u.starts_with(&s.origin)) {
        let js = format!(
            "(() => {{ try {{ for (const [k, v] of {items}) localStorage.setItem(k, v); return true; }} catch {{ return false; }} }})()",
            items = s.storage
        );
        let _ = eval_json(page, js).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_matches_the_rfc_vectors() {
        // RFC 6238 appendix B, SHA-1: secret "12345678901234567890" (base32 below).
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(totp(secret, 59).as_deref(), Some("287082"));
        assert_eq!(totp(secret, 1_111_111_109).as_deref(), Some("081804"));
        assert_eq!(totp(secret, 1_234_567_890).as_deref(), Some("005924"));
        assert_eq!(totp(secret, 2_000_000_000).as_deref(), Some("279037"));
        assert_eq!(totp("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq", 59).as_deref(), Some("287082"), "spaces and case are ignored");
        assert!(totp("not base32!", 59).is_none());
    }

    #[test]
    fn secrets_never_show_in_debug_output() {
        let c = Credentials {
            login_url: "https://shop.test/login".into(),
            username: "admin@shop.test".into(),
            password: "hunter22".into(),
            otp_secret: Some("JBSWY3DPEHPK3PXP".into()),
        };
        let shown = format!("{c:?}");
        assert!(shown.contains("admin@shop.test") && !shown.contains("hunter22") && !shown.contains("JBSWY3DP"), "{shown}");
        let s = SavedSession {
            origin: "https://shop.test".into(),
            cookies: serde_json::json!([{ "name": "sid", "value": "s3cr3t" }]),
            storage: serde_json::json!([["token", "t0k3n"]]),
        };
        let shown = format!("{s:?}");
        assert!(!shown.contains("s3cr3t") && !shown.contains("t0k3n") && shown.contains("1 cookies"), "{shown}");
    }

    #[test]
    fn a_site_includes_its_subdomains() {
        assert_eq!(site_of("https://app.shop.test"), "shop.test");
        assert_eq!(site_of("https://shop.test:8443/x"), "shop.test");
        assert_eq!(site_of("http://127.0.0.1:8099"), "127.0.0.1");
    }
}
