//! The agent's `Browser`, running inside the run's sandbox container.
//!
//! [`crate::browser_cdp`] launches Edge/Chrome on THIS machine, which is right
//! for the desktop and wrong for a server: pages would render outside the
//! sandbox, the server needs a browser installed, and one process-wide browser
//! would be shared by every user. Here each run gets its own headless Chromium,
//! started inside the run's container on the first `Browser` call:
//!
//! 1. `chromium --remote-debugging-port=0` in the container; Chromium picks a
//!    free port and writes it to `DevToolsActivePort` (several runs can share
//!    the local user sandbox, so no fixed port).
//! 2. A relay on this machine's loopback only: each connection to it becomes a
//!    `docker exec -i <container> socat STDIO TCP:127.0.0.1:<port>`. No port is
//!    published, so it works with a container that is already running, and the
//!    debugging port (full control of the browser) never leaves loopback.
//! 3. [`CdpBrowser::attach`] drives it with the same actions as the desktop
//!    browser, behind [`crate::browser_policy`] like every agent browser.
//!
//! The browser closes after [`IDLE`] without an action, or when the run ends
//! (the handler is dropped), and starts again on the next call.
//!
//! When the small browser image is there it runs in a container of its own
//! beside the sandbox ([`super::browser_box`]), not in the sandbox itself.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use super::docker::ContainerShell;
use crate::browser_cdp::{agent_act, BrowserWatcher, CdpBrowser};
use crate::browser_logins::{Logins, SavedSession, SessionStore};
use crate::engine::{BrowserHandler, BrowserOutcome};

/// How long a browser may sit without an action before it is closed.
pub const IDLE: Duration = Duration::from_secs(600);
/// The live view stops this long after the last look at it.
const UNWATCHED: Duration = Duration::from_secs(15);
/// A live view that didn't start isn't asked for again sooner than this.
const RETRY_CAST: Duration = Duration::from_secs(5);
/// How long Chromium gets to start and announce its port.
const START_LIMIT: Duration = Duration::from_secs(45);
/// Exit codes the start script uses for missing programs.
const NO_CHROMIUM: i32 = 127;
const NO_SOCAT: i32 = 126;

/// The host hands the run's browser to the person so they sign in themselves
/// (SSO, two-factor, a CAPTCHA): `site` is where. Blocks until they say they
/// are done (`true`), or decline or don't answer in time (`false`). While it
/// waits, the person's clicks and keys reach the page ([`BrowserView::input`]);
/// the agent waits too, and never sees what they type.
pub type HandOff = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Keys a person may press in the page while they have it.
const KEYS: &[&str] = &["Enter", "Tab", "Backspace", "Delete", "Escape", "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "Home", "End", "PageUp", "PageDown", " "];

/// A [`BrowserHandler`] whose browser lives in `container`. Must be made inside
/// a tokio runtime (the relay and the idle check run on it); `None` otherwise.
pub fn sandbox_browser_handler(container: Arc<dyn ContainerShell>) -> Option<BrowserHandler> {
    sandbox_browser(container).map(|(handler, _)| handler)
}

/// [`sandbox_browser_handler`], plus a [`BrowserView`] for the host to show
/// people what that browser shows. The view holds the browser weakly: the
/// browser still closes when idle and when the handler is dropped.
pub fn sandbox_browser(container: Arc<dyn ContainerShell>) -> Option<(BrowserHandler, BrowserView)> {
    sandbox_browser_with_logins(container, None)
}

/// [`sandbox_browser`] that can sign in with the host's saved logins
/// ([`crate::browser_logins`]): `login` with an `account`, and `type` with a
/// `secret`. Without `logins` those actions are refused.
pub fn sandbox_browser_with_logins(
    container: Arc<dyn ContainerShell>,
    logins: Option<Arc<dyn Logins>>,
) -> Option<(BrowserHandler, BrowserView)> {
    sandbox_browser_for_run(container, logins, None, None, Vec::new())
}

/// [`sandbox_browser_with_logins`] that also keeps the project's browser
/// sessions in `sessions`: put back (cookies) when the browser starts, a
/// site's local storage when the browser first reaches it, and each in-scope
/// site's latest session kept as the run works.
pub fn sandbox_browser_for_run(
    container: Arc<dyn ContainerShell>,
    logins: Option<Arc<dyn Logins>>,
    sessions: Option<Arc<dyn SessionStore>>,
    handoff: Option<HandOff>,
    // Private addresses the person named to test (`browser_policy::target_keys`).
    targets: Vec<String>,
) -> Option<(BrowserHandler, BrowserView)> {
    let rt = tokio::runtime::Handle::try_current().ok()?;
    // A recorded container: the browser shares the run's request log, and runs
    // without the proxy (it records itself over DevTools).
    let net = container.traffic().unwrap_or_else(crate::browser_net::NetLog::new);
    let container = container.unrecorded().unwrap_or(container);
    let state = Arc::new(State {
        container,
        rt: rt.clone(),
        session: Mutex::new(None),
        view: Mutex::new(ViewState::default()),
        net: net.clone(),
        sessions,
        kept: Mutex::new(Kept::default()),
        handoff,
        targets,
        person: AtomicBool::new(false),
    });
    rt.spawn(close_when_idle(Arc::downgrade(&state)));
    rt.spawn(stop_unwatched_casts(Arc::downgrade(&state)));
    let view = BrowserView { state: Arc::downgrade(&state), net };
    let handler: BrowserHandler = Arc::new(move |args: serde_json::Value| {
        let action = args.get("action").and_then(|v| v.as_str()).unwrap_or_default().to_lowercase();
        if matches!(action.as_str(), "ask_sign_in" | "hand_over" | "user_sign_in" | "let_user_sign_in") {
            return state.hand_over(&args);
        }
        let wants_login = matches!(action.as_str(), "login" | "sign_in" | "signin" | "log_in");
        let wants_secret = matches!(action.as_str(), "type" | "fill") && args.get("secret").is_some();
        if wants_login || wants_secret {
            return match &logins {
                None => BrowserOutcome {
                    ok: false,
                    error: Some("no saved logins are available in this run".into()),
                    ..Default::default()
                },
                Some(l) if wants_login => state.login(l.as_ref(), &args),
                Some(l) => state.fill_secret(l.as_ref(), &args),
            };
        }
        agent_act(args, &|a| state.act(a), &|url: &str| crate::browser_policy::check_in_sandbox(url, &state.targets))
    });
    Some((handler, view))
}

struct State {
    targets: Vec<String>,
    container: Arc<dyn ContainerShell>,
    rt: tokio::runtime::Handle,
    session: Mutex<Option<Session>>,
    /// What a viewer needs, kept apart from `session`: an agent action holds
    /// that lock for as long as the action takes.
    view: Mutex<ViewState>,
    /// The run's traffic: one log across the browser's idle restarts.
    net: Arc<crate::browser_net::NetLog>,
    /// Where the project's browser sessions are kept, when the host keeps them.
    sessions: Option<Arc<dyn SessionStore>>,
    kept: Mutex<Kept>,
    /// How the host hands the browser to the person, when it can.
    handoff: Option<HandOff>,
    /// The person has the browser now (a hand-off is waiting on them).
    person: AtomicBool,
}

/// What this browser did with the project's sessions.
#[derive(Default)]
struct Kept {
    /// Sessions loaded when the browser started, by origin.
    saved: std::collections::HashMap<String, SavedSession>,
    /// Origins whose local storage has been put back in this browser.
    storage_back: std::collections::HashSet<String>,
    /// When each origin's session was last kept.
    kept_at: std::collections::HashMap<String, Instant>,
}

/// How often one site's session is kept while the run works on it.
const KEEP_EVERY: Duration = Duration::from_secs(10);

fn origin_of(url: &str) -> Option<String> {
    let u = url::Url::parse(url).ok()?;
    matches!(u.scheme(), "http" | "https").then(|| u.origin().ascii_serialization())
}

#[derive(Default)]
struct ViewState {
    watcher: Option<BrowserWatcher>,
    /// The address of the page after the agent's last action.
    url: Option<String>,
    /// When someone last looked.
    watched: Option<Instant>,
    /// When the live view was last asked to start.
    requested: Option<Instant>,
}

/// What a viewer sees: whether the browser is open, where it is, and the
/// newest live frame (sequence, base64 JPEG) newer than the one asked about.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct ViewFrame {
    pub open: bool,
    pub url: Option<String>,
    pub frame: Option<(u64, String)>,
}

/// A host's read-only window on one run's sandbox browser.
#[derive(Clone)]
pub struct BrowserView {
    state: Weak<State>,
    /// The run's traffic, held strongly: it stays readable after the browser
    /// closes, until the host lets go of the view.
    net: Arc<crate::browser_net::NetLog>,
}

impl BrowserView {
    /// What the run's browser sent and got back (see [`crate::browser_net::NetLog`]).
    pub fn traffic(&self) -> &Arc<crate::browser_net::NetLog> {
        &self.net
    }

    /// The newest frame newer than `since`. Looking turns the live view on (it
    /// starts a moment later, behind any action in progress) and keeps it on;
    /// it stops [`UNWATCHED`] after the last look. Never blocks on the browser.
    pub fn frame(&self, since: u64) -> ViewFrame {
        let Some(state) = self.state.upgrade() else { return ViewFrame::default() };
        let mut view = state.view.lock().unwrap_or_else(|p| p.into_inner());
        view.watched = Some(Instant::now());
        let url = view.url.clone();
        let Some(watcher) = view.watcher.clone().filter(BrowserWatcher::is_open) else {
            return ViewFrame { open: false, url, frame: None };
        };
        let cast = watcher.screencast().clone();
        if !cast.is_on() && view.requested.is_none_or(|t| t.elapsed() > RETRY_CAST) {
            view.requested = Some(Instant::now());
            state.rt.spawn_blocking(move || {
                if !watcher.set_casting(true) {
                    log::debug!("[browser] the live view didn't start");
                }
            });
        }
        ViewFrame { open: true, url, frame: cast.latest_frame(since) }
    }

    /// Whether the person has the browser now: the agent asked them to sign
    /// in and waits. Only then does [`BrowserView::input`] work.
    pub fn interactive(&self) -> bool {
        self.state.upgrade().is_some_and(|s| s.person.load(Ordering::SeqCst))
    }

    /// One click, text, key or scroll from the person, while they have the
    /// browser. Blocking: call from a blocking task. `input` is
    /// `{"kind": "click", "fx": 0..1, "fy": 0..1}`, `{"kind": "text", "text": …}`,
    /// `{"kind": "key", "key": "Enter"}`, `{"kind": "scroll", "dy": …}` or
    /// `{"kind": "back"}`. Typed text is kept out of everything read from the
    /// run's traffic ([`crate::browser_net::NetLog::add_secret`]) and is never
    /// logged. Returns the page's address after it.
    pub fn input(&self, input: &serde_json::Value) -> Result<Option<String>, String> {
        let state = self.state.upgrade().ok_or("the run's browser has closed")?;
        if !state.person.load(Ordering::SeqCst) {
            return Err("the browser isn't waiting for you: the agent asks when it needs you to sign in".into());
        }
        let num = |k: &str| input.get(k).and_then(|v| v.as_f64());
        let action = match input.get("kind").and_then(|v| v.as_str()).unwrap_or_default() {
            "click" => {
                let (Some(fx), Some(fy)) = (num("fx"), num("fy")) else { return Err("a click needs fx and fy".into()) };
                if !(0.0..=1.0).contains(&fx) || !(0.0..=1.0).contains(&fy) {
                    return Err("fx and fy are between 0 and 1".into());
                }
                serde_json::json!({ "action": "click_at", "fx": fx, "fy": fy })
            }
            "text" => {
                let text = input.get("text").and_then(|v| v.as_str()).unwrap_or_default();
                if text.is_empty() || text.chars().count() > 500 {
                    return Err("type 1 to 500 characters at a time".into());
                }
                self.net.add_secret(text);
                serde_json::json!({ "action": "real_text", "text": text })
            }
            "key" => {
                let key = input.get("key").and_then(|v| v.as_str()).unwrap_or_default();
                if !KEYS.contains(&key) {
                    return Err(format!("the key {key:?} can't be sent; use one of {}", KEYS.join(", ")));
                }
                serde_json::json!({ "action": "real_key", "key": key, "shift": input.get("shift").and_then(|v| v.as_bool()).unwrap_or(false) })
            }
            "scroll" => serde_json::json!({ "action": "scroll_by", "dx": num("dx").unwrap_or(0.0).clamp(-3000.0, 3000.0), "dy": num("dy").unwrap_or(0.0).clamp(-3000.0, 3000.0) }),
            "back" => serde_json::json!({ "action": "back" }),
            other => return Err(format!("unknown input {other:?}")),
        };
        let out = state.act(action);
        if out.ok { Ok(out.url) } else { Err(out.error.unwrap_or_else(|| "that didn't work".into())) }
    }

    /// The person watching opens `url` in the run's browser (a link they
    /// clicked). Blocking: call from a blocking task. The host checks the run's
    /// scope first, as for the agent's own browsing; here the sandbox policy is
    /// applied (`check_in_sandbox`), and only while the run's browser is up.
    /// Returns the address the page ended on.
    pub fn open(&self, url: &str) -> Result<String, String> {
        let state = self.state.upgrade().ok_or("the run's browser has closed")?;
        crate::browser_policy::check_in_sandbox(url, &state.targets)?;
        let out = state.act(serde_json::json!({ "action": "navigate", "url": url }));
        if out.ok {
            Ok(out.url.unwrap_or_else(|| url.to_string()))
        } else {
            Err(out.error.unwrap_or_else(|| "the page didn't open".into()))
        }
    }
}

/// One running browser in the container, and how to reach it.
struct Session {
    /// The browser's own container, when it has one (removed with the session).
    _boxed: Option<Arc<super::browser_box::BrowserBox>>,
    browser: Option<CdpBrowser>,
    relay: tokio::task::JoinHandle<()>,
    container: Arc<dyn ContainerShell>,
    rt: tokio::runtime::Handle,
    /// The browser's folder inside the container (profile, log, pid).
    dir: String,
    last: Instant,
}

impl State {
    /// One action. Called by the engine from a blocking task.
    fn act(&self, args: serde_json::Value) -> BrowserOutcome {
        self.with_browser(|b| b.act(args))
    }

    /// Sign in as `account`: its saved session if that still works, else the
    /// sign-in form, filled by the engine. The result names the account and
    /// the user name, never a secret.
    fn login(&self, logins: &dyn Logins, args: &serde_json::Value) -> BrowserOutcome {
        let fail = |e: String| BrowserOutcome { ok: false, error: Some(e), ..Default::default() };
        let name = args.get("account").and_then(|v| v.as_str()).unwrap_or_default().trim().to_string();
        if name.is_empty() {
            let names: Vec<String> = logins.accounts().into_iter().map(|a| format!("{} ({})", a.name, a.site)).collect();
            return fail(if names.is_empty() {
                "give `account`; no saved logins can be used in this run".into()
            } else {
                format!("give `account`: one of {}", names.join(", "))
            });
        }
        let creds = match logins.credentials(&name) {
            Ok(c) => c,
            Err(e) => return fail(e),
        };
        if let Err(why) = crate::browser_policy::check_in_sandbox(&creds.login_url, &self.targets) {
            return fail(why);
        }
        let Some(origin) = url::Url::parse(&creds.login_url).ok().map(|u| u.origin().ascii_serialization()) else {
            return fail(format!("the account's sign-in page isn't a web address: {}", creds.login_url));
        };
        let host = url::Url::parse(&creds.login_url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
        let saved = logins.session(&name);
        self.with_browser(|b| {
            // A saved session first: if the sign-in page no longer asks, it still works.
            if let Some(s) = saved {
                if b.restore(s).ok {
                    let at = b.act(serde_json::json!({ "action": "navigate", "url": creds.login_url }));
                    if at.ok && !b.still_asks() {
                        logins.checked(&name, true, "restored");
                        return BrowserOutcome {
                            ok: true,
                            url: at.url,
                            text: Some(format!(
                                "Signed in to {host} as {} (account {name}) with its saved session.",
                                creds.username
                            )),
                            ..Default::default()
                        };
                    }
                }
            }
            let out = b.sign_in(creds.clone());
            if !out.ok {
                logins.checked(&name, false, "failed");
                return BrowserOutcome {
                    ok: false,
                    url: out.url,
                    error: Some(format!(
                        "couldn't sign in to {host} as {} (account {name}): {}",
                        creds.username,
                        out.error.unwrap_or_else(|| "it didn't work".into())
                    )),
                    ..Default::default()
                };
            }
            if let Some(session) = b.session(&origin) {
                logins.save_session(&name, session);
            }
            logins.checked(&name, true, "signed_in");
            BrowserOutcome {
                ok: true,
                url: out.url,
                text: Some(format!(
                    "Signed in to {host} as {} (account {name}); the session is kept for later runs.",
                    creds.username
                )),
                ..Default::default()
            }
        })
    }

    /// Hand the browser to the person to sign in at `url`, wait until they
    /// are done, and keep the session. The result says only whether they
    /// signed in: nothing they typed.
    fn hand_over(&self, args: &serde_json::Value) -> BrowserOutcome {
        let fail = |e: String| BrowserOutcome { ok: false, error: Some(e), ..Default::default() };
        let Some(handoff) = self.handoff.clone() else {
            return fail("nobody can take over the browser in this run; use a saved login (action \"login\") instead".into());
        };
        let url = args.get("url").and_then(|v| v.as_str()).unwrap_or_default().trim().to_string();
        if url.is_empty() {
            return fail("ask_sign_in needs `url`: the site's sign-in page".into());
        }
        if let Err(why) = crate::browser_policy::check_in_sandbox(&url, &self.targets) {
            return fail(why);
        }
        let at = self.act(serde_json::json!({ "action": "navigate", "url": url }));
        if !at.ok {
            return at;
        }
        let site = at.url.as_deref().or(Some(url.as_str())).and_then(|u| url::Url::parse(u).ok()).and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
        self.person.store(true, Ordering::SeqCst);
        let done = handoff(&site);
        self.person.store(false, Ordering::SeqCst);
        if !done {
            return fail(format!(
                "The person didn't sign in to {site} (they said no, or nobody answered in time). Carry on without signing in, or use a saved login."
            ));
        }
        // Where the person left the page; its session is kept now, whatever the timer says.
        self.kept.lock().unwrap_or_else(|p| p.into_inner()).kept_at.clear();
        let here = self.act(serde_json::json!({ "action": "selected_text" }));
        let kept = if self.sessions.is_some() { "; the session is kept for this project's later sessions" } else { "" };
        BrowserOutcome {
            ok: true,
            url: here.url,
            text: Some(format!("The person signed in to {site} in the browser. Carry on from this page{kept}.")),
            ..Default::default()
        }
    }

    /// `type` with `secret` ("account:field", field username, password or
    /// otp): the engine puts the saved value in the field.
    fn fill_secret(&self, logins: &dyn Logins, args: &serde_json::Value) -> BrowserOutcome {
        let fail = |e: String| BrowserOutcome { ok: false, error: Some(e), ..Default::default() };
        let selector = args.get("selector").and_then(|v| v.as_str()).unwrap_or_default().to_string();
        if selector.trim().is_empty() {
            return fail("type needs a `selector`".into());
        }
        let secret = args.get("secret").and_then(|v| v.as_str()).unwrap_or_default();
        let Some((name, field)) = secret.split_once(':') else {
            return fail("`secret` is \"account:field\", with field username, password or otp".into());
        };
        let creds = match logins.credentials(name.trim()) {
            Ok(c) => c,
            Err(e) => return fail(e),
        };
        let value = match field.trim() {
            "username" | "user" | "email" => creds.username.clone(),
            "password" => creds.password.clone(),
            "otp" | "code" => match creds.otp_secret.as_deref().and_then(|s| {
                crate::browser_logins::totp(s, std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))
            }) {
                Some(code) => code,
                None => return fail(format!("account {name} has no one-time code set up")),
            },
            other => return fail(format!("`secret` field {other:?}: use username, password or otp")),
        };
        self.with_browser(|b| b.fill_secret(selector, value))
    }

    /// Run `f` on the run's browser, starting it if needed.
    fn with_browser(&self, f: impl FnOnce(&CdpBrowser) -> BrowserOutcome) -> BrowserOutcome {
        let mut slot = self.session.lock().unwrap_or_else(|p| p.into_inner());
        if slot.as_ref().is_some_and(|s| s.last.elapsed() > IDLE) {
            *slot = None;
        }
        if slot.is_none() {
            match self.rt.block_on(open(self.container.clone(), self.rt.clone(), self.net.clone())) {
                Ok(s) => {
                    {
                        let mut view = self.view.lock().unwrap_or_else(|p| p.into_inner());
                        view.watcher = s.browser.as_ref().map(CdpBrowser::watcher);
                        view.requested = None;
                    }
                    if let Some(b) = s.browser.as_ref() {
                        self.put_back(b);
                    }
                    *slot = Some(s);
                }
                Err(e) => return BrowserOutcome { ok: false, error: Some(e), ..Default::default() },
            }
        }
        let session = slot.as_mut().expect("opened above");
        session.last = Instant::now();
        let out = match session.browser.as_ref() {
            Some(b) => f(b),
            None => BrowserOutcome { ok: false, error: Some("the browser closed".into()), ..Default::default() },
        };
        if let Some(url) = &out.url {
            self.view.lock().unwrap_or_else(|p| p.into_inner()).url = Some(url.clone());
        }
        if out.ok {
            if let (Some(url), Some(b)) = (out.url.as_deref(), session.browser.as_ref()) {
                self.keep(b, url);
            }
        }
        out
    }

    /// A new browser: the project's in-scope sessions' cookies go back in.
    /// Local storage waits until the browser reaches each origin (`keep`).
    fn put_back(&self, b: &CdpBrowser) {
        let Some(store) = &self.sessions else { return };
        let mut kept = self.kept.lock().unwrap_or_else(|p| p.into_inner());
        *kept = Kept::default();
        for s in store.load() {
            if !store.allows(&s.origin) {
                continue;
            }
            let cookies_only = SavedSession { storage: serde_json::json!([]), ..s.clone() };
            if !b.add_session(cookies_only).ok {
                log::debug!("[browser] a saved session's cookies didn't go back");
            }
            kept.saved.insert(s.origin.clone(), s);
        }
    }

    /// After an action on `url`: put the site's saved local storage back the
    /// first time the browser is there, and keep its session now and then.
    fn keep(&self, b: &CdpBrowser, url: &str) {
        let Some(store) = &self.sessions else { return };
        let Some(origin) = origin_of(url) else { return };
        if !store.allows(url) {
            return;
        }
        let restore = {
            let mut kept = self.kept.lock().unwrap_or_else(|p| p.into_inner());
            let first = kept.storage_back.insert(origin.clone());
            first.then(|| kept.saved.get(&origin).cloned()).flatten().filter(|s| s.storage.as_array().is_some_and(|a| !a.is_empty()))
        };
        if let Some(s) = restore {
            let _ = b.add_session(s);
        }
        let due = {
            let mut kept = self.kept.lock().unwrap_or_else(|p| p.into_inner());
            let due = kept.kept_at.get(&origin).is_none_or(|t| t.elapsed() >= KEEP_EVERY);
            if due {
                kept.kept_at.insert(origin.clone(), Instant::now());
            }
            due
        };
        if due {
            if let Some(s) = b.session(&origin) {
                if s.cookies.as_array().is_some_and(|c| !c.is_empty()) || s.storage.as_array().is_some_and(|a| !a.is_empty()) {
                    store.save(s);
                }
            }
        }
    }
}

/// Stop the live view once nobody has looked for [`UNWATCHED`], so an
/// unwatched browser isn't encoding frames; stop when the handler is gone.
async fn stop_unwatched_casts(state: Weak<State>) {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let Some(live) = state.upgrade() else { return };
        let stop = {
            let mut view = live.view.lock().unwrap_or_else(|p| p.into_inner());
            let unwatched = view.watched.is_none_or(|t| t.elapsed() > UNWATCHED);
            match view.watcher.clone() {
                Some(w) if unwatched && w.screencast().is_on() && w.is_open() => {
                    view.watched = None;
                    Some(w)
                }
                _ => None,
            }
        };
        if let Some(w) = stop {
            live.rt.spawn_blocking(move || w.set_casting(false));
        }
    }
}

/// Close the browser once it has been idle for [`IDLE`]; stop when the run's
/// handler is gone.
async fn close_when_idle(state: Weak<State>) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let Some(live) = state.upgrade() else { return };
        // `try_lock`: an action in progress means it isn't idle.
        let idle = match live.session.try_lock() {
            Ok(mut slot) if slot.as_ref().is_some_and(|s| s.last.elapsed() > IDLE) => slot.take(),
            _ => None,
        };
        if idle.is_some() {
            log::info!("[browser] closing the sandbox browser in {} after {}s idle", live.container.label(), IDLE.as_secs());
        }
        drop(idle);
    }
}

/// The shell script that starts Chromium in the container and prints its
/// `DevToolsActivePort` (port, then the browser's websocket path).
///
/// `--no-sandbox`: Chromium's own sandbox needs user namespaces, which the
/// container (all capabilities dropped, no-new-privileges) doesn't allow. The
/// container is the boundary for everything run in it, the browser included.
fn start_script(dir: &str) -> String {
    let flags = super::browser_box::FLAGS_FILE;
    // The headless-only build (the browser box) first; it is headless already.
    format!(
        r#"if command -v chromium-headless-shell >/dev/null 2>&1; then B=chromium-headless-shell; H=""; \
elif command -v chromium >/dev/null 2>&1; then B=chromium; H="--headless=new"; else exit {NO_CHROMIUM}; fi
command -v socat >/dev/null 2>&1 || exit {NO_SOCAT}
mkdir -p {dir}/profile || exit 1
X=""; [ -r {flags} ] && X="$(tr '\n' ' ' < {flags})"
setsid $B $H --no-sandbox --disable-gpu --disable-dev-shm-usage \
  --no-first-run --no-default-browser-check --password-store=basic --hide-scrollbars \
  --force-device-scale-factor=1 --window-size=1280,900 --user-data-dir={dir}/profile \
  --remote-debugging-address=127.0.0.1 --remote-debugging-port=0 $X about:blank \
  > {dir}/log 2>&1 < /dev/null &
echo $! > {dir}/pid
i=0
while [ ! -s {dir}/profile/DevToolsActivePort ] && [ $i -lt 300 ]; do i=$((i+1)); sleep 0.1; done
if [ -s {dir}/profile/DevToolsActivePort ]; then cat {dir}/profile/DevToolsActivePort; else tail -c 1500 {dir}/log; exit 2; fi
"#
    )
}

/// `DevToolsActivePort`'s two lines: the port and the browser's websocket path.
fn parse_active_port(text: &str) -> Option<(u16, String)> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let port: u16 = lines.next()?.parse().ok()?;
    let path = lines.next()?.to_string();
    (port > 0 && path.starts_with("/devtools/browser/")).then_some((port, path))
}

async fn open(
    container: Arc<dyn ContainerShell>,
    rt: tokio::runtime::Handle,
    net: Arc<crate::browser_net::NetLog>,
) -> Result<Session, String> {
    let sandbox = container
        .docker_name()
        .ok_or_else(|| "this run's sandbox isn't a Docker container, so the browser can't run in it".to_string())?;
    // The browser's own small container when its image is there; else the sandbox.
    let boxed = match super::browser_box::BrowserBox::start(&sandbox).await {
        Ok(b) => b,
        Err(e) => {
            log::warn!("[browser] no browser container ({e}); using the sandbox");
            None
        }
    };
    let container: Arc<dyn ContainerShell> = match &boxed {
        Some(b) => b.clone(),
        None => container,
    };
    let name = container.docker_name().unwrap_or(sandbox);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = format!("/tmp/cn-browser-{nonce}");
    let out = container
        .exec_in_container(&start_script(&dir), START_LIMIT)
        .await
        .map_err(|e| format!("couldn't start the browser in the sandbox: {e}"))?;
    match out.exit_code {
        Some(NO_CHROMIUM) => {
            return Err("Chromium isn't installed in this run's sandbox. Rebuild the sandbox image (sandbox/Dockerfile).".into())
        }
        Some(NO_SOCAT) => {
            return Err("socat isn't installed in this run's sandbox. Rebuild the sandbox image (sandbox/Dockerfile).".into())
        }
        _ => {}
    }
    let Some((port, path)) = out.success().then(|| parse_active_port(&out.stdout)).flatten() else {
        let said: String = format!("{}{}", out.stdout, out.stderr).chars().take(1500).collect();
        return Err(format!("the browser in the sandbox didn't start: {}", said.trim()));
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("couldn't open the browser relay: {e}"))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?.port();
    let relay = tokio::spawn(relay(listener, name, port));
    let ws = format!("ws://127.0.0.1:{local}{path}");
    let browser = match tokio::task::spawn_blocking(move || CdpBrowser::attach_with_log(ws, net)).await {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            relay.abort();
            stop_in_container(&container, &dir).await;
            return Err(format!("couldn't attach to the browser in the sandbox: {e}"));
        }
        Err(e) => {
            relay.abort();
            stop_in_container(&container, &dir).await;
            return Err(format!("couldn't attach to the browser in the sandbox: {e}"));
        }
    };
    log::info!("[browser] started in {} (port {port} relayed to 127.0.0.1:{local})", container.label());
    Ok(Session { _boxed: boxed, browser: Some(browser), relay, container, rt, dir, last: Instant::now() })
}

/// Accept connections on this machine's loopback and pipe each one to the
/// browser's port inside the container.
async fn relay(listener: tokio::net::TcpListener, container: String, port: u16) {
    loop {
        let Ok((sock, _)) = listener.accept().await else { return };
        let container = container.clone();
        tokio::spawn(async move {
            if let Err(e) = relay_one(sock, &container, port).await {
                log::debug!("[browser] relay connection ended: {e}");
            }
        });
    }
}

async fn relay_one(sock: tokio::net::TcpStream, container: &str, port: u16) -> std::io::Result<()> {
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args(["exec", "-i", container, "socat", "STDIO", &format!("TCP:127.0.0.1:{port}")])
        .stdin(std::process::Stdio::piped())
        .kill_on_drop(true);
    let pending = crate::child_pipes::attach(&mut cmd);
    let mut child = cmd.spawn()?;
    drop(cmd);
    let mut to_browser = child.stdin.take().ok_or_else(|| std::io::Error::other("no stdin"))?;
    let (from_browser, _) = pending.take(&mut child).await;
    let mut from_browser = from_browser.ok_or_else(|| std::io::Error::other("no stdout"))?;
    let (mut from_client, mut to_client) = sock.into_split();
    tokio::select! {
        _ = tokio::io::copy(&mut from_client, &mut to_browser) => {}
        _ = tokio::io::copy(&mut from_browser, &mut to_client) => {}
    }
    let _ = child.kill().await;
    Ok(())
}

/// Stop the browser process and remove its folder, in the container.
async fn stop_in_container(container: &Arc<dyn ContainerShell>, dir: &str) {
    let script = format!("kill $(cat {dir}/pid 2>/dev/null) 2>/dev/null; sleep 1; kill -9 $(cat {dir}/pid 2>/dev/null) 2>/dev/null; rm -rf {dir}; true");
    let _ = container.exec_in_container(&script, Duration::from_secs(15)).await;
}

impl Drop for Session {
    fn drop(&mut self) {
        // Closing the attached browser asks Chromium to exit over DevTools; the
        // relay then has nothing left to carry. The process kill is the backstop
        // (a wedged browser), a moment later so the polite close goes first.
        drop(self.browser.take());
        self.relay.abort();
        let (container, dir) = (self.container.clone(), self.dir.clone());
        self.rt.spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            stop_in_container(&container, &dir).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_active_port_file_is_read_and_checked() {
        assert_eq!(
            parse_active_port("38411\n/devtools/browser/4f2c-9a\n"),
            Some((38411, "/devtools/browser/4f2c-9a".into()))
        );
        assert_eq!(parse_active_port(""), None);
        assert_eq!(parse_active_port("0\n/devtools/browser/x"), None);
        assert_eq!(parse_active_port("38411\n/json/version"), None, "only a browser websocket path");
        assert_eq!(parse_active_port("not a port\n/devtools/browser/x"), None);
    }

    #[test]
    fn the_debugging_port_stays_on_the_containers_loopback_and_is_never_fixed() {
        let s = start_script("/tmp/cn-browser-1");
        assert!(s.contains("--remote-debugging-address=127.0.0.1"));
        assert!(s.contains("--remote-debugging-port=0"), "Chromium picks a free port: runs can share a sandbox");
        assert!(s.contains("< /dev/null &"), "detached, so `docker exec` doesn't wait on its output");
        assert!(!s.contains("0.0.0.0"));
    }

    /// The real image (`CN_TEST_SANDBOX_IMAGE`, default `cn-sec-sandbox:v1`) and
    /// the internet: a job container's browser opens example.com, reads it,
    /// takes a screenshot, and is gone after the handler is dropped. Run with
    /// `cargo test -p cn_core --lib live_sandbox_browser -- --ignored --nocapture`.
    /// The real images and the internet: the agent hands the browser over; the
    /// "person" (this test) presses Tab, types a secret and submits a form.
    /// Nothing they typed is in the agent's result, the traffic it can read,
    /// or the saved HAR; input is refused when the browser isn't handed over.
    /// `cargo test -p cn_core --lib live_hand_over -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn live_hand_over_keeps_what_the_person_types_secret() {
        use crate::sandbox::docker::{DockerSandbox, DockerSandboxConfig, SandboxContainer};
        const SECRET: &str = "typed-by-person-9147";
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let sandbox = DockerSandbox::new(DockerSandboxConfig::default());
        let id = format!("live-hand-{}", std::process::id());
        sandbox.launch(&id, &root).await.expect("launch the sandbox image");
        let container: Arc<dyn ContainerShell> = Arc::new(SandboxContainer::new(sandbox.clone(), id.clone()).with_workdir(root));
        let view_slot: Arc<std::sync::OnceLock<BrowserView>> = Arc::new(std::sync::OnceLock::new());
        let slot = view_slot.clone();
        let typed_ok = Arc::new(AtomicBool::new(false));
        let typed = typed_ok.clone();
        let handoff: HandOff = Arc::new(move |site: &str| {
            assert_eq!(site, "httpbin.org");
            let v = slot.get().expect("the view");
            let ok = v.input(&serde_json::json!({"kind": "key", "key": "Tab"})).is_ok()
                && v.input(&serde_json::json!({"kind": "text", "text": SECRET})).is_ok()
                && v.input(&serde_json::json!({"kind": "key", "key": "Enter"})).is_ok();
            std::thread::sleep(Duration::from_secs(3));
            typed.store(ok, Ordering::SeqCst);
            true
        });
        let (handler, view) = sandbox_browser_for_run(container.clone(), None, None, Some(handoff), Vec::new()).unwrap();
        let _ = view_slot.set(view.clone());
        let call = |args: serde_json::Value| {
            let h = handler.clone();
            tokio::task::spawn_blocking(move || h(args))
        };
        let _ = call(serde_json::json!({"action": "navigate", "url": "https://example.com/"})).await.unwrap();
        let refused = tokio::task::spawn_blocking({
            let v = view.clone();
            move || v.input(&serde_json::json!({"kind": "text", "text": "nope"}))
        })
        .await
        .unwrap();
        let out = call(serde_json::json!({"action": "ask_sign_in", "url": "https://httpbin.org/forms/post"})).await.unwrap();
        let listing = call(serde_json::json!({"action": "network", "filter": "httpbin"})).await.unwrap().text.unwrap_or_default();
        let posted = listing.lines().find(|l| l.contains("POST")).and_then(|l| l.trim_start_matches('#').split_whitespace().next()?.parse::<u64>().ok());
        let detail = match posted {
            Some(n) => call(serde_json::json!({"action": "request", "index": n})).await.unwrap().text.unwrap_or_default(),
            None => String::new(),
        };
        let har = view.traffic().har_now().to_string();
        drop(handler);
        tokio::time::sleep(Duration::from_secs(3)).await;
        sandbox.kill(&id).await;

        assert!(refused.is_err(), "input before a hand-off is refused");
        assert!(typed_ok.load(Ordering::SeqCst), "the person's keys reached the page");
        assert!(out.ok, "{:?}", out.error);
        assert!(!format!("{:?}", out).contains(SECRET), "the agent's result says nothing typed");
        assert!(posted.is_some(), "the form was submitted: {listing}");
        assert!(detail.contains(crate::browser_net::MASK), "the agent sees the value masked: {detail}");
        for (what, text) in [("listing", &listing), ("request", &detail), ("har", &har)] {
            assert!(!text.contains(SECRET), "{what} shows what the person typed");
        }
        assert!(!view.interactive(), "the browser is the agent's again");
    }

    /// Sessions a test keeps in memory, for one allowed site.
    struct MemoryStore(Mutex<Vec<SavedSession>>, &'static str);
    impl SessionStore for MemoryStore {
        fn load(&self) -> Vec<SavedSession> {
            self.0.lock().unwrap().clone()
        }
        fn save(&self, s: SavedSession) {
            let mut l = self.0.lock().unwrap();
            l.retain(|x| x.origin != s.origin);
            l.push(s);
        }
        fn allows(&self, url: &str) -> bool {
            url.contains(self.1)
        }
    }

    /// The real images and the internet: a cookie a site set in one run's
    /// browser is there in the next browser of the same project, and an
    /// out-of-scope site's is never kept.
    /// `cargo test -p cn_core --lib live_project_sessions -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn live_project_sessions_survive_a_new_browser() {
        use crate::sandbox::docker::{DockerSandbox, DockerSandboxConfig, SandboxContainer};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let sandbox = DockerSandbox::new(DockerSandboxConfig::default());
        let id = format!("live-sess-{}", std::process::id());
        sandbox.launch(&id, &root).await.expect("launch the sandbox image");
        let container: Arc<dyn ContainerShell> = Arc::new(SandboxContainer::new(sandbox.clone(), id.clone()).with_workdir(root));
        let store = Arc::new(MemoryStore(Mutex::new(Vec::new()), "httpbin.org"));
        let call = |h: &BrowserHandler, args: serde_json::Value| {
            let h = h.clone();
            tokio::task::spawn_blocking(move || h(args))
        };

        let (first, _) = sandbox_browser_for_run(container.clone(), None, Some(store.clone() as Arc<dyn SessionStore>), None, Vec::new()).unwrap();
        let set = call(&first, serde_json::json!({"action": "navigate", "url": "https://httpbin.org/cookies/set?cn_sid=kept-123"})).await.unwrap();
        let _ = call(&first, serde_json::json!({"action": "navigate", "url": "https://example.com/"})).await.unwrap();
        drop(first);
        tokio::time::sleep(Duration::from_secs(4)).await;
        let kept = store.load();

        let (second, _) = sandbox_browser_for_run(container.clone(), None, Some(store.clone() as Arc<dyn SessionStore>), None, Vec::new()).unwrap();
        let read = call(&second, serde_json::json!({"action": "navigate", "url": "https://httpbin.org/cookies"})).await.unwrap();
        let text = call(&second, serde_json::json!({"action": "read"})).await.unwrap().text.unwrap_or_default();
        drop(second);
        tokio::time::sleep(Duration::from_secs(3)).await;
        sandbox.kill(&id).await;

        assert!(set.ok, "{:?}", set.error);
        assert!(read.ok, "{:?}", read.error);
        assert_eq!(kept.len(), 1, "only the in-scope site is kept: {kept:?}");
        assert!(kept[0].origin.contains("httpbin.org"));
        assert!(text.contains("kept-123"), "the new browser still has the cookie: {text}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn live_sandbox_browser_reads_a_page_through_the_job_container() {
        use crate::sandbox::docker::{DockerSandbox, DockerSandboxConfig, SandboxContainer};
        let image = std::env::var("CN_TEST_SANDBOX_IMAGE").unwrap_or_else(|_| "cn-sec-sandbox:v1".into());
        let memory = std::env::var("CN_TEST_SANDBOX_MEMORY").unwrap_or_else(|_| DockerSandboxConfig::default().memory);
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let sandbox = DockerSandbox::new(DockerSandboxConfig { image, memory: memory.clone(), ..Default::default() });
        let id = format!("live-browser-{}", std::process::id());
        sandbox.launch(&id, &root).await.expect("launch the sandbox image");
        let container: Arc<dyn ContainerShell> = Arc::new(SandboxContainer::new(sandbox.clone(), id.clone()).with_workdir(root));
        let (handler, view) = sandbox_browser(container.clone()).expect("inside a runtime");
        assert!(!view.frame(0).open, "no browser before the agent's first call");

        let started = Instant::now();
        let call = |args: serde_json::Value| {
            let h = handler.clone();
            tokio::task::spawn_blocking(move || h(args))
        };
        let nav = call(serde_json::json!({"action": "navigate", "url": "https://example.com"})).await.unwrap();
        println!("memory {memory}: navigate ok={} in {:.1}s {:?}", nav.ok, started.elapsed().as_secs_f64(), nav.error);
        // Watching starts the live view; frames come through the relay.
        let mut live = None;
        for _ in 0..50 {
            let f = view.frame(0);
            if f.frame.is_some() {
                live = Some(f);
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let read = call(serde_json::json!({"action": "read"})).await.unwrap();
        // The page's own requests were recorded, with their bodies on demand.
        let traffic = call(serde_json::json!({"action": "network", "filter": "example.com"})).await.unwrap();
        let first = call(serde_json::json!({"action": "request", "index": 1})).await.unwrap();
        let har = call(serde_json::json!({"action": "save_har"})).await.unwrap();
        println!("traffic:\n{}", traffic.text.clone().unwrap_or_default());
        let shot = call(serde_json::json!({"action": "screenshot"})).await.unwrap();
        let refused = call(serde_json::json!({"action": "navigate", "url": "file:///etc/passwd"})).await.unwrap();

        drop(handler);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let after = view.frame(0);
        tokio::time::sleep(Duration::from_secs(8)).await;
        let left = container
            // The executable's own name (`comm`), so this check's shell, whose
            // command line mentions chromium, isn't counted. Zombies count too:
            // without an init in the container nothing reaps them.
            .exec_in_container("cat /proc/[0-9]*/comm 2>/dev/null | grep -c '^chromium' || true", Duration::from_secs(10))
            .await
            .unwrap();
        // With the browser image, the browser ran in its own container, and it
        // is gone once the browser closes.
        let boxed = crate::sandbox::browser_box::name_for(&container.docker_name().unwrap());
        let box_left = std::process::Command::new("docker").args(["ps", "-aq", "--filter", &format!("name=^{boxed}$")]).output().unwrap();
        sandbox.kill(&id).await;
        assert!(String::from_utf8_lossy(&box_left.stdout).trim().is_empty(), "the browser container {boxed} is still there");

        assert!(nav.ok, "{:?}", nav.error);
        assert!(nav.url.as_deref().is_some_and(|u| u.starts_with("https://example.com")), "{:?}", nav.url);
        // The page's wording changes over time; real text came back is what matters.
        let text = read.text.unwrap_or_default();
        assert!(read.ok && text.split_whitespace().count() > 10, "{text}");
        assert!(shot.ok && shot.image_b64.as_deref().is_some_and(|b| b.len() > 1000), "screenshot: {:?}", shot.error);
        assert!(!refused.ok, "the agent's browser can't open local files");
        let traffic = traffic.text.unwrap_or_default();
        assert!(traffic.contains("GET 200") && traffic.contains("https://example.com/"), "{traffic}");
        let first = first.text.unwrap_or_default();
        assert!(first.contains("Request headers:") && first.contains("Response body:"), "{first}");
        assert!(first.contains("Example Domain"), "the response body is the page: {first}");
        let har: serde_json::Value = serde_json::from_str(&har.text.unwrap_or_default()).expect("HAR is JSON");
        assert!(har["log"]["entries"].as_array().is_some_and(|e| !e.is_empty()), "{har}");
        let live = live.expect("a live frame within 10 s of watching");
        assert!(live.open && live.url.as_deref().is_some_and(|u| u.starts_with("https://example.com")), "{:?}", live.url);
        assert!(live.frame.as_ref().is_some_and(|(_, jpeg)| jpeg.len() > 1000), "a real frame");
        assert!(!after.open, "the view closes with the run's handler");
        assert_eq!(left.stdout.trim(), "0", "no browser left running after the run");
    }

    #[tokio::test]
    async fn a_container_without_a_docker_name_gets_a_clear_refusal() {
        use crate::sandbox::docker::ContainerOutput;
        struct NotDocker;
        #[async_trait::async_trait]
        impl ContainerShell for NotDocker {
            async fn exec_in_container(&self, _c: &str, _t: Duration) -> anyhow::Result<ContainerOutput> {
                unreachable!("nothing may run")
            }
            fn label(&self) -> String {
                "vm".into()
            }
        }
        let err = open(Arc::new(NotDocker), tokio::runtime::Handle::current(), crate::browser_net::NetLog::new()).await.err().unwrap();
        assert!(err.contains("isn't a Docker container"), "{err}");
    }
}
