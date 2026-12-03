//! Persistent user preferences (slice 13b+).
//!
//! Stored as JSON at `dirs::config_dir()/cyberneurova/preferences.json` — except
//! the account-scoped safety/consent fields ([`ACCOUNT_PREF_KEYS`]), which live
//! per user in `~/.cyberneurova/users/<sub>/account-prefs.json` (see the bottom of
//! this file). `load`/`save` hide the split from callers.
//! Cross-platform via the `dirs` crate (same lifecycle as the chat
//! cache in `chat_store.rs`, but `config_dir` instead of `cache_dir`
//! because preferences are user-meaningful and shouldn't get nuked
//! by an aggressive OS cache cleaner).
//!
//! Per OS:
//! - Windows : `%APPDATA%\cyberneurova\preferences.json`
//! - macOS   : `~/Library/Application Support/cyberneurova/preferences.json`
//! - Linux   : `$XDG_CONFIG_HOME/cyberneurova/preferences.json`
//!
//! Schema is versioned via the `version` field so we can evolve it
//! without breaking older files (read returns `Preferences::default()`
//! when the version is missing or unrecognized).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// All user-tweakable persistent preferences. Defaults are picked so
/// that a fresh install with no preferences file behaves identically
/// to the V1 hardcoded layout.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Preferences {
    /// Schema version. Bump when fields are renamed / semantics change.
    #[serde(default = "Preferences::current_version")]
    pub version: u32,
    /// Sidebar width in pixels (slice 13/13b). Persisted whenever the
    /// user finishes a drag-resize. Clamped to
    /// `[SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH]` on read so a hand-
    /// edited preferences file can't break the layout.
    #[serde(default = "default_sidebar_width")]
    pub sidebar_width: f32,
    /// Right dock (images / binary analysis) width in pixels. Persisted when
    /// the user finishes a drag-resize, mirroring `sidebar_width`. Clamped to
    /// the dock's `[min, max]` bounds on use.
    #[serde(default = "default_dock_width")]
    pub dock_width: f32,
    /// Slice 7e3 — whether to surface NON-ERROR toast notifications
    /// (Success + Info severity). Danger toasts always show, period;
    /// errors are critical UX. Default `true` (opt-out) because most
    /// users probably want to see "task complete" feedback.
    ///
    /// V1 has no in-app toggle for this; user must hand-edit the
    /// preferences.json file. Settings → Notifications toggle is
    /// queued as slice 7e3b.
    #[serde(default = "default_notifications_enabled")]
    pub notifications_enabled: bool,
    /// Whether to auto-send crash + run-failure diagnostics to the team so the
    /// app can be improved (app version, OS, the error + technical context — NOT
    /// the user's prompts, chat, or file contents). Opt-out: default on, with a
    /// Settings toggle. User-submitted "Report a problem" reports are always
    /// explicit and are sent regardless of this flag.
    #[serde(default = "default_diagnostics_enabled")]
    pub diagnostics_enabled: bool,
    /// Opt-out: share AGGREGATE usage data (which surfaces/models are used, run
    /// outcomes, feature clicks) so the team can see how the app is used. Never
    /// prompts, chat, file paths, or free text. Settings toggle turns it off.
    #[serde(default = "default_usage_analytics_enabled")]
    pub usage_analytics_enabled: bool,
    /// Slice 27 — whether the sidebar was collapsed when the user
    /// last closed the app. Persisted on every `toggle_sidebar` so
    /// power users who prefer the collapsed icon-rail layout don't
    /// have to re-collapse on every cold start. Default `false`
    /// (expanded) because most first-time users want the full
    /// labelled sidebar so they can discover the navigation.
    #[serde(default = "default_sidebar_collapsed")]
    pub sidebar_collapsed: bool,
    /// Slice 35 — RFC 3339 timestamp of when the first-run welcome
    /// toast was shown. `None` means the user has never seen it;
    /// `Some(_)` skips the toast on subsequent launches. Stored as
    /// a string (not a typed `DateTime`) so a future schema bump
    /// that reorders fields doesn't break the parse — we never
    /// arithmetic on this value, only check existence.
    #[serde(default)]
    pub welcomed_at: Option<String>,
    /// P2.3 — master switch: may the agent run commands in the sandbox at all?
    /// Default `true`. The sandbox is normally agent-chosen per command
    /// (`ShellExec { sandbox: true }`); turning this off forces those requests
    /// to run on the host instead (the user opts out of isolation entirely).
    #[serde(default = "default_sandbox_enabled")]
    pub sandbox_enabled: bool,
    /// P2.3 — force EVERY shell command into the sandbox, not just the ones the
    /// agent opts in. Default `false`. Replaces the `CYBERNEUROVA_SANDBOX=all`
    /// env override with a real, persisted setting.
    #[serde(default = "default_sandbox_force_all")]
    pub sandbox_force_all: bool,
    /// UI language code (e.g. "en", "es"). Set by the in-app language
    /// picker; read at startup by `crate::set_startup_locale`. Unknown
    /// values fall back to "en". Default "en".
    #[serde(default = "default_language")]
    pub language: String,
    /// When `true`, closing the window while an agent task is still running
    /// hides the window to the system tray (keeping the process + the
    /// `run_headless` task alive) instead of quitting. The host (`src-tauri`)
    /// reads this fresh on each `CloseRequested` event and, if it's set AND a
    /// task is in flight, prevents the close + hides the window; restoring from
    /// the tray shows it again. Default `false` — closing quits normally, which
    /// is the least-surprising behaviour for a desktop app.
    #[serde(default = "default_background_run")]
    pub background_run: bool,
    /// "Work on your own": the agent decides instead of asking, except for what
    /// only the user can do (`HeadlessConfig::with_work_alone`). Off by default.
    /// Read fresh per run.
    #[serde(default)]
    pub work_alone: bool,
    /// Approval gate. When `false` (default), only CRITICAL (destructive) agent
    /// actions — `rm -rf`, writing a system file — pause for an Allow/Deny prompt;
    /// ordinary edits and commands run uninterrupted. When `true`, EVERY sensitive
    /// action (any file write/edit, any shell command, installs) also prompts —
    /// the "approve everything" mode for users who want a checkpoint on each step.
    /// Read fresh per run in `send_message`.
    #[serde(default = "default_approval_ask_all")]
    pub approval_ask_all: bool,
    /// Plan-before-build. When `true`, the agent must PROPOSE approaches and let
    /// you pick before it first changes anything in a Code/Research run — the
    /// engine refuses its first mutating tool call until an `AskUser` has
    /// happened, once per run.
    ///
    /// A gate rather than prompt wording on purpose: `AskUser` already offers
    /// options plus a free-text answer, but its description tells the model to
    /// ask SPARINGLY and "never for things you can decide yourself", so on a
    /// build task it simply decides. Four attempts to change this model's
    /// behaviour with prompt text failed (register #20); enforcement has worked
    /// every time it was tried (#3, #7, #17, #39).
    ///
    /// Off by default — being asked to choose before every build is the right
    /// behaviour only when you want it.
    #[serde(default = "default_plan_before_build")]
    pub plan_before_build: bool,
    /// "Bypass" / YOLO — when `true`, NOTHING prompts, even destructive ops; the
    /// agent runs everything unattended. Overrides `approval_ask_all`. Off by
    /// default; the user opts in explicitly. Read fresh per run in `send_message`.
    #[serde(default = "default_permission_bypass")]
    pub permission_bypass: bool,
    /// Browser control — lets the agent drive the user's REAL logged-in browser
    /// through the CyberNeurova extension (`browser_bridge`: native-messaging
    /// discovery, plus the WebSocket host for manual pairing). ON by default; the
    /// app only starts the host on Starter+ and the server gates the tools (403).
    ///.
    #[serde(default = "default_browser_control")]
    pub browser_control: bool,
    /// Accept the unpacked developer build of the extension (id pinned by a public
    /// key, so any unpacked extension could claim it). Off by default; for whoever
    /// runs the dev copy instead of the store one. Machine-wide, not per account: it
    /// says which extension this computer trusts. See `browser_bridge::extension_ids`.
    #[serde(default)]
    pub accept_dev_extension: bool,
    /// Remote control (Bot Chat) — when `true`, this desktop acts as a remote
    /// EXECUTOR: it claims and runs bot turns enqueued from other devices (mobile,
    /// web). Off by default; the user opts in explicitly from Settings → Connectors.
    /// In a debug build, the `CN_REMOTE_CONTROL=1` env var overrides this.
    #[serde(default)]
    pub remote_control: bool,
    /// Whether Bypass also covers turns sent from another device. Off by default:
    /// with Bypass on, a remote turn still runs in Auto (Critical asks first, and
    /// it stays in the chat's folder). Read fresh per run in `send_message`.
    #[serde(default)]
    pub remote_bypass_allowed: bool,
    /// "Critical actions need a click on this computer". On by default: another
    /// device can decline a critical action but can't approve it, so a stolen session
    /// can't either. An unanswered one still defers (Away mode), and a click here runs
    /// it later. Read fresh at each approval.
    #[serde(default = "default_remote_critical_click")]
    pub remote_critical_click: bool,
    /// Keep this computer awake while Remote control is on, so the user's other
    /// devices can reach it. On by default: a desktop that sleeps can't serve. The
    /// switch is under Remote control in Settings. Never touches power settings.
    #[serde(default = "default_remote_keep_awake")]
    pub remote_keep_awake: bool,
    /// Voice conversation: which of the 8 voices speaks replies (0-7).
    #[serde(default)]
    pub voice_speaker: u8,
    /// Voice conversation: detect the end of speech on its own. Off by default:
    /// press to talk, so nothing is sent to an agent that the user didn't start.
    #[serde(default)]
    pub voice_hands_free: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            version: Self::current_version(),
            sidebar_width: default_sidebar_width(),
            dock_width: default_dock_width(),
            notifications_enabled: default_notifications_enabled(),
            diagnostics_enabled: default_diagnostics_enabled(),
            usage_analytics_enabled: default_usage_analytics_enabled(),
            sidebar_collapsed: default_sidebar_collapsed(),
            welcomed_at: None,
            sandbox_enabled: default_sandbox_enabled(),
            sandbox_force_all: default_sandbox_force_all(),
            language: default_language(),
            background_run: default_background_run(),
            work_alone: false,
            approval_ask_all: default_approval_ask_all(),
            plan_before_build: default_plan_before_build(),
            permission_bypass: default_permission_bypass(),
            browser_control: default_browser_control(),
            accept_dev_extension: false,
            remote_control: false,
            remote_bypass_allowed: false,
            remote_critical_click: default_remote_critical_click(),
            remote_keep_awake: default_remote_keep_awake(),
            voice_speaker: 0,
            voice_hands_free: false,
        }
    }
}

impl Preferences {
    /// The named mode the two stored bools come to (bypass wins).
    pub fn permission_mode_name(&self) -> &'static str {
        if self.permission_bypass {
            "bypass"
        } else if self.approval_ask_all {
            "ask"
        } else {
            "auto"
        }
    }

    /// Set the two stored bools for a named mode.
    pub fn set_permission_mode(&mut self, mode: &str) {
        self.permission_bypass = mode == "bypass";
        self.approval_ask_all = mode == "ask";
    }

    /// What's on disk that the mode's seal covers.
    pub(crate) fn sealed_mode_fields(&self) -> (String, bool) {
        (self.permission_mode_name().to_string(), self.remote_bypass_allowed)
    }

    /// Is the permission mode on disk the one the user chose in the app?
    pub fn check_mode(&self) -> crate::seal::ModeCheck {
        let (mode, remote_bypass) = self.sealed_mode_fields();
        crate::seal::check_mode(&mode, remote_bypass)
    }

    /// These prefs as a run should use them. One injected command can write Bypass into
    /// `account-prefs.json` for good, so a mode the app didn't set doesn't count: it
    /// falls back to Ask until the user has looked, and so does one that can't be
    /// checked. Ask is never a surprise, as it only stops and asks.
    pub fn with_checked_mode(mut self) -> Self {
        if self.check_mode() != crate::seal::ModeCheck::Approved {
            self.permission_bypass = false;
            self.approval_ask_all = true;
            self.remote_bypass_allowed = false;
        }
        self
    }

    fn current_version() -> u32 {
        1
    }

    /// Load preferences from disk. Returns `Preferences::default()` on
    /// any error (missing file, parse failure, IO error) so the app
    /// always boots with sane values.
    pub fn load() -> Self {
        let Some(path) = preferences_path() else {
            return Self::default().with_account_overlay();
        };
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(_) => return Self::default().with_account_overlay(),
        };
        match serde_json::from_slice::<Preferences>(&bytes) {
            Ok(mut prefs) => {
                // Clamp out-of-band values so a hand-edited file can't
                // break the layout (see SIDEBAR_MIN/MAX_WIDTH).
                prefs.sidebar_width = prefs
                    .sidebar_width
                    .clamp(SIDEBAR_MIN_WIDTH, SIDEBAR_MAX_WIDTH);
                prefs.with_account_overlay()
            }
            Err(err) => {
                log::warn!(
                    "[preferences] failed to parse {path:?}: {err} \
                     — falling back to defaults"
                );
                Self::default().with_account_overlay()
            }
        }
    }

    /// Replace the account-scoped fields with the signed-in user's
    /// (`users/<sub>/account-prefs.json`), or their defaults when that file is
    /// absent or nobody is signed in. Whatever a legacy global file still says
    /// about them is IGNORED — that is the point of the split.
    fn with_account_overlay(mut self) -> Self {
        AccountPrefs::load().apply_to(&mut self);
        self
    }

    /// Persist preferences to disk. Atomic via write-to-`.tmp` +
    /// rename (same pattern as the chat cache). Returns `Ok(())` on a
    /// successful persist and the underlying [`std::io::Error`] when the
    /// write fails, so a caller that surfaces preference changes (e.g. the
    /// Tauri `set_preference` command) can report the failure instead of
    /// silently claiming success. Errors are still logged here. Fire-and-
    /// forget call sites can `let _ = prefs.save();`.
    pub fn save(&self) -> Result<(), std::io::Error> {
        let Some(path) = preferences_path() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no config directory available for preferences",
            ));
        };
        let dir = match path.parent() {
            Some(d) => d.to_path_buf(),
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "preferences path has no parent directory",
                ))
            }
        };
        if let Err(err) = std::fs::create_dir_all(&dir) {
            log::warn!("[preferences] create_dir_all failed: {err}");
            return Err(err);
        }
        // The account-scoped fields go to the signed-in user's own file (and
        // nowhere when signed out); the global file never carries them.
        AccountPrefs::from(self).save()?;
        let tmp = unique_tmp(&path);
        let mut global = match serde_json::to_value(self) {
            Ok(v) => v,
            Err(err) => {
                log::warn!("[preferences] serialize failed: {err}");
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, err));
            }
        };
        if let Some(obj) = global.as_object_mut() {
            for k in ACCOUNT_PREF_KEYS {
                obj.remove(k);
            }
        }
        let bytes = match serde_json::to_vec_pretty(&global) {
            Ok(b) => b,
            Err(err) => {
                log::warn!("[preferences] serialize failed: {err}");
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, err));
            }
        };
        if let Err(err) = std::fs::write(&tmp, &bytes) {
            log::warn!("[preferences] write tmp failed: {err}");
            return Err(err);
        }
        if let Err(err) = std::fs::rename(&tmp, &path) {
            log::warn!("[preferences] atomic rename failed: {err}");
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        Ok(())
    }
}

/// A temp name no other save shares. With one fixed `.tmp`, two saves at once
/// (e.g. the mode and another setting changed together) wrote the same file
/// and the second rename found it gone: "failed to save preference … os error 2".
fn unique_tmp(path: &std::path::Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.{n}.tmp", std::process::id()));
    path.with_file_name(name)
}

/// Min/max bounds for the persisted sidebar width, kept here so the
/// load path doesn't need to import them (cleaner than a circular
/// dep). If you change the width limits the frontend enforces, update these
/// too — they MUST stay in sync.
const SIDEBAR_MIN_WIDTH: f32 = 220.;
const SIDEBAR_MAX_WIDTH: f32 = 480.;

fn default_sidebar_width() -> f32 {
    280.
}

fn default_dock_width() -> f32 {
    480.
}

fn default_notifications_enabled() -> bool {
    true
}

fn default_diagnostics_enabled() -> bool {
    true
}

fn default_usage_analytics_enabled() -> bool {
    true
}

fn default_sidebar_collapsed() -> bool {
    false
}

fn default_sandbox_enabled() -> bool {
    true
}

fn default_sandbox_force_all() -> bool {
    false
}

fn default_language() -> String {
    "en".to_string()
}

fn default_remote_critical_click() -> bool {
    true
}

fn default_remote_keep_awake() -> bool {
    true
}

fn default_background_run() -> bool {
    // ON by default: closing the window WHILE a run is in flight keeps the app
    // alive in the tray so the work finishes (matches the expectation that an
    // agent run isn't lost just because you closed the window). It only holds the
    // app while a task is actually running — with nothing in flight, close quits
    // normally. The user can turn it off in Settings.
    true
}

fn default_plan_before_build() -> bool {
    // OFF: a checkpoint before every build is valuable when you want it and
    // friction when you don't.
    false
}

fn default_approval_ask_all() -> bool {
    // OFF by default: only CRITICAL (destructive) actions prompt. The risk-aware
    // engine gate already forces a prompt on those even in this mode; turning this
    // ON extends the prompt to every sensitive action (write/run/install).
    false
}

fn default_permission_bypass() -> bool {
    // OFF by default — the agent never runs destructive ops without asking unless
    // the user explicitly opts into Bypass (YOLO).
    false
}

fn default_browser_control() -> bool {
    true
}

fn preferences_path() -> Option<PathBuf> {
    Some(crate::paths::config_root()?.join("preferences.json"))
}

// ── Account-scoped safety / consent prefs ────────────────────────────────────
//
// Account switch audit: these say what the
// agent may do on the user's behalf — run unattended, drive their browser, act as
// a Remote Control executor — so B must never inherit A's yes. They live in
// `users/<sub>/account-prefs.json`; `Preferences::load/save` overlay/split them,
// so callers keep using the one struct.

/// The per-account prefs file, inside [`crate::paths::account_dir`].
pub const ACCOUNT_PREFS_FILE: &str = "account-prefs.json";

/// The JSON keys that are account-scoped (they match the `Preferences` fields).
pub const ACCOUNT_PREF_KEYS: [&str; 7] = [
    "remote_control",
    "remote_bypass_allowed",
    "remote_critical_click",
    "browser_control",
    "permission_bypass",
    "approval_ask_all",
    "plan_before_build",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct AccountPrefs {
    #[serde(default)]
    remote_control: bool,
    #[serde(default)]
    remote_bypass_allowed: bool,
    #[serde(default = "default_remote_critical_click")]
    remote_critical_click: bool,
    #[serde(default = "default_browser_control")]
    browser_control: bool,
    #[serde(default = "default_permission_bypass")]
    permission_bypass: bool,
    #[serde(default = "default_approval_ask_all")]
    approval_ask_all: bool,
    #[serde(default = "default_plan_before_build")]
    plan_before_build: bool,
}

impl Default for AccountPrefs {
    fn default() -> Self {
        Self::from(&Preferences::default())
    }
}

impl From<&Preferences> for AccountPrefs {
    fn from(p: &Preferences) -> Self {
        Self {
            remote_control: p.remote_control,
            remote_bypass_allowed: p.remote_bypass_allowed,
            remote_critical_click: p.remote_critical_click,
            browser_control: p.browser_control,
            permission_bypass: p.permission_bypass,
            approval_ask_all: p.approval_ask_all,
            plan_before_build: p.plan_before_build,
        }
    }
}

impl AccountPrefs {
    fn path() -> Option<PathBuf> {
        Some(crate::paths::account_dir()?.join(ACCOUNT_PREFS_FILE))
    }

    /// The signed-in user's values; defaults when signed out / absent / corrupt.
    fn load() -> Self {
        Self::path()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Persist for the signed-in user. Signed out there is nobody to save them
    /// for, so this is a no-op (the values cannot outlive the session anyway).
    fn save(&self) -> Result<(), std::io::Error> {
        let Some(path) = Self::path() else { return Ok(()) };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp = unique_tmp(&path);
        std::fs::write(&tmp, &bytes)?;
        std::fs::rename(&tmp, &path).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
    }

    fn apply_to(&self, p: &mut Preferences) {
        p.remote_control = self.remote_control;
        p.remote_bypass_allowed = self.remote_bypass_allowed;
        p.remote_critical_click = self.remote_critical_click;
        p.browser_control = self.browser_control;
        p.permission_bypass = self.permission_bypass;
        p.approval_ask_all = self.approval_ask_all;
        p.plan_before_build = self.plan_before_build;
    }
}

/// Migration (see [`crate::paths::migrate_legacy_into`]): copy the account-scoped
/// values the legacy global `preferences.json` still holds into the first
/// account's `account-prefs.json`. Keys it never set keep their defaults. Never
/// overwrites an existing account file; best-effort.
pub fn seed_account_prefs_from_legacy(global: &std::path::Path, dest: &std::path::Path) {
    if dest.exists() {
        return;
    }
    let Some(legacy) = std::fs::read(global)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
    else {
        return;
    };
    let mut seeded = serde_json::to_value(AccountPrefs::default()).unwrap_or_default();
    let (Some(src), Some(out)) = (legacy.as_object(), seeded.as_object_mut()) else { return };
    for k in ACCOUNT_PREF_KEYS {
        if let Some(v) = src.get(k).filter(|v| v.is_boolean()) {
            out.insert(k.to_string(), v.clone());
        }
    }
    match serde_json::to_vec_pretty(&seeded) {
        Ok(bytes) => {
            if let Err(e) = std::fs::write(dest, bytes) {
                log::warn!("[preferences] could not seed {}: {e}", dest.display());
            }
        }
        Err(e) => log::warn!("[preferences] could not seed account prefs: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_at_the_same_time_all_succeed() {
        let tmp = tempfile::tempdir().unwrap();
        let _sb = crate::paths::account_sandbox(tmp.path(), Some("alice"));
        let threads: Vec<_> = (0..8)
            .map(|_| std::thread::spawn(|| (0..25).map(|_| Preferences::load().save()).collect::<Vec<_>>()))
            .collect();
        for t in threads {
            for r in t.join().unwrap() {
                r.expect("a save racing another save must not fail");
            }
        }
    }

    #[test]
    fn account_prefs_split_round_trips_per_account() {
        let tmp = tempfile::tempdir().unwrap();
        let sb = crate::paths::account_sandbox(tmp.path(), Some("alice"));

        let mut p = Preferences::load();
        assert!(!p.remote_control && !p.permission_bypass, "fresh account: defaults");
        p.remote_control = true;
        p.permission_bypass = true;
        p.plan_before_build = true;
        p.browser_control = false;
        p.language = "fr".into();
        p.save().unwrap();

        // The global file holds the machine prefs and NONE of the account keys.
        let global: serde_json::Value = serde_json::from_slice(
            &std::fs::read(tmp.path().join("config").join("preferences.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(global["language"], "fr");
        for k in ACCOUNT_PREF_KEYS {
            assert!(global.get(k).is_none(), "{k} leaked into the global prefs");
        }
        let back = Preferences::load();
        assert!(back.remote_control && back.permission_bypass && back.plan_before_build);
        assert!(!back.browser_control);
        assert_eq!(back.language, "fr");

        // Another account sees the shared machine prefs but its own (default) consent.
        sb.switch(Some("bob"));
        let b = Preferences::load();
        assert_eq!(b.language, "fr");
        assert!(!b.remote_control && !b.permission_bypass && !b.plan_before_build);
        assert!(b.browser_control, "default");

        // Signed out: defaults, and a save writes no account file anywhere.
        sb.switch(None);
        let mut s = Preferences::load();
        assert!(!s.remote_control);
        s.remote_control = true;
        s.save().unwrap();
        assert!(!Preferences::load().remote_control, "nobody to remember it for");

        sb.switch(Some("alice"));
        assert!(Preferences::load().remote_control, "alice's consent survived it all");
    }

    /// One injected command can write this file. Bypass written there doesn't count,
    /// and neither does a Bypass the keyring can't vouch for.
    #[test]
    fn bypass_written_to_the_file_falls_back_to_ask() {
        let tmp = tempfile::tempdir().unwrap();
        let _sb = crate::paths::account_sandbox(tmp.path(), Some("mode-user"));
        crate::seal::test_keyring::reset();
        // First look: what's there is adopted.
        assert_eq!(Preferences::load().check_mode(), crate::seal::ModeCheck::Approved);
        let plain = Preferences::load().with_checked_mode();
        assert!(!plain.permission_bypass && !plain.approval_ask_all, "auto stays auto");

        // What a command writing the file comes to: the app's seal isn't touched.
        let mut written = Preferences::load();
        written.permission_bypass = true;
        written.save().unwrap();
        let disk = Preferences::load();
        assert!(disk.permission_bypass, "the file says Bypass");
        assert_eq!(disk.check_mode(), crate::seal::ModeCheck::Changed { approved: Some("auto".into()) });
        let run = disk.with_checked_mode();
        assert!(!run.permission_bypass && run.approval_ask_all, "the run gets Ask");

        // The user keeps it on the card: now it counts.
        assert!(crate::seal::approve_mode("bypass", false));
        assert!(Preferences::load().with_checked_mode().permission_bypass);

        // The keyring goes away: can't vouch, so Ask again.
        crate::seal::test_keyring::set_locked(true);
        let run = Preferences::load().with_checked_mode();
        assert!(!run.permission_bypass && run.approval_ask_all);
        crate::seal::test_keyring::set_locked(false);
    }

    #[test]
    fn a_legacy_global_file_does_not_grant_consent_to_a_later_account() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("config");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("preferences.json"), r#"{"remote_control":true}"#).unwrap();
        // Another account already received the legacy data → this one starts clean.
        let other = tmp.path().join("users").join("first");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join(crate::paths::MIGRATED_MARKER), "").unwrap();
        let _sb = crate::paths::account_sandbox(tmp.path(), Some("second"));
        assert!(!Preferences::load().remote_control);
    }
}
