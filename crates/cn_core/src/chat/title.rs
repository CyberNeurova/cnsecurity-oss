//! Chat titles — the pure, deterministic half of naming a chat.
//!
//! A chat is named in two steps: a PROVISIONAL label the moment it is created
//! (so the sidebar shows something at send-start), then a MODEL-generated title
//! once the first exchange is done (`api::chats::generate_chat_title_unique`).
//! This module owns everything that does not need the network: the provisional
//! label, the fallback when the model call fails, and the test for "this title is
//! still a placeholder and should be replaced".
//!
//! Why the placeholder test matters: chats are not only born on this desktop.
//! Mobile, web and bot runs create chats titled `"New Chat"` (the server's
//! default) or `"New chat"`, and the desktop used to title ONLY chats it had just
//! created — so a chat started elsewhere, or one whose first title attempt
//! failed, kept its placeholder forever no matter how many turns followed.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

/// The label used when there is nothing better. Never the FINAL state of a chat
/// that has had an exchange — see [`fallback_title`].
pub const PLACEHOLDER_TITLE: &str = "New chat";

/// Max chars in a provisional / fallback title (before the ellipsis).
const MAX_TITLE_CHARS: usize = 60;

/// Bare greetings / pings carry no topic. A chat that opens with one is not
/// model-titled yet (the model would call it "Friendly Greeting" and that would
/// stick); it keeps its provisional label, which [`is_placeholder_title`] still
/// treats as replaceable, so the NEXT exchange names it.
const GREETINGS: &[&str] = &[
    "hi", "hey", "hello", "yo", "sup", "gm", "gn", "hiya", "heya", "hey there", "hello there",
    "good morning", "good evening", "good afternoon", "test", "testing", "ping", "ok", "okay",
    "hola", "bonjour", "hallo", "ciao", "jambo", "habari", "привет", "你好", "こんにちは", "안녕",
    "안녕하세요", "नमस्ते",
];

/// Exact titles that mean "nobody named this yet" (compared case-insensitively).
const PLACEHOLDERS: &[&str] = &[
    "new chat",
    "new conversation",
    "untitled",
    "untitled chat",
    "voice chat",
];

/// True for a bare greeting / ping with no topic ("hi", "Hello!", "hey there").
pub fn is_trivial_message(text: &str) -> bool {
    let t = text
        .trim()
        .trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '!' | '.' | '?' | ',' | '~' | '！' | '。' | '？'))
        .to_lowercase();
    if t.is_empty() {
        return true;
    }
    GREETINGS.contains(&t.as_str())
}

/// True when `title` is still a placeholder that the next exchange should
/// replace: empty, one of the known defaults ("New Chat" / "New chat" / …,
/// any case), or a bare greeting (the provisional label of a chat that opened
/// with "hi"). A real title in ANY script is never a placeholder.
pub fn is_placeholder_title(title: &str) -> bool {
    let t = title.trim();
    if t.is_empty() {
        return true;
    }
    let lower = t.to_lowercase();
    PLACEHOLDERS.contains(&lower.as_str()) || is_trivial_message(t)
}

/// True when an existing chat's title should still be replaced by a MODEL title:
/// a placeholder, or the provisional label this app gave it — a first line cut
/// at [`MAX_TITLE_CHARS`] with an ellipsis (see [`provisional_title`]). A chat
/// whose first turn never got titled (the run died, the title call failed, the
/// app closed) used to keep that truncated line forever, because only true
/// placeholders were retried.
pub fn needs_model_title(title: &str) -> bool {
    is_placeholder_title(title) || title.trim_end().ends_with('…')
}

/// A bare "keep going" message. It has no topic of its own, so a title made
/// from it would be about nothing — title from the chat's earlier topic.
pub fn is_resume_message(text: &str) -> bool {
    let t = text
        .trim()
        .trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '!' | '.' | ','))
        .to_lowercase();
    matches!(
        t.as_str(),
        "continue" | "go on" | "keep going" | "resume" | "carry on" | "proceed" | "continue please" | "please continue"
    )
}

/// The provisional title for a chat, from the user's first message: first
/// non-empty line, URLs compacted to a readable token, whitespace collapsed,
/// capped at [`MAX_TITLE_CHARS`] chars with an ellipsis. [`PLACEHOLDER_TITLE`]
/// for an empty message (e.g. an image-only send).
pub fn provisional_title(text: &str) -> String {
    let first_line = text.lines().map(str::trim).find(|l| !l.is_empty());
    let Some(line) = first_line else {
        return PLACEHOLDER_TITLE.to_string();
    };
    cap_title(
        &line
            .split_whitespace()
            .map(shorten_url_word)
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// The title to persist when the model could not produce one, so a chat that
/// has had an exchange never stays "New chat". Prefers the user's message
/// ([`provisional_title`]); when that is empty or just a greeting, falls back to
/// the first prose line of the assistant's reply (markdown markers and code
/// fences skipped). `None` only when neither has any usable text.
pub fn fallback_title(user_text: &str, assistant_reply: &str) -> Option<String> {
    let from_user = provisional_title(user_text);
    if !is_placeholder_title(&from_user) {
        return Some(from_user);
    }
    let mut in_fence = false;
    for raw in assistant_reply.lines() {
        let line = raw.trim();
        if line.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let line = line
            .trim_start_matches(|c: char| matches!(c, '#' | '>' | '*' | '-' | '_' | '|'))
            .trim()
            .trim_end_matches(|c: char| matches!(c, '*' | '_' | ':' | '|'))
            .trim();
        if line.is_empty() || is_trivial_message(line) {
            continue;
        }
        let title = provisional_title(line);
        if !is_placeholder_title(&title) {
            return Some(title);
        }
    }
    None
}

/// Cap at [`MAX_TITLE_CHARS`] chars (boundary-safe via `char_indices`), with an
/// ellipsis when truncated.
fn cap_title(s: &str) -> String {
    match s.char_indices().nth(MAX_TITLE_CHARS) {
        Some((idx, _)) => format!("{}…", s[..idx].trim_end()),
        None => s.to_string(),
    }
}

/// If `word` is a URL, reduce it to its most meaningful path segment (a repo /
/// page name), dropping the scheme/host, a trailing `.git`, and any query/hash —
/// otherwise return it unchanged. "https://github.com/JustVugg/colibri.git" → "colibri".
fn shorten_url_word(word: &str) -> String {
    if !(word.starts_with("http://") || word.starts_with("https://")) {
        return word.to_string();
    }
    let core = word.trim_end_matches('/');
    let seg = core.rsplit('/').find(|p| !p.is_empty()).unwrap_or(core);
    let seg = seg.split(['?', '#']).next().unwrap_or(seg);
    let seg = seg.strip_suffix(".git").unwrap_or(seg);
    if seg.is_empty() || seg.contains("://") {
        "a link".to_string()
    } else {
        seg.to_string()
    }
}

// ---------------------------------------------------------------------------
// Per-process bookkeeping: which chats still need a model title
// ---------------------------------------------------------------------------

/// How many turns a chat may retry a FAILED model title before we settle for
/// its provisional/fallback label (each retry is one extra small completion).
pub const MAX_TITLE_ATTEMPTS: u32 = 3;

#[derive(Default)]
struct TitleBook {
    /// Chats known to carry a real title — never checked again this session.
    settled: HashSet<String>,
    /// Chats whose title is still provisional/fallback → (failed model attempts
    /// so far, the label the chat currently carries).
    pending: HashMap<String, (u32, String)>,
}

fn book() -> &'static Mutex<TitleBook> {
    static BOOK: OnceLock<Mutex<TitleBook>> = OnceLock::new();
    BOOK.get_or_init(|| Mutex::new(TitleBook::default()))
}

/// What the title task should do for a chat after an exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TitleNeed {
    /// The chat already has a real title (or gave up retrying) — do nothing.
    Settled,
    /// The chat's title is still the provisional/fallback label carried here
    /// (set this session) — try the model again.
    Pending(String),
    /// Unknown: look up the chat's current title and title it if it is a
    /// placeholder ([`is_placeholder_title`]).
    Check,
}

/// Where `chat_id` stands. Lock-poison tolerant (a poisoned lock ⇒ `Check`).
pub fn title_need(chat_id: &str) -> TitleNeed {
    let Ok(b) = book().lock() else { return TitleNeed::Check };
    if b.settled.contains(chat_id) {
        TitleNeed::Settled
    } else if let Some((_, current)) = b.pending.get(chat_id) {
        TitleNeed::Pending(current.clone())
    } else {
        TitleNeed::Check
    }
}

/// Record that `chat_id` now has a real title (model-generated, or confirmed
/// already-real) — it is never looked up again this session.
pub fn mark_titled(chat_id: &str) {
    if let Ok(mut b) = book().lock() {
        b.pending.remove(chat_id);
        b.settled.insert(chat_id.to_string());
    }
}

/// Record a failed model-title attempt; `current` is the label the chat carries
/// afterwards. After [`MAX_TITLE_ATTEMPTS`] the chat is settled on that label so a
/// model that keeps failing doesn't cost a title call on every turn forever.
pub fn mark_title_failed(chat_id: &str, current: &str) {
    if let Ok(mut b) = book().lock() {
        let entry = b.pending.entry(chat_id.to_string()).or_insert((0, String::new()));
        entry.0 += 1;
        entry.1 = current.to_string();
        if entry.0 >= MAX_TITLE_ATTEMPTS {
            b.pending.remove(chat_id);
            b.settled.insert(chat_id.to_string());
        }
    }
}

/// Record that `chat_id` carries the provisional label `current` and should be
/// titled on its next exchange (e.g. a chat that opened with a bare greeting, or
/// whose rename didn't reach the server). Not counted as a failed attempt.
pub fn mark_title_deferred(chat_id: &str, current: &str) {
    if let Ok(mut b) = book().lock() {
        b.settled.remove(chat_id);
        let entry = b.pending.entry(chat_id.to_string()).or_insert((0, String::new()));
        entry.1 = current.to_string();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_truncated_provisional_still_needs_a_model_title() {
        let p = provisional_title("CRASHTEST3: explain how HTTPS/TLS 1.3 handshakes work (key share, certificates, session resumption)");
        assert!(p.ends_with('…'));
        assert!(!is_placeholder_title(&p), "fallback logic still treats it as real text");
        assert!(needs_model_title(&p));
        // A short first line is a fine title as-is, and so is a model title.
        assert!(!needs_model_title("Fix login bug"));
        assert!(!needs_model_title("TLS 1.3 Handshake Explained"));
        assert!(needs_model_title("New chat"));
    }

    #[test]
    fn resume_words_are_recognised() {
        for m in ["continue", "Continue.", "go on", "keep going!", "please continue"] {
            assert!(is_resume_message(m), "{m}");
        }
        assert!(!is_resume_message("continue the refactor in auth.rs"));
    }

    use super::*;

    #[test]
    fn provisional_title_first_line_and_cap() {
        assert_eq!(provisional_title("Build a snake game\nin one file"), "Build a snake game");
        assert_eq!(provisional_title("   \n\t "), PLACEHOLDER_TITLE);
        assert_eq!(provisional_title(""), PLACEHOLDER_TITLE);
        assert_eq!(
            provisional_title("clone https://github.com/JustVugg/colibri.git and review"),
            "clone colibri and review"
        );
        let long = "a".repeat(200);
        let t = provisional_title(&long);
        assert_eq!(t.chars().count(), MAX_TITLE_CHARS + 1); // + the ellipsis
        assert!(t.ends_with('…'));
    }

    #[test]
    fn provisional_title_never_splits_a_multibyte_char() {
        // 3-byte CJK and 2-byte Cyrillic past the cap: a byte slice would panic.
        let cjk = "写一个贪吃蛇游戏".repeat(20);
        let t = provisional_title(&cjk);
        assert_eq!(t.chars().count(), MAX_TITLE_CHARS + 1);
        assert!(t.starts_with("写一个贪吃蛇游戏"));
        let ru = "Напиши игру змейка на одной странице ".repeat(5);
        assert!(provisional_title(&ru).ends_with('…'));
    }

    #[test]
    fn fallback_title_prefers_the_user_message_in_any_script() {
        assert_eq!(fallback_title("写一个贪吃蛇游戏", "好的……").as_deref(), Some("写一个贪吃蛇游戏"));
        assert_eq!(
            fallback_title("Напиши игру «Змейка»", "Конечно!").as_deref(),
            Some("Напиши игру «Змейка»")
        );
        assert_eq!(
            fallback_title("اكتب لعبة الثعبان", "حسنا").as_deref(),
            Some("اكتب لعبة الثعبان")
        );
        let long_cjk = "请帮我用 HTML 和 JavaScript 写一个完整的贪吃蛇游戏，包含计分、暂停、难度选择和最高分记录功能，并且适配手机屏幕";
        let t = fallback_title(long_cjk, "").unwrap();
        assert!(t.chars().count() <= MAX_TITLE_CHARS + 1);
        assert!(t.ends_with('…'));
    }

    #[test]
    fn fallback_title_uses_the_reply_when_the_message_is_empty_or_a_greeting() {
        // Image-only send: no user text → the reply's first prose line.
        assert_eq!(
            fallback_title("", "```\ncode\n```\n## Sunset over a river\nThe image shows…").as_deref(),
            Some("Sunset over a river")
        );
        // Greeting → skip the reply's own greeting line too.
        assert_eq!(
            fallback_title("hey!", "Hey!\n**Happy to help with your résumé**").as_deref(),
            Some("Happy to help with your résumé")
        );
        // Nothing usable anywhere.
        assert_eq!(fallback_title("", ""), None);
        assert_eq!(fallback_title("hi", "Hello!"), None);
    }

    #[test]
    fn placeholder_detection() {
        for p in ["New Chat", "New chat", "new chat ", "", "  ", "New Conversation", "Untitled", "hi", "Hello!", "你好"] {
            assert!(is_placeholder_title(p), "{p:?} should be a placeholder");
        }
        for real in ["Snake Game HTML", "写一个贪吃蛇游戏", "Змейка на HTML", "Hello World in Rust", "New chat features roadmap"] {
            assert!(!is_placeholder_title(real), "{real:?} is a real title");
        }
    }

    #[test]
    fn title_book_settles_after_success_or_max_failures() {
        let id = "title-book-test-chat";
        assert_eq!(title_need(id), TitleNeed::Check);
        mark_title_deferred(id, "Hey");
        assert_eq!(title_need(id), TitleNeed::Pending("Hey".into()));
        for _ in 0..MAX_TITLE_ATTEMPTS - 1 {
            mark_title_failed(id, "Build a snake game");
            assert_eq!(title_need(id), TitleNeed::Pending("Build a snake game".into()));
        }
        mark_title_failed(id, "Build a snake game");
        assert_eq!(title_need(id), TitleNeed::Settled);

        let id2 = "title-book-test-chat-2";
        mark_title_failed(id2, "写一个贪吃蛇游戏");
        assert_eq!(title_need(id2), TitleNeed::Pending("写一个贪吃蛇游戏".into()));
        mark_titled(id2);
        assert_eq!(title_need(id2), TitleNeed::Settled);
    }
}
