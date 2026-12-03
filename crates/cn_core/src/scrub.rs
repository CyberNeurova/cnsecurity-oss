//! Taking private text out of what leaves this computer or lands in the log.
//!
//! Two levels, both pure and char-safe (nothing here cuts text at a byte offset):
//!
//! - [`secrets`] runs on every line the logger writes and on a log tail: account and
//!   hook tokens, `Bearer ...`, `key=...`-style values, and URL query strings. What's
//!   left is still useful to read when helping someone.
//! - [`for_report`] runs on an automatic error or crash report: everything in
//!   [`secrets`], plus folders, the home directory and quoted text, which is where
//!   a panic or an error message quotes what the user or a model wrote.

use std::borrow::Cow;

const REDACTED: &str = "[redacted]";
const PATH: &str = "<path>";

/// Words whose `=` or `:` value is a secret. `key` also covers `api_key`, `api-key`.
const SECRET_NAMES: &[&str] = &[
    "key", "apikey", "token", "secret", "password", "passwd", "pwd", "authorization", "credential",
];

/// Does this line have anything [`secrets`] would touch? Most lines don't, and this
/// runs per log line.
fn may_hold_secret(s: &str) -> bool {
    let b = s.as_bytes();
    if s.contains("cnat_") || s.contains("cnhk_") {
        return true;
    }
    if b.contains(&b'?') && s.contains("://") {
        return true;
    }
    if !(b.contains(&b'=') || b.contains(&b':') || b.contains(&b' ')) {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    lower.contains("bearer ") || SECRET_NAMES.iter().any(|n| lower.contains(n))
}

fn is_token_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '~' | '+' | '/')
}

/// Replace every run of token characters that starts with `prefix`.
fn drop_prefixed(s: &str, prefix: &str, out: &mut String) {
    let mut rest = s;
    while let Some(at) = rest.find(prefix) {
        out.push_str(&rest[..at]);
        let tail = &rest[at + prefix.len()..];
        let end = tail.find(|c: char| !is_token_char(c)).unwrap_or(tail.len());
        out.push_str(REDACTED);
        rest = &tail[end..];
    }
    out.push_str(rest);
}

/// `Bearer abc` to `Bearer [redacted]`, any letter case.
fn drop_bearer(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    loop {
        let found = rest
            .char_indices()
            .find(|(i, _)| rest[*i..].get(..7).is_some_and(|w| w.eq_ignore_ascii_case("bearer ")));
        let Some((at, _)) = found else {
            out.push_str(rest);
            return out;
        };
        let tail = &rest[at + 7..];
        let trimmed = tail.trim_start();
        let end = trimmed.find(|c: char| !is_token_char(c)).unwrap_or(trimmed.len());
        let candidate = &trimmed[..end];
        out.push_str(&rest[..at + 7]);
        if candidate.chars().any(|c| c.is_ascii_digit()) || candidate.chars().count() >= 16 {
            out.push_str(REDACTED);
            rest = &trimmed[end..];
        } else {
            // "the bearer token was refused": nothing to hide, keep walking.
            rest = tail;
        }
    }
}

/// `name=value` and `name: value` for the words in [`SECRET_NAMES`]. The name stays
/// (it says what went wrong), and so does a value that plainly isn't one, like
/// `token: expired` or a number.
fn drop_named(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let mut out = String::with_capacity(s.len());
    let mut copied = 0usize;
    let mut i = 0usize;
    // ASCII lowering keeps byte offsets, so they're the same in both strings.
    while i < lower.len() {
        let hit = SECRET_NAMES.iter().find_map(|n| lower[i..].starts_with(n).then_some(n.len()));
        let Some(len) = hit else {
            i += lower[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        };
        let after = i + len;
        let tail = &s[after..];
        let sep = tail.trim_start_matches([' ', '"', '\'']);
        let is_eq = sep.starts_with('=');
        let is_colon = sep.starts_with(':');
        if !(is_eq || is_colon) {
            i = after;
            continue;
        }
        let value_start = s.len() - sep.len() + 1;
        let value = s[value_start..].trim_start_matches([' ', '"', '\'']);
        let value_at = s.len() - value.len();
        let end = value.find(|c: char| !is_token_char(c) && c != '=' && c != '%').unwrap_or(value.len());
        let candidate = &value[..end];
        // After a colon a plain word is usually prose ("key: not found").
        let looks_secret = if is_eq {
            !candidate.is_empty()
        } else {
            candidate.chars().count() >= 8 && candidate.chars().any(|c| c.is_ascii_digit())
        };
        if looks_secret {
            out.push_str(&s[copied..value_at]);
            out.push_str(REDACTED);
            copied = value_at + end;
            i = copied;
        } else {
            i = after;
        }
    }
    out.push_str(&s[copied..]);
    out
}

fn is_url_char(c: char) -> bool {
    !c.is_whitespace() && !matches!(c, '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\')
}

/// A URL with what's after its `?` (and `#`) gone.
pub fn redact_url(url: &str) -> Cow<'_, str> {
    match url.find(['?', '#']) {
        Some(at) => Cow::Owned(format!("{}?\u{2026}", &url[..at])),
        None => Cow::Borrowed(url),
    }
}

/// Query strings off every URL in the text.
fn drop_queries(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find("://") {
        let scheme_start = rest[..at]
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |p| p + rest[p..].chars().next().map_or(1, char::len_utf8));
        let after = &rest[at + 3..];
        let end = after.find(|c: char| !is_url_char(c)).unwrap_or(after.len());
        let url_end = at + 3 + end;
        out.push_str(&rest[..scheme_start]);
        out.push_str(&redact_url(&rest[scheme_start..url_end]));
        rest = &rest[url_end..];
    }
    out.push_str(rest);
    out
}

/// Tokens, `Bearer ...`, named secret values and URL query strings out of `s`. Fast
/// and unchanged when there's nothing of the kind, so it can run on every log line.
pub fn secrets(s: &str) -> Cow<'_, str> {
    if !may_hold_secret(s) {
        return Cow::Borrowed(s);
    }
    let mut a = String::with_capacity(s.len());
    let mut b = String::with_capacity(s.len());
    drop_prefixed(s, "cnat_", &mut a);
    drop_prefixed(&a, "cnhk_", &mut b);
    Cow::Owned(drop_named(&drop_bearer(&drop_queries(&b))))
}

/// Text quoted in `"..."`, `` `...` ``, `'...'` or curly quotes becomes `"…"`. An
/// apostrophe inside a word isn't a quote, and a quote with no end on its line stays.
fn drop_quoted(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        let close = match c {
            '"' => Some('"'),
            '`' => Some('`'),
            '\'' => Some('\''),
            '\u{201c}' => Some('\u{201d}'),
            '\u{2018}' => Some('\u{2019}'),
            '\u{00ab}' => Some('\u{00bb}'),
            _ => None,
        };
        let Some(close) = close else {
            out.push(c);
            i += 1;
            continue;
        };
        if c == '\'' && i > 0 && chars[i - 1].is_alphanumeric() {
            out.push(c);
            i += 1;
            continue;
        }
        let mut j = i + 1;
        let mut end = None;
        while j < chars.len() && chars[j] != '\n' {
            if chars[j] == '\\' {
                j += 2;
                continue;
            }
            if chars[j] == close && !(close == '\'' && chars.get(j + 1).is_some_and(|n| n.is_alphanumeric())) {
                end = Some(j);
                break;
            }
            j += 1;
        }
        match end {
            Some(e) => {
                out.push_str("\"\u{2026}\"");
                i = e + 1;
            }
            None => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// A file type worth keeping the name of: where the app's own code broke.
fn is_code_file(name: &str) -> bool {
    let ext = name.split(':').next().unwrap_or(name).rsplit('.').next().unwrap_or("");
    matches!(ext, "rs" | "ts" | "tsx" | "js" | "jsx" | "mjs")
}

fn path_end(chars: &[char], from: usize) -> usize {
    let stop = |c: char| matches!(c, '"' | '\'' | '`' | '<' | '>' | '|' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '\n' | '\r' | '\t');
    let mut i = from;
    loop {
        while i < chars.len() && !chars[i].is_whitespace() && !stop(chars[i]) {
            i += 1;
        }
        // A space inside a folder name: goes on when the next word is more path.
        if i < chars.len() && chars[i] == ' ' {
            let mut j = i + 1;
            let mut has_sep = false;
            while j < chars.len() && !chars[j].is_whitespace() && !stop(chars[j]) {
                has_sep |= matches!(chars[j], '/' | '\\');
                j += 1;
            }
            if has_sep {
                i = j;
                continue;
            }
        }
        return i;
    }
}

fn push_path(out: &mut String, path: &str) {
    out.push_str(PATH);
    let last = path.rsplit(['/', '\\']).next().unwrap_or("");
    if is_code_file(last) {
        out.push('/');
        out.push_str(last);
    } else if let Some((_, position)) = last.split_once(':') {
        // Keep `:12:3`, drop what could be a name.
        if position.chars().all(|c| c.is_ascii_digit() || c == ':') {
            out.push(':');
            out.push_str(position);
        }
    }
}

/// Hosts whose URL paths say nothing private: this product, and the app's own pages.
fn url_path_is_ours(host: &str) -> bool {
    let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    host == "localhost"
        || host == "127.0.0.1"
        || host == "tauri.localhost"
        || host == "cyberneurova.ai"
        || host.ends_with(".cyberneurova.ai")
}

/// Windows paths, UNC paths, Unix paths and `file:` URLs become `<path>`, other sites'
/// URLs lose everything after the host. A route like `/api/oauth/v1/models` stays.
fn drop_paths(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        let prev = i.checked_sub(1).map(|p| chars[p]);
        let boundary = prev.is_none_or(|p| !(p.is_alphanumeric() || matches!(p, '_' | '.' | '-' | '/' | '\\' | ':' | '~')));

        // scheme://
        if c.is_ascii_alphabetic() && prev.is_none_or(|p| !p.is_ascii_alphanumeric()) {
            let mut j = i;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || matches!(chars[j], '+' | '-' | '.')) {
                j += 1;
            }
            if chars.get(j) == Some(&':') && chars.get(j + 1) == Some(&'/') && chars.get(j + 2) == Some(&'/') {
                let scheme: String = chars[i..j].iter().collect();
                let body_start = j + 3;
                let mut end = body_start;
                while end < chars.len() && is_url_char(chars[end]) {
                    end += 1;
                }
                let body: String = chars[body_start..end].iter().collect();
                if scheme.eq_ignore_ascii_case("file") {
                    push_path(&mut out, &body);
                } else {
                    let host = body.split('/').next().unwrap_or("");
                    if scheme.eq_ignore_ascii_case("tauri") || url_path_is_ours(host) {
                        out.push_str(&scheme);
                        out.push_str("://");
                        out.push_str(&body);
                    } else {
                        out.push_str(&scheme);
                        out.push_str("://");
                        out.push_str(host);
                        if body.len() > host.len() {
                            out.push_str("/\u{2026}");
                        }
                    }
                }
                i = end;
                continue;
            }
        }

        // C:\... or C:/...
        if c.is_ascii_alphabetic()
            && boundary
            && chars.get(i + 1) == Some(&':')
            && matches!(chars.get(i + 2), Some('\\') | Some('/'))
        {
            let end = path_end(&chars, i + 3);
            let path: String = chars[i..end].iter().collect();
            push_path(&mut out, &path);
            i = end;
            continue;
        }
        // \\server\share
        if c == '\\' && chars.get(i + 1) == Some(&'\\') && boundary {
            let end = path_end(&chars, i + 2);
            let path: String = chars[i..end].iter().collect();
            push_path(&mut out, &path);
            i = end;
            continue;
        }
        // ~/... and /a/b
        if (c == '~' && chars.get(i + 1) == Some(&'/') && boundary) || (c == '/' && boundary) {
            let start = if c == '~' { i + 2 } else { i + 1 };
            let end = path_end(&chars, start);
            let path: String = chars[i..end].iter().collect();
            let segments = path.split('/').filter(|p| !p.is_empty() && *p != "~").count();
            let first_is_word = chars.get(start).is_some_and(|f| f.is_alphanumeric() || matches!(f, '.' | '_' | '-'));
            if first_is_word && (c == '~' || segments >= 2) && !path.starts_with("/api/") {
                push_path(&mut out, &path);
                i = end;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

fn drop_home(s: &str, home: Option<&str>) -> String {
    let Some(home) = home.filter(|h| !h.is_empty()) else { return s.to_string() };
    let mut out = s.replace(home, "~");
    let forward = home.replace('\\', "/");
    if forward != home {
        out = out.replace(&forward, "~");
    }
    out
}

fn home_dir_text() -> Option<String> {
    dirs::home_dir().map(|h| h.to_string_lossy().into_owned())
}

/// [`for_report`] with the home folder given, so a test can choose one.
pub fn for_report_with_home(s: &str, home: Option<&str>) -> String {
    let safe = secrets(s);
    let unquoted = drop_quoted(&safe);
    drop_paths(&drop_home(&unquoted, home))
}

/// What an automatic error or crash report may carry: no tokens, no folders, no home
/// directory, no quoted text. The one function every automatic report goes through
/// (`api::diagnostics`), so the Rust and frontend reporters can't drift apart.
pub fn for_report(s: &str) -> String {
    for_report_with_home(s, home_dir_text().as_deref())
}

/// A log tail the user chose to send: older lines may predate the logger's own
/// scrubbing, so secrets go again, and the home folder reads as `~`.
pub fn for_log_tail(s: &str) -> String {
    s.lines()
        .map(|line| drop_home(&secrets(line), home_dir_text().as_deref()))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_never_reach_a_log_line() {
        let s = secrets("sent cnat_ABCdef123-xyz and cnhk_987.zzz ok");
        assert_eq!(s, "sent [redacted] and [redacted] ok");
        assert_eq!(secrets("Authorization: Bearer abc.def-123"), "Authorization: Bearer [redacted]");
        assert_eq!(secrets("header bearer  QQQ1"), "header bearer [redacted]");
        assert!(!secrets("HTTP api_key=sk-12345 done").contains("sk-12345"));
        assert!(!secrets(r#"{"token": "abc12345xyz9"}"#).contains("abc12345xyz9"));
        assert!(!secrets("password=hunter2").contains("hunter2"));
    }

    #[test]
    fn plain_lines_are_left_alone() {
        for line in [
            "[send_message] surface=code chat_id=Some(abc) seed_turns=3",
            "the bearer token was refused",
            "token: expired",
            "key: not found",
            "обычная строка без секретов",
            "日本語のログ行です",
        ] {
            assert_eq!(secrets(line), line);
        }
        assert!(matches!(secrets("nothing here"), Cow::Borrowed(_)));
    }

    #[test]
    fn url_queries_are_gone_and_the_page_stays() {
        assert_eq!(
            secrets("WebFetch url=https://site.example/a/b?token=abc&x=1 done"),
            "WebFetch url=https://site.example/a/b?\u{2026} done"
        );
        assert_eq!(redact_url("https://x.example/p#frag"), "https://x.example/p?\u{2026}");
        assert_eq!(redact_url("https://x.example/p"), "https://x.example/p");
    }

    #[test]
    fn non_latin_text_survives_and_never_panics() {
        for s in [
            "ключ=значение и токен=секрет",
            "key=значение日本語",
            "\u{4e16}\u{754c} Bearer \u{4e16}\u{754c}",
            "https://例え.テスト/パス?値=秘密 終わり",
            "cnat_\u{4e16}\u{754c}",
            "\u{1F600}key:\u{1F600}",
        ] {
            let _ = secrets(s);
            let _ = for_report_with_home(s, Some("/home/\u{4e16}"));
        }
        assert!(!secrets("https://例え.テスト/パス?値=秘密").contains("秘密"));
        assert!(!secrets("key=значение").contains("значение"));
    }

    #[test]
    fn a_report_loses_windows_paths() {
        let out = for_report_with_home(
            r"couldn't open C:\Users\Иван Петров\Documents\plan.docx for reading",
            None,
        );
        assert_eq!(out, "couldn't open <path> for reading");
        assert_eq!(for_report_with_home(r"failed at D:/work/app/server.log", None), "failed at <path>");
        assert_eq!(for_report_with_home(r"\\nas\share\deep\x.txt gone", None), "<path> gone");
    }

    #[test]
    fn a_report_loses_unix_paths_and_the_home_folder() {
        assert_eq!(
            for_report_with_home("read /home/kevin/secret/notes.txt failed", None),
            "read <path> failed"
        );
        assert_eq!(for_report_with_home("~/projects/x/y.md missing", None), "<path> missing");
        // The home folder goes even when the rest isn't a path of its own.
        assert_eq!(for_report_with_home("in /home/ann today", Some("/home/ann")), "in ~ today");
        assert_eq!(
            for_report_with_home(r"open C:\Users\Ann B\x.txt", Some(r"C:\Users\Ann B")),
            r"open ~\x.txt"
        );
        // A route isn't a folder.
        assert_eq!(for_report_with_home("POST /api/oauth/v1/chats 500", None), "POST /api/oauth/v1/chats 500");
    }

    #[test]
    fn a_report_keeps_where_the_code_broke() {
        assert_eq!(
            for_report_with_home(r"at C:\Users\me\.cargo\registry\tokio\src\runtime.rs:12:3", None),
            "at <path>/runtime.rs:12:3"
        );
        assert_eq!(
            for_report_with_home("at App (tauri://localhost/assets/index-abc.js:1:200)", None),
            "at App (tauri://localhost/assets/index-abc.js:1:200)"
        );
        assert_eq!(for_report_with_home("at file:///C:/Users/me/app/a.txt", None), "at <path>");
        assert_eq!(for_report_with_home("crates/cn_core/src/engine/mod.rs:12:3", None), "crates/cn_core/src/engine/mod.rs:12:3");
    }

    #[test]
    fn a_report_loses_other_sites_paths() {
        assert_eq!(
            for_report_with_home("fetch https://github.com/me/private?x=1 failed", None),
            "fetch https://github.com/\u{2026} failed"
        );
        assert_eq!(
            for_report_with_home("GET https://cyberneurova.ai/api/oauth/v1/me: 401", None),
            "GET https://cyberneurova.ai/api/oauth/v1/me: 401"
        );
    }

    #[test]
    fn a_report_loses_quoted_text() {
        assert_eq!(
            for_report_with_home(r#"expected value, got "mon mot de passe" here"#, None),
            "expected value, got \"\u{2026}\" here"
        );
        assert_eq!(
            for_report_with_home("byte index 3 is inside 'é' of `日本語のテキスト`", None),
            "byte index 3 is inside \"\u{2026}\" of \"\u{2026}\""
        );
        // An apostrophe isn't a quote.
        assert_eq!(for_report_with_home("couldn't find it, don't retry", None), "couldn't find it, don't retry");
        // A quote that never closes on its line stays.
        assert_eq!(for_report_with_home("left open \" here", None), "left open \" here");
    }

    #[test]
    fn a_report_loses_tokens_too() {
        let out = for_report_with_home("401 for cnat_abcdef with Bearer xyz123", None);
        assert!(!out.contains("abcdef") && !out.contains("xyz123"), "{out}");
    }

    #[test]
    fn a_log_tail_keeps_its_lines_and_loses_secrets() {
        let out = for_log_tail("[INFO] a: one cnat_abc\n[INFO] b: two");
        assert_eq!(out, "[INFO] a: one [redacted]\n[INFO] b: two");
    }
}
