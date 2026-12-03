//! What a background command prints, for the Background card: live while it runs
//! and readable after it ends.
//!
//! The readers in `tools/shell_exec.rs` feed raw pipe bytes in as they arrive, so
//! this covers everything those pipes carry: this computer, WSL, SSH and containers
//! alike. Separate from what the model gets (`CappedOutput`, whole at the end): this
//! one is a rolling tail a reader can follow with a cursor.

use std::sync::Mutex;

/// The text kept per job. A long build's end is what matters; 256 KiB is several
/// thousand lines, the same as the model's own cap on one command's output.
pub const LOG_KEEP_BYTES: usize = 256 * 1024;

/// How far past [`LOG_KEEP_BYTES`] the buffer may grow before it's cut, so a chatty
/// command isn't moving a quarter of a megabyte on every line.
const TRIM_SLACK_BYTES: usize = LOG_KEEP_BYTES / 4;

/// How far past the cut to look for a line start, so the kept text starts cleanly.
const LINE_START_LOOKAHEAD: usize = 4 * 1024;

/// Which pipe a chunk came from: each carries its own half-read character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogStream {
    Out,
    Err,
}

/// One read of a job's log.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobLogRead {
    pub text: String,
    /// Where `text` starts, counted in bytes of everything the job has printed. More
    /// than the `since` asked for means the output between them is gone.
    pub start: u64,
    /// Where `text` ends: the `since` for the next read, and the total printed so far.
    pub next: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Escape {
    #[default]
    None,
    /// Just after ESC.
    Start,
    /// In `ESC [ ...`, up to its final letter.
    Csi,
    /// In `ESC ] ...` (a window title, a link), up to BEL or `ESC \`.
    Osc,
    /// ESC seen inside an OSC.
    OscEnd,
}

/// Bytes to clean text, one stream's state carried between chunks.
#[derive(Debug, Default)]
struct Decoder {
    /// The start of a character whose rest hasn't arrived. At most 3 bytes.
    carry: Vec<u8>,
    escape: Escape,
    /// A `\r` not yet known to be half of `\r\n`.
    pending_cr: bool,
}

impl Decoder {
    fn feed(&mut self, bytes: &[u8], out: &mut String) {
        let joined;
        let mut rest = if self.carry.is_empty() {
            bytes
        } else {
            joined = [self.carry.as_slice(), bytes].concat();
            self.carry.clear();
            joined.as_slice()
        };
        loop {
            match std::str::from_utf8(rest) {
                Ok(s) => return self.clean(s, out),
                Err(e) => {
                    let (good, bad) = rest.split_at(e.valid_up_to());
                    self.clean(std::str::from_utf8(good).unwrap_or_default(), out);
                    match e.error_len() {
                        // Not UTF-8 at all (a console code page): say so, carry on.
                        Some(n) => {
                            self.clean("\u{FFFD}", out);
                            rest = &bad[n..];
                        }
                        None => {
                            self.carry = bad.to_vec();
                            return;
                        }
                    }
                }
            }
        }
    }

    /// The stream ended: what's left will never be completed.
    fn flush(&mut self, out: &mut String) {
        if !self.carry.is_empty() {
            self.carry.clear();
            self.clean("\u{FFFD}", out);
        }
        if std::mem::take(&mut self.pending_cr) {
            out.push('\n');
        }
        self.escape = Escape::None;
    }

    fn clean(&mut self, s: &str, out: &mut String) {
        for c in s.chars() {
            match self.escape {
                Escape::None => {}
                Escape::Start => {
                    self.escape = match c {
                        '[' => Escape::Csi,
                        ']' => Escape::Osc,
                        _ => Escape::None,
                    };
                    continue;
                }
                Escape::Csi => {
                    if ('\u{40}'..='\u{7e}').contains(&c) {
                        self.escape = Escape::None;
                    }
                    continue;
                }
                Escape::Osc => {
                    self.escape = match c {
                        '\u{7}' => Escape::None,
                        '\u{1b}' => Escape::OscEnd,
                        _ => Escape::Osc,
                    };
                    continue;
                }
                Escape::OscEnd => {
                    self.escape = if c == '\\' { Escape::None } else { Escape::Osc };
                    continue;
                }
            }
            if std::mem::take(&mut self.pending_cr) && c != '\n' {
                out.push('\n');
            }
            match c {
                '\r' => self.pending_cr = true,
                '\u{1b}' => self.escape = Escape::Start,
                // NULs too: wsl.exe prints its own messages in UTF-16.
                '\n' | '\t' => out.push(c),
                c if c.is_control() => {}
                c => out.push(c),
            }
        }
    }
}

#[derive(Debug, Default)]
struct Inner {
    /// The tail of the output. Starts on a character boundary.
    text: String,
    /// How much output was cut from the front of `text`.
    dropped: u64,
    out: Decoder,
    err: Decoder,
}

impl Inner {
    fn trim(&mut self) {
        if self.text.len() <= LOG_KEEP_BYTES + TRIM_SLACK_BYTES {
            return;
        }
        let mut cut = self.text.len() - LOG_KEEP_BYTES;
        while !self.text.is_char_boundary(cut) {
            cut += 1;
        }
        let window = &self.text.as_bytes()[cut..(cut + LINE_START_LOOKAHEAD).min(self.text.len())];
        if let Some(i) = window.iter().position(|b| *b == b'\n') {
            // Just after a newline is always a boundary.
            cut += i + 1;
        }
        self.text.drain(..cut);
        self.dropped += cut as u64;
    }
}

/// One job's log. Shared between its readers (feeding) and the host (reading).
#[derive(Debug, Default)]
pub struct JobLog(Mutex<Inner>);

impl JobLog {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Raw bytes off a pipe, in any size of chunk.
    pub fn push(&self, stream: LogStream, bytes: &[u8]) {
        let mut g = self.lock();
        let Inner { text, out, err, .. } = &mut *g;
        match stream {
            LogStream::Out => out.feed(bytes, text),
            LogStream::Err => err.feed(bytes, text),
        }
        g.trim();
    }

    /// One pipe reached its end.
    pub fn end_stream(&self, stream: LogStream) {
        let mut g = self.lock();
        let Inner { text, out, err, .. } = &mut *g;
        match stream {
            LogStream::Out => out.flush(text),
            LogStream::Err => err.flush(text),
        }
    }

    /// A line of the app's own (a restart), on a line of its own.
    pub fn note(&self, line: &str) {
        self.end_stream(LogStream::Out);
        self.end_stream(LogStream::Err);
        let mut g = self.lock();
        if !g.text.is_empty() && !g.text.ends_with('\n') {
            g.text.push('\n');
        }
        g.text.push_str(line);
        g.text.push('\n');
        g.trim();
    }

    /// The job is over, and a reader that was stopped may have left bytes behind.
    pub(crate) fn close(&self) {
        self.end_stream(LogStream::Out);
        self.end_stream(LogStream::Err);
    }

    pub(crate) fn is_empty(&self) -> bool {
        let g = self.lock();
        g.dropped == 0 && g.text.is_empty()
    }

    /// What was printed after `since`, at most the last `max` bytes of it.
    pub fn read(&self, since: u64, max: usize) -> JobLogRead {
        let g = self.lock();
        let next = g.dropped + g.text.len() as u64;
        let newest_allowed = next.saturating_sub(max.min(LOG_KEEP_BYTES + TRIM_SLACK_BYTES) as u64);
        let start = since.max(g.dropped).max(newest_allowed).min(next);
        let mut at = (start - g.dropped) as usize;
        while !g.text.is_char_boundary(at) {
            at += 1;
        }
        JobLogRead { text: g.text[at..].to_string(), start: g.dropped + at as u64, next }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(log: &JobLog) -> String {
        log.read(0, usize::MAX).text
    }

    #[test]
    fn a_character_split_across_chunks_survives() {
        let text = "日本語 Кириллица العربية 😀 end\n";
        for size in 1..=7 {
            let log = JobLog::default();
            for chunk in text.as_bytes().chunks(size) {
                log.push(LogStream::Out, chunk);
            }
            log.close();
            assert_eq!(all(&log), text, "chunks of {size}");
        }
    }

    /// Two pipes writing at once: one's half character isn't finished by the other.
    #[test]
    fn each_stream_carries_its_own_half_character() {
        let log = JobLog::default();
        let (a, b) = ("語".as_bytes(), "é".as_bytes());
        log.push(LogStream::Out, &a[..1]);
        log.push(LogStream::Err, &b[..1]);
        log.push(LogStream::Out, &a[1..]);
        log.push(LogStream::Err, &b[1..]);
        log.close();
        assert_eq!(all(&log), "語é");
    }

    #[test]
    fn bytes_that_are_not_utf8_do_not_lose_the_rest() {
        let log = JobLog::default();
        log.push(LogStream::Out, b"caf\xe9 ok\n");
        log.push(LogStream::Out, b"cut \xe8\xaa");
        log.close();
        assert_eq!(all(&log), "caf\u{FFFD} ok\ncut \u{FFFD}");
    }

    #[test]
    fn colours_and_carriage_returns_are_cleaned_across_chunks() {
        let log = JobLog::default();
        for chunk in ["\u{1b}[3", "2mgreen\u{1b}", "[0m\r", "\n10%\r20%\r", "\n\u{1b}]0;title\u{7}after\0\n"] {
            log.push(LogStream::Out, chunk.as_bytes());
        }
        log.close();
        assert_eq!(all(&log), "green\n10%\n20%\nafter\n");
    }

    /// However much is printed, the log stays near its cap, keeps the end, and starts
    /// on a whole character.
    #[test]
    fn the_log_is_bounded_and_keeps_the_end() {
        let log = JobLog::default();
        let line = "語".repeat(300) + "\n";
        let mut printed = 0u64;
        for _ in 0..20_000 {
            log.push(LogStream::Out, line.as_bytes());
            printed += line.len() as u64;
            assert!(log.lock().text.len() <= LOG_KEEP_BYTES + TRIM_SLACK_BYTES + line.len());
        }
        log.push(LogStream::Out, "the end\n".as_bytes());
        printed += 8;
        let r = log.read(0, usize::MAX);
        assert!(r.start > 0, "earlier output was dropped, and the read says so");
        assert_eq!(r.next, printed);
        assert!(r.text.starts_with('語') && r.text.ends_with("the end\n"));
    }

    /// One enormous line with no newline in it can't dodge the cap.
    #[test]
    fn one_long_line_is_bounded_too() {
        let log = JobLog::default();
        for _ in 0..100 {
            log.push(LogStream::Out, "語".repeat(10_000).as_bytes());
        }
        let g = log.lock();
        assert!(g.text.len() <= LOG_KEEP_BYTES + TRIM_SLACK_BYTES);
        assert!(g.text.starts_with('語'));
    }

    #[test]
    fn a_reader_follows_with_a_cursor() {
        let log = JobLog::default();
        log.push(LogStream::Out, b"one\n");
        let a = log.read(0, 1024);
        assert_eq!((a.text.as_str(), a.start, a.next), ("one\n", 0, 4));
        assert_eq!(log.read(a.next, 1024).text, "", "nothing new");
        log.push(LogStream::Out, b"two\n");
        let b = log.read(a.next, 1024);
        assert_eq!((b.text.as_str(), b.start, b.next), ("two\n", 4, 8));
        assert_eq!(log.read(99, 1024).next, 8, "a cursor past the end is harmless");
        assert_eq!(log.read(99, 1024).text, "");
    }

    /// A small read asks for the END, and never starts mid-character.
    #[test]
    fn a_short_read_takes_the_tail_on_a_character_boundary() {
        let log = JobLog::default();
        log.push(LogStream::Out, "語語語".as_bytes());
        let r = log.read(0, 4);
        assert_eq!(r.text, "語");
        assert_eq!((r.start, r.next), (6, 9));
    }

    #[test]
    fn a_note_starts_its_own_line() {
        let log = JobLog::default();
        log.push(LogStream::Out, b"half a line");
        log.note("--- 1 ---");
        log.push(LogStream::Out, b"again\n");
        assert_eq!(all(&log), "half a line\n--- 1 ---\nagain\n");
    }
}
