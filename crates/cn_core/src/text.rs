//! UTF-8-safe slicing helpers.
//!
//!
//! Found by the agent itself while reviewing this codebase: `adb_shell.rs` and
//! `run_tests.rs` both capped tool output with raw byte slices —
//!
//! ```ignore
//! let head = &s[..OUTPUT_CAP_BYTES / 2];
//! let tail = &s[s.len() - OUTPUT_CAP_BYTES / 2..];
//! ```
//!
//! — which panics on any output over 128 KB whose cut lands mid-character. Test
//! output and `adb` device logs routinely carry non-ASCII.
//!
//! `auth::inference` has its own private `floor_char_boundary` predating this
//! module; it is deliberately left alone (well-tested code on a hot path).

/// Largest index `<= max_bytes` that is a char boundary — for taking a PREFIX.
///
/// Returns the whole string when it already fits.
pub(crate) fn floor_char_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Smallest index `>= from_byte` that is a char boundary — for taking a SUFFIX.
///
/// The mirror of [`floor_char_boundary`]: a tail slice indexes from the START of
/// the range, so the index must round UP to stay inside the string. Rounding down
/// here would reintroduce the panic it exists to prevent.
pub(crate) fn ceil_char_boundary(s: &str, from_byte: usize) -> &str {
    if from_byte == 0 {
        return s;
    }
    if from_byte >= s.len() {
        return "";
    }
    let mut start = from_byte;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

/// Does a file's first bytes look BINARY? A NUL byte, or bytes that aren't UTF-8.
///
/// A sniff of the first N bytes usually ends mid-file, so a multibyte character
/// cut at the edge is not evidence of anything: a Chinese or Russian source file
/// whose character straddled byte 4096 used to read as "binary", and Grep then
/// skipped it. A UTF-16 file (BOM first) is text too, see [`decode_text`].
pub(crate) fn looks_binary(head: &[u8]) -> bool {
    if is_utf16(head).is_some() {
        return false;
    }
    if head.contains(&0) {
        return true;
    }
    match std::str::from_utf8(head) {
        Ok(_) => false,
        // `error_len() == None`: the bytes stop partway through a character.
        Err(e) => e.error_len().is_some(),
    }
}

/// `Some(little_endian)` when `bytes` start with a UTF-16 byte-order mark.
fn is_utf16(bytes: &[u8]) -> Option<bool> {
    match bytes {
        [0xFF, 0xFE, ..] => Some(true),
        [0xFE, 0xFF, ..] => Some(false),
        _ => None,
    }
}

/// A text file's contents as a String: UTF-8 (lossy on a stray bad byte), or
/// UTF-16 when it starts with a byte-order mark (Windows tools write these:
/// PowerShell's `>` redirect, regedit exports, some .csproj/.sln files).
pub(crate) fn decode_text(bytes: &[u8]) -> String {
    if let Some(le) = is_utf16(bytes) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) })
            .collect();
        return String::from_utf16_lossy(&units);
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => String::from_utf8_lossy(bytes).into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The concrete panic: a 3-byte char straddling the cut.
    #[test]
    fn floor_never_splits_a_multibyte_char() {
        let s = "日本語テキスト";
        for n in 0..=s.len() {
            let out = floor_char_boundary(s, n); // must not panic
            assert!(s.starts_with(out));
        }
    }

    #[test]
    fn ceil_never_splits_a_multibyte_char() {
        let s = "日本語テキスト";
        for n in 0..=s.len() {
            let out = ceil_char_boundary(s, n); // must not panic
            assert!(s.ends_with(out));
        }
    }

    /// The two must compose the way the truncation sites use them: a head and a
    /// tail that together stay inside the original string.
    #[test]
    fn head_and_tail_compose_without_panicking() {
        let s = "αβγδεζηθικλμνξοπρστυφχψω".repeat(4);
        let cap = 25; // deliberately odd, lands mid-char
        let head = floor_char_boundary(&s, cap);
        let tail = ceil_char_boundary(&s, s.len() - cap);
        assert!(s.starts_with(head));
        assert!(s.ends_with(tail));
    }

    #[test]
    fn short_strings_pass_through_unchanged() {
        assert_eq!(floor_char_boundary("hi", 100), "hi");
        assert_eq!(ceil_char_boundary("hi", 0), "hi");
    }

    #[test]
    fn ceil_past_the_end_is_empty_not_a_panic() {
        assert_eq!(ceil_char_boundary("hi", 99), "");
    }

    #[test]
    fn ascii_is_exact() {
        assert_eq!(floor_char_boundary("abcdef", 3), "abc");
        assert_eq!(ceil_char_boundary("abcdef", 3), "def");
    }

    /// A 4-byte emoji is the worst case for both directions.
    #[test]
    fn emoji_boundaries_hold() {
        let s = "🙂🙃🙂🙃";
        for n in 0..=s.len() {
            assert!(s.starts_with(floor_char_boundary(s, n)));
            assert!(s.ends_with(ceil_char_boundary(s, n)));
        }
    }
    #[test]
    fn a_character_cut_at_the_sniff_edge_is_still_text() {
        let mut s = "a".repeat(4095);
        s.push('\u{4e2d}'); // 3 bytes: two of them fall past byte 4096
        let head = &s.as_bytes()[..4096];
        assert!(!looks_binary(head), "a cut character read as binary");
        assert!(looks_binary(b"ab\x00cd"), "a NUL is binary");
        assert!(looks_binary(b"ab\xffcd"), "an invalid byte mid-text is binary");
    }

    #[test]
    fn utf16_files_read_as_text() {
        let mut le = vec![0xFF, 0xFE];
        for u in "h\u{e9}llo".encode_utf16() {
            le.extend_from_slice(&u.to_le_bytes());
        }
        assert!(!looks_binary(&le), "UTF-16 has NULs but is text");
        assert_eq!(decode_text(&le), "h\u{e9}llo");
        let mut be = vec![0xFE, 0xFF];
        for u in "ok".encode_utf16() {
            be.extend_from_slice(&u.to_be_bytes());
        }
        assert_eq!(decode_text(&be), "ok");
        assert_eq!(decode_text("plain".as_bytes()), "plain");
    }
}
