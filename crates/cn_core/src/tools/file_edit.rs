//! `FileEdit` tool — apply a string-replacement edit to a file
//! on the user's machine.
//!
//! Find-and-replace style edit, matching Claude Code's `Edit` tool
//! semantics. Two key constraints carried over from that design:
//!
//! 1. The `old_string` must be **unique** in the file — a single
//!    occurrence. If it appears 0 or >1 times we refuse, because
//!    the model's intent is ambiguous otherwise.
//! 2. The model can opt into `replace_all: true` to replace every
//!    occurrence (renaming a variable across a file is the
//!    classic case).
//!
//! ## Edit modes
//!
//!
//! # Behavior
//!
//! - **`old_string`** must match exactly (whitespace + indentation
//!   significant). Reads the file fresh each call to avoid stale
//!   state.
//! - **`new_string`** can be any length (including empty for
//!   deletion). No interpretation of escape sequences — pass
//!   `"\n"` as a literal newline character.
//! - Returns `{path, replacements, bytes_before, bytes_after}` so
//!   the model can confirm the edit landed.
//!
//! # Cap
//!
//! Same 4 MB output cap as `FileWrite` after applying the edit.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::{Tool, ToolResult};

const HARD_MAX_BYTES: usize = 4 * 1024 * 1024;

pub struct FileEdit;

impl FileEdit {
    pub fn new() -> Self {
        Self
    }
}

impl Default for FileEdit {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileEditArgs {
    path: String,
    /// String to search for in the file (string-match mode). Required
    /// unless `start_line` + `end_line` are provided for line-range
    /// mode, in which case this MUST be empty.
    #[serde(default)]
    old_string: String,
    new_string: String,
    /// Replace every occurrence rather than requiring uniqueness.
    /// Default false. Only meaningful in string-match mode.
    #[serde(default, deserialize_with = "super::lenient::boolean")]
    replace_all: bool,
    #[serde(default)]
    start_line: Option<u32>,
    #[serde(default)]
    end_line: Option<u32>,
}

#[async_trait::async_trait]
impl Tool for FileEdit {
    fn name(&self) -> &'static str {
        "FileEdit"
    }

    fn description(&self) -> &'static str {
        "Apply an edit to a file. Two modes: \
         (1) string-match — pass old_string + new_string (default; old_string must be unique unless replace_all:true); \
         (2) line-range — pass start_line + end_line (1-indexed, inclusive) with empty old_string, the named lines are replaced with new_string. \
         Prefer string-match — line numbers shift after other edits. Whitespace + indentation always matter."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"path": "<absolute>", "old_string": "<exact text or empty for line-range>", "new_string": "<replacement>", "replace_all": false, "start_line": null, "end_line": null}"#
    }

    fn parameters(&self) -> serde_json::Value {
        // Mixed types: replace_all is boolean, start_line/end_line are integers.
        serde_json::json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute path of the file to edit"},
                "old_string": {"type": "string", "description": "Exact text to replace (empty for line-range mode)"},
                "new_string": {"type": "string", "description": "Replacement text"},
                "replace_all": {"type": "boolean", "description": "Replace every occurrence (optional)"},
                "start_line": {"type": "integer", "description": "1-indexed start line for line-range mode (optional)"},
                "end_line": {"type": "integer", "description": "1-indexed end line, inclusive (optional)"}
            },
            "required": ["path", "new_string"],
            "additionalProperties": false
        })
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let mut parsed: FileEditArgs = match serde_json::from_value(args.clone()) {
            Ok(p) => p,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("invalid args: {e}"),
                        "args_received": args,
                    }),
                };
            }
        };

        let path_str = parsed.path.trim().to_string();
        if path_str.is_empty() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({"error": "empty 'path' arg"}),
            };
        }
        let line_range_mode = parsed.old_string.is_empty()
            && parsed.start_line.is_some()
            && parsed.end_line.is_some();
        if !line_range_mode && !parsed.old_string.is_empty() && parsed.old_string == parsed.new_string {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": "old_string and new_string are identical, so this edit would change nothing.",
                    "hint": "Read the file again for the text it has now, then put the CHANGED text in new_string.",
                }),
            };
        }
        if parsed.old_string.is_empty() && !line_range_mode {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": "empty 'old_string' (would match everywhere). \
                              For line-range mode, also provide start_line + end_line."
                }),
            };
        }
        if !parsed.old_string.is_empty()
            && (parsed.start_line.is_some() || parsed.end_line.is_some())
        {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": "ambiguous edit: 'old_string' AND line-range both set. \
                              Pick ONE mode."
                }),
            };
        }
        // A relative path is the run's folder, like the approval check assumes
        // (not the app's own working directory, where it used to land).
        let path = crate::tool_cwd::resolve(&path_str);
        // Held to the end of this call: another agent's write to this file waits
        // (see `file_lock`).
        let _file_lock = super::file_lock::lock(&path).await;

        // Read the file fresh — never act on stale state.
        let original = match crate::environment::fs::read_to_string(&path).await {
            Ok(s) => s,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("read failed: {e}"),
                        "path": path_str,
                    }),
                };
            }
        };

        if line_range_mode {
            return self
                .run_line_range(path_str, path, original, parsed)
                .await;
        }

        // A CRLF file stays CRLF. Models write "\n": the edit used to leave the
        // file with mixed line endings, and a multi-line old_string quoted with
        // "\n" never matched exactly (only the whitespace-tolerant fallback saved it).
        if is_crlf(&original) {
            parsed.old_string = to_crlf(&parsed.old_string);
            parsed.new_string = to_crlf(&parsed.new_string);
        }

        // old_string copied from a numbered FileRead with its "  42\t" prefixes still
        // on: drop them (and new_string's, when it has them too) if that is what
        // matches the file.
        if count_occurrences(&original, &parsed.old_string) == 0 {
            if let Some(old) = strip_line_numbers(&parsed.old_string) {
                if count_occurrences(&original, &old) > 0 {
                    parsed.old_string = old;
                    if let Some(new) = strip_line_numbers(&parsed.new_string) {
                        parsed.new_string = new;
                    }
                }
            }
        }

        // Count exact occurrences to enforce the uniqueness rule.
        let occurrences = count_occurrences(&original, &parsed.old_string);

        if occurrences > 1 && !parsed.replace_all {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!(
                        "old_string appears {occurrences} times — pass replace_all:true to swap all, or extend old_string to a unique passage"
                    ),
                    "path": path_str,
                    "occurrences": occurrences,
                }),
            };
        }

        if occurrences == 0 {
            // Exact match missed. The overwhelmingly common cause is a
            // stray trailing-whitespace or CRLF/LF difference inside a
            // multi-line block the model quoted from memory. Try a
            // whitespace-tolerant UNIQUE match and auto-recover. We only
            // do this for the single-replacement case — a fuzzy
            // replace_all would be too loose to trust.
            if !parsed.replace_all {
                if let Some((s, e)) =
                    find_ws_tolerant_unique(&original, &parsed.old_string)
                {
                    let mut new_content = String::with_capacity(
                        original.len() + parsed.new_string.len(),
                    );
                    new_content.push_str(&original[..s]);
                    new_content.push_str(&parsed.new_string);
                    new_content.push_str(&original[e..]);
                    let matched = original[s..e].to_string();
                    return self
                        .write_and_report(
                            path_str,
                            path,
                            original.len(),
                            new_content,
                            &matched,
                            &parsed.new_string,
                            1,
                            Some("whitespace-tolerant"),
                        )
                        .await;
                }
            }
            // Still nothing. Instead of a bare "not found", diagnose
            // exactly WHERE the model's text diverges from the file so it
            // can fix that one line instead of flailing with shell hacks.
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": "old_string not found in file",
                    "path": path_str,
                    "hint": diagnose_mismatch(&original, &parsed.old_string),
                    "old_string_preview": preview(&parsed.old_string, 120),
                }),
            };
        }

        // Exact unique match (or replace_all over multiple).
        let new_content = if parsed.replace_all {
            original.replace(&parsed.old_string, &parsed.new_string)
        } else {
            original.replacen(&parsed.old_string, &parsed.new_string, 1)
        };
        let replacements = if parsed.replace_all { occurrences } else { 1 };
        self.write_and_report(
            path_str,
            path,
            original.len(),
            new_content,
            &parsed.old_string,
            &parsed.new_string,
            replacements,
            None,
        )
        .await
    }
}

impl FileEdit {
    /// Shared write + success-report tail used by both the exact-match
    /// and the whitespace-tolerant recovery paths. `bytes_before` is the
    /// original file size; `old_string` is the text that was actually
    /// matched (the file's bytes for the tolerant path, so the diff card
    /// reflects reality). `matched_via` is surfaced in the result so the
    /// model/UI knows recovery kicked in.
    #[allow(clippy::too_many_arguments)]
    async fn write_and_report(
        &self,
        path_str: String,
        path: PathBuf,
        bytes_before: usize,
        new_content: String,
        old_string: &str,
        new_string: &str,
        replacements: usize,
        matched_via: Option<&str>,
    ) -> ToolResult {
        if new_content.len() > HARD_MAX_BYTES {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!(
                        "result over {} MB cap",
                        HARD_MAX_BYTES / 1024 / 1024
                    ),
                    "result_bytes": new_content.len(),
                }),
            };
        }

        if let Err(e) = crate::environment::fs::write(&path, new_content.as_bytes()).await {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("write failed: {e}"),
                    "path": path_str,
                }),
            };
        }

        log::info!(
            "[cyberneurova::tools::FileEdit] {} replacement(s) in {}{}",
            replacements,
            path.display(),
            matched_via
                .map(|m| format!(" (via {m} match)"))
                .unwrap_or_default(),
        );

        // Slice 68ab — line counts + per-replacement old/new snippets
        // for the chip-drawer diff card, capped at 8 KB each so even
        // pathological edits stay bounded in the ToolResult payload.
        const SNIPPET_CAP: usize = 8 * 1024;
        let old_lines_per = old_string.matches('\n').count() + 1;
        let new_lines_per = new_string.matches('\n').count() + 1;
        let lines_added = new_lines_per * replacements;
        let lines_removed = old_lines_per * replacements;
        let cap_str = |s: &str| -> String {
            if s.len() <= SNIPPET_CAP {
                s.to_string()
            } else {
                let cut: String = s.chars().take(SNIPPET_CAP).collect();
                format!("{cut}\n…[truncated]…")
            }
        };

        let mut data = serde_json::json!({
            "path": path_str,
            "replacements": replacements,
            "bytes_before": bytes_before,
            "bytes_after": new_content.len(),
            "lines_added": lines_added,
            "lines_removed": lines_removed,
            "old_string": cap_str(old_string),
            "new_string": cap_str(new_string),
        });
        if let Some(m) = matched_via {
            data["matched_via"] = serde_json::Value::String(m.to_string());
        }

        ToolResult {
            name: self.name().to_string(),
            ok: true,
            data,
        }
    }

    async fn run_line_range(
        &self,
        path_str: String,
        path: PathBuf,
        original: String,
        parsed: FileEditArgs,
    ) -> ToolResult {
        // SAFETY: line_range_mode was checked by the caller.
        let start = parsed.start_line.unwrap();
        let end = parsed.end_line.unwrap();
        if start == 0 || end == 0 {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": "start_line + end_line are 1-indexed; pass 1 for the first line",
                    "start_line": start,
                    "end_line": end,
                }),
            };
        }
        if end < start {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("end_line ({end}) < start_line ({start})"),
                }),
            };
        }
        // Split preserving trailing newline behavior. If the file ends
        // with '\n', `split('\n')` yields an extra empty string at the
        // end; we strip it so line counts match what users see in
        // editors, then re-add the trailing newline before write.
        let trailing_newline = original.ends_with('\n');
        let lines_owned: Vec<&str> = if trailing_newline {
            original.trim_end_matches('\n').split('\n').collect()
        } else {
            original.split('\n').collect()
        };
        let total = lines_owned.len() as u32;
        if start > total || end > total {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!(
                        "line range [{start}..{end}] out of bounds for {total}-line file"
                    ),
                    "file_lines": total,
                }),
            };
        }
        let start_idx = (start - 1) as usize;
        let end_idx = end as usize; // exclusive in our split-slice
        let removed_lines: Vec<&str> = lines_owned[start_idx..end_idx].to_vec();
        let removed_block = removed_lines.join("\n");
        let new_block_lines: Vec<&str> = parsed.new_string.split('\n').collect();

        let mut rebuilt: Vec<&str> = Vec::with_capacity(
            lines_owned.len() - removed_lines.len() + new_block_lines.len(),
        );
        rebuilt.extend(&lines_owned[..start_idx]);
        rebuilt.extend(&new_block_lines);
        rebuilt.extend(&lines_owned[end_idx..]);
        let mut new_content = rebuilt.join("\n");
        if trailing_newline {
            new_content.push('\n');
        }

        if new_content.len() > HARD_MAX_BYTES {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!(
                        "result over {} MB cap",
                        HARD_MAX_BYTES / 1024 / 1024
                    ),
                    "result_bytes": new_content.len(),
                }),
            };
        }

        if let Err(e) = crate::environment::fs::write(&path, new_content.as_bytes()).await {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("write failed: {e}"),
                    "path": path_str,
                }),
            };
        }

        log::info!(
            "[cyberneurova::tools::FileEdit] line-range [{start}..{end}] \
             replaced in {} ({} -> {} lines)",
            path.display(),
            removed_lines.len(),
            new_block_lines.len(),
        );

        const SNIPPET_CAP: usize = 8 * 1024;
        let cap = |s: &str| -> String {
            if s.len() <= SNIPPET_CAP {
                s.to_string()
            } else {
                let cut: String = s.chars().take(SNIPPET_CAP).collect();
                format!("{cut}\n\u{2026}[truncated]\u{2026}")
            }
        };

        ToolResult {
            name: self.name().to_string(),
            ok: true,
            data: serde_json::json!({
                "path": path_str,
                "mode": "line_range",
                "start_line": start,
                "end_line": end,
                "lines_removed": removed_lines.len(),
                "lines_added": new_block_lines.len(),
                "bytes_before": original.len(),
                "bytes_after": new_content.len(),
                // Diff-card fields. `old_string` = the removed block;
                // `new_string` = the replacement block. Same shape the
                // string-match path emits so the chip drawer renders
                // identically.
                "old_string": cap(&removed_block),
                "new_string": cap(&parsed.new_string),
            }),
        }
    }
}

/// Strip trailing whitespace (incl. a trailing CR) from a line so that
/// CRLF/LF and trailing-space differences don't defeat a match. Leading
/// whitespace (indentation) is preserved — it is semantically load-bearing,
/// so we never normalize it away.
fn norm_line(l: &str) -> &str {
    l.trim_end_matches([' ', '\t', '\r'])
}

/// When an exact `old_string` match fails, try to find a UNIQUE contiguous
/// run of lines in `original` that matches `old`'s lines after
/// per-line trailing-whitespace/CRLF normalization. Returns the byte range
/// `[start, end)` in `original` to replace, or `None` if there are zero or
/// multiple such runs (we never guess when it's ambiguous).
fn find_ws_tolerant_unique(original: &str, old: &str) -> Option<(usize, usize)> {
    // Split `old` into logical content lines, dropping the single trailing
    // empty line a trailing '\n' produces.
    let old_ends_nl = old.ends_with('\n');
    let mut old_lines: Vec<&str> = old.split('\n').collect();
    if old_ends_nl {
        old_lines.pop();
    }
    if old_lines.is_empty() {
        return None;
    }
    let old_norm: Vec<&str> = old_lines.iter().map(|l| norm_line(l)).collect();

    // Byte spans (content only, excluding the newline) for every line of
    // the original. A trailing '\n' yields a final empty span, matching
    // split('\n') semantics.
    let bytes = original.as_bytes();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut line_start = 0usize;
    for i in 0..=bytes.len() {
        if i == bytes.len() || bytes[i] == b'\n' {
            spans.push((line_start, i));
            line_start = i + 1;
        }
    }

    let k = old_norm.len();
    if k > spans.len() {
        return None;
    }
    let mut matches: Vec<usize> = Vec::new();
    for s in 0..=(spans.len() - k) {
        let all = (0..k).all(|j| {
            let (a, b) = spans[s + j];
            norm_line(&original[a..b]) == old_norm[j]
        });
        if all {
            matches.push(s);
            if matches.len() > 1 {
                return None; // ambiguous — refuse
            }
        }
    }
    let s = *matches.first()?;
    let start_byte = spans[s].0;
    let last_content_end = spans[s + k - 1].1;
    // If the model's old_string ended in a newline, swallow the newline
    // after the final matched line so the replacement mirrors an exact match.
    let end_byte = if old_ends_nl
        && last_content_end < bytes.len()
        && bytes[last_content_end] == b'\n'
    {
        last_content_end + 1
    } else {
        last_content_end
    };
    Some((start_byte, end_byte))
}

/// Build a precise, actionable hint about WHERE `old` diverges from
/// `original`, so the model can correct one line instead of re-quoting the
/// whole block (or flailing with shell read-hacks). Anchors on the first
/// non-blank line of `old`.
fn diagnose_mismatch(original: &str, old: &str) -> String {
    let old_lines: Vec<&str> = old.split('\n').collect();
    let anchor_idx = match old_lines.iter().position(|l| !norm_line(l).is_empty()) {
        Some(i) => i,
        None => return "old_string is blank or whitespace-only.".to_string(),
    };
    let anchor = norm_line(old_lines[anchor_idx]);
    let file_lines: Vec<&str> = original.split('\n').collect();
    let candidates: Vec<usize> = file_lines
        .iter()
        .enumerate()
        .filter(|(_, l)| norm_line(l) == anchor)
        .map(|(i, _)| i)
        .collect();

    if candidates.is_empty() {
        return format!(
            "the first line of your old_string (`{}`) doesn't appear anywhere in the file. \
             Re-read the region with FileRead and copy the exact text.",
            preview(anchor, 80)
        );
    }

    // Pick the candidate that matches the most subsequent lines.
    let mut best = (candidates[0], 0usize);
    for &c in &candidates {
        let mut run = 0usize;
        while anchor_idx + run < old_lines.len()
            && c + run < file_lines.len()
            && norm_line(old_lines[anchor_idx + run]) == norm_line(file_lines[c + run])
        {
            run += 1;
        }
        if run > best.1 {
            best = (c, run);
        }
    }
    let (file_c, run) = best;
    let old_div = anchor_idx + run;
    if old_div >= old_lines.len() {
        return format!(
            "old_string lines match the file around line {} but not byte-for-byte \
             (likely a leading-indentation difference). Re-read with FileRead and copy exactly.",
            file_c + 1
        );
    }
    let yours = preview(norm_line(old_lines[old_div]), 80);
    let file_div = file_c + run;
    let file_has = if file_div < file_lines.len() {
        format!("`{}`", preview(norm_line(file_lines[file_div]), 80))
    } else {
        "end-of-file".to_string()
    };
    format!(
        "old_string matched the file from line {} for {} line(s), then diverged: \
         your line {} is `{}` but the file's line {} is {}. \
         Re-read that exact region with FileRead and copy it verbatim.",
        file_c + 1,
        run,
        old_div + 1,
        yours,
        file_div + 1,
        file_has
    )
}

/// Most of the file's line breaks are CRLF.
fn is_crlf(text: &str) -> bool {
    let crlf = text.matches("\r\n").count();
    crlf > 0 && crlf * 2 >= text.matches('\n').count()
}

/// `text` with every line break as CRLF.
fn to_crlf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\n', "\r\n")
}

fn count_occurrences(hay: &str, needle: &str) -> usize {
    if needle.is_empty() {
        return 0;
    }
    let mut count = 0;
    let mut start = 0;
    while let Some(idx) = hay[start..].find(needle) {
        count += 1;
        start += idx + needle.len();
    }
    count
}

fn preview(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n).collect();
        t.push_str("…");
        t
    }
}

/// `text` with a FileRead line-number prefix (`  42\t`) taken off every line, or
/// None when any non-empty line lacks one (then the numbers are the file's own).
fn strip_line_numbers(text: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut any = false;
    for line in text.split('\n') {
        if line.trim().is_empty() {
            out.push(line);
            continue;
        }
        let (num, rest) = line.split_once('\t')?;
        if num.trim().is_empty() || !num.trim().bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        any = true;
        out.push(rest);
    }
    any.then(|| out.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn an_old_string_copied_with_its_line_numbers_still_matches() {
        let (_d, p) = write_temp("def area(w, h):\n    return w + h\n").await;
        let res = FileEdit::new()
            .run(json!({"path": p.to_string_lossy(), "old_string": "1\tdef area(w, h):\n2\t    return w + h", "new_string": "1\tdef area(w, h):\n2\t    return w * h"}))
            .await;
        assert!(res.ok, "{}", res.data);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "def area(w, h):\n    return w * h\n");
        // A file whose own lines start with a number and a tab is edited as it is.
        let (_d, p) = write_temp("1\tone\n2\ttwo\n").await;
        let res = FileEdit::new().run(json!({"path": p.to_string_lossy(), "old_string": "2\ttwo", "new_string": "2\tdeux"})).await;
        assert!(res.ok);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "1\tone\n2\tdeux\n");
        assert!(strip_line_numbers("plain text").is_none());
    }

    async fn write_temp(content: &str) -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f.txt");
        tokio::fs::write(&p, content).await.unwrap();
        (d, p)
    }

    /// An edit that would change nothing says so, and leaves the file untouched.
    #[tokio::test]
    async fn an_edit_that_changes_nothing_is_not_a_success() {
        let (_d, p) = write_temp("keep me\n").await;
        let res = FileEdit::new()
            .run(json!({ "path": p.to_string_lossy().to_string(), "old_string": "keep me", "new_string": "keep me" }))
            .await;
        assert!(!res.ok, "{:?}", res.data);
        assert!(res.data["error"].as_str().unwrap().contains("identical"));
        assert_eq!(tokio::fs::read_to_string(&p).await.unwrap(), "keep me\n");
    }

    // --- whitespace-tolerant recovery + divergence diagnostics ---------

    #[tokio::test]
    async fn ws_tolerant_recovers_trailing_whitespace() {
        // The file's middle line carries trailing spaces the model didn't
        // quote. Exact match fails; the tolerant fallback must recover.
        let (_d, p) = write_temp("line one\nline two   \nline three\n").await;
        let res = FileEdit::new()
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "line one\nline two\nline three",
                "new_string": "REPLACED",
            }))
            .await;
        assert!(res.ok, "should recover, got {:?}", res.data);
        assert_eq!(res.data["matched_via"], "whitespace-tolerant");
        let on_disk = tokio::fs::read_to_string(&p).await.unwrap();
        assert_eq!(on_disk, "REPLACED\n");
    }

    #[tokio::test]
    async fn ws_tolerant_recovers_crlf() {
        // File is CRLF; the model quoted LF. Exact fails, tolerant recovers.
        let (_d, p) = write_temp("aaa\r\nbbb\r\nccc\r\n").await;
        let res = FileEdit::new()
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "aaa\nbbb\nccc",
                "new_string": "Z",
            }))
            .await;
        assert!(res.ok, "should recover CRLF, got {:?}", res.data);
        // The quote is read in the file's line endings, so it now matches EXACTLY
        // (no tolerant fallback needed) and the file keeps its CRLF.
        assert!(res.data.get("matched_via").map_or(true, |v| v.is_null()), "{:?}", res.data);
        let on_disk = tokio::fs::read_to_string(&p).await.unwrap();
        assert_eq!(on_disk, "Z\r\n");
    }

    #[tokio::test]
    async fn ws_tolerant_refuses_ambiguous_match() {
        // Two whitespace-tolerant matches exist → refuse, don't guess, and
        // leave the file untouched.
        let original = "x \ny\nx \ny\n";
        let (_d, p) = write_temp(original).await;
        let res = FileEdit::new()
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "x\ny",
                "new_string": "Q",
            }))
            .await;
        assert!(!res.ok, "ambiguous tolerant match must be refused");
        assert!(res.data.get("hint").is_some());
        let on_disk = tokio::fs::read_to_string(&p).await.unwrap();
        assert_eq!(on_disk, original, "file must be unchanged");
    }

    #[tokio::test]
    async fn mismatch_diagnostic_points_to_divergent_line() {
        // Leading indentation differs → tolerant matching must NOT bridge it
        // (indentation is load-bearing), and the diagnostic must name the
        // exact divergent line so the model can fix it precisely.
        let original = "def foo():\n    return 1\n";
        let (_d, p) = write_temp(original).await;
        let res = FileEdit::new()
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "def foo():\nreturn 1",
                "new_string": "def foo():\n    return 2",
            }))
            .await;
        assert!(!res.ok, "indentation diff must not auto-recover");
        let hint = res.data["hint"].as_str().unwrap_or("");
        assert!(hint.contains("diverged"), "hint was: {hint}");
        assert!(hint.contains("return 1"), "hint should quote file line: {hint}");
        let on_disk = tokio::fs::read_to_string(&p).await.unwrap();
        assert_eq!(on_disk, original, "file must be unchanged on a miss");
    }

    #[tokio::test]
    async fn mismatch_diagnostic_flags_absent_anchor() {
        let (_d, p) = write_temp("hello\nworld\n").await;
        let res = FileEdit::new()
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "nonexistent\nworld",
                "new_string": "x",
            }))
            .await;
        assert!(!res.ok);
        let hint = res.data["hint"].as_str().unwrap_or("");
        assert!(hint.contains("doesn't appear"), "hint was: {hint}");
    }

    #[tokio::test]
    async fn unique_replace_succeeds() {
        let (_d, p) = write_temp("aaa foo bbb").await;
        let tool = FileEdit::new();
        let res = tool
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "foo",
                "new_string": "bar",
            }))
            .await;
        assert!(res.ok, "{:?}", res.data);
        let on_disk = tokio::fs::read_to_string(&p).await.unwrap();
        assert_eq!(on_disk, "aaa bar bbb");
        assert_eq!(res.data["replacements"], 1);
    }

    #[tokio::test]
    async fn non_unique_refuses_without_replace_all() {
        let (_d, p) = write_temp("foo foo foo").await;
        let tool = FileEdit::new();
        let res = tool
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "foo",
                "new_string": "bar",
            }))
            .await;
        assert!(!res.ok);
        assert_eq!(res.data["occurrences"], 3);
    }

    #[tokio::test]
    async fn replace_all_swaps_every_occurrence() {
        let (_d, p) = write_temp("foo foo foo").await;
        let tool = FileEdit::new();
        let res = tool
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "foo",
                "new_string": "bar",
                "replace_all": true,
            }))
            .await;
        assert!(res.ok, "{:?}", res.data);
        assert_eq!(res.data["replacements"], 3);
        let on_disk = tokio::fs::read_to_string(&p).await.unwrap();
        assert_eq!(on_disk, "bar bar bar");
    }

    #[tokio::test]
    async fn missing_string_errors() {
        let (_d, p) = write_temp("aaa").await;
        let tool = FileEdit::new();
        let res = tool
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "zzz",
                "new_string": "qqq",
            }))
            .await;
        assert!(!res.ok);
        assert!(res.data["error"].as_str().unwrap().contains("not found"));
    }

    #[tokio::test]
    async fn empty_old_string_errors() {
        let (_d, p) = write_temp("aaa").await;
        let tool = FileEdit::new();
        let res = tool
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "",
                "new_string": "qqq",
            }))
            .await;
        assert!(!res.ok);
    }


    #[tokio::test]
    async fn line_range_replaces_middle() {
        let (_d, p) = write_temp("line1\nline2\nline3\nline4\n").await;
        let tool = FileEdit::new();
        let res = tool
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "",
                "new_string": "REPLACED",
                "start_line": 2,
                "end_line": 3,
            }))
            .await;
        assert!(res.ok, "{:?}", res.data);
        let on_disk = tokio::fs::read_to_string(&p).await.unwrap();
        assert_eq!(on_disk, "line1\nREPLACED\nline4\n");
        assert_eq!(res.data["mode"], "line_range");
        assert_eq!(res.data["lines_removed"], 2);
        assert_eq!(res.data["lines_added"], 1);
    }

    #[tokio::test]
    async fn line_range_replaces_with_multiple_lines() {
        let (_d, p) = write_temp("a\nb\nc\n").await;
        let tool = FileEdit::new();
        let res = tool
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "",
                "new_string": "x\ny\nz",
                "start_line": 2,
                "end_line": 2,
            }))
            .await;
        assert!(res.ok);
        let on_disk = tokio::fs::read_to_string(&p).await.unwrap();
        assert_eq!(on_disk, "a\nx\ny\nz\nc\n");
    }

    #[tokio::test]
    async fn line_range_rejects_out_of_bounds() {
        let (_d, p) = write_temp("a\nb\nc\n").await;
        let tool = FileEdit::new();
        let res = tool
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "",
                "new_string": "x",
                "start_line": 1,
                "end_line": 99,
            }))
            .await;
        assert!(!res.ok);
        assert!(res.data["error"].as_str().unwrap().contains("out of bounds"));
    }

    #[tokio::test]
    async fn line_range_rejects_inverted_range() {
        let (_d, p) = write_temp("a\nb\nc\n").await;
        let tool = FileEdit::new();
        let res = tool
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "",
                "new_string": "x",
                "start_line": 3,
                "end_line": 1,
            }))
            .await;
        assert!(!res.ok);
        assert!(res.data["error"].as_str().unwrap().contains("<"));
    }

    #[tokio::test]
    async fn ambiguous_mode_rejected() {
        // BOTH old_string AND line numbers set → ambiguous.
        let (_d, p) = write_temp("foo bar\n").await;
        let tool = FileEdit::new();
        let res = tool
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "foo",
                "new_string": "x",
                "start_line": 1,
                "end_line": 1,
            }))
            .await;
        assert!(!res.ok);
        assert!(res.data["error"].as_str().unwrap().contains("ambiguous"));
    }

    #[tokio::test]
    async fn line_range_preserves_no_trailing_newline() {
        let (_d, p) = write_temp("a\nb\nc").await; // no trailing \n
        let tool = FileEdit::new();
        let res = tool
            .run(json!({
                "path": p.to_string_lossy().to_string(),
                "old_string": "",
                "new_string": "X",
                "start_line": 2,
                "end_line": 2,
            }))
            .await;
        assert!(res.ok);
        let on_disk = tokio::fs::read_to_string(&p).await.unwrap();
        assert_eq!(on_disk, "a\nX\nc"); // still no trailing \n
    }
    #[tokio::test]
    async fn a_crlf_file_stays_crlf() {
        let (_d, path) = write_temp("one\r\ntwo\r\nthree\r\n").await;
        let r = FileEdit::new()
            .run(serde_json::json!({
                "path": path.to_string_lossy(),
                "old_string": "one\ntwo",
                "new_string": "one\n1.5\ntwo",
            }))
            .await;
        assert!(r.ok, "{:?}", r.data);
        let after = std::fs::read_to_string(&path).unwrap();
        assert_eq!(after, "one\r\n1.5\r\ntwo\r\nthree\r\n", "line endings got mixed");
    }
}
