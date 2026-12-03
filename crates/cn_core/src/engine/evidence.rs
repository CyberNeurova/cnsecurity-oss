//! A final answer must not contradict a count the run itself just took.
//!
//!
//! [`count_from_result`] remembers a COUNT the run took of one file: a `Grep`
//! confined to that file, or a counting shell command (`grep -c`, `wc -l`,
//! `Measure-Object`) whose whole output is one number. It is forgotten as soon as
//! that file is written again (the evidence is stale). [`count_conflict`] flags a
//! final reply that names the file and states a nearby, different number of
//! sections / files / entries, so the engine can send it back once to recount.

/// One count the run took, still valid (its file hasn't changed since).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FreshCount {
    pub count: usize,
    /// Lowercase file name (no directory), e.g. `review.md`.
    pub file: String,
    /// How it was counted, for the message (`Grep "^## " in REVIEW.md`).
    pub how: String,
}

/// The file name of a path, lowercased.
pub(crate) fn file_key(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or(path).trim().to_lowercase()
}

/// The count this tool call took of a single file, if it was one.
pub(crate) fn count_from_result(tool: &str, args: &serde_json::Value, ok: bool, data: &serde_json::Value) -> Option<FreshCount> {
    if !ok {
        return None;
    }
    match tool {
        "Grep" => {
            if data.get("truncated").and_then(|v| v.as_bool()) == Some(true) {
                return None;
            }
            let count = data.get("count")?.as_u64()? as usize;
            if data.get("files_scanned").and_then(|v| v.as_u64()) != Some(1) {
                return None; // a count across several files says nothing about one
            }
            let root = args.get("root").and_then(|v| v.as_str()).unwrap_or("");
            let file = file_key(root);
            if !looks_like_a_file(&file) {
                return None;
            }
            let pattern = args.get("pattern").and_then(|v| v.as_str()).unwrap_or("");
            Some(FreshCount { count, how: format!("Grep \"{pattern}\" in {}", short(root)), file })
        }
        "ShellExec" => {
            let cmd = args.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let lower = cmd.to_lowercase();
            let counting = ["grep -c", "grep -ce", "grep -ic", "wc -l", "measure-object", ").count", "| measure"]
                .iter()
                .any(|k| lower.contains(k));
            if !counting {
                return None;
            }
            let out = data.get("stdout").and_then(|v| v.as_str()).unwrap_or("").trim();
            let count: usize = out.parse().ok()?;
            // The file it counted: the one token that looks like a file name.
            let files: Vec<String> = cmd
                .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '|' | ';'))
                .map(file_key)
                .filter(|t| looks_like_a_file(t))
                .collect();
            let [file] = files.as_slice() else { return None };
            Some(FreshCount { count, how: format!("`{}`", short(cmd)), file: file.clone() })
        }
        _ => None,
    }
}

fn looks_like_a_file(name: &str) -> bool {
    let Some((stem, ext)) = name.rsplit_once('.') else { return false };
    !stem.is_empty()
        && (1..=5).contains(&ext.len())
        && ext.chars().all(|c| c.is_ascii_alphanumeric())
        && !ext.chars().all(|c| c.is_ascii_digit())
}

fn short(s: &str) -> String {
    let s = s.trim();
    if s.chars().count() > 90 {
        format!("{}…", s.chars().take(90).collect::<String>())
    } else {
        s.to_string()
    }
}

/// Numbers the reply attaches to a countable thing ("27 per-file sections",
/// "24 files", "all 12 entries").
pub(crate) fn claimed_counts(reply: &str) -> Vec<usize> {
    const NOUNS: &[&str] = &[
        "section", "sections", "heading", "headings", "file", "files", "entry", "entries", "item", "items",
        "module", "modules", "finding", "findings", "row", "rows",
    ];
    let words: Vec<String> = reply
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ':' | '(' | ')' | '*' | '`' | '—' | '.'))
        .filter(|w| !w.is_empty())
        .map(|w| w.to_lowercase())
        .collect();
    let mut out = Vec::new();
    for (i, w) in words.iter().enumerate() {
        let Ok(n) = w.parse::<usize>() else { continue };
        // The noun within the next three words ("27 per-file sections").
        if words.iter().skip(i + 1).take(3).any(|x| NOUNS.contains(&x.trim_end_matches(['.', ','] as [char; 2]))) {
            out.push(n);
        }
    }
    out
}

/// A final reply that contradicts the run's own fresh count of the file it names:
/// the message to send it back with.
pub(crate) fn count_conflict(reply: &str, counts: &[FreshCount]) -> Option<String> {
    let lower = reply.to_lowercase();
    let claims = claimed_counts(reply);
    if claims.is_empty() {
        return None;
    }
    for c in counts.iter().rev() {
        if c.count == 0 || !lower.contains(&c.file) {
            continue;
        }
        // A nearby number about the same file: an off-by-a-few claim, not some
        // unrelated figure ("3 critical findings" beside 26 sections).
        let near = |n: usize| n != c.count && n.abs_diff(c.count) <= (c.count / 4).max(2);
        if let Some(n) = claims.iter().copied().find(|n| near(*n)) {
            return Some(format!(
                "Your own check a moment ago ({}) found {}, but your answer says {n}. One of them is wrong. \
                 Recount. If the ORIGINAL request needs something that really is missing (a file you never \
                 reviewed, a step you skipped), do it properly. Never add filler or invent an item to make a \
                 number come true. Then give your final answer with the number that's really there.",
                c.how, c.count
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The live case: a Grep of REVIEW.md counted 26, the answer said 27.
    #[test]
    fn the_review_that_said_27_with_26_is_caught() {
        let c = count_from_result(
            "Grep",
            &json!({ "pattern": "^## ", "root": "C:\\Temp\\cn_longreview_1\\REVIEW.md" }),
            true,
            &json!({ "count": 26, "files_scanned": 1, "truncated": false }),
        )
        .expect("a count of one file");
        assert_eq!((c.count, c.file.as_str()), (26, "review.md"));
        let reply = "**Task complete.** REVIEW.md is written and verified: 27 per-file sections (one `## <path>` each) plus a ranked summary.";
        let msg = count_conflict(reply, &[c.clone()]).expect("conflict");
        assert!(msg.contains("found 26") && msg.contains("says 27"), "{msg}");
        // The honest answer passes.
        assert_eq!(count_conflict("REVIEW.md has 26 per-file sections; one file is still missing.", &[c.clone()]), None);
        // An unrelated number about the same file doesn't trip it.
        assert_eq!(count_conflict("REVIEW.md lists 3 critical findings across 26 sections.", &[c.clone()]), None);
        // Nor a reply about some other file.
        assert_eq!(count_conflict("NOTES.md has 27 sections.", &[c]), None);
    }

    #[test]
    fn only_a_clean_count_of_one_file_counts() {
        let grep = |data: serde_json::Value, root: &str| count_from_result("Grep", &json!({ "pattern": "x", "root": root }), true, &data);
        assert!(grep(json!({ "count": 50, "files_scanned": 1, "truncated": true }), "R.md").is_none(), "capped");
        assert!(grep(json!({ "count": 9, "files_scanned": 14 }), "src").is_none(), "many files");
        assert!(grep(json!({ "count": 9, "files_scanned": 1 }), "src").is_none(), "a directory");
        let sh = |cmd: &str, out: &str| count_from_result("ShellExec", &json!({ "command": cmd }), true, &json!({ "stdout": out }));
        assert_eq!(sh("grep -c '^## ' REVIEW.md", "26\n").map(|c| (c.count, c.file)), Some((26, "review.md".into())));
        assert_eq!(
            sh("(Select-String -Path .\\REVIEW.md -Pattern '^## ').Count", "26").map(|c| c.count),
            Some(26)
        );
        assert!(sh("grep -c x a.md b.md", "4").is_none(), "two files");
        assert!(sh("cat REVIEW.md", "26").is_none(), "not a count");
        assert!(sh("grep -c x REVIEW.md", "a:1\nb:2").is_none(), "not one number");
    }

    #[test]
    fn claims_are_numbers_on_countable_things() {
        assert_eq!(claimed_counts("27 per-file sections, all 24 files reviewed, took 3 minutes"), vec![27, 24]);
        assert!(claimed_counts("version 2.0 is out").is_empty());
    }
}
