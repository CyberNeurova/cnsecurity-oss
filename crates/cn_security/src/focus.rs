//! The focus area of a code engagement: the parts of the codebase a run may
//! change. A company says "only work on payments/ and leave the rest": the
//! run reads anything it needs to understand the code, but an edit anywhere
//! else is refused here, in code, whatever the model was told.
//!
//! The area is the target's paths, plus paths the scope names after "only",
//! "focus on" or "limit to". No path named (a whole project): no restriction.
//! The run's own notes and evidence (Markdown, text or JSON at the project
//! top, and `evidence/`) are always allowed.

/// Paths an edit may touch, relative to the project ("shop/", "api/pay.py").
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FocusArea {
    paths: Vec<String>,
}

fn clean(p: &str) -> Option<String> {
    let p = p.trim().trim_matches(|c| c == '`' || c == '"' || c == '\'' || c == ',' || c == ';');
    let p = p.trim_start_matches("./").trim_start_matches('/');
    if p.is_empty() || p == "." || p.contains("://") || p.split('/').any(|s| s == "..") {
        return None;
    }
    // A path: has a slash or a file extension, and only path characters.
    let pathy = p.contains('/') || p.rsplit_once('.').is_some_and(|(a, e)| !a.is_empty() && (1..=5).contains(&e.len()) && e.chars().all(|c| c.is_ascii_alphanumeric()));
    let chars = p.chars().all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c));
    (pathy && chars).then(|| p.to_string())
}

impl FocusArea {
    /// From the target (one path per line or comma) and the scope's "only …" phrases.
    pub fn new(target: &str, scope: &str) -> Self {
        let mut paths: Vec<String> = target.split(['\n', ',']).filter_map(clean).collect();
        let lower = scope.to_ascii_lowercase();
        for key in ["only ", "focus on ", "limit to ", "limited to ", "restricted to "] {
            let mut from = 0;
            while let Some(i) = lower[from..].find(key) {
                let start = from + i + key.len();
                let rest = &scope[start..];
                let rest = rest.trim_start_matches(|c: char| c.is_whitespace())
                    .strip_prefix("in ").or_else(|| rest.trim_start().strip_prefix("touch ")).unwrap_or(rest.trim_start());
                for word in rest.split_whitespace().take(6) {
                    let w = word.trim_end_matches(['.', ',', ';', ':']);
                    if let Some(p) = clean(w) {
                        paths.push(p);
                    } else if !["and", "the", "files", "folder", "folders", "directory", "&", "or"].contains(&w.to_ascii_lowercase().as_str()) {
                        break;
                    }
                }
                from = start;
            }
        }
        paths.sort();
        paths.dedup();
        Self { paths }
    }

    pub fn is_whole_project(&self) -> bool {
        self.paths.is_empty()
    }

    pub fn paths(&self) -> &[String] {
        &self.paths
    }

    /// Whether an edit to `path` (as the tool got it) is inside the area.
    pub fn allows(&self, path: &str) -> bool {
        if self.paths.is_empty() {
            return true;
        }
        let mut p = path.trim().replace('\\', "/");
        // A container path: /workspace/<project>/rest.
        if let Some(rest) = p.strip_prefix("/workspace/") {
            p = rest.split_once('/').map(|(_, r)| r.to_string()).unwrap_or_default();
        }
        let p = p.trim_start_matches("./").trim_start_matches('/').to_string();
        if p.split('/').any(|s| s == "..") {
            return false;
        }
        // The run's own notes and evidence.
        let top_note = !p.contains('/') && [".md", ".txt", ".json", ".jsonl", ".csv", ".html"].iter().any(|e| p.ends_with(e));
        if top_note || p.starts_with("evidence/") {
            return true;
        }
        self.paths.iter().any(|a| {
            let a = a.trim_end_matches('/');
            p == a || p.starts_with(&format!("{a}/"))
        })
    }

    /// The line agents get: what they may change.
    pub fn prompt_line(&self) -> Option<String> {
        (!self.paths.is_empty()).then(|| {
            format!(
                "Focus area: change files only inside {}. Read anything else you need to understand the code, \
                 but don't change it: edits outside are refused. Put changes elsewhere in your report as suggestions.",
                self.paths.join(", ")
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_area_is_the_target_and_what_the_scope_limits_it_to() {
        let a = FocusArea::new("shop/", "Read only. Only touch shop/cart.py and api/payments/, nothing else.");
        assert_eq!(a.paths(), ["api/payments/", "shop/", "shop/cart.py"]);
        assert!(FocusArea::new("https://shop.test", "check this").is_whole_project());
        assert!(FocusArea::new(".", "").is_whole_project());
        assert!(FocusArea::new("../etc/", "").is_whole_project(), "never outside the project");
    }

    #[test]
    fn edits_outside_the_area_are_refused_and_notes_are_not() {
        let a = FocusArea::new("api/payments/", "");
        assert!(a.allows("api/payments/stripe.py"));
        assert!(a.allows("/workspace/acme/api/payments/stripe.py"));
        assert!(a.allows("./api/payments/x.py"));
        assert!(!a.allows("api/users.py"));
        assert!(!a.allows("api/payments-old/x.py"), "a sibling with the same prefix is outside");
        assert!(!a.allows("api/payments/../users.py"));
        assert!(a.allows("report.md") && a.allows("test-plan.md") && a.allows("evidence/shot.png"));
        assert!(!a.allows("src/notes.md"), "a note inside the code is still code");
        assert!(FocusArea::default().allows("anything/at/all.rs"));
    }
}
