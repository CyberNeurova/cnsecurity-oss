//! Rules-based target classifier.
//!
//! Inspects the `target` and `scope` strings and returns a list of
//! `DomainLabel`s. No model call — fast, deterministic.
//!
//! Rules (applied in order, multiple labels possible):
//! - URL scheme present (`http://` or `https://`) → Web
//! - Bare domain / hostname (no scheme, no path with known extension) → Web
//! - Scope contains an IP address or CIDR → Network (added alongside Web if present)
//! - Target ends with a known binary extension → Binary
//! - Target looks like a directory path (no scheme, ends with `/` or has no extension) → Codebase
//! - Fallback (nothing matched) → Web

/// Domain classification of a job target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainLabel {
    Web,
    Network,
    Binary,
    Codebase,
}

impl DomainLabel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Network => "network",
            Self::Binary => "binary",
            Self::Codebase => "codebase",
        }
    }
}

/// Classify a target + scope into one or more domain labels.
pub fn classify(target: &str, scope: &str) -> Vec<DomainLabel> {
    let mut labels = Vec::new();

    // URL with explicit scheme → Web
    let has_url_scheme =
        target.starts_with("http://") || target.starts_with("https://");
    if has_url_scheme {
        labels.push(DomainLabel::Web);
    }

    // Scope contains IP or CIDR → Network (additional)
    if scope_has_ip(scope) {
        labels.push(DomainLabel::Network);
    }

    // Binary file by extension
    if is_binary_path(target) {
        labels.push(DomainLabel::Binary);
        return labels; // binary and nothing else
    }

    // Directory / codebase path (no scheme, ends in / or has no extension, or looks like a path)
    if !has_url_scheme && is_dir_path(target) {
        labels.push(DomainLabel::Codebase);
        return labels;
    }

    // Bare hostname / domain (no scheme, no path separators of a file kind) → Web
    if !has_url_scheme && labels.is_empty() {
        labels.push(DomainLabel::Web);
    }

    if labels.is_empty() {
        labels.push(DomainLabel::Web);
    }

    labels
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const BINARY_EXTENSIONS: &[&str] = &[
    ".exe", ".elf", ".dll", ".so", ".dylib", ".bin",
    ".apk", ".ipa", ".dex", ".macho", ".o", ".a",
];

fn is_binary_path(target: &str) -> bool {
    let lower = target.to_lowercase();
    BINARY_EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
}

fn is_dir_path(target: &str) -> bool {
    // "." is the project's own folder (the app fills it in after a codebase
    // import), ".." the one above: both are code, never a website. They have
    // no separator, so the checks below missed them and the run went to the
    // web pack.
    if matches!(target.trim(), "." | "..") {
        return true;
    }
    // Ends with separator → directory
    if target.ends_with('/') || target.ends_with('\\') {
        return true;
    }
    // Contains path separator and has no file extension → likely a directory
    let has_sep = target.contains('/') || target.contains('\\');
    if has_sep {
        // Check if the last segment after the last separator has an extension
        let last = target
            .rsplit(|c| c == '/' || c == '\\')
            .next()
            .unwrap_or(target);
        // No dot after last separator = no extension = directory
        return !last.contains('.');
    }
    false
}

/// Check if any whitespace/comma-delimited token in `scope` looks like an IP or CIDR.
fn scope_has_ip(scope: &str) -> bool {
    for token in scope.split(|c: char| c == ',' || c.is_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        // Strip optional /prefix for CIDR
        let ip_part = token.split('/').next().unwrap_or(token);
        if is_ipv4(ip_part) {
            return true;
        }
    }
    false
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| p.parse::<u8>().is_ok())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_is_web() {
        let labels = classify("https://example.com", "example.com");
        assert!(labels.contains(&DomainLabel::Web));
    }

    #[test]
    fn bare_domain_is_web() {
        let labels = classify("example.com", "example.com and subdomains");
        assert!(labels.contains(&DomainLabel::Web));
    }

    #[test]
    fn ip_in_scope_adds_network() {
        let labels = classify("https://example.com", "example.com, 192.168.1.0/24");
        assert!(labels.contains(&DomainLabel::Web));
        assert!(labels.contains(&DomainLabel::Network));
    }

    #[test]
    fn exe_is_binary() {
        let labels = classify("malware.exe", "");
        assert_eq!(labels, vec![DomainLabel::Binary]);
    }

    #[test]
    fn the_projects_own_folder_is_codebase() {
        assert_eq!(classify(".", "Only the files in this project folder."), vec![DomainLabel::Codebase]);
        assert_eq!(classify(" .. ", ""), vec![DomainLabel::Codebase]);
        assert_eq!(classify("example.com", ""), vec![DomainLabel::Web], "a bare host is still a website");
    }

    #[test]
    fn dir_path_is_codebase() {
        let labels = classify("/home/user/project/", "");
        assert!(labels.contains(&DomainLabel::Codebase));
    }

    #[test]
    fn fallback_is_web() {
        let labels = classify("some-random-thing", "");
        assert!(labels.contains(&DomainLabel::Web));
    }
}
