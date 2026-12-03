//! Hosts in a target or scope text, shared by scope checks and target slots.

/// Every host in a target or scope text: domain names (`scope::hosts_in`)
/// and IP addresses, bare or in a URL.
pub fn target_hosts(text: &str) -> Vec<String> {
    let mut out = cn_security::scope::hosts_in(text);
    for token in text.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';')) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let host = url::Url::parse(token)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.trim_matches(|c| c == '[' || c == ']').to_string()))
            .unwrap_or_else(|| token.split('/').next().unwrap_or(token).to_string());
        if host.parse::<std::net::IpAddr>().is_ok() && !out.contains(&host) {
            out.push(host);
        }
    }
    out
}

/// A slot's target as stored: the bare, lower-case domain or IP of what was typed.
pub fn normalize_target(input: &str) -> Option<String> {
    let hosts = target_hosts(input.trim());
    match hosts.as_slice() {
        [one] => Some(one.trim_start_matches("www.").to_string()),
        _ => None,
    }
}

/// Is `host` the slot's target or under it?
pub fn host_in_slot(host: &str, slot: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let slot = slot.to_ascii_lowercase();
    slot == "*" || host == slot || host.ends_with(&format!(".{slot}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_are_normalized_to_one_host() {
        assert_eq!(normalize_target("https://www.Example.com/path?q=1").as_deref(), Some("example.com"));
        assert_eq!(normalize_target("api.example.com").as_deref(), Some("api.example.com"));
        assert_eq!(normalize_target("10.0.0.5").as_deref(), Some("10.0.0.5"));
        assert_eq!(normalize_target("http://10.0.0.5:8080/app").as_deref(), Some("10.0.0.5"));
        assert_eq!(normalize_target("example.com other.org"), None);
        assert_eq!(normalize_target(""), None);
    }

    #[test]
    fn hosts_match_their_slot_and_subdomains_only() {
        assert!(host_in_slot("example.com", "example.com"));
        assert!(host_in_slot("api.example.com", "example.com"));
        assert!(!host_in_slot("badexample.com", "example.com"));
        assert!(!host_in_slot("example.com.evil.org", "example.com"));
    }
}
