//! The other hosts a target's pages and APIs use, seen in a project's traffic.
//!
//! Using a service gives nobody permission to test it, so nothing here widens
//! the scope: a person adds a host, and the next run may test it.

use std::collections::BTreeMap;

use serde::Serialize;
use url::Url;

use crate::scope::{is_local_host, ScopeGuard};

const MAX_HOSTS: usize = 200;
const MAX_EXAMPLES: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    /// Under the same registered domain as something in scope.
    SameSite,
    ThirdParty,
    /// The scope says not to test it.
    Excluded,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelatedHost {
    pub host: String,
    pub relation: Relation,
    pub requests: usize,
    /// Method and path, without the query (it can hold secrets).
    pub examples: Vec<String>,
}

/// The hosts outside the scope that `requests` (method, URL) went to, most used first.
pub fn discover<'a>(guard: &ScopeGuard, requests: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<RelatedHost> {
    let sites: Vec<String> = guard.domains().filter_map(|d| psl::domain_str(d).map(str::to_string)).collect();
    let mut found: BTreeMap<String, RelatedHost> = BTreeMap::new();
    for (method, url) in requests {
        let Ok(u) = Url::parse(url) else { continue };
        if !matches!(u.scheme(), "http" | "https" | "ws" | "wss") {
            continue;
        }
        let Some(url::Host::Domain(host)) = u.host() else { continue };
        let host = host.to_ascii_lowercase();
        if is_local_host(&host) || guard.allowed(&host) {
            continue;
        }
        let row = found.entry(host.clone()).or_insert_with(|| RelatedHost {
            relation: if guard.excluded(&host) {
                Relation::Excluded
            } else if psl::domain_str(&host).is_some_and(|d| sites.iter().any(|s| s == d)) {
                Relation::SameSite
            } else {
                Relation::ThirdParty
            },
            host,
            requests: 0,
            examples: Vec::new(),
        });
        row.requests += 1;
        let example: String = format!("{method} {}", u.path()).chars().take(120).collect();
        if row.examples.len() < MAX_EXAMPLES && !row.examples.contains(&example) {
            row.examples.push(example);
        }
    }
    let mut out: Vec<RelatedHost> = found.into_values().collect();
    out.sort_by(|a, b| b.requests.cmp(&a.requests).then_with(|| a.host.cmp(&b.host)));
    out.truncate(MAX_HOSTS);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_in_traffic_are_sorted_by_whose_they_are_and_never_join_the_scope() {
        let guard = ScopeGuard::new("https://www.shop.co.uk", "In scope:\nwww.shop.co.uk\nOut of scope:\npay.shop.co.uk");
        let found = discover(
            &guard,
            [
                ("GET", "https://www.shop.co.uk/"),
                ("POST", "https://api.vendor.test/v1/charge?key=secret"),
                ("GET", "https://api.vendor.test/v1/me"),
                ("GET", "https://api.shop.co.uk/items"),
                ("GET", "https://pay.shop.co.uk/"),
                ("GET", "https://other.co.uk/"),
                ("GET", "http://localhost:9000/"),
                ("GET", "data:text/plain,x"),
            ],
        );
        let of = |h: &str| found.iter().find(|r| r.host == h).map(|r| r.relation);
        assert_eq!(found.len(), 4, "{found:?}");
        assert_eq!(found[0].host, "api.vendor.test");
        assert_eq!(found[0].examples, ["POST /v1/charge", "GET /v1/me"], "no query");
        assert_eq!(of("api.vendor.test"), Some(Relation::ThirdParty));
        assert_eq!(of("api.shop.co.uk"), Some(Relation::SameSite));
        assert_eq!(of("other.co.uk"), Some(Relation::ThirdParty), "a shared suffix is not a shared owner");
        assert_eq!(of("pay.shop.co.uk"), Some(Relation::Excluded));
        assert!(!guard.allowed("api.vendor.test") && !guard.allowed("api.shop.co.uk"));
    }
}
