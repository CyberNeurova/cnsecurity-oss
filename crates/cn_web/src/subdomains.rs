//! Passive only: the names come from public certificate-transparency logs
//! (crt.sh), so nothing touches the target. Each is then looked up in DNS, so
//! the page can show which resolve. The person ticks what is in scope; testing
//! any of them still goes through the scope check and the approval gate.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;

use crate::project_api::Fail;
use crate::{err, App};

/// At most this many names are returned (largest companies have thousands).
const MAX_NAMES: usize = 1500;
/// How long a lookup is kept: the logs change slowly.
const CACHE: Duration = Duration::from_secs(15 * 60);

static SEEN: Mutex<Option<HashMap<String, (Instant, serde_json::Value)>>> = Mutex::new(None);

/// A domain as the person typed it ("https://www.Shop.test/x" → "shop.test"),
/// or None when it isn't one.
pub fn domain_of(input: &str) -> Option<String> {
    let t = input.trim();
    let host = url::Url::parse(if t.contains("://") { t.to_string() } else { format!("https://{t}") }.as_str())
        .ok()?
        .host_str()?
        .to_ascii_lowercase();
    let host = host.trim_start_matches("*.").trim_start_matches("www.").to_string();
    let ok = host.len() <= 253
        && host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
        && host.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    ok.then_some(host)
}

/// Hostnames under `domain` anywhere in a source's answer (JSON or text):
/// wildcards stripped, lower-case. One reader for every source, so a source is
/// just a URL. Escaped newlines (crt.sh joins names with "\n") split names.
pub fn hosts_in(text: &str, domain: &str) -> BTreeSet<String> {
    let text = text.replace("\\n", " ").replace("\\r", " ").replace("\\t", " ").to_ascii_lowercase();
    let suffix = format!(".{domain}");
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '*' || c == '_'))
        .map(|t| t.trim_matches('.').trim_start_matches("*.").trim_start_matches('*').trim_start_matches('.').to_string())
        .filter(|t| t == domain || (t.ends_with(&suffix) && !t.contains("..") && !t.starts_with('-')))
        .filter(|t| !t.contains('_') && t.len() <= 253)
        .collect()
}

/// The free sources that need no key, each read with [`hosts_in`].
const SOURCES: &[(&str, &str, &str)] = &[
    ("crtsh", "crt.sh (certificate logs)", "https://crt.sh/?q=%25.{d}&output=json"),
    ("certspotter", "CertSpotter (certificate logs)", "https://api.certspotter.com/v1/issuances?domain={d}&include_subdomains=true&expand=dns_names"),
    ("otx", "AlienVault OTX (passive DNS)", "https://otx.alienvault.com/api/v1/indicators/domain/{d}/passive_dns"),
    ("hackertarget", "HackerTarget (passive DNS)", "https://api.hackertarget.com/hostsearch/?q={d}"),
    ("anubis", "Anubis (subdomain database)", "https://anubisdb.com/anubis/subdomains/{d}"),
    ("urlscan", "urlscan.io (web scans)", "https://urlscan.io/api/v1/search/?q=domain:{d}&size=1000"),
    ("wayback", "Wayback Machine (archived URLs)", "https://web.archive.org/cdx/search/cdx?url=*.{d}/*&output=text&fl=original&collapse=urlkey&limit=20000"),
];

/// A source's answer that is an error in a 200 (rate limits, quotas).
fn refused(body: &str) -> Option<String> {
    let head = body.trim_start().chars().take(120).collect::<String>().to_ascii_lowercase();
    ["api count exceeded", "error check your search", "rate limit", "too many requests", "quota"]
        .iter()
        .any(|w| head.contains(w))
        .then(|| body.trim().chars().take(100).collect())
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(cn_core::api::user_agent())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_default()
}

/// Names and the sources that gave each, plus how every source did.
async fn from_sources(domain: &str) -> (BTreeMap<String, BTreeSet<String>>, Vec<serde_json::Value>) {
    let http = client();
    let runs = SOURCES.iter().map(|(id, label, url)| {
        let http = http.clone();
        let url = url.replace("{d}", domain);
        async move {
            let r = async {
                let resp = http.get(&url).send().await.map_err(|e| e.to_string())?;
                let status = resp.status();
                let body = resp.text().await.map_err(|e| e.to_string())?;
                if !status.is_success() {
                    return Err(format!("answered {status}"));
                }
                if let Some(why) = refused(&body) {
                    return Err(why);
                }
                Ok(body)
            }
            .await;
            (*id, *label, r)
        }
    });
    let mut names: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut report = Vec::new();
    for (id, label, r) in futures::future::join_all(runs).await {
        match r {
            Ok(body) => {
                let found = hosts_in(&body, domain);
                report.push(serde_json::json!({ "id": id, "label": label, "ok": true, "count": found.len() }));
                for n in found {
                    names.entry(n).or_default().insert(id.to_string());
                }
            }
            Err(e) => report.push(serde_json::json!({ "id": id, "label": label, "ok": false, "error": e.chars().take(160).collect::<String>() })),
        }
    }
    (names, report)
}

/// Names checked in DNS (32 at a time, 3 s each), the domain itself first,
/// at most [`MAX_NAMES`].
async fn listed(domain: &str, names: BTreeMap<String, BTreeSet<String>>) -> Vec<serde_json::Value> {
    let mut names: Vec<(String, BTreeSet<String>)> = names.into_iter().collect();
    if !names.iter().any(|(n, _)| n == domain) {
        names.push((domain.to_string(), BTreeSet::new()));
    }
    names.sort_by_key(|(n, _)| (n != domain, n.matches('.').count(), n.clone()));
    names.truncate(MAX_NAMES);
    let resolved: Vec<bool> = futures::stream::iter(names.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>())
        .map(|n| async move {
            tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((n.as_str(), 443)))
                .await
                .map(|r| r.map(|mut a| a.next().is_some()).unwrap_or(false))
                .unwrap_or(false)
        })
        .buffered(32)
        .collect()
        .await;
    names
        .into_iter()
        .zip(resolved)
        .map(|((n, src), ok)| serde_json::json!({ "name": n, "resolves": ok, "sources": src }))
        .collect()
}

#[derive(Deserialize)]
pub struct FindQuery {
    domain: String,
}

/// GET /v1/subdomains?domain=shop.test: every free source at once →
/// `{domain, names: [{name, resolves, sources}], sources: [{id, label, ok, count|error}]}`.
pub async fn find(State(app): State<App>, headers: HeaderMap, Query(q): Query<FindQuery>) -> Result<Json<serde_json::Value>, Fail> {
    crate::require_user(&app, &headers, None).await?;
    let domain = domain_of(&q.domain).ok_or_else(|| err(StatusCode::BAD_REQUEST, "give a domain name, like shop.example.com"))?;
    if let Some(hit) = SEEN.lock().ok().and_then(|g| g.as_ref().and_then(|m| m.get(&domain).cloned())) {
        if hit.0.elapsed() < CACHE {
            return Ok(Json(hit.1));
        }
    }
    let (names, report) = from_sources(&domain).await;
    if report.iter().all(|r| r["ok"] == false) {
        return Err(err(StatusCode::BAD_GATEWAY, "none of the sources answered: check the connection and try again in a minute"));
    }
    let out = serde_json::json!({ "domain": domain, "names": listed(&domain, names).await, "sources": report });
    if let Ok(mut g) = SEEN.lock() {
        let m = g.get_or_insert_with(HashMap::new);
        m.retain(|_, (at, _)| at.elapsed() < CACHE);
        m.insert(domain.clone(), (Instant::now(), out.clone()));
    }
    Ok(Json(out))
}

/// The names in a zone file (BIND, as Cloudflare, Route 53 and most DNS hosts
/// export it): `$ORIGIN`, relative names and "@" are understood; names written
/// in full anywhere count too.
pub fn zone_names(text: &str, domain: &str) -> BTreeSet<String> {
    let mut out = hosts_in(text, domain);
    let mut origin = domain.to_string();
    for line in text.lines() {
        let line = line.split(';').next().unwrap_or("").trim_end();
        if line.trim().is_empty() || line.starts_with(char::is_whitespace) {
            continue;
        }
        let first = line.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        if first == "$origin" {
            if let Some(o) = line.split_whitespace().nth(1) {
                origin = o.trim_end_matches('.').to_ascii_lowercase();
            }
            continue;
        }
        if first.starts_with('$') {
            continue;
        }
        let name = if first == "@" {
            origin.clone()
        } else if let Some(abs) = first.strip_suffix('.') {
            abs.to_string()
        } else {
            format!("{first}.{origin}")
        };
        let name = name.trim_start_matches("*.").to_string();
        if name == domain || name.ends_with(&format!(".{domain}")) {
            out.insert(name);
        }
    }
    out
}

#[derive(Deserialize)]
pub struct ZoneReq {
    domain: String,
    /// A zone file's text (pasted or read from a file by the page).
    text: String,
}

/// POST /v1/subdomains/zone: the names in the owner's zone file, checked in DNS.
pub async fn from_zone(State(app): State<App>, headers: HeaderMap, Json(req): Json<ZoneReq>) -> Result<Json<serde_json::Value>, Fail> {
    crate::require_user(&app, &headers, None).await?;
    let domain = domain_of(&req.domain).ok_or_else(|| err(StatusCode::BAD_REQUEST, "give a domain name, like shop.example.com"))?;
    if req.text.len() > 5_000_000 {
        return Err(err(StatusCode::PAYLOAD_TOO_LARGE, "that zone file is over 5 MB"));
    }
    let names: BTreeMap<String, BTreeSet<String>> = zone_names(&req.text, &domain).into_iter().map(|n| (n, BTreeSet::from(["zone".to_string()]))).collect();
    let count = names.len();
    Ok(Json(serde_json::json!({ "domain": domain, "names": listed(&domain, names).await,
        "sources": [{ "id": "zone", "label": "Your zone file", "ok": true, "count": count }] })))
}

#[derive(Deserialize)]
pub struct CloudflareReq {
    domain: String,
    /// A read-only API token (Zone:Read, DNS:Read). Used for this request
    /// only: never stored, logged or sent anywhere but Cloudflare.
    token: String,
}

/// POST /v1/subdomains/cloudflare: every DNS record name in the owner's
/// Cloudflare zone for the domain — the complete list for a domain they own.
pub async fn from_cloudflare(State(app): State<App>, headers: HeaderMap, Json(req): Json<CloudflareReq>) -> Result<Json<serde_json::Value>, Fail> {
    crate::require_user(&app, &headers, None).await?;
    let domain = domain_of(&req.domain).ok_or_else(|| err(StatusCode::BAD_REQUEST, "give a domain name, like shop.example.com"))?;
    let token = req.token.trim();
    if token.is_empty() || token.len() > 200 {
        return Err(err(StatusCode::BAD_REQUEST, "paste a Cloudflare API token with Zone:Read and DNS:Read"));
    }
    let http = client();
    let cf = |path: String| {
        let http = http.clone();
        async move {
            let v: serde_json::Value = http
                .get(format!("https://api.cloudflare.com/client/v4/{path}"))
                .bearer_auth(token)
                .send()
                .await
                .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("couldn't reach Cloudflare: {e}")))?
                .json()
                .await
                .map_err(|e| err(StatusCode::BAD_GATEWAY, format!("Cloudflare's answer couldn't be read: {e}")))?;
            if v["success"] != true {
                let why = v["errors"][0]["message"].as_str().unwrap_or("refused").to_string();
                return Err(err(StatusCode::BAD_REQUEST, format!("Cloudflare: {why}")));
            }
            Ok::<_, Fail>(v)
        }
    };
    // The zone: the domain itself, or the nearest parent that is a zone.
    let labels: Vec<&str> = domain.split('.').collect();
    let mut zone = None;
    for i in 0..labels.len().saturating_sub(1) {
        let name = labels[i..].join(".");
        let v = cf(format!("zones?name={name}")).await?;
        if let Some(id) = v["result"][0]["id"].as_str() {
            zone = Some(id.to_string());
            break;
        }
    }
    let zone = zone.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no Cloudflare zone for {domain} with this token")))?;
    let mut names: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for page in 1..=20 {
        let v = cf(format!("zones/{zone}/dns_records?per_page=1000&page={page}")).await?;
        let rows = v["result"].as_array().cloned().unwrap_or_default();
        for r in &rows {
            if let Some(n) = r["name"].as_str() {
                let n = n.to_ascii_lowercase().trim_start_matches("*.").to_string();
                if n == domain || n.ends_with(&format!(".{domain}")) {
                    names.entry(n).or_default().insert("cloudflare".into());
                }
            }
        }
        if (page as u64) >= v["result_info"]["total_pages"].as_u64().unwrap_or(1) {
            break;
        }
    }
    let count = names.len();
    Ok(Json(serde_json::json!({ "domain": domain, "names": listed(&domain, names).await,
        "sources": [{ "id": "cloudflare", "label": "Your Cloudflare DNS", "ok": true, "count": count }] })))
}

use futures::StreamExt;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_domain_is_read_from_what_people_type() {
        assert_eq!(domain_of("https://cyberneurova.ai/").as_deref(), Some("cyberneurova.ai"));
        assert_eq!(domain_of("WWW.Shop.test/login").as_deref(), Some("shop.test"));
        assert_eq!(domain_of("*.api.shop.test").as_deref(), Some("api.shop.test"));
        assert_eq!(domain_of("10.0.0.5"), None, "an address has no subdomains");
        assert_eq!(domain_of("localhost"), None);
        assert_eq!(domain_of("not a domain"), None);
    }

    #[test]
    fn hosts_are_read_from_any_answer() {
        let crt = r#"[{"name_value":"shop.test\nwww.shop.test"},{"name_value":"*.api.shop.test"}]"#;
        assert_eq!(hosts_in(crt, "shop.test").into_iter().collect::<Vec<_>>(), vec!["api.shop.test", "shop.test", "www.shop.test"]);
        let ht = "mail.shop.test,10.0.0.1\nvpn.shop.test,10.0.0.2\nnotshop.test,1.1.1.1";
        assert_eq!(hosts_in(ht, "shop.test").len(), 2, "notshop.test isn't under shop.test");
        let wb = "https://dev.shop.test/login?x=1\nhttp://Old.Shop.Test:8080/a";
        assert!(hosts_in(wb, "shop.test").contains("old.shop.test"));
        assert!(hosts_in("shop.test.evil.test", "shop.test").is_empty());
        assert!(refused("API count exceeded - Increase Quota with Membership").is_some());
        assert!(refused("mail.shop.test,1.2.3.4").is_none());
    }

    #[test]
    fn a_zone_file_gives_every_name() {
        let zone = "$ORIGIN shop.test.\n$TTL 3600\n@ IN A 1.2.3.4\nwww IN CNAME @\nadmin.internal 300 IN A 10.0.0.5\n*.dev IN A 1.2.3.5\nother.example. IN A 9.9.9.9\n; vpn IN A 1.1.1.1\n  IN MX 10 mail\n";
        let n = zone_names(zone, "shop.test");
        assert!(n.contains("shop.test") && n.contains("www.shop.test") && n.contains("admin.internal.shop.test") && n.contains("dev.shop.test"), "{n:?}");
        assert!(!n.contains("vpn.shop.test"), "a comment isn't a record");
        assert!(!n.iter().any(|x| x.contains("example")));
    }

    #[test]
    fn names_come_from_the_logs_wildcards_and_all() {
        let json = r#"[
            {"common_name": "shop.test", "name_value": "shop.test\nwww.shop.test"},
            {"common_name": "*.api.shop.test", "name_value": "*.api.shop.test\nAPI.shop.test"},
            {"common_name": "evil.test", "name_value": "shop.test.evil.test\nnotshop.test"},
            {"common_name": "a.b.shop.test", "name_value": "a.b.shop.test"}
        ]"#;
        let n: Vec<String> = hosts_in(json, "shop.test").into_iter().collect();
        assert_eq!(n, vec!["a.b.shop.test", "api.shop.test", "shop.test", "www.shop.test"], "{n:?}");
        assert!(hosts_in("not json", "shop.test").is_empty());
    }
}
