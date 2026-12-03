//! Bug bounty programs: one format for every platform, and the scope a project
//! takes from one.
//!
//! - **Sources.** The host fetches the open `bounty-targets-data` dataset (public
//!   programs from HackerOne, Bugcrowd, Intigriti and YesWeHack, refreshed
//!   several times a day), Immunefi's public bounty list, disclose.io's list of
//!   programs companies run themselves (no scope list: the person adds what the
//!   policy names) and, with a person's own token, HackerOne's Hacker API (their
//!   private invitations too). This module only reads what they return.
//! - **Sections.** Each asset type maps to a [`Domain`]: websites, wildcards and
//!   APIs to web; IPs and ranges to network; Android and iOS apps to OS/mobile;
//!   source code, smart contracts and executables to code.
//! - **A program's scope is not permission.** [`Program::scope_text`] is what a
//!   session's scope starts from; the person still reads the program's rules,
//!   confirms they are authorized, and the approval gate stays in front of
//!   every action.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Domain;

/// What an asset is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Url,
    Wildcard,
    Api,
    /// A host name listed as a network asset (not a website).
    Host,
    Ip,
    Cidr,
    Android,
    Ios,
    SourceCode,
    SmartContract,
    Executable,
    Hardware,
    AiModel,
    Other,
}

impl AssetKind {
    /// Whether the identifier is a place to send requests (a site, host or
    /// address). An app's store link, a repository or a contract address is
    /// not: its host (apps.apple.com, github.com) is never in scope.
    pub fn addressable(self) -> bool {
        matches!(self, AssetKind::Url | AssetKind::Wildcard | AssetKind::Api | AssetKind::Host | AssetKind::Ip | AssetKind::Cidr)
    }

    /// The section that tests it, if any of ours does.
    pub fn domain(self) -> Option<Domain> {
        match self {
            AssetKind::Url | AssetKind::Wildcard | AssetKind::Api => Some(Domain::Web),
            AssetKind::Host | AssetKind::Ip | AssetKind::Cidr => Some(Domain::Network),
            AssetKind::Android | AssetKind::Ios => Some(Domain::Os),
            AssetKind::SourceCode | AssetKind::SmartContract | AssetKind::Executable => Some(Domain::Code),
            AssetKind::Hardware | AssetKind::AiModel | AssetKind::Other => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            AssetKind::Url => "Website",
            AssetKind::Wildcard => "Wildcard domain",
            AssetKind::Api => "API",
            AssetKind::Host => "Host",
            AssetKind::Ip => "IP address",
            AssetKind::Cidr => "IP range",
            AssetKind::Android => "Android app",
            AssetKind::Ios => "iOS app",
            AssetKind::SourceCode => "Source code",
            AssetKind::SmartContract => "Smart contract",
            AssetKind::Executable => "Executable",
            AssetKind::Hardware => "Hardware",
            AssetKind::AiModel => "AI model",
            AssetKind::Other => "Other",
        }
    }

    /// A platform's asset type, in any of their spellings.
    pub fn parse(raw: &str, identifier: &str) -> Self {
        let t = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match t.as_str() {
            "url" | "website" | "web_application" | "web" | "application" => {
                let bare = identifier.trim_start().trim_start_matches("https://").trim_start_matches("http://");
                if bare.starts_with("*.") { AssetKind::Wildcard } else { AssetKind::Url }
            }
            "wildcard" => AssetKind::Wildcard,
            "api" => AssetKind::Api,
            // Platforms put hosts, addresses, ranges, URLs and plain words under
            // these: what the identifier is decides.
            "ip_address" | "ip" | "cidr" | "iprange" | "ip_range" | "network" => Self::by_shape(identifier),
            "google_play_app_id" | "other_apk" | "android" | "mobile_application_android" => AssetKind::Android,
            "apple_store_app_id" | "testflight" | "other_ipa" | "ios" | "mobile_application_ios" => AssetKind::Ios,
            "source_code" => AssetKind::SourceCode,
            "smart_contract" => AssetKind::SmartContract,
            "downloadable_executables" | "windows_app_store_app_id" | "executable" => AssetKind::Executable,
            "hardware" | "iot" | "device" => AssetKind::Hardware,
            "ai_model" => AssetKind::AiModel,
            // Platforms list repositories as "other": a code host's address is code.
            _ if ["github.com/", "gitlab.com/", "bitbucket.org/"].iter().any(|h| identifier.to_ascii_lowercase().contains(h)) => AssetKind::SourceCode,
            _ => AssetKind::Other,
        }
    }

    /// A network-ish identifier by what it looks like.
    fn by_shape(identifier: &str) -> Self {
        use std::net::IpAddr;
        let id = identifier.trim();
        let ip = |s: &str| s.trim().parse::<IpAddr>().is_ok();
        if let Some((_, rest)) = id.split_once("://") {
            return if id.starts_with("http://") || id.starts_with("https://") {
                if rest.is_empty() { AssetKind::Other } else { AssetKind::Url }
            } else {
                AssetKind::Other
            };
        }
        if ip(id) {
            return AssetKind::Ip;
        }
        if let Some((net, bits)) = id.split_once('/') {
            if ip(net) && bits.trim().parse::<u8>().is_ok() {
                return AssetKind::Cidr;
            }
        }
        if let Some((a, b)) = id.split_once('-') {
            if ip(a) && ip(b) {
                return AssetKind::Cidr;
            }
        }
        let hostish = id.contains('.') && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '*' | '_' | ':'));
        if hostish && id.starts_with("*.") {
            AssetKind::Wildcard
        } else if hostish && id.chars().any(|c| c.is_ascii_alphabetic()) {
            AssetKind::Host
        } else {
            AssetKind::Other
        }
    }
}

/// One asset of a program.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Asset {
    pub kind: AssetKind,
    pub identifier: String,
    pub in_scope: bool,
    /// Whether finding something here can earn a bounty, when the platform says.
    pub bounty: Option<bool>,
    /// The highest severity the program accepts for it (HackerOne).
    pub max_severity: Option<String>,
    /// The program's notes for this asset.
    pub instruction: Option<String>,
    /// The program's reward tier for it ("Tier 1", "No Bounty"; Intigriti).
    #[serde(default)]
    pub tier: Option<String>,
}

/// What the platforms say about how a program runs. Every field is optional:
/// each platform gives some of them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Facts {
    /// Triaged by the platform's own team.
    #[serde(default)]
    pub managed: bool,
    /// "full" or "partial" (Bugcrowd).
    #[serde(default)]
    pub safe_harbor: Option<String>,
    /// Whether reports may be disclosed publicly (Bugcrowd).
    #[serde(default)]
    pub disclosure: Option<bool>,
    #[serde(default)]
    pub swag: bool,
    /// Share of reports answered within the program's targets, in percent (HackerOne).
    #[serde(default)]
    pub response_efficiency: Option<u8>,
    /// Average hours to a first answer, to a bounty, and to a fix (HackerOne).
    #[serde(default)]
    pub first_response_hours: Option<u32>,
    #[serde(default)]
    pub bounty_hours: Option<u32>,
    #[serde(default)]
    pub resolution_hours: Option<u32>,
    /// The program asks for two-factor sign-in, or for its terms to be accepted (Intigriti).
    #[serde(default)]
    pub requires_2fa: bool,
    #[serde(default)]
    pub requires_terms: bool,
    /// A bounty is paid only after an identity check (Immunefi).
    #[serde(default)]
    pub kyc: bool,
}

/// Who runs a program: its logo, what it does, its site. From each
/// platform's public program list (see the host's catalog).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    /// The logo's address on the platform's own image host ([`logo_allowed`]).
    #[serde(default)]
    pub logo: Option<String>,
    /// The colour the platform shows the logo on (`#rgb` / `#rrggbb`).
    #[serde(default)]
    pub logo_bg: Option<String>,
    #[serde(default)]
    pub about: Option<String>,
    #[serde(default)]
    pub website: Option<String>,
    #[serde(default)]
    pub industry: Option<String>,
    #[serde(default)]
    pub company: Option<String>,
}

impl Profile {
    fn is_empty(&self) -> bool {
        *self == Profile::default()
    }

    /// Fill this profile from `other`: its fields win where it has them.
    pub fn merge(&mut self, other: &Profile) {
        let take = |mine: &mut Option<String>, theirs: &Option<String>| {
            if theirs.is_some() {
                mine.clone_from(theirs);
            }
        };
        take(&mut self.logo, &other.logo);
        take(&mut self.logo_bg, &other.logo_bg);
        take(&mut self.about, &other.about);
        take(&mut self.website, &other.website);
        take(&mut self.industry, &other.industry);
        take(&mut self.company, &other.company);
    }
}

/// The platforms' own image hosts. A logo is fetched only from these, over
/// HTTPS, so the logo route can't be turned into a fetch of anything else.
const LOGO_HOSTS: &[&str] = &[
    "profile-photos.hackerone-user-content.com",
    "logos.bugcrowdusercontent.com",
    "bff-public.intigriti.com",
    "cdn-yeswehack.com",
    // Immunefi's own image store.
    "qn5bmgziiocgawpp.public.blob.vercel-storage.com",
];

/// Whether a logo address is on a platform's image host.
pub fn logo_allowed(address: &str) -> bool {
    url::Url::parse(address).is_ok_and(|u| {
        u.scheme() == "https" && u.port().is_none() && u.username().is_empty() && u.host_str().is_some_and(|h| LOGO_HOSTS.contains(&h))
    })
}

/// A CSS hex colour, and nothing else.
fn colour(c: Option<String>) -> Option<String> {
    c.map(|c| c.trim().to_lowercase()).filter(|c| matches!(c.len(), 4 | 7) && c.starts_with('#') && c[1..].chars().all(|x| x.is_ascii_hexdigit()))
}

fn logo(address: Option<String>) -> Option<String> {
    address.filter(|a| logo_allowed(a))
}

/// A site address, only when it is http(s).
fn website(address: Option<String>) -> Option<String> {
    let a = address?;
    let full = if a.contains("://") { a } else { format!("https://{a}") };
    url::Url::parse(&full).ok().filter(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some() && u.username().is_empty() && u.password().is_none()).map(|_| clip(&full, 300))
}

/// Plain text from a platform's description: markdown links and marks
/// dropped, blank runs folded, at most `max` characters.
fn plain(text: Option<String>, max: usize) -> Option<String> {
    let t = text?;
    let mut out = String::new();
    let mut blank = 0;
    for line in t.lines() {
        let line = line.trim().trim_start_matches('#').trim();
        if line.is_empty() {
            blank += 1;
            continue;
        }
        if !out.is_empty() {
            out.push_str(if blank > 0 { "\n\n" } else { " " });
        }
        blank = 0;
        out.push_str(&line.replace("**", "").replace("__", ""));
    }
    let out = out.trim().to_string();
    (!out.is_empty()).then(|| clip(&out, max))
}

/// Profiles from HackerOne's public GraphQL answer to [`hackerone_profile_query`].
pub fn profiles_from_hackerone(body: &Value) -> Vec<(String, Profile)> {
    body.pointer("/data/teams/edges")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let t = e.get("node")?;
            let h = s(t, "handle")?;
            let p = Profile {
                logo: logo(s(t, "profile_picture")),
                logo_bg: None,
                about: plain(s(t, "about"), 600),
                website: website(s(t, "website")),
                industry: None,
                company: None,
            };
            (!p.is_empty()).then_some((h, p))
        })
        .collect()
}

/// One GraphQL query for up to 100 HackerOne programs by handle.
pub fn hackerone_profile_query(handles: &[String]) -> String {
    let safe: Vec<String> = handles
        .iter()
        .take(100)
        .map(|h| h.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect())
        .collect();
    format!(
        "query {{ teams(first: {}, where: {{ handle: {{ _in: {} }} }}) {{ edges {{ node {{ handle profile_picture(size: medium) about website }} }} }} }}",
        safe.len(),
        serde_json::to_string(&safe).unwrap_or_else(|_| "[]".into())
    )
}

/// Profiles from a page of Bugcrowd's public engagement list.
pub fn profiles_from_bugcrowd(body: &Value) -> Vec<(String, Profile)> {
    body.get("engagements")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let handle = s(e, "briefUrl")?.trim_end_matches('/').rsplit('/').next()?.to_string();
            let p = Profile {
                logo: logo(s(e, "logoUrl")),
                logo_bg: colour(s(e, "backgroundColor")),
                about: plain(s(e, "tagline"), 600),
                website: None,
                industry: s(e, "industryName").map(|i| clip(&i, 60)),
                company: None,
            };
            (!handle.is_empty() && !p.is_empty()).then_some((handle, p))
        })
        .collect()
}

/// Profiles from Intigriti's public program list.
pub fn profiles_from_intigriti(body: &Value) -> Vec<(String, Profile)> {
    body.as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let handle = s(e, "handle")?;
            let logo_id: Option<String> = s(e, "logoId").filter(|id| id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
            let p = Profile {
                logo: logo(logo_id.map(|id| format!("https://bff-public.intigriti.com/file/{id}"))),
                logo_bg: None,
                about: plain(s(e, "description"), 600),
                website: None,
                industry: s(e, "industry").map(|i| clip(&i, 60)),
                company: s(e, "companyName").map(|c| clip(&c, 120)),
            };
            (!p.is_empty()).then_some((handle, p))
        })
        .collect()
}

/// Profiles from a page of YesWeHack's public program list.
pub fn profiles_from_yeswehack(body: &Value) -> Vec<(String, Profile)> {
    body.get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let handle = s(e, "slug")?;
            let unit = e.get("business_unit");
            let p = Profile {
                logo: logo(unit.and_then(|u| u.pointer("/logo/url")).and_then(Value::as_str).map(str::to_string)),
                logo_bg: None,
                about: unit.and_then(|u| plain(s(u, "description"), 600)),
                website: None,
                industry: s(e, "activity_area").map(|i| clip(&i, 60)),
                company: unit.and_then(|u| s(u, "name")).map(|c| clip(&c, 120)),
            };
            (!p.is_empty()).then_some((handle, p))
        })
        .collect()
}

/// One bug bounty or disclosure program.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Program {
    /// `hackerone`, `bugcrowd`, `intigriti` or `yeswehack`.
    pub platform: String,
    /// Unique within its platform.
    pub handle: String,
    pub name: String,
    /// The program's page, where its rules are.
    pub url: String,
    pub offers_bounties: bool,
    pub min_bounty: Option<u64>,
    pub max_bounty: Option<u64>,
    pub currency: Option<String>,
    /// Only for invited researchers (from a person's own token).
    pub private: bool,
    pub assets: Vec<Asset>,
    /// Short facts worth showing: safe harbor, managed by the platform.
    pub notes: Vec<String>,
    /// How the program runs, as the platform reports it.
    #[serde(default)]
    pub facts: Facts,
    /// Logo, description and site, joined in by the host when it has them.
    #[serde(default)]
    pub profile: Profile,
    /// The program's own rules for testing (what it forbids), one per line,
    /// for the brief. Platforms that keep them only on their page give none.
    #[serde(default)]
    pub rules: Vec<String>,
}

/// The display name of a platform id.
pub fn platform_name(id: &str) -> &str {
    match id {
        "hackerone" => "HackerOne",
        "bugcrowd" => "Bugcrowd",
        "intigriti" => "Intigriti",
        "yeswehack" => "YesWeHack",
        "immunefi" => "Immunefi",
        "disclose" => "Self-run (disclose.io)",
        other => other,
    }
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::trim).filter(|t| !t.is_empty()).map(str::to_string)
}

fn n(v: &Value, k: &str) -> Option<u64> {
    let x = v.get(k)?;
    x.as_u64().or_else(|| x.as_f64().map(|f| f.max(0.0) as u64)).or_else(|| x.get("value").and_then(|y| y.as_f64()).map(|f| f.max(0.0) as u64))
}

/// At most `max` characters (pitfall #1: never by bytes).
fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max { text.to_string() } else { format!("{}…", text.chars().take(max).collect::<String>()) }
}

fn assets_of(p: &Value, kind_key: &str, id_keys: &[&str], each: impl Fn(&Value, &mut Asset)) -> Vec<Asset> {
    let mut out = Vec::new();
    for (side, in_scope) in [("in_scope", true), ("out_of_scope", false)] {
        for t in p.pointer(&format!("/targets/{side}")).and_then(Value::as_array).into_iter().flatten() {
            let Some(identifier) = id_keys.iter().find_map(|k| s(t, k)) else { continue };
            let raw = s(t, kind_key).unwrap_or_default();
            let mut a = Asset { kind: AssetKind::parse(&raw, &identifier), identifier: clip(&identifier, 300), in_scope, bounty: None, max_severity: None, instruction: None, tier: None };
            each(t, &mut a);
            out.push(a);
        }
    }
    out
}

/// Programs from one `bounty-targets-data` file (`<platform>_data.json`).
/// Entries it can't read are skipped.
pub fn from_dataset(platform: &str, body: &Value) -> Vec<Program> {
    let Some(list) = body.as_array() else { return Vec::new() };
    list.iter().filter_map(|p| dataset_program(platform, p)).collect()
}

fn dataset_program(platform: &str, p: &Value) -> Option<Program> {
    let name = s(p, "name")?;
    let url = s(p, "url").unwrap_or_default();
    let mut prog = Program {
        platform: platform.to_string(),
        handle: String::new(),
        name: clip(&name, 120),
        url,
        offers_bounties: false,
        min_bounty: None,
        max_bounty: None,
        currency: None,
        private: false,
        assets: Vec::new(),
        notes: Vec::new(),
        facts: Facts::default(),
        profile: Profile::default(),
        rules: Vec::new(),
    };
    let hours = |k: &str| n(p, k).filter(|&h| h > 0).map(|h| h.min(u32::MAX as u64) as u32);
    match platform {
        "hackerone" => {
            prog.handle = s(p, "handle")?;
            prog.offers_bounties = p.get("offers_bounties").and_then(Value::as_bool).unwrap_or(false);
            if p.get("submission_state").and_then(Value::as_str).is_some_and(|st| st != "open") {
                return None;
            }
            if p.get("managed_program").and_then(Value::as_bool) == Some(true) {
                prog.notes.push("Managed by HackerOne".into());
                prog.facts.managed = true;
            }
            prog.facts.swag = p.get("offers_swag").and_then(Value::as_bool).unwrap_or(false);
            prog.facts.response_efficiency = n(p, "response_efficiency_percentage").filter(|&e| e > 0).map(|e| e.min(100) as u8);
            prog.facts.first_response_hours = hours("average_time_to_first_program_response");
            prog.facts.bounty_hours = hours("average_time_to_bounty_awarded");
            prog.facts.resolution_hours = hours("average_time_to_report_resolved");
            prog.profile.website = website(s(p, "website"));
            prog.assets = assets_of(p, "asset_type", &["asset_identifier"], |t, a| {
                a.bounty = t.get("eligible_for_bounty").and_then(Value::as_bool);
                a.max_severity = s(t, "max_severity");
                a.instruction = s(t, "instruction").map(|i| clip(&i, 1200));
            });
        }
        "bugcrowd" => {
            prog.handle = prog.url.trim_end_matches('/').rsplit('/').next().unwrap_or_default().to_string();
            prog.max_bounty = n(p, "max_payout").filter(|&m| m > 0);
            prog.offers_bounties = prog.max_bounty.is_some();
            if let Some(h) = s(p, "safe_harbor") {
                prog.notes.push(format!("Safe harbor: {h}"));
                prog.facts.safe_harbor = Some(clip(&h.to_lowercase(), 20));
            }
            prog.facts.managed = p.get("managed_by_bugcrowd").and_then(Value::as_bool).unwrap_or(false);
            prog.facts.disclosure = p.get("allows_disclosure").and_then(Value::as_bool);
            prog.assets = assets_of(p, "type", &["target", "uri", "name"], |_, _| {});
        }
        "intigriti" => {
            prog.handle = s(p, "handle").or_else(|| s(p, "id"))?;
            if p.get("status").and_then(Value::as_str).is_some_and(|st| st != "open") {
                return None;
            }
            prog.min_bounty = n(p, "min_bounty").filter(|&m| m > 0);
            prog.max_bounty = n(p, "max_bounty").filter(|&m| m > 0);
            prog.currency = p.pointer("/max_bounty/currency").and_then(Value::as_str).map(str::to_string);
            prog.offers_bounties = prog.max_bounty.is_some();
            prog.facts.requires_2fa = p.get("twoFactorRequired").and_then(Value::as_bool).unwrap_or(false);
            prog.facts.requires_terms = p.get("tacRequired").and_then(Value::as_bool).unwrap_or(false);
            prog.assets = assets_of(p, "type", &["endpoint"], |t, a| {
                a.instruction = s(t, "description").map(|i| clip(&i, 1200));
                a.tier = s(t, "impact").map(|i| clip(&i, 40));
            });
        }
        "yeswehack" => {
            prog.handle = s(p, "id")?;
            if p.get("disabled").and_then(Value::as_bool) == Some(true) {
                return None;
            }
            if prog.url.is_empty() {
                prog.url = format!("https://yeswehack.com/programs/{}", prog.handle);
            }
            prog.min_bounty = n(p, "min_bounty").filter(|&m| m > 0);
            prog.max_bounty = n(p, "max_bounty").filter(|&m| m > 0);
            prog.offers_bounties = prog.max_bounty.is_some();
            prog.facts.managed = p.get("managed").and_then(Value::as_bool).unwrap_or(false);
            prog.assets = assets_of(p, "type", &["target"], |_, _| {});
        }
        _ => return None,
    }
    if prog.handle.is_empty() {
        return None;
    }
    if prog.url.is_empty() {
        return None;
    }
    Some(prog)
}

/// Programs from one source's public list: a `bounty-targets-data` file,
/// Immunefi's `bounties.json` or disclose.io's `program-list.json`.
pub fn from_source(platform: &str, body: &Value) -> Vec<Program> {
    match platform {
        "immunefi" => from_immunefi(body),
        "disclose" => from_disclose(body),
        _ => from_dataset(platform, body),
    }
}

/// Days since 1970-01-01 of a `YYYY-MM-DD…` date.
fn days_of(date: &str) -> Option<i64> {
    let y: i64 = date.get(0..4)?.parse().ok()?;
    let m: i64 = date.get(5..7)?.parse().ok()?;
    let d: i64 = date.get(8..10)?.parse().ok()?;
    // Howard Hinnant's days_from_civil.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn today() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64 / 86_400)
}

/// The lines of a markdown list, as plain sentences.
fn bullet_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim().trim_start_matches(['-', '*']).trim())
        .filter(|l| l.chars().count() > 3)
        .map(|l| {
            // "[words](address)" → "words"
            let mut out = String::new();
            let mut rest = l;
            while let Some(open) = rest.find('[') {
                let Some(close) = rest[open..].find("](").map(|c| open + c) else { break };
                let Some(end) = rest[close..].find(')').map(|e| close + e) else { break };
                out.push_str(&rest[..open]);
                out.push_str(&rest[open + 1..close]);
                rest = &rest[end + 1..];
            }
            out.push_str(rest);
            clip(&out.replace("**", "").replace("__", ""), 300)
        })
        .collect()
}

/// Programs from Immunefi's public list. Invite-only, paused and finished
/// programs are left out; placeholder assets ("primacy of impact") too.
pub fn from_immunefi(body: &Value) -> Vec<Program> {
    let today = today();
    body.as_array().into_iter().flatten().filter_map(|p| immunefi_program(p, today)).collect()
}

fn immunefi_program(p: &Value, today: i64) -> Option<Program> {
    let yes = |k: &str| p.get(k).and_then(Value::as_bool) == Some(true);
    if yes("inviteOnly") || yes("isPaused") {
        return None;
    }
    if s(p, "endDate").and_then(|d| days_of(&d)).is_some_and(|end| end < today) {
        return None;
    }
    let handle = s(p, "slug").filter(|h| h.len() <= 80 && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))?;
    let name = s(p, "project").unwrap_or_else(|| handle.clone());
    let mut assets: Vec<Asset> = Vec::new();
    for a in p.get("assets").and_then(Value::as_array).into_iter().flatten() {
        if a.get("isPrimacyOfImpact").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Some(id) = s(a, "url") else { continue };
        if assets.iter().any(|x| x.identifier == id) {
            continue;
        }
        let kind = match s(a, "type").as_deref() {
            Some("smart_contract") => AssetKind::SmartContract,
            Some("websites_and_applications") => AssetKind::parse("website", &id),
            _ => AssetKind::parse("other", &id),
        };
        assets.push(Asset {
            kind,
            identifier: clip(&id, 300),
            in_scope: true,
            bounty: None,
            max_severity: None,
            instruction: s(a, "description").map(|d| clip(&d, 600)),
            tier: None,
        });
    }
    let mut rules: Vec<String> = Vec::new();
    for k in ["defaultProhibitedActivities"] {
        rules.extend(s(p, k).map(|t| bullet_lines(&t)).unwrap_or_default());
    }
    for r in p.get("customProhibitedActivities").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
        rules.extend(bullet_lines(r));
    }
    rules.dedup();
    rules.truncate(16);
    let max = n(p, "maxBounty").filter(|&m| m > 0);
    let industry = p.get("productType").and_then(Value::as_array).and_then(|a| a.first()).and_then(Value::as_str).map(|i| clip(i, 60));
    Some(Program {
        platform: "immunefi".into(),
        url: format!("https://immunefi.com/bug-bounty/{handle}/"),
        name: clip(&name, 120),
        handle,
        offers_bounties: max.is_some(),
        min_bounty: None,
        max_bounty: max,
        currency: None,
        private: false,
        assets,
        notes: Vec::new(),
        facts: Facts { kyc: yes("kyc"), ..Facts::default() },
        profile: Profile {
            logo: logo(s(p, "logo")),
            logo_bg: None,
            about: plain(s(p, "programOverview").map(|o| o.split("\n\n").next().unwrap_or(&o).to_string()), 600),
            website: website(s(p, "websiteUrl")),
            industry: industry.or(Some("Web3".into())),
            company: None,
        },
        rules,
    })
}

/// The hosts whose programs come from their own lists: disclose.io entries
/// pointing at them are left out, so a program isn't listed twice.
const PLATFORM_HOSTS: &[&str] = &["hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com", "immunefi.com"];

/// Programs companies run themselves, from disclose.io's open list. They come
/// with a policy page and no scope list: the project starts without targets
/// and the person adds what the policy names.
pub fn from_disclose(body: &Value) -> Vec<Program> {
    let mut seen = std::collections::HashSet::new();
    body.as_array()
        .into_iter()
        .flatten()
        .filter_map(disclose_program)
        .map(|mut p| {
            if !seen.insert(p.handle.clone()) {
                let mut i = 2;
                while !seen.insert(format!("{}-{i}", p.handle)) {
                    i += 1;
                }
                p.handle = format!("{}-{i}", p.handle);
            }
            p
        })
        .collect()
}

fn disclose_program(p: &Value) -> Option<Program> {
    if s(p, "policy_url_status").as_deref() == Some("dead") {
        return None;
    }
    let name = s(p, "program_name")?;
    let policy = website(s(p, "policy_url").filter(|u| u.starts_with("https://") || u.starts_with("http://")))?;
    let host = url::Url::parse(&policy).ok()?.host_str()?.to_ascii_lowercase();
    if PLATFORM_HOSTS.iter().any(|h| host == *h || host.ends_with(&format!(".{h}"))) {
        return None;
    }
    let mut handle = String::new();
    for c in name.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            handle.push(c);
        } else if !handle.is_empty() && !handle.ends_with('-') {
            handle.push('-');
        }
    }
    let handle: String = handle.trim_end_matches('-').chars().take(60).collect();
    if handle.is_empty() {
        return None;
    }
    let mut notes = Vec::new();
    if let Some(mail) = s(p, "contact_email").filter(|m| m.contains('@') && !m.contains(char::is_whitespace)) {
        notes.push(format!("Reports go to {}", clip(&mail, 120)));
    }
    let safe_harbor = s(p, "safe_harbor").map(|h| h.to_lowercase()).filter(|h| h == "full" || h == "partial");
    Some(Program {
        platform: "disclose".into(),
        handle,
        name: clip(&name, 120),
        url: policy,
        offers_bounties: s(p, "offers_bounty").as_deref() == Some("yes"),
        min_bounty: None,
        max_bounty: None,
        currency: None,
        private: false,
        assets: Vec::new(),
        notes,
        facts: Facts { safe_harbor, swag: p.get("offers_swag").and_then(Value::as_bool).unwrap_or(false), ..Facts::default() },
        profile: Profile::default(),
        rules: vec![
            "This company runs its own program. Its policy page says what may be tested; nothing comes with a scope list, \
             so only the targets the person added from that policy are in scope."
                .into(),
        ],
    })
}

/// A program from HackerOne's Hacker API (`/v1/hackers/programs` entry plus its
/// `structured_scopes` pages).
pub fn from_hackerone_api(program: &Value, scopes: &[Value]) -> Option<Program> {
    let a = program.get("attributes")?;
    let handle = s(a, "handle")?;
    let state = s(a, "state").unwrap_or_default();
    if s(a, "submission_state").is_some_and(|st| st != "open") {
        return None;
    }
    let assets = scopes
        .iter()
        .filter_map(|sc| {
            let at = sc.get("attributes")?;
            let identifier = s(at, "asset_identifier")?;
            Some(Asset {
                kind: AssetKind::parse(&s(at, "asset_type").unwrap_or_default(), &identifier),
                identifier: clip(&identifier, 300),
                in_scope: at.get("eligible_for_submission").and_then(Value::as_bool).unwrap_or(true),
                bounty: at.get("eligible_for_bounty").and_then(Value::as_bool),
                max_severity: s(at, "max_severity"),
                instruction: s(at, "instruction").map(|i| clip(&i, 1200)),
                tier: None,
            })
        })
        .collect();
    Some(Program {
        platform: "hackerone".into(),
        url: format!("https://hackerone.com/{handle}"),
        name: clip(&s(a, "name").unwrap_or_else(|| handle.clone()), 120),
        handle,
        offers_bounties: a.get("offers_bounties").and_then(Value::as_bool).unwrap_or(false),
        min_bounty: None,
        max_bounty: None,
        currency: s(a, "currency"),
        private: state != "public_mode",
        assets,
        notes: Vec::new(),
        facts: Facts::default(),
        profile: Profile { logo: logo(s(a, "profile_picture")), ..Profile::default() },
        rules: Vec::new(),
    })
}

impl Program {
    /// The sections its in-scope assets fall in.
    pub fn domains(&self) -> Vec<Domain> {
        let mut out: Vec<Domain> = Vec::new();
        for d in self.assets.iter().filter(|a| a.in_scope).filter_map(|a| a.kind.domain()) {
            if !out.contains(&d) {
                out.push(d);
            }
        }
        out
    }

    /// Whether it has smart contracts in scope (web3).
    pub fn web3(&self) -> bool {
        self.assets.iter().any(|a| a.in_scope && a.kind == AssetKind::SmartContract)
    }

    /// A target to start from: its first in-scope website, wildcard root or
    /// API; else its first in-scope asset of any kind.
    pub fn suggested_target(&self) -> Option<String> {
        let web = self.assets.iter().filter(|a| a.in_scope).find(|a| matches!(a.kind, AssetKind::Url | AssetKind::Api | AssetKind::Wildcard));
        let a = web.or_else(|| self.assets.iter().find(|a| a.in_scope))?;
        let id = a.identifier.trim();
        Some(match a.kind {
            AssetKind::Wildcard => format!("https://{}", id.trim_start_matches("*.").trim_start_matches("https://").trim_start_matches("http://")),
            AssetKind::Url | AssetKind::Api if !id.contains("://") && !id.contains(' ') => format!("https://{id}"),
            _ => id.to_string(),
        })
    }

    /// The scope a session starts from: what is in scope, what is not, and the
    /// rule that the program's own page governs.
    pub fn scope_text(&self) -> String {
        let list = |in_scope: bool| -> String {
            let items: Vec<String> = self
                .assets
                .iter()
                .filter(|a| a.in_scope == in_scope && (a.kind.addressable() || !in_scope))
                .take(60)
                .map(|a| {
                    let mut line = format!("- {} ({})", a.identifier, a.kind.label());
                    if let Some(sev) = a.max_severity.as_deref() {
                        line.push_str(&format!(", up to {sev}"));
                    }
                    if a.bounty == Some(false) && in_scope {
                        line.push_str(", no bounty");
                    }
                    line
                })
                .collect();
            if items.is_empty() { "- none listed".into() } else { items.join("\n") }
        };
        let more = |in_scope: bool| self.assets.iter().filter(|a| a.in_scope == in_scope && (a.kind.addressable() || !in_scope)).count().saturating_sub(60);
        let others: Vec<String> = self
            .assets
            .iter()
            .filter(|a| a.in_scope && !a.kind.addressable())
            .take(40)
            .map(|a| format!("- {} ({})", a.identifier, a.kind.label()))
            .collect();
        let mut text = format!(
            "Program: \"{}\" on {} ({})\nIn scope:\n{}",
            self.name,
            platform_name(&self.platform),
            self.url,
            list(true)
        );
        if more(true) > 0 {
            text.push_str(&format!("\n- and {} more on the program page", more(true)));
        }
        if !others.is_empty() {
            text.push_str(&format!(
                "\nOther assets in scope: apps, code, contracts; a store or code-host page named here is not a target\n{}",
                others.join("\n")
            ));
        }
        text.push_str(&format!("\nOut of scope:\n{}", list(false)));
        if more(false) > 0 {
            text.push_str(&format!("\n- and {} more on the program page", more(false)));
        }
        text.push_str(
            "\nRules: The program's rules on its page govern this work: its out-of-scope list, banned \
             test types, rate limits and any required headers. Where the program forbids automated \
             testing, work manually.",
        );
        for r in self.rules.iter().take(20) {
            text.push_str(&format!("\n- {r}"));
        }
        text
    }
}

// ── reports already made public ─────────────────────────────────────────────

/// A report on a program that its platform has made public. These are known
/// and fixed (or accepted): a session uses them only to avoid sending a
/// duplicate, never as work to redo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Disclosed {
    pub title: String,
    pub url: String,
    #[serde(default)]
    pub severity: Option<String>,
    /// The weakness class the platform gives (CWE name).
    #[serde(default)]
    pub weakness: Option<String>,
    /// The asset it was reported on, when the platform says.
    #[serde(default)]
    pub asset: Option<String>,
    /// When it was made public, as the platform writes it.
    #[serde(default)]
    pub disclosed: Option<String>,
    #[serde(default)]
    pub bounty: Option<String>,
}

/// The file in a project's app folder that holds its program's public reports.
pub const DISCLOSED_FILE: &str = "disclosed.json";

/// HackerOne's public GraphQL request for a program's most recent public reports.
pub fn hackerone_disclosed_request(handle: &str, size: usize) -> Value {
    let safe: String = handle.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
    serde_json::json!({
        "query": "query($q: String!, $size: Int!) { search(index: CompleteHacktivityReportIndex, query_string: $q, from: 0, size: $size, \
                  sort: {field: \"latest_disclosable_activity_at\", direction: DESC}) { total_count nodes { ... on HacktivityDocument { \
                  severity_rating cwe disclosed_at total_awarded_amount report { title url } } } } }",
        "variables": { "q": format!("team_handle:{safe} AND disclosed:true"), "size": size.min(100) },
    })
}

/// Public reports from HackerOne's answer to [`hackerone_disclosed_request`].
pub fn disclosed_from_hackerone(body: &Value) -> Vec<Disclosed> {
    body.pointer("/data/search/nodes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|n| {
            let r = n.get("report")?;
            let url = s(r, "url").filter(|u| u.starts_with("https://hackerone.com/reports/"))?;
            Some(Disclosed {
                title: clip(&s(r, "title")?, 200),
                url,
                severity: s(n, "severity_rating").map(|x| x.to_lowercase()),
                weakness: s(n, "cwe").map(|x| clip(&x, 80)),
                asset: None,
                disclosed: s(n, "disclosed_at").map(|x| clip(&x, 20)),
                bounty: n.get("total_awarded_amount").and_then(Value::as_f64).filter(|a| *a > 0.0).map(|a| format!("${}", a as u64)),
            })
        })
        .collect()
}

/// Public reports from a page of a Bugcrowd engagement's crowdstream
/// (`/engagements/<handle>/crowdstream.json?filter_by=disclosures`).
pub fn disclosed_from_bugcrowd(body: &Value) -> Vec<Disclosed> {
    body.get("results")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|r| r.get("disclosed").and_then(Value::as_bool) != Some(false))
        .filter_map(|r| {
            let path = s(r, "disclosure_report_url").filter(|p| p.starts_with("/disclosures/"))?;
            Some(Disclosed {
                title: clip(&s(r, "title")?, 200),
                url: format!("https://bugcrowd.com{path}"),
                severity: r.get("priority").and_then(|p| p.as_u64().or_else(|| p.as_str().and_then(|x| x.parse().ok()))).map(|p| {
                    match p { 1 => "critical", 2 => "high", 3 => "medium", 4 => "low", _ => "none" }.to_string()
                }),
                weakness: None,
                asset: s(r, "target").map(|x| clip(&x, 120)),
                disclosed: s(r, "disclosed_at").map(|x| clip(&x, 20)),
                bounty: s(r, "amount").map(|x| clip(&x, 20)),
            })
        })
        .collect()
}

/// The kind of flaw a title names, by its usual words.
fn flaw_class(text: &str) -> Option<&'static str> {
    const CLASSES: &[(&str, &[&str])] = &[
        ("xss", &["xss", "cross-site scripting", "cross site scripting"]),
        ("sqli", &["sqli", "sql injection"]),
        ("idor", &["idor", "insecure direct object", "broken object level", "bola"]),
        ("csrf", &["csrf", "cross-site request forgery", "cross site request forgery"]),
        ("ssrf", &["ssrf", "server-side request forgery", "server side request forgery"]),
        ("rce", &["rce", "remote code execution", "command injection", "code execution"]),
        ("redirect", &["open redirect"]),
        ("takeover", &["account takeover", "ato", "subdomain takeover"]),
        ("xxe", &["xxe", "xml external entity"]),
        ("traversal", &["path traversal", "directory traversal", "lfi", "local file inclusion"]),
        ("disclosure", &["information disclosure", "info disclosure", "sensitive data exposure", "leak"]),
        ("auth", &["authentication bypass", "auth bypass", "2fa bypass", "mfa bypass", "improper authentication"]),
    ];
    let t = format!(" {} ", text.to_lowercase());
    CLASSES.iter().find(|(_, words)| words.iter().any(|w| t.contains(&format!(" {w} ")) || t.contains(&format!("{w} ")) && w.len() > 4)).map(|(c, _)| *c)
}

/// The words of a title that say what and where (common words left out).
pub(crate) fn title_words(text: &str) -> Vec<String> {
    const COMMON: &[&str] = &["the", "and", "for", "with", "via", "from", "into", "that", "this", "can", "leads", "lead", "allows", "allow",
        "allowing", "using", "user", "users", "any", "bug", "issue", "vulnerability", "vulnerable", "possible", "able", "due", "on", "in", "of",
        "to", "a", "an", "is", "be", "by", "at", "or", "it", "its", "are", "was", "has", "have", "an", "all", "other", "another"];
    let mut out: Vec<String> = text
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() >= 3 && !COMMON.contains(w))
        .map(str::to_string)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Public reports a new finding may duplicate, closest first (at most three).
/// It names the same kind of flaw on the same asset, or its title says much
/// the same thing.
pub fn likely_duplicates<'a>(title: &str, target: Option<&str>, known: &'a [Disclosed]) -> Vec<&'a Disclosed> {
    let mine = title_words(title);
    let class = flaw_class(title);
    let host = target.and_then(host_of);
    let mut scored: Vec<(f32, &Disclosed)> = known
        .iter()
        .filter_map(|d| {
            let theirs = title_words(&d.title);
            let shared = mine.iter().filter(|w| theirs.contains(w)).count() as f32;
            let small = mine.len().min(theirs.len()).max(1) as f32;
            let overlap = if mine.len().min(theirs.len()) >= 2 { shared / small } else { 0.0 };
            let same_class = class.is_some() && class == flaw_class(&format!("{} {}", d.title, d.weakness.as_deref().unwrap_or("")));
            let same_asset = match (&host, d.asset.as_deref()) {
                (Some(h), Some(a)) => {
                    let a = Asset { kind: AssetKind::parse("url", a), identifier: a.to_string(), in_scope: true, bounty: None, max_severity: None, instruction: None, tier: None };
                    covers(&a, h)
                }
                _ => false,
            };
            let likely = overlap >= 0.75 || (same_class && overlap >= 0.4) || (same_class && same_asset);
            likely.then_some((overlap + if same_class { 0.5 } else { 0.0 } + if same_asset { 0.25 } else { 0.0 }, d))
        })
        .collect();
    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    scored.into_iter().take(3).map(|(_, d)| d).collect()
}

// ── reviewing a finding against a program ───────────────────────────────────

/// One check of a finding against a program's rules.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReviewCheck {
    pub id: &'static str,
    /// `ok`, `warn` (look before sending) or `fail` (don't send as it is).
    pub state: &'static str,
    pub text: String,
}

/// Flaw types programs often leave out, by words in the finding.
const OFTEN_EXCLUDED: &[(&[&str], &str)] = &[
    (&["self-xss", "self xss"], "self-XSS"),
    (&["clickjacking", "x-frame-options"], "clickjacking"),
    (&["missing security header", "missing header", "hsts", "x-content-type-options", "referrer-policy", "permissions-policy"], "missing security headers"),
    (&["spf", "dmarc", "dkim"], "email SPF, DKIM or DMARC settings"),
    (&["rate limit", "rate-limit", "ratelimit"], "missing rate limits"),
    (&["version disclosure", "server banner", "x-powered-by", "server header"], "version or banner disclosure"),
    (&["logout csrf", "csrf on logout", "csrf in logout"], "logout CSRF"),
    (&["autocomplete"], "autocomplete on forms"),
    (&["tabnabbing"], "tabnabbing"),
    (&["weak cipher", "tls 1.0", "tls 1.1", "ssl configuration", "tls configuration"], "TLS configuration"),
    (&["denial of service", " dos ", "ddos"], "denial of service"),
    (&["social engineering", "phishing"], "social engineering"),
];

fn sev_rank(s: &str) -> usize {
    ["none", "info", "low", "medium", "high", "critical"].iter().position(|x| x.eq_ignore_ascii_case(s.trim())).unwrap_or(0)
}

fn host_of(target: &str) -> Option<String> {
    let t = target.trim();
    let with_scheme = if t.contains("://") { t.to_string() } else { format!("http://{t}") };
    url::Url::parse(&with_scheme).ok().and_then(|u| u.host_str().map(|h| h.trim_end_matches('.').to_lowercase()))
}

fn in_cidr(ip: std::net::Ipv4Addr, cidr: &str) -> bool {
    let Some((net, bits)) = cidr.split_once('/') else { return false };
    let (Ok(net), Ok(bits)) = (net.trim().parse::<std::net::Ipv4Addr>(), bits.trim().parse::<u32>()) else { return false };
    if bits > 32 {
        return false;
    }
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

/// Does `asset` cover `target` (a URL, host or address)?
pub fn covers(asset: &Asset, target: &str) -> bool {
    let id = asset.identifier.trim().to_lowercase();
    let t = target.trim().to_lowercase();
    match asset.kind {
        AssetKind::Wildcard | AssetKind::Url | AssetKind::Api | AssetKind::Host => {
            let Some(host) = host_of(&t) else { return false };
            let pattern = id.trim_start_matches("https://").trim_start_matches("http://");
            let (pat_host, pat_path) = pattern.split_once('/').map_or((pattern, ""), |(h, p)| (h, p));
            let pat_host = pat_host.split(':').next().unwrap_or(pat_host);
            let host_ok = match pat_host.strip_prefix("*.") {
                Some(base) => host == base || host.ends_with(&format!(".{base}")),
                None => host == pat_host,
            };
            let path_ok = pat_path.is_empty()
                || pat_path == "*"
                || url::Url::parse(if t.contains("://") { &t } else { "" }).is_ok_and(|u| u.path().trim_start_matches('/').starts_with(pat_path.trim_end_matches('*')));
            host_ok && path_ok
        }
        AssetKind::Ip | AssetKind::Cidr => {
            let Some(Ok(ip)) = host_of(&t).map(|h| h.parse::<std::net::Ipv4Addr>()) else { return false };
            if id.contains('/') { in_cidr(ip, &id) } else { id.parse::<std::net::Ipv4Addr>().is_ok_and(|a| a == ip) }
        }
        _ => !id.is_empty() && t.contains(&id),
    }
}

/// What a finding gives a review: its text and where it is.
pub struct Reviewed<'a> {
    pub severity: &'a str,
    pub title: &'a str,
    pub category: &'a str,
    pub target: Option<&'a str>,
    pub text: String,
    pub has_poc: bool,
    pub has_impact: bool,
    pub has_fix: bool,
    /// The proof check's state: `verified`, `not_found`, `no_request`,
    /// `no_traffic`, or `unbound` (no request cited).
    pub proof: Option<&'a str>,
    /// The program's public reports, to catch a duplicate.
    pub known: &'a [Disclosed],
}

/// Check a finding against `program`. Code only: scope, the asset's rules,
/// often-excluded flaw types, and what a report needs.
pub fn review(program: &Program, f: &Reviewed) -> (&'static str, Vec<ReviewCheck>) {
    let mut out = Vec::new();
    let mut push = |id, state, text: String| out.push(ReviewCheck { id, state, text });
    let mut in_scope_asset: Option<&Asset> = None;
    match f.target.map(str::trim).filter(|t| !t.is_empty()) {
        None => push("scope", "fail", "The finding names no target: say exactly where it is".into()),
        Some(t) => {
            if let Some(out_of) = program.assets.iter().find(|a| !a.in_scope && covers(a, t)) {
                push("scope", "fail", format!("{t} is out of scope: the program lists {} as out of scope", out_of.identifier));
            } else if let Some(a) = program.assets.iter().find(|a| a.in_scope && covers(a, t)) {
                in_scope_asset = Some(a);
                push("scope", "ok", format!("In scope: {} ({})", a.identifier, a.kind.label()));
            } else {
                push("scope", "fail", format!("{t} isn't in the program's listed scope"));
            }
        }
    }
    if let Some(a) = in_scope_asset {
        if a.bounty == Some(false) {
            push("bounty", "warn", format!("{} earns no bounty: the report may still be welcome", a.identifier));
        }
        if let Some(cap) = a.max_severity.as_deref().filter(|c| !c.trim().is_empty()) {
            if sev_rank(f.severity) > sev_rank(cap) {
                push("severity", "warn", format!("The program accepts up to {cap} on this asset; this is rated {}", f.severity));
            }
        }
        if let Some(note) = a.instruction.as_deref().filter(|n| !n.trim().is_empty()) {
            push("asset-notes", "warn", format!("The program's notes for this asset: {}", note.chars().take(300).collect::<String>()));
        }
    }
    let text = format!(" {} {} {} ", f.title, f.category, f.text).to_lowercase();
    for (words, class) in OFTEN_EXCLUDED {
        if words.iter().any(|w| text.contains(w)) {
            push("excluded", "warn", format!("Programs often exclude {class}: check the rules before sending"));
            break;
        }
    }
    match f.proof {
        Some("verified") => push("proof", "ok", "Its quoted proof is in the recorded response".into()),
        Some("not_found") => push("proof", "fail", "The quoted proof isn't in the recorded response: fix the quote or the request".into()),
        _ if sev_rank(f.severity) >= sev_rank("medium") => {
            push("proof", "warn", "No recorded request proves it yet: cite one (proof_request and proof_quote)".into())
        }
        _ => {}
    }
    if !f.has_poc {
        push("steps", "fail", "No steps to reproduce: add the exact request or payload".into());
    }
    if !f.has_impact && sev_rank(f.severity) >= sev_rank("high") {
        push("impact", "warn", "Say what an attacker gains (business impact): programs rate by it".into());
    }
    if !f.has_fix {
        push("fix", "warn", "Suggest a fix: it helps triage".into());
    }
    if let Some(d) = likely_duplicates(f.title, f.target, f.known).first() {
        push(
            "duplicate",
            "warn",
            format!("It may duplicate a public report: \"{}\" ({}). Send it only if yours differs, and say how", d.title, d.url),
        );
    }
    push("rules", "warn", format!("Read {}'s own rules before sending: {}", program.name, program.url));
    let verdict = if out.iter().any(|c| c.state == "fail") {
        if out.iter().any(|c| c.id == "scope" && c.state == "fail") { "out_of_scope" } else { "not_ready" }
    } else if out.iter().any(|c| c.state == "warn" && c.id != "rules") {
        "check"
    } else {
        "ready"
    };
    (verdict, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_platforms_types_map_to_sections() {
        assert_eq!(AssetKind::parse("WILDCARD", "*.a.com"), AssetKind::Wildcard);
        assert_eq!(AssetKind::parse("website", "*.a.com"), AssetKind::Wildcard, "a website named *. is a wildcard");
        assert_eq!(AssetKind::parse("web-application", "https://a.com"), AssetKind::Url);
        assert_eq!(AssetKind::parse("GOOGLE_PLAY_APP_ID", "com.a"), AssetKind::Android);
        assert_eq!(AssetKind::parse("mobile-application-ios", "x"), AssetKind::Ios);
        assert_eq!(AssetKind::parse("iprange", "10.0.0.0/8"), AssetKind::Cidr);
        assert_eq!(AssetKind::parse("SMART_CONTRACT", "0xabc"), AssetKind::SmartContract);
        assert_eq!(AssetKind::parse("something new", "x"), AssetKind::Other);
        assert_eq!(AssetKind::parse("other", "https://github.com/acme/app"), AssetKind::SourceCode);
        assert_eq!(AssetKind::Wildcard.domain(), Some(Domain::Web));
        assert_eq!(AssetKind::Cidr.domain(), Some(Domain::Network));
        assert_eq!(AssetKind::Ios.domain(), Some(Domain::Os));
        assert_eq!(AssetKind::SmartContract.domain(), Some(Domain::Code));
        assert_eq!(AssetKind::Hardware.domain(), None);
    }

    #[test]
    fn the_four_dataset_shapes_are_read() {
        let h1 = json!([{
            "handle": "acme", "name": "Acme", "url": "https://hackerone.com/acme", "offers_bounties": true,
            "submission_state": "open", "managed_program": true,
            "targets": {"in_scope": [
                {"asset_identifier": "*.acme.com", "asset_type": "WILDCARD", "eligible_for_bounty": true, "max_severity": "critical", "instruction": "Be nice"},
                {"asset_identifier": "0xdeadbeef", "asset_type": "SMART_CONTRACT", "eligible_for_bounty": true}
            ], "out_of_scope": [{"asset_identifier": "blog.acme.com", "asset_type": "URL"}]}
        }, {"handle": "closed", "name": "Closed", "url": "u", "submission_state": "paused", "targets": {}}]);
        let got = from_dataset("hackerone", &h1);
        assert_eq!(got.len(), 1, "a paused program is left out");
        let p = &got[0];
        assert_eq!((p.handle.as_str(), p.offers_bounties, p.assets.len()), ("acme", true, 3));
        assert_eq!(p.domains(), vec![Domain::Web, Domain::Code]);
        assert!(p.web3());
        assert_eq!(p.suggested_target().as_deref(), Some("https://acme.com"));
        let scope = p.scope_text();
        assert!(scope.contains("*.acme.com (Wildcard domain), up to critical"), "{scope}");
        assert!(scope.contains("Out of scope:\n- blog.acme.com (Website)"), "{scope}");
        assert!(scope.contains("rules on its page govern"));
        // What a session started from it may touch.
        use cn_core::tools::ToolGuard as _;
        let g = crate::scope::ScopeGuard::new(&p.suggested_target().unwrap(), &scope);
        let fetch = |u: &str| g.check("WebFetch", &json!({"url": u}));
        assert!(fetch("https://api.acme.com/x").is_ok());
        assert!(fetch("https://blog.acme.com/").is_err(), "out of scope");
        // The program's page holds the rules the scope says govern: research may
        // read it, but it is never a target for the browser or the shell.
        assert!(fetch("https://hackerone.com/acme").is_ok(), "the program's own page can be read");
        assert!(g.check("Browser", &json!({"url": "https://hackerone.com/acme"})).is_err(), "nor is it a target");

        // An app's store link or a repository names the app, not the store.
        let mut p2 = p.clone();
        p2.assets.push(Asset { kind: AssetKind::Ios, identifier: "https://apps.apple.com/us/app/acme/id1".into(), in_scope: true, bounty: None, max_severity: None, instruction: None, tier: None });
        p2.assets.push(Asset { kind: AssetKind::SourceCode, identifier: "https://github.com/acme/app".into(), in_scope: true, bounty: None, max_severity: None, instruction: None, tier: None });
        let scope2 = p2.scope_text();
        assert!(scope2.contains("Other assets in scope") && scope2.contains("apps.apple.com"), "{scope2}");
        let g2 = crate::scope::ScopeGuard::new(&p2.suggested_target().unwrap(), &scope2);
        assert!(g2.check("Browser", &json!({"url": "https://apps.apple.com/us/app/acme/id1"})).is_err());
        assert!(g2.check("ShellExec", &json!({"command": "git clone https://github.com/acme/app"})).is_err());
        assert!(g2.check("WebFetch", &json!({"url": "https://api.acme.com/"})).is_ok());

        let bc = json!([{"name": "Shop", "url": "https://bugcrowd.com/engagements/shop", "max_payout": 7500, "safe_harbor": "full",
            "targets": {"in_scope": [{"type": "api", "target": "https://api.shop.test/", "uri": "https://api.shop.test/"}], "out_of_scope": []}}]);
        let p = &from_dataset("bugcrowd", &bc)[0];
        assert_eq!((p.handle.as_str(), p.max_bounty, p.notes[0].as_str()), ("shop", Some(7500), "Safe harbor: full"));

        let ig = json!([{"id": "x", "handle": "prog", "name": "Prog", "url": "https://intigriti.com/p", "status": "open",
            "min_bounty": {"value": 50, "currency": "EUR"}, "max_bounty": {"value": 3000, "currency": "EUR"},
            "targets": {"in_scope": [{"type": "iprange", "endpoint": "198.51.100.0/24", "description": "Lab"}], "out_of_scope": []}}]);
        let p = &from_dataset("intigriti", &ig)[0];
        assert_eq!((p.min_bounty, p.max_bounty, p.currency.as_deref()), (Some(50), Some(3000), Some("EUR")));
        assert_eq!(p.domains(), vec![Domain::Network]);

        let ywh = json!([{"id": "outscale", "name": "Outscale", "disabled": false, "min_bounty": 50, "max_bounty": 5000,
            "targets": {"in_scope": [{"target": "com.outscale.app", "type": "mobile-application-android"}], "out_of_scope": []}}]);
        let p = &from_dataset("yeswehack", &ywh)[0];
        assert_eq!(p.url, "https://yeswehack.com/programs/outscale");
        assert_eq!(p.domains(), vec![Domain::Os]);
        assert_eq!(p.suggested_target().as_deref(), Some("com.outscale.app"));

        assert!(from_dataset("nope", &ywh).is_empty());
        assert!(from_dataset("hackerone", &json!({"not": "a list"})).is_empty());
    }

    #[test]
    fn public_reports_are_read_and_duplicates_found() {
        let h1 = json!({"data": {"search": {"total_count": 2, "nodes": [
            {"severity_rating": "High", "cwe": "Cross-site Scripting (XSS) - Stored", "disclosed_at": "2025-07-23", "total_awarded_amount": 1500.0,
             "report": {"title": "Stored XSS in the profile bio on app.acme.test", "url": "https://hackerone.com/reports/1"}},
            {"report": {"title": "Elsewhere", "url": "https://evil.test/x"}}]}}});
        let got = disclosed_from_hackerone(&h1);
        assert_eq!(got.len(), 1, "only HackerOne report links");
        assert_eq!((got[0].severity.as_deref(), got[0].bounty.as_deref()), (Some("high"), Some("$1500")));
        assert!(hackerone_disclosed_request("acme\" OR x", 500)["variables"]["q"] == "team_handle:acmeORx AND disclosed:true");

        let bc = json!({"results": [
            {"title": "Login captcha bypass", "disclosure_report_url": "/disclosures/abc/login", "priority": "4", "target": "*.shop.test", "amount": "$150", "disclosed_at": "10 May 2023"},
            {"title": "Bad link", "disclosure_report_url": "https://evil.test/"}]});
        let bc = disclosed_from_bugcrowd(&bc);
        assert_eq!((bc.len(), bc[0].url.as_str(), bc[0].severity.as_deref()), (1, "https://bugcrowd.com/disclosures/abc/login", Some("low")));

        let known = [got[0].clone(), bc[0].clone()];
        let dup = |t: &str, target: Option<&str>| likely_duplicates(t, target, &known).first().map(|d| d.title.clone());
        assert_eq!(dup("Stored cross-site scripting in profile bio", None).as_deref(), Some("Stored XSS in the profile bio on app.acme.test"));
        assert_eq!(dup("Captcha bypass on the login form", Some("https://www.shop.test/login")).as_deref(), Some("Login captcha bypass"));
        assert_eq!(dup("SQL injection in the search API", Some("https://api.acme.test")), None);
        assert_eq!(dup("Reflected XSS in the search box", None), None, "same class, different place: not a duplicate");
    }

    #[test]
    fn network_assets_are_typed_by_what_they_are() {
        let k = |id: &str| AssetKind::parse("network", id);
        assert_eq!(k("198.51.100.7"), AssetKind::Ip);
        assert_eq!(k("198.51.100.0/24"), AssetKind::Cidr);
        assert_eq!(k("198.51.100.1-198.51.100.9"), AssetKind::Cidr);
        assert_eq!(k("vpn01.example.com"), AssetKind::Host);
        assert_eq!(k("*.corp.example.com"), AssetKind::Wildcard);
        assert_eq!(k("http://10.0.0.5/flag.txt"), AssetKind::Url);
        assert_eq!(k("Cellular Network Auth Bypass via Web App"), AssetKind::Other);
        assert_eq!(AssetKind::parse("website", "https://*.uscc.net"), AssetKind::Wildcard);
        assert_eq!(k("██████████"), AssetKind::Other);
        assert_eq!(AssetKind::Host.domain(), Some(Domain::Network));
        let host = Asset { kind: AssetKind::Host, identifier: "vpn01.example.com".into(), in_scope: true, bounty: None, max_severity: None, instruction: None, tier: None };
        assert!(covers(&host, "https://vpn01.example.com/login"));
        assert!(!covers(&host, "https://other.example.com"));
    }

    #[test]
    fn dataset_facts_are_kept() {
        let h1 = json!([{"handle": "acme", "name": "Acme", "url": "https://hackerone.com/acme", "submission_state": "open",
            "managed_program": true, "offers_swag": true, "response_efficiency_percentage": 84,
            "average_time_to_first_program_response": 2.0, "average_time_to_bounty_awarded": 332.0, "average_time_to_report_resolved": null,
            "website": "acme.test", "targets": {"in_scope": [], "out_of_scope": []}}]);
        let p = &from_dataset("hackerone", &h1)[0];
        assert!(p.facts.managed && p.facts.swag);
        assert_eq!((p.facts.response_efficiency, p.facts.first_response_hours, p.facts.bounty_hours, p.facts.resolution_hours), (Some(84), Some(2), Some(332), None));
        assert_eq!(p.profile.website.as_deref(), Some("https://acme.test"));

        let bc = json!([{"name": "Shop", "url": "https://bugcrowd.com/engagements/shop", "safe_harbor": "Partial",
            "managed_by_bugcrowd": true, "allows_disclosure": false, "targets": {"in_scope": [], "out_of_scope": []}}]);
        let p = &from_dataset("bugcrowd", &bc)[0];
        assert_eq!((p.facts.safe_harbor.as_deref(), p.facts.managed, p.facts.disclosure), (Some("partial"), true, Some(false)));

        let ig = json!([{"handle": "prog", "name": "Prog", "url": "https://intigriti.com/p", "status": "open", "twoFactorRequired": true,
            "tacRequired": true, "targets": {"in_scope": [{"type": "url", "endpoint": "a.test", "impact": "Tier 1"}], "out_of_scope": []}}]);
        let p = &from_dataset("intigriti", &ig)[0];
        assert!(p.facts.requires_2fa && p.facts.requires_terms);
        assert_eq!(p.assets[0].tier.as_deref(), Some("Tier 1"));
    }

    #[test]
    fn profiles_come_from_each_platform_and_only_with_their_own_logo_hosts() {
        let handles = vec!["acme".to_string(), "gone".to_string(), "bad\"\"}".to_string()];
        let q = hackerone_profile_query(&handles);
        assert!(q.contains("teams(first: 3, where: { handle: { _in: [\"acme\",\"gone\",\"bad\"] } })"), "{q}");
        let body = json!({"data": {"teams": {"edges": [{"node": {"handle": "acme", "profile_picture": "https://profile-photos.hackerone-user-content.com/v/a.png",
            "about": "## We build\n\n**rockets**", "website": "https://acme.test"}}, {"node": {"handle": "gone"}}]}}});
        let got = profiles_from_hackerone(&body);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1.about.as_deref(), Some("We build\n\nrockets"));

        let bc = json!({"engagements": [
            {"briefUrl": "/engagements/shop", "logoUrl": "https://logos.bugcrowdusercontent.com/logos/1/shop.png", "tagline": "Test the shop", "industryName": "Retail"},
            {"briefUrl": "/engagements/evil", "logoUrl": "https://evil.test/x.png"}]});
        let got = profiles_from_bugcrowd(&bc);
        assert_eq!(got.len(), 1, "a logo elsewhere is dropped, and nothing else was given");
        assert_eq!((got[0].0.as_str(), got[0].1.industry.as_deref()), ("shop", Some("Retail")));
        let bg = json!({"engagements": [{"briefUrl": "/engagements/a", "logoUrl": "https://logos.bugcrowdusercontent.com/a.png", "backgroundColor": "#E20074"},
                                         {"briefUrl": "/engagements/b", "logoUrl": "https://logos.bugcrowdusercontent.com/b.png", "backgroundColor": "red;x:url(y)"}]});
        let got = profiles_from_bugcrowd(&bg);
        assert_eq!((got[0].1.logo_bg.as_deref(), got[1].1.logo_bg.as_deref()), (Some("#e20074"), None));

        let ig = json!([{"handle": "prog", "companyName": "Prog BV", "logoId": "public_bucket_abc-1", "industry": "retail", "description": "Shop."},
                        {"handle": "odd", "logoId": "../../etc"}]);
        let got = profiles_from_intigriti(&ig);
        assert_eq!(got[0].1.logo.as_deref(), Some("https://bff-public.intigriti.com/file/public_bucket_abc-1"));
        assert_eq!(got.len(), 1);

        let ywh = json!({"items": [{"slug": "outscale", "activity_area": "Cloud", "business_unit": {"name": "3DS", "description": "Clouds",
            "logo": {"url": "https://cdn-yeswehack.com/business-unit/logo/x"}}}]});
        let got = profiles_from_yeswehack(&ywh);
        assert_eq!((got[0].1.company.as_deref(), got[0].1.industry.as_deref()), (Some("3DS"), Some("Cloud")));

        assert!(!logo_allowed("http://logos.bugcrowdusercontent.com/a.png"), "HTTPS only");
        assert!(!logo_allowed("https://logos.bugcrowdusercontent.com:8443/a.png"));
        assert!(!logo_allowed("https://user@cdn-yeswehack.com/a"));
        assert!(!logo_allowed("https://cdn-yeswehack.com.evil.test/a"));

        let mut mine = Profile { website: Some("https://acme.test".into()), ..Profile::default() };
        mine.merge(&Profile { about: Some("Hi".into()), ..Profile::default() });
        assert_eq!((mine.website.as_deref(), mine.about.as_deref()), (Some("https://acme.test"), Some("Hi")));
    }

    #[test]
    fn hackerone_api_programs_are_read() {
        let prog = json!({"id": "1", "type": "program", "attributes": {"handle": "secret", "name": "Secret Co", "state": "soft_launched",
            "submission_state": "open", "offers_bounties": true, "currency": "usd"}});
        let scopes = vec![json!({"attributes": {"asset_type": "URL", "asset_identifier": "app.secret.test", "eligible_for_submission": true, "eligible_for_bounty": true, "max_severity": "high"}}),
                          json!({"attributes": {"asset_type": "URL", "asset_identifier": "old.secret.test", "eligible_for_submission": false}})];
        let p = from_hackerone_api(&prog, &scopes).unwrap();
        assert!(p.private);
        assert_eq!(p.url, "https://hackerone.com/secret");
        assert_eq!(p.assets.iter().filter(|a| a.in_scope).count(), 1);
        assert_eq!(p.suggested_target().as_deref(), Some("https://app.secret.test"));
    }

    #[test]
    fn long_text_is_cut_by_characters() {
        let long = "é".repeat(5000);
        let h1 = json!([{"handle": "a", "name": long, "url": "https://hackerone.com/a", "submission_state": "open",
            "targets": {"in_scope": [{"asset_identifier": "a.test", "asset_type": "URL", "instruction": long}]}}]);
        let p = &from_dataset("hackerone", &h1)[0];
        assert_eq!(p.name.chars().count(), 121);
        assert_eq!(p.assets[0].instruction.as_ref().unwrap().chars().count(), 1201);
    }

    fn program_with(assets: Vec<Asset>) -> Program {
        Program {
            platform: "hackerone".into(),
            handle: "shop".into(),
            name: "Shop".into(),
            url: "https://hackerone.com/shop".into(),
            offers_bounties: true,
            min_bounty: None,
            max_bounty: None,
            currency: None,
            private: false,
            assets,
            notes: Vec::new(),
            facts: Facts::default(),
            profile: Profile::default(),
            rules: Vec::new(),
        }
    }

    fn asset(kind: AssetKind, id: &str, in_scope: bool) -> Asset {
        Asset { kind, identifier: id.into(), in_scope, bounty: None, max_severity: None, instruction: None, tier: None }
    }

    fn reviewed<'a>(target: &'a str, severity: &'a str, title: &'a str, proof: Option<&'a str>) -> Reviewed<'a> {
        Reviewed { severity, title, category: "sqli", target: Some(target), text: String::new(), has_poc: true, has_impact: true, has_fix: true, proof, known: &[] }
    }

    #[test]
    fn scope_comes_first() {
        let p = program_with(vec![
            asset(AssetKind::Wildcard, "*.shop.test", true),
            asset(AssetKind::Url, "https://blog.shop.test", false),
            asset(AssetKind::Cidr, "10.1.0.0/16", true),
        ]);
        let (v, c) = review(&p, &reviewed("https://api.shop.test/v1/users?id=1", "high", "SQL injection", Some("verified")));
        assert_eq!(v, "ready", "{c:?}");
        let (v, _) = review(&p, &reviewed("https://blog.shop.test/post/1", "high", "SQL injection", Some("verified")));
        assert_eq!(v, "out_of_scope");
        let (v, _) = review(&p, &reviewed("https://evil.test/", "high", "SQL injection", Some("verified")));
        assert_eq!(v, "out_of_scope");
        assert!(covers(&p.assets[2], "http://10.1.4.5:8080/"));
        assert!(!covers(&p.assets[2], "http://10.2.0.1/"));
    }

    #[test]
    fn rules_and_report_quality_are_checked() {
        let mut a = asset(AssetKind::Url, "https://shop.test", true);
        a.max_severity = Some("medium".into());
        a.bounty = Some(false);
        let p = program_with(vec![a]);
        let (v, c) = review(&p, &reviewed("https://shop.test/", "critical", "Clickjacking on login", None));
        assert_eq!(v, "check");
        let ids: Vec<&str> = c.iter().map(|x| x.id).collect();
        for want in ["bounty", "severity", "excluded", "proof", "rules"] {
            assert!(ids.contains(&want), "{want} in {ids:?}");
        }
        let mut f = reviewed("https://shop.test/", "low", "Open redirect", Some("not_found"));
        f.has_poc = false;
        let (v, _) = review(&p, &f);
        assert_eq!(v, "not_ready");
    }

    #[test]
    fn immunefi_and_self_run_programs_are_read() {
        let imm = json!([
            { "slug": "acme-fi", "project": "Acme Fi", "maxBounty": 100000, "kyc": true, "inviteOnly": false, "isPaused": false,
              "logo": "https://qn5bmgziiocgawpp.public.blob.vercel-storage.com/x.png", "websiteUrl": "https://acme.fi",
              "programOverview": "Acme lends.\n\nKYC is required.", "productType": ["Lending"],
              "defaultProhibitedActivities": "- Any testing on mainnet; use [local forks](https://x.test)\n- No phishing",
              "customProhibitedActivities": ["No load testing"],
              "assets": [
                { "url": "https://app.acme.fi", "type": "websites_and_applications", "description": "The app", "isPrimacyOfImpact": false },
                { "url": "https://etherscan.io/address/0xabc", "type": "smart_contract", "isPrimacyOfImpact": false },
                { "url": "https://github.com/acme/core", "type": "blockchain_dlt", "isPrimacyOfImpact": false },
                { "url": "https://acme.fi", "type": "websites_and_applications", "description": "Primacy of Impact", "isPrimacyOfImpact": true }
              ] },
            { "slug": "closed", "project": "Closed", "inviteOnly": true, "assets": [] },
            { "slug": "ended", "project": "Ended", "endDate": "2020-01-01T00:00:00.000Z", "assets": [] },
            { "slug": "../evil", "project": "Evil", "assets": [] }
        ]);
        let got = from_source("immunefi", &imm);
        assert_eq!(got.len(), 1, "invite-only, finished and odd handles are left out");
        let p = &got[0];
        assert_eq!((p.handle.as_str(), p.max_bounty, p.facts.kyc), ("acme-fi", Some(100000), true));
        assert_eq!(p.url, "https://immunefi.com/bug-bounty/acme-fi/");
        let kinds: Vec<_> = p.assets.iter().map(|a| a.kind).collect();
        assert_eq!(kinds, vec![AssetKind::Url, AssetKind::SmartContract, AssetKind::SourceCode], "the placeholder is dropped");
        assert_eq!(p.rules, vec!["Any testing on mainnet; use local forks", "No phishing", "No load testing"]);
        assert!(p.profile.logo.is_some() && p.profile.about.as_deref() == Some("Acme lends."));
        assert!(p.scope_text().contains("- No load testing"), "rules reach the scope");

        let dio = json!([
            { "program_name": "Acme Corp", "policy_url": "https://acme.test/security", "offers_bounty": "yes", "safe_harbor": "full",
              "policy_url_status": "alive", "contact_email": "security@acme.test" },
            { "program_name": "Acme  Corp!", "policy_url": "https://acme.test/vdp", "policy_url_status": "alive" },
            { "program_name": "On H1", "policy_url": "https://hackerone.com/onh1", "policy_url_status": "alive" },
            { "program_name": "Gone", "policy_url": "https://gone.test/", "policy_url_status": "dead" },
            { "program_name": "Mail", "policy_url": "mailto:x@y.test", "policy_url_status": "alive" }
        ]);
        let got = from_source("disclose", &dio);
        let handles: Vec<_> = got.iter().map(|p| p.handle.as_str()).collect();
        assert_eq!(handles, vec!["acme-corp", "acme-corp-2"], "platform-hosted, dead and non-web policies are left out; handles stay unique");
        assert!(got[0].offers_bounties && got[0].assets.is_empty());
        assert_eq!(got[0].facts.safe_harbor.as_deref(), Some("full"));
        assert!(got[0].scope_text().contains("In scope:\n- none listed"), "no target comes from the list");
        assert_eq!(platform_name("disclose"), "Self-run (disclose.io)");
        assert_eq!(days_of("1970-01-02"), Some(1));
        assert_eq!(days_of("2026-11-24"), Some(20_781));
    }
}
