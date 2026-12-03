//! `/v1/programs`: bug bounty programs to start projects from
//! (`cn_security::programs`).
//!
//! - **Public programs** come from the open `bounty-targets-data` dataset
//!   (HackerOne, Bugcrowd, Intigriti, YesWeHack), cached on disk and refreshed
//!   at most every six hours, in the background.
//! - **Private HackerOne programs** come from HackerOne's Hacker API with the
//!   person's own token (kept sealed in the key vault). Their list is cached a
//!   short while per person; a program's scope is fetched when it is opened.
//!
//! - **Profiles** (logo, description, site, industry) come from each
//!   platform's own public program list, refreshed at most once a day. Logos
//!   are fetched only from the platforms' image hosts
//!   (`programs::logo_allowed`), checked to be images, cached on disk and
//!   served from here: the page never loads a third-party image.
//!
//! Nothing here grants permission: the page shows the program's rules, and a
//! session started from a program still needs the person to confirm they're
//! authorized, with the approval gate in front of every action.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use cn_security::programs::{self, Profile, Program};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::{err, App, ErrorResp};

type Fail = (StatusCode, Json<ErrorResp>);

const DATASET: &str = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data";
/// Every source of public programs, in the order the filter lists them.
const PLATFORMS: [&str; 6] = ["hackerone", "bugcrowd", "intigriti", "yeswehack", "immunefi", "disclose"];
/// The platforms whose logos and descriptions come from a second list.
const PROFILED: [&str; 4] = ["hackerone", "bugcrowd", "intigriti", "yeswehack"];

/// Where a source's public list is.
fn source_url(platform: &str) -> String {
    match platform {
        "immunefi" => "https://immunefi.com/public-api/bounties.json".into(),
        "disclose" => "https://raw.githubusercontent.com/disclose/diodb/master/program-list.json".into(),
        p => format!("{DATASET}/{p}_data.json"),
    }
}
/// How old the public list may get before a background refresh.
const STALE_SECS: u64 = 6 * 3600;
/// How long a person's private HackerOne list is reused.
const PRIVATE_SECS: u64 = 30 * 60;
const H1_API: &str = "https://api.hackerone.com/v1/hackers";
/// How old the profiles (logos, descriptions) may get before a refresh.
const PROFILE_SECS: u64 = 24 * 3600;
/// The largest logo kept.
const LOGO_MAX: usize = 512 * 1024;

/// The public program list, and each person's private one.
pub struct Catalog {
    dir: PathBuf,
    http: reqwest::Client,
    programs: RwLock<Arc<Vec<Program>>>,
    fetched: AtomicU64,
    refreshing: AtomicBool,
    loaded: AtomicBool,
    last_error: Mutex<Option<String>>,
    private: Mutex<HashMap<Uuid, (u64, Arc<Vec<Program>>)>>,
    /// Where HackerOne's API is (a test points it at a fake one).
    h1_api: String,
    /// Profiles by `platform/handle`.
    profiles: RwLock<Arc<HashMap<String, Profile>>>,
    profiles_fetched: AtomicU64,
    profiling: AtomicBool,
    /// Logos that couldn't be fetched, by address, with when: tried again after a day.
    logo_misses: Mutex<HashMap<String, u64>>,
    /// Each program's public reports, with when they were fetched.
    disclosed: Mutex<HashMap<String, (u64, Arc<Vec<programs::Disclosed>>)>>,
}

/// How long a program's public reports are reused.
const DISCLOSED_SECS: u64 = 12 * 3600;

/// Whether a platform publishes reports we can read.
pub fn publishes_reports(platform: &str) -> bool {
    matches!(platform, "hackerone" | "bugcrowd")
}

fn key(platform: &str, handle: &str) -> String {
    format!("{platform}/{handle}")
}

/// When a file was last written, in seconds since the epoch (0 if unknown).
fn modified(path: &std::path::Path) -> u64 {
    std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

/// The image type of `bytes`, by their first bytes. SVG and anything else is
/// refused: a logo is shown, never run.
fn image_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() > 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.len() > 12 && &bytes[4..8] == b"ftyp" && (&bytes[8..12] == b"avif" || &bytes[8..12] == b"avis") {
        Some("image/avif")
    } else if bytes.starts_with(&[0, 0, 1, 0]) {
        Some("image/x-icon")
    } else {
        None
    }
}

impl Catalog {
    pub fn new(dir: PathBuf) -> Self {
        Self::with_h1(dir, H1_API.to_string())
    }

    fn with_h1(dir: PathBuf, h1_api: String) -> Self {
        let http = reqwest::Client::builder()
            .user_agent(cn_core::api::user_agent())
            .connect_timeout(std::time::Duration::from_secs(15))
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .unwrap_or_default();
        Self {
            dir,
            http,
            programs: RwLock::new(Arc::new(Vec::new())),
            fetched: AtomicU64::new(0),
            refreshing: AtomicBool::new(false),
            loaded: AtomicBool::new(false),
            last_error: Mutex::new(None),
            private: Mutex::new(HashMap::new()),
            h1_api,
            profiles: RwLock::new(Arc::new(HashMap::new())),
            profiles_fetched: AtomicU64::new(0),
            profiling: AtomicBool::new(false),
            logo_misses: Mutex::new(HashMap::new()),
            disclosed: Mutex::new(HashMap::new()),
        }
    }

    /// A program's public reports, newest first: from memory, the disk cache
    /// (both at most 12 hours old), or the platform. HackerOne and Bugcrowd
    /// publish them; the others give an empty list.
    pub async fn disclosed(&self, platform: &str, handle: &str) -> Result<Arc<Vec<programs::Disclosed>>, String> {
        if !publishes_reports(platform) {
            return Ok(Arc::new(Vec::new()));
        }
        let k = key(platform, handle);
        let now = crate::projects::now();
        if let Some((at, list)) = self.disclosed.lock().ok().and_then(|g| g.get(&k).cloned()) {
            if now.saturating_sub(at) < DISCLOSED_SECS {
                return Ok(list);
            }
        }
        let safe: String = handle.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')).collect();
        let file = self.dir.join("disclosed").join(format!("{platform}-{safe}.json"));
        if now.saturating_sub(modified(&file)) < DISCLOSED_SECS {
            if let Some(list) = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice::<Vec<programs::Disclosed>>(&b).ok()) {
                let list = Arc::new(list);
                if let Ok(mut g) = self.disclosed.lock() {
                    g.insert(k, (now, list.clone()));
                }
                return Ok(list);
            }
        }
        let list = match platform {
            "hackerone" => {
                let r = self.http.post("https://hackerone.com/graphql").json(&programs::hackerone_disclosed_request(handle, 100)).send().await.map_err(|e| e.to_string())?;
                if !r.status().is_success() {
                    return Err(format!("HackerOne answered {}", r.status()));
                }
                programs::disclosed_from_hackerone(&r.json::<Value>().await.map_err(|e| e.to_string())?)
            }
            _ => {
                let mut out = Vec::new();
                for page in 1..=5 {
                    let v = self.get_json(&format!("https://bugcrowd.com/engagements/{safe}/crowdstream.json?page={page}&filter_by=disclosures")).await?;
                    let got = programs::disclosed_from_bugcrowd(&v);
                    let pages = v.pointer("/pagination_meta/total_pages").and_then(Value::as_u64).unwrap_or(1);
                    out.extend(got);
                    if page as u64 >= pages {
                        break;
                    }
                }
                out
            }
        };
        if let Ok(bytes) = serde_json::to_vec(&list) {
            let _ = std::fs::create_dir_all(self.dir.join("disclosed"));
            let _ = crate::accounts::write_private(&file, &bytes);
        }
        let list = Arc::new(list);
        if let Ok(mut g) = self.disclosed.lock() {
            g.insert(k, (now, list.clone()));
        }
        Ok(list)
    }

    /// Join the known profiles into `list`.
    fn with_profiles(&self, list: &mut [Program]) {
        let map = self.profiles.read().map(|g| g.clone()).unwrap_or_default();
        if map.is_empty() {
            return;
        }
        for p in list.iter_mut() {
            if let Some(pf) = map.get(&key(&p.platform, &p.handle)) {
                p.profile.merge(pf);
            }
        }
    }

    fn all(&self) -> Arc<Vec<Program>> {
        self.programs.read().map(|g| g.clone()).unwrap_or_default()
    }

    /// Read the cached files once, from disk.
    fn load_cached(&self) {
        if self.loaded.swap(true, Ordering::SeqCst) {
            return;
        }
        let profiles = self.dir.join("profiles.json");
        if let Some(map) = std::fs::read(&profiles).ok().and_then(|b| serde_json::from_slice::<HashMap<String, Profile>>(&b).ok()) {
            if let Ok(mut g) = self.profiles.write() {
                *g = Arc::new(map);
            }
            self.profiles_fetched.store(modified(&profiles), Ordering::SeqCst);
        }
        let mut all = Vec::new();
        let mut newest = 0u64;
        for p in PLATFORMS {
            let path = self.dir.join(format!("{p}.json"));
            let Ok(bytes) = std::fs::read(&path) else { continue };
            newest = newest.max(modified(&path));
            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                all.extend(programs::from_source(p, &v));
            }
        }
        if !all.is_empty() {
            sort(&mut all);
            self.with_profiles(&mut all);
            if let Ok(mut g) = self.programs.write() {
                *g = Arc::new(all);
            }
            self.fetched.store(newest, Ordering::SeqCst);
        }
    }

    /// Load the cache, and start a background refresh when it is missing or old.
    async fn ensure(self: &Arc<Self>) {
        // The first load parses ~20 MB of JSON: off the async threads.
        if !self.loaded.load(Ordering::SeqCst) {
            let me = self.clone();
            let _ = tokio::task::spawn_blocking(move || me.load_cached()).await;
        }
        let age = crate::projects::now().saturating_sub(self.fetched.load(Ordering::SeqCst));
        if age > STALE_SECS && !self.refreshing.load(Ordering::SeqCst) {
            let me = self.clone();
            tokio::spawn(async move {
                let _ = me.refresh().await;
            });
        }
        let age = crate::projects::now().saturating_sub(self.profiles_fetched.load(Ordering::SeqCst));
        if age > PROFILE_SECS && !self.all().is_empty() && !self.profiling.swap(true, Ordering::SeqCst) {
            let me = self.clone();
            tokio::spawn(async move {
                me.refresh_profiles().await;
                me.profiling.store(false, Ordering::SeqCst);
            });
        }
    }

    /// Fetch every platform's profiles again. A platform that fails keeps
    /// what it had.
    async fn refresh_profiles(&self) {
        let old = self.profiles.read().map(|g| g.clone()).unwrap_or_default();
        let mut map: HashMap<String, Profile> = HashMap::new();
        let mut failed = Vec::new();
        for platform in PROFILED {
            match self.profiles_of(platform).await {
                Ok(list) if !list.is_empty() => map.extend(list.into_iter().map(|(h, p)| (key(platform, &h), p))),
                Ok(_) => failed.push(format!("{platform}: none")),
                Err(e) => failed.push(format!("{platform}: {e}")),
            }
            if failed.last().is_some_and(|f| f.starts_with(platform)) {
                map.extend(old.iter().filter(|(k, _)| k.starts_with(&format!("{platform}/"))).map(|(k, v)| (k.clone(), v.clone())));
            }
        }
        if let Ok(bytes) = serde_json::to_vec(&map) {
            let _ = std::fs::create_dir_all(&self.dir);
            let _ = crate::accounts::write_private(&self.dir.join("profiles.json"), &bytes);
        }
        let n = map.len();
        if let Ok(mut g) = self.profiles.write() {
            *g = Arc::new(map);
        }
        self.profiles_fetched.store(crate::projects::now(), Ordering::SeqCst);
        // Read, join and write under one lock, so a dataset refresh can't be lost.
        if let Ok(mut g) = self.programs.write() {
            let mut list = (**g).clone();
            self.with_profiles(&mut list);
            *g = Arc::new(list);
        }
        crate::diag::record(
            crate::diag::Record::new(if failed.is_empty() { crate::diag::Level::Info } else { crate::diag::Level::Warn }, "programs", "profiles")
                .msg(format!("{n} profiles{}", if failed.is_empty() { String::new() } else { format!("; failed: {}", failed.join("; ")) })),
        );
    }

    async fn get_json(&self, url: &str) -> Result<Value, String> {
        let r = self.http.get(url).header(reqwest::header::ACCEPT, "application/json").send().await.map_err(|e| e.to_string())?;
        if !r.status().is_success() {
            return Err(format!("HTTP {}", r.status()));
        }
        r.json().await.map_err(|e| e.to_string())
    }

    /// One platform's public profiles, by handle.
    async fn profiles_of(&self, platform: &str) -> Result<Vec<(String, Profile)>, String> {
        let mut out = Vec::new();
        match platform {
            "hackerone" => {
                let handles: Vec<String> = self.all().iter().filter(|p| p.platform == "hackerone" && !p.private).map(|p| p.handle.clone()).collect();
                for chunk in handles.chunks(50) {
                    let body = serde_json::json!({ "query": programs::hackerone_profile_query(chunk) });
                    let r = self.http.post("https://hackerone.com/graphql").json(&body).send().await.map_err(|e| e.to_string())?;
                    if !r.status().is_success() {
                        return Err(format!("HTTP {}", r.status()));
                    }
                    let v: Value = r.json().await.map_err(|e| e.to_string())?;
                    out.extend(programs::profiles_from_hackerone(&v));
                }
            }
            "bugcrowd" => {
                for page in 1..=40 {
                    let v = self.get_json(&format!("https://bugcrowd.com/engagements.json?category=bug_bounty&page={page}")).await?;
                    let more = v.get("engagements").and_then(Value::as_array).is_some_and(|a| !a.is_empty());
                    out.extend(programs::profiles_from_bugcrowd(&v));
                    if !more {
                        break;
                    }
                }
            }
            "intigriti" => out = programs::profiles_from_intigriti(&self.get_json("https://app.intigriti.com/api/core/public/programs").await?),
            "yeswehack" => {
                for page in 1..=20 {
                    let v = self.get_json(&format!("https://api.yeswehack.com/programs?page={page}&resultsPerPage=100")).await?;
                    out.extend(programs::profiles_from_yeswehack(&v));
                    let pages = v.pointer("/pagination/nb_pages").and_then(Value::as_u64).unwrap_or(1);
                    if page as u64 >= pages {
                        break;
                    }
                }
            }
            _ => {}
        }
        Ok(out)
    }

    /// A program's logo, from the disk cache or its platform's image host.
    async fn logo(&self, address: &str) -> Option<(Vec<u8>, &'static str)> {
        use sha2::{Digest, Sha256};
        if !programs::logo_allowed(address) {
            return None;
        }
        let dir = self.dir.join("logos");
        let path = dir.join(&hex::encode(Sha256::digest(address.as_bytes()))[..32]);
        if let Ok(bytes) = std::fs::read(&path) {
            if let Some(t) = image_type(&bytes) {
                return Some((bytes, t));
            }
        }
        let now = crate::projects::now();
        if self.logo_misses.lock().ok().and_then(|g| g.get(address).copied()).is_some_and(|at| now.saturating_sub(at) < PROFILE_SECS) {
            return None;
        }
        let got = async {
            let r = self.http.get(address).send().await.ok()?;
            // Never accept a redirect off the platforms' image hosts.
            if !r.status().is_success() || !programs::logo_allowed(r.url().as_str()) {
                return None;
            }
            if r.content_length().is_some_and(|n| n as usize > LOGO_MAX) {
                return None;
            }
            let bytes = r.bytes().await.ok()?;
            (bytes.len() <= LOGO_MAX).then(|| bytes.to_vec())
        }
        .await;
        match got.and_then(|b| image_type(&b).map(|t| (b, t))) {
            Some((bytes, t)) => {
                let _ = std::fs::create_dir_all(&dir);
                let _ = crate::accounts::write_private(&path, &bytes);
                Some((bytes, t))
            }
            None => {
                if let Ok(mut g) = self.logo_misses.lock() {
                    g.insert(address.to_string(), now);
                }
                None
            }
        }
    }

    /// Fetch the public lists again. Keeps the old list if a platform fails.
    pub async fn refresh(self: Arc<Self>) -> Result<usize, String> {
        if self.refreshing.swap(true, Ordering::SeqCst) {
            return Err("a refresh is already running".into());
        }
        let result = self.refresh_inner().await;
        self.refreshing.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self.last_error.lock() {
            *g = result.as_ref().err().cloned();
        }
        result
    }

    async fn refresh_inner(&self) -> Result<usize, String> {
        std::fs::create_dir_all(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
        let mut fresh: Vec<Program> = Vec::new();
        let mut failed = Vec::new();
        for p in PLATFORMS {
            let url = source_url(p);
            let got = async {
                let r = self.http.get(&url).send().await.map_err(|e| e.to_string())?;
                if !r.status().is_success() {
                    return Err(format!("HTTP {}", r.status()));
                }
                r.bytes().await.map_err(|e| e.to_string())
            }
            .await;
            match got.and_then(|b| serde_json::from_slice::<Value>(&b).map(|v| (b, v)).map_err(|e| e.to_string())) {
                Ok((bytes, v)) => {
                    let list = programs::from_source(p, &v);
                    if list.is_empty() {
                        failed.push(format!("{p}: no programs in the file"));
                    } else {
                        let _ = crate::accounts::write_private(&self.dir.join(format!("{p}.json")), &bytes);
                        fresh.extend(list);
                    }
                }
                Err(e) => failed.push(format!("{p}: {e}")),
            }
        }
        // A platform that failed keeps its previous programs.
        let old = self.all();
        for p in PLATFORMS {
            if failed.iter().any(|f| f.starts_with(&format!("{p}:"))) {
                fresh.extend(old.iter().filter(|x| x.platform == p).cloned());
            }
        }
        sort(&mut fresh);
        let n = fresh.len();
        if n > 0 {
            // Joined under the list's lock: a profile refresh finishing at the
            // same moment either sees this list or has its map read here.
            if let Ok(mut g) = self.programs.write() {
                self.with_profiles(&mut fresh);
                *g = Arc::new(fresh);
            }
            self.fetched.store(crate::projects::now(), Ordering::SeqCst);
        }
        crate::diag::record(
            crate::diag::Record::new(
                if failed.is_empty() { crate::diag::Level::Info } else { crate::diag::Level::Warn },
                "programs",
                "refresh",
            )
            .msg(format!("{n} programs{}", if failed.is_empty() { String::new() } else { format!("; failed: {}", failed.join("; ")) })),
        );
        if n == 0 {
            return Err(failed.join("; "));
        }
        Ok(n)
    }

    // ── HackerOne's Hacker API ───────────────────────────────────────────────

    async fn h1_get(&self, user: &str, token: &str, url: &str) -> Result<Value, (u16, String)> {
        let r = self
            .http
            .get(url)
            .basic_auth(user, Some(token))
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| (502, format!("couldn't reach HackerOne: {e}")))?;
        let status = r.status().as_u16();
        if status == 401 || status == 403 {
            return Err((400, "HackerOne rejected this user name and API token".into()));
        }
        if !(200..300).contains(&status) {
            return Err((502, format!("HackerOne answered {status}")));
        }
        r.json().await.map_err(|e| (502, format!("HackerOne's answer couldn't be read: {e}")))
    }

    /// Every page of a HackerOne list (at most `max_pages`).
    async fn h1_pages(&self, user: &str, token: &str, first: String, max_pages: usize) -> Result<Vec<Value>, (u16, String)> {
        let mut out = Vec::new();
        let mut next = Some(first);
        let mut pages = 0;
        while let Some(url) = next.take() {
            // Only ever follow links back to the same API.
            if !url.starts_with(&self.h1_api) || pages >= max_pages {
                break;
            }
            let v = self.h1_get(user, token, &url).await?;
            out.extend(v.get("data").and_then(Value::as_array).cloned().unwrap_or_default());
            next = v.pointer("/links/next").and_then(Value::as_str).map(str::to_string);
            pages += 1;
        }
        Ok(out)
    }

    /// Check a HackerOne user name and token.
    pub async fn h1_check(&self, user: &str, token: &str) -> Result<(), (u16, String)> {
        self.h1_get(user, token, &format!("{}/programs?page%5Bsize%5D=1", self.h1_api)).await.map(|_| ())
    }

    /// A person's private HackerOne programs (without their scopes).
    async fn h1_private(&self, who: Uuid, user: &str, token: &str) -> Result<Arc<Vec<Program>>, (u16, String)> {
        let now = crate::projects::now();
        if let Some((at, list)) = self.private.lock().ok().and_then(|g| g.get(&who).cloned()) {
            if now.saturating_sub(at) < PRIVATE_SECS {
                return Ok(list);
            }
        }
        let raw = self.h1_pages(user, token, format!("{}/programs?page%5Bsize%5D=100", self.h1_api), 20).await?;
        let list: Vec<Program> = raw.iter().filter_map(|p| programs::from_hackerone_api(p, &[])).filter(|p| p.private).collect();
        let list = Arc::new(list);
        if let Ok(mut g) = self.private.lock() {
            g.insert(who, (now, list.clone()));
        }
        Ok(list)
    }

    /// One HackerOne program with its scopes, through the person's token.
    async fn h1_program(&self, user: &str, token: &str, handle: &str) -> Result<Option<Program>, (u16, String)> {
        let safe: String = handle.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
        let program = match self.h1_get(user, token, &format!("{}/programs/{safe}", self.h1_api)).await {
            Ok(v) => v,
            Err((502, m)) if m.ends_with("404") => return Ok(None),
            Err(e) => return Err(e),
        };
        let scopes = self
            .h1_pages(user, token, format!("{}/programs/{safe}/structured_scopes?page%5Bsize%5D=100", self.h1_api), 10)
            .await?;
        // A single program comes back as the object itself, or wrapped in `data`.
        let p = program.get("data").cloned().unwrap_or(program);
        Ok(programs::from_hackerone_api(&p, &scopes))
    }
}

/// Bounty programs first, the largest rewards first, then by name.
fn sort(list: &mut [Program]) {
    list.sort_by(|a, b| {
        b.offers_bounties
            .cmp(&a.offers_bounties)
            .then(b.max_bounty.unwrap_or(0).cmp(&a.max_bounty.unwrap_or(0)))
            .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
}

/// A program in the list.
#[derive(Serialize)]
pub struct Summary {
    platform: String,
    platform_name: String,
    handle: String,
    name: String,
    url: String,
    offers_bounties: bool,
    min_bounty: Option<u64>,
    max_bounty: Option<u64>,
    currency: Option<String>,
    private: bool,
    sections: Vec<&'static str>,
    web3: bool,
    in_scope: usize,
    out_of_scope: usize,
    /// "health", "education" or "government" when an in-scope asset is a
    /// protected site: a session on it needs CyberNeurova's approval.
    protected: Option<&'static str>,
    /// There is a logo at `/v1/programs/:platform/:handle/logo`.
    logo: bool,
    logo_bg: Option<String>,
    industry: Option<String>,
    company: Option<String>,
    /// The start of its description.
    about: Option<String>,
}

/// At most `max` characters (pitfall #1).
fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max { text.to_string() } else { format!("{}…", text.chars().take(max).collect::<String>().trim_end()) }
}

/// The protected sector of an asset's identifier, if any (`cn_security::protected`).
fn protected_of(identifier: &str) -> Option<&'static str> {
    use cn_security::protected::{classify_host, Sector};
    cn_security::scope::hosts_in(identifier).iter().find_map(|h| classify_host(h)).map(|p| match p.sector {
        Sector::Health => "health",
        Sector::Education => "education",
        Sector::Government => "government",
    })
}

fn summary(p: &Program) -> Summary {
    Summary {
        platform: p.platform.clone(),
        platform_name: programs::platform_name(&p.platform).to_string(),
        handle: p.handle.clone(),
        name: p.name.clone(),
        url: p.url.clone(),
        offers_bounties: p.offers_bounties,
        min_bounty: p.min_bounty,
        max_bounty: p.max_bounty,
        currency: p.currency.clone(),
        private: p.private,
        sections: p.domains().into_iter().map(|d| d.as_str()).collect(),
        web3: p.web3(),
        in_scope: p.assets.iter().filter(|a| a.in_scope).count(),
        out_of_scope: p.assets.iter().filter(|a| !a.in_scope).count(),
        protected: p.assets.iter().filter(|a| a.in_scope).find_map(|a| protected_of(&a.identifier)),
        logo: p.profile.logo.is_some(),
        logo_bg: p.profile.logo_bg.clone(),
        industry: p.profile.industry.clone(),
        company: p.profile.company.clone(),
        about: p.profile.about.as_deref().map(|a| clip(a.split("\n\n").next().unwrap_or(a), 180)),
    }
}

#[derive(Deserialize, Default)]
pub struct ListQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    /// web | network | code | os
    #[serde(default)]
    section: Option<String>,
    #[serde(default)]
    bounty: Option<bool>,
    #[serde(default)]
    web3: Option<bool>,
    #[serde(default)]
    private: Option<bool>,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
    /// shuffle (the default) | bounty | name
    #[serde(default)]
    sort: Option<String>,
    /// The shuffle: one order per seed, so pages follow each other.
    #[serde(default)]
    seed: Option<u64>,
}

/// A stable mix of `seed` and a program's key (FNV-1a, then a final mix).
fn shuffle_key(seed: u64, p: &Program) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for b in p.platform.bytes().chain([b'/']).chain(p.handle.bytes()) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^ (h >> 33)
}

/// Programs companies run themselves come with no scope list: they show when
/// the person searches or picks that source, not in the general mix.
fn hidden_by_default(p: &Program, q: &ListQuery, words: &[String]) -> bool {
    p.platform == "disclose" && words.is_empty() && q.platform.as_deref().unwrap_or("").is_empty()
}

/// The order of a page of results. Private programs (the person's own
/// invitations) always come first; with a search, names that match it next.
fn order(hits: &mut [&Program], q: &ListQuery, words: &[String]) {
    let named = |p: &Program| !words.is_empty() && words.iter().all(|w| p.name.to_lowercase().contains(w));
    let rank = |p: &Program| (!p.private, !named(p));
    match q.sort.as_deref() {
        Some("bounty") => hits.sort_by(|a, b| {
            rank(a).cmp(&rank(b)).then(b.offers_bounties.cmp(&a.offers_bounties)).then(b.max_bounty.unwrap_or(0).cmp(&a.max_bounty.unwrap_or(0)))
        }),
        Some("name") => hits.sort_by(|a, b| rank(a).cmp(&rank(b)).then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))),
        _ => {
            let seed = q.seed.unwrap_or(0);
            hits.sort_by_cached_key(|p| (rank(p), shuffle_key(seed, p)));
        }
    }
}

fn matches(p: &Program, q: &ListQuery, words: &[String]) -> bool {
    if q.platform.as_deref().is_some_and(|w| !w.is_empty() && w != p.platform) {
        return false;
    }
    if q.section.as_deref().is_some_and(|w| !w.is_empty() && !p.domains().iter().any(|d| d.as_str() == w)) {
        return false;
    }
    if q.bounty == Some(true) && !p.offers_bounties {
        return false;
    }
    if q.web3 == Some(true) && !p.web3() {
        return false;
    }
    if q.private == Some(true) && !p.private {
        return false;
    }
    words.iter().all(|w| {
        p.name.to_lowercase().contains(w)
            || p.handle.to_lowercase().contains(w)
            || p.profile.company.as_deref().is_some_and(|c| c.to_lowercase().contains(w))
            || p.profile.industry.as_deref().is_some_and(|c| c.to_lowercase().contains(w))
            || p.assets.iter().any(|a| a.in_scope && a.identifier.to_lowercase().contains(w))
    })
}

async fn h1_creds(app: &App, user: &crate::auth::AuthUser) -> Option<(Uuid, String, String)> {
    let keys = app.keys.as_deref()?;
    let who = crate::keys_api::who(app, user).await;
    let (name, token) = keys.platform_token(&who, "hackerone").await.ok().flatten()?;
    Some((who.user, name, token))
}

/// The programs, filtered and a page at a time.
pub async fn list(State(app): State<App>, headers: HeaderMap, Query(q): Query<ListQuery>) -> Result<Json<Value>, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let catalog = app.programs.clone();
    catalog.ensure().await;
    let words: Vec<String> = q.q.as_deref().unwrap_or("").to_lowercase().split_whitespace().map(str::to_string).collect();
    let mut private_error = None;
    let mut all: Vec<Program> = Vec::new();
    if let Some((who, name, token)) = h1_creds(&app, &user).await {
        match catalog.h1_private(who, &name, &token).await {
            Ok(list) => all.extend(list.iter().cloned()),
            Err((_, m)) => private_error = Some(m),
        }
    }
    let public = catalog.all();
    let mut hits: Vec<&Program> = all.iter().chain(public.iter()).filter(|p| matches(p, &q, &words) && !hidden_by_default(p, &q, &words)).collect();
    order(&mut hits, &q, &words);
    // How many self-run programs the general mix leaves out.
    let self_run = if q.platform.as_deref().unwrap_or("").is_empty() && words.is_empty() {
        public.iter().filter(|p| p.platform == "disclose" && matches(p, &q, &words)).count()
    } else {
        0
    };
    let offset = q.offset.unwrap_or(0);
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let page: Vec<Summary> = hits.iter().skip(offset).take(limit).map(|p| summary(p)).collect();
    Ok(Json(serde_json::json!({
        "total": hits.len(),
        "offset": offset,
        "programs": page,
        "self_run": self_run,
        "fetched_at": catalog.fetched.load(Ordering::SeqCst),
        "refreshing": catalog.refreshing.load(Ordering::SeqCst),
        "error": catalog.last_error.lock().ok().and_then(|g| g.clone()),
        "private_error": private_error,
        "platforms": PLATFORMS.iter().map(|p| serde_json::json!({ "id": p, "name": programs::platform_name(p) })).collect::<Vec<_>>(),
    })))
}

/// A program by platform and handle: the public catalog, or (HackerOne) the
/// person's own view of it with their token, which may be private or fuller.
pub async fn find(app: &App, user: &crate::auth::AuthUser, platform: &str, handle: &str) -> Result<Program, Fail> {
    let catalog = app.programs.clone();
    catalog.ensure().await;
    let mut found = catalog.all().iter().find(|p| p.platform == platform && p.handle == handle).cloned();
    if platform == "hackerone" {
        if let Some((_, name, token)) = h1_creds(app, user).await {
            match catalog.h1_program(&name, &token, handle).await {
                Ok(Some(p)) => found = Some(p),
                Ok(None) => {}
                Err((code, m)) if found.is_none() => {
                    return Err(err(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY), m));
                }
                Err(_) => {}
            }
        }
    }
    found.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such program"))
}

/// One program: every asset, its rules link, and the target and scope a
/// session would start from.
pub async fn detail(
    State(app): State<App>,
    Path((platform, handle)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let p = find(&app, &user, &platform, &handle).await?;
    Ok(Json(serde_json::json!({
        "summary": summary(&p),
        "assets": p.assets.iter().map(|a| serde_json::json!({
            "kind": a.kind,
            "kind_label": a.kind.label(),
            "identifier": a.identifier,
            "in_scope": a.in_scope,
            "bounty": a.bounty,
            "max_severity": a.max_severity,
            "instruction": a.instruction,
            "tier": a.tier,
            "section": a.kind.domain().map(|d| d.as_str()),
            "protected": protected_of(&a.identifier),
        })).collect::<Vec<_>>(),
        "notes": p.notes,
        "rules": p.rules,
        "facts": p.facts,
        "profile": {
            "about": p.profile.about,
            "website": p.profile.website,
            "industry": p.profile.industry,
            "company": p.profile.company,
        },
        "target": p.suggested_target(),
        "scope": p.scope_text(),
    })))
}

/// A program's public reports (HackerOne, Bugcrowd). Shown so a person knows
/// what is already known; sessions only check new findings against them.
pub async fn disclosed(
    State(app): State<App>,
    Path((platform, handle)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let p = find(&app, &user, &platform, &handle).await?;
    if p.private {
        return Ok(Json(serde_json::json!({ "supported": false, "reports": [] })));
    }
    let list = app.programs.disclosed(&platform, &handle).await.map_err(|e| err(StatusCode::BAD_GATEWAY, format!("couldn't fetch the public reports: {e}")))?;
    Ok(Json(serde_json::json!({ "supported": publishes_reports(&platform), "reports": *list })))
}

/// A program's logo, served from here (the page's images are same-origin only).
pub async fn logo(
    State(app): State<App>,
    Path((platform, handle)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<axum::response::Response, Fail> {
    use axum::http::header;
    use axum::response::IntoResponse;
    let user = crate::require_user(&app, &headers, None).await?;
    let catalog = app.programs.clone();
    catalog.ensure().await;
    // The public list, then this person's cached private list: never a
    // HackerOne call per logo.
    let mut address = catalog.all().iter().find(|p| p.platform == platform && p.handle == handle).and_then(|p| p.profile.logo.clone());
    if address.is_none() && platform == "hackerone" {
        let who = crate::keys_api::who(&app, &user).await;
        address = catalog
            .private
            .lock()
            .ok()
            .and_then(|g| g.get(&who.user).and_then(|(_, list)| list.iter().find(|p| p.handle == handle).and_then(|p| p.profile.logo.clone())));
    }
    let Some(address) = address else { return Err(err(StatusCode::NOT_FOUND, "no logo")) };
    let Some((bytes, kind)) = catalog.logo(&address).await else { return Err(err(StatusCode::NOT_FOUND, "no logo")) };
    Ok((
        [
            (header::CONTENT_TYPE, kind),
            (header::CACHE_CONTROL, "private, max-age=86400"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'"),
        ],
        bytes,
    )
        .into_response())
}

pub async fn refresh(State(app): State<App>, headers: HeaderMap) -> Result<Json<Value>, Fail> {
    crate::require_user(&app, &headers, None).await?;
    let n = app.programs.clone().refresh().await.map_err(|e| err(StatusCode::BAD_GATEWAY, e))?;
    Ok(Json(serde_json::json!({ "programs": n })))
}

// ── platform accounts ────────────────────────────────────────────────────────

fn keys(app: &App) -> Result<&crate::model_keys::Keys, Fail> {
    app.keys.as_deref().ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "saved tokens are off on this server: it needs CN_KEYS_KEY"))
}

pub async fn accounts(State(app): State<App>, headers: HeaderMap) -> Result<Json<Value>, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let Some(k) = app.keys.as_deref() else {
        return Ok(Json(serde_json::json!({ "enabled": false, "accounts": [] })));
    };
    let who = crate::keys_api::who(&app, &user).await;
    let list = k.platforms(&who).await.map_err(|e| err(StatusCode::from_u16(e.0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), e.1))?;
    Ok(Json(serde_json::json!({ "enabled": true, "accounts": list })))
}

#[derive(Deserialize)]
pub struct AccountReq {
    platform: String,
    username: String,
    token: String,
}

/// Save a platform token, after the platform accepts it. HackerOne only for now.
pub async fn add_account(State(app): State<App>, headers: HeaderMap, Json(req): Json<AccountReq>) -> Result<Json<Value>, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let k = keys(&app)?;
    if req.platform != "hackerone" {
        return Err(err(StatusCode::BAD_REQUEST, "only HackerOne tokens are supported so far"));
    }
    let username = req.username.trim();
    if username.is_empty() || username.len() > 100 {
        return Err(err(StatusCode::BAD_REQUEST, "give your HackerOne user name"));
    }
    app.programs
        .h1_check(username, req.token.trim())
        .await
        .map_err(|(code, m)| err(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY), m))?;
    let who = crate::keys_api::who(&app, &user).await;
    let view = k
        .put_platform(&who, "hackerone", username, &req.token)
        .await
        .map_err(|e| err(StatusCode::from_u16(e.0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), e.1))?;
    if let Ok(mut g) = app.programs.private.lock() {
        g.remove(&who.user);
    }
    Ok(Json(serde_json::json!(view)))
}

pub async fn delete_account(State(app): State<App>, Path(id): Path<Uuid>, headers: HeaderMap) -> Result<StatusCode, Fail> {
    let user = crate::require_user(&app, &headers, None).await?;
    let who = crate::keys_api::who(&app, &user).await;
    keys(&app)?
        .remove_platform(&who, id)
        .await
        .map_err(|e| err(StatusCode::from_u16(e.0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), e.1))?;
    if let Ok(mut g) = app.programs.private.lock() {
        g.remove(&who.user);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_assets_are_tagged() {
        assert_eq!(protected_of("*.city.gov.uk"), Some("government"));
        assert_eq!(protected_of("https://records.nhs.uk/login"), Some("health"));
        // A name alone isn't tagged: a run's start reads the site's page.
        assert_eq!(protected_of("https://portal.st-marys-hospital.org/login"), None);
        assert_eq!(protected_of("shop.example.com"), None);
    }

    #[test]
    fn the_list_is_shuffled_per_seed_and_self_run_programs_wait_for_a_search() {
        let dir = std::env::temp_dir().join(format!("cn_programs_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let many: Vec<String> = (0..40)
            .map(|i| format!(r#"{{"id": "p{i}", "name": "Program {i}", "max_bounty": {}, "targets": {{"in_scope": [{{"target": "https://p{i}.test", "type": "web-application"}}]}}}}"#, i * 10))
            .collect();
        std::fs::write(dir.join("yeswehack.json"), format!("[{}]", many.join(","))).unwrap();
        std::fs::write(dir.join("disclose.json"), r#"[{"program_name": "Acme", "policy_url": "https://acme.test/security", "policy_url_status": "alive"}]"#).unwrap();
        let c = Catalog::new(dir.clone());
        c.load_cached();
        let all = c.all();
        let run = |q: &ListQuery, words: &[String]| -> Vec<String> {
            let mut hits: Vec<&Program> = all.iter().filter(|p| matches(p, q, words) && !hidden_by_default(p, q, words)).collect();
            order(&mut hits, q, words);
            hits.iter().map(|p| p.handle.clone()).collect()
        };
        let a = run(&ListQuery { seed: Some(1), ..Default::default() }, &[]);
        let b = run(&ListQuery { seed: Some(2), ..Default::default() }, &[]);
        assert_eq!(a.len(), 40, "self-run programs aren't in the general mix");
        assert_ne!(a, b, "another seed, another order");
        assert_eq!(a, run(&ListQuery { seed: Some(1), ..Default::default() }, &[]), "one seed, one order: pages follow on");
        assert_eq!(run(&ListQuery { sort: Some("bounty".into()), ..Default::default() }, &[])[0], "p39");
        assert_eq!(run(&ListQuery::default(), &["acme".to_string()]), ["acme"], "a search finds them");
        assert_eq!(run(&ListQuery { platform: Some("disclose".into()), ..Default::default() }, &[]), ["acme"], "so does picking the source");
        let named = run(&ListQuery { seed: Some(3), ..Default::default() }, &["program".to_string(), "7".to_string()]);
        let mut sorted = named.clone();
        sorted.sort();
        assert_eq!(sorted, ["p17", "p27", "p37", "p7"], "a search matches the name");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_cache_is_read_from_disk_and_sorted() {
        let dir = std::env::temp_dir().join(format!("cn_programs_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("yeswehack.json"), r#"[
            {"id": "small", "name": "Small", "min_bounty": 10, "max_bounty": 100, "targets": {"in_scope": [{"target": "https://s.test", "type": "web-application"}]}},
            {"id": "big", "name": "Big", "min_bounty": 10, "max_bounty": 9000, "targets": {"in_scope": [{"target": "10.0.0.0/24", "type": "ip-range"}]}}
        ]"#).unwrap();
        let c = Catalog::new(dir.clone());
        c.load_cached();
        let all = c.all();
        assert_eq!(all.iter().map(|p| p.handle.as_str()).collect::<Vec<_>>(), ["big", "small"]);
        assert!(c.fetched.load(Ordering::SeqCst) > 0);
        let q = ListQuery { section: Some("web".into()), ..Default::default() };
        assert_eq!(all.iter().filter(|p| matches(p, &q, &[])).count(), 1);
        let q = ListQuery::default();
        assert_eq!(all.iter().filter(|p| matches(p, &q, &["s.test".to_string()])).count(), 1, "searches in-scope assets");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn only_real_images_are_served_as_logos() {
        assert_eq!(image_type(b"\x89PNG\r\n\x1a\n...."), Some("image/png"));
        assert_eq!(image_type(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("image/jpeg"));
        assert_eq!(image_type(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(image_type(b"<svg xmlns='http://www.w3.org/2000/svg'><script/></svg>"), None);
        assert_eq!(image_type(b"<html>"), None);
    }

    #[test]
    fn profiles_are_joined_in_and_searched() {
        let dir = std::env::temp_dir().join(format!("cn_programs_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("yeswehack.json"), r#"[{"id": "shop", "name": "Shop", "max_bounty": 100, "targets": {"in_scope": [{"target": "https://s.test", "type": "web-application"}]}}]"#).unwrap();
        std::fs::write(dir.join("profiles.json"), r#"{"yeswehack/shop": {"logo": "https://cdn-yeswehack.com/business-unit/logo/x", "industry": "Retail", "company": "Shop GmbH", "about": "We sell things.\n\nMore."}}"#).unwrap();
        let c = Catalog::new(dir.clone());
        c.load_cached();
        let all = c.all();
        let s = summary(&all[0]);
        assert!(s.logo);
        assert_eq!((s.industry.as_deref(), s.about.as_deref()), (Some("Retail"), Some("We sell things.")));
        assert!(c.profiles_fetched.load(Ordering::SeqCst) > 0);
        assert_eq!(all.iter().filter(|p| matches(p, &ListQuery::default(), &["gmbh".to_string()])).count(), 1, "searches the company");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A fake HackerOne API answering every request with `body` (or 401).
    async fn fake_h1(status: u16, body: &'static str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/hackers", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let authed = req.to_ascii_lowercase().contains("authorization: basic ");
                let (code, text) = if authed { (status, body) } else { (401, "{}") };
                let resp = format!("HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}", text.len());
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        url
    }

    #[tokio::test]
    async fn private_hackerone_programs_come_from_the_persons_token() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let body = r#"{"data": [
            {"id": "1", "type": "program", "attributes": {"handle": "secret", "name": "Secret", "state": "soft_launched", "submission_state": "open", "offers_bounties": true}},
            {"id": "2", "type": "program", "attributes": {"handle": "public", "name": "Public", "state": "public_mode", "submission_state": "open"}}
        ], "links": {}}"#;
        let api = fake_h1(200, body).await;
        let c = Catalog::with_h1(std::env::temp_dir().join("cn_programs_unused"), api);
        c.h1_check("alice", "token").await.unwrap();
        let list = c.h1_private(Uuid::from_u128(1), "alice", "token").await.unwrap();
        assert_eq!(list.iter().map(|p| p.handle.as_str()).collect::<Vec<_>>(), ["secret"], "public ones come from the dataset");

        let api = fake_h1(401, "{}").await;
        let c = Catalog::with_h1(std::env::temp_dir().join("cn_programs_unused"), api);
        let e = c.h1_check("alice", "wrong").await.unwrap_err();
        assert_eq!(e.0, 400);
    }

    /// Live: public reports from HackerOne and Bugcrowd.
    /// `cargo test -p cn_web live_public_reports -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn live_public_reports() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("cn_disclosed_live_{}", Uuid::new_v4()));
        let c = Catalog::new(dir.clone());
        for (platform, handle) in [("hackerone", "gitlab"), ("bugcrowd", "tesla")] {
            let list = c.disclosed(platform, handle).await.unwrap();
            eprintln!("{platform}/{handle}: {} public reports; newest: {:?}", list.len(), list.first().map(|d| (&d.title, &d.severity, &d.disclosed)));
            assert!(list.len() >= 5, "{platform}: {}", list.len());
            assert!(dir.join("disclosed").join(format!("{platform}-{handle}.json")).exists(), "cached on disk");
        }
        assert!(c.disclosed("intigriti", "x").await.unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Live: the real dataset. `cargo test -p cn_web live_programs -- --ignored`
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn live_programs_dataset_parses() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("cn_programs_live_{}", Uuid::new_v4()));
        let c = Arc::new(Catalog::new(dir.clone()));
        let n = c.clone().refresh().await.unwrap();
        let all = c.all();
        for p in PLATFORMS {
            let count = all.iter().filter(|x| x.platform == p).count();
            eprintln!("{p}: {count}");
            assert!(count > 10, "{p}: {count}");
        }
        assert!(n > 500, "{n}");
        assert!(all.iter().any(|p| p.web3()), "some program has smart contracts");
        c.refresh_profiles().await;
        let all = c.all();
        for p in PLATFORMS {
            let with_logo = all.iter().filter(|x| x.platform == p && x.profile.logo.is_some()).count();
            let about = all.iter().filter(|x| x.platform == p && x.profile.about.is_some()).count();
            eprintln!("{p}: {with_logo} logos, {about} descriptions");
            assert!(with_logo > 5, "{p}: {with_logo} logos");
        }
        let first = all.iter().find_map(|p| p.profile.logo.clone()).unwrap();
        let (bytes, kind) = c.logo(&first).await.expect("a logo downloads");
        eprintln!("logo: {kind}, {} bytes", bytes.len());
        assert!(c.logo("https://example.com/x.png").await.is_none(), "only the platforms' image hosts");
        let _ = std::fs::remove_dir_all(dir);
    }
}
