//! Models on the person's own computer (the local app only).
//!
//! Ollama and LM Studio do the running; this finds them, says what this computer
//! can run, downloads models through Ollama and sets them up. Neither program is
//! ever installed from here (the person does that), and nothing is started or
//! downloaded without being asked for.
//!
//!   GET  `/v1/local-models`              hardware, servers, models here, ideas
//!   GET  `/v1/local-models/check?name=`  would this model run here?
//!   POST `/v1/local-models/start`        start Ollama
//!   POST `/v1/local-models/pull`         download a model (`{name}`)
//!   GET  `/v1/local-models/pulls`        how the downloads are going
//!   POST `/v1/local-models/cancel`       stop that download
//!   POST `/v1/local-models/use`          set a downloaded model up for runs
//!   POST `/v1/local-models/remove`       delete a model from this computer
//!
//! # Why "use" makes a copy
//!
//! Ollama's OpenAI-style API has no window per request, and its default cuts a
//! long prompt without a word. So a model is set up as `cnsecurity/<name>`: the
//! same files (no extra disk) with `num_ctx` set to what this computer can hold.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use cn_core::providers;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{err, App, ErrorResp};

type Fail = (StatusCode, Json<ErrorResp>);

const OLLAMA: &str = "http://127.0.0.1:11434";
const LM_STUDIO: &str = "http://127.0.0.1:1234";
const REGISTRY: &str = "https://registry.ollama.ai/v2";
/// Set-up copies live under this name.
const OURS: &str = "cnsecurity/";
const GB: u64 = 1_000_000_000;
/// The program itself, buffers, and what the graph needs while it runs.
const OVERHEAD: u64 = GB;
/// Windows to try, largest first. More than this slows a local model too much.
const WINDOWS: [u64; 4] = [65_536, 49_152, 32_768, providers::MIN_LOCAL_WINDOW as u64];

const IDEAS: &[(&str, &str, u64)] = &[
    ("qwen3.5:9b", "Small and quick. Fine for short tasks.", 6_550_825_373),
    ("qwen3:14b", "A good middle size for a 16 GB graphics card.", 9_276_198_077),
    ("gpt-oss:20b", "Strong at steps and tools for its size.", 13_793_441_427),
    ("devstral-small-2:24b", "Made for code work.", 15_177_373_679),
    ("qwen3.6:27b", "Good all-round reasoning.", 17_769_076_719),
    ("qwen3-coder:30b", "Code work, quick for its size.", 18_556_700_222),
    ("glm-4.7-flash:latest", "Long tasks with many steps.", 19_019_270_411),
    ("qwen3.6:35b", "A strong choice for a 32 GB card.", 22_621_314_161),
    ("gpt-oss:120b", "For a workstation with a lot of memory.", 65_369_819_443),
];

/// CyberNeurova's own models, small to big. They are on Hugging Face, whose copy
/// doesn't tell Ollama how the model calls tools, so setting one up says it.
struct Own {
    name: &'static str,
    label: &'static str,
    about: &'static str,
    size: u64,
    /// The set-up copy's name, after [`OURS`].
    copy: &'static str,
    renderer: &'static str,
    parser: &'static str,
}

const HF: &str = "https://huggingface.co/v2";

const OWN: &[Own] = &[
    Own {
        name: "hf.co/cyberneurova/CyberNeurova-Gemma-4-12B-it-abliterated:Q4_K_M",
        label: "CyberNeurova Gemma 4 12B",
        about: "Our smallest. For a 12 GB graphics card.",
        size: 7_381_382_528,
        copy: "cyberneurova-gemma-4-12b:q4",
        renderer: "gemma4",
        parser: "gemma4",
    },
    Own {
        name: "hf.co/cyberneurova/cyberneurova-gemma-4-26B-A4B-GGUF:Q4_K_M",
        label: "CyberNeurova Gemma 4 26B",
        about: "Quick for its size. For a 24 GB card.",
        size: 16_796_011_296,
        copy: "cyberneurova-gemma-4-26b:q4",
        renderer: "gemma4",
        parser: "gemma4",
    },
    Own {
        name: "hf.co/cyberneurova/cyberneurova-Qwen3.8-27B-GGUF:Q4_K_M",
        label: "CyberNeurova Qwen 3.8 27B",
        about: "Good all-round. For a 24 GB card.",
        size: 17_741_860_608,
        copy: "cyberneurova-qwen3.8-27b:q4",
        renderer: "qwen3.8",
        parser: "qwen3.5",
    },
    Own {
        name: "hf.co/cyberneurova/cyberneurova-Qwen3.8-27B-GGUF:Q8_0",
        label: "CyberNeurova Qwen 3.8 27B, full quality",
        about: "Our most exact. For 48 GB of graphics memory.",
        size: 29_978_230_528,
        copy: "cyberneurova-qwen3.8-27b:q8",
        renderer: "qwen3.8",
        parser: "qwen3.5",
    },
];

fn own(name: &str) -> Option<&'static Own> {
    OWN.iter().find(|o| o.name.eq_ignore_ascii_case(name.trim()))
}

// ── this computer ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub(crate) struct Hardware {
    ram: u64,
    /// Graphics memory of the largest card; 0 when none was found.
    vram: u64,
    gpu: Option<String>,
    /// The graphics chip uses the main memory (Apple silicon).
    shared_memory: bool,
    /// Free space where Ollama keeps its models.
    disk_free: u64,
}

fn hardware() -> Hardware {
    let mut sys = sysinfo::System::new();
    sys.refresh_memory();
    let ram = sys.total_memory();
    let shared_memory = cfg!(all(target_os = "macos", target_arch = "aarch64"));
    let (gpu, vram) = if shared_memory { (Some("Apple silicon".into()), ram * 70 / 100) } else { largest_gpu() };
    let dir = ollama_models_dir();
    let disk_free = sysinfo::Disks::new_with_refreshed_list()
        .iter()
        .filter(|d| dir.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len())
        .map_or(0, |d| d.available_space());
    Hardware { ram, vram, gpu, shared_memory, disk_free }
}

fn ollama_models_dir() -> PathBuf {
    std::env::var_os("OLLAMA_MODELS")
        .map(PathBuf::from)
        .or_else(|| Some(std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?).map(|h| PathBuf::from(h).join(".ollama").join("models")))
        .unwrap_or_default()
}

/// The largest graphics card and its memory; kept, since it doesn't change.
fn largest_gpu() -> (Option<String>, u64) {
    static G: OnceLock<(Option<String>, u64)> = OnceLock::new();
    G.get_or_init(|| find_gpus().into_iter().max_by_key(|(_, m)| *m).map_or((None, 0), |(n, m)| (Some(n), m))).clone()
}

/// The registry holds the real size; WMI's is 32-bit and stops at 4 GB.
#[cfg(windows)]
fn find_gpus() -> Vec<(String, u64)> {
    use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
    let Ok(class) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}")
    else {
        return Vec::new();
    };
    class
        .enum_keys()
        .flatten()
        .filter_map(|k| {
            let k = class.open_subkey(k).ok()?;
            let name: String = k.get_value("DriverDesc").ok()?;
            let v = k.get_raw_value("HardwareInformation.qwMemorySize").ok()?;
            let bytes: [u8; 8] = v.bytes.get(..8)?.try_into().ok()?;
            // A small "card" is the processor's own graphics: it uses the main memory.
            Some((name, u64::from_le_bytes(bytes))).filter(|(_, m)| *m >= 2 * GB)
        })
        .collect()
}

#[cfg(not(windows))]
fn find_gpus() -> Vec<(String, u64)> {
    let mut out = Vec::new();
    if let Ok(o) = std::process::Command::new("nvidia-smi").args(["--query-gpu=name,memory.total", "--format=csv,noheader,nounits"]).output() {
        for l in String::from_utf8_lossy(&o.stdout).lines() {
            if let Some((n, mb)) = l.rsplit_once(',') {
                out.extend(mb.trim().parse::<u64>().ok().map(|m| (n.trim().to_string(), m * 1_048_576)));
            }
        }
    }
    for e in std::fs::read_dir("/sys/class/drm").into_iter().flatten().flatten() {
        let vram = std::fs::read_to_string(e.path().join("device/mem_info_vram_total")).ok().and_then(|t| t.trim().parse::<u64>().ok());
        out.extend(vram.filter(|m| *m >= 2 * GB).map(|m| ("AMD graphics".to_string(), m)));
    }
    out
}

/// Where a model would run here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Fit {
    /// All of it in graphics memory: quick.
    Gpu,
    /// Partly or wholly in main memory: works, slowly.
    Slow,
    /// Too big for this computer.
    No,
}

fn fit(hw: &Hardware, weights: u64, context: u64) -> Fit {
    let need = weights + context + OVERHEAD;
    if hw.vram > 0 && need <= hw.vram * 95 / 100 {
        return Fit::Gpu;
    }
    // The system and the sandbox need room too.
    let spare = (hw.ram * 70 / 100) + if hw.shared_memory { 0 } else { hw.vram * 90 / 100 };
    if need <= spare { Fit::Slow } else { Fit::No }
}

/// The context's memory at the smallest window, before a model's real shape is known.
fn guessed_context(weights: u64) -> u64 {
    (weights * 15 / 100).clamp(GB / 2, 4 * GB)
}

/// Memory a window takes, from the model's own numbers, layer by layer: some
/// layers have fewer heads, and some only remember the last few tokens
/// (checked against the sizes Ollama logs for gemma4:12b).
fn context_bytes(show: &Value, window: u64) -> Option<u64> {
    let info = show["model_info"].as_object()?;
    let get = |end: &str| info.iter().find(|(k, _)| k.ends_with(end)).map(|(_, v)| v);
    let num = |end: &str| get(end).and_then(|v| v.as_u64().or_else(|| v.as_array()?.iter().filter_map(Value::as_u64).max()));
    let at = |end: &str, i: u64| get(end).and_then(|v| v.as_u64().or_else(|| v.as_array()?.get(i as usize)?.as_u64()));
    let layers = num(".block_count")?;
    let heads = num(".attention.head_count")?.max(1);
    let key = num(".attention.key_length").or_else(|| Some(num(".embedding_length")? / heads))?;
    let short = num(".attention.sliding_window").filter(|w| *w > 0);
    let pattern = get(".attention.sliding_window_pattern").and_then(Value::as_array);
    let mut sum = 0u64;
    for i in 0..layers {
        let kv = at(".attention.head_count_kv", i).or_else(|| num(".attention.head_count_kv")).unwrap_or(heads);
        let slides = pattern.and_then(|p| p.get(i as usize)).and_then(Value::as_bool) == Some(true);
        let (key, tokens) = match short {
            Some(w) if slides => (num(".attention.key_length_swa").unwrap_or(key), window.min(w * 2 + 1024)),
            _ => (key, window),
        };
        // Keys and values, two bytes each.
        sum += kv * key * 2 * 2 * tokens;
    }
    Some(sum)
}

/// The window to set a model up with: the largest that stays in graphics memory,
/// else the largest this computer holds at all.
fn best_window(hw: &Hardware, weights: u64, show: &Value) -> Option<u64> {
    let most = show["model_info"]
        .as_object()
        .and_then(|i| i.iter().find(|(k, _)| k.ends_with(".context_length")).and_then(|(_, v)| v.as_u64()))
        .unwrap_or(WINDOWS[3]);
    let context = |w: u64| context_bytes(show, w).unwrap_or_else(|| guessed_context(weights) / WINDOWS[3] * w);
    let can = |want: Fit| WINDOWS.iter().copied().filter(|w| *w <= most).find(|w| fit(hw, weights, context(*w)) == want);
    can(Fit::Gpu).or_else(|| can(Fit::Slow).map(|w| w.min(WINDOWS[2])))
}

// ── Ollama ───────────────────────────────────────────────────────────────────

fn http() -> &'static reqwest::Client {
    static C: OnceLock<reqwest::Client> = OnceLock::new();
    C.get_or_init(|| {
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default()
    })
}

async fn ask(req: reqwest::RequestBuilder, secs: u64) -> Result<Value, String> {
    let r = req.timeout(Duration::from_secs(secs)).send().await.map_err(|_| "no answer".to_string())?;
    let ok = r.status().is_success();
    let v: Value = r.json().await.unwrap_or_default();
    if ok { Ok(v) } else { Err(v["error"].as_str().unwrap_or("it refused").to_string()) }
}

async fn ollama(path: &str, body: Option<Value>, secs: u64) -> Result<Value, String> {
    let url = format!("{OLLAMA}{path}");
    ask(match body { Some(b) => http().post(url).json(&b), None => http().get(url) }, secs).await
}

/// Ollama's program, where its installers put it.
fn ollama_program() -> Option<PathBuf> {
    let exe = if cfg!(windows) { "ollama.exe" } else { "ollama" };
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    if let Some(l) = std::env::var_os("LOCALAPPDATA") {
        dirs.push(PathBuf::from(l).join("Programs").join("Ollama"));
    }
    dirs.extend(["/usr/local/bin", "/usr/bin", "/opt/homebrew/bin", "/Applications/Ollama.app/Contents/Resources"].map(PathBuf::from));
    dirs.into_iter().map(|d| d.join(exe)).find(|p| p.is_file())
}

fn lm_studio_here() -> bool {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from).unwrap_or_default();
    home.join(".lmstudio").is_dir() || Path::new("/Applications/LM Studio.app").is_dir()
}

/// A name in Ollama's own library or a person's space there (`qwen3:8b`,
/// `someone/model:tag`): never another host's, whose size can't be checked first.
fn model_name(raw: &str) -> Result<String, &'static str> {
    if let Some(o) = own(raw) {
        return Ok(o.name.to_string());
    }
    const BAD: &str = "give a model name from ollama.com, like qwen3:8b";
    let n = raw.trim().to_ascii_lowercase();
    let (path, tag) = n.split_once(':').unwrap_or((&n, "latest"));
    let word = |s: &str| !s.is_empty() && s.len() <= 80 && !s.starts_with(['.', '-']) && !s.contains("..") && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    let parts: Vec<&str> = path.split('/').collect();
    // A dot in the first of two parts would be a host.
    if parts.len() > 2 || !parts.iter().all(|p| word(p)) || !word(tag) || (parts.len() == 2 && parts[0].contains('.')) {
        return Err(BAD);
    }
    Ok(format!("{path}:{tag}"))
}

/// The copy's name: `qwen3:8b` → `cnsecurity/qwen3:8b`.
fn our_name(name: &str) -> String {
    if let Some(o) = own(name) {
        return format!("{OURS}{}", o.copy);
    }
    format!("{OURS}{}", name.replace('/', "-"))
}

/// How big a model is, from Ollama's registry, without downloading it.
async fn registry_size(name: &str) -> Result<u64, String> {
    static SEEN: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
    let seen = SEEN.get_or_init(Default::default);
    if let Some(n) = seen.lock().unwrap().get(name) {
        return Ok(*n);
    }
    let (path, tag) = name.split_once(':').unwrap_or((name, "latest"));
    let ours = own(name).is_some();
    let site = if ours { "huggingface.co" } else { "ollama.com" };
    let url = match path.strip_prefix("hf.co/").filter(|_| ours) {
        Some(p) => format!("{HF}/{p}/manifests/{tag}"),
        None if path.contains('/') => format!("{REGISTRY}/{path}/manifests/{tag}"),
        None => format!("{REGISTRY}/library/{path}/manifests/{tag}"),
    };
    let r = http()
        .get(url)
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .map_err(|_| format!("Couldn't reach {site} to check the model's size."))?;
    if r.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(format!("{site} has no model called {name}."));
    }
    let v: Value = r.json().await.unwrap_or_default();
    let size: u64 = v["layers"].as_array().into_iter().flatten().filter_map(|l| l["size"].as_u64()).sum();
    if size < 1_000_000 {
        return Err(format!("{name} can't be downloaded: it has no size (a cloud-only model, perhaps)."));
    }
    seen.lock().unwrap().insert(name.to_string(), size);
    Ok(size)
}

// ── downloads ────────────────────────────────────────────────────────────────

#[derive(Clone, Serialize)]
struct Pull {
    name: String,
    got: u64,
    total: u64,
    /// `downloading`, `done` or `failed`.
    state: &'static str,
    error: Option<String>,
    #[serde(skip)]
    stop: Arc<AtomicBool>,
}

fn pulls() -> std::sync::MutexGuard<'static, Vec<Pull>> {
    static P: OnceLock<Mutex<Vec<Pull>>> = OnceLock::new();
    P.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner())
}

fn set_pull(name: &str, f: impl FnOnce(&mut Pull)) {
    if let Some(p) = pulls().iter_mut().find(|p| p.name == name) {
        f(p);
    }
}

/// Follow one of Ollama's progress lines. The layers come one after another, so
/// the bytes are added up by layer.
fn progress(line: &Value, layers: &mut HashMap<String, u64>) -> Result<Option<u64>, String> {
    if let Some(e) = line["error"].as_str() {
        return Err(e.to_string());
    }
    if let (Some(d), Some(c)) = (line["digest"].as_str(), line["completed"].as_u64()) {
        layers.insert(d.to_string(), c);
    }
    Ok((!layers.is_empty()).then(|| layers.values().sum()))
}

async fn pull(name: &str, stop: &AtomicBool) -> Result<(), String> {
    use futures_util::StreamExt;
    let r = http()
        .post(format!("{OLLAMA}/api/pull"))
        .json(&json!({ "model": name, "stream": true }))
        .send()
        .await
        .map_err(|_| "Ollama stopped answering.".to_string())?;
    if !r.status().is_success() {
        return Err("Ollama refused the download.".into());
    }
    let mut body = r.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    let mut layers = HashMap::new();
    let mut done = false;
    loop {
        if stop.load(Ordering::Relaxed) {
            // Dropping the stream makes Ollama stop; it keeps what it has, to carry on later.
            return Err("Stopped.".into());
        }
        // A quiet stream still notices Stop.
        let chunk = match tokio::time::timeout(Duration::from_millis(500), body.next()).await {
            Err(_) => continue,
            Ok(None) => break,
            Ok(Some(c)) => c.map_err(|_| "The download was cut off. Start it again to carry on.".to_string())?,
        };
        buf.extend_from_slice(&chunk);
        while let Some(i) = buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buf.drain(..=i).collect();
            let Ok(v) = serde_json::from_slice::<Value>(&line) else { continue };
            if let Some(got) = progress(&v, &mut layers)? {
                set_pull(name, |p| p.got = got.min(p.total));
            }
            done |= v["status"].as_str() == Some("success");
        }
    }
    if done { Ok(()) } else { Err("The download was cut off. Start it again to carry on.".into()) }
}

// ── API ──────────────────────────────────────────────────────────────────────

async fn local(app: &App, headers: &HeaderMap) -> Result<crate::auth::AuthUser, Fail> {
    if !app.local {
        return Err(err(StatusCode::NOT_FOUND, "Models on your own computer work in the CN Security app there."));
    }
    crate::require_user(app, headers, None).await
}

fn bad(e: impl Into<String>) -> Fail {
    err(StatusCode::BAD_REQUEST, e.into())
}

async fn hardware_now() -> Hardware {
    tokio::task::spawn_blocking(hardware).await.unwrap_or(Hardware { ram: 0, vram: 0, gpu: None, shared_memory: false, disk_free: 0 })
}

pub(crate) async fn list(State(app): State<App>, headers: HeaderMap) -> Result<Json<Value>, Fail> {
    if !app.local {
        return Ok(Json(json!({ "enabled": false })));
    }
    local(&app, &headers).await?;
    let hw = hardware_now().await;
    let (version, lms, tags) = tokio::join!(
        ollama("/api/version", None, 2),
        ask(http().get(format!("{LM_STUDIO}/v1/models")), 2),
        ollama("/api/tags", None, 5),
    );
    let all = tags.ok().and_then(|t| t["models"].as_array().cloned()).unwrap_or_default();
    let names: Vec<String> = all.iter().filter_map(|m| m["name"].as_str().map(str::to_string)).collect();
    let mut models = Vec::new();
    for m in all.iter().take(100) {
        let Some(name) = m["name"].as_str().filter(|n| !n.starts_with(OURS)) else { continue };
        let size = m["size"].as_u64().unwrap_or(0);
        // Ollama's own cloud models have no file here: they don't run on this computer.
        if size < 1_000_000 {
            continue;
        }
        let show = ollama("/api/show", Some(json!({ "model": name })), 10).await.unwrap_or_default();
        let ours = our_name(name);
        let window = if names.contains(&ours) {
            ollama("/api/show", Some(json!({ "model": ours })), 10).await.ok().and_then(|s| providers::ollama_window(&s))
        } else {
            None
        };
        let context = context_bytes(&show, WINDOWS[3]).unwrap_or_else(|| guessed_context(size));
        models.push(json!({
            "name": name,
            "size": size,
            "parameters": m["details"]["parameter_size"],
            "label": own(name).map(|o| o.label),
            "tools": own(name).is_some() || providers::ollama_can(&show, "tools"),
            "vision": providers::ollama_can(&show, "vision"),
            "fit": fit(&hw, size, context),
            // Set up for runs, with this window.
            "window": window,
            "model_key": window.map(|_| providers::model_key(providers::OLLAMA, &ours)),
        }));
    }
    let have = |n: &str| names.iter().any(|h| h.eq_ignore_ascii_case(n));
    let idea = |n: &str, label: Option<&str>, about: &str, size: u64| json!({ "name": n, "label": label, "about": about, "size": size, "fit": fit(&hw, size, guessed_context(size)) });
    // Ours first.
    let ideas: Vec<_> = OWN
        .iter()
        .filter(|o| !have(o.name))
        .map(|o| idea(o.name, Some(o.label), o.about, o.size))
        .chain(IDEAS.iter().filter(|(n, _, _)| !have(n)).map(|(n, about, size)| idea(n, None, about, *size)))
        .collect();
    Ok(Json(json!({
        "enabled": true,
        "hardware": hw,
        "ollama": {
            "installed": version.is_ok() || ollama_program().is_some(),
            "running": version.is_ok(),
            "version": version.ok().map(|v| v["version"].clone()),
            "download": "https://ollama.com/download",
        },
        "lmstudio": {
            "installed": lms.is_ok() || lm_studio_here(),
            "running": lms.is_ok(),
            "models": lms.ok().and_then(|v| v["data"].as_array().map(Vec::len)).unwrap_or(0),
            "download": "https://lmstudio.ai/download",
        },
        "models": models,
        "ideas": ideas,
        "pulls": pulls().clone(),
    })))
}

#[derive(Deserialize)]
pub(crate) struct Named {
    name: String,
}

/// What a model needs here, and whether it fits.
async fn checked(name: &str) -> Result<(String, u64, Fit, Hardware), Fail> {
    let name = model_name(name).map_err(bad)?;
    let size = registry_size(&name).await.map_err(bad)?;
    let hw = hardware_now().await;
    Ok((name, size, fit(&hw, size, guessed_context(size)), hw))
}

fn gb(n: u64) -> String {
    format!("{:.1} GB", n as f64 / GB as f64)
}

/// Why a download can't start, if it can't.
fn refuse(size: u64, f: Fit, hw: &Hardware) -> Option<String> {
    if f == Fit::No {
        return Some(format!(
            "This model is too big for this computer: it needs about {} of memory. This computer has {}{}.",
            gb(size + guessed_context(size) + OVERHEAD),
            gb(hw.ram),
            if hw.vram > 0 && !hw.shared_memory { format!(", and {} of graphics memory", gb(hw.vram)) } else { String::new() },
        ));
    }
    if hw.disk_free < size + 5 * GB {
        return Some(format!("Not enough disk space: the download is {} and {} is free. Keep 5 GB spare.", gb(size), gb(hw.disk_free)));
    }
    None
}

pub(crate) async fn check(State(app): State<App>, headers: HeaderMap, Query(q): Query<Named>) -> Result<Json<Value>, Fail> {
    local(&app, &headers).await?;
    let (name, size, f, hw) = checked(&q.name).await?;
    Ok(Json(json!({ "name": name, "size": size, "fit": f, "problem": refuse(size, f, &hw) })))
}

pub(crate) async fn start(State(app): State<App>, headers: HeaderMap) -> Result<Json<Value>, Fail> {
    local(&app, &headers).await?;
    if ollama("/api/version", None, 2).await.is_ok() {
        return Ok(Json(json!({ "running": true })));
    }
    let program = ollama_program().ok_or_else(|| bad("Ollama isn't installed. Get it from ollama.com/download."))?;
    let mut c = std::process::Command::new(&program);
    // Only for programs on this computer, whatever the person's environment says.
    c.arg("serve").env("OLLAMA_HOST", "127.0.0.1:11434");
    c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // No window, and not stopped by this terminal's Ctrl-C.
        c.creation_flags(0x0800_0000 | 0x0000_0200);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
    }
    c.spawn().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("Ollama didn't start: {e}")))?;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if ollama("/api/version", None, 2).await.is_ok() {
            return Ok(Json(json!({ "running": true })));
        }
    }
    Err(err(StatusCode::GATEWAY_TIMEOUT, "Ollama didn't start in 20 seconds. Open it yourself, then try again."))
}

pub(crate) async fn pull_now(State(app): State<App>, headers: HeaderMap, Json(q): Json<Named>) -> Result<Json<Value>, Fail> {
    local(&app, &headers).await?;
    let (name, size, f, hw) = checked(&q.name).await?;
    if let Some(why) = refuse(size, f, &hw) {
        return Err(err(StatusCode::CONFLICT, why));
    }
    if ollama("/api/version", None, 3).await.is_err() {
        return Err(err(StatusCode::CONFLICT, "Ollama isn't running. Start it first."));
    }
    let stop = Arc::new(AtomicBool::new(false));
    {
        let mut p = pulls();
        if p.iter().any(|x| x.state == "downloading") {
            return Err(err(StatusCode::CONFLICT, "Another model is downloading. Wait for it, or stop it."));
        }
        p.retain(|x| x.name != name);
        p.push(Pull { name: name.clone(), got: 0, total: size, state: "downloading", error: None, stop: stop.clone() });
    }
    let n = name.clone();
    tokio::spawn(async move {
        let out = pull(&n, &stop).await;
        set_pull(&n, |p| match out {
            Ok(()) => {
                p.state = "done";
                p.got = p.total;
            }
            Err(e) => {
                p.state = "failed";
                p.error = Some(e);
            }
        });
    });
    Ok(Json(json!({ "name": name, "size": size })))
}

/// The downloads alone: cheap to ask for often.
pub(crate) async fn downloads(State(app): State<App>, headers: HeaderMap) -> Result<Json<Value>, Fail> {
    local(&app, &headers).await?;
    Ok(Json(json!(pulls().clone())))
}

pub(crate) async fn cancel(State(app): State<App>, headers: HeaderMap, Json(q): Json<Named>) -> Result<StatusCode, Fail> {
    local(&app, &headers).await?;
    let name = model_name(&q.name).map_err(bad)?;
    set_pull(&name, |p| p.stop.store(true, Ordering::Relaxed));
    Ok(StatusCode::NO_CONTENT)
}

/// Set a downloaded model up, and connect Ollama if it isn't yet.
pub(crate) async fn use_now(State(app): State<App>, headers: HeaderMap, Json(q): Json<Named>) -> Result<Json<Value>, Fail> {
    let user = local(&app, &headers).await?;
    let name = model_name(&q.name).map_err(bad)?;
    let down = |e: String| err(StatusCode::BAD_GATEWAY, format!("Ollama: {e}"));
    let show = ollama("/api/show", Some(json!({ "model": name })), 10).await.map_err(down)?;
    if own(&name).is_none() && !providers::ollama_can(&show, "tools") {
        return Err(err(StatusCode::CONFLICT, "This model can't use tools, so it can't do this app's work. Pick another one."));
    }
    let tags = ollama("/api/tags", None, 5).await.map_err(down)?;
    let size = tags["models"].as_array().into_iter().flatten().find(|m| m["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(&name))).and_then(|m| m["size"].as_u64()).unwrap_or(0);
    let hw = hardware_now().await;
    let Some(window) = best_window(&hw, size, &show) else {
        return Err(err(StatusCode::CONFLICT, "This computer doesn't have enough memory for this model with the room this app needs."));
    };
    let ours = our_name(&name);
    let mut make = json!({ "model": ours, "from": name, "parameters": { "num_ctx": window }, "stream": false });
    if let Some(o) = own(&name) {
        make["renderer"] = json!(o.renderer);
        make["parser"] = json!(o.parser);
    }
    ollama("/api/create", Some(make), 120).await.map_err(down)?;
    if own(&name).is_some() {
        let made = ollama("/api/show", Some(json!({ "model": ours })), 10).await.map_err(down)?;
        if !providers::ollama_can(&made, "tools") {
            let _ = http().delete(format!("{OLLAMA}/api/delete")).json(&json!({ "model": ours })).timeout(Duration::from_secs(60)).send().await;
            return Err(err(StatusCode::CONFLICT, "This Ollama is too old for this model. Update Ollama, then try again."));
        }
    }
    connect(&app, &user, providers::OLLAMA).await?;
    Ok(Json(json!({ "model_key": providers::model_key(providers::OLLAMA, &ours), "window": window })))
}

/// Add the local server as a connection, or read its models again.
async fn connect(app: &App, user: &crate::auth::AuthUser, provider: &str) -> Result<(), Fail> {
    let fail = |e: crate::model_keys::KeyError| err(StatusCode::from_u16(e.0).unwrap_or(StatusCode::BAD_GATEWAY), e.1);
    let keys = app.keys.as_deref().ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "Own models are off in this app's settings."))?;
    let who = crate::keys_api::who(app, user).await;
    let have = keys.list(&who).await.map_err(fail)?.into_iter().find(|k| k.provider == provider).map(|k| k.id);
    let view = match have {
        Some(id) => keys.test(&who, id).await,
        None => keys.add(&who, crate::model_keys::NewKey { provider: provider.into(), ..Default::default() }).await,
    }
    .map_err(fail)?;
    // `test` keeps a failed check on the record instead of failing.
    match view.check.filter(|c| !c.ok) {
        Some(c) => Err(err(StatusCode::BAD_GATEWAY, c.message.unwrap_or_else(|| "It didn't answer.".into()))),
        None => Ok(()),
    }
}

/// Connect LM Studio (its models are loaded and sized in LM Studio itself).
pub(crate) async fn connect_lm_studio(State(app): State<App>, headers: HeaderMap) -> Result<StatusCode, Fail> {
    let user = local(&app, &headers).await?;
    connect(&app, &user, providers::LM_STUDIO).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Delete a model from this computer (the page asks first): its set-up copy too.
pub(crate) async fn remove(State(app): State<App>, headers: HeaderMap, Json(q): Json<Named>) -> Result<StatusCode, Fail> {
    let user = local(&app, &headers).await?;
    let name = model_name(&q.name).map_err(bad)?;
    let del = |n: String| http().delete(format!("{OLLAMA}/api/delete")).json(&json!({ "model": n })).timeout(Duration::from_secs(60)).send();
    let _ = del(our_name(&name)).await;
    match del(name.clone()).await {
        Ok(r) if r.status().is_success() => {}
        Ok(_) => return Err(err(StatusCode::NOT_FOUND, "Ollama has no such model.")),
        Err(_) => return Err(err(StatusCode::BAD_GATEWAY, "Ollama isn't running.")),
    }
    pulls().retain(|p| p.name != name);
    // Its models changed: the picker shouldn't offer one that's gone.
    let _ = connect(&app, &user, providers::OLLAMA).await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pc(ram: u64, vram: u64) -> Hardware {
        Hardware { ram: ram * GB, vram: vram * GB, gpu: None, shared_memory: false, disk_free: 500 * GB }
    }

    #[test]
    fn names_stay_in_ollamas_own_library() {
        assert_eq!(model_name(" Qwen3:8B ").unwrap(), "qwen3:8b");
        assert_eq!(model_name("qwen3").unwrap(), "qwen3:latest");
        assert_eq!(model_name("someone/model:q4_k_m").unwrap(), "someone/model:q4_k_m");
        for bad in ["", "hf.co/a/b", "evil.com/x", "a/b/c", "../x", "x:../y", "a b", "http://x", "x:", ":y", "-x"] {
            assert!(model_name(bad).is_err(), "{bad:?}");
        }
        assert_eq!(our_name("someone/model:q4"), "cnsecurity/someone-model:q4");
        // Hugging Face is reached for our own models only, by their exact names.
        for o in OWN {
            assert_eq!(model_name(&o.name.to_lowercase()).unwrap(), o.name);
            assert_eq!(our_name(o.name), format!("cnsecurity/{}", o.copy));
            assert!(model_name(&o.name.replace("cyberneurova/", "other/")).is_err());
        }
        assert!(OWN.windows(2).all(|w| w[0].size <= w[1].size), "small to big");
    }

    #[test]
    fn a_model_fits_the_card_the_memory_or_nothing() {
        let (big, plain) = (pc(96, 24), pc(16, 0));
        assert_eq!(fit(&big, 18 * GB, 2 * GB), Fit::Gpu);
        assert_eq!(fit(&big, 65 * GB, 4 * GB), Fit::Slow);
        assert_eq!(fit(&big, 200 * GB, 4 * GB), Fit::No);
        assert_eq!(fit(&plain, 5 * GB, GB), Fit::Slow);
        assert_eq!(fit(&plain, 18 * GB, 2 * GB), Fit::No);
        assert!(refuse(18 * GB, Fit::No, &plain).unwrap().contains("too big"));
        let full = Hardware { disk_free: 6 * GB, ..big };
        assert!(refuse(5 * GB, Fit::Gpu, &full).unwrap().contains("disk"));
    }

    #[test]
    fn the_window_is_the_largest_that_stays_on_the_card() {
        // 40 layers × 8 heads × 128 × 4 bytes = 163,840 bytes a token: 32K is 5.4 GB.
        let show = json!({"model_info": {"x.block_count": 40, "x.attention.head_count": 40, "x.attention.head_count_kv": 8, "x.attention.key_length": 128, "x.context_length": 131072}});
        assert_eq!(context_bytes(&show, 1), Some(163_840));
        assert_eq!(best_window(&pc(96, 24), 9 * GB, &show), Some(65_536));
        assert_eq!(best_window(&pc(96, 24), 14 * GB, &show), Some(32_768));
        assert_eq!(best_window(&pc(96, 24), 30 * GB, &show), Some(32_768), "in main memory: not more, it is slow");
        assert_eq!(best_window(&pc(8, 0), 30 * GB, &show), None);
        let short = json!({"model_info": {"x.block_count": 1, "x.attention.head_count": 1, "x.embedding_length": 64, "x.context_length": 8192}});
        assert_eq!(best_window(&pc(96, 24), GB, &short), None, "too short a memory to work with");
    }

    /// gemma4:12b: one full layer in six, and it has one head. Ollama logs
    /// 2,048 + 960 MiB at 131,072.
    #[test]
    fn layers_that_only_remember_a_little_cost_little() {
        let kv: Vec<u64> = (0..48).map(|i| if i % 6 == 5 { 1 } else { 8 }).collect();
        let slides: Vec<bool> = (0..48).map(|i| i % 6 != 5).collect();
        let show = json!({"model_info": {"g.block_count": 48, "g.attention.head_count": 16, "g.attention.head_count_kv": kv, "g.attention.key_length": 512,
            "g.attention.key_length_swa": 256, "g.attention.sliding_window": 1024, "g.attention.sliding_window_pattern": slides, "g.context_length": 262144}});
        assert_eq!(context_bytes(&show, 131_072), Some((2048 + 960) << 20));
        assert_eq!(best_window(&pc(96, 24), 8 * GB, &show), Some(65_536));
    }

    #[test]
    fn progress_adds_up_the_layers_and_reads_errors() {
        let mut l = HashMap::new();
        assert_eq!(progress(&json!({"status":"pulling manifest"}), &mut l), Ok(None));
        assert_eq!(progress(&json!({"digest":"a","completed":10}), &mut l), Ok(Some(10)));
        assert_eq!(progress(&json!({"digest":"b","completed":5}), &mut l), Ok(Some(15)));
        assert_eq!(progress(&json!({"digest":"a","completed":20}), &mut l), Ok(Some(25)));
        assert_eq!(progress(&json!({"error":"no space"}), &mut l), Err("no space".into()));
    }
}
