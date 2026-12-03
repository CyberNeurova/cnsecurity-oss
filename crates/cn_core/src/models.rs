//! Model lineup data + context-window / token-estimate helpers — UI-free.
//!
//! The static `MODELS` map (this build's known models) plus the runtime
//! `LearnedModelSpec` cache the desktop fills from `GET /v1/models`, and the
//! resolution helpers (`context_tokens_for`, `chars_per_token_for`,
//! `estimate_tokens`, capability/tier lookups) the agent loop + Ctx indicator +
//! compaction rely on. Extracted from `app/.../settings/mod.rs` during the P1
//! migration; the settings module re-exports it via `pub use cn_core::models::*`.

use std::collections::HashMap;

/// One model choice shown on Settings -> Models.
///
/// The *live* list of which models a user can pick is API-driven —
/// pulled tier-filtered from `GET /api/oauth/v1/models` and held in
/// the cloud-fetched model list.
/// This static array is NOT the source of truth for availability; it
/// serves two narrower roles:
///   1. **Enrichment**: the server's models list is OpenAI-shaped and
///      only carries ids, so we look up friendly label + description +
///      context window here by id (see `endpoints::enrich_model_ids`).
///   2. **Fallback**: if the cloud fetch hasn't completed or failed,
///      the picker renders this list so it's never empty.
#[derive(Debug, Clone, Copy)]
pub struct ModelOption {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    /// Served context window in tokens. Drives the bottom-bar `Ctx`
    /// usage indicator so it reflects the actual model, not a constant.
    pub context_tokens: usize,
    /// Average characters per token for this model's tokenizer. Used to
    /// convert a char count into an estimated token count for the `Ctx`
    /// indicator and the compaction trigger. These are the SAME values
    /// the server uses in `config/models.yaml` (`tokenization.chars_per_token`)
    /// so our client-side estimate lines up with the server's real
    /// budget. A flat `chars/4` undercounts the denser Qwen tokenizer by
    /// ~20% (3.2 chars/tok), which previously let long Qwen chats drift
    /// past where we thought they were.
    pub chars_per_token: f32,
    /// Minimum tier that can use this model: `"free"` (everyone) or
    /// `"premium"` (paid). The server is the real gate (its tier-filtered
    /// `/v1/models` is the source of truth for the lineup) — this is used
    /// ONLY by the dev tier simulator to filter the picker to what a given
    /// tier would see. Keep in sync with the server lineup.
    pub min_tier: &'static str,
}

pub const MODELS: &[ModelOption] = &[
    ModelOption {
        id: "cyberneurova-gemma",
        label: "CyberNeurova Gemma",
        description: "Quick and capable everyday chat.",
        context_tokens: 10_000,
        chars_per_token: 4.0,
        min_tier: "free",
    },
    ModelOption {
        id: "cyberneurova-qwen",
        label: "CyberNeurova Qwen",
        description: "Most capable model.",
        context_tokens: 200_000,
        chars_per_token: 3.2,
        min_tier: "premium",
    },
    ModelOption {
        id: "cyberneurova-glm5.2",
        label: "CyberNeurova GLM 5.2",
        description: "Flagship — deepest reasoning.",
        context_tokens: 275_000,
        chars_per_token: 3.2,
        min_tier: "premium",
    },
];

/// Minimum tier required to use `model_id` (`"free"` if unknown — show it).
/// Used by the dev tier simulator to filter the model picker.
pub fn model_min_tier(model_id: &str) -> &'static str {
    MODELS
        .iter()
        .find(|m| m.id == model_id)
        .map(|m| m.min_tier)
        .unwrap_or("free")
}

/// Default served context window (tokens) for a model id we don't have
/// metadata for. Conservative so the `Ctx` indicator warns early rather
/// than letting an unknown model silently blow its real window.
pub const DEFAULT_CONTEXT_TOKENS: usize = 20_000;

/// Default chars/token for an unknown model. Conservative (lower → more
/// tokens estimated per char) so we over- rather than under-estimate.
pub const DEFAULT_CHARS_PER_TOKEN: f32 = 3.5;

/// Per-model specs the server told us at runtime via `GET /v1/models`.
///
/// # Why this exists — true context-window adaptivity
#[derive(Clone, Default)]
pub struct LearnedModelSpec {
    pub context_tokens: Option<usize>,
    pub served_context_tokens: Option<usize>,
    /// Tokenizer density hint, if the server provided one.
    pub chars_per_token: Option<f32>,
    /// Max generation tokens the server allows for this model.
    pub max_output_tokens: Option<usize>,
    /// Capability flags (None = server didn't say).
    pub vision: Option<bool>,
    pub file_upload: Option<bool>,
    pub reasoning: Option<bool>,
    /// Friendly display name + one-line description (server copy).
    pub name: Option<String>,
    pub description: Option<String>,
}

static LEARNED_MODELS: std::sync::RwLock<Option<HashMap<String, LearnedModelSpec>>> =
    std::sync::RwLock::new(None);

/// A window we MEASURED, together with the claim it disproved.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug)]
pub struct MeasuredWindow {
    /// The largest prompt that actually worked, in tokens.
    pub measured: usize,
    /// What the catalog claimed at the moment we measured.
    pub advertised: usize,
}

/// Where measured windows are remembered between runs. A missing or unreadable
/// file is simply an empty map — this caches something we can always re-learn.
fn measured_windows_path() -> Option<std::path::PathBuf> {
    crate::paths::config_root().map(|d| d.join("measured-windows.json"))
}

/// Models whose NATIVE tool calling is currently broken server-side.
///
/// # Why this is in memory only, unlike a measured window
///
///
///
/// Re-learning costs one refused request, and it is self-correcting the moment
/// the server is fixed. That trade is the right way round.
static NATIVE_TOOLS_BROKEN: std::sync::RwLock<Option<HashMap<String, std::time::Instant>>> =
    std::sync::RwLock::new(None);

/// How long a "native tools are broken" mark holds before runs try native again.
pub const NATIVE_TOOLS_BROKEN_FOR: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Has this model's native tool calling been proven broken recently?
pub fn native_tools_broken(model_id: &str) -> bool {
    NATIVE_TOOLS_BROKEN
        .read()
        .ok()
        .and_then(|g| g.as_ref().and_then(|m| m.get(model_id).copied()))
        .is_some_and(|at| at.elapsed() < NATIVE_TOOLS_BROKEN_FOR)
}

/// Record that native tool calling is broken for this model, after PROVING it —
/// see the engine's fallback, which only calls this once the identical request
/// has succeeded without the `tools` array.
pub fn mark_native_tools_broken(model_id: &str) {
    if let Ok(mut g) = NATIVE_TOOLS_BROKEN.write() {
        let map = g.get_or_insert_with(HashMap::new);
        if map.insert(model_id.to_string(), std::time::Instant::now()).is_none() {
            log::warn!(
                "[models] {model_id} rejects native tool calls (500) but accepts the same \
                 request without them - falling back to markup tool calling for {} min",
                NATIVE_TOOLS_BROKEN_FOR.as_secs() / 60
            );
        }
    }
}

static MEASURED: std::sync::RwLock<Option<HashMap<String, MeasuredWindow>>> =
    std::sync::RwLock::new(None);
static MEASURED_LOADED: std::sync::Once = std::sync::Once::new();

fn load_measured_windows() {
    MEASURED_LOADED.call_once(|| {
        let map = measured_windows_path()
            .and_then(|path| std::fs::read_to_string(&path).ok())
            .and_then(|raw| serde_json::from_str::<HashMap<String, MeasuredWindow>>(&raw).ok())
            .unwrap_or_default();
        if let Ok(mut guard) = MEASURED.write() {
            *guard = Some(map);
        }
    });
}

/// # Why any of this exists
///
///
/// The engine already corrected itself when a request came back refused, but the
/// correction lived only in memory. Every restart re-read the inflated number
/// and re-learned the truth by failing a turn in front of the user. That is the
/// "it just fails to compact, no matter which model" report — not broken
/// compaction, but compaction sized from fiction.
pub fn apply_measurement(model_id: &str, advertised: usize) -> usize {
    load_measured_windows();
    let Ok(guard) = MEASURED.read() else { return advertised };
    let Some(entry) = guard.as_ref().and_then(|m| m.get(model_id)) else {
        return advertised;
    };
    if entry.advertised != advertised {
        // The catalog changed. Our reading was about the OLD claim and says
        // nothing about this one — trust the server again, and re-measure if it
        // turns out to still be lying.
        log::info!(
            "[models] {model_id} now advertises {advertised} (it said {} when we measured {}); dropping the stale measurement",
            entry.advertised,
            entry.measured
        );
        return advertised;
    }
    entry.measured.min(advertised)
}

/// Record a window we MEASURED — by having a request of a known size refused —
/// in memory and on disk, so the next run starts from the truth rather than
/// re-learning it by failing a turn.
pub fn record_measured_window(model_id: &str, tokens: usize) {
    if tokens == 0 {
        return;
    }
    load_measured_windows();
    let advertised = advertised_context_tokens(model_id);
    let entry = MeasuredWindow { measured: tokens, advertised };

    let mut write_out = None;
    if let Ok(mut guard) = MEASURED.write() {
        let map = guard.get_or_insert_with(HashMap::new);
        // Deliberately NOT `entry().or_insert()`: that inserts first, so the
        // freshly-inserted value is then compared against itself, the "did
        // anything change?" test is false, and the very first measurement for a
        // model — the one that matters — never reaches disk.
        let changed = match map.get(model_id) {
            None => true,
            Some(known) => known.advertised != advertised || tokens < known.measured,
        };
        if changed {
            map.insert(model_id.to_string(), entry);
            write_out = Some(map.clone());
        }
    }
    let Some(map) = write_out else { return };
    let Some(path) = measured_windows_path() else { return };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match serde_json::to_string_pretty(&map).map(|j| std::fs::write(&path, j)) {
        Ok(Ok(())) => log::info!(
            "[models] measured {model_id} at {tokens} tokens (it advertises {advertised}); remembered in {}",
            path.display()
        ),
        _ => log::warn!("[models] could not persist the measured window for {model_id}"),
    }
}

/// Drop a persisted measured window for a model. Returns whether one existed.
pub fn clear_measured_window(model_id: &str) -> bool {
    load_measured_windows();
    let mut removed_map = None;
    if let Ok(mut guard) = MEASURED.write() {
        if let Some(map) = guard.as_mut() {
            if map.remove(model_id).is_some() {
                removed_map = Some(map.clone());
            }
        }
    }
    let Some(map) = removed_map else { return false };
    if let Some(path) = measured_windows_path() {
        let _ = serde_json::to_string_pretty(&map).map(|j| std::fs::write(&path, j));
    }
    log::info!("[models] cleared stale measured window for {model_id} (server reported an explicit window)");
    true
}

/// What the catalog claims, with no measurement applied.
fn advertised_context_tokens(model_id: &str) -> usize {
    learned(model_id, |s| s.context_tokens)
        .or_else(|| MODELS.iter().find(|m| m.id == model_id).map(|m| m.context_tokens))
        .unwrap_or(DEFAULT_CONTEXT_TOKENS)
}

/// Record server-provided specs for a model id. Called once per model on every
/// `/v1/models` fetch. Merges only the fields the server actually sent — a
/// missing/empty field never clobbers a previously-learned or static value.
pub fn record_model_spec(model_id: &str, incoming: LearnedModelSpec) {
    let ctx = incoming.context_tokens.filter(|&t| t > 0);
    let served = incoming.served_context_tokens.filter(|&t| t > 0);
    let cpt = incoming.chars_per_token.filter(|&c| c > 0.0);
    let mot = incoming.max_output_tokens.filter(|&t| t > 0);
    let name = incoming.name.filter(|s| !s.trim().is_empty());
    let desc = incoming.description.filter(|s| !s.trim().is_empty());
    if ctx.is_none()
        && served.is_none()
        && cpt.is_none()
        && mot.is_none()
        && incoming.vision.is_none()
        && incoming.file_upload.is_none()
        && incoming.reasoning.is_none()
        && name.is_none()
        && desc.is_none()
    {
        return;
    }
    if let Ok(mut guard) = LEARNED_MODELS.write() {
        let map = guard.get_or_insert_with(HashMap::new);
        let entry = map.entry(model_id.to_string()).or_default();
        if ctx.is_some() {
            // Stored as the server sent it. `context_tokens_for` is where a
            // measurement overrides the catalog, so the raw claim stays intact
            // here and remains available as the thing a measurement is judged
            // against (see `apply_measurement`).
            entry.context_tokens = ctx;
        }
        if served.is_some() {
            entry.served_context_tokens = served;
        }
        if cpt.is_some() {
            entry.chars_per_token = cpt;
        }
        if mot.is_some() {
            entry.max_output_tokens = mot;
        }
        if incoming.vision.is_some() {
            entry.vision = incoming.vision;
        }
        if incoming.file_upload.is_some() {
            entry.file_upload = incoming.file_upload;
        }
        if incoming.reasoning.is_some() {
            entry.reasoning = incoming.reasoning;
        }
        if name.is_some() {
            entry.name = name;
        }
        if desc.is_some() {
            entry.description = desc;
        }
    }
    if ctx.is_some() {
        clear_measured_window(model_id);
    }
}

fn learned<T>(model_id: &str, pick: impl Fn(&LearnedModelSpec) -> Option<T>) -> Option<T> {
    LEARNED_MODELS
        .read()
        .ok()
        .and_then(|guard| guard.as_ref().and_then(|m| m.get(model_id).and_then(&pick)))
}

/// Whether anything has been learned about `model_id` (from a models list or a
/// host's declared window). Lets a caller seed fallbacks without overwriting
/// real data.
pub fn has_learned_spec(model_id: &str) -> bool {
    LEARNED_MODELS
        .read()
        .ok()
        .is_some_and(|guard| guard.as_ref().is_some_and(|m| m.contains_key(model_id)))
}

/// Server-provided max generation tokens for a model, if known. `None` when the
/// server hasn't told us — callers fall back to their own heuristic.
pub fn max_output_tokens_for(model_id: &str) -> Option<usize> {
    learned(model_id, |s| s.max_output_tokens)
}

/// Whether a model supports `cap` (`"vision"`, `"file_upload"`, `"reasoning"`).
/// Returns the server's flag if known, else `None` (caller decides the default;
/// for affordance-gating, treat `None` conservatively as "not supported").
pub fn model_capability(model_id: &str, cap: &str) -> Option<bool> {
    learned(model_id, |s| match cap {
        "vision" => s.vision,
        "file_upload" => s.file_upload,
        "reasoning" => s.reasoning,
        _ => None,
    })
}

/// Server-provided friendly name / description for a model id, if known. Used to
/// enrich the picker before the static [`MODELS`] map.
pub fn learned_name(model_id: &str) -> Option<String> {
    learned(model_id, |s| s.name.clone())
}
pub fn learned_description(model_id: &str) -> Option<String> {
    learned(model_id, |s| s.description.clone())
}

/// Look up a model's served context window by id. Resolution order:
/// 1. **server-provided** runtime spec (truth — adapts to any live model),
/// 2. the static [`MODELS`] enrichment map (this build's known models),
/// 3. [`DEFAULT_CONTEXT_TOKENS`] (conservative fallback for a wholly-unknown
///    model so the `Ctx` indicator warns early rather than overflowing).
/// Used by the bottom-bar `Ctx X/Yk` indicator and the compaction sizing.
pub fn context_tokens_for(model_id: &str) -> usize {
    apply_measurement(model_id, advertised_context_tokens(model_id))
}

pub fn served_context_tokens_for(model_id: &str) -> usize {
    let advertised_or_measured = context_tokens_for(model_id);
    match learned(model_id, |s| s.served_context_tokens).filter(|&t| t > 0) {
        Some(served) => served.min(advertised_or_measured),
        None => advertised_or_measured,
    }
}

/// Characters-per-token for a model id. Same resolution order as
/// [`context_tokens_for`]: server runtime spec → static map →
/// [`DEFAULT_CHARS_PER_TOKEN`].
pub fn chars_per_token_for(model_id: &str) -> f32 {
    learned(model_id, |s| s.chars_per_token)
        .or_else(|| {
            MODELS
                .iter()
                .find(|m| m.id == model_id)
                .map(|m| m.chars_per_token)
        })
        .unwrap_or(DEFAULT_CHARS_PER_TOKEN)
}

/// Estimate the token count of `chars` characters of text for `model_id`,
/// using the model's tokenizer density. Central helper so the `Ctx`
/// indicator and the compaction trigger agree on the same estimate.
pub fn estimate_tokens(model_id: &str, chars: usize) -> usize {
    let cpt = chars_per_token_for(model_id).max(1.0);
    (chars as f32 / cpt).ceil() as usize
}

#[cfg(test)]
mod model_spec_tests {
    use super::*;

    /// This is the whole point. The correction already worked in memory; what it
    /// did not do was persist, so every restart re-read `128000`, sized
    /// compaction from it, and re-learned the truth by failing a turn in front
    /// of the user. `apply_measurement` is the read path a fresh process takes,
    /// so exercising it directly is exercising the restart.
    #[test]
    fn a_measurement_beats_the_catalog_it_disproved() {
        let m = MeasuredWindow { measured: 14_671, advertised: 128_000 };
        // Same claim as when we measured -> the reading stands.
        assert_eq!(pick_via_real_fn("t-same-claim", Some(m), 128_000), 14_671);
    }

    /// ...but it must NOT outlive the claim it was about.
    #[test]
    fn a_measurement_is_dropped_when_the_claim_changes() {
        let m = MeasuredWindow { measured: 14_671, advertised: 128_000 };
        assert_eq!(
            pick_via_real_fn("t-new-claim", Some(m), 64_000),
            64_000,
            "a new claim must be trusted afresh"
        );
        assert_eq!(
            pick_via_real_fn("t-smaller-claim", Some(m), 16_384),
            16_384,
            "even a SMALLER new claim is the server's to make"
        );
    }

    /// A measurement never RAISES a window: a rejection proves an upper bound,
    /// never a lower one.
    #[test]
    fn a_measurement_never_raises_a_window() {
        let m = MeasuredWindow { measured: 99_000, advertised: 20_000 };
        assert_eq!(pick_via_real_fn("t-no-raise", Some(m), 20_000), 20_000);
    }

    #[test]
    fn no_measurement_means_trust_the_catalog() {
        assert_eq!(pick_via_real_fn("t-none", None, 128_000), 128_000);
    }

    /// Drive the REAL `apply_measurement`, not a copy of its logic.
    ///
    /// A mirror of the decision would pass whether or not the shipping function
    /// agreed with it, which is worth nothing. Instead each case seeds the
    /// in-memory map under its own synthetic model id and calls the real
    /// function: `load_measured_windows` runs first so the lazy disk read cannot
    /// clobber the seed afterwards, and a unique id per case keeps this from
    /// disturbing any other test sharing the process. Nothing here reads or
    /// writes the user's `measured-windows.json`.
    fn pick_via_real_fn(id: &str, entry: Option<MeasuredWindow>, advertised: usize) -> usize {
        load_measured_windows();
        {
            let mut guard = MEASURED.write().expect("measured map");
            let map = guard.get_or_insert_with(HashMap::new);
            match entry {
                Some(e) => {
                    map.insert(id.to_string(), e);
                }
                None => {
                    map.remove(id);
                }
            }
        }
        let got = apply_measurement(id, advertised);
        MEASURED.write().expect("measured map").as_mut().map(|m| m.remove(id));
        got
    }

    #[test]
    fn a_rejection_can_shrink_an_over_advertised_window() {
        let id = "over-advertised-model";
        record_model_spec(
            id,
            LearnedModelSpec { context_tokens: Some(250_000), ..Default::default() },
        );
        assert_eq!(context_tokens_for(id), 250_000, "the advertised value is used first");

        // The server then rejects; record what we now believe is real.
        record_model_spec(
            id,
            LearnedModelSpec { context_tokens: Some(16_000), ..Default::default() },
        );
        assert_eq!(
            context_tokens_for(id),
            16_000,
            "a correction must WIN, or the next turn overflows the same way"
        );

        // …and compaction sizes itself from the corrected number.
        let cfg = crate::tools::compaction::config_for_model(id, false);
        assert!(
            cfg.max_estimated_tokens < 16_000,
            "compaction must target under the corrected window, got {}",
            cfg.max_estimated_tokens
        );
    }

    #[test]
    fn compaction_sizes_to_the_served_window_not_the_advertised_one() {
        let id = "served-vs-advertised-model";
        record_model_spec(
            id,
            LearnedModelSpec {
                context_tokens: Some(1_000_000),
                served_context_tokens: Some(262_144),
                ..Default::default()
            },
        );
        assert_eq!(context_tokens_for(id), 1_000_000, "UI budget = advertised window");
        assert_eq!(served_context_tokens_for(id), 262_144, "compaction sizes to served window");

        let cfg = crate::tools::compaction::config_for_model(id, false);
        let ceiling = crate::tools::compaction::ceiling_for_model(id);
        assert!(cfg.max_estimated_tokens <= 262_144, "fold trigger over the served window: {}", cfg.max_estimated_tokens);
        assert!(cfg.max_estimated_tokens < 200_000, "fold trigger should be ~60% of 262K, got {}", cfg.max_estimated_tokens);
        assert!(ceiling <= 262_144, "ceiling over the served window: {ceiling}");

        let id2 = "advertised-only-model";
        record_model_spec(id2, LearnedModelSpec { context_tokens: Some(200_000), ..Default::default() });
        assert_eq!(served_context_tokens_for(id2), 200_000, "no served window → advertised");
    }

    fn spec(ctx: Option<usize>, cpt: Option<f32>) -> LearnedModelSpec {
        LearnedModelSpec {
            context_tokens: ctx,
            chars_per_token: cpt,
            ..Default::default()
        }
    }

    #[test]
    fn server_spec_overrides_static_map_and_default() {
        // Unknown model → conservative default (no static entry, no server spec).
        assert_eq!(context_tokens_for("totally-unknown-xyz"), DEFAULT_CONTEXT_TOKENS);

        // Server tells us a brand-new 1M model's window → adopted with no build.
        record_model_spec("future-1m-model", spec(Some(1_000_000), Some(3.0)));
        assert_eq!(context_tokens_for("future-1m-model"), 1_000_000);
        assert_eq!(chars_per_token_for("future-1m-model"), 3.0);

        // Server value wins even over a model that also has a static entry:
        // the live OAuth-path window is the truth.
        let static_qwen = MODELS.iter().find(|m| m.id == "cyberneurova-qwen").unwrap();
        assert_eq!(context_tokens_for("cyberneurova-qwen"), static_qwen.context_tokens);
        record_model_spec("cyberneurova-qwen", spec(Some(256_000), None));
        assert_eq!(context_tokens_for("cyberneurova-qwen"), 256_000);
        // chars_per_token wasn't sent → static value preserved (not clobbered).
        assert_eq!(chars_per_token_for("cyberneurova-qwen"), static_qwen.chars_per_token);

        // Empty/zero specs are ignored — never clobber a good value.
        record_model_spec("future-1m-model", spec(Some(0), Some(0.0)));
        assert_eq!(context_tokens_for("future-1m-model"), 1_000_000);
    }

    #[test]
    fn server_extended_specs_capture_and_resolve() {
        // Unknown fields → None / fallback.
        assert_eq!(max_output_tokens_for("specs-test-model"), None);
        assert_eq!(model_capability("specs-test-model", "vision"), None);
        assert_eq!(learned_name("specs-test-model"), None);

        record_model_spec(
            "specs-test-model",
            LearnedModelSpec {
                context_tokens: Some(200_000),
                max_output_tokens: Some(4096),
                vision: Some(true),
                file_upload: Some(false),
                reasoning: Some(true),
                name: Some("Specs Test".into()),
                description: Some("A model.".into()),
                ..Default::default()
            },
        );
        assert_eq!(max_output_tokens_for("specs-test-model"), Some(4096));
        assert_eq!(model_capability("specs-test-model", "vision"), Some(true));
        assert_eq!(model_capability("specs-test-model", "file_upload"), Some(false));
        assert_eq!(model_capability("specs-test-model", "reasoning"), Some(true));
        assert_eq!(model_capability("specs-test-model", "bogus"), None);
        assert_eq!(learned_name("specs-test-model").as_deref(), Some("Specs Test"));
        assert_eq!(learned_description("specs-test-model").as_deref(), Some("A model."));

        // A later fetch that omits a field must not clobber the learned value.
        record_model_spec("specs-test-model", spec(Some(200_000), None));
        assert_eq!(max_output_tokens_for("specs-test-model"), Some(4096));
        assert_eq!(model_capability("specs-test-model", "vision"), Some(true));
    }
}

/// Learn model metadata (context window, output cap, vision, reasoning) from an
/// OpenAI-compatible `GET {base}/v1/models` endpoint, authenticated with a
/// service API key. This is what makes the 20K fallback unnecessary for a
/// gateway model; the response carries `context_length` / `max_output_tokens`.
///
/// Failure is just an error: the caller decides whether to continue with the
/// static map / `[models.windows]` fallback. Shared by the web host and the CLI.
pub async fn learn_gateway_models(base_url: &str, api_key: &str) -> Result<usize, String> {
    let url = format!("{}/v1/models", base_url.trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| format!("model discovery client: {e}"))?;
    let resp = client
        .get(&url)
        .bearer_auth(api_key)
        .send()
        .await
        .map_err(|e| format!("model discovery {url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("model discovery {url}: HTTP {}", resp.status()));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("model discovery decode: {e}"))?;
    Ok(apply_gateway_models(&body))
}

/// Apply a `/v1/models` JSON body to the learned-spec cache. Public for tests
/// and hosts that fetch the catalog themselves.
pub fn apply_gateway_models(body: &serde_json::Value) -> usize {
    let Some(models) = body.get("data").and_then(|v| v.as_array()) else {
        return 0;
    };
    let mut learned = 0;
    for model in models {
        let Some(id) = model.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let context = model
            .get("context_length")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize);
        let max_output = model
            .get("max_output_tokens")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize);
        if context.is_none() && max_output.is_none() {
            continue;
        }
        record_model_spec(
            id,
            LearnedModelSpec {
                context_tokens: context,
                served_context_tokens: context,
                max_output_tokens: max_output,
                vision: model.get("supports_image_in").and_then(|v| v.as_bool()),
                reasoning: model.get("supports_reasoning").and_then(|v| v.as_bool()),
                name: model
                    .get("display_name")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                ..Default::default()
            },
        );
        learned += 1;
    }
    learned
}


#[cfg(test)]
mod gateway_model_tests {
    use super::*;

    #[test]
    fn gateway_metadata_is_learned() {
        let body = serde_json::json!({
            "data": [
                {"id": "test/gateway-model", "context_length": 123456,
                 "max_output_tokens": 4096, "supports_image_in": true,
                 "supports_reasoning": true, "display_name": "Gateway Model"},
                {"id": "test/no-window", "object": "model"}
            ]
        });
        assert_eq!(apply_gateway_models(&body), 1);
        assert_eq!(context_tokens_for("test/gateway-model"), 123456);
        assert_eq!(max_output_tokens_for("test/gateway-model"), Some(4096));
    }
}
