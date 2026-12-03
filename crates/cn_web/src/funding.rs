//! - **A CyberNeurova plan** (signed in, no service key): the models the
//!   person's plan offers come from the chat app's own list
//!   (`<sign-in base>/api/oauth/v1/models`), with each model's real served
//!   context window and output cap. That's the list CyberNeurova Desktop sizes
//!   its context from, so a run here folds at the same limit. Models carry
//!   the names CyberNeurova's apps show for them.
//! - **A CyberNeurova API key with credit** also opens CN Security, even on a
//!   free plan. The credit is read from the API's own `GET /v1/key`, always at
//!   CyberNeurova's address (never a key's custom address, which could claim
//!   any balance). The API refuses to spend past the credit on every call, so
//!   a check that can't be made (the API unreachable) doesn't lock anyone out.
//!
//! Both answers are kept for a minute per person.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::auth::AuthUser;
use crate::App;

const TTL: Duration = Duration::from_secs(60);

fn http() -> &'static reqwest::Client {
    static C: OnceLock<reqwest::Client> = OnceLock::new();
    C.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default()
    })
}

/// A small per-person cache.
struct Cache<T: Clone> {
    map: Mutex<HashMap<Uuid, (Instant, T)>>,
}

impl<T: Clone> Cache<T> {
    fn new() -> Self {
        Self { map: Mutex::new(HashMap::new()) }
    }
    fn get(&self, user: Uuid) -> Option<T> {
        let m = self.map.lock().ok()?;
        m.get(&user).filter(|(at, _)| at.elapsed() < TTL).map(|(_, v)| v.clone())
    }
    fn put(&self, user: Uuid, v: T) {
        if let Ok(mut m) = self.map.lock() {
            if m.len() > 10_000 {
                m.retain(|_, (at, _)| at.elapsed() < TTL);
            }
            m.insert(user, (Instant::now(), v));
        }
    }
    fn forget(&self, user: Uuid) {
        if let Ok(mut m) = self.map.lock() {
            m.remove(&user);
        }
    }
}

// ── API key credit ───────────────────────────────────────────────────────────

/// What a person's CyberNeurova API key can pay for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credit {
    /// No CyberNeurova key saved (their own or their company's).
    NoKey,
    /// Credit left, or an unlimited account.
    Funded,
    /// No credit left, the monthly cap reached, or the key no longer works.
    Empty,
    /// The API couldn't be asked; the API itself still refuses to overspend.
    Unknown,
}

impl Credit {
    /// Whether the key opens CN Security.
    pub fn opens(self) -> bool {
        matches!(self, Credit::Funded | Credit::Unknown)
    }
}

fn credit_cache() -> &'static Cache<Credit> {
    static C: OnceLock<Cache<Credit>> = OnceLock::new();
    C.get_or_init(Cache::new)
}

/// Forget what was learned about this person's key (after they add or remove one).
pub fn forget(user: Uuid) {
    credit_cache().forget(user);
    plan_cache().forget(user);
}

/// Where the API's `GET /v1/key` is: CyberNeurova's own address.
fn key_info_url() -> String {
    let base = cn_core::providers::spec(cn_core::providers::CYBERNEUROVA)
        .map(|s| s.base_url)
        .unwrap_or("https://openroute.cyberneurova.com/v1");
    format!("{}/key", base.trim_end_matches('/'))
}

/// Read `GET /v1/key`'s answer.
pub fn credit_of(status: u16, body: &serde_json::Value) -> Credit {
    match status {
        200 => {
            let d = &body["data"];
            if d["unlimited"].as_bool() == Some(true) {
                return Credit::Funded;
            }
            let balance = d["balance_usd"].as_f64().unwrap_or(0.0);
            let capped = match (d["monthly_cap_usd"].as_f64(), d["usage_usd"]["this_month"].as_f64()) {
                (Some(cap), Some(spent)) => spent >= cap,
                _ => false,
            };
            if balance > 0.0 && !capped { Credit::Funded } else { Credit::Empty }
        }
        401 | 403 => Credit::Empty,
        _ => Credit::Unknown,
    }
}

/// What this person's CyberNeurova API key can pay for.
pub async fn key_credit(app: &App, user: &AuthUser) -> Credit {
    if let Some(c) = credit_cache().get(user.user_id) {
        return c;
    }
    let Some(keys) = app.keys.as_deref() else { return Credit::NoKey };
    let who = crate::keys_api::who(app, user).await;
    let credit = match keys.cyberneurova_secret(&who).await {
        None => Credit::NoKey,
        Some(secret) => match http().get(key_info_url()).bearer_auth(secret).send().await {
            Ok(r) => {
                let status = r.status().as_u16();
                let body = r.json::<serde_json::Value>().await.unwrap_or_default();
                credit_of(status, &body)
            }
            Err(e) => {
                log::info!("[funding] key credit check failed: {e}");
                Credit::Unknown
            }
        },
    };
    credit_cache().put(user.user_id, credit);
    credit
}

// ── the plan's models ────────────────────────────────────────────────────────

/// A model the person's CyberNeurova plan offers them.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PlanModel {
    /// The id a run is started with (`cyberneurova/<plan id>`).
    pub id: String,
    /// The name customers see.
    pub name: String,
    /// The window the model is really served with, in tokens.
    pub context_tokens: usize,
}

#[derive(Debug, Clone, Default)]
pub struct PlanModels {
    pub models: Vec<PlanModel>,
    /// The plan's default, when it's one of `models`.
    pub default: Option<String>,
}

fn plan_cache() -> &'static Cache<Arc<PlanModels>> {
    static C: OnceLock<Cache<Arc<PlanModels>>> = OnceLock::new();
    C.get_or_init(Cache::new)
}

/// Whether this server runs CyberNeurova's models on the person's own plan.
pub fn runs_on_plan(app: &App, user: &AuthUser) -> bool {
    app.cfg.api_key.is_empty() && user.plan.is_some() && app.signin.is_some()
}

fn customer_name(names: &BTreeMap<String, String>, plan_id: &str, m: &serde_json::Value) -> String {
    let given = ["display_name", "name"].iter().find_map(|k| m[*k].as_str().map(str::trim).filter(|n| !n.is_empty()));
    given
        .map(str::to_string)
        .or_else(|| {
            [format!("cyberneurova/{plan_id}"), plan_id.to_string()]
                .iter()
                .find_map(|k| names.get(k).map(|n| n.trim().to_string()).filter(|n| !n.is_empty()))
        })
        .unwrap_or_else(|| plan_id.to_string())
}

/// Read the chat app's models list: the models this person's plan can use,
/// with their windows (also taught to the engine, under both ids).
/// `server_default` is the server's default model; `names` its `[models.names]`.
pub fn plan_models_of(server_default: &str, names: &BTreeMap<String, String>, body: &serde_json::Value) -> PlanModels {
    let mut out = PlanModels::default();
    for m in body["data"].as_array().map(Vec::as_slice).unwrap_or_default() {
        let Some(plan_id) = m["id"].as_str() else { continue };
        if m["available"].as_bool() != Some(true) {
            continue;
        }
        let name = customer_name(names, plan_id, m);
        let served = ["served_context_window", "context_window", "context_length"]
            .iter()
            .find_map(|k| m[*k].as_u64())
            .map(|v| v as usize);
        let max_output = m["max_output_tokens"].as_u64().map(|v| v as usize);
        let id = format!("cyberneurova/{plan_id}");
        if served.is_some() || max_output.is_some() {
            for key in [id.as_str(), plan_id] {
                cn_core::models::record_model_spec(
                    key,
                    cn_core::models::LearnedModelSpec {
                        context_tokens: served,
                        served_context_tokens: served,
                        max_output_tokens: max_output,
                        reasoning: m["capabilities"]["reasoning"].as_bool(),
                        vision: m["capabilities"]["vision"].as_bool(),
                        ..Default::default()
                    },
                );
            }
        }
        let context_tokens = cn_core::models::context_tokens_for(&id);
        out.models.push(PlanModel { id, name, context_tokens });
    }
    let wanted = body["_meta"]["default_model"].as_str().map(|d| format!("cyberneurova/{d}"));
    out.default = wanted
        .filter(|d| out.models.iter().any(|m| &m.id == d))
        .or_else(|| out.models.iter().find(|m| m.id == server_default).map(|m| m.id.clone()))
        .or_else(|| out.models.first().map(|m| m.id.clone()));
    out
}

/// The models this person's plan offers, or `None` when runs don't use a plan
/// or the list can't be had right now.
pub async fn plan_models(app: &App, user: &AuthUser) -> Option<Arc<PlanModels>> {
    if !runs_on_plan(app, user) {
        return None;
    }
    if let Some(p) = plan_cache().get(user.user_id) {
        return Some(p);
    }
    let signin = app.signin.clone()?;
    let src = crate::plan::PlanSource::new(signin.clone(), user.plan.clone()?).ok()?;
    let token = src.token().await.ok()?;
    let url = format!("{}/api/oauth/v1/models", signin.config().base.trim_end_matches('/'));
    let r = match http().get(&url).bearer_auth(token).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            log::info!("[funding] plan models: HTTP {}", r.status());
            return None;
        }
        Err(e) => {
            log::info!("[funding] plan models: {e}");
            return None;
        }
    };
    let body = r.json::<serde_json::Value>().await.ok()?;
    let list = Arc::new(plan_models_of(&app.cfg.model, &app.cfg.model_names, &body));
    plan_cache().put(user.user_id, list.clone());
    Some(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn credit_reads_the_key_info() {
        assert_eq!(credit_of(200, &json!({"data": {"balance_usd": 4.2}})), Credit::Funded);
        assert_eq!(credit_of(200, &json!({"data": {"balance_usd": 0}})), Credit::Empty);
        assert_eq!(credit_of(200, &json!({"data": {"balance_usd": 0, "unlimited": true}})), Credit::Funded);
        assert_eq!(
            credit_of(200, &json!({"data": {"balance_usd": 9, "monthly_cap_usd": 5, "usage_usd": {"this_month": 5}}})),
            Credit::Empty,
            "a key at its monthly cap can't pay"
        );
        assert_eq!(credit_of(401, &json!({})), Credit::Empty);
        assert_eq!(credit_of(502, &json!({})), Credit::Unknown);
        assert!(Credit::Unknown.opens() && !Credit::Empty.opens() && !Credit::NoKey.opens());
    }

    #[test]
    fn key_info_is_always_cyberneurovas_own_address() {
        assert_eq!(key_info_url(), "https://openroute.cyberneurova.com/v1/key");
    }

    #[test]
    fn plan_models_list_every_available_model_under_its_plan_name() {
        let mut names = BTreeMap::new();
        names.insert("cyberneurova/glm5.3".to_string(), "CyberNeurova Pro".to_string());
        names.insert("cyberneurova/qwen3.8-flash".to_string(), "CyberNeurova Fast".to_string());
        let body = json!({
            "data": [
                {"id": "glm5.3", "available": true, "display_name": "GLM-5.3", "served_context_window": 131072, "max_output_tokens": 50000},
                {"id": "qwen3.8-flash", "available": false, "served_context_window": 250000},
                {"id": "unnamed-model", "available": true, "served_context_window": 99000}
            ],
            "_meta": {"default_model": "glm5.3"}
        });
        let p = plan_models_of("cyberneurova/glm5.3", &names, &body);
        assert_eq!(p.models.len(), 2, "locked models are left out: {p:?}");
        assert_eq!(p.models[0].id, "cyberneurova/glm5.3");
        assert_eq!(p.models[0].name, "GLM-5.3", "the name CyberNeurova's apps show");
        assert_eq!(p.models[1].name, "unnamed-model", "no name anywhere: its id");
        assert_eq!(p.models[0].context_tokens, 131072);
        assert_eq!(cn_core::models::context_tokens_for("glm5.3"), 131072, "the run's id learns the window too");
        assert_eq!(cn_core::models::max_output_tokens_for("cyberneurova/glm5.3"), Some(50000));
        assert_eq!(p.default.as_deref(), Some("cyberneurova/glm5.3"));
    }
}
