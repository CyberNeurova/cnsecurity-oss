//! Billing REST client — plans, checkout, subscription and extra usage.
//!
//!
//! All wire fields are optional/defaulted so an older/newer server still decodes.

use serde::{Deserialize, Serialize};

use super::chats::{do_authenticated, endpoint, handle_error_status, ApiError};

// ---------------------------------------------------------------------------
// Plans
// ---------------------------------------------------------------------------

/// One plan card from `GET /billing/plans`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub name: String,
    /// `monthly` | `yearly`.
    #[serde(default)]
    pub period: Option<String>,
    #[serde(default, deserialize_with = "super::lenient::opt_string_or_number")]
    pub price: Option<String>,
    #[serde(default, alias = "original_price", deserialize_with = "super::lenient::opt_string_or_number")]
    pub original_price: Option<String>,
    #[serde(default, deserialize_with = "super::lenient::opt_string_or_number")]
    pub savings: Option<String>,
    /// ISO currency of a numeric `price` (e.g. "USD").
    #[serde(default)]
    pub currency: Option<String>,
    #[serde(default)]
    pub tagline: Option<String>,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub highlights: Vec<String>,
    #[serde(default)]
    pub recommended: bool,
    #[serde(default, alias = "is_current")]
    pub is_current: bool,
    #[serde(default, alias = "can_purchase")]
    pub can_purchase: bool,
    /// Present when this plan can't be bought right now (lower than the active
    /// plan, already on it, store-managed…). `message` is shown verbatim.
    #[serde(default)]
    pub blocked: Option<Blocked>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Blocked {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
}

/// A contact-only plan (Team / Enterprise).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactPlan {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub tagline: Option<String>,
    #[serde(default, alias = "contact_url")]
    pub contact_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Plans {
    #[serde(default)]
    pub plans: Vec<Plan>,
    #[serde(default, deserialize_with = "super::lenient::opt_plan_key")]
    pub current: Option<String>,
    #[serde(default, deserialize_with = "super::lenient::opt_plan_key")]
    pub recommended: Option<String>,
    /// Which methods checkout accepts, e.g. `["card","crypto"]`.
    #[serde(default, alias = "payment_methods")]
    pub payment_methods: Vec<String>,
    #[serde(default, alias = "contact_plans")]
    pub contact_plans: Vec<ContactPlan>,
}

pub async fn fetch_plans() -> Result<Plans, ApiError> {
    let mut plans: Plans = get_json("/api/oauth/v1/billing/plans").await?;
    for p in &mut plans.plans {
        let cur = p.currency.clone();
        p.price = p.price.take().map(|v| money(&v, cur.as_deref()));
        p.original_price = p.original_price.take().map(|v| money(&v, cur.as_deref()));
    }
    Ok(plans)
}

/// A numeric price as display money (`"9.5"` + USD → `"$9.50"`, `"0"` → `"$0"`);
/// an already-formatted string passes through unchanged.
fn money(v: &str, currency: Option<&str>) -> String {
    let Ok(n) = v.trim().parse::<f64>() else { return v.to_string() };
    let sym = match currency.unwrap_or("USD").to_ascii_uppercase().as_str() {
        "USD" => "$",
        "EUR" => "\u{20ac}",
        "GBP" => "\u{a3}",
        _ => "",
    };
    let body = if n.fract() == 0.0 { format!("{}", n as i64) } else { format!("{n:.2}") };
    if sym.is_empty() {
        format!("{body} {}", currency.unwrap_or(""))
    } else {
        format!("{sym}{body}")
    }
}

// ---------------------------------------------------------------------------
// Checkout + payment polling
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Checkout {
    #[serde(default, alias = "invoice_id")]
    pub invoice_id: String,
    #[serde(default, alias = "checkout_url")]
    pub checkout_url: String,
    /// The server sends a NUMBER (`"amount": 49.99`). This was a plain
    /// `Option<String>`, so every successful checkout failed to decode
    /// ("Could not parse server response") and the plan cards showed an error —
    /// no plan could be bought from the app. Lenient, like `Plan::price`.
    #[serde(default, deserialize_with = "super::lenient::opt_string_or_number")]
    pub amount: Option<String>,
    #[serde(default)]
    pub currency: Option<String>,
    #[serde(default, alias = "expires_at")]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    /// Card checkouts renew automatically; crypto covers a single period.
    #[serde(default)]
    pub renews: Option<bool>,
    /// `true` when an already-open checkout for the same plan was handed back —
    /// re-open it instead of starting another.
    #[serde(default)]
    pub reused: bool,
    #[serde(default)]
    pub status: Option<String>,
}

pub async fn create_checkout(plan: &str, method: &str) -> Result<Checkout, ApiError> {
    let body = serde_json::json!({ "plan": plan, "method": method });
    post_json("/api/oauth/v1/billing/checkout", &body).await
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Payment {
    /// `pending` | `completed` | `failed` | `expired` | `cancelled`.
    #[serde(default)]
    pub status: String,
    /// Stop polling once this is true. (`final` is a Rust keyword; the field is
    /// `final_` in Rust and `isFinal` on the wire to the frontend.)
    #[serde(default, rename = "isFinal")]
    pub final_: bool,
    #[serde(default, alias = "can_verify")]
    pub can_verify: bool,
    #[serde(default, alias = "checkout_url")]
    pub checkout_url: Option<String>,
    /// Set by the `/verify` response: whether the plan is now active.
    #[serde(default)]
    pub activated: Option<bool>,
    #[serde(default)]
    pub message: Option<String>,
}

// `final` is a Rust keyword, so accept it off the wire explicitly.
#[derive(Deserialize)]
struct PaymentWire {
    #[serde(default)]
    status: String,
    #[serde(default, rename = "final")]
    final_: bool,
    #[serde(default, alias = "can_verify")]
    can_verify: bool,
    #[serde(default, alias = "checkout_url")]
    checkout_url: Option<String>,
    #[serde(default)]
    activated: Option<bool>,
    #[serde(default)]
    message: Option<String>,
}

impl From<PaymentWire> for Payment {
    fn from(w: PaymentWire) -> Self {
        Payment {
            status: w.status,
            final_: w.final_,
            can_verify: w.can_verify,
            checkout_url: w.checkout_url,
            activated: w.activated,
            message: w.message,
        }
    }
}

pub async fn fetch_payment(invoice_id: &str) -> Result<Payment, ApiError> {
    let path = format!("/api/oauth/v1/billing/payments/{invoice_id}");
    get_json::<PaymentWire>(&path).await.map(Into::into)
}

/// "Check again" — asks the provider now (rate-limited server-side to once / 30s;
/// a `429 too_soon` surfaces as `ApiError::Server`).
pub async fn verify_payment(invoice_id: &str) -> Result<Payment, ApiError> {
    let path = format!("/api/oauth/v1/billing/payments/{invoice_id}/verify");
    post_json::<PaymentWire>(&path, &serde_json::json!({}))
        .await
        .map(Into::into)
}

pub async fn cancel_checkout(invoice_id: &str) -> Result<(), ApiError> {
    let path = format!("/api/oauth/v1/billing/payments/{invoice_id}");
    delete(&path).await
}

// ---------------------------------------------------------------------------
// Subscription
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Subscription {
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub yearly: Option<bool>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub start: Option<String>,
    #[serde(default)]
    pub end: Option<String>,
    #[serde(default, alias = "auto_renew")]
    pub auto_renew: Option<bool>,
    #[serde(default, alias = "payment_method")]
    pub payment_method: Option<String>,
    /// Billed through Apple/Google — no in-app checkout or cancel; use `manage_url`.
    #[serde(default, alias = "store_managed")]
    pub store_managed: bool,
    #[serde(default, alias = "manage_url")]
    pub manage_url: Option<String>,
    #[serde(default, alias = "can_cancel")]
    pub can_cancel: bool,
}

pub async fn fetch_subscription() -> Result<Subscription, ApiError> {
    get_json("/api/oauth/v1/billing/subscription").await
}

/// Cancel at the end of the paid period. Store-managed plans → `409 store_managed`
/// (surfaced as `ApiError::Server`; the caller reads `manage_url` from the body).
pub async fn cancel_subscription() -> Result<Subscription, ApiError> {
    delete_json("/api/oauth/v1/billing/subscription").await
}

// ---------------------------------------------------------------------------
// Extra usage ("usage credits")
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedCard {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub brand: Option<String>,
    #[serde(default)]
    pub last4: Option<String>,
    #[serde(default, alias = "exp_month")]
    pub exp_month: Option<u32>,
    #[serde(default, alias = "exp_year")]
    pub exp_year: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoReload {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, alias = "amount_usd")]
    pub amount_usd: Option<f64>,
    #[serde(default, alias = "monthly_cap_usd")]
    pub monthly_cap_usd: Option<f64>,
    #[serde(default, alias = "month_spent_usd")]
    pub month_spent_usd: Option<f64>,
    /// Auto-reload pauses after 3 declines.
    #[serde(default)]
    pub paused: bool,
    #[serde(default, alias = "last_error")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtraPurchaseLimits {
    #[serde(default, alias = "min_usd")]
    pub min_usd: Option<f64>,
    #[serde(default, alias = "max_usd")]
    pub max_usd: Option<f64>,
    #[serde(default, alias = "presets_usd")]
    pub presets_usd: Vec<f64>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtraUsage {
    #[serde(default, alias = "balance_usd")]
    pub balance_usd: Option<f64>,
    #[serde(default, alias = "balance_units")]
    pub balance_units: Option<u64>,
    #[serde(default, alias = "can_buy")]
    pub can_buy: bool,
    #[serde(default)]
    pub purchase: Option<ExtraPurchaseLimits>,
    #[serde(default, alias = "auto_reload")]
    pub auto_reload: Option<AutoReload>,
    #[serde(default)]
    pub cards: Vec<SavedCard>,
}

pub async fn fetch_extra() -> Result<ExtraUsage, ApiError> {
    get_json("/api/oauth/v1/billing/extra").await
}

/// Result of `POST /billing/extra`. A `card`/`crypto` buy returns a `checkout_url`
/// to open + an `invoice_id` to poll (`fetch_extra_invoice`); a `saved_card` buy
/// charges immediately and returns a terminal `status` (`paid` | `pending`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtraPurchase {
    #[serde(default, alias = "checkout_url")]
    pub checkout_url: Option<String>,
    #[serde(default, alias = "invoice_id")]
    pub invoice_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

/// Buy extra usage. `method` is `card` | `crypto` (hosted checkout) or
/// `saved_card` (charges `card_id`, or the default saved card, immediately —
/// the caller must confirm with the user first). `402 card_declined` on a
/// decline surfaces as `ApiError::Server`.
pub async fn buy_extra(
    amount_usd: f64,
    method: &str,
    card_id: Option<&str>,
) -> Result<ExtraPurchase, ApiError> {
    let mut body = serde_json::json!({ "amount_usd": amount_usd, "method": method });
    if let Some(id) = card_id {
        body["card_id"] = serde_json::Value::String(id.to_string());
    }
    post_json("/api/oauth/v1/billing/extra", &body).await
}

pub async fn fetch_extra_invoice(invoice_id: &str) -> Result<Payment, ApiError> {
    let path = format!("/api/oauth/v1/billing/extra/{invoice_id}");
    get_json::<PaymentWire>(&path).await.map(Into::into)
}

/// Enable/adjust auto-reload. Needs a saved card (`409 no_saved_card`).
pub async fn set_auto_reload(
    enabled: Option<bool>,
    amount_usd: Option<f64>,
    monthly_cap_usd: Option<f64>,
) -> Result<ExtraUsage, ApiError> {
    let mut body = serde_json::Map::new();
    if let Some(e) = enabled {
        body.insert("enabled".into(), e.into());
    }
    if let Some(a) = amount_usd {
        body.insert("amount_usd".into(), a.into());
    }
    if let Some(c) = monthly_cap_usd {
        body.insert("monthly_cap_usd".into(), c.into());
    }
    patch_json("/api/oauth/v1/billing/extra", &serde_json::Value::Object(body)).await
}

/// Remove a saved card (auto-reload turns off if none are left).
pub async fn remove_card(card_id: &str) -> Result<(), ApiError> {
    let path = format!("/api/oauth/v1/billing/cards/{card_id}");
    delete(&path).await
}

// ---------------------------------------------------------------------------
// HTTP helpers (all authenticated via the shared cached-token path)
// ---------------------------------------------------------------------------

async fn get_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, ApiError> {
    let path = path.to_string();
    do_authenticated(move |client, access| {
        let path = path.clone();
        async move {
            let resp = client.get(endpoint(&path)).bearer_auth(access).send().await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            resp.json::<T>().await.map_err(|e| ApiError::Decode(e.to_string()))
        }
    })
    .await
}

async fn post_json<T: serde::de::DeserializeOwned>(
    path: &str,
    body: &serde_json::Value,
) -> Result<T, ApiError> {
    let path = path.to_string();
    let body = body.clone();
    do_authenticated(move |client, access| {
        let path = path.clone();
        let body = body.clone();
        async move {
            let resp = client
                .post(endpoint(&path))
                .bearer_auth(access)
                .json(&body)
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            resp.json::<T>().await.map_err(|e| ApiError::Decode(e.to_string()))
        }
    })
    .await
}

async fn patch_json<T: serde::de::DeserializeOwned>(
    path: &str,
    body: &serde_json::Value,
) -> Result<T, ApiError> {
    let path = path.to_string();
    let body = body.clone();
    do_authenticated(move |client, access| {
        let path = path.clone();
        let body = body.clone();
        async move {
            let resp = client
                .patch(endpoint(&path))
                .bearer_auth(access)
                .json(&body)
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            resp.json::<T>().await.map_err(|e| ApiError::Decode(e.to_string()))
        }
    })
    .await
}

async fn delete_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, ApiError> {
    let path = path.to_string();
    do_authenticated(move |client, access| {
        let path = path.clone();
        async move {
            let resp = client.delete(endpoint(&path)).bearer_auth(access).send().await?;
            if !resp.status().is_success() {
                return Err(handle_error_status(resp).await);
            }
            resp.json::<T>().await.map_err(|e| ApiError::Decode(e.to_string()))
        }
    })
    .await
}

async fn delete(path: &str) -> Result<(), ApiError> {
    let path = path.to_string();
    do_authenticated(move |client, access| {
        let path = path.clone();
        async move {
            let resp = client.delete(endpoint(&path)).bearer_auth(access).send().await?;
            if resp.status().is_success() {
                Ok(())
            } else {
                Err(handle_error_status(resp).await)
            }
        }
    })
    .await
}

/// Pull the human-readable `error_description` (or `message`) out of a billing
/// error body, so the UI can show the server's exact wording (e.g.
/// `LOWER_PLAN_WHILE_ACTIVE`). Falls back to the generic string.
pub fn describe_error(e: &ApiError) -> String {
    if let ApiError::Server { body, .. } = e {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
            for key in ["error_description", "message"] {
                if let Some(s) = v.get(key).and_then(|x| x.as_str()) {
                    if !s.trim().is_empty() {
                        return s.to_string();
                    }
                }
            }
        }
    }
    e.to_user_string()
}

/// A machine-readable billing error code from the body (`error` / `blocked.code`),
/// e.g. `store_managed`, `LOWER_PLAN_WHILE_ACTIVE`, `card_declined`, `no_saved_card`.
pub fn error_code(e: &ApiError) -> Option<String> {
    let ApiError::Server { body, .. } = e else {
        return None;
    };
    let v = serde_json::from_str::<serde_json::Value>(body).ok()?;
    v.get("error")
        .and_then(|x| x.as_str())
        .or_else(|| v.get("code").and_then(|x| x.as_str()))
        .map(str::to_string)
}

/// A `manage_url` carried on a store-managed error body.
pub fn error_manage_url(e: &ApiError) -> Option<String> {
    let ApiError::Server { body, .. } = e else {
        return None;
    };
    let v = serde_json::from_str::<serde_json::Value>(body).ok()?;
    v.get("manage_url")
        .and_then(|x| x.as_str())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REGRESSION: the real `POST /billing/checkout` reply (shape copied from the
    /// chat repo's route) failed to decode because `amount` is a number — every
    /// successful checkout surfaced as "Could not parse server response".
    #[test]
    fn a_real_checkout_reply_decodes() {
        let body = r#"{
            "invoice_id": "inv_123", "checkout_url": "https://pay.example/inv_123",
            "amount": 49.99, "currency": "USD", "expires_at": "2026-10-20T19:00:00.000Z",
            "method": "crypto", "renews": false,
            "plan": { "key": "pro_max", "tier": "pro_max", "yearly": false, "days": 30 },
            "reused": false, "status_url": "/api/oauth/v1/billing/payments/inv_123"
        }"#;
        let c: Checkout = serde_json::from_str(body).expect("the checkout reply must decode");
        assert_eq!(c.invoice_id, "inv_123");
        assert_eq!(c.checkout_url, "https://pay.example/inv_123");
        assert_eq!(c.amount.as_deref(), Some("49.99"));
        // A reused checkout comes back with `expires_at: null`.
        let reused: Checkout = serde_json::from_str(r#"{"invoice_id":"i","checkout_url":"u","amount":10,"expires_at":null,"reused":true}"#).unwrap();
        assert!(reused.reused && reused.expires_at.is_none());
    }

    #[test]
    fn plans_decode_tolerates_snake_and_missing_fields() {
        let body = r#"{
            "plans": [
                {"key":"starter","name":"Starter","period":"monthly","price":"$22",
                 "recommended":true,"is_current":false,"can_purchase":true,
                 "features":["x"],"highlights":["y"]},
                {"key":"free","name":"Free","is_current":true,"can_purchase":false,
                 "blocked":{"code":"ALREADY_ON_PLAN","message":"You're on this plan."}}
            ],
            "current":"free","recommended":"starter","payment_methods":["card","crypto"]
        }"#;
        let p: Plans = serde_json::from_str(body).unwrap();
        assert_eq!(p.plans.len(), 2);
        assert!(p.plans[0].recommended && p.plans[0].can_purchase);
        assert_eq!(p.plans[1].blocked.as_ref().unwrap().code.as_deref(), Some("ALREADY_ON_PLAN"));
        assert_eq!(p.payment_methods, vec!["card", "crypto"]);
    }

    #[test]
    fn payment_reads_final_keyword_field() {
        let w: PaymentWire =
            serde_json::from_str(r#"{"status":"completed","final":true,"activated":true}"#).unwrap();
        let p: Payment = w.into();
        assert!(p.final_ && p.activated == Some(true));
    }

    #[test]
    fn subscription_decodes_store_managed() {
        let s: Subscription = serde_json::from_str(
            r#"{"tier":"pro","status":"active","store_managed":true,"manage_url":"https://apple.com/x","can_cancel":false}"#,
        )
        .unwrap();
        assert!(s.store_managed && !s.can_cancel);
        assert_eq!(s.manage_url.as_deref(), Some("https://apple.com/x"));
    }

    #[test]
    fn extra_usage_decodes_cards_and_auto_reload() {
        let e: ExtraUsage = serde_json::from_str(
            r#"{"balance_usd":12.5,"balance_units":400000000,"can_buy":true,
                "purchase":{"min_usd":15,"max_usd":500,"presets_usd":[15,25,50,100]},
                "auto_reload":{"enabled":true,"amount_usd":15,"monthly_cap_usd":100,"month_spent_usd":30,"paused":false},
                "cards":[{"id":"c1","brand":"visa","last4":"4242","exp_month":12,"exp_year":2030}]}"#,
        )
        .unwrap();
        assert!(e.can_buy);
        assert_eq!(e.cards[0].last4.as_deref(), Some("4242"));
        assert_eq!(e.auto_reload.unwrap().monthly_cap_usd, Some(100.0));
        assert_eq!(e.purchase.unwrap().presets_usd, vec![15.0, 25.0, 50.0, 100.0]);
    }

    #[test]
    fn describe_error_prefers_server_description() {
        let e = ApiError::Server {
            status: 409,
            body: r#"{"error":"LOWER_PLAN_WHILE_ACTIVE","error_description":"You can't switch to a lower plan while your current one is active."}"#.into(),
        };
        assert!(describe_error(&e).contains("lower plan"));
        assert_eq!(error_code(&e).as_deref(), Some("LOWER_PLAN_WHILE_ACTIVE"));
    }
}

#[cfg(test)]
mod drift_tests {
    use super::*;

    #[test]
    fn plans_decode_with_numeric_prices_and_an_object_current() {
        let raw = r#"{"current":{"tier":"pro","yearly":false},"recommended":"pro","plans":[
            {"key":"free","name":"Free","price":0,"currency":"USD","original_price":null},
            {"key":"pro","name":"Pro","price":19.9,"currency":"USD"}]}"#;
        let p: Plans = serde_json::from_str(raw).expect("decodes");
        assert_eq!(p.current.as_deref(), Some("pro"));
        assert_eq!(money(p.plans[0].price.as_deref().unwrap(), Some("USD")), "$0");
        assert_eq!(money(p.plans[1].price.as_deref().unwrap(), Some("USD")), "$19.90");
    }

    #[test]
    fn memories_decode_with_numeric_ids() {
        let raw = r#"{"memories":[{"id":602950,"section":"chat","content":"x"}]}"#;
        let m: crate::api::memories::MemoryList = serde_json::from_str(raw).expect("decodes");
        assert_eq!(m.memories[0].id, "602950");
    }
}

