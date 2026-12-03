//! Database connection pool and security schema queries.
//!
//! cn_web connects to the same PostgreSQL instance as the account service so it
//! can validate `oauth_access_tokens` without a cross-service call.
//! All CN Security tables live in the `cnsecurity` schema.
//!
//! Uses the dynamic `sqlx::query` API (not `query!`) so the crate compiles
//! without a live DATABASE_URL.

use anyhow::{Context, Result};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Pool construction
// ---------------------------------------------------------------------------

pub async fn connect(database_url: &str) -> Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(database_url)
        .await
        .context("failed to connect to Postgres")?;
    Ok(pool)
}

// ---------------------------------------------------------------------------
// Token validation  (public.oauth_access_tokens)
// ---------------------------------------------------------------------------

pub async fn validate_token(pool: &PgPool, raw_token: &str) -> Result<Option<Uuid>> {
    let hash = hash_token(raw_token);

    let row = sqlx::query(
        "SELECT user_id \
         FROM   oauth_access_tokens \
         WHERE  token_hash = $1 \
           AND  revoked    = false \
           AND  expires_at > NOW()",
    )
    .bind(&hash)
    .fetch_optional(pool)
    .await
    .context("token lookup failed")?;

    Ok(row.map(|r| r.get::<Uuid, _>("user_id")))
}

fn hash_token(raw: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    hex::encode(h.finalize())
}

// ---------------------------------------------------------------------------
// Scope verification  (cnsecurity.allowed_targets)
// ---------------------------------------------------------------------------

pub async fn is_target_allowed(pool: &PgPool, user_id: Uuid, target: &str) -> Result<bool> {
    // The person's targets (their slots, `slots.rs`). A row with target = '*'
    // allows any target (dev seeds, company-wide open engagements). A run is
    // allowed when the target is a row exactly, or every host in it is a row's
    // domain or under it (slot `example.com` covers `api.example.com`).
    let rows = sqlx::query(
        "SELECT at.target \
         FROM   cnsecurity.allowed_targets at \
         JOIN   cnsecurity.company_members cm ON cm.company_id = at.company_id \
         WHERE  cm.user_id = $1",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .context("scope check failed")?;
    let allowed: Vec<String> = rows.iter().map(|r| r.get::<String, _>("target")).collect();
    if allowed.iter().any(|a| a == "*" || a == target) {
        return Ok(true);
    }
    let hosts = crate::targets::target_hosts(target);
    Ok(!hosts.is_empty()
        && hosts.iter().all(|h| allowed.iter().any(|a| crate::targets::host_in_slot(h, a))))
}

pub async fn user_company_id(pool: &PgPool, user_id: Uuid) -> Result<Option<Uuid>> {
    let row = sqlx::query(
        "SELECT cm.company_id \
         FROM   cnsecurity.company_members cm \
         JOIN   cnsecurity.companies c ON c.id = cm.company_id \
         WHERE  cm.user_id = $1 \
         ORDER  BY (c.kind = 'company') DESC, cm.joined_at \
         LIMIT  1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .context("company lookup failed")?;

    Ok(row.map(|r| r.get::<Uuid, _>("company_id")))
}

/// The user's company (their first, as [`user_company_id`]) and their role in
/// it: `owner`, `admin` or `member`.
pub async fn membership(pool: &PgPool, user_id: Uuid) -> Result<Option<(Uuid, String)>> {
    let row = sqlx::query(
        "SELECT cm.company_id, cm.role \
         FROM   cnsecurity.company_members cm \
         JOIN   cnsecurity.companies c ON c.id = cm.company_id \
         WHERE  cm.user_id = $1 \
         ORDER  BY (c.kind = 'company') DESC, cm.joined_at \
         LIMIT  1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .context("membership lookup failed")?;

    Ok(row.map(|r| (r.get::<Uuid, _>("company_id"), r.get::<String, _>("role"))))
}

// ---------------------------------------------------------------------------
// Job persistence  (cnsecurity.jobs)
// ---------------------------------------------------------------------------

pub async fn insert_job(
    pool: &PgPool,
    job_id: Uuid,
    company_id: Uuid,
    user_id: Uuid,
    target: &str,
    scope: &str,
    goal: &str,
    profile_name: &str,
    workdir: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO cnsecurity.jobs \
            (id, company_id, created_by, target, scope, goal, profile_name, workdir) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(job_id)
    .bind(company_id)
    .bind(user_id)
    .bind(target)
    .bind(scope)
    .bind(goal)
    .bind(profile_name)
    .bind(workdir)
    .execute(pool)
    .await
    .context("insert job failed")?;
    Ok(())
}

/// At startup, mark any jobs still in `running` as `error`. They were
/// in-flight when the previous process died; they will never finish.
pub async fn cleanup_stale_jobs(pool: &PgPool) -> Result<u64> {
    let result = sqlx::query(
        "UPDATE cnsecurity.jobs \
         SET    status        = 'error', \
                error_message = 'Run interrupted: service restarted while this run was in progress.', \
                finished_at   = NOW() \
         WHERE  status = 'running'",
    )
    .execute(pool)
    .await
    .context("cleanup stale jobs failed")?;
    Ok(result.rows_affected())
}

pub async fn finish_job(pool: &PgPool, job_id: Uuid, error: Option<&str>) -> Result<()> {
    let status = if error.is_some() { "error" } else { "done" };
    sqlx::query(
        "UPDATE cnsecurity.jobs \
         SET    status        = $2, \
                error_message = $3, \
                finished_at   = NOW() \
         WHERE  id = $1",
    )
    .bind(job_id)
    .bind(status)
    .bind(error)
    .execute(pool)
    .await
    .context("finish job failed")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Report persistence  (cnsecurity.reports)
// ---------------------------------------------------------------------------

pub async fn upsert_report(pool: &PgPool, job_id: Uuid, report_md: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO cnsecurity.reports (job_id, report_md) \
         VALUES ($1, $2) \
         ON CONFLICT (job_id) DO UPDATE SET report_md = EXCLUDED.report_md",
    )
    .bind(job_id)
    .bind(report_md)
    .execute(pool)
    .await
    .context("upsert report failed")?;
    Ok(())
}
