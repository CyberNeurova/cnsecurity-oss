-- CN Security schema
-- Run against the same PostgreSQL instance as the account service so we can
-- JOIN against oauth_access_tokens and users without a cross-DB hop.
-- All tables live in the `cnsecurity` schema to stay out of the public schema.

CREATE SCHEMA IF NOT EXISTS cnsecurity;

-- -------------------------------------------------------------------------
-- Companies  (a "workspace" that owns targets and jobs)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cnsecurity.companies (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL,
    slug        TEXT NOT NULL UNIQUE,          -- used in API paths
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- -------------------------------------------------------------------------
-- Company members  (many-to-many users ↔ companies)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cnsecurity.company_members (
    company_id  UUID NOT NULL REFERENCES cnsecurity.companies(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL,                 -- references public.users(id)
    role        TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'member')),
    joined_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (company_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_cnsec_members_user
    ON cnsecurity.company_members(user_id);

-- -------------------------------------------------------------------------
-- Allowed targets  (targets a company is authorised to test)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cnsecurity.allowed_targets (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id  UUID NOT NULL REFERENCES cnsecurity.companies(id) ON DELETE CASCADE,
    -- e.g. "example.com", "10.0.0.0/8", "/home/user/app"
    target      TEXT NOT NULL,
    -- optional note: "bug-bounty scope", "internal staging", etc.
    note        TEXT,
    added_by    UUID NOT NULL,                 -- user_id of whoever added this
    added_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (company_id, target)
);

CREATE INDEX IF NOT EXISTS idx_cnsec_targets_company
    ON cnsecurity.allowed_targets(company_id);

-- -------------------------------------------------------------------------
-- Jobs  (one per scan run)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cnsecurity.jobs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id      UUID NOT NULL REFERENCES cnsecurity.companies(id) ON DELETE CASCADE,
    created_by      UUID NOT NULL,             -- user_id
    target          TEXT NOT NULL,
    scope           TEXT NOT NULL,
    goal            TEXT NOT NULL DEFAULT '',
    profile_name    TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'running'
                        CHECK (status IN ('running', 'done', 'error', 'cancelled')),
    workdir         TEXT,                      -- absolute path on the scan box
    error_message   TEXT,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at     TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_cnsec_jobs_company
    ON cnsecurity.jobs(company_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_cnsec_jobs_user
    ON cnsecurity.jobs(created_by, started_at DESC);

-- -------------------------------------------------------------------------
-- Findings  (denormalised copy of findings.jsonl for query/filter)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cnsecurity.findings (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id      UUID NOT NULL REFERENCES cnsecurity.jobs(id) ON DELETE CASCADE,
    severity    TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
    category    TEXT NOT NULL,
    title       TEXT NOT NULL,
    target      TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    evidence    TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    agent       TEXT NOT NULL DEFAULT '',
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cnsec_findings_job
    ON cnsecurity.findings(job_id, severity);

-- -------------------------------------------------------------------------
-- Reports  (one markdown report per job)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cnsecurity.reports (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id      UUID NOT NULL UNIQUE REFERENCES cnsecurity.jobs(id) ON DELETE CASCADE,
    report_md   TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
