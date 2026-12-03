-- CN Security: users' and companies' own model-provider keys.
-- (phase 2) and crates/cn_web/src/model_keys.rs.
--
-- A key is stored SEALED (AES-256-GCM under the server's CN_KEYS_KEY, which is
-- kept and backed up apart from this database). The sealed bytes are bound to
-- the row's id, owner and provider, so a copy pasted into another row can't be
-- opened. Nothing here is readable without the master key; `last4` is the only
-- part of a key ever shown again.

CREATE TABLE IF NOT EXISTS cnsecurity.model_keys (
    id          UUID PRIMARY KEY,
    owner_kind  TEXT NOT NULL CHECK (owner_kind IN ('user', 'company')),
    -- a user id (public.users) or a company id (cnsecurity.companies)
    owner_id    UUID NOT NULL,
    provider    TEXT NOT NULL,
    label       TEXT NOT NULL DEFAULT '',
    -- another region, a proxy, or a custom endpoint; NULL = the provider's own
    base_url    TEXT,
    last4       TEXT NOT NULL DEFAULT '',
    -- nonce || ciphertext || tag
    sealed      BYTEA NOT NULL,
    key_version SMALLINT NOT NULL DEFAULT 1,
    -- the models the key could use at its last check, for the picker
    models      JSONB NOT NULL DEFAULT '[]',
    -- {"ok": bool, "at": unix seconds, "message": text}
    last_check  JSONB,
    created_by  UUID NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_cnsec_model_keys_owner
    ON cnsecurity.model_keys(owner_kind, owner_id);

-- Which providers a company's members may run on. No row = any provider.
CREATE TABLE IF NOT EXISTS cnsecurity.provider_policies (
    company_id  UUID PRIMARY KEY REFERENCES cnsecurity.companies(id) ON DELETE CASCADE,
    allowed     TEXT[] NOT NULL,
    updated_by  UUID NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
