-- This migration changes how the audit log is authenticated. Entries written
-- by an unreleased development build cannot be carried over.
DO $$
DECLARE t uuid;
BEGIN
    -- Row-level security applies to the owner too, so look tenant by tenant.
    FOR t IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', t::text, true);
        IF EXISTS (SELECT 1 FROM audit_events) OR EXISTS (SELECT 1 FROM connection_certificates) THEN
            RAISE EXCEPTION 'this database was created by an unreleased development build of Keyphoenix; create a new, empty database';
        END IF;
    END LOOP;
END $$;

-- Data keys. Each is a random key, stored wrapped (encrypted) by the master
-- key, which stays outside the database. Replacing the master key rewrites
-- only these rows. The server may read them and nothing else.
CREATE TABLE data_keys (
    id         text PRIMARY KEY,
    purpose    text NOT NULL CHECK (purpose IN ('connection-keys', 'audit-chain', 'audit-checkpoints')),
    wrapped    bytea NOT NULL,
    -- Which master key wrapped it.
    kek_id     text NOT NULL,
    -- For a signing key: its public half, so that anyone can check signatures.
    public_key bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    retired_at timestamptz
);
CREATE UNIQUE INDEX data_keys_one_current ON data_keys (purpose) WHERE retired_at IS NULL;
GRANT SELECT ON data_keys TO keyphoenix_app;

-- Audit entries now carry two values. hash covers the entry and the hash
-- before it and needs no key, so anyone can recompute the chain and compare it
-- with a signed checkpoint. mac authenticates hash with a key the database
-- does not hold, so someone who controls only the database cannot rebuild it.
ALTER TABLE audit_events ADD COLUMN mac bytea NOT NULL;

-- An API token is limited to the permissions chosen when it was created, and
-- never has more than its owner.
ALTER TABLE api_tokens ADD COLUMN permissions text[] NOT NULL DEFAULT '{view}';
