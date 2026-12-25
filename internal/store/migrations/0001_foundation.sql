-- Tenant isolation
--
-- Every table that holds an organization's data has a tenant_id and a row-level
-- security policy. The server works as keyphoenix_app, which cannot bypass the
-- policies or change the schema, and names the tenant at the start of each
-- transaction. With no tenant named, queries fail instead of returning rows.
-- References include tenant_id, because foreign key checks ignore policies.
CREATE TABLE tenants (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL,
    is_default boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX tenants_one_default ON tenants (is_default) WHERE is_default;
INSERT INTO tenants (name, is_default) VALUES ('Default organization', true);
GRANT SELECT ON tenants TO keyphoenix_app;

CREATE FUNCTION current_tenant() RETURNS uuid LANGUAGE sql STABLE
    AS $$ SELECT current_setting('app.tenant_id')::uuid $$;

-- Call this for every new table that holds an organization's data.
CREATE FUNCTION isolate_tenants(tbl regclass, privileges text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('CREATE POLICY tenant ON %s USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant())', tbl);
    EXECUTE format('GRANT %s ON %s TO keyphoenix_app', privileges, tbl);
END $$;
REVOKE ALL ON FUNCTION isolate_tenants FROM PUBLIC;

-- One row that ties the database to a master key.
CREATE TABLE instance (
    singleton  boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    key_check  bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- People, sessions and API tokens. Only hashes of session and token values are kept.
CREATE TABLE users (
    tenant_id     uuid NOT NULL DEFAULT current_tenant() REFERENCES tenants (id),
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username      text NOT NULL CHECK (username = lower(username)),
    display_name  text NOT NULL,
    role          text NOT NULL CHECK (role IN ('viewer', 'operator', 'approver', 'admin')),
    password_hash text NOT NULL,
    disabled      boolean NOT NULL DEFAULT false,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, username)
);
SELECT isolate_tenants('users', 'SELECT, INSERT, UPDATE');

CREATE TABLE sessions (
    tenant_id    uuid NOT NULL DEFAULT current_tenant(),
    token_hash   bytea PRIMARY KEY,
    user_id      uuid NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id)
);
CREATE INDEX sessions_user ON sessions (user_id);
SELECT isolate_tenants('sessions', 'SELECT, INSERT, UPDATE, DELETE');

CREATE TABLE api_tokens (
    tenant_id    uuid NOT NULL DEFAULT current_tenant(),
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL,
    name         text NOT NULL,
    token_hash   bytea NOT NULL UNIQUE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    last_used_at timestamptz,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id)
);
CREATE INDEX api_tokens_user ON api_tokens (user_id);
SELECT isolate_tenants('api_tokens', 'SELECT, INSERT, UPDATE, DELETE');

-- Audit log. Each entry's hash covers the entry and the hash before it.
-- details is text, not jsonb, because the hash covers its exact bytes.
CREATE TABLE audit_events (
    tenant_id   uuid NOT NULL DEFAULT current_tenant() REFERENCES tenants (id),
    seq         bigint NOT NULL,
    at          timestamptz NOT NULL,
    category    text NOT NULL,
    action      text NOT NULL,
    outcome     text NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    actor_type  text NOT NULL CHECK (actor_type IN ('user', 'token', 'system', 'anonymous')),
    actor_id    text NOT NULL,
    actor_name  text NOT NULL,
    target_type text NOT NULL,
    target_id   text NOT NULL,
    details     text NOT NULL,
    -- Which master key made the hash.
    key_id      text NOT NULL,
    prev_hash   bytea NOT NULL,
    hash        bytea NOT NULL,
    PRIMARY KEY (tenant_id, seq)
);
SELECT isolate_tenants('audit_events', 'SELECT, INSERT');

CREATE FUNCTION audit_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END $$;
CREATE TRIGGER audit_events_no_change BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only();

-- Connections to identity providers.
CREATE TABLE connections (
    tenant_id  uuid NOT NULL DEFAULT current_tenant() REFERENCES tenants (id),
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    connector  text NOT NULL,
    name       text NOT NULL,
    -- Identifiers only. A connector must not accept a secret here.
    config     jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name)
);
SELECT isolate_tenants('connections', 'SELECT, INSERT, UPDATE, DELETE');

-- Keyphoenix's own sign-in certificates for reading. private_key is encrypted
-- with a key held outside the database, and erased when the certificate is
-- retired. There is no place for a write credential: approved changes will add
-- a separate one, for a separate app registration.
CREATE TABLE connection_certificates (
    tenant_id     uuid NOT NULL DEFAULT current_tenant(),
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    connection_id uuid NOT NULL,
    state         text NOT NULL CHECK (state IN ('pending', 'active', 'retired')),
    certificate   bytea NOT NULL,
    thumbprint    text NOT NULL,
    not_before    timestamptz NOT NULL,
    not_after     timestamptz NOT NULL,
    private_key   bytea,
    created_at    timestamptz NOT NULL DEFAULT now(),
    CHECK ((private_key IS NULL) = (state = 'retired')),
    FOREIGN KEY (tenant_id, connection_id) REFERENCES connections (tenant_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX connection_certificates_one_active ON connection_certificates (connection_id) WHERE state = 'active';
CREATE UNIQUE INDEX connection_certificates_one_pending ON connection_certificates (connection_id) WHERE state = 'pending';
SELECT isolate_tenants('connection_certificates', 'SELECT, INSERT, UPDATE');

CREATE TABLE connection_checks (
    tenant_id     uuid NOT NULL DEFAULT current_tenant(),
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    connection_id uuid NOT NULL,
    ran_at        timestamptz NOT NULL DEFAULT now(),
    status        text NOT NULL CHECK (status IN ('connected', 'limited', 'failed')),
    results       jsonb NOT NULL,
    FOREIGN KEY (tenant_id, connection_id) REFERENCES connections (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX connection_checks_latest ON connection_checks (connection_id, ran_at DESC);
SELECT isolate_tenants('connection_checks', 'SELECT, INSERT');
