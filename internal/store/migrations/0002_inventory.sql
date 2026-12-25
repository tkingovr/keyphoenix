-- Shared inventory model. Discovery fills it, and inventory, monitoring,
-- dependencies and workflows read it. See docs/architecture.md.
--
-- A NULL in a field the provider may not supply means "unknown" and must be
-- shown that way. Nothing here can hold a secret value, or part of one.
CREATE TABLE scans (
    tenant_id uuid NOT NULL DEFAULT current_tenant(),
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    connection_id uuid NOT NULL,
    started_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz,
    status        text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'partial', 'failed')),
    -- What the scan could not read, and why. A partial scan must not mark records as missing.
    gaps          jsonb NOT NULL DEFAULT '[]',
    CHECK ((status = 'running') = (finished_at IS NULL)),
    FOREIGN KEY (tenant_id, connection_id) REFERENCES connections (tenant_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX scans_one_running ON scans (connection_id) WHERE status = 'running';

CREATE TABLE applications (
    tenant_id uuid NOT NULL DEFAULT current_tenant(),
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    connection_id     uuid NOT NULL,
    kind              text NOT NULL CHECK (kind IN ('app_registration', 'service_principal')),
    external_id       text NOT NULL,
    app_id            text NOT NULL,
    display_name      text NOT NULL,
    -- Provider-specific facts, such as service principal type and sign-on mode.
    attributes        jsonb NOT NULL DEFAULT '{}',
    -- The app is registered in another tenant, so its vendor holds the credentials.
    managed_by_vendor boolean NOT NULL DEFAULT false,
    environment       text,
    source_call       text NOT NULL,
    first_seen_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at      timestamptz NOT NULL DEFAULT now(),
    missing_since     timestamptz,
    UNIQUE (tenant_id, id),
    UNIQUE (connection_id, kind, external_id),
    FOREIGN KEY (tenant_id, connection_id) REFERENCES connections (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX applications_app_id ON applications (connection_id, app_id);

CREATE TABLE application_owners (
    tenant_id uuid NOT NULL DEFAULT current_tenant(),
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    application_id uuid NOT NULL,
    origin         text NOT NULL CHECK (origin IN ('discovered', 'manual')),
    external_id    text,
    display_name   text,
    contact        text,
    source_call    text,
    recorded_by    uuid,
    last_seen_at   timestamptz NOT NULL DEFAULT now(),
    CHECK (origin = 'manual' OR (external_id IS NOT NULL AND source_call IS NOT NULL)),
    UNIQUE (application_id, external_id),
    FOREIGN KEY (tenant_id, recorded_by) REFERENCES users (tenant_id, id),
    FOREIGN KEY (tenant_id, application_id) REFERENCES applications (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE credentials (
    tenant_id uuid NOT NULL DEFAULT current_tenant(),
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    application_id uuid NOT NULL,
    kind           text NOT NULL CHECK (kind IN ('client_secret', 'certificate', 'saml_signing_certificate')),
    external_id    text NOT NULL,
    display_name   text,
    thumbprint     text,
    -- "Valid from". Entra does not report when a credential was created.
    valid_from     timestamptz,
    expires_at     timestamptz,
    -- For SAML: whether this is the certificate that signs now. NULL otherwise.
    signing        boolean,
    source_call    text NOT NULL,
    first_seen_at  timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz NOT NULL DEFAULT now(),
    missing_since  timestamptz,
    CHECK (kind = 'saml_signing_certificate' OR signing IS NULL),
    UNIQUE (tenant_id, id),
    UNIQUE (application_id, kind, external_id),
    FOREIGN KEY (tenant_id, application_id) REFERENCES applications (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX credentials_expiry ON credentials (expires_at) WHERE missing_since IS NULL;

-- What relies on an application, or on one of its credentials.
CREATE TABLE dependencies (
    tenant_id uuid NOT NULL DEFAULT current_tenant(),
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    application_id        uuid NOT NULL,
    credential_id         uuid,
    kind                  text NOT NULL CHECK (kind IN ('application', 'service_principal', 'owner', 'business_service', 'secret_location', 'other')),
    name                  text NOT NULL,
    target_application_id uuid,
    origin                text NOT NULL CHECK (origin IN ('discovered', 'manual')),
    status                text NOT NULL DEFAULT 'inferred' CHECK (status IN ('inferred', 'confirmed')),
    -- Why Keyphoenix believes the link exists.
    evidence              text NOT NULL,
    confirmed_by          uuid,
    confirmed_at          timestamptz,
    created_at            timestamptz NOT NULL DEFAULT now(),
    -- Only a person can turn an inferred link into a confirmed one.
    CHECK ((status = 'confirmed') = (confirmed_by IS NOT NULL AND confirmed_at IS NOT NULL)),
    FOREIGN KEY (tenant_id, application_id) REFERENCES applications (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, credential_id) REFERENCES credentials (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, target_application_id) REFERENCES applications (tenant_id, id) ON DELETE SET NULL (target_application_id),
    FOREIGN KEY (tenant_id, confirmed_by) REFERENCES users (tenant_id, id)
);
CREATE INDEX dependencies_application ON dependencies (application_id);

SELECT isolate_tenants(t, 'SELECT, INSERT, UPDATE, DELETE')
FROM unnest(ARRAY['scans', 'applications', 'application_owners', 'credentials', 'dependencies']::regclass[]) AS t;
