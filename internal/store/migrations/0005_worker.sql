-- Work that needs a connection's private key. The web server adds a row and
-- the worker, a separate process that alone can decrypt those keys, does it.
-- A row says what to do and nothing more: who asked is in the audit log.
CREATE TABLE connection_jobs (
    tenant_id     uuid NOT NULL DEFAULT current_tenant(),
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    connection_id uuid NOT NULL,
    kind          text NOT NULL CHECK (kind IN ('first_certificate', 'new_certificate', 'check', 'activate')),
    requested_at  timestamptz NOT NULL DEFAULT now(),
    started_at    timestamptz,
    finished_at   timestamptz,
    -- Why it could not be done, for the person who asked.
    problem       text,
    CHECK (finished_at IS NULL OR started_at IS NOT NULL),
    CHECK (problem IS NULL OR finished_at IS NOT NULL),
    FOREIGN KEY (tenant_id, connection_id) REFERENCES connections (tenant_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX connection_jobs_one_active ON connection_jobs (connection_id) WHERE finished_at IS NULL;
SELECT isolate_tenants('connection_jobs', 'SELECT, INSERT, UPDATE, DELETE');
