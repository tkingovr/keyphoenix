-- Alerts before credentials expire, and about anything that would keep them
-- from being raised. The worker decides what is due and sends it. The web
-- server only changes settings and shows the result.
ALTER TABLE data_keys DROP CONSTRAINT data_keys_purpose_check,
    ADD CONSTRAINT data_keys_purpose CHECK (purpose IN ('connection-keys', 'audit-chain', 'audit-checkpoints', 'alert-channels'));

-- No row means the defaults, which are in internal/alert.
CREATE TABLE alert_settings (
    tenant_id      uuid PRIMARY KEY DEFAULT current_tenant() REFERENCES tenants (id),
    -- Days before expiry. Expiry itself always raises an alert.
    thresholds     int[] NOT NULL CHECK (cardinality(thresholds) BETWEEN 1 AND 12),
    -- From this many days before expiry an alert is critical. 0 means at expiry.
    critical_days  int NOT NULL CHECK (critical_days >= 0),
    -- A critical alert that nobody acknowledged escalates this often.
    escalate_hours int NOT NULL CHECK (escalate_hours > 0),
    -- 0 turns scheduled scans off.
    scan_hours     int NOT NULL CHECK (scan_hours >= 0)
);

-- A sign of life from the worker, so that the web pages can tell when nobody is watching.
CREATE TABLE alert_monitor (
    tenant_id  uuid PRIMARY KEY DEFAULT current_tenant() REFERENCES tenants (id),
    checked_at timestamptz NOT NULL,
    -- The sender's address if the operator set up a mail server, otherwise NULL.
    mail_from  text
);

-- Where alerts go.
CREATE TABLE alert_channels (
    tenant_id  uuid NOT NULL DEFAULT current_tenant() REFERENCES tenants (id),
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind       text NOT NULL CHECK (kind IN ('email', 'webhook')),
    name       text NOT NULL,
    receives   text NOT NULL CHECK (receives IN ('all', 'escalations')),
    enabled    boolean NOT NULL DEFAULT true,
    -- What may be shown: the email address, or the webhook's host. The rest of
    -- a webhook address often works like a password.
    label      text NOT NULL,
    -- Encrypted: the full address, and for a webhook the key that signs messages.
    target     bytea NOT NULL,
    signing    bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((kind = 'webhook') = (signing IS NOT NULL)),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name)
);

-- One row for each thing that needs attention, from when it is noticed until
-- it is over. Names are copied, because the history outlives the inventory.
CREATE TABLE alerts (
    tenant_id       uuid NOT NULL DEFAULT current_tenant() REFERENCES tenants (id),
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind            text NOT NULL CHECK (kind IN ('credential_expiry', 'certificate_expiry', 'scan_problem', 'delivery_problem')),
    -- The credential, Keyphoenix's own certificate, the connection or the
    -- channel. Not a foreign key, so that the history can outlive it.
    subject_id      uuid NOT NULL,
    -- Name of the application, connection or channel. NULL means unknown.
    subject         text,
    connection_id   uuid,
    connection_name text,
    demonstration   boolean NOT NULL DEFAULT false,
    credential_kind text,
    credential_name text,
    expires_at      timestamptz,
    detail          text NOT NULL DEFAULT '',
    -- The tightest threshold passed, in days; 0 once expired. For a problem, 1
    -- is a warning and 0 is critical. It only ever goes down.
    stage           int NOT NULL,
    -- False for what had already expired when Keyphoenix first saw it: an old
    -- leftover is reported once and does not escalate.
    escalates       boolean NOT NULL,
    opened_at       timestamptz NOT NULL,
    critical_since  timestamptz,
    escalations     int NOT NULL DEFAULT 0,
    escalated_at    timestamptz,
    acknowledged_at timestamptz,
    acknowledged_by uuid,
    resolved_at     timestamptz,
    resolution      text CHECK (resolution IN ('credential_removed', 'connection_removed', 'expiry_changed', 'not_signing', 'out_of_range', 'over')),
    CHECK ((acknowledged_at IS NULL) = (acknowledged_by IS NULL)),
    CHECK ((resolved_at IS NULL) = (resolution IS NULL)),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, connection_id) REFERENCES connections (tenant_id, id) ON DELETE SET NULL (connection_id),
    FOREIGN KEY (tenant_id, acknowledged_by) REFERENCES users (tenant_id, id)
);
CREATE UNIQUE INDEX alerts_one_open ON alerts (tenant_id, kind, subject_id) WHERE resolved_at IS NULL;
CREATE INDEX alerts_resolved ON alerts (tenant_id, resolved_at DESC) WHERE resolved_at IS NOT NULL;

-- One email or webhook call, and how it went. It can carry many alerts.
CREATE TABLE alert_messages (
    tenant_id       uuid NOT NULL DEFAULT current_tenant() REFERENCES tenants (id),
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    channel_id      uuid,
    channel_name    text NOT NULL,
    channel_kind    text NOT NULL,
    kind            text NOT NULL CHECK (kind IN ('alerts', 'test')),
    status          text NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'sending', 'sent', 'failed')),
    created_at      timestamptz NOT NULL,
    next_attempt_at timestamptz NOT NULL,
    started_at      timestamptz,
    finished_at     timestamptz,
    failures        int NOT NULL DEFAULT 0,
    -- Why the last attempt failed, in Keyphoenix's own words.
    problem         text,
    CHECK ((status IN ('sent', 'failed')) = (finished_at IS NOT NULL)),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, channel_id) REFERENCES alert_channels (tenant_id, id) ON DELETE SET NULL (channel_id)
);
-- While a message waits, new alerts for the channel wait too and then share
-- one message. So a channel that was down for days does not get a flood.
CREATE UNIQUE INDEX alert_messages_one_waiting ON alert_messages (channel_id, kind) WHERE status IN ('waiting', 'sending');
CREATE INDEX alert_messages_latest ON alert_messages (tenant_id, created_at DESC);

-- What a message is about. The key is what prevents duplicates: a channel
-- hears of an alert once for each threshold and once for each escalation.
CREATE TABLE alert_message_items (
    tenant_id  uuid NOT NULL DEFAULT current_tenant(),
    alert_id   uuid NOT NULL,
    channel_id uuid NOT NULL,
    stage      int NOT NULL,
    escalation int NOT NULL,
    message_id uuid NOT NULL,
    PRIMARY KEY (alert_id, channel_id, stage, escalation),
    FOREIGN KEY (tenant_id, alert_id) REFERENCES alerts (tenant_id, id),
    FOREIGN KEY (tenant_id, message_id) REFERENCES alert_messages (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX alert_message_items_message ON alert_message_items (message_id);

SELECT isolate_tenants(t, 'SELECT, INSERT, UPDATE, DELETE')
FROM unnest(ARRAY['alert_settings', 'alert_monitor', 'alert_channels', 'alert_messages', 'alert_message_items']::regclass[]) AS t;
SELECT isolate_tenants('alerts', 'SELECT, INSERT, UPDATE');
