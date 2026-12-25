-- Scans become a queue: a request adds a row, and a worker claims it. The
-- worker needs nothing from whoever asked except this row, so it can run in
-- another process than the web server.
ALTER TABLE scans
    DROP CONSTRAINT scans_status_check,
    DROP CONSTRAINT scans_check,
    ALTER COLUMN status SET DEFAULT 'queued',
    ALTER COLUMN started_at DROP NOT NULL,
    ALTER COLUMN started_at DROP DEFAULT,
    ADD COLUMN requested_at timestamptz NOT NULL DEFAULT now(),
    -- A running scan renews this. One that stopped renewing it has died.
    ADD COLUMN heartbeat_at timestamptz,
    -- Why a scan failed, in Keyphoenix's own words.
    ADD COLUMN problem      text,
    ADD COLUMN counts       jsonb NOT NULL DEFAULT '{}',
    ADD CONSTRAINT scans_status CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed')),
    ADD CONSTRAINT scans_times CHECK (
        (status = 'queued') = (started_at IS NULL)
        AND (status = 'running') = (heartbeat_at IS NOT NULL)
        AND (status IN ('queued', 'running')) = (finished_at IS NULL)),
    ADD CONSTRAINT scans_problem CHECK ((status = 'failed') = (problem IS NOT NULL));
DROP INDEX scans_one_running;
CREATE UNIQUE INDEX scans_one_active ON scans (connection_id) WHERE status IN ('queued', 'running');
CREATE INDEX scans_latest ON scans (connection_id, requested_at DESC);

-- The scan that last saw each discovered record. A complete scan marks as
-- missing what it did not see. Not a foreign key, so that old scans can be
-- removed without touching the inventory.
ALTER TABLE applications ADD COLUMN last_scan_id uuid,
    -- A provider may leave these out. NULL means unknown, as everywhere.
    ALTER COLUMN app_id DROP NOT NULL,
    ALTER COLUMN display_name DROP NOT NULL;
ALTER TABLE credentials ADD COLUMN last_scan_id uuid;
ALTER TABLE application_owners ADD COLUMN last_scan_id uuid;
ALTER TABLE dependencies ADD COLUMN last_scan_id uuid,
    ADD COLUMN last_seen_at timestamptz,
    -- The provider's identifier of the other side, if the connector knows it.
    ADD COLUMN external_id text;

-- What makes a discovered link the same link in the next scan.
CREATE UNIQUE INDEX dependencies_discovered ON dependencies
    (application_id, kind, (COALESCE('id:' || external_id, 'name:' || name))) WHERE origin = 'discovered';
