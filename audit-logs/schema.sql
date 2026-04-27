CREATE SCHEMA IF NOT EXISTS audit_logs;

CREATE TABLE IF NOT EXISTS audit_logs.access_events (
  id BIGSERIAL PRIMARY KEY,
  timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  request_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  source_app TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  action_type TEXT NOT NULL,
  purpose_of_use TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('allow', 'redact', 'deny', 'block')),
  redacted_fields JSONB NOT NULL DEFAULT '[]'::jsonb,
  reason_codes JSONB NOT NULL DEFAULT '[]'::jsonb,
  ip_address INET,
  user_agent TEXT
);

CREATE INDEX IF NOT EXISTS idx_access_events_request_id
  ON audit_logs.access_events (request_id);

CREATE INDEX IF NOT EXISTS idx_access_events_actor_id
  ON audit_logs.access_events (actor_id);

CREATE INDEX IF NOT EXISTS idx_access_events_resource
  ON audit_logs.access_events (resource_type, resource_id);

CREATE OR REPLACE FUNCTION audit_logs.block_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs.access_events is append-only';
END;
$$;

DROP TRIGGER IF EXISTS trg_block_access_events_update
  ON audit_logs.access_events;

CREATE TRIGGER trg_block_access_events_update
BEFORE UPDATE ON audit_logs.access_events
FOR EACH ROW
EXECUTE FUNCTION audit_logs.block_mutation();

DROP TRIGGER IF EXISTS trg_block_access_events_delete
  ON audit_logs.access_events;

CREATE TRIGGER trg_block_access_events_delete
BEFORE DELETE ON audit_logs.access_events
FOR EACH ROW
EXECUTE FUNCTION audit_logs.block_mutation();
