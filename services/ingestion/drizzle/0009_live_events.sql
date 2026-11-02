-- Live events (D27). Every change the UI displays is announced on channel "asast_events" as a tiny
-- JSON payload {topic,id,repositoryId,status,runId,at} — identifiers only, never data. The control
-- plane LISTENs once per process and fans events out over SSE, scoped to each viewer's
-- repositories; the browser then refetches what it is allowed to read. Triggers (rather than app
-- code) so every writer is covered: API, worker, CLI, another replica.
CREATE OR REPLACE FUNCTION asast_notify(p_topic text, p_id text, p_repository uuid, p_status text, p_run uuid) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('asast_events', json_build_object(
    'topic', p_topic, 'id', p_id, 'repositoryId', p_repository, 'status', p_status, 'runId', p_run,
    'at', to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))::text);
END $$;
--> statement-breakpoint
CREATE OR REPLACE FUNCTION asast_job_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- a bare heartbeat (lease extension, unchanged progress) is not news
  IF TG_OP = 'UPDATE' AND NEW.status = OLD.status AND NEW.stage = OLD.stage AND NEW.progress IS NOT DISTINCT FROM OLD.progress THEN
    RETURN NEW;
  END IF;
  PERFORM asast_notify('job', NEW.id::text, NEW.repository_id, NEW.status::text, NEW.run_id);
  RETURN NEW;
END $$;
--> statement-breakpoint
DROP TRIGGER IF EXISTS asast_job_event ON analysis_job;
--> statement-breakpoint
CREATE TRIGGER asast_job_event AFTER INSERT OR UPDATE ON analysis_job FOR EACH ROW EXECUTE FUNCTION asast_job_event();
--> statement-breakpoint
CREATE OR REPLACE FUNCTION asast_run_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM asast_notify('run', NEW.id::text, NULL, NEW.status::text, NEW.id);
  RETURN NEW;
END $$;
--> statement-breakpoint
DROP TRIGGER IF EXISTS asast_run_event ON validation_run;
--> statement-breakpoint
CREATE TRIGGER asast_run_event AFTER INSERT OR UPDATE ON validation_run FOR EACH ROW EXECUTE FUNCTION asast_run_event();
--> statement-breakpoint
CREATE OR REPLACE FUNCTION asast_verdict_event() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE repo uuid;
BEGIN
  SELECT repository_id INTO repo FROM finding WHERE id = NEW.finding_id;
  PERFORM asast_notify('verdict', NEW.finding_id::text, repo, NEW.outcome::text, NULL);
  RETURN NEW;
END $$;
--> statement-breakpoint
DROP TRIGGER IF EXISTS asast_verdict_event ON verdict;
--> statement-breakpoint
CREATE TRIGGER asast_verdict_event AFTER INSERT OR UPDATE ON verdict FOR EACH ROW EXECUTE FUNCTION asast_verdict_event();
--> statement-breakpoint
CREATE OR REPLACE FUNCTION asast_disposition_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM asast_notify('disposition', NEW.id::text, NEW.repository_id, NEW.state::text, NEW.run_id);
  RETURN NEW;
END $$;
--> statement-breakpoint
DROP TRIGGER IF EXISTS asast_disposition_event ON disposition_action;
--> statement-breakpoint
CREATE TRIGGER asast_disposition_event AFTER INSERT OR UPDATE ON disposition_action FOR EACH ROW EXECUTE FUNCTION asast_disposition_event();
--> statement-breakpoint
CREATE OR REPLACE FUNCTION asast_connector_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_TABLE_NAME = 'sync_run' THEN
    IF TG_OP = 'UPDATE' AND NEW.status = OLD.status AND NEW.stats IS NOT DISTINCT FROM OLD.stats THEN RETURN NEW; END IF;
    PERFORM asast_notify('sync', NEW.id::text, NULL, NEW.status::text, NULL);
  ELSIF TG_OP = 'DELETE' THEN
    PERFORM asast_notify('connector', OLD.id::text, NULL, 'deleted', NULL);
    RETURN OLD;
  ELSE
    PERFORM asast_notify('connector', NEW.id::text, NULL, NEW.status::text, NULL);
  END IF;
  RETURN NEW;
END $$;
--> statement-breakpoint
DROP TRIGGER IF EXISTS asast_connector_event ON connector;
--> statement-breakpoint
CREATE TRIGGER asast_connector_event AFTER INSERT OR UPDATE OR DELETE ON connector FOR EACH ROW EXECUTE FUNCTION asast_connector_event();
--> statement-breakpoint
DROP TRIGGER IF EXISTS asast_sync_event ON sync_run;
--> statement-breakpoint
CREATE TRIGGER asast_sync_event AFTER INSERT OR UPDATE ON sync_run FOR EACH ROW EXECUTE FUNCTION asast_connector_event();
--> statement-breakpoint
CREATE OR REPLACE FUNCTION asast_strategy_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM asast_notify('strategy', NEW.key, NULL, NEW.status::text, NULL);
  RETURN NEW;
END $$;
--> statement-breakpoint
DROP TRIGGER IF EXISTS asast_strategy_event ON strategy_def;
--> statement-breakpoint
CREATE TRIGGER asast_strategy_event AFTER INSERT OR UPDATE ON strategy_def FOR EACH ROW EXECUTE FUNCTION asast_strategy_event();
--> statement-breakpoint
CREATE OR REPLACE FUNCTION asast_setting_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM asast_notify('setting', NEW.key, NULL, NULL, NULL);
  RETURN NEW;
END $$;
--> statement-breakpoint
DROP TRIGGER IF EXISTS asast_setting_event ON app_setting;
--> statement-breakpoint
CREATE TRIGGER asast_setting_event AFTER INSERT OR UPDATE ON app_setting FOR EACH ROW EXECUTE FUNCTION asast_setting_event();
--> statement-breakpoint
-- Findings arrive in bulk (one ingest = thousands of rows): one event per statement, no ids.
CREATE OR REPLACE FUNCTION asast_finding_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM asast_notify('finding', '*', NULL, lower(TG_OP), NULL);
  RETURN NULL;
END $$;
--> statement-breakpoint
DROP TRIGGER IF EXISTS asast_finding_event ON finding;
--> statement-breakpoint
CREATE TRIGGER asast_finding_event AFTER INSERT OR UPDATE ON finding FOR EACH STATEMENT EXECUTE FUNCTION asast_finding_event();
