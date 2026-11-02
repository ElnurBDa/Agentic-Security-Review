CREATE TYPE "public"."connector_status" AS ENUM('healthy', 'degraded', 'failing', 'never_synced', 'disabled');--> statement-breakpoint
CREATE TYPE "public"."disposition_mode" AS ENUM('shadow', 'live');--> statement-breakpoint
CREATE TYPE "public"."disposition_state" AS ENUM('shadowed', 'awaiting_approval', 'approved', 'rejected', 'executed', 'refused', 'failed', 'queued_review');--> statement-breakpoint
CREATE TYPE "public"."run_mode" AS ENUM('production', 'experiment', 'benchmark');--> statement-breakpoint
CREATE TYPE "public"."run_status" AS ENUM('queued', 'running', 'completed', 'cancelled', 'failed');--> statement-breakpoint
CREATE TYPE "public"."strategy_status" AS ENUM('draft', 'benchmarking', 'production', 'archived');--> statement-breakpoint
CREATE TYPE "public"."sync_status" AS ENUM('queued', 'running', 'succeeded', 'failed');--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "app_setting" (
	"key" text PRIMARY KEY NOT NULL,
	"value" jsonb NOT NULL,
	"updated_by" text NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "audit_event" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"actor" text NOT NULL,
	"action" text NOT NULL,
	"target_type" text NOT NULL,
	"target_id" text,
	"detail" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "benchmark_snapshot" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"label" text NOT NULL,
	"model" text NOT NULL,
	"source" text NOT NULL,
	"run_id" uuid,
	"findings" integer DEFAULT 0 NOT NULL,
	"cells" integer DEFAULT 0 NOT NULL,
	"known_fp" integer DEFAULT 0 NOT NULL,
	"metrics" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"agreement" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"extras" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"captured_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "connector" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"definition_key" text NOT NULL,
	"name" text NOT NULL,
	"enabled" boolean DEFAULT true NOT NULL,
	"config" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"schedule" text,
	"status" "connector_status" DEFAULT 'never_synced' NOT NULL,
	"last_sync_at" timestamp with time zone,
	"last_sync_status" text,
	"last_error" text,
	"ingest_token_sha256" text,
	"ingest_token_hint" text,
	"repo_grants" text[] DEFAULT '{}'::text[] NOT NULL,
	"created_by" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "connector_secret" (
	"connector_id" uuid NOT NULL,
	"field" text NOT NULL,
	"ciphertext" text NOT NULL,
	"iv" text NOT NULL,
	"tag" text NOT NULL,
	"key_id" text NOT NULL,
	"hint" text,
	"updated_by" text NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "connector_secret_connector_id_field_pk" PRIMARY KEY("connector_id","field")
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "disposition_action" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"verdict_id" uuid NOT NULL,
	"finding_id" uuid NOT NULL,
	"repository_id" uuid NOT NULL,
	"run_id" uuid,
	"job_id" uuid,
	"policy_id" uuid,
	"policy_version" integer,
	"rule_id" text,
	"requested" text NOT NULL,
	"effective" text NOT NULL,
	"rails" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"route" text NOT NULL,
	"source" text NOT NULL,
	"state" "disposition_state" NOT NULL,
	"plan" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"result" jsonb,
	"decided_by" text,
	"decided_at" timestamp with time zone,
	"decision_note" text,
	"executed_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "disposition_policy" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"active" boolean DEFAULT false NOT NULL,
	"mode" "disposition_mode" DEFAULT 'shadow' NOT NULL,
	"floor" "normalized_severity" DEFAULT 'medium' NOT NULL,
	"min_confidence" double precision DEFAULT 0.7 NOT NULL,
	"rules" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"version" integer DEFAULT 1 NOT NULL,
	"updated_by" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "playbook" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"key" text NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"rules" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"fallback" jsonb NOT NULL,
	"is_default" boolean DEFAULT false NOT NULL,
	"built_in" boolean DEFAULT false NOT NULL,
	"created_by" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "strategy_def" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"key" text NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"status" "strategy_status" DEFAULT 'draft' NOT NULL,
	"version" integer DEFAULT 1 NOT NULL,
	"graph" jsonb NOT NULL,
	"based_on" text,
	"benchmark" jsonb,
	"promoted_by" text,
	"promoted_at" timestamp with time zone,
	"created_by" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "strategy_def_version" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"strategy_id" uuid NOT NULL,
	"version" integer NOT NULL,
	"graph" jsonb NOT NULL,
	"note" text,
	"created_by" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "sync_run" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"connector_id" uuid NOT NULL,
	"trigger" text NOT NULL,
	"status" "sync_status" DEFAULT 'queued' NOT NULL,
	"requested_by" text NOT NULL,
	"attempt" integer DEFAULT 0 NOT NULL,
	"lease_owner" text,
	"lease_expires_at" timestamp with time zone,
	"stats" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"log" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"error" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"started_at" timestamp with time zone,
	"finished_at" timestamp with time zone
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "validation_run" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"mode" "run_mode" DEFAULT 'production' NOT NULL,
	"status" "run_status" DEFAULT 'queued' NOT NULL,
	"scope" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"plan" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"batch_label" text,
	"budget" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"requested_by" text NOT NULL,
	"cancel_requested_at" timestamp with time zone,
	"cancel_requested_by" text,
	"error" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	"started_at" timestamp with time zone,
	"finished_at" timestamp with time zone
);
--> statement-breakpoint
ALTER TABLE "analysis_job" ADD COLUMN "run_id" uuid;--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "benchmark_snapshot" ADD CONSTRAINT "benchmark_snapshot_run_id_validation_run_id_fk" FOREIGN KEY ("run_id") REFERENCES "public"."validation_run"("id") ON DELETE set null ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "connector_secret" ADD CONSTRAINT "connector_secret_connector_id_connector_id_fk" FOREIGN KEY ("connector_id") REFERENCES "public"."connector"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "disposition_action" ADD CONSTRAINT "disposition_action_verdict_id_verdict_id_fk" FOREIGN KEY ("verdict_id") REFERENCES "public"."verdict"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "disposition_action" ADD CONSTRAINT "disposition_action_finding_id_finding_id_fk" FOREIGN KEY ("finding_id") REFERENCES "public"."finding"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "disposition_action" ADD CONSTRAINT "disposition_action_repository_id_repository_id_fk" FOREIGN KEY ("repository_id") REFERENCES "public"."repository"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "disposition_action" ADD CONSTRAINT "disposition_action_run_id_validation_run_id_fk" FOREIGN KEY ("run_id") REFERENCES "public"."validation_run"("id") ON DELETE set null ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "disposition_action" ADD CONSTRAINT "disposition_action_policy_id_disposition_policy_id_fk" FOREIGN KEY ("policy_id") REFERENCES "public"."disposition_policy"("id") ON DELETE set null ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "strategy_def_version" ADD CONSTRAINT "strategy_def_version_strategy_id_strategy_def_id_fk" FOREIGN KEY ("strategy_id") REFERENCES "public"."strategy_def"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "sync_run" ADD CONSTRAINT "sync_run_connector_id_connector_id_fk" FOREIGN KEY ("connector_id") REFERENCES "public"."connector"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "audit_event_created_idx" ON "audit_event" USING btree ("created_at");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "benchmark_snapshot_label_uq" ON "benchmark_snapshot" USING btree ("label");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "connector_name_uq" ON "connector" USING btree ("name");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "connector_ingest_token_uq" ON "connector" USING btree ("ingest_token_sha256");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "disposition_action_verdict_uq" ON "disposition_action" USING btree ("verdict_id");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "disposition_action_state_idx" ON "disposition_action" USING btree ("state","created_at");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "disposition_action_finding_idx" ON "disposition_action" USING btree ("finding_id");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "disposition_policy_one_active_uq" ON "disposition_policy" USING btree ("active") WHERE "disposition_policy"."active" = true;--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "playbook_key_uq" ON "playbook" USING btree ("key");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "playbook_one_default_uq" ON "playbook" USING btree ("is_default") WHERE "playbook"."is_default" = true;--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "strategy_def_key_uq" ON "strategy_def" USING btree ("key");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "strategy_def_version_uq" ON "strategy_def_version" USING btree ("strategy_id","version");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "sync_run_status_idx" ON "sync_run" USING btree ("status","created_at");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "sync_run_connector_idx" ON "sync_run" USING btree ("connector_id","created_at");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "validation_run_status_idx" ON "validation_run" USING btree ("status","created_at");--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "analysis_job" ADD CONSTRAINT "analysis_job_run_id_validation_run_id_fk" FOREIGN KEY ("run_id") REFERENCES "public"."validation_run"("id") ON DELETE set null ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "analysis_job_run_idx" ON "analysis_job" USING btree ("run_id","status");