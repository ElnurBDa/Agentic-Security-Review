CREATE TYPE "public"."job_status" AS ENUM('queued', 'running', 'succeeded', 'failed', 'cancelled', 'interrupted');--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "analysis_job" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"finding_id" uuid NOT NULL,
	"repository_id" uuid NOT NULL,
	"requested_by" text NOT NULL,
	"idempotency_key" text NOT NULL,
	"retry_of" uuid,
	"status" "job_status" DEFAULT 'queued' NOT NULL,
	"stage" text DEFAULT 'queued' NOT NULL,
	"target" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"config" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"limits" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"attempt" integer DEFAULT 0 NOT NULL,
	"max_attempts" integer DEFAULT 2 NOT NULL,
	"lease_owner" text,
	"lease_expires_at" timestamp with time zone,
	"heartbeat_at" timestamp with time zone,
	"progress" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"usage" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"evidence" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"result" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"result_verdict_id" uuid,
	"failure" jsonb,
	"cancel_requested_at" timestamp with time zone,
	"cancel_requested_by" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	"started_at" timestamp with time zone,
	"finished_at" timestamp with time zone
);
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "analysis_job" ADD CONSTRAINT "analysis_job_finding_id_finding_id_fk" FOREIGN KEY ("finding_id") REFERENCES "public"."finding"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "analysis_job" ADD CONSTRAINT "analysis_job_repository_id_repository_id_fk" FOREIGN KEY ("repository_id") REFERENCES "public"."repository"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "analysis_job" ADD CONSTRAINT "analysis_job_result_verdict_id_verdict_id_fk" FOREIGN KEY ("result_verdict_id") REFERENCES "public"."verdict"("id") ON DELETE set null ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "analysis_job_idempotency_uq" ON "analysis_job" USING btree ("requested_by","idempotency_key");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "analysis_job_one_active_uq" ON "analysis_job" USING btree ("finding_id") WHERE "analysis_job"."status" in ('queued', 'running');--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "analysis_job_status_idx" ON "analysis_job" USING btree ("status","created_at");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "analysis_job_finding_idx" ON "analysis_job" USING btree ("finding_id");