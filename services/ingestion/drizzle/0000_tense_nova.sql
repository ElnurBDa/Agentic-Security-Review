CREATE TYPE "public"."decided_by" AS ENUM('validation_agent', 'adjudicator', 'human');--> statement-breakpoint
CREATE TYPE "public"."finding_class" AS ENUM('sast', 'sca', 'secret', 'iac', 'dast', 'container');--> statement-breakpoint
CREATE TYPE "public"."ingestion_source" AS ENUM('file', 'api');--> statement-breakpoint
CREATE TYPE "public"."lifecycle_status" AS ENUM('open', 'triaged', 'resolved', 'stale');--> statement-breakpoint
CREATE TYPE "public"."normalized_severity" AS ENUM('critical', 'high', 'medium', 'low', 'info');--> statement-breakpoint
CREATE TYPE "public"."scan_status" AS ENUM('ingested', 'partial', 'failed');--> statement-breakpoint
CREATE TYPE "public"."source_kind" AS ENUM('gitlab', 'github');--> statement-breakpoint
CREATE TYPE "public"."verdict_outcome" AS ENUM('supported_tp', 'refuted_fp', 'inconclusive', 'pending');--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "code_flow" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"observation_id" uuid NOT NULL,
	"ordinal" integer DEFAULT 0 NOT NULL,
	"nodes" jsonb DEFAULT '[]'::jsonb NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "finding" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"repository_id" uuid NOT NULL,
	"fingerprint" text NOT NULL,
	"fingerprint_algo_version" integer DEFAULT 1 NOT NULL,
	"finding_class" "finding_class" NOT NULL,
	"primary_cwe" text,
	"category" text,
	"title" text NOT NULL,
	"normalized_severity" "normalized_severity" NOT NULL,
	"primary_location" jsonb,
	"lifecycle_status" "lifecycle_status" DEFAULT 'open' NOT NULL,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"metadata" jsonb DEFAULT '{}'::jsonb
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "observation" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"finding_id" uuid NOT NULL,
	"scan_id" uuid NOT NULL,
	"tool_id" uuid NOT NULL,
	"tool_rule_id" text,
	"tool_finding_id" text,
	"severity_raw" text,
	"confidence_raw" double precision,
	"location" jsonb,
	"message" text,
	"vulnerability_id" uuid,
	"raw" jsonb,
	"observed_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "repository" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"source" "source_kind" DEFAULT 'gitlab' NOT NULL,
	"external_id" text,
	"path_with_namespace" text NOT NULL,
	"url" text,
	"default_branch" text,
	"metadata" jsonb DEFAULT '{}'::jsonb,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "scan" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"repository_id" uuid NOT NULL,
	"tool_id" uuid NOT NULL,
	"tool_version" text,
	"scan_type" "finding_class" NOT NULL,
	"commit_sha" text,
	"branch" text,
	"ingestion_source" "ingestion_source" NOT NULL,
	"source_ref" text,
	"raw_artifact_ref" text,
	"scanned_at" timestamp with time zone,
	"ingested_at" timestamp with time zone DEFAULT now() NOT NULL,
	"stats" jsonb DEFAULT '{}'::jsonb,
	"status" "scan_status" DEFAULT 'ingested' NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "tool" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"key" text NOT NULL,
	"display_name" text NOT NULL,
	"kind" "finding_class" NOT NULL,
	"adapter_key" text NOT NULL,
	"default_severity_map" jsonb DEFAULT '{}'::jsonb,
	"enabled" boolean DEFAULT true NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "verdict" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"finding_id" uuid NOT NULL,
	"commit_sha" text,
	"outcome" "verdict_outcome" DEFAULT 'pending' NOT NULL,
	"decided_by" "decided_by" NOT NULL,
	"confidence" double precision,
	"reasoning" text,
	"evidence" jsonb DEFAULT '[]'::jsonb,
	"transcript_ref" text,
	"superseded" boolean DEFAULT false NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "vulnerability" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"external_id" text NOT NULL,
	"cvss_vector" text,
	"cvss_score" double precision,
	"severity" "normalized_severity",
	"summary" text,
	"cwe" text[],
	"references" jsonb DEFAULT '[]'::jsonb,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "code_flow" ADD CONSTRAINT "code_flow_observation_id_observation_id_fk" FOREIGN KEY ("observation_id") REFERENCES "public"."observation"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "finding" ADD CONSTRAINT "finding_repository_id_repository_id_fk" FOREIGN KEY ("repository_id") REFERENCES "public"."repository"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "observation" ADD CONSTRAINT "observation_finding_id_finding_id_fk" FOREIGN KEY ("finding_id") REFERENCES "public"."finding"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "observation" ADD CONSTRAINT "observation_scan_id_scan_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scan"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "observation" ADD CONSTRAINT "observation_tool_id_tool_id_fk" FOREIGN KEY ("tool_id") REFERENCES "public"."tool"("id") ON DELETE no action ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "observation" ADD CONSTRAINT "observation_vulnerability_id_vulnerability_id_fk" FOREIGN KEY ("vulnerability_id") REFERENCES "public"."vulnerability"("id") ON DELETE no action ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "scan" ADD CONSTRAINT "scan_repository_id_repository_id_fk" FOREIGN KEY ("repository_id") REFERENCES "public"."repository"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "scan" ADD CONSTRAINT "scan_tool_id_tool_id_fk" FOREIGN KEY ("tool_id") REFERENCES "public"."tool"("id") ON DELETE no action ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "verdict" ADD CONSTRAINT "verdict_finding_id_finding_id_fk" FOREIGN KEY ("finding_id") REFERENCES "public"."finding"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "code_flow_observation_idx" ON "code_flow" USING btree ("observation_id");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "finding_repo_fingerprint_uq" ON "finding" USING btree ("repository_id","fingerprint");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "finding_class_idx" ON "finding" USING btree ("finding_class");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "finding_severity_idx" ON "finding" USING btree ("normalized_severity");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "observation_finding_idx" ON "observation" USING btree ("finding_id");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "observation_scan_idx" ON "observation" USING btree ("scan_id");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "observation_scan_toolfinding_uq" ON "observation" USING btree ("scan_id","tool_finding_id");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "repository_path_uq" ON "repository" USING btree ("source","path_with_namespace");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "scan_repo_idx" ON "scan" USING btree ("repository_id");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "tool_key_uq" ON "tool" USING btree ("key");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "verdict_finding_idx" ON "verdict" USING btree ("finding_id");--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "verdict_one_human_uq" ON "verdict" USING btree ("finding_id") WHERE "verdict"."decided_by" = 'human';--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "vulnerability_external_uq" ON "vulnerability" USING btree ("external_id");