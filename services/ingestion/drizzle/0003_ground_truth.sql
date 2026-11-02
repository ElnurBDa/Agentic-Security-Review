CREATE TYPE "public"."gt_label" AS ENUM('exploitable_tp', 'valid_not_exploitable', 'context_fp', 'scanner_fp', 'cannot_determine');--> statement-breakpoint
CREATE TYPE "public"."gt_reviewer_role" AS ENUM('primary', 'secondary', 'adjudicator');--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "ground_truth_eval_log" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"batch_label" text NOT NULL,
	"split" text NOT NULL,
	"purpose" text,
	"summary" jsonb DEFAULT '{}'::jsonb,
	"run_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "ground_truth_label" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"finding_id" uuid NOT NULL,
	"reviewer" text NOT NULL,
	"role" "gt_reviewer_role" NOT NULL,
	"label" "gt_label" NOT NULL,
	"sca_validity" text,
	"rationale" text,
	"evidence" jsonb DEFAULT '[]'::jsonb,
	"commit_sha" text,
	"blind" boolean DEFAULT true NOT NULL,
	"reviewed_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "ground_truth_label" ADD CONSTRAINT "ground_truth_label_finding_id_finding_id_fk" FOREIGN KEY ("finding_id") REFERENCES "public"."finding"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "gt_label_finding_reviewer_uq" ON "ground_truth_label" USING btree ("finding_id","reviewer");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "gt_label_finding_idx" ON "ground_truth_label" USING btree ("finding_id");