DROP INDEX IF EXISTS "verdict_one_human_uq";--> statement-breakpoint
ALTER TABLE "verdict" ADD COLUMN "provenance" jsonb DEFAULT '{}'::jsonb;--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "verdict_one_human_uq" ON "verdict" USING btree ("finding_id") WHERE "verdict"."decided_by" = 'human' and "verdict"."superseded" = false;