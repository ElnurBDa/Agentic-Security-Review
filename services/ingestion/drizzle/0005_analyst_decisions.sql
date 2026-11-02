CREATE TYPE "public"."verdict_resolution" AS ENUM('remediate', 'accepted_risk', 'deferred', 'wont_fix');--> statement-breakpoint
ALTER TABLE "verdict" ADD COLUMN "actor" text;--> statement-breakpoint
ALTER TABLE "verdict" ADD COLUMN "resolution" "verdict_resolution";