CREATE TABLE IF NOT EXISTS "strategy_result" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"batch_label" text NOT NULL,
	"finding_id" uuid NOT NULL,
	"strategy" text NOT NULL,
	"repeat" integer DEFAULT 0 NOT NULL,
	"config" jsonb DEFAULT '{}'::jsonb,
	"model" jsonb DEFAULT '{}'::jsonb,
	"outcome" "verdict_outcome" NOT NULL,
	"confidence" double precision,
	"reasoning" text,
	"citations" jsonb DEFAULT '[]'::jsonb,
	"signals" jsonb DEFAULT '{}'::jsonb,
	"transcript_ref" text,
	"latency_ms" integer,
	"llm_calls" integer,
	"tokens" integer,
	"error" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
DO $$ BEGIN
 ALTER TABLE "strategy_result" ADD CONSTRAINT "strategy_result_finding_id_finding_id_fk" FOREIGN KEY ("finding_id") REFERENCES "public"."finding"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION
 WHEN duplicate_object THEN null;
END $$;
--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "strategy_result_cell_uq" ON "strategy_result" USING btree ("batch_label","finding_id","strategy","repeat");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "strategy_result_batch_idx" ON "strategy_result" USING btree ("batch_label");--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "strategy_result_finding_idx" ON "strategy_result" USING btree ("finding_id");