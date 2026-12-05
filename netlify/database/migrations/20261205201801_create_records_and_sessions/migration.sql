CREATE TABLE "records" (
	"pk" serial PRIMARY KEY,
	"tbl" text NOT NULL,
	"data" jsonb NOT NULL
);
--> statement-breakpoint
CREATE TABLE "sessions" (
	"token_hash" text PRIMARY KEY,
	"profile_id" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
CREATE INDEX "records_tbl_idx" ON "records" ("tbl");