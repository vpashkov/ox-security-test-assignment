CREATE TYPE "public"."attempt_status" AS ENUM('Scanning', 'Finished', 'Failed');--> statement-breakpoint
CREATE TYPE "public"."scan_status" AS ENUM('Queued', 'Scanning', 'Finished', 'Failed');--> statement-breakpoint
CREATE TYPE "public"."severity" AS ENUM('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN');--> statement-breakpoint
CREATE TABLE "scan_attempts" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"scan_id" uuid NOT NULL,
	"status" "attempt_status" DEFAULT 'Scanning' NOT NULL,
	"error" text,
	"details" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"finished_at" timestamp with time zone
);
--> statement-breakpoint
CREATE TABLE "scans" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"repo_url" text NOT NULL,
	"status" "scan_status" DEFAULT 'Queued' NOT NULL,
	"error" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"finished_at" timestamp with time zone
);
--> statement-breakpoint
CREATE TABLE "vulnerabilities" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"attempt_id" uuid NOT NULL,
	"cve_id" text NOT NULL,
	"target" text NOT NULL,
	"package" text NOT NULL,
	"version" text NOT NULL,
	"fixed_version" text,
	"severity" "severity" NOT NULL,
	"title" text NOT NULL,
	"description" text NOT NULL
);
--> statement-breakpoint
ALTER TABLE "scan_attempts" ADD CONSTRAINT "scan_attempts_scan_id_scans_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scans"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "vulnerabilities" ADD CONSTRAINT "vulnerabilities_attempt_id_scan_attempts_id_fk" FOREIGN KEY ("attempt_id") REFERENCES "public"."scan_attempts"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_scan_attempts_scan_id" ON "scan_attempts" USING btree ("scan_id");--> statement-breakpoint
CREATE INDEX "idx_scans_repo_url" ON "scans" USING btree ("repo_url");--> statement-breakpoint
CREATE INDEX "idx_vulnerabilities_attempt_id" ON "vulnerabilities" USING btree ("attempt_id");