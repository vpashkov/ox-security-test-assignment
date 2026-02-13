import { relations } from "drizzle-orm";
import { index, pgEnum, pgTable, text, timestamp, uuid } from "drizzle-orm/pg-core";

export const ScanStatus = {
	Queued: "Queued",
	Scanning: "Scanning",
	Finished: "Finished",
	Failed: "Failed",
} as const;

export type ScanStatus = (typeof ScanStatus)[keyof typeof ScanStatus];

const scanStatusValues = Object.values(ScanStatus) as [ScanStatus, ...ScanStatus[]];
export const scanStatusEnum = pgEnum("scan_status", scanStatusValues);

export const AttemptStatus = {
	Scanning: "Scanning",
	Finished: "Finished",
	Failed: "Failed",
} as const;

export type AttemptStatus = (typeof AttemptStatus)[keyof typeof AttemptStatus];

const attemptStatusValues = Object.values(AttemptStatus) as [AttemptStatus, ...AttemptStatus[]];
export const attemptStatusEnum = pgEnum("attempt_status", attemptStatusValues);

export const Severity = {
	Critical: "CRITICAL",
	High: "HIGH",
	Medium: "MEDIUM",
	Low: "LOW",
	Unknown: "UNKNOWN",
} as const;

export type Severity = (typeof Severity)[keyof typeof Severity];

const severityValues = Object.values(Severity) as [Severity, ...Severity[]];
export const severityEnum = pgEnum("severity", severityValues);

export const scans = pgTable(
	"scans",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		repoUrl: text("repo_url").notNull(),
		status: scanStatusEnum("status").notNull().default(ScanStatus.Queued),
		error: text("error"),
		createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
		finishedAt: timestamp("finished_at", { withTimezone: true }),
	},
	(table) => [index("idx_scans_repo_url").on(table.repoUrl)],
);

export const vulnerabilities = pgTable(
	"vulnerabilities",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		attemptId: uuid("attempt_id")
			.notNull()
			.references(() => scanAttempts.id, { onDelete: "cascade" }),
		cveId: text("cve_id").notNull(),
		target: text("target").notNull(),
		package: text("package").notNull(),
		version: text("version").notNull(),
		fixedVersion: text("fixed_version"),
		severity: severityEnum("severity").notNull(),
		title: text("title").notNull(),
		description: text("description").notNull(),
	},
	(table) => [index("idx_vulnerabilities_attempt_id").on(table.attemptId)],
);

export const scanAttempts = pgTable(
	"scan_attempts",
	{
		id: uuid("id").primaryKey().defaultRandom(),
		scanId: uuid("scan_id")
			.notNull()
			.references(() => scans.id, { onDelete: "cascade" }),
		status: attemptStatusEnum("status").notNull().default(AttemptStatus.Scanning),
		error: text("error"),
		details: text("details"),
		createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
		finishedAt: timestamp("finished_at", { withTimezone: true }),
	},
	(table) => [index("idx_scan_attempts_scan_id").on(table.scanId)],
);

export const scansRelations = relations(scans, ({ many }) => ({
	attempts: many(scanAttempts),
}));

export const scanAttemptsRelations = relations(scanAttempts, ({ one, many }) => ({
	scan: one(scans, {
		fields: [scanAttempts.scanId],
		references: [scans.id],
	}),
	vulnerabilities: many(vulnerabilities),
}));

export const vulnerabilitiesRelations = relations(vulnerabilities, ({ one }) => ({
	attempt: one(scanAttempts, {
		fields: [vulnerabilities.attemptId],
		references: [scanAttempts.id],
	}),
}));

export type Scan = typeof scans.$inferSelect;
export type NewScan = typeof scans.$inferInsert;
export type Vulnerability = typeof vulnerabilities.$inferSelect;
export type NewVulnerability = typeof vulnerabilities.$inferInsert;
export type ScanAttempt = typeof scanAttempts.$inferSelect;
export type NewScanAttempt = typeof scanAttempts.$inferInsert;
