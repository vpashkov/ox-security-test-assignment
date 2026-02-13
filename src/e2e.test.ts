import { randomUUID } from "node:crypto";
import { sql } from "drizzle-orm";
import express from "express";
import type { PgBoss } from "pg-boss";
import request from "supertest";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { mock } from "vitest-mock-extended";
import { createDatabase } from "@/db";
import { createScanHandlers } from "@/handlers/scan-handlers";
import type { Logger } from "@/logger";
import { createScanService } from "@/services/scan-service";
import { createScanAttemptStore } from "@/stores/scan-attempt-store";
import { createScanStore } from "@/stores/scan-store";
import { createVulnerabilityStore } from "@/stores/vulnerability-store";

vi.mock("@/trivy/process", async (importOriginal) => {
	const actual = await importOriginal<typeof import("@/trivy/process")>();
	return {
		...actual,
		runTrivy: vi.fn(),
	};
});

vi.mock("@/trivy/parser", async (importOriginal) => {
	const actual = await importOriginal<typeof import("@/trivy/parser")>();
	return {
		...actual,
		parseReport: vi.fn(),
	};
});

import { parseReport } from "@/trivy/parser";
import { runTrivy } from "@/trivy/process";

const mockRunTrivy = runTrivy as ReturnType<typeof vi.fn>;
const mockParseReport = parseReport as ReturnType<typeof vi.fn>;

const TEST_DB_URL = process.env.TEST_POSTGRES_URL || "postgresql://postgres:postgres@localhost:5432/trivy_scanner";

describe("E2E", () => {
	const db = createDatabase(TEST_DB_URL);
	const scanStore = createScanStore(db);
	const scanAttemptStore = createScanAttemptStore(db);
	const vulnerabilityStore = createVulnerabilityStore(db);

	const pgBoss = mock<InstanceType<typeof PgBoss>>();
	const childLogger = mock<Logger>();
	const logger = mock<Logger>();

	logger.child.mockReturnValue(childLogger);

	const scanService = createScanService({
		pgBoss,
		queueName: "scans",
		scanStore,
		scanAttemptStore,
		vulnerabilityStore,
		logger,
	});

	const scanHandlers = createScanHandlers({
		scanService,
		logger,
	});

	const app = express();
	app.use(express.json({ limit: "4kb" }));
	app.post("/api/scan", scanHandlers.create);
	app.get("/api/scan/:scanId", scanHandlers.getStatus);

	beforeAll(async () => {
		await db.execute(sql`DELETE FROM vulnerabilities`);
		await db.execute(sql`DELETE FROM scan_attempts`);
		await db.execute(sql`DELETE FROM scans`);
	});

	afterEach(async () => {
		await db.execute(sql`DELETE FROM vulnerabilities`);
		await db.execute(sql`DELETE FROM scan_attempts`);
		await db.execute(sql`DELETE FROM scans`);
		vi.clearAllMocks();
		logger.child.mockReturnValue(childLogger);
	});

	afterAll(async () => {
		await db.execute(sql`DELETE FROM vulnerabilities`);
		await db.execute(sql`DELETE FROM scan_attempts`);
		await db.execute(sql`DELETE FROM scans`);
	});

	describe("POST /api/scan", () => {
		it("returns 400 if repoUrl is missing", async () => {
			const response = await request(app).post("/api/scan").send({});

			expect(response.status).toBe(400);
			expect(response.body).toEqual({ error: "repoUrl is required" });
		});

		it("schedules a scan and returns 202", async () => {
			const response = await request(app).post("/api/scan").send({ repoUrl: "https://github.com/example/repo" });

			expect(response.status).toBe(202);
			expect(response.body.scanId).toBeDefined();
			expect(response.body.status).toBe("Queued");
		});
	});

	describe("GET /api/scan/:scanId", () => {
		it("returns 404 for non-existent scan", async () => {
			const response = await request(app).get(`/api/scan/${randomUUID()}`);

			expect(response.status).toBe(404);
			expect(response.body).toEqual({ error: "Scan not found" });
		});

		it("returns scan status", async () => {
			// Schedule a scan
			const scheduleResponse = await request(app)
				.post("/api/scan")
				.send({ repoUrl: "https://github.com/example/repo" });

			const { scanId } = scheduleResponse.body;

			// Get status
			const statusResponse = await request(app).get(`/api/scan/${scanId}`);

			expect(statusResponse.status).toBe(200);
			expect(statusResponse.body.scanId).toBe(scanId);
			expect(statusResponse.body.status).toBe("Queued");
		});
	});

	describe("Full scan flow", () => {
		it("completes a scan with vulnerabilities", async () => {
			// Mock trivy to return vulnerabilities
			const findings = [
				{
					target: "package.json",
					vulnerability: {
						VulnerabilityID: "CVE-2021-9999",
						PkgName: "vulnerable-pkg",
						InstalledVersion: "1.0.0",
						FixedVersion: "1.0.1",
						Severity: "CRITICAL" as const,
						Title: "Test Vulnerability",
						Description: "A test vulnerability",
					},
				},
			];

			mockRunTrivy.mockResolvedValue({
				reportPath: "/tmp/trivy/scan/results.json",
				[Symbol.asyncDispose]: vi.fn(),
			});

			async function* generateFindings() {
				for (const finding of findings) {
					yield finding;
				}
			}
			mockParseReport.mockReturnValue(generateFindings());

			// Schedule a scan
			const scheduleResponse = await request(app)
				.post("/api/scan")
				.send({ repoUrl: "https://github.com/test/vulnerable-repo" });

			expect(scheduleResponse.status).toBe(202);
			const { scanId } = scheduleResponse.body;

			// Execute the scan (simulating worker)
			await scanService.execute(scanId, "https://github.com/test/vulnerable-repo");

			// Get final status
			const statusResponse = await request(app).get(`/api/scan/${scanId}`);

			expect(statusResponse.status).toBe(200);
			expect(statusResponse.body.status).toBe("Finished");
			expect(statusResponse.body.vulnerabilities).toHaveLength(1);
			expect(statusResponse.body.vulnerabilities[0]).toMatchObject({
				cveId: "CVE-2021-9999",
				package: "vulnerable-pkg",
				severity: "CRITICAL",
			});
		});

		it("handles scan failure", async () => {
			// Schedule a scan
			const scheduleResponse = await request(app)
				.post("/api/scan")
				.send({ repoUrl: "https://github.com/test/another-repo" });

			expect(scheduleResponse.status).toBe(202);
			const { scanId } = scheduleResponse.body;

			// Mark scan as failed
			await scanService.fail(scanId, "Repository not accessible");

			// Get final status
			const statusResponse = await request(app).get(`/api/scan/${scanId}`);

			expect(statusResponse.status).toBe(200);
			expect(statusResponse.body.status).toBe("Failed");
			expect(statusResponse.body.error).toBe("Repository not accessible");
		});
	});
});
