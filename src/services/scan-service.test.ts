import type { PgBoss } from "pg-boss";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { mock, mockReset } from "vitest-mock-extended";
import { z } from "zod";
import type { Logger } from "@/logger";
import type { ScanAttemptStore } from "@/stores/scan-attempt-store";
import { AttemptStatus } from "@/stores/scan-attempt-store";
import type { ScanStore } from "@/stores/scan-store";
import { ScanStatus } from "@/stores/scan-store";
import type { VulnerabilityStore } from "@/stores/vulnerability-store";
import { TrivyParseError } from "@/trivy/parser";
import { InvalidRepoError } from "@/trivy/process";
import { createScanService } from "./scan-service";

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

const pgBoss = mock<PgBoss>();
const scanStore = mock<ScanStore>();
const scanAttemptStore = mock<ScanAttemptStore>();
const vulnerabilityStore = mock<VulnerabilityStore>();
const childLogger = mock<Logger>();
const logger = mock<Logger>();

beforeEach(() => {
	mockReset(pgBoss);
	mockReset(scanStore);
	mockReset(scanAttemptStore);
	mockReset(vulnerabilityStore);
	mockReset(childLogger);
	mockReset(logger);
	vi.clearAllMocks();
	logger.child.mockReturnValue(childLogger);
});

const createService = () =>
	createScanService({
		pgBoss,
		queueName: "scans",
		scanStore,
		scanAttemptStore,
		vulnerabilityStore,
		logger,
	});

describe("scan-service", () => {
	describe("schedule", () => {
		it("schedules a scan and returns scanId with Queued status", async () => {
			const service = createService();

			const result = await service.schedule("https://github.com/example/repo");

			expect(result.scanId).toBeDefined();
			expect(result.status).toBe(ScanStatus.Queued);
			expect(pgBoss.send).toHaveBeenCalledWith(
				"scans",
				{ scanId: result.scanId, repoUrl: "https://github.com/example/repo" },
				{ id: result.scanId },
			);
			expect(scanStore.create).toHaveBeenCalledWith({
				id: result.scanId,
				repoUrl: "https://github.com/example/repo",
			});
		});

		it("throws ScanServiceError when queue is unavailable", async () => {
			pgBoss.send.mockRejectedValue(new Error("Connection refused"));
			const service = createService();

			await expect(service.schedule("https://github.com/example/repo")).rejects.toThrow("Queue unavailable");
		});

		it("cancels job and throws error when DB save fails", async () => {
			scanStore.create.mockRejectedValue(new Error("DB error"));
			const service = createService();

			await expect(service.schedule("https://github.com/example/repo")).rejects.toThrow();
			expect(pgBoss.cancel).toHaveBeenCalled();
		});
	});

	describe("getStatus", () => {
		it("returns null when scan not found", async () => {
			scanStore.get.mockResolvedValue(null);
			const service = createService();

			const result = await service.getStatus("non-existent-id");

			expect(result).toBeNull();
		});

		it("returns scan status for queued scan", async () => {
			scanStore.get.mockResolvedValue({
				id: "scan-123",
				status: ScanStatus.Queued,
				repoUrl: "https://github.com/example/repo",
				createdAt: new Date(),
				finishedAt: null,
				error: null,
			});
			scanAttemptStore.getByScanId.mockResolvedValue([]);
			const service = createService();

			const result = await service.getStatus("scan-123");

			expect(result).toEqual({
				scanId: "scan-123",
				status: ScanStatus.Queued,
			});
			expect(vulnerabilityStore.getByAttemptId).not.toHaveBeenCalled();
		});

		it("returns vulnerabilities when scan is finished", async () => {
			scanStore.get.mockResolvedValue({
				id: "scan-123",
				status: ScanStatus.Finished,
				repoUrl: "https://github.com/example/repo",
				createdAt: new Date(),
				finishedAt: new Date(),
				error: null,
			});
			scanAttemptStore.getByScanId.mockResolvedValue([
				{
					id: "attempt-456",
					scanId: "scan-123",
					status: AttemptStatus.Finished,
					error: null,
					details: null,
					createdAt: new Date(),
					finishedAt: new Date(),
				},
			]);
			const vulnerabilities = [
				{
					cveId: "CVE-2021-1234",
					target: "package.json",
					package: "lodash",
					version: "4.17.20",
					fixedVersion: "4.17.21",
					severity: "CRITICAL" as const,
					title: "Prototype Pollution",
					description: "A vulnerability in lodash",
				},
			];
			vulnerabilityStore.getByAttemptId.mockResolvedValue(vulnerabilities);
			const service = createService();

			const result = await service.getStatus("scan-123");

			expect(result).toEqual({
				scanId: "scan-123",
				status: ScanStatus.Finished,
				vulnerabilities,
			});
			expect(vulnerabilityStore.getByAttemptId).toHaveBeenCalledWith("attempt-456");
		});

		it("returns error when scan failed", async () => {
			scanStore.get.mockResolvedValue({
				id: "scan-123",
				status: ScanStatus.Failed,
				repoUrl: "https://github.com/example/repo",
				createdAt: new Date(),
				finishedAt: new Date(),
				error: "Repository not found",
			});
			scanAttemptStore.getByScanId.mockResolvedValue([]);
			const service = createService();

			const result = await service.getStatus("scan-123");

			expect(result).toEqual({
				scanId: "scan-123",
				status: ScanStatus.Failed,
				error: "Repository not found",
			});
		});

		it("returns attempts when scan failed after retries", async () => {
			const attemptDate1 = new Date("2024-01-15T10:00:00Z");
			const attemptDate2 = new Date("2024-01-15T10:00:05Z");
			scanStore.get.mockResolvedValue({
				id: "scan-123",
				status: ScanStatus.Failed,
				repoUrl: "https://github.com/example/repo",
				createdAt: new Date(),
				finishedAt: new Date(),
				error: "Scan failed after multiple retries",
			});
			scanAttemptStore.getByScanId.mockResolvedValue([
				{
					id: "a1",
					scanId: "scan-123",
					status: AttemptStatus.Failed,
					error: "Network timeout",
					details: "ETIMEDOUT",
					createdAt: attemptDate1,
					finishedAt: attemptDate1,
				},
				{
					id: "a2",
					scanId: "scan-123",
					status: AttemptStatus.Failed,
					error: "Disk full",
					details: "ENOSPC",
					createdAt: attemptDate2,
					finishedAt: attemptDate2,
				},
			]);
			const service = createService();

			const result = await service.getStatus("scan-123");

			expect(result).toEqual({
				scanId: "scan-123",
				status: ScanStatus.Failed,
				error: "Scan failed after multiple retries",
				attempts: [
					{ error: "Network timeout", at: attemptDate1 },
					{ error: "Disk full", at: attemptDate2 },
				],
			});
		});
	});

	describe("execute", () => {
		const mockTrivyResult = {
			reportPath: "/tmp/trivy/scan-123/results.json",
			[Symbol.asyncDispose]: vi.fn(),
		};

		beforeEach(() => {
			mockRunTrivy.mockResolvedValue(mockTrivyResult);
			scanAttemptStore.create.mockResolvedValue("attempt-456");
		});

		it("creates attempt and saves vulnerabilities with attemptId", async () => {
			const findings = [
				{
					target: "package.json",
					vulnerability: {
						VulnerabilityID: "CVE-2021-1234",
						PkgName: "lodash",
						InstalledVersion: "4.17.20",
						FixedVersion: "4.17.21",
						Severity: "CRITICAL" as const,
						Title: "Prototype Pollution",
						Description: "A vulnerability in lodash",
					},
				},
			];

			async function* generateFindings() {
				for (const finding of findings) {
					yield finding;
				}
			}
			mockParseReport.mockReturnValue(generateFindings());
			const service = createService();

			await service.execute("scan-123", "https://github.com/example/repo");

			expect(scanStore.update).toHaveBeenCalledWith("scan-123", { status: ScanStatus.Scanning });
			expect(scanAttemptStore.create).toHaveBeenCalledWith({ scanId: "scan-123" });
			expect(vulnerabilityStore.create).toHaveBeenCalledWith({
				attemptId: "attempt-456",
				cveId: "CVE-2021-1234",
				target: "package.json",
				package: "lodash",
				version: "4.17.20",
				fixedVersion: "4.17.21",
				severity: "CRITICAL",
				title: "Prototype Pollution",
				description: "A vulnerability in lodash",
			});
			expect(scanAttemptStore.update).toHaveBeenCalledWith("attempt-456", {
				status: AttemptStatus.Finished,
				finishedAt: expect.any(Date),
			});
			expect(scanStore.update).toHaveBeenCalledWith("scan-123", {
				status: ScanStatus.Finished,
				finishedAt: expect.any(Date),
			});
		});

		it("fails attempt and marks scan as Failed for InvalidRepoError", async () => {
			mockRunTrivy.mockRejectedValue(new InvalidRepoError("https://github.com/example/repo", "not found"));
			const service = createService();

			await service.execute("scan-123", "https://github.com/example/repo");

			expect(scanAttemptStore.update).toHaveBeenCalledWith("attempt-456", {
				status: AttemptStatus.Failed,
				error: "Invalid or inaccessible repository",
				details: "Invalid or inaccessible repository",
				finishedAt: expect.any(Date),
			});
			expect(scanStore.update).toHaveBeenCalledWith("scan-123", {
				status: ScanStatus.Failed,
				error: "Invalid or inaccessible repository",
				finishedAt: expect.any(Date),
			});
		});

		it("fails attempt and marks scan as Failed for TrivyParseError", async () => {
			const zodError = new z.ZodError([]);
			// biome-ignore lint/correctness/useYield: generator that throws immediately for error testing
			async function* generateFindings() {
				throw new TrivyParseError("https://github.com/example/repo", "/tmp/report.json", zodError, {});
			}
			mockParseReport.mockReturnValue(generateFindings());
			const service = createService();

			await service.execute("scan-123", "https://github.com/example/repo");

			expect(scanAttemptStore.update).toHaveBeenCalledWith("attempt-456", {
				status: AttemptStatus.Failed,
				error: "Unexpected scanner output",
				details: expect.any(String),
				finishedAt: expect.any(Date),
			});
			expect(scanStore.update).toHaveBeenCalledWith("scan-123", {
				status: ScanStatus.Failed,
				error: "Unexpected scanner output",
				finishedAt: expect.any(Date),
			});
		});

		it("fails attempt and rethrows transient errors for retry", async () => {
			// biome-ignore lint/correctness/useYield: generator that throws immediately for error testing
			async function* generateFindings() {
				throw new Error("Network timeout");
			}
			mockParseReport.mockReturnValue(generateFindings());
			const service = createService();

			await expect(service.execute("scan-123", "https://github.com/example/repo")).rejects.toThrow("Network timeout");

			expect(scanAttemptStore.update).toHaveBeenCalledWith("attempt-456", {
				status: AttemptStatus.Failed,
				error: "Unexpected error",
				details: "Network timeout",
				finishedAt: expect.any(Date),
			});
		});
	});

	describe("fail", () => {
		it("updates scan status to Failed with error message", async () => {
			const service = createService();

			await service.fail("scan-123", "Scan failed after multiple retries");

			expect(scanStore.update).toHaveBeenCalledWith("scan-123", {
				status: ScanStatus.Failed,
				error: "Scan failed after multiple retries",
				finishedAt: expect.any(Date),
			});
		});
	});
});
