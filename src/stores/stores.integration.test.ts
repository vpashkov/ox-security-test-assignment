import { randomUUID } from "node:crypto";
import { sql } from "drizzle-orm";
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import { createDatabase } from "@/db";
import { AttemptStatus, createScanAttemptStore } from "./scan-attempt-store";
import { createScanStore, ScanStatus } from "./scan-store";
import { createVulnerabilityStore } from "./vulnerability-store";

const TEST_DB_URL = process.env.TEST_POSTGRES_URL || "postgresql://postgres:postgres@localhost:5432/trivy_scanner";

describe("stores integration", () => {
	const db = createDatabase(TEST_DB_URL);
	const scanStore = createScanStore(db);
	const scanAttemptStore = createScanAttemptStore(db);
	const vulnerabilityStore = createVulnerabilityStore(db);

	beforeEach(async () => {
		await db.execute(sql`DELETE FROM vulnerabilities`);
		await db.execute(sql`DELETE FROM scan_attempts`);
		await db.execute(sql`DELETE FROM scans`);
	});

	afterAll(async () => {
		await db.execute(sql`DELETE FROM vulnerabilities`);
		await db.execute(sql`DELETE FROM scan_attempts`);
		await db.execute(sql`DELETE FROM scans`);
	});

	describe("scanStore", () => {
		it("creates and retrieves a scan", async () => {
			const scanId = randomUUID();

			await scanStore.create({ id: scanId, repoUrl: "https://github.com/example/repo" });
			const retrieved = await scanStore.get(scanId);

			expect(retrieved).toMatchObject({
				id: scanId,
				repoUrl: "https://github.com/example/repo",
				status: ScanStatus.Queued,
				error: null,
			});
		});

		it("returns null for non-existent scan", async () => {
			const retrieved = await scanStore.get(randomUUID());
			expect(retrieved).toBeNull();
		});

		it("updates scan status", async () => {
			const scanId = randomUUID();

			await scanStore.create({ id: scanId, repoUrl: "https://github.com/example/repo" });
			await scanStore.update(scanId, { status: ScanStatus.Scanning });

			const retrieved = await scanStore.get(scanId);
			expect(retrieved?.status).toBe(ScanStatus.Scanning);
		});

		it("updates scan with error and finishedAt", async () => {
			const scanId = randomUUID();

			await scanStore.create({ id: scanId, repoUrl: "https://github.com/example/repo" });

			const finishedAt = new Date();
			await scanStore.update(scanId, {
				status: ScanStatus.Failed,
				error: "Repository not found",
				finishedAt,
			});

			const retrieved = await scanStore.get(scanId);
			expect(retrieved?.status).toBe(ScanStatus.Failed);
			expect(retrieved?.error).toBe("Repository not found");
			expect(retrieved?.finishedAt).toEqual(finishedAt);
		});
	});

	describe("vulnerabilityStore", () => {
		it("creates and retrieves vulnerabilities by attempt", async () => {
			const scanId = randomUUID();
			await scanStore.create({ id: scanId, repoUrl: "https://github.com/example/repo" });

			const attemptId = await scanAttemptStore.create({ scanId });
			await vulnerabilityStore.create({
				attemptId,
				cveId: "CVE-2021-1234",
				target: "package.json",
				package: "lodash",
				version: "4.17.20",
				fixedVersion: "4.17.21",
				severity: "CRITICAL",
				title: "Prototype Pollution",
				description: "A vulnerability in lodash",
			});

			const retrieved = await vulnerabilityStore.getByAttemptId(attemptId);

			expect(retrieved).toHaveLength(1);
			expect(retrieved[0]).toMatchObject({
				cveId: "CVE-2021-1234",
				target: "package.json",
				package: "lodash",
			});
		});

		it("returns empty array for attempt with no vulnerabilities", async () => {
			const scanId = randomUUID();
			await scanStore.create({ id: scanId, repoUrl: "https://github.com/example/repo" });
			const attemptId = await scanAttemptStore.create({ scanId });

			const retrieved = await vulnerabilityStore.getByAttemptId(attemptId);
			expect(retrieved).toEqual([]);
		});

		it("creates multiple vulnerabilities for same attempt", async () => {
			const scanId = randomUUID();
			await scanStore.create({ id: scanId, repoUrl: "https://github.com/example/repo" });

			const attemptId = await scanAttemptStore.create({ scanId });

			await vulnerabilityStore.create({
				attemptId,
				cveId: "CVE-2021-1111",
				target: "package.json",
				package: "lodash",
				version: "4.17.20",
				fixedVersion: "4.17.21",
				severity: "CRITICAL",
				title: "Vulnerability 1",
				description: "Description 1",
			});

			await vulnerabilityStore.create({
				attemptId,
				cveId: "CVE-2021-2222",
				target: "yarn.lock",
				package: "axios",
				version: "0.21.0",
				fixedVersion: "0.21.1",
				severity: "CRITICAL",
				title: "Vulnerability 2",
				description: "Description 2",
			});

			const retrieved = await vulnerabilityStore.getByAttemptId(attemptId);
			expect(retrieved).toHaveLength(2);
		});

		it("isolates vulnerabilities between attempts", async () => {
			const scanId = randomUUID();
			await scanStore.create({ id: scanId, repoUrl: "https://github.com/example/repo" });

			// First attempt
			const attempt1 = await scanAttemptStore.create({ scanId });
			await vulnerabilityStore.create({
				attemptId: attempt1,
				cveId: "CVE-2021-FIRST",
				target: "package.json",
				package: "lodash",
				version: "4.17.20",
				fixedVersion: "4.17.21",
				severity: "CRITICAL",
				title: "From first attempt",
				description: "Should only appear in first",
			});

			// Second attempt
			const attempt2 = await scanAttemptStore.create({ scanId });
			await vulnerabilityStore.create({
				attemptId: attempt2,
				cveId: "CVE-2021-SECOND",
				target: "package.json",
				package: "axios",
				version: "0.21.0",
				fixedVersion: "0.21.1",
				severity: "CRITICAL",
				title: "From second attempt",
				description: "Should only appear in second",
			});

			const fromAttempt1 = await vulnerabilityStore.getByAttemptId(attempt1);
			const fromAttempt2 = await vulnerabilityStore.getByAttemptId(attempt2);

			expect(fromAttempt1).toHaveLength(1);
			expect(fromAttempt1[0].cveId).toBe("CVE-2021-FIRST");

			expect(fromAttempt2).toHaveLength(1);
			expect(fromAttempt2[0].cveId).toBe("CVE-2021-SECOND");
		});
	});

	describe("scanAttemptStore", () => {
		it("creates attempt with Scanning status", async () => {
			const scanId = randomUUID();
			await scanStore.create({ id: scanId, repoUrl: "https://github.com/example/repo" });

			const attemptId = await scanAttemptStore.create({ scanId });

			const retrieved = await scanAttemptStore.getByScanId(scanId);
			expect(retrieved).toHaveLength(1);
			expect(retrieved[0].id).toBe(attemptId);
			expect(retrieved[0].status).toBe(AttemptStatus.Scanning);
			expect(retrieved[0].error).toBeNull();
		});

		it("updates attempt to Finished status", async () => {
			const scanId = randomUUID();
			await scanStore.create({ id: scanId, repoUrl: "https://github.com/example/repo" });

			const attemptId = await scanAttemptStore.create({ scanId });
			await scanAttemptStore.update(attemptId, { status: AttemptStatus.Finished, finishedAt: new Date() });

			const retrieved = await scanAttemptStore.getByScanId(scanId);
			expect(retrieved).toHaveLength(1);
			expect(retrieved[0].status).toBe(AttemptStatus.Finished);
			expect(retrieved[0].finishedAt).not.toBeNull();
		});

		it("updates attempt to Failed with error and details", async () => {
			const scanId = randomUUID();
			await scanStore.create({ id: scanId, repoUrl: "https://github.com/example/repo" });

			const attemptId = await scanAttemptStore.create({ scanId });
			await scanAttemptStore.update(attemptId, {
				status: AttemptStatus.Failed,
				error: "Unexpected error",
				details: "ETIMEDOUT: connection timed out",
				finishedAt: new Date(),
			});

			const retrieved = await scanAttemptStore.getByScanId(scanId);
			expect(retrieved).toHaveLength(1);
			expect(retrieved[0].status).toBe(AttemptStatus.Failed);
			expect(retrieved[0].error).toBe("Unexpected error");
			expect(retrieved[0].details).toBe("ETIMEDOUT: connection timed out");
			expect(retrieved[0].finishedAt).not.toBeNull();
		});

		it("tracks multiple failed attempts for retries", async () => {
			const scanId = randomUUID();
			await scanStore.create({ id: scanId, repoUrl: "https://github.com/example/repo" });

			const attempt1 = await scanAttemptStore.create({ scanId });
			await scanAttemptStore.update(attempt1, {
				status: AttemptStatus.Failed,
				error: "Unexpected error",
				details: "ETIMEDOUT: connection timed out",
				finishedAt: new Date(),
			});

			const attempt2 = await scanAttemptStore.create({ scanId });
			await scanAttemptStore.update(attempt2, {
				status: AttemptStatus.Failed,
				error: "Unexpected error",
				details: "ENOSPC: no space left on device",
				finishedAt: new Date(),
			});

			const retrieved = await scanAttemptStore.getByScanId(scanId);

			expect(retrieved).toHaveLength(2);
			expect(retrieved[0].details).toBe("ETIMEDOUT: connection timed out");
			expect(retrieved[1].details).toBe("ENOSPC: no space left on device");
		});

		it("returns empty array for scan with no attempts", async () => {
			const scanId = randomUUID();
			await scanStore.create({ id: scanId, repoUrl: "https://github.com/example/repo" });

			const retrieved = await scanAttemptStore.getByScanId(scanId);
			expect(retrieved).toEqual([]);
		});
	});
});
