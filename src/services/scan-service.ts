import { randomUUID } from "node:crypto";
import type { PgBoss } from "pg-boss";
import { Severity } from "@/db";
import { AppError } from "@/errors";
import type { Logger } from "@/logger";
import { AttemptStatus, type ScanAttemptStore } from "@/stores/scan-attempt-store";
import { ScanStatus, type ScanStore } from "@/stores/scan-store";
import type { Vulnerability, VulnerabilityStore } from "@/stores/vulnerability-store";
import { parseReport, type TrivyFinding, TrivyParseError } from "@/trivy/parser";
import { InvalidRepoError, runTrivy } from "@/trivy/process";

export { ScanStatus } from "@/stores/scan-store";

export interface ScanServiceDeps {
	pgBoss: PgBoss;
	queueName: string;
	scanStore: ScanStore;
	scanAttemptStore: ScanAttemptStore;
	vulnerabilityStore: VulnerabilityStore;
	logger: Logger;
}

export class ScanServiceError extends Error {
	constructor(message: string, options?: ErrorOptions) {
		super(message, options);
		this.name = "ScanServiceError";
	}
}

export interface CreateScanResult {
	scanId: string;
	status: ScanStatus;
}

export interface Attempt {
	error: string;
	at: Date;
}

export interface GetStatusResult {
	scanId: string;
	status: ScanStatus;
	vulnerabilities?: Vulnerability[];
	error?: string;
	attempts?: Attempt[];
}

export const createScanService = ({
	pgBoss,
	queueName,
	scanStore,
	scanAttemptStore,
	vulnerabilityStore,
	logger,
}: ScanServiceDeps) => ({
	schedule: async (repoUrl: string): Promise<CreateScanResult> => {
		const scanId = randomUUID();

		// Enqueue job before saving to DB: if enqueue fails, we throw an error
		// with no orphaned DB record. If DB save fails after, we cancel the job.
		// Note: pg-boss supports transactions via the `db` option, but integrating
		// it with drizzle would require an adapter.
		try {
			await pgBoss.send(queueName, { scanId, repoUrl }, { id: scanId });
		} catch (cause) {
			throw new ScanServiceError("Queue unavailable", { cause });
		}

		try {
			await scanStore.create({ id: scanId, repoUrl });
		} catch (cause) {
			await pgBoss.cancel(queueName, scanId);
			throw new ScanServiceError("Failed to create scan", { cause });
		}

		return { scanId, status: ScanStatus.Queued };
	},

	getStatus: async (scanId: string): Promise<GetStatusResult | null> => {
		const scan = await scanStore.get(scanId);

		if (!scan) {
			return null;
		}

		const result: GetStatusResult = {
			scanId: scan.id,
			status: scan.status,
		};

		const attempts = await scanAttemptStore.getByScanId(scanId);

		if (scan.status === ScanStatus.Finished) {
			const finishedAttempt = attempts.find((a) => a.status === AttemptStatus.Finished);
			if (finishedAttempt) {
				result.vulnerabilities = await vulnerabilityStore.getByAttemptId(finishedAttempt.id);
			}
		}

		if (scan.status === ScanStatus.Failed) {
			if (scan.error) {
				result.error = scan.error;
			}

			const failedAttempts = attempts.filter((a): a is typeof a & { error: string } => a.error !== null);
			if (failedAttempts.length > 0) {
				result.attempts = failedAttempts.map((a) => ({ error: a.error, at: a.createdAt }));
			}
		}

		return result;
	},

	execute: async (scanId: string, repoUrl: string): Promise<void> => {
		const log = logger.child({ scanId });
		log.info({ repoUrl }, "Scan started");

		await scanStore.update(scanId, { status: ScanStatus.Scanning });
		const attemptId = await scanAttemptStore.create({ scanId });

		try {
			await using trivyOutput = await runTrivy(scanId, repoUrl, [Severity.Critical]);

			let count = 0;
			for await (const finding of parseReport(trivyOutput.reportPath, repoUrl)) {
				const vulnerability = mapTrivyFinding(finding);
				await vulnerabilityStore.create({ attemptId, ...vulnerability });
				count++;
			}

			const finishedAt = new Date();
			await scanAttemptStore.update(attemptId, { status: AttemptStatus.Finished, finishedAt });
			await scanStore.update(scanId, { status: ScanStatus.Finished, finishedAt });

			log.info({ count }, "Scan completed");
		} catch (error) {
			const userMessage = getUserMessage(error);
			const details = error instanceof Error ? error.message : String(error);
			const finishedAt = new Date();

			await scanAttemptStore.update(attemptId, {
				status: AttemptStatus.Failed,
				error: userMessage,
				details,
				finishedAt,
			});

			if (isPermanentError(error)) {
				await scanStore.update(scanId, { status: ScanStatus.Failed, error: userMessage, finishedAt });
				log.error({ err: error }, "Permanent error - not retrying");
				return;
			}

			log.error({ err: error }, "Scan failed - will retry");
			throw error;
		}
	},

	fail: async (scanId: string, error: string): Promise<void> => {
		logger.child({ scanId }).error({ err: error }, "Scan failed");

		await scanStore.update(scanId, {
			status: ScanStatus.Failed,
			error,
			finishedAt: new Date(),
		});
	},
});

function isPermanentError(error: unknown): boolean {
	return error instanceof InvalidRepoError || error instanceof TrivyParseError;
}

function getUserMessage(error: unknown): string {
	if (error instanceof AppError) {
		return error.userMessage;
	}
	return "Unexpected error";
}

function mapTrivyFinding(finding: TrivyFinding): Vulnerability {
	return {
		cveId: finding.vulnerability.VulnerabilityID,
		target: finding.target,
		package: finding.vulnerability.PkgName,
		version: finding.vulnerability.InstalledVersion,
		fixedVersion: finding.vulnerability.FixedVersion ?? null,
		severity: finding.vulnerability.Severity,
		title: finding.vulnerability.Title ?? "",
		description: finding.vulnerability.Description ?? "",
	};
}

export type ScanService = ReturnType<typeof createScanService>;
