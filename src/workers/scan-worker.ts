import type { Job, PgBoss } from "pg-boss";
import type { Logger } from "@/logger";
import type { ScanService } from "@/services/scan-service";

export interface ScanJobData {
	scanId: string;
	repoUrl: string;
}

export interface ScanWorkerDeps {
	pgBoss: PgBoss;
	logger: Logger;
	queueName: string;
	deadLetterQueueName: string;
	concurrency: number;
	retryLimit: number;
	retryBackoff: boolean;
	scanService: ScanService;
}

export const createScanWorker = ({
	pgBoss,
	logger,
	queueName,
	deadLetterQueueName,
	concurrency,
	retryLimit,
	retryBackoff,
	scanService,
}: ScanWorkerDeps) => ({
	start: async (): Promise<void> => {
		await pgBoss.createQueue(deadLetterQueueName);

		await pgBoss.createQueue(queueName, {
			deadLetter: deadLetterQueueName,
			retryLimit,
			retryBackoff,
		});

		await pgBoss.work<ScanJobData>(queueName, { localConcurrency: concurrency }, async ([job]: Job<ScanJobData>[]) => {
			const { scanId, repoUrl } = job.data;
			await scanService.execute(scanId, repoUrl);
		});

		await pgBoss.work<ScanJobData>(deadLetterQueueName, async ([job]: Job<ScanJobData>[]) => {
			const { scanId } = job.data;
			await scanService.fail(scanId, "Scan failed after multiple retries");
		});

		logger.info("Scan worker started");
	},
});
