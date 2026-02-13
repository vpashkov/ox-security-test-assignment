import express from "express";
import { PgBoss } from "pg-boss";
import config from "@/config";
import { createDatabase } from "@/db";
import { createHealthHandlers } from "@/handlers/health-handlers";
import { createScanHandlers } from "@/handlers/scan-handlers";
import { createLogger } from "@/logger";
import { createScanService } from "@/services/scan-service";
import { createScanAttemptStore } from "@/stores/scan-attempt-store";
import { createScanStore } from "@/stores/scan-store";
import { createVulnerabilityStore } from "@/stores/vulnerability-store";
import { createScanWorker } from "@/workers/scan-worker";

const logger = createLogger();

const start = async () => {
	const db = createDatabase(config.POSTGRES_URL);
	const scanStore = createScanStore(db);
	const scanAttemptStore = createScanAttemptStore(db);
	const vulnerabilityStore = createVulnerabilityStore(db);

	const pgBoss = new PgBoss({ connectionString: config.POSTGRES_URL });

	pgBoss.on("error", (error: Error) => {
		logger.error({ err: error }, "pg-boss error");
	});

	await pgBoss.start();
	logger.info("pg-boss started");

	const scanService = createScanService({
		pgBoss,
		queueName: config.SCAN_QUEUE_NAME,
		scanStore,
		scanAttemptStore,
		vulnerabilityStore,
		logger,
	});

	const scanHandlers = createScanHandlers({
		scanService,
		logger,
	});

	const scanWorker = createScanWorker({
		pgBoss,
		logger,
		queueName: config.SCAN_QUEUE_NAME,
		deadLetterQueueName: config.SCAN_DEAD_LETTER_QUEUE_NAME,
		concurrency: config.SCAN_CONCURRENCY,
		retryLimit: config.SCAN_JOB_ATTEMPTS,
		retryBackoff: true,
		scanService,
	});

	await scanWorker.start();

	const app = express();
	app.use(express.json({ limit: "4kb" }));

	app.post("/api/scan", scanHandlers.create);
	app.get("/api/scan/:scanId", scanHandlers.getStatus);
	const healthHandlers = createHealthHandlers({ db });
	app.get("/health/live", healthHandlers.live);
	app.get("/health/ready", healthHandlers.ready);

	const server = app.listen(config.PORT, () => {
		logger.info({ port: config.PORT }, "Server started");
	});

	const shutdown = async (signal: string) => {
		logger.info({ signal }, "Shutting down gracefully");

		try {
			await new Promise<void>((resolve, reject) => {
				server.close((err) => (err ? reject(err) : resolve()));
			});
			logger.info("HTTP server closed");
		} catch (error) {
			logger.error({ err: error }, "Error closing HTTP server");
		}

		try {
			await pgBoss.stop({ graceful: true });
			logger.info("pg-boss stopped");
		} catch (error) {
			logger.error({ err: error }, "Error stopping pg-boss");
		}

		process.exit(0);
	};

	process.on("SIGTERM", () => shutdown("SIGTERM"));
	process.on("SIGINT", () => shutdown("SIGINT"));
};

start().catch((error) => {
	logger.error({ err: error }, "Failed to start server");
	process.exit(1);
});
