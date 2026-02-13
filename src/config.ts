const config = {
	PORT: Number(process.env.PORT) || 3000,
	POSTGRES_URL: process.env.POSTGRES_URL || "postgresql://postgres:postgres@localhost:5432/trivy_scanner",
	SCAN_QUEUE_NAME: "scans",
	SCAN_DEAD_LETTER_QUEUE_NAME: "scans-failed",
	SCAN_JOB_ATTEMPTS: Number(process.env.SCAN_JOB_ATTEMPTS) || 3,
	SCAN_JOB_BACKOFF_SECONDS: Number(process.env.SCAN_JOB_BACKOFF_SECONDS) || 5,
	SCAN_JOB_TIMEOUT_MINUTES: Number(process.env.SCAN_JOB_TIMEOUT_MINUTES) || 10,
	SCAN_CONCURRENCY: Number(process.env.SCAN_CONCURRENCY) || 2,
};

export default config;
