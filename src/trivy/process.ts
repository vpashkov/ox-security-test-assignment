import { spawn } from "node:child_process";
import { mkdir, rm } from "node:fs/promises";
import type { Severity } from "@/db/schema";
import { AppError } from "@/errors";

function execCommand(command: string, args: string[]): Promise<void> {
	return new Promise((resolve, reject) => {
		const child = spawn(command, args);
		child.on("close", (code) => (code === 0 ? resolve() : reject(new Error(`${command} exited with ${code}`))));
		child.on("error", reject);
	});
}

export abstract class TrivyError extends AppError {
	constructor(
		message: string,
		public readonly code: string,
		public readonly repoUrl: string,
	) {
		super(message);
		this.name = "TrivyError";
	}
}

export class TrivyExecutionError extends TrivyError {
	readonly userMessage = "Scanner execution failed";

	constructor(
		repoUrl: string,
		public readonly exitCode: number | null,
		public readonly stderr?: string,
	) {
		const stderrSummary = stderr ? `: ${stderr.slice(0, 1000)}` : "";
		super(`Trivy exited with code ${exitCode}${stderrSummary}`, "TRIVY_EXECUTION_ERROR", repoUrl);
		this.name = "TrivyExecutionError";
	}
}

export class DiskFullError extends TrivyError {
	readonly userMessage = "Insufficient disk space";

	constructor(repoUrl: string) {
		super("Insufficient disk space", "DISK_FULL", repoUrl);
		this.name = "DiskFullError";
	}
}

export class InvalidRepoError extends TrivyError {
	readonly userMessage = "Invalid or inaccessible repository";

	constructor(
		repoUrl: string,
		public readonly stderr?: string,
	) {
		super("Invalid or inaccessible repository", "INVALID_REPO", repoUrl);
		this.name = "InvalidRepoError";
	}
}

export interface TrivyRunResult extends AsyncDisposable {
	reportPath: string;
}

/**
 * Runs Trivy to scan a repository and saves results to a file.
 *
 * Each scan uses an isolated temp directory. Trivy writes results to a JSON file
 * which can then be streamed for parsing.
 *
 * Set TRIVY_CONTAINER env var to run Trivy via docker exec in that container.
 */
export async function runTrivy(scanId: string, repoUrl: string, severities: Severity[]): Promise<TrivyRunResult> {
	const container = process.env.TRIVY_CONTAINER;
	const scanDir = `/tmp/trivy/scan-${scanId}`;
	const reportPath = `${scanDir}/results.json`;

	if (container) {
		await execCommand("docker", ["exec", container, "mkdir", "-p", scanDir]);
	} else {
		await mkdir(scanDir, { recursive: true });
	}

	const trivyArgs = [
		"repo",
		"--format",
		"json",
		"--output",
		reportPath,
		"--severity",
		severities.join(","),
		"--quiet",
		repoUrl,
	];

	const child = container
		? spawn("docker", ["exec", container, "trivy", ...trivyArgs])
		: spawn("trivy", trivyArgs, { env: { ...process.env, TMPDIR: scanDir } });

	let stderrData = "";

	child.stderr.on("data", (chunk: Buffer) => {
		stderrData += chunk.toString();
	});

	const exitCode = await new Promise<number | null>((resolve, reject) => {
		child.on("close", resolve);
		child.on("error", reject);
	});

	checkTrivyErrors(repoUrl, exitCode, stderrData);

	return {
		reportPath,
		[Symbol.asyncDispose]: () => rm(scanDir, { recursive: true, force: true }),
	};
}

/** @internal Exported for testing */
export function checkTrivyErrors(repoUrl: string, exitCode: number | null, stderrData: string): void {
	if (stderrData.includes("no space left") || stderrData.includes("ENOSPC")) {
		throw new DiskFullError(repoUrl);
	}

	if (
		stderrData.includes("repository not found") ||
		stderrData.includes("authentication required") ||
		stderrData.includes("could not read Username") ||
		stderrData.includes("Repository not found")
	) {
		throw new InvalidRepoError(repoUrl, stderrData);
	}

	if (exitCode !== 0 && exitCode !== null) {
		throw new TrivyExecutionError(repoUrl, exitCode, stderrData);
	}
}
