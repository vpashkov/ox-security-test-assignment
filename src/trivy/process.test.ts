import { EventEmitter } from "node:events";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { checkTrivyErrors, DiskFullError, InvalidRepoError, runTrivy, TrivyExecutionError } from "./process";

const REPO_URL = "https://github.com/test/repo";

vi.mock("node:child_process", () => ({
	spawn: vi.fn(),
}));

vi.mock("node:fs/promises", () => ({
	mkdir: vi.fn().mockResolvedValue(undefined),
	rm: vi.fn().mockResolvedValue(undefined),
}));

import { spawn } from "node:child_process";
import { mkdir, rm } from "node:fs/promises";

function createMockProcess(exitCode: number, stderr = "") {
	const proc = new EventEmitter() as EventEmitter & { stderr: EventEmitter };
	proc.stderr = new EventEmitter();

	setTimeout(() => {
		if (stderr) proc.stderr.emit("data", Buffer.from(stderr));
		proc.emit("close", exitCode);
	}, 0);

	return proc;
}

describe("runTrivy", () => {
	const originalEnv = process.env;

	beforeEach(() => {
		vi.clearAllMocks();
		process.env = { ...originalEnv };
		delete process.env.TRIVY_CONTAINER;
	});

	afterEach(() => {
		process.env = originalEnv;
	});

	it("runs trivy directly when TRIVY_CONTAINER is not set", async () => {
		vi.mocked(spawn).mockReturnValue(createMockProcess(0) as ReturnType<typeof spawn>);

		const result = await runTrivy("scan-123", REPO_URL, ["CRITICAL"]);

		expect(spawn).toHaveBeenCalledWith(
			"trivy",
			[
				"repo",
				"--format",
				"json",
				"--output",
				"/tmp/trivy/scan-scan-123/results.json",
				"--severity",
				"CRITICAL",
				"--quiet",
				REPO_URL,
			],
			expect.objectContaining({ env: expect.any(Object) }),
		);
		expect(mkdir).toHaveBeenCalledWith("/tmp/trivy/scan-scan-123", { recursive: true });
		expect(result.reportPath).toBe("/tmp/trivy/scan-scan-123/results.json");
	});

	it("runs trivy via docker exec when TRIVY_CONTAINER is set", async () => {
		process.env.TRIVY_CONTAINER = "trivy-scanner";
		vi.mocked(spawn)
			.mockReturnValueOnce(createMockProcess(0) as ReturnType<typeof spawn>) // mkdir
			.mockReturnValueOnce(createMockProcess(0) as ReturnType<typeof spawn>); // trivy

		const result = await runTrivy("scan-456", REPO_URL, ["CRITICAL", "HIGH"]);

		expect(spawn).toHaveBeenNthCalledWith(1, "docker", [
			"exec",
			"trivy-scanner",
			"mkdir",
			"-p",
			"/tmp/trivy/scan-scan-456",
		]);
		expect(spawn).toHaveBeenNthCalledWith(2, "docker", [
			"exec",
			"trivy-scanner",
			"trivy",
			"repo",
			"--format",
			"json",
			"--output",
			"/tmp/trivy/scan-scan-456/results.json",
			"--severity",
			"CRITICAL,HIGH",
			"--quiet",
			REPO_URL,
		]);
		expect(result.reportPath).toBe("/tmp/trivy/scan-scan-456/results.json");
	});

	it("throws TrivyExecutionError on non-zero exit code", async () => {
		vi.mocked(spawn).mockReturnValue(createMockProcess(1, "some error") as ReturnType<typeof spawn>);

		await expect(runTrivy("scan-789", REPO_URL, ["CRITICAL"])).rejects.toThrow(TrivyExecutionError);
	});

	it("throws InvalidRepoError when repo not found", async () => {
		vi.mocked(spawn).mockReturnValue(createMockProcess(1, "repository not found") as ReturnType<typeof spawn>);

		await expect(runTrivy("scan-abc", REPO_URL, ["CRITICAL"])).rejects.toThrow(InvalidRepoError);
	});

	it("cleanup removes scan directory", async () => {
		vi.mocked(spawn).mockReturnValue(createMockProcess(0) as ReturnType<typeof spawn>);

		const result = await runTrivy("scan-cleanup", REPO_URL, ["CRITICAL"]);
		await result[Symbol.asyncDispose]();

		expect(rm).toHaveBeenCalledWith("/tmp/trivy/scan-scan-cleanup", { recursive: true, force: true });
	});
});

describe("checkTrivyErrors", () => {
	it("does not throw on successful execution", () => {
		expect(() => checkTrivyErrors(REPO_URL, 0, "")).not.toThrow();
	});

	it("does not throw when exitCode is null (process killed)", () => {
		expect(() => checkTrivyErrors(REPO_URL, null, "")).not.toThrow();
	});

	it("throws DiskFullError when stderr contains 'no space left'", () => {
		expect(() => checkTrivyErrors(REPO_URL, 1, "fatal: no space left on device")).toThrow(DiskFullError);
	});

	it("throws DiskFullError when stderr contains 'ENOSPC'", () => {
		expect(() => checkTrivyErrors(REPO_URL, 1, "write error: ENOSPC")).toThrow(DiskFullError);
	});

	it("throws InvalidRepoError when stderr contains 'repository not found'", () => {
		expect(() => checkTrivyErrors(REPO_URL, 1, "repository not found")).toThrow(InvalidRepoError);
	});

	it("throws InvalidRepoError when stderr contains 'Repository not found'", () => {
		expect(() => checkTrivyErrors(REPO_URL, 1, "Repository not found")).toThrow(InvalidRepoError);
	});

	it("throws InvalidRepoError when stderr contains 'authentication required'", () => {
		expect(() => checkTrivyErrors(REPO_URL, 1, "authentication required")).toThrow(InvalidRepoError);
	});

	it("throws InvalidRepoError when stderr contains 'could not read Username'", () => {
		expect(() => checkTrivyErrors(REPO_URL, 1, "could not read Username")).toThrow(InvalidRepoError);
	});

	it("throws TrivyExecutionError for non-zero exit code with unknown error", () => {
		expect(() => checkTrivyErrors(REPO_URL, 1, "some other error")).toThrow(TrivyExecutionError);
	});

	it("throws TrivyExecutionError with correct properties", () => {
		try {
			checkTrivyErrors(REPO_URL, 42, "detailed error");
			expect.fail("Should have thrown");
		} catch (error) {
			expect(error).toBeInstanceOf(TrivyExecutionError);
			const execError = error as TrivyExecutionError;
			expect(execError.exitCode).toBe(42);
			expect(execError.stderr).toBe("detailed error");
			expect(execError.repoUrl).toBe(REPO_URL);
			expect(execError.userMessage).toBe("Scanner execution failed");
		}
	});

	it("prioritizes DiskFullError over TrivyExecutionError", () => {
		// Disk full should be detected even with non-zero exit code
		expect(() => checkTrivyErrors(REPO_URL, 1, "error: no space left")).toThrow(DiskFullError);
	});

	it("prioritizes InvalidRepoError over TrivyExecutionError", () => {
		// Invalid repo should be detected even with non-zero exit code
		expect(() => checkTrivyErrors(REPO_URL, 128, "repository not found")).toThrow(InvalidRepoError);
	});
});

describe("error classes", () => {
	it("DiskFullError has correct properties", () => {
		const error = new DiskFullError(REPO_URL);

		expect(error.name).toBe("DiskFullError");
		expect(error.code).toBe("DISK_FULL");
		expect(error.repoUrl).toBe(REPO_URL);
		expect(error.userMessage).toBe("Insufficient disk space");
	});

	it("InvalidRepoError has correct properties", () => {
		const error = new InvalidRepoError(REPO_URL, "not found");

		expect(error.name).toBe("InvalidRepoError");
		expect(error.code).toBe("INVALID_REPO");
		expect(error.repoUrl).toBe(REPO_URL);
		expect(error.stderr).toBe("not found");
		expect(error.userMessage).toBe("Invalid or inaccessible repository");
	});

	it("TrivyExecutionError includes exit code in message", () => {
		const error = new TrivyExecutionError(REPO_URL, 127, "command not found");

		expect(error.message).toContain("127");
		expect(error.message).toContain("command not found");
	});

	it("TrivyExecutionError truncates long stderr to 1000 chars", () => {
		const longStderr = "x".repeat(2000);
		const error = new TrivyExecutionError(REPO_URL, 1, longStderr);

		expect(error.message).toContain("x".repeat(1000));
		expect(error.message).not.toContain("x".repeat(1001));
	});

	it("TrivyExecutionError handles empty stderr", () => {
		const error = new TrivyExecutionError(REPO_URL, 1);

		expect(error.message).toBe("Trivy exited with code 1");
		expect(error.stderr).toBeUndefined();
	});
});
