import type { Request, Response } from "express";
import { beforeEach, describe, expect, it } from "vitest";
import { mock, mockReset } from "vitest-mock-extended";
import type { Logger } from "@/logger";
import type { ScanService } from "@/services/scan-service";
import { ScanStatus } from "@/stores/scan-store";
import { createScanHandlers } from "./scan-handlers";

const scanService = mock<ScanService>();
const logger = mock<Logger>();

beforeEach(() => {
	mockReset(scanService);
	mockReset(logger);
});

const createHandlers = () => createScanHandlers({ scanService, logger });

function mockRequest(body: unknown = {}, params: unknown = {}): Request {
	return { body, params } as Request;
}

function mockResponse(): Response {
	const res = mock<Response>();
	res.status.mockReturnThis();
	res.json.mockReturnThis();
	return res;
}

describe("scan-handlers", () => {
	describe("create", () => {
		it("returns 400 when repoUrl is missing", async () => {
			const handlers = createHandlers();
			const req = mockRequest({});
			const res = mockResponse();

			await handlers.create(req, res);

			expect(res.status).toHaveBeenCalledWith(400);
			expect(res.json).toHaveBeenCalledWith({ error: "repoUrl is required" });
			expect(scanService.schedule).not.toHaveBeenCalled();
		});

		it("returns 400 when repoUrl is empty string", async () => {
			const handlers = createHandlers();
			const req = mockRequest({ repoUrl: "" });
			const res = mockResponse();

			await handlers.create(req, res);

			expect(res.status).toHaveBeenCalledWith(400);
			expect(res.json).toHaveBeenCalledWith({ error: "repoUrl is required" });
		});

		it("returns 400 when repoUrl is not a valid URL", async () => {
			const handlers = createHandlers();
			const req = mockRequest({ repoUrl: "not-a-url" });
			const res = mockResponse();

			await handlers.create(req, res);

			expect(res.status).toHaveBeenCalledWith(400);
			expect(res.json).toHaveBeenCalledWith({ error: "Invalid repoUrl" });
			expect(scanService.schedule).not.toHaveBeenCalled();
		});

		it("returns 400 for git SSH URL format (not supported)", async () => {
			const handlers = createHandlers();
			const req = mockRequest({ repoUrl: "git@github.com:user/repo.git" });
			const res = mockResponse();

			await handlers.create(req, res);

			expect(res.status).toHaveBeenCalledWith(400);
			expect(res.json).toHaveBeenCalledWith({ error: "Invalid repoUrl" });
		});

		it("returns 202 with scan result for valid HTTPS URL", async () => {
			scanService.schedule.mockResolvedValue({
				scanId: "scan-123",
				status: ScanStatus.Queued,
			});
			const handlers = createHandlers();
			const req = mockRequest({ repoUrl: "https://github.com/user/repo" });
			const res = mockResponse();

			await handlers.create(req, res);

			expect(res.status).toHaveBeenCalledWith(202);
			expect(res.json).toHaveBeenCalledWith({
				scanId: "scan-123",
				status: ScanStatus.Queued,
			});
			expect(scanService.schedule).toHaveBeenCalledWith("https://github.com/user/repo");
		});

		it("returns 202 for git:// protocol URL", async () => {
			scanService.schedule.mockResolvedValue({
				scanId: "scan-456",
				status: ScanStatus.Queued,
			});
			const handlers = createHandlers();
			const req = mockRequest({ repoUrl: "git://github.com/user/repo.git" });
			const res = mockResponse();

			await handlers.create(req, res);

			expect(res.status).toHaveBeenCalledWith(202);
			expect(scanService.schedule).toHaveBeenCalledWith("git://github.com/user/repo.git");
		});

		it("logs and rethrows when scanService.schedule throws", async () => {
			const error = new Error("Queue unavailable");
			scanService.schedule.mockRejectedValue(error);
			const handlers = createHandlers();
			const req = mockRequest({ repoUrl: "https://github.com/user/repo" });
			const res = mockResponse();

			await expect(handlers.create(req, res)).rejects.toThrow("Queue unavailable");

			expect(logger.error).toHaveBeenCalledWith(
				{ err: error, repoUrl: "https://github.com/user/repo" },
				"Failed to schedule scan",
			);
		});
	});

	describe("getStatus", () => {
		it("returns 404 when scan not found", async () => {
			scanService.getStatus.mockResolvedValue(null);
			const handlers = createHandlers();
			const req = mockRequest({}, { scanId: "non-existent" });
			const res = mockResponse();

			await handlers.getStatus(req as Request<{ scanId: string }>, res);

			expect(res.status).toHaveBeenCalledWith(404);
			expect(res.json).toHaveBeenCalledWith({ error: "Scan not found" });
		});

		it("returns scan status when found", async () => {
			const scanResult = {
				scanId: "scan-123",
				status: ScanStatus.Queued,
			};
			scanService.getStatus.mockResolvedValue(scanResult);
			const handlers = createHandlers();
			const req = mockRequest({}, { scanId: "scan-123" });
			const res = mockResponse();

			await handlers.getStatus(req as Request<{ scanId: string }>, res);

			expect(res.json).toHaveBeenCalledWith(scanResult);
			expect(res.status).not.toHaveBeenCalled();
		});

		it("returns vulnerabilities when scan is finished", async () => {
			const scanResult = {
				scanId: "scan-123",
				status: ScanStatus.Finished,
				vulnerabilities: [
					{
						cveId: "CVE-2021-1234",
						target: "package.json",
						package: "lodash",
						version: "4.17.20",
						fixedVersion: "4.17.21",
						severity: "CRITICAL" as const,
						title: "Prototype Pollution",
						description: "A vulnerability",
					},
				],
			};
			scanService.getStatus.mockResolvedValue(scanResult);
			const handlers = createHandlers();
			const req = mockRequest({}, { scanId: "scan-123" });
			const res = mockResponse();

			await handlers.getStatus(req as Request<{ scanId: string }>, res);

			expect(res.json).toHaveBeenCalledWith(scanResult);
		});

		it("returns error when scan failed", async () => {
			const scanResult = {
				scanId: "scan-123",
				status: ScanStatus.Failed,
				error: "Repository not accessible",
			};
			scanService.getStatus.mockResolvedValue(scanResult);
			const handlers = createHandlers();
			const req = mockRequest({}, { scanId: "scan-123" });
			const res = mockResponse();

			await handlers.getStatus(req as Request<{ scanId: string }>, res);

			expect(res.json).toHaveBeenCalledWith(scanResult);
		});
	});
});
