import type { Request, Response } from "express";
import type { Logger } from "@/logger";
import type { ScanService } from "@/services/scan-service";

interface CreateScanRequest {
	repoUrl: string;
}

export interface ScanHandlerDeps {
	scanService: ScanService;
	logger: Logger;
}

export const createScanHandlers = ({ scanService, logger }: ScanHandlerDeps) => ({
	create: async (req: Request, res: Response): Promise<void> => {
		const { repoUrl } = req.body as CreateScanRequest;

		if (!repoUrl) {
			res.status(400).json({ error: "repoUrl is required" });
			return;
		}

		if (!URL.canParse(repoUrl)) {
			res.status(400).json({ error: "Invalid repoUrl" });
			return;
		}

		try {
			const result = await scanService.schedule(repoUrl);
			res.status(202).json(result);
		} catch (error) {
			logger.error({ err: error, repoUrl }, "Failed to schedule scan");
			throw error;
		}
	},

	getStatus: async (req: Request<{ scanId: string }>, res: Response): Promise<void> => {
		const { scanId } = req.params;

		const result = await scanService.getStatus(scanId);

		if (!result) {
			res.status(404).json({ error: "Scan not found" });
			return;
		}

		res.json(result);
	},
});
