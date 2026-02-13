import type { Request, Response } from "express";
import type { Database } from "@/db";

export interface HealthHandlerDeps {
	db: Database;
}

export const createHealthHandlers = ({ db }: HealthHandlerDeps) => ({
	live: (_req: Request, res: Response): void => {
		res.json({ status: "ok" });
	},

	ready: async (_req: Request, res: Response): Promise<void> => {
		try {
			await db.execute("SELECT 1");
			res.json({ status: "ok" });
		} catch {
			res.status(503).json({ status: "unavailable" });
		}
	},
});
