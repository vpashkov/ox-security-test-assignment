import { eq } from "drizzle-orm";
import { type Database, ScanStatus, scans } from "@/db";

export { ScanStatus } from "@/db";

export interface Scan {
	id: string;
	repoUrl: string;
	status: ScanStatus;
	createdAt: Date;
	finishedAt: Date | null;
	error: string | null;
}

export interface CreateScanInput {
	id: string;
	repoUrl: string;
}

export interface ScanStore {
	create(input: CreateScanInput): Promise<void>;
	get(id: string): Promise<Scan | null>;
	update(id: string, updates: Partial<Omit<Scan, "id">>): Promise<void>;
}

export function createScanStore(db: Database): ScanStore {
	return {
		async create({ id, repoUrl }: CreateScanInput): Promise<void> {
			await db.insert(scans).values({
				id,
				repoUrl,
				status: ScanStatus.Queued,
				createdAt: new Date(),
				finishedAt: null,
				error: null,
			});
		},

		async get(id: string): Promise<Scan | null> {
			const result = await db.query.scans.findFirst({
				where: eq(scans.id, id),
			});

			if (!result) return null;

			return {
				id: result.id,
				repoUrl: result.repoUrl,
				status: result.status,
				error: result.error,
				createdAt: result.createdAt,
				finishedAt: result.finishedAt,
			};
		},

		async update(id: string, updates: Partial<Omit<Scan, "id">>): Promise<void> {
			await db.update(scans).set(updates).where(eq(scans.id, id));
		},
	};
}
