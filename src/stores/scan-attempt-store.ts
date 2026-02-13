import { eq } from "drizzle-orm";
import type { Database } from "@/db";
import { AttemptStatus, type ScanAttempt, scanAttempts } from "@/db/schema";

export { AttemptStatus } from "@/db/schema";

export interface CreateAttemptInput {
	scanId: string;
}

export interface UpdateAttemptInput {
	status?: AttemptStatus;
	error?: string;
	details?: string;
	finishedAt?: Date;
}

export interface ScanAttemptStore {
	create(input: CreateAttemptInput): Promise<string>;
	update(id: string, updates: UpdateAttemptInput): Promise<void>;
	getByScanId(scanId: string): Promise<ScanAttempt[]>;
}

export function createScanAttemptStore(db: Database): ScanAttemptStore {
	return {
		async create({ scanId }: CreateAttemptInput): Promise<string> {
			const [result] = await db
				.insert(scanAttempts)
				.values({ scanId, status: AttemptStatus.Scanning })
				.returning({ id: scanAttempts.id });
			return result.id;
		},

		async update(id: string, updates: UpdateAttemptInput): Promise<void> {
			await db.update(scanAttempts).set(updates).where(eq(scanAttempts.id, id));
		},

		async getByScanId(scanId: string): Promise<ScanAttempt[]> {
			return db.select().from(scanAttempts).where(eq(scanAttempts.scanId, scanId)).orderBy(scanAttempts.createdAt);
		},
	};
}
