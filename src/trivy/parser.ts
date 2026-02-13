import { createReadStream } from "node:fs";
import { chain } from "stream-chain";
import { parser } from "stream-json";
import { pick } from "stream-json/filters/Pick";
import { streamArray } from "stream-json/streamers/StreamArray";
import { z } from "zod";
import { TrivyError } from "./process";

const TrivyVulnerabilitySchema = z.object({
	VulnerabilityID: z.string(),
	PkgName: z.string(),
	InstalledVersion: z.string(),
	FixedVersion: z.string().optional(),
	Severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]),
	Title: z.string().optional(),
	Description: z.string().optional(),
});

const TrivyResultSchema = z.object({
	Target: z.string(),
	Class: z.string(),
	Type: z.string().optional(),
	Vulnerabilities: z.array(TrivyVulnerabilitySchema).optional(),
});

const PipelineItemSchema = z.object({
	value: TrivyResultSchema,
});

export type TrivyVulnerability = z.infer<typeof TrivyVulnerabilitySchema>;
export type TrivyResult = z.infer<typeof TrivyResultSchema>;

export interface TrivyFinding {
	target: string;
	vulnerability: TrivyVulnerability;
}

export class TrivyParseError extends TrivyError {
	readonly userMessage = "Unexpected scanner output";

	constructor(
		repoUrl: string,
		public readonly reportPath: string,
		public readonly cause: z.ZodError,
		public readonly input: unknown,
	) {
		super(`Unexpected Trivy output format in ${reportPath}`, "TRIVY_PARSE_ERROR", repoUrl);
		this.name = "TrivyParseError";
	}
}

/** Parses Trivy JSON report file and yields findings. */
export async function* parseReport(reportPath: string, repoUrl: string): AsyncGenerator<TrivyFinding> {
	const stream = createReadStream(reportPath);

	try {
		const pipeline = chain([stream, parser(), pick({ filter: "Results" }), streamArray()]);

		for await (const item of pipeline) {
			const result = PipelineItemSchema.safeParse(item);
			if (!result.success) {
				throw new TrivyParseError(repoUrl, reportPath, result.error, item);
			}

			const target = result.data.value.Target;
			for (const vulnerability of result.data.value.Vulnerabilities ?? []) {
				yield { target, vulnerability };
			}
		}
	} finally {
		stream.destroy();
	}
}
