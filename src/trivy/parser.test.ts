import { mkdir, rm, writeFile } from "node:fs/promises";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { parseReport, TrivyParseError } from "./parser";

const TEST_DIR = "/tmp/trivy-parser-test";

beforeAll(async () => {
	await mkdir(TEST_DIR, { recursive: true });
});

afterAll(async () => {
	await rm(TEST_DIR, { recursive: true, force: true });
});

async function collectFindings(reportPath: string, repoUrl = "https://github.com/test/repo") {
	const findings = [];
	for await (const finding of parseReport(reportPath, repoUrl)) {
		findings.push(finding);
	}
	return findings;
}

describe("parseReport", () => {
	it("yields findings from valid Trivy JSON output", async () => {
		const report = {
			Results: [
				{
					Target: "package.json",
					Class: "lang-pkgs",
					Type: "npm",
					Vulnerabilities: [
						{
							VulnerabilityID: "CVE-2021-1234",
							PkgName: "lodash",
							InstalledVersion: "4.17.20",
							FixedVersion: "4.17.21",
							Severity: "CRITICAL",
							Title: "Prototype Pollution",
							Description: "A vulnerability in lodash",
						},
					],
				},
			],
		};
		const reportPath = `${TEST_DIR}/valid.json`;
		await writeFile(reportPath, JSON.stringify(report));

		const findings = await collectFindings(reportPath);

		expect(findings).toHaveLength(1);
		expect(findings[0]).toEqual({
			target: "package.json",
			vulnerability: {
				VulnerabilityID: "CVE-2021-1234",
				PkgName: "lodash",
				InstalledVersion: "4.17.20",
				FixedVersion: "4.17.21",
				Severity: "CRITICAL",
				Title: "Prototype Pollution",
				Description: "A vulnerability in lodash",
			},
		});
	});

	it("yields multiple findings from multiple targets", async () => {
		const report = {
			Results: [
				{
					Target: "package.json",
					Class: "lang-pkgs",
					Vulnerabilities: [
						{
							VulnerabilityID: "CVE-2021-1111",
							PkgName: "pkg1",
							InstalledVersion: "1.0.0",
							Severity: "HIGH",
						},
					],
				},
				{
					Target: "go.mod",
					Class: "lang-pkgs",
					Vulnerabilities: [
						{
							VulnerabilityID: "CVE-2021-2222",
							PkgName: "pkg2",
							InstalledVersion: "2.0.0",
							Severity: "MEDIUM",
						},
						{
							VulnerabilityID: "CVE-2021-3333",
							PkgName: "pkg3",
							InstalledVersion: "3.0.0",
							Severity: "LOW",
						},
					],
				},
			],
		};
		const reportPath = `${TEST_DIR}/multiple.json`;
		await writeFile(reportPath, JSON.stringify(report));

		const findings = await collectFindings(reportPath);

		expect(findings).toHaveLength(3);
		expect(findings[0].target).toBe("package.json");
		expect(findings[1].target).toBe("go.mod");
		expect(findings[2].target).toBe("go.mod");
	});

	it("yields no findings when Results have no vulnerabilities", async () => {
		const report = {
			Results: [
				{
					Target: "package.json",
					Class: "lang-pkgs",
					// Vulnerabilities omitted (undefined)
				},
			],
		};
		const reportPath = `${TEST_DIR}/no-vulns.json`;
		await writeFile(reportPath, JSON.stringify(report));

		const findings = await collectFindings(reportPath);

		expect(findings).toHaveLength(0);
	});

	it("yields no findings when Results array is empty", async () => {
		const report = { Results: [] };
		const reportPath = `${TEST_DIR}/empty-results.json`;
		await writeFile(reportPath, JSON.stringify(report));

		const findings = await collectFindings(reportPath);

		expect(findings).toHaveLength(0);
	});

	it("throws TrivyParseError on invalid result format", async () => {
		const report = {
			Results: [
				{
					InvalidField: "missing required fields",
				},
			],
		};
		const reportPath = `${TEST_DIR}/invalid.json`;
		await writeFile(reportPath, JSON.stringify(report));

		await expect(collectFindings(reportPath)).rejects.toThrow(TrivyParseError);
	});

	it("throws TrivyParseError with correct properties", async () => {
		const report = {
			Results: [{ BadData: true }],
		};
		const reportPath = `${TEST_DIR}/invalid-props.json`;
		const repoUrl = "https://github.com/test/repo";
		await writeFile(reportPath, JSON.stringify(report));

		try {
			await collectFindings(reportPath, repoUrl);
			expect.fail("Should have thrown");
		} catch (error) {
			expect(error).toBeInstanceOf(TrivyParseError);
			const parseError = error as TrivyParseError;
			expect(parseError.reportPath).toBe(reportPath);
			expect(parseError.repoUrl).toBe(repoUrl);
			expect(parseError.userMessage).toBe("Unexpected scanner output");
			expect(parseError.cause).toBeDefined();
		}
	});

	it("handles optional fields correctly", async () => {
		const report = {
			Results: [
				{
					Target: "Dockerfile",
					Class: "config",
					// Type is optional
					Vulnerabilities: [
						{
							VulnerabilityID: "CVE-2021-9999",
							PkgName: "base-image",
							InstalledVersion: "1.0",
							Severity: "UNKNOWN",
							// Title and Description are optional
							// FixedVersion is optional
						},
					],
				},
			],
		};
		const reportPath = `${TEST_DIR}/optional-fields.json`;
		await writeFile(reportPath, JSON.stringify(report));

		const findings = await collectFindings(reportPath);

		expect(findings).toHaveLength(1);
		expect(findings[0].vulnerability.FixedVersion).toBeUndefined();
		expect(findings[0].vulnerability.Title).toBeUndefined();
	});
});
