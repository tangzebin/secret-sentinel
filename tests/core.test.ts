import { describe, expect, test } from "vitest";
import {
  calculateShannonEntropy,
  findingsToSarif,
  scanFiles,
  scanText,
} from "../src/index";
import { mkdtemp, rm, writeFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";

describe("scanText", () => {
  test("detects provider-specific secrets with source locations and redacted evidence", () => {
    const awsKey = "AKIAIOSFODNN7EXAMPLE";
    const githubToken = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";
    const text = [
      "plain configuration",
      `AWS_ACCESS_KEY_ID=${awsKey}`,
      `token=${githubToken}`,
    ].join("\n");

    const findings = scanText(text, {
      filePath: "config/app.env",
      entropyThreshold: 4.5,
    });

    expect(findings).toHaveLength(2);
    expect(findings.map((finding) => finding.ruleId)).toEqual([
      "aws-access-key-id",
      "github-token",
    ]);
    expect(findings[0]).toMatchObject({
      provider: "AWS",
      filePath: "config/app.env",
      line: 2,
      column: 19,
      secret: awsKey,
      redacted: "AKIA...MPLE",
    });
    expect(findings[1]).toMatchObject({
      provider: "GitHub",
      line: 3,
      column: 7,
      secret: githubToken,
    });
    expect(findings.every((finding) => finding.entropy > 0)).toBe(true);
  });

  test("flags high-entropy generic assignments while ignoring low-entropy values", () => {
    const text = [
      "SESSION_TOKEN=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "API_SECRET=8Zp4Qx9Lm2Vn7Tc5Rb0Yh6Wk3Na1Fd8Gj2Eu",
    ].join("\n");

    const findings = scanText(text, { filePath: ".env", entropyThreshold: 4.2 });

    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      ruleId: "high-entropy-secret",
      provider: "Generic",
      line: 2,
      column: 12,
      secret: "8Zp4Qx9Lm2Vn7Tc5Rb0Yh6Wk3Na1Fd8Gj2Eu",
    });
  });

  test("deduplicates overlapping provider and entropy matches", () => {
    const secret = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";
    const findings = scanText(`GITHUB_TOKEN=${secret}`, {
      entropyThreshold: 3.5,
    });

    expect(findings).toHaveLength(1);
    expect(findings[0].ruleId).toBe("github-token");
  });
});

describe("scanFiles", () => {
  test("recursively scans text files and respects ignore globs", async () => {
    const root = await mkdtemp(join(tmpdir(), "secret-sentinel-"));

    try {
      await mkdir(join(root, "src"), { recursive: true });
      await mkdir(join(root, "vendor"), { recursive: true });
      await writeFile(
        join(root, "src", "app.ts"),
        "const key = 'AKIAIOSFODNN7EXAMPLE';\n",
        "utf8",
      );
      await writeFile(
        join(root, "vendor", "ignored.env"),
        "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n",
        "utf8",
      );

      const result = await scanFiles([root], {
        ignore: ["vendor/**"],
        entropyThreshold: 4.5,
      });

      expect(result.scannedFiles.map((file) => file.replaceAll("\\", "/"))).toEqual([
        expect.stringContaining("/src/app.ts"),
      ]);
      expect(result.skippedFiles.map((file) => file.replaceAll("\\", "/"))).toEqual([
        expect.stringContaining("/vendor/ignored.env"),
      ]);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0]).toMatchObject({
        ruleId: "aws-access-key-id",
        provider: "AWS",
      });
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test("supports wildcard ignore globs for file basenames", async () => {
    const root = await mkdtemp(join(tmpdir(), "secret-sentinel-"));

    try {
      await writeFile(
        join(root, "debug.env"),
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
        "utf8",
      );
      await writeFile(
        join(root, "keep.ts"),
        "const token = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz';\n",
        "utf8",
      );

      const result = await scanFiles([root], {
        ignore: ["*.env"],
      });

      expect(result.scannedFiles.map((file) => file.replaceAll("\\", "/"))).toEqual([
        expect.stringContaining("/keep.ts"),
      ]);
      expect(result.skippedFiles.map((file) => file.replaceAll("\\", "/"))).toEqual([
        expect.stringContaining("/debug.env"),
      ]);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].ruleId).toBe("github-token");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test("skips common generated directories by default", async () => {
    const root = await mkdtemp(join(tmpdir(), "secret-sentinel-"));

    try {
      await mkdir(join(root, "src"), { recursive: true });
      await mkdir(join(root, "node_modules", "pkg"), { recursive: true });
      await mkdir(join(root, "dist"), { recursive: true });
      await mkdir(join(root, ".git"), { recursive: true });
      await writeFile(
        join(root, "src", "app.ts"),
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
        "utf8",
      );
      await writeFile(
        join(root, "node_modules", "pkg", "leak.env"),
        "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n",
        "utf8",
      );
      await writeFile(
        join(root, "dist", "bundle.js"),
        "const token = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz';\n",
        "utf8",
      );
      await writeFile(
        join(root, ".git", "config"),
        "SLACK_TOKEN=xoxb-123456789012345678901234\n",
        "utf8",
      );

      const result = await scanFiles([root]);

      expect(result.scannedFiles.map((file) => file.replaceAll("\\", "/"))).toEqual([
        expect.stringContaining("/src/app.ts"),
      ]);
      expect(result.skippedFiles.map((file) => file.replaceAll("\\", "/"))).toEqual(
        expect.arrayContaining([
          expect.stringContaining("/node_modules/pkg/leak.env"),
          expect.stringContaining("/dist/bundle.js"),
          expect.stringContaining("/.git/config"),
        ]),
      );
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].provider).toBe("AWS");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe("findingsToSarif", () => {
  test("renders findings as SARIF 2.1.0 with rule metadata and locations", () => {
    const findings = scanText("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", {
      filePath: "services/ai.env",
    });

    const sarif = findingsToSarif(findings);

    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].tool.driver.name).toBe("secret-sentinel");
    expect(sarif.runs[0].tool.driver.rules).toEqual([
      expect.objectContaining({
        id: "openai-api-key",
        name: "OpenAI API key",
      }),
    ]);
    expect(sarif.runs[0].results[0]).toMatchObject({
      ruleId: "openai-api-key",
      level: "error",
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: "services/ai.env",
            },
            region: {
              startLine: 1,
              startColumn: 16,
            },
          },
        },
      ],
    });
  });
});

describe("calculateShannonEntropy", () => {
  test("returns zero for empty strings and higher values for varied tokens", () => {
    expect(calculateShannonEntropy("")).toBe(0);
    expect(calculateShannonEntropy("aaaaaaaaaaaaaaaa")).toBe(0);
    expect(calculateShannonEntropy("aB9xQ2zL8mN5pR7s")).toBeGreaterThan(3);
  });
});
