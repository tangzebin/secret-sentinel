import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, test, vi } from "vitest";
import { runCli } from "../src/cli";

describe("runCli", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  test("prints the package version", async () => {
    const output: string[] = [];
    vi.spyOn(console, "log").mockImplementation((value: unknown) => {
      output.push(String(value));
    });

    const code = await runCli(["--version"]);

    expect(code).toBe(0);
    expect(output).toEqual(["0.1.0"]);
  });

  test("prints JSON findings arrays and supports advisory exit mode", async () => {
    const root = await mkdtemp(join(tmpdir(), "secret-sentinel-cli-"));

    try {
      const filePath = join(root, "app.env");
      await writeFile(filePath, "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n", "utf8");

      let output = "";
      vi.spyOn(console, "log").mockImplementation((value: unknown) => {
        output += String(value);
      });

      const code = await runCli([filePath, "--json", "--no-exit-code"]);

      expect(code).toBe(0);
      expect(JSON.parse(output)).toEqual([
        expect.objectContaining({
          ruleId: "aws-access-key-id",
          provider: "AWS",
          redacted: "AKIA...MPLE",
        }),
      ]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
