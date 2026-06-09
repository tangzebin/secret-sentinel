import { readFile } from "node:fs/promises";
import { describe, expect, test } from "vitest";
import { scanText } from "../src/index.js";

describe("examples", () => {
  test("ships a safe fixture and an intentionally leaky fixture", async () => {
    const safe = await readFile("examples/safe.env.example", "utf8");
    const leaky = await readFile("examples/leaky.env.example", "utf8");

    expect(scanText(safe, { filePath: "examples/safe.env.example" })).toEqual([]);
    expect(scanText(leaky, { filePath: "examples/leaky.env.example" }).map((finding) => finding.ruleId)).toEqual([
      "aws-access-key-id",
      "github-token",
    ]);
  });
});
