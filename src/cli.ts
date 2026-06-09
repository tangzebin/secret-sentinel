#!/usr/bin/env node
import { writeFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { findingsToSarif, scanFiles } from "./index.js";

const VERSION = "0.1.0";

export async function runCli(argv = process.argv.slice(2)): Promise<number> {
  try {
    const { values, positionals } = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        help: { type: "boolean", short: "h" },
        version: { type: "boolean", short: "v" },
        json: { type: "boolean", short: "j" },
        sarif: { type: "boolean" },
        "sarif-file": { type: "string" },
        ignore: { type: "string", multiple: true, short: "i" },
        entropy: { type: "string" },
        "entropy-threshold": { type: "string" },
        "max-file-size": { type: "string" },
        "no-exit-code": { type: "boolean" },
      },
    });

    if (values.help) {
      console.log(helpText());
      return 0;
    }

    if (values.version) {
      console.log(VERSION);
      return 0;
    }

    if (values.json && values.sarif) {
      console.error("Choose either --json or --sarif, not both.");
      return 2;
    }

    const entropyThreshold = parsePositiveNumber(
      values["entropy-threshold"] ?? values.entropy,
      "entropy threshold",
    );
    const maxFileSizeBytes = parseByteSize(values["max-file-size"]);
    const result = await scanFiles(positionals.length > 0 ? positionals : ["."], {
      ignore: values.ignore ?? [],
      entropyThreshold,
      maxFileSizeBytes,
    });

    if (values.sarif || values["sarif-file"]) {
      const sarif = `${JSON.stringify(findingsToSarif(result.findings), null, 2)}\n`;
      if (values["sarif-file"]) {
        await writeFile(values["sarif-file"], sarif, "utf8");
      } else {
        console.log(sarif.trimEnd());
      }
    } else if (values.json) {
      console.log(JSON.stringify(result.findings, null, 2));
    } else {
      printTextReport(result.findings, result.scannedFiles.length);
    }

    return result.findings.length > 0 && !values["no-exit-code"] ? 1 : 0;
  } catch (error) {
    console.error(`secret-sentinel: ${error instanceof Error ? error.message : String(error)}`);
    return 2;
  }
}

function printTextReport(
  findings: Awaited<ReturnType<typeof scanFiles>>["findings"],
  scannedFileCount: number,
): void {
  if (findings.length === 0) {
    console.log(`No secrets found. Scanned ${scannedFileCount} file(s).`);
    return;
  }

  for (const finding of findings) {
    console.log(
      `${finding.filePath}:${finding.line}:${finding.column}  ${finding.ruleId}  ${finding.provider}  ${finding.redacted}`,
    );
  }

  console.log(`\n${findings.length} finding(s) across ${scannedFileCount} scanned file(s).`);
}

function parsePositiveNumber(value: string | undefined, label: string): number | undefined {
  if (value === undefined) {
    return undefined;
  }

  const parsed = Number.parseFloat(value);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`Invalid ${label}: ${value}`);
  }

  return parsed;
}

function parseByteSize(value: string | undefined): number | undefined {
  if (value === undefined) {
    return undefined;
  }

  const match = /^(\d+(?:\.\d+)?)(b|kb|mb)?$/i.exec(value.trim());
  if (!match) {
    throw new Error(`Invalid max file size: ${value}`);
  }

  const amount = Number.parseFloat(match[1]);
  const unit = match[2]?.toLowerCase() ?? "b";
  const multiplier = unit === "mb" ? 1024 * 1024 : unit === "kb" ? 1024 : 1;

  return Math.floor(amount * multiplier);
}

function helpText(): string {
  return [
    `secret-sentinel ${VERSION}`,
    "",
    "Scan local text files for provider tokens and high-entropy secrets.",
    "",
    "Usage:",
    "  secret-sentinel [path...] [--json|--sarif] [--ignore <glob>]",
    "",
    "Options:",
    "  -j, --json                  Print JSON findings",
    "      --sarif                 Print SARIF 2.1.0",
    "      --sarif-file <path>     Write SARIF 2.1.0 to a file",
    "  -i, --ignore <glob>         Ignore glob, repeatable",
    "      --entropy-threshold <n> Generic entropy threshold, default 4.5",
    "      --max-file-size <size>  Skip files above size, supports b/kb/mb",
    "      --no-exit-code          Return 0 even when findings exist",
    "  -v, --version               Print version",
    "  -h, --help                  Show this help",
  ].join("\n");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const code = await runCli();
  process.exitCode = code;
}
