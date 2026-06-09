import { readdir, readFile, stat } from "node:fs/promises";
import { basename, join, relative } from "node:path";

export interface SecretFinding {
  ruleId: string;
  provider: string;
  name: string;
  filePath: string;
  line: number;
  column: number;
  secret: string;
  redacted: string;
  entropy: number;
}

export interface ScanTextOptions {
  filePath?: string;
  entropyThreshold?: number;
}

export interface ScanFilesOptions {
  ignore?: string[];
  entropyThreshold?: number;
  maxFileSizeBytes?: number;
}

export interface ScanFilesResult {
  scannedFiles: string[];
  skippedFiles: string[];
  findings: SecretFinding[];
}

export const DEFAULT_IGNORE_PATTERNS = ["node_modules/**", "dist/**", ".git/**", "coverage/**"];

export function scanText(text: string, options: ScanTextOptions = {}): SecretFinding[] {
  const filePath = options.filePath ?? "stdin";
  const threshold = options.entropyThreshold ?? 4.5;
  const findings: SecretFinding[] = [];
  const lines = text.replace(/\r\n/g, "\n").split("\n");

  for (let lineIndex = 0; lineIndex < lines.length; lineIndex += 1) {
    const line = lines[lineIndex] ?? "";
    findings.push(...providerFindings(line, lineIndex + 1, filePath));
    findings.push(...entropyFindings(line, lineIndex + 1, filePath, threshold));
  }

  return dedupe(findings);
}

export async function scanFiles(paths: string[], options: ScanFilesOptions = {}): Promise<ScanFilesResult> {
  const scannedFiles: string[] = [];
  const skippedFiles: string[] = [];
  const findings: SecretFinding[] = [];
  const ignorePatterns = [...DEFAULT_IGNORE_PATTERNS, ...(options.ignore ?? [])];

  for (const target of paths) {
    for (const filePath of await collectFiles(target)) {
      const root = (await stat(target)).isDirectory() ? target : "";
      const rel = root ? relative(root, filePath).replaceAll("\\", "/") : filePath.replaceAll("\\", "/");

      if (matchesIgnore(rel, ignorePatterns)) {
        skippedFiles.push(filePath);
        continue;
      }

      const fileStat = await stat(filePath);
      if (options.maxFileSizeBytes !== undefined && fileStat.size > options.maxFileSizeBytes) {
        skippedFiles.push(filePath);
        continue;
      }

      const text = await readFile(filePath, "utf8");
      scannedFiles.push(filePath);
      findings.push(...scanText(text, { filePath, entropyThreshold: options.entropyThreshold }));
    }
  }

  return { scannedFiles, skippedFiles, findings };
}

export function findingsToSarif(findings: SecretFinding[]): {
  version: "2.1.0";
  runs: Array<{
    tool: { driver: { name: string; rules: Array<{ id: string; name: string }> } };
    results: Array<Record<string, unknown>>;
  }>;
} {
  const rules = [...new Map(findings.map((finding) => [finding.ruleId, finding])).values()].map((finding) => ({
    id: finding.ruleId,
    name: finding.name,
  }));

  return {
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "secret-sentinel",
            rules,
          },
        },
        results: findings.map((finding) => ({
          ruleId: finding.ruleId,
          level: "error",
          message: { text: `${finding.provider} secret detected: ${finding.redacted}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: finding.filePath },
                region: {
                  startLine: finding.line,
                  startColumn: finding.column,
                },
              },
            },
          ],
        })),
      },
    ],
  };
}

export function calculateShannonEntropy(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const char of value) {
    counts.set(char, (counts.get(char) ?? 0) + 1);
  }

  return [...counts.values()].reduce((entropy, count) => {
    const probability = count / value.length;
    return entropy - probability * Math.log2(probability);
  }, 0);
}

const PROVIDER_RULES: Array<{
  ruleId: string;
  provider: string;
  name: string;
  pattern: RegExp;
}> = [
  {
    ruleId: "aws-access-key-id",
    provider: "AWS",
    name: "AWS access key ID",
    pattern: /AKIA[0-9A-Z]{16}/g,
  },
  {
    ruleId: "github-token",
    provider: "GitHub",
    name: "GitHub token",
    pattern: /gh[pousr]_[A-Za-z0-9_]{36}/g,
  },
  {
    ruleId: "openai-api-key",
    provider: "OpenAI",
    name: "OpenAI API key",
    pattern: /sk-(?:proj-)?[A-Za-z0-9_-]{40,}/g,
  },
  {
    ruleId: "slack-token",
    provider: "Slack",
    name: "Slack token",
    pattern: /xox[baprs]-[A-Za-z0-9-]{20,}/g,
  },
  {
    ruleId: "stripe-live-secret-key",
    provider: "Stripe",
    name: "Stripe live secret key",
    pattern: /sk_live_[A-Za-z0-9]{24,}/g,
  },
];

function providerFindings(line: string, lineNumber: number, filePath: string): SecretFinding[] {
  const findings: SecretFinding[] = [];

  for (const rule of PROVIDER_RULES) {
    for (const match of line.matchAll(rule.pattern)) {
      const secret = match[0];
      findings.push({
        ruleId: rule.ruleId,
        provider: rule.provider,
        name: rule.name,
        filePath,
        line: lineNumber,
        column: (match.index ?? 0) + 1,
        secret,
        redacted: redact(secret),
        entropy: calculateShannonEntropy(secret),
      });
    }
  }

  return findings;
}

function entropyFindings(line: string, lineNumber: number, filePath: string, threshold: number): SecretFinding[] {
  const findings: SecretFinding[] = [];
  const assignmentPattern = /\b[A-Z0-9_]*(?:TOKEN|SECRET|KEY|PASSWORD)[A-Z0-9_]*\s*=\s*['"]?([A-Za-z0-9_./+=-]{20,})['"]?/gi;

  for (const match of line.matchAll(assignmentPattern)) {
    const secret = match[1] ?? "";
    const entropy = calculateShannonEntropy(secret);
    if (entropy >= threshold) {
      findings.push({
        ruleId: "high-entropy-secret",
        provider: "Generic",
        name: "High entropy secret",
        filePath,
        line: lineNumber,
        column: (match.index ?? 0) + match[0].indexOf(secret) + 1,
        secret,
        redacted: redact(secret),
        entropy,
      });
    }
  }

  return findings;
}

function dedupe(findings: SecretFinding[]): SecretFinding[] {
  const providerRanges = findings
    .filter((finding) => finding.ruleId !== "high-entropy-secret")
    .map((finding) => ({
      filePath: finding.filePath,
      line: finding.line,
      start: finding.column,
      end: finding.column + finding.secret.length,
    }));

  return findings.filter((finding, index) => {
    if (finding.ruleId === "high-entropy-secret") {
      const overlaps = providerRanges.some(
        (range) =>
          range.filePath === finding.filePath &&
          range.line === finding.line &&
          finding.column >= range.start &&
          finding.column < range.end,
      );
      if (overlaps) return false;
    }

    return findings.findIndex((other) => other.filePath === finding.filePath && other.line === finding.line && other.column === finding.column && other.secret === finding.secret) === index;
  });
}

async function collectFiles(target: string): Promise<string[]> {
  const targetStat = await stat(target);
  if (!targetStat.isDirectory()) {
    return [target];
  }

  const files: string[] = [];
  for (const entry of await readdir(target, { withFileTypes: true })) {
    const fullPath = join(target, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectFiles(fullPath)));
    } else if (entry.isFile()) {
      files.push(fullPath);
    }
  }

  return files;
}

function matchesIgnore(relativePath: string, patterns: string[]): boolean {
  const normalizedPath = normalizePath(relativePath);

  return patterns.some((pattern) => matchesGlob(normalizedPath, normalizePath(pattern)));
}

function matchesGlob(relativePath: string, pattern: string): boolean {
  if (!pattern) {
    return false;
  }

  if (pattern.endsWith("/**")) {
    const directory = pattern.slice(0, -3);
    if (relativePath === directory || relativePath.startsWith(`${directory}/`)) {
      return true;
    }
  }

  const matcher = globToRegExp(pattern);

  if (matcher.test(relativePath)) {
    return true;
  }

  if (!pattern.includes("/")) {
    return matcher.test(basename(relativePath));
  }

  return false;
}

function globToRegExp(pattern: string): RegExp {
  let source = "^";

  for (let index = 0; index < pattern.length; index += 1) {
    const char = pattern[index];
    const next = pattern[index + 1];

    if (char === "*" && next === "*") {
      const afterGlobstar = pattern[index + 2];

      if (afterGlobstar === "/") {
        source += "(?:.*/)?";
        index += 2;
      } else {
        source += ".*";
        index += 1;
      }

      continue;
    }

    if (char === "*") {
      source += "[^/]*";
      continue;
    }

    if (char === "?") {
      source += "[^/]";
      continue;
    }

    source += escapeRegExp(char);
  }

  return new RegExp(`${source}$`);
}

function escapeRegExp(value: string): string {
  return value.replace(/[\\^$+?.()|[\]{}]/g, "\\$&");
}

function normalizePath(value: string): string {
  return value.replaceAll("\\", "/");
}

function redact(secret: string): string {
  if (secret.length <= 8) return "****";
  return `${secret.slice(0, 4)}...${secret.slice(-4)}`;
}
