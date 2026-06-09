# secret-sentinel

[中文说明](README.zh-CN.md)

Dependency-light TypeScript CLI and SDK for scanning local text files for leaked secrets. It combines provider-specific patterns with Shannon entropy checks, skips common generated directories by default, supports ignore globs, and emits text, JSON, or SARIF output for developer security and supply-chain hygiene workflows.

GitHub repo description: TypeScript CLI and SDK that scans repositories for leaked provider tokens, high-entropy secrets, and SARIF-ready security findings.

## Install

```bash
npm install -g secret-sentinel
```

For local development:

```bash
npm install
npm run build
npm test
```

## CLI Usage

```bash
secret-sentinel .
secret-sentinel src config --ignore "vendor/**" --ignore "*.pem"
secret-sentinel . --json
secret-sentinel . --sarif > secret-sentinel.sarif
secret-sentinel . --sarif-file secret-sentinel.sarif --no-exit-code
secret-sentinel --version
```

Run the included fixtures:

```bash
secret-sentinel examples/safe.env.example --no-exit-code
secret-sentinel examples/leaky.env.example --no-exit-code
```

More examples:

- [Real-world demo](examples/demo/README.md)
- [GitHub Action workflow](examples/github-actions/ci.yml)

By default the CLI prints redacted evidence and exits with code `1` when findings exist. Use `--no-exit-code` for advisory CI jobs.

Default ignored directories are `node_modules/**`, `dist/**`, `.git/**`, and `coverage/**`. Add `--ignore` for project-specific generated files.

## SDK Usage

```ts
import { findingsToSarif, scanFiles, scanText } from "secret-sentinel";

const textFindings = scanText("AWS_ACCESS_KEY_ID=<aws-access-key-id>", {
  filePath: "config/app.env",
});

const result = await scanFiles(["."], {
  ignore: ["node_modules/**", "dist/**"],
  entropyThreshold: 4.5,
});

const sarif = findingsToSarif(result.findings);
```

## What It Detects

- AWS access key IDs
- GitHub `ghp_`, `gho_`, `ghu_`, `ghs_`, and `ghr_` tokens
- OpenAI `sk-` and `sk-proj-` API keys
- Slack `xox*` tokens
- Stripe live secret keys
- Generic high-entropy values assigned to token, secret, key, password, credential, or auth fields

## Output Examples

Text output:

```text
src/app.ts:12:19  aws-access-key-id  AWS  high  AKIA...MPLE

1 finding(s) across 3 scanned file(s).
```

JSON output is an array of findings with rule metadata, source location, entropy, redacted evidence, and the matched secret for SDK workflows.

SARIF output is SARIF 2.1.0 and can be uploaded to GitHub code scanning or other security dashboards.

## Resume Bullet

- Built `secret-sentinel`, a Node 22 TypeScript security CLI and SDK that scans repositories for provider secrets and high-entropy credentials, supports ignore globs, and emits JSON/SARIF findings for CI supply-chain hygiene.

## Roadmap

- Add baseline files for accepted historical findings.
- Support allowlist comments for intentional test fixtures.
- Add more provider rules for cloud, database, and package-registry tokens.
- Publish GitHub Action and pre-commit hook examples.
- Add optional secret validation adapters that verify credentials without exposing them.

## License

MIT
