# Demo: Local Secret Scan

Run the safe and leaky fixtures:

```bash
npm run build
node dist/cli.js examples/safe.env.example
node dist/cli.js examples/leaky.env.example --no-exit-code
```

The leaky fixture reports an AWS access key ID and a GitHub token with redacted evidence. Generated folders such as `node_modules`, `dist`, `.git`, and `coverage` are skipped by default.
