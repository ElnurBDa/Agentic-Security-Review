# Public candidate validation

This tree was exported from an allowlist of authored source and configuration files. It has no
Git history, runtime database, scanner archive, credentials, private deployment documentation or
developer tooling directories.

Checks completed locally:

- `bun install --frozen-lockfile`
- `bun --no-env-file run typecheck`
- `bun --no-env-file run build`
- `bun --no-env-file run test` with loopback access permitted for the spend-guard fixture
- Gitleaks source-only scan: no leaks found
- Docker build: `agentic-security-review:review`
- Internal-host, credential-file, private-path and benchmark-marker search: no matches

The test suite includes one intentionally skipped concurrency test when the local PGlite runtime
cannot provide the required race behavior. The offline preview remains the supported demo path:

```bash
bun --no-env-file scripts/demo-preview.ts
```

No license is selected in this candidate. The copyright owner must choose and add one before
publication. Configure live scanner and model endpoints explicitly; the candidate defaults to
mock execution and does not discover credentials from developer files.
