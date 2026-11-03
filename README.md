# Agentic Security Review

Multi-agent triage for application-security findings. Normalize scanner results into a
persistent **Hypothesis Base**, validate them against source evidence, and give analysts a
cited **True Positive / False Positive / Inconclusive** assessment for review.

A prototype for evidence-grounded triage with bounded model execution and human review.
This first phase focuses on agentic review of existing scanner findings; deeper native
static analysis is planned for a later phase.

![Dashboard with synthetic demo data](docs/img/public-demo/dashboard-dark.png)

## Workflow

1. Import findings from SARIF, Fortify or Sonatype.
2. Select a playbook and run bounded agent validation against source evidence.
3. Inspect cited reasoning and agent conversations.
4. Review proposed dispositions under deterministic policy and human approval.

Human decisions take precedence. Model execution has explicit limits, and paid providers
are opt-in. The application is a prototype and is not yet production-hardened.

## Interface

All screenshots use synthetic repositories and offline mock responses. They do not show
live scanner data or establish model accuracy.

| Hypothesis Base | Finding evidence |
| --- | --- |
| ![Synthetic Hypothesis Base](docs/img/public-demo/hypothesis-base-light.png) | ![Synthetic finding evidence](docs/img/public-demo/hypothesis-evidence-light.png) |

![Synthetic disposition review queue](docs/img/public-demo/review-queue.png)

## Stack and layout

Bun · TypeScript · Elysia · Drizzle · Postgres · optional S3-compatible artifact storage.
React 19 · Vite · TanStack Router/Query · Tailwind · Radix · React Flow.

| Directory | Purpose |
| --- | --- |
| `apps/web` | Dashboard, findings, runs, strategies, review and settings |
| `services/control-plane` | API, sessions, connectors, playbooks and workers |
| `services/ingestion` | Scanner adapters, persistence and source provenance |
| `services/adjudicator` | Bounded multi-agent validation and disposition |
| `packages/domain` | Shared types and vocabulary |
| `packages/strategy-graph` | Strategy graph schema, catalog and validation |

## Offline demo

Requires Bun 1.3 or later. No scanner account, database server or model API key is needed.

```bash
bun install --frozen-lockfile
bun --no-env-file run build
bun --no-env-file scripts/demo-preview.ts
```

Open **http://localhost:3100**. The preview seeds an ephemeral in-memory database, uses
mock models and skips benchmark archives. Stop it with Ctrl+C; demo data is discarded.

Validation commands: `bun run typecheck`, `bun run test`, `bun run build`.

## Local Postgres and deployment

See [deployment](docs/deploy.md), [scanner setup](docs/scanner-integration.md),
[architecture](docs/architecture.md) and the [documentation index](docs/README.md).
Live integrations require your own endpoints and credentials. Source-code egress is opt-in.
The strategy cost profiles are illustrative estimates, not published benchmark results.

## License

Licensed under the **GNU Affero General Public License v3.0** — see [LICENSE](LICENSE).
Copyright © 2026 Elnur Badalov.

AGPL-3.0 is a strong copyleft license: if you run a modified version to provide a network
service, you must offer that service's users the corresponding source under the same terms.
