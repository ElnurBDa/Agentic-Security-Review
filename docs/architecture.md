# Architecture

Scanner adapters normalize findings into a Postgres Hypothesis Base. Stable fingerprints
identify findings; observations preserve per-scan sightings. Source revision and evidence
provenance accompany assessments, and human verdicts take precedence.

`services/ingestion` owns adapters, schema, migrations and analyst APIs.
`services/adjudicator` builds bounded case packets, runs agent strategies and grounds citations.
`services/control-plane` adds sessions, connectors, job coordination, playbooks, disposition,
audit events and the web API. `apps/web` is the React client.

`packages/domain` shares runtime vocabulary. `packages/strategy-graph` defines editable graphs,
validates them and provides illustrative execution budgets. These are not measured performance.

Postgres stores application state. Artifacts use local files or optional S3-compatible storage.
PGlite provides an ephemeral database for tests and the synthetic preview.
