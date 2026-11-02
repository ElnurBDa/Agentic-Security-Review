# CI ingestion

The repository's GitHub Actions workflow runs typecheck, tests and build, with an additional
Postgres-backed test job. Local equivalent: `bash scripts/ci/run-tests.sh`.
`TEST_DATABASE_URL` must target a dedicated database ending in `_test`; the tests wipe it.

To integrate a scanner pipeline, create a push connector in the UI and use its generated CI
snippet. Store the issued ingest token in your CI secret store and restrict repository grants.
SARIF and FPR imports preserve scan revision metadata when supplied. Review the connector's
contract and the running API documentation at `/swagger` for the request shape.
