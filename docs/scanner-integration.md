# Scanner setup

Create connectors in the UI for Fortify SSC, Sonatype IQ, GitLab, SARIF or FPR uploads.
Supply endpoints and credentials explicitly; none are discovered from developer credential files.

For legacy ingestion CLI/API use, set `SSC_URL` plus `SSC_TOKEN`, `IQ_URL` plus
`IQ_USERNAME`/`IQ_PASSWORD`, or `GITLAB_URL` plus `GITLAB_TOKEN` as appropriate.
SSC expects an API base such as `https://ssc.example.invalid/api/v1`; replace the reserved
example with your own installation. GitLab source access requires permission to read the
repositories being assessed. Use least-privilege credentials and correct repository grants.

Keep TLS verification enabled. For a custom CA configure `NODE_EXTRA_CA_CERTS` with your own
certificate path. Never commit connector keys, downloaded scans, source evidence or certificates.
Push ingestion contracts are available through the running API and connector setup screen.
