# Control plane

The control plane serves the React application and API, coordinates queued validation jobs,
and runs optional connector sync and scheduler workers. SSE carries live updates.

Connectors define scanner/source configuration; credentials are encrypted with AES-256-GCM
using an external 32-byte `SECRETS_MASTER_KEY`. API responses do not reveal saved keys.
Playbooks route finding classes and severities to strategies. Runs record requested and actual
execution models, including explicit mock substitution when configured.

Disposition starts with conservative policy and shadow mode. Human approvals, severity gates,
kill switches and source identity checks govern write-back. Human decisions override AI assessments.

Authentication supports loopback-only development, hashed bearer tokens and GitLab OIDC.
Use token/OIDC authentication for deployed instances and grant access by repository.
