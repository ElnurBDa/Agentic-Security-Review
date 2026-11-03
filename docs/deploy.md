# Deployment

## Local Postgres

```bash
cp .env.example .env
bun install --frozen-lockfile
docker compose up -d postgres
bun run db:migrate
bun run build
bun run start
```

Development authentication binds the server to loopback. The root README's ephemeral preview
is the fastest way to explore with synthetic data and no credentials.

## Container

```bash
docker build -t agentic-security-review .
```

The image supports `server`, `worker`, `migrate` and `seed-demo`. It includes no benchmark archives.
For the compose app profile, create `tokens.json` as a JSON array of hashed token entries:

```bash
bun run --cwd services/ingestion auth:token --id operator@example.invalid --roles admin --repos '*'
```

Save the printed entry in the array and keep the once-shown token outside the repo. Set a random
`SESSION_SECRET` (at least 32 characters) in `.env` to enable browser token sign-in; generate a
`SECRETS_MASTER_KEY` with `openssl rand -base64 32` for connector/model credentials.
Keep `LLM_PROVIDER=mock` and paid execution off while exploring.

```bash
docker compose --profile app build
docker compose --profile app run --rm control-plane migrate
docker compose --profile app up -d
```

The compose app uses token authentication, mounts `tokens.json` read-only and exposes port 3000
on host loopback. For shared deployments configure OIDC or token auth, HTTPS, `PUBLIC_URL`,
external secrets and persistent database/artifact storage. Adjust port exposure deliberately.

Live gateway execution needs `LLM_URL`, `LLM_API_KEY`, `ALLOW_GATEWAY_CODE=1`,
`ANALYSIS_PAID_PROVIDERS=on` and a positive `ANALYSIS_PAID_TOKEN_CEILING`.
The configured gateway prefix determines the request-level spend guard scope. Keep execution
on that endpoint; other provider routes require a separately reviewed spending policy.
Optional MinIO runs under `docker compose --profile storage up -d`; the default artifact backend
is local filesystem. Back up database and artifact volumes according to your retention policy.
