# syntax=docker/dockerfile:1
# Agentic Security Review control plane — ONE image: API + web app + workers (modes: server | worker | migrate | seed-demo).
#
#   docker build -t agentic-security-review .
#   docker run -p 3000:3000 --env-file .env agentic-security-review            # server (+ in-process workers)
#   docker run --env-file .env agentic-security-review worker                  # worker-only replica
#   docker run --env-file .env agentic-security-review migrate                 # apply database migrations
#
# BUN_IMAGE may be overridden for an operator-managed mirror.
ARG BUN_IMAGE=oven/bun:1.4.2-alpine

FROM ${BUN_IMAGE} AS deps
WORKDIR /app
COPY package.json bun.lock tsconfig.base.json ./
COPY packages/domain/package.json packages/domain/
COPY packages/strategy-graph/package.json packages/strategy-graph/
COPY services/ingestion/package.json services/ingestion/
COPY services/adjudicator/package.json services/adjudicator/
COPY services/control-plane/package.json services/control-plane/
COPY apps/web/package.json apps/web/
RUN bun install --frozen-lockfile

FROM deps AS build
COPY packages packages
COPY services services
COPY apps/web apps/web
RUN bun run --cwd apps/web build && rm -rf apps/web/node_modules/.vite

FROM ${BUN_IMAGE} AS runtime
WORKDIR /app
ENV NODE_ENV=production PORT=3000 HOST=0.0.0.0 WEB_DIST=/app/apps/web/dist
COPY --from=build /app/package.json /app/tsconfig.base.json ./
COPY --from=build /app/node_modules node_modules
COPY --from=build /app/packages packages
COPY --from=build /app/services services
COPY --from=build /app/apps/web/dist apps/web/dist
COPY --from=build /app/apps/web/package.json apps/web/package.json
COPY scripts/docker-entrypoint.sh /usr/local/bin/agentic-security-review
RUN chmod +x /usr/local/bin/agentic-security-review && mkdir -p /app/services/control-plane/data && chown -R bun:bun /app/services/control-plane/data
USER bun
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD wget -qO- http://127.0.0.1:3000/health >/dev/null || exit 1
ENTRYPOINT ["agentic-security-review"]
CMD ["server"]
