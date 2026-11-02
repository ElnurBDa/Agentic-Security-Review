#!/bin/sh
# Container entry point — one image, several roles.
set -eu
cd /app
case "${1:-server}" in
  server)    cd services/control-plane && exec bun run src/index.ts ;;
  worker)    cd services/control-plane && exec bun run src/cli.ts worker ;;
  migrate)   cd services/ingestion && exec bunx drizzle-kit migrate ;;
  seed-demo) cd services/control-plane && exec bun run src/cli.ts seed:demo ;;
  *)         exec "$@" ;;
esac
