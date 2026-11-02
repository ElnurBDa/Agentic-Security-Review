#!/usr/bin/env bash
# Run from any directory. TEST_DATABASE_URL optionally selects an isolated *_test Postgres DB.
set -euo pipefail
cd "$(dirname "$0")/../.."
bun --no-env-file run typecheck
bun --no-env-file run test
bun --no-env-file run build
