#!/usr/bin/env bash
# One offline named pre-PR check, the same locally (t3-route) and in .github/workflows/agent-check.yml.
# Runs offline typecheck, unit tests, and build after npm ci --ignore-scripts.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
case "${#}:${1:-}" in
  1:check)
    npm ci --ignore-scripts --no-audit --no-fund
    npm run typecheck
    npm test
    npm run build
    ;;
  *)
    echo "usage: agent-check.sh check" >&2
    exit 64
    ;;
esac
