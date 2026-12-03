#!/bin/sh
set -eu

# PaaS platforms (Railway, Render, Fly) inject $PORT. Locally it defaults to 8080.
listen="${FLOODD_LISTEN:-0.0.0.0:${PORT:-8080}}"
state="${FLOODD_STATE:-/data/floodd-state.json}"

set -- -listen "$listen" -state "$state" "$@"

if [ -n "${FLOODD_TOKEN:-}" ]; then
  set -- "$@" -token "$FLOODD_TOKEN"
fi

exec /usr/local/bin/floodd "$@"
