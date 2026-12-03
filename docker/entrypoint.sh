#!/bin/sh
set -eu

if [ -n "${FLOODD_TOKEN:-}" ]; then
  set -- "$@" -token "$FLOODD_TOKEN"
fi

exec /usr/local/bin/floodd "$@"
