#!/usr/bin/env bash
# Wait for an atomic phase marker from this runner's isolated chain.
set -euo pipefail
phase=$1
stop=$((SECONDS + $2))
pid=$(cat "$RUNNER_TEMP/fixture.pid")
while [ ! -e "$RUNNER_TEMP/exchange/$phase" ]; do
  if [ "$SECONDS" -ge "$stop" ] || ! kill -0 "$pid" 2>/dev/null; then
    echo "Isolated wallet rehearsal did not reach $phase" >&2
    exit 1
  fi
  sleep 0.5
done
