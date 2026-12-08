#!/usr/bin/env bash
set -euo pipefail

# Usage: scripts/measure-memory.sh [--limit-kib K] [any other arguments are passed on]

ulimit -n 4096 2>/dev/null || true

cargo build --release --locked --examples --bin traceira-agent

agent="target/release/traceira-agent"
if [[ -f "${agent}.exe" ]]; then
  agent="${agent}.exe"
fi

binary_bytes=$(wc -c < "$agent")
echo "binary_bytes=${binary_bytes//[[:space:]]/}"

footprint="target/release/examples/footprint"
footprint_agent="target/release/examples/footprint-agent"
if [[ -f "${footprint}.exe" ]]; then
  footprint="${footprint}.exe"
  footprint_agent="${footprint_agent}.exe"
fi

exec "$footprint" "$footprint_agent" "$@"
