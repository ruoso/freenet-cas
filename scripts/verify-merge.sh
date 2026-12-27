#!/usr/bin/env bash
# Run Freenet's own merge-law verifier on the checked-in contract WASM.
# Needs fdev with the `verify-merge` command; FDEV names another binary.
set -euo pipefail

cd "$(dirname "$0")/.."
fdev="${FDEV:-fdev}"
samples="$(mktemp -d)"
trap 'rm -rf "$samples"' EXIT

cargo run -q --locked -j "${JOBS:-$(nproc)}" -p freenet-cas-types \
  --example sample-states -- "$samples"

pids=()
for name in descriptor inbox outbox; do
  args=()
  for state in "$samples/$name"/*.state; do args+=(--state "$state"); done
  RUST_LOG=error "$fdev" verify-merge --wasm "crates/freenet-cas/contracts/$name.wasm" \
    --params "$samples/$name/params" "${args[@]}" >"$samples/$name.log" 2>&1 &
  pids+=($!)
done
status=0
for pid in "${pids[@]}"; do wait "$pid" || status=1; done
for name in descriptor inbox outbox; do
  echo "== $name"
  cat "$samples/$name.log"
done
exit "$status"
