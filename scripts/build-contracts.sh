#!/usr/bin/env bash
# Build the control contracts reproducibly into target/contracts/.
#
# With --update, also install them as the artifacts the client embeds and
# record their hashes. That changes the address of every control contract whose
# hash moved; see README.md, "Contract builds".
#
# JOBS=<n> bounds the build parallelism (default: number of CPUs).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
artifacts=crates/freenet-cas/contracts
out=target/contracts
cargo_home="${CARGO_HOME:-$HOME/.cargo}"

# Panic messages embed source paths, so map the machine-specific prefixes to
# fixed strings. RUSTFLAGS is set, not extended, to keep the caller's out.
env -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS \
  CARGO_TARGET_DIR="$root/target" \
  RUSTFLAGS="--remap-path-prefix=$root=/freenet-cas --remap-path-prefix=$cargo_home=/cargo" \
  cargo build --locked -j "${JOBS:-$(nproc)}" \
    --profile contract --target wasm32-unknown-unknown \
    -p freenet-cas-descriptor-contract \
    -p freenet-cas-inbox-contract \
    -p freenet-cas-outbox-contract

mkdir -p "$out"
for name in descriptor inbox outbox; do
  install -m 644 \
    "target/wasm32-unknown-unknown/contract/freenet_cas_${name}_contract.wasm" \
    "$out/$name.wasm"
done

if [[ "${1:-}" == --update ]]; then
  install -m 644 "$out"/*.wasm "$artifacts/"
  (cd "$artifacts" && sha256sum -- *.wasm > SHA256SUMS)
fi
