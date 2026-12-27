#!/usr/bin/env bash
# Fail if the checked-in contract artifacts are not what the sources build to.
# The frozen blob contract has no source here; a test guards its hash instead.
set -euo pipefail

cd "$(dirname "$0")/.."
artifacts=crates/freenet-cas/contracts

(cd "$artifacts" && sha256sum --check --strict SHA256SUMS)
scripts/build-contracts.sh

status=0
for name in descriptor inbox outbox; do
  if ! cmp "target/contracts/$name.wasm" "$artifacts/$name.wasm"; then
    status=1
  fi
done
if ((status)); then
  cat >&2 <<'MSG'

A build input changed the contract WASM: the contract crates, crates/types,
Cargo.lock or rust-toolchain.toml. Shipping the new bytes gives the contracts
new addresses. If that is intended, run scripts/build-contracts.sh --update and
commit the result; otherwise revert the input.
MSG
fi
exit "$status"
