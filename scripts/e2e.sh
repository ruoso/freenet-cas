#!/usr/bin/env bash
# End-to-end test against real Freenet nodes in local mode.
#
# Uploads and pins a small and a large file on one node, then moves to a second,
# empty node, as if the network had evicted everything. The provider must
# restore its contracts there and re-seed both files on request, whatever other
# customers and strangers send it.
#
# FREENET names the node binary. The nodes use temporary directories and their
# own ports (E2E_PORT and the next one), never the default node.
set -euo pipefail

cd "$(dirname "$0")/.."
freenet="${FREENET:-freenet}"
port="${E2E_PORT:-17509}"
cargo build -q --locked -j "${JOBS:-$(nproc)}" -p freenet-cas --bins --examples
cas="$PWD/target/debug/freenet-cas"
hostile="$PWD/target/debug/examples/hostile"

work="$(mktemp -d)"
pids=()
finish() {
  local status=$?
  if ((${#pids[@]})); then
    kill "${pids[@]}" 2>/dev/null || true
    wait "${pids[@]}" 2>/dev/null || true
  fi
  if ((status)); then
    tail -n 30 "$work"/*.log >&2 || true
  fi
  rm -rf "$work"
  exit "$status"
}
trap finish EXIT

start_node() { # name port
  mkdir -p "$work/$1"/{config,data,log}
  "$freenet" local --ws-api-address 127.0.0.1 --ws-api-port "$2" \
    --config-dir "$work/$1/config" --data-dir "$work/$1/data" \
    --log-dir "$work/$1/log" --telemetry-enabled=false --disable-auto-update \
    >"$work/$1.log" 2>&1 &
  pids+=($!)
  for _ in $(seq 100); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$2") 2>/dev/null; then return; fi
    sleep 0.2
  done
  echo "node $1 did not start" >&2
  return 1
}
use_node() {
  export FREENET_CAS_NODE="ws://127.0.0.1:$1/v1/contract/command?encodingProtocol=native"
}
start_provider() { # log name
  "$cas" provider run "$work/provider" --interval 1 >"$work/$1.log" 2>&1 &
  provider_pid=$!
  pids+=("$provider_pid")
  for _ in $(seq 100); do
    if grep -q serving "$work/$1.log"; then return; fi
    sleep 0.2
  done
  echo "provider did not start" >&2
  return 1
}
expect_failure() {
  if "$@" >"$work/unexpected.log" 2>&1; then
    echo "should have failed: $*" >&2
    return 1
  fi
}

echo "hello from the CAS" >"$work/small"
head -c 2500000 /dev/urandom >"$work/large"
head -c 2000000 /dev/urandom >"$work/too-large"

ref="$("$cas" provider init "$work/provider" --shard-bits 1)"
account="$("$cas" new-account "$work/account.key")"
"$cas" provider set-account "$work/provider" "$account" --max-bytes 3000000
who=(--provider "$ref" --account "$work/account.key")

echo "== store"
start_node first "$port"
use_node "$port"
start_provider provider-1
"$cas" put "$work/small" "${who[@]}" --wait 30 | tee "$work/small.out"
"$cas" put "$work/large" "${who[@]}" --wait 30 | tee "$work/large.out"
small="$(head -n1 "$work/small.out")"
large="$(head -n1 "$work/large.out")"
[[ $small == blob:* && $large == manifest:* ]]

echo "== refuse what exceeds the quota; renew what is held"
expect_failure "$cas" put "$work/too-large" "${who[@]}" --wait 30
grep -q "storage limit" "$work/unexpected.log"
"$cas" pin "$small" "${who[@]}" --wait 30
"$cas" new-account "$work/stranger.key" >/dev/null
expect_failure "$cas" pin "$small" --provider "$ref" --account "$work/stranger.key" --wait 3
grep -q "no inbox for this account" "$work/unexpected.log"

echo "== a rejected pin leaves nothing on disk; another customer pins the manifest as a blob"
stored() { find "$work/provider/blobs" -type f | sort; }
before="$(stored)"
"$hostile" missing-chunk "$ref" "$work/account.key"
[[ "$(stored)" == "$before" ]]
other="$("$cas" new-account "$work/other.key")"
"$cas" provider set-account "$work/provider" "$other" --max-bytes 1000
"$cas" pin "blob:${large#manifest:}" --provider "$ref" --account "$work/other.key" --wait 30

echo "== rotate the operator key, with the provider key kept elsewhere"
kill "$provider_pid"
wait "$provider_pid" 2>/dev/null || true
mv "$work/provider/provider.key" "$work/offline.key"
"$cas" provider sign "$work/provider" --key "$work/offline.key" --rotate
[[ "$("$cas" provider ref "$work/provider")" == "$ref" ]]
start_provider provider-rotated
"$cas" status "$large" "${who[@]}"
"$cas" pin "$small" "${who[@]}" --wait 30

echo "== recover on an empty node"
kill "$provider_pid"
wait "$provider_pid" 2>/dev/null || true
start_node second "$((port + 1))"
use_node "$((port + 1))"
start_provider provider-2
"$cas" status "$small" "${who[@]}"
expect_failure "$cas" get "$small" -o "$work/none"
[[ ! -e $work/none ]]
# A file where the provider wants a directory makes every new blob fail to store.
touch "$work/provider/blobs/incoming"
echo "no room for this" >"$work/unstorable"
expect_failure "$cas" put "$work/unstorable" "${who[@]}" --wait 5
grep -q "no answer" "$work/unexpected.log"
"$hostile" cancel-reseed "$ref" "$small"
for _ in $(seq 20); do
  if "$cas" get "$small" -o "$work/small.back" 2>/dev/null; then break; fi
  sleep 0.5
done
cmp "$work/small" "$work/small.back"
echo "== recover and renew while a stranger floods the re-seed queue"
rm "$work/provider/blobs/incoming"
"$hostile" flood "$ref" "$large" >"$work/flood.log" 2>&1 &
pids+=($!)
for _ in $(seq 100); do
  if grep -q flooded "$work/flood.log"; then break; fi
  sleep 0.1
done
"$cas" pin "$small" "${who[@]}" --wait 30
"$cas" get "$large" --provider "$ref" --wait 60 -o "$work/large.back"
cmp "$work/large" "$work/large.back"
echo "batches flooded: $(grep -c flooded "$work/flood.log")"

echo "== all good"
