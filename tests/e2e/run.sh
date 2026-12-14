#!/usr/bin/env bash
# End-to-end tests: start the gateway on the local backend in a temp dir, run the
# official AWS JS SDK against it, then check that no blob was left behind.
# Needs: cargo, node >= 18. Usage: tests/e2e/run.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
work="$(mktemp -d)"
port="${E2E_PORT:-9123}"
console_port=$((port + 1))
trap 'kill "${pid:-}" 2>/dev/null || true; rm -rf "$work"' EXIT

cargo build --quiet --manifest-path "$root/Cargo.toml"
(cd "$here" && npm ci --silent --ignore-scripts)

MYS3_BACKEND=local MYS3_LOCAL_DIR="$work/data" MYS3_DB="$work/meta.db" \
MYS3_ACCESS_KEY=testkey MYS3_SECRET_KEY=testsecret123456 MYS3_ADDR="127.0.0.1:$port" MYS3_CONSOLE_ADDR="127.0.0.1:$console_port" \
MYS3_FREE_DELAY_SECS=0 MYS3_ENCRYPTION_KEY="$(head -c 32 /dev/urandom | base64)" RUST_LOG=warn "$root/target/debug/mys3tele" serve >"$work/server.log" 2>&1 &
pid=$!
for _ in $(seq 50); do (echo >"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.1; done

export S3_ENDPOINT="http://127.0.0.1:$port" CONSOLE_ENDPOINT="http://127.0.0.1:$console_port"
for t in e2e chunked v1 console; do node "$here/$t.mjs"; done

sleep 1 # blob deletes run in the background
left=$(find "$work/data" -type f | wc -l)
[ "$left" -eq 0 ] || { echo "FAIL: $left blob(s) left behind"; exit 1; }
echo "ALL E2E OK"
