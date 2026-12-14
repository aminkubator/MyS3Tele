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

key="$(head -c 32 /dev/urandom | base64)"
export MYS3_BACKEND=local MYS3_LOCAL_DIR="$work/data" MYS3_ENCRYPTION_KEY="$key"
MYS3_DB="$work/meta.db" \
MYS3_ACCESS_KEY=testkey MYS3_SECRET_KEY=testsecret123456 MYS3_ADDR="127.0.0.1:$port" MYS3_CONSOLE_ADDR="127.0.0.1:$console_port" \
MYS3_FREE_DELAY_SECS=0 RUST_LOG=warn "$root/target/debug/mys3tele" serve >"$work/server.log" 2>&1 &
pid=$!
for _ in $(seq 50); do (echo >"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.1; done

export S3_ENDPOINT="http://127.0.0.1:$port" CONSOLE_ENDPOINT="http://127.0.0.1:$console_port"
for t in e2e chunked v1 console; do node "$here/$t.mjs"; done

sleep 1 # blob deletes run in the background
# The startup DB backup stays: one blob per line after the pointer's header, plus the pointer file.
backups=$(tail -n +2 "$work/data/pointer" | grep -c .)
left=$(( $(find "$work/data" -type f | wc -l) - backups - 1 ))
[ "$left" -eq 0 ] || { echo "FAIL: $left blob(s) left behind"; exit 1; }

MYS3_DB="$work/restored.db" "$root/target/debug/mys3tele" restore >/dev/null
head -c 16 "$work/restored.db" | grep -q "SQLite format 3" || { echo "FAIL: restore"; exit 1; }
echo "RESTORE OK"
echo "ALL E2E OK"
