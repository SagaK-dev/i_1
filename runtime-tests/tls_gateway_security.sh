#!/usr/bin/env bash
set -euo pipefail

GATEWAY=${GATEWAY:-./build/tls/pqm-tls-gateway}
OPENSSL=${OPENSSL:-openssl}
work=$(mktemp -d)
pids=()
gateway_pids=()

cleanup() {
  local status=$? pid child_status
  trap - EXIT INT TERM
  # Stop all children first; then verify that each gateway exits cleanly.
  for pid in "${pids[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
  for pid in "${gateway_pids[@]}"; do
    if wait "$pid"; then
      :
    else
      child_status=$?
      printf 'Gateway process %s exited with status %s\n' "$pid" "$child_status" >&2
      if (( status == 0 )); then status=$child_status; fi
    fi
  done
  for pid in "${pids[@]}"; do
    wait "$pid" 2>/dev/null || true
  done
  if (( status != 0 )); then
    printf 'TLS adversarial test failed (exit %s)\n' "$status" >&2
    for log in "$work"/*.log "$work"/*.err "$work"/*.jsonl; do
      if [[ -s "$log" ]]; then
        printf '%s\n' "--- ${log##*/} ---" >&2
        cat "$log" >&2
      fi
    done
  fi
  rm -rf "$work"
  if (( status == 0 )); then printf "%s\n" "TLS gateway adversarial validation passed"; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

start_upstream() {
  local port=$1 cert=$2 key=$3 groups=$4 log=$5
  "$OPENSSL" s_server -quiet -www -accept "$port" -cert "$cert" -key "$key" \
    -tls1_3 -groups "$groups" >"$log" 2>&1 &
  pids+=("$!")
}

start_gateway() {
  local config=$1 log=$2
  "$GATEWAY" --config "$config" >"$log" 2>&1 &
  pids+=("$!")
  gateway_pids+=("$!")
  sleep 1
  kill -0 "${gateway_pids[-1]}"
}

expect_http_success() {
  local port=$1
  printf 'GET / HTTP/1.0\r\n\r\n' | timeout 10 "$OPENSSL" s_client \
    -connect "127.0.0.1:${port}" -tls1_2 -quiet >"$work/client-${port}.out" 2>"$work/client-${port}.err"
  grep -q 'HTTP/1.0 200 ok' "$work/client-${port}.out"
}

expect_handshake_failure() {
  local port=$1 mode=$2 name=$3 rc=0
  shift 3
  printf 'GET / HTTP/1.0\r\n\r\n' | timeout 6 "$OPENSSL" s_client \
    -connect "127.0.0.1:${port}" "$mode" "$@" -quiet \
    >"$work/${name}.out" 2>"$work/${name}.err" || rc=$?
  if (( rc == 124 || rc >= 126 )); then
    echo "TLS rejection probe failed to complete: ${name} (exit ${rc})" >&2
    return 1
  fi
  if grep -q 'HTTP/1.0 200 ok' "$work/${name}.out"; then
    echo "unexpected successful request: ${name}" >&2
    return 1
  fi
  kill -0 "${gateway_pids[-1]}"
}

# Require positive evidence of the expected decision: an absent telemetry file,
# process crash or unrelated connection failure must never count as rejection.
expect_status() {
  local file=$1 status=$2 minimum=$3 count i
  for ((i=0; i<100; i++)); do
    kill -0 "${gateway_pids[-1]}"
    count=$(grep -Fc "\"status\":\"${status}\"" "$file" 2>/dev/null || true)
    if (( ${count:-0} >= minimum )); then return 0; fi
    sleep 0.1
  done
  echo "Expected at least ${minimum} records of ${status} in ${file##*/}" >&2
  return 1
}

expect_upstream_rejection() {
  local file=$1
  expect_status "$file" upstream-handshake-failed 1
  if grep -q '"status":"connected"' "$file"; then
    echo "unexpected established upstream: ${file##*/}" >&2
    return 1
  fi
}

"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost \
  -addext 'subjectAltName=DNS:localhost' \
  -keyout "$work/trusted.key" -out "$work/trusted.crt" -days 1 >/dev/null 2>"$work/trusted-certgen.log"
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost \
  -addext 'subjectAltName=DNS:localhost' \
  -keyout "$work/untrusted.key" -out "$work/untrusted.crt" -days 1 >/dev/null 2>"$work/untrusted-certgen.log"

# Verified hybrid upstream: classical downstream remains supported, TLS 1.1 is rejected.
start_upstream 29443 "$work/trusted.crt" "$work/trusted.key" X25519MLKEM768 "$work/hybrid-upstream.log"
cat >"$work/hybrid.json" <<JSON
{
  "revision":"security-hybrid",
  "listen":"127.0.0.1:28443",
  "upstream":"127.0.0.1:29443",
  "serverName":"localhost",
  "certificate":"$work/trusted.crt",
  "privateKey":"$work/trusted.key",
  "caFile":"$work/trusted.crt",
  "groups":["X25519MLKEM768"],
  "provider":"default",
  "verifyUpstream":true,
  "telemetryFile":"$work/hybrid.jsonl"
}
JSON
"$GATEWAY" --check-config "$work/hybrid.json"
start_gateway "$work/hybrid.json" "$work/hybrid-gateway.log"
expect_http_success 28443
expect_handshake_failure 28443 -tls1_1 legacy -cipher "DEFAULT:@SECLEVEL=0"
expect_status "$work/hybrid.jsonl" client-handshake-failed 1
expect_status "$work/hybrid.jsonl" connected 1
grep -q '"group":"X25519MLKEM768"' "$work/hybrid.jsonl"

# Malformed and plaintext traffic must not terminate the process.
python3 - <<'PY'
import os
import socket
for payload in (b"GET / HTTP/1.0\r\n\r\n", b"\x16\x03\x03\xff\xff", os.urandom(4096)):
    for _ in range(20):
        with socket.create_connection(("127.0.0.1", 28443), timeout=1) as sock:
            try:
                sock.sendall(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass  # The gateway may reject before all bytes are sent.
PY
expect_status "$work/hybrid.jsonl" client-handshake-failed 61
expect_http_success 28443
expect_status "$work/hybrid.jsonl" connected 2

# A classical-only upstream must not be accepted when the policy requires ML-KEM.
start_upstream 29444 "$work/trusted.crt" "$work/trusted.key" X25519 "$work/classical-upstream.log"
cat >"$work/classical.json" <<JSON
{
  "revision":"security-classical-reject",
  "listen":"127.0.0.1:28444",
  "upstream":"127.0.0.1:29444",
  "serverName":"localhost",
  "certificate":"$work/trusted.crt",
  "privateKey":"$work/trusted.key",
  "caFile":"$work/trusted.crt",
  "groups":["X25519MLKEM768"],
  "provider":"default",
  "verifyUpstream":true,
  "telemetryFile":"$work/classical.jsonl"
}
JSON
start_gateway "$work/classical.json" "$work/classical-gateway.log"
expect_handshake_failure 28444 -tls1_2 classical
expect_upstream_rejection "$work/classical.jsonl"

# An untrusted upstream certificate must be rejected even with the correct group.
start_upstream 29445 "$work/untrusted.crt" "$work/untrusted.key" X25519MLKEM768 "$work/untrusted-upstream.log"
cat >"$work/untrusted.json" <<JSON
{
  "revision":"security-untrusted-reject",
  "listen":"127.0.0.1:28445",
  "upstream":"127.0.0.1:29445",
  "serverName":"localhost",
  "certificate":"$work/trusted.crt",
  "privateKey":"$work/trusted.key",
  "caFile":"$work/trusted.crt",
  "groups":["X25519MLKEM768"],
  "provider":"default",
  "verifyUpstream":true,
  "telemetryFile":"$work/untrusted.jsonl"
}
JSON
start_gateway "$work/untrusted.json" "$work/untrusted-gateway.log"
expect_handshake_failure 28445 -tls1_2 untrusted
expect_upstream_rejection "$work/untrusted.jsonl"
