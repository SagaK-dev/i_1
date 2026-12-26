#!/bin/sh
set -eu
GATEWAY=${GATEWAY:-./build/tls/pqm-tls-gateway}
OPENSSL=${OPENSSL:-openssl}
work=$(mktemp -d)
upstream_pid=
gateway_pid=
cleanup() {
  status=$?
  [ -z "$gateway_pid" ] || kill "$gateway_pid" 2>/dev/null || true
  [ -z "$upstream_pid" ] || kill "$upstream_pid" 2>/dev/null || true
  [ -z "$gateway_pid" ] || wait "$gateway_pid" 2>/dev/null || true
  [ -z "$upstream_pid" ] || wait "$upstream_pid" 2>/dev/null || true
  if [ "$status" -ne 0 ]; then
    printf 'TLS gateway smoke test failed (exit %s)\n' "$status" >&2
    for log in certgen upstream gateway client; do
      if [ -s "$work/$log.log" ]; then
        printf '%s\n' "--- $log ---" >&2
        cat "$work/$log.log" >&2
      fi
    done
  fi
  rm -rf "$work"
  return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost \
  -keyout "$work/key.pem" -out "$work/cert.pem" -days 1 >/dev/null 2>"$work/certgen.log"
cat > "$work/gateway.json" <<JSON
{
  "revision":"smoke",
  "kind":"tls",
  "listen":"127.0.0.1:18443",
  "upstream":"127.0.0.1:19443",
  "serverName":"localhost",
  "certificate":"$work/cert.pem",
  "privateKey":"$work/key.pem",
  "groups":["X25519MLKEM768"],
  "provider":"default",
  "verifyUpstream":false,
  "telemetryFile":"$work/telemetry.jsonl"
}
JSON
"$GATEWAY" --check-config "$work/gateway.json"
"$OPENSSL" s_server -quiet -www -accept 19443 -cert "$work/cert.pem" -key "$work/key.pem" \
  -tls1_3 -groups X25519MLKEM768 >"$work/upstream.log" 2>&1 &
upstream_pid=$!
"$GATEWAY" --config "$work/gateway.json" >"$work/gateway.log" 2>&1 &
gateway_pid=$!
sleep 1
printf 'GET / HTTP/1.0\r\n\r\n' | timeout 10 "$OPENSSL" s_client \
  -connect 127.0.0.1:18443 -tls1_2 -quiet 2>"$work/client.log" | grep -q 'HTTP/1.0 200 ok'
grep -q '"group":"X25519MLKEM768"' "$work/telemetry.jsonl"
printf '%s\n' 'TLS gateway smoke test passed'
