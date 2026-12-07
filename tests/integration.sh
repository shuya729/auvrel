#!/usr/bin/env bash
set -euo pipefail
: "${TEST_DATABASE_URL:?set TEST_DATABASE_URL to an empty disposable PostgreSQL database}"
export DATABASE_URL="$TEST_DATABASE_URL"
export LISTEN_ADDR=127.0.0.1:18081
base="http://$LISTEN_ADDR"
work=$(mktemp -d)
pid=
cleanup() {
  if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
go build -o "$work/auvrel" .
"$work/auvrel" init-db
alice=$("$work/auvrel" create-client alice)
bob=$("$work/auvrel" create-client bob)
start() {
  "$work/auvrel" serve &
  pid=$!
  for _ in {1..50}; do
    kill -0 "$pid" || return 1
    if curl -s -o /dev/null "$base/token"; then return; fi
    sleep 0.1
  done
  return 1
}
check() {
  local expected=$1 filter=$2 path=$3 status
  shift 3
  status=$(curl -sS -o "$work/response" -w '%{http_code}' "$@" "$base/$path")
  [[ "$status" == "$expected" ]]
  jq -e "$filter" "$work/response" >/dev/null
}
start
check 401 '.error == "invalid_client"' token -u alice:wrong -d grant_type=client_credentials
check 400 '.error == "unsupported_grant_type"' token -u "alice:$alice" -d grant_type=password
check 400 '.error == "invalid_request"' token -u "alice:$alice" -d 'grant_type=client_credentials&grant_type=client_credentials'
check 400 '.error == "invalid_scope"' token -u "alice:$alice" -d 'grant_type=client_credentials&scope=admin'
check 200 '.token_type == "Bearer" and .expires_in == 3600' token -u "alice:$alice" -d grant_type=client_credentials
token=$(jq -er .access_token "$work/response")
kill "$pid"; wait "$pid" || true
pid=
start
check 200 '.active and .client_id == "alice"' introspect -u "alice:$alice" -d "token=$token"
check 200 '. == {"active":false}' introspect -u "bob:$bob" -d "token=$token"
check 200 '. == {"active":false}' introspect -u "alice:$alice" -d token=unknown
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -c "UPDATE access_tokens SET expires_at=now() WHERE client_id='alice'" >/dev/null
check 200 '. == {"active":false}' introspect -u "alice:$alice" -d "token=$token"
