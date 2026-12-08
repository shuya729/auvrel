#!/usr/bin/env bash
set -euo pipefail
: "${TEST_DATABASE_URL:?set TEST_DATABASE_URL to an empty disposable PostgreSQL database}"
export DATABASE_URL="$TEST_DATABASE_URL"
export LISTEN_ADDR=127.0.0.1:18081
base="http://$LISTEN_ADDR"
issuer="http://127.0.0.1:18081"
audience="https://api.example/orders"
work=$(mktemp -d)
pid=
pid2=
cleanup() {
  if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  if [[ -n $pid2 ]]; then kill "$pid2" 2>/dev/null || true; wait "$pid2" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
go build -o "$work/auvrel" .
"$work/auvrel" init-db
alice=$("$work/auvrel" create-client alice)
bob=$("$work/auvrel" create-client bob)
api=$("$work/auvrel" create-client api "$audience")
other=$("$work/auvrel" create-client other https://other.example/)
agent=$("$work/auvrel" create-client agent mcp)
reader=$("$work/auvrel" create-client reader read mcp)
both=$("$work/auvrel" create-client both "$audience" mcp)
if "$work/auvrel" create-client bad 'https://user:pass@api.example/orders' >"$work/cli.out" 2>&1; then
  echo 'invalid resource was accepted' >&2
  exit 1
fi
grep -q RESOURCE "$work/cli.out"
if "$work/auvrel" create-client bad 'not a uri' >"$work/cli.out" 2>&1; then
  echo 'invalid scope was accepted' >&2
  exit 1
fi
grep -q SCOPE "$work/cli.out"
if "$work/auvrel" create-client dup mcp mcp >"$work/cli.out" 2>&1; then
  echo 'duplicate scope was accepted' >&2
  exit 1
fi
grep -q 'duplicate SCOPE' "$work/cli.out"
"$work/auvrel" create-client dup mcp >/dev/null
if ISSUER='http://127.0.0.1:18081/auth' "$work/auvrel" serve >"$work/issuer.out" 2>&1; then
  echo 'issuer with a path was accepted' >&2
  exit 1
fi
grep -q ISSUER "$work/issuer.out"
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
  if [[ "$status" != "$expected" ]] || ! jq -e "$filter" "$work/response" >/dev/null; then
    echo "check failed: $path expected $expected filter $filter got $status" >&2
    cat "$work/response" >&2
    exit 1
  fi
}
start
check 401 '.error == "invalid_client"' token -u alice:wrong -d grant_type=client_credentials
check 400 '.error == "unsupported_grant_type"' token -u "alice:$alice" -d grant_type=password
check 400 '.error == "invalid_request"' token -u "alice:$alice" -d 'grant_type=client_credentials&grant_type=client_credentials'
check 400 '.error == "invalid_scope"' token -u "alice:$alice" -d 'grant_type=client_credentials&scope=admin'
check 400 '.error == "invalid_scope"' token -u "alice:$alice" --data-urlencode grant_type=client_credentials --data-urlencode scope=mcp
check 400 '.error == "invalid_request"' token -u "agent:$agent" --data-urlencode scope=mcp
check 400 '.error == "invalid_request"' token -u "agent:$agent" -d 'grant_type=client_credentials&scope=mcp&scope=mcp'
check 400 '.error == "invalid_scope"' token -u "agent:$agent" -d 'grant_type=client_credentials&scope='
check 400 '.error == "invalid_scope"' token -u "agent:$agent" -d 'grant_type=client_credentials&scope=%20mcp'
check 400 '.error == "invalid_scope"' token -u "agent:$agent" -d 'grant_type=client_credentials&scope=mcp%20'
check 400 '.error == "invalid_scope"' token -u "reader:$reader" -d 'grant_type=client_credentials&scope=mcp%20%20read'
check 400 '.error == "invalid_scope"' token -u "agent:$agent" -d 'grant_type=client_credentials&scope=mcp%20mcp'
check 400 '.error == "invalid_scope"' token -u "agent:$agent" --data-urlencode grant_type=client_credentials --data-urlencode scope=MCP
check 400 '.error == "invalid_scope"' token -u "agent:$agent" --data-urlencode grant_type=client_credentials --data-urlencode 'scope=mcp read'
check 400 '.error == "invalid_scope"' token -u "agent:$agent" --data-urlencode grant_type=client_credentials --data-urlencode 'scope=mcp"read'
check 400 '.error == "invalid_scope"' token -u "agent:$agent" --data-urlencode grant_type=client_credentials --data-urlencode 'scope=mcp\read'
check 400 '.error == "invalid_scope"' token -u "agent:$agent" --data-urlencode grant_type=client_credentials --data-urlencode 'scope=mcpé'
check 200 '.token_type == "Bearer" and .expires_in == 3600 and (has("scope") | not)' token -u "agent:$agent" -d grant_type=client_credentials
atoken=$(jq -er .access_token "$work/response")
check 200 '.token_type == "Bearer" and .expires_in == 3600 and .scope == "mcp" and (has("aud") | not)' token -u "agent:$agent" --data-urlencode grant_type=client_credentials --data-urlencode scope=mcp
check 200 '.token_type == "Bearer" and .expires_in == 3600 and .scope == "mcp" and (has("aud") | not)' token -u "reader:$reader" --data-urlencode grant_type=client_credentials --data-urlencode scope=mcp
check 200 '.token_type == "Bearer" and .expires_in == 3600 and .scope == "mcp read"' token -u "reader:$reader" --data-urlencode grant_type=client_credentials --data-urlencode 'scope=mcp read'
check 200 '.token_type == "Bearer" and .expires_in == 3600 and .scope == "mcp"' token -u "both:$both" --data-urlencode grant_type=client_credentials --data-urlencode scope=mcp
check 200 '.token_type == "Bearer" and .expires_in == 3600 and (has("scope") | not)' token -u "alice:$alice" -d grant_type=client_credentials
token=$(jq -er .access_token "$work/response")
kill "$pid"; wait "$pid" || true
pid=
start
check 200 '.active and .client_id == "alice" and .token_type == "Bearer" and .iss == "'"$issuer"'" and (.exp | type == "number") and (has("aud") | not) and (has("scope") | not)' introspect -u "alice:$alice" -d "token=$token"
check 200 '.active and .client_id == "agent" and (has("aud") | not) and (has("scope") | not)' introspect -u "agent:$agent" -d "token=$atoken"
check 200 '. == {"active":false}' introspect -u "bob:$bob" -d "token=$token"
check 200 '. == {"active":false}' introspect -u "api:$api" -d "token=$token"
check 200 '. == {"active":false}' introspect -u "alice:$alice" -d token=unknown
check 401 '.error == "invalid_client"' introspect -d "token=$token"
check 401 '.error == "invalid_client"' introspect -u api:wrong -d "token=$token"
check 400 '.error == "invalid_request"' introspect -u "alice:$alice" -d token_type_hint=access_token
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -c "UPDATE access_tokens SET expires_at=now() WHERE client_id='alice'" >/dev/null
check 200 '. == {"active":false}' introspect -u "alice:$alice" -d "token=$token"
curl -fsS -D "$work/headers" -o "$work/response" "$base/.well-known/oauth-authorization-server"
grep -qi '^content-type: application/json' "$work/headers"
jq -e --arg issuer "$issuer" '
  .issuer == $issuer and
  .token_endpoint == ($issuer + "/token") and
  .introspection_endpoint == ($issuer + "/introspect") and
  .grant_types_supported == ["client_credentials"] and
  .token_endpoint_auth_methods_supported == ["client_secret_basic"] and
  .introspection_endpoint_auth_methods_supported == ["client_secret_basic"] and
  (has("authorization_endpoint") | not) and
  (has("response_types_supported") | not) and
  (has("scopes_supported") | not)
' "$work/response" >/dev/null
check 400 '.error == "invalid_target"' token -u "alice:$alice" --data-urlencode grant_type=client_credentials --data-urlencode resource=https://unknown.example/api
check 400 '.error == "invalid_target"' token -u "alice:$alice" --data-urlencode grant_type=client_credentials --data-urlencode resource=api.example/orders
check 400 '.error == "invalid_target"' token -u "alice:$alice" --data-urlencode grant_type=client_credentials --data-urlencode "resource=${audience}/"
check 400 '.error == "invalid_target"' token -u "alice:$alice" --data-urlencode grant_type=client_credentials --data-urlencode 'resource=https://API.example/orders'
check 400 '.error == "invalid_target"' token -u "alice:$alice" --data-urlencode grant_type=client_credentials --data-urlencode "resource=${audience}#frag"
check 400 '.error == "invalid_target"' token -u "alice:$alice" --data-urlencode grant_type=client_credentials --data-urlencode "resource=${audience}?x=1"
check 400 '.error == "invalid_target"' token -u "alice:$alice" --data-urlencode grant_type=client_credentials --data-urlencode 'resource=https://user:pass@api.example/orders'
check 400 '.error == "invalid_target"' token -u "alice:$alice" -d 'grant_type=client_credentials&resource='
check 400 '.error == "invalid_request"' token -u "alice:$alice" -d "grant_type=client_credentials&resource=${audience}&resource=${audience}"
check 200 '.token_type == "Bearer" and .expires_in == 3600 and (has("aud") | not) and (has("scope") | not)' token -u "alice:$alice" --data-urlencode grant_type=client_credentials --data-urlencode "resource=${audience}"
rtoken=$(jq -er .access_token "$work/response")
kill "$pid"; wait "$pid" || true
pid=
start
check 200 '.active == true and .client_id == "alice" and .aud == "'"$audience"'" and .iss == "'"$issuer"'" and .token_type == "Bearer" and (.exp | type == "number") and (has("scope") | not)' introspect -u "api:$api" -d "token=${rtoken}&token_type_hint=access_token"
check 200 '.active == true and .client_id == "alice" and .aud == "'"$audience"'" and .iss == "'"$issuer"'"' introspect -u "alice:$alice" -d "token=$rtoken"
check 200 '. == {"active":false}' introspect -u "bob:$bob" -d "token=$rtoken"
check 200 '. == {"active":false}' introspect -u "other:$other" -d "token=$rtoken"
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -c "UPDATE access_tokens SET expires_at=now() WHERE audience='${audience}'" >/dev/null
check 200 '. == {"active":false}' introspect -u "api:$api" -d "token=$rtoken"
check 400 '.error == "invalid_target"' token -u "agent:$agent" --data-urlencode grant_type=client_credentials --data-urlencode scope=mcp --data-urlencode resource=https://unknown.example/api
check 200 '.token_type == "Bearer" and .expires_in == 3600 and .scope == "mcp" and (has("aud") | not)' token -u "agent:$agent" --data-urlencode grant_type=client_credentials --data-urlencode scope=mcp --data-urlencode "resource=${audience}"
stoken=$(jq -er .access_token "$work/response")
kill "$pid"; wait "$pid" || true
pid=
start
check 200 '.active == true and .client_id == "agent" and .aud == "'"$audience"'" and .scope == "mcp" and .iss == "'"$issuer"'" and .token_type == "Bearer" and (.exp | type == "number")' introspect -u "api:$api" -d "token=$stoken"
check 200 '.active == true and .client_id == "agent" and .aud == "'"$audience"'" and .scope == "mcp" and .iss == "'"$issuer"'"' introspect -u "agent:$agent" -d "token=$stoken"
check 200 '. == {"active":false}' introspect -u "bob:$bob" -d "token=$stoken"
check 200 '. == {"active":false}' introspect -u "other:$other" -d "token=$stoken"
check 200 '. == {"active":false}' introspect -u "reader:$reader" -d "token=$stoken"
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -c "UPDATE access_tokens SET expires_at=now() WHERE client_id='agent' AND scope='mcp'" >/dev/null
check 200 '. == {"active":false}' introspect -u "api:$api" -d "token=$stoken"
LISTEN_ADDR=127.0.0.1:18082 ISSUER=https://auth.example.com "$work/auvrel" serve &
pid2=$!
for _ in {1..50}; do
  kill -0 "$pid2" || exit 1
  if curl -s -o /dev/null "http://127.0.0.1:18082/token"; then break; fi
  sleep 0.1
done
curl -fsS "http://127.0.0.1:18082/.well-known/oauth-authorization-server" | jq -e '
  .issuer == "https://auth.example.com" and
  .token_endpoint == "https://auth.example.com/token" and
  .introspection_endpoint == "https://auth.example.com/introspect" and
  (has("authorization_endpoint") | not) and
  (has("scopes_supported") | not)
' >/dev/null
kill "$pid2"; wait "$pid2" || true
pid2=
