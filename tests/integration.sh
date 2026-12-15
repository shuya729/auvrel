#!/usr/bin/env bash
set -euo pipefail
: "${TEST_DATABASE_URL:?set TEST_DATABASE_URL to an empty disposable PostgreSQL database}"
export DATABASE_URL="$TEST_DATABASE_URL"
if [[ $(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -tA -c "SELECT (to_regclass('clients') IS NOT NULL OR to_regclass('access_tokens') IS NOT NULL)::text") != false ]]; then
  echo 'refusing to run: TEST_DATABASE_URL must point at an empty database' >&2
  exit 1
fi
# The advisory lock key in the README cleanup SQL must equal revocationLock in main.go.
lock=$(sed -nE 's/^const revocationLock = (0x[0-9a-fA-F]+|[0-9]+)([[:space:]].*)?$/\1/p' main.go)
if [[ -z $lock ]]; then
  echo 'revocationLock not found in main.go' >&2
  exit 1
fi
want=$((lock))
keys=$(grep -oE 'pg_advisory_xact_lock\([0-9]+\)' README.md | tr -dc '0-9\n' || true)
if [[ -z $keys ]]; then
  echo 'README has no pg_advisory_xact_lock(KEY)' >&2
  exit 1
fi
while read -r key; do
  if [[ $key != $want ]]; then
    echo "README lock key $key does not match main.go revocationLock $lock = $want" >&2
    exit 1
  fi
done <<<"$keys"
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
keeper=$("$work/auvrel" create-client keeper)
check 200 '.token_type == "Bearer" and .expires_in == 3600 and (has("aud") | not) and (has("scope") | not)' token -u "keeper:$keeper" -d grant_type=client_credentials
ktoken=$(jq -er .access_token "$work/response")
victim=$("$work/auvrel" create-client victim)
check 200 '.token_type == "Bearer" and .expires_in == 3600 and (has("aud") | not) and (has("scope") | not)' token -u "victim:$victim" --data-urlencode grant_type=client_credentials --data-urlencode "resource=${audience}"
vtoken=$(jq -er .access_token "$work/response")
check 200 '.active == true and .client_id == "victim" and .aud == "'"$audience"'"' introspect -u "api:$api" -d "token=$vtoken"
"$work/auvrel" delete-client victim
check 401 '.error == "invalid_client"' token -u "victim:$victim" -d grant_type=client_credentials
check 200 '. == {"active":false}' introspect -u "api:$api" -d "token=$vtoken"
check 200 '. == {"active":false}' introspect -u "keeper:$keeper" -d "token=$vtoken"
check 200 '.active and .client_id == "keeper" and (has("aud") | not)' introspect -u "keeper:$keeper" -d "token=$ktoken"
if "$work/auvrel" delete-client victim >"$work/cli.out" 2>&1; then
  echo 'deleted client was deleted again' >&2
  exit 1
fi
grep -q 'unknown client' "$work/cli.out"
if "$work/auvrel" delete-client missing-client >"$work/cli.out" 2>&1; then
  echo 'unknown client was deleted' >&2
  exit 1
fi
grep -q 'unknown client' "$work/cli.out"
rotator=$("$work/auvrel" create-client rotator)
check 200 '.token_type == "Bearer" and .expires_in == 3600 and (has("aud") | not) and (has("scope") | not)' token -u "rotator:$rotator" --data-urlencode grant_type=client_credentials --data-urlencode "resource=${audience}"
rtok=$(jq -er .access_token "$work/response")
check 200 '.active == true and .client_id == "rotator" and .aud == "'"$audience"'"' introspect -u "api:$api" -d "token=$rtok"
rotated=$("$work/auvrel" rotate-secret rotator)
if [[ -z "$rotated" || "$rotated" == "$rotator" || "$rotated" == *$'\n'* ]]; then
  echo 'rotate-secret did not print a new secret' >&2
  exit 1
fi
check 401 '.error == "invalid_client"' token -u "rotator:$rotator" -d grant_type=client_credentials
check 200 '. == {"active":false}' introspect -u "api:$api" -d "token=$rtok"
check 200 '.token_type == "Bearer" and .expires_in == 3600 and (has("aud") | not) and (has("scope") | not)' token -u "rotator:$rotated" --data-urlencode grant_type=client_credentials --data-urlencode "resource=${audience}"
ntok=$(jq -er .access_token "$work/response")
check 200 '.active == true and .client_id == "rotator" and .aud == "'"$audience"'"' introspect -u "api:$api" -d "token=$ntok"
check 200 '.active and .client_id == "keeper"' introspect -u "keeper:$keeper" -d "token=$ktoken"
if "$work/auvrel" rotate-secret missing-client >"$work/cli.out" 2>&1; then
  echo 'unknown client was rotated' >&2
  exit 1
fi
grep -q 'unknown client' "$work/cli.out"
shared=https://shared.example/mcp
rs1=$("$work/auvrel" create-client rs1 "$shared")
rs2=$("$work/auvrel" create-client rs2 "$shared")
rs3=$("$work/auvrel" create-client rs3 https://third.example/mcp)
caller=$("$work/auvrel" create-client caller)
plain=$("$work/auvrel" create-client plain)
issue() {
  check 200 '.token_type == "Bearer"' token -u "$1:$2" -d grant_type=client_credentials ${3:+--data-urlencode "resource=$3"}
  jq -er .access_token "$work/response"
}
t_shared=$(issue caller "$caller" "$shared")
t_third=$(issue caller "$caller" https://third.example/mcp)
t_none=$(issue caller "$caller")
t_plain=$(issue plain "$plain" "$shared")
check 200 '.active and .aud == "'"$shared"'"' introspect -u "rs2:$rs2" -d "token=$t_shared"
check 200 '.active and .aud == "https://third.example/mcp"' introspect -u "rs3:$rs3" -d "token=$t_third"
count() { psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -tA -c "$1"; }
# Deleting a client without a resource (NULL audience) removes only its own tokens.
"$work/auvrel" delete-client plain
check 200 '. == {"active":false}' introspect -u "rs2:$rs2" -d "token=$t_plain"
check 200 '.active' introspect -u "rs2:$rs2" -d "token=$t_shared"
check 200 '.active' introspect -u "rs3:$rs3" -d "token=$t_third"
check 200 '.active and (has("aud") | not)' introspect -u "caller:$caller" -d "token=$t_none"
# A failure while revoking the audience tokens leaves both the client and its tokens in place.
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
CREATE FUNCTION refuse_token_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'delete refused'; END $$;
CREATE TRIGGER refuse_token_delete BEFORE DELETE ON access_tokens FOR EACH ROW EXECUTE FUNCTION refuse_token_delete();
SQL
if "$work/auvrel" delete-client rs1 >"$work/cli.out" 2>&1; then
  echo 'delete-client succeeded although the token delete failed' >&2
  exit 1
fi
grep -q 'delete refused' "$work/cli.out"
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
DROP TRIGGER refuse_token_delete ON access_tokens;
DROP FUNCTION refuse_token_delete();
SQL
[[ $(count "SELECT count(*) FROM clients WHERE id='rs1'") == 1 ]]
[[ $(count "SELECT count(*) FROM access_tokens WHERE audience='$shared'") == 1 ]]
check 200 '.active' introspect -u "rs2:$rs2" -d "token=$t_shared"
# Deleting a resource server revokes every token for its audience, whoever holds it or asks.
"$work/auvrel" delete-client rs1
check 401 '.error == "invalid_client"' token -u "rs1:$rs1" -d grant_type=client_credentials
check 200 '. == {"active":false}' introspect -u "rs2:$rs2" -d "token=$t_shared"
check 200 '. == {"active":false}' introspect -u "caller:$caller" -d "token=$t_shared"
[[ $(count "SELECT count(*) FROM access_tokens WHERE audience='$shared'") == 0 ]]
check 200 '.active' introspect -u "rs3:$rs3" -d "token=$t_third"
check 200 '.active and (has("aud") | not)' introspect -u "caller:$caller" -d "token=$t_none"
# A resource server created later with the same audience does not accept the old token.
rs1b=$("$work/auvrel" create-client rs1 "$shared")
check 200 '. == {"active":false}' introspect -u "rs1:$rs1b" -d "token=$t_shared"
t_new=$(issue caller "$caller" "$shared")
check 200 '.active and .aud == "'"$shared"'"' introspect -u "rs1:$rs1b" -d "token=$t_new"
# A token request that has passed its audience check but not yet inserted its token when one of the
# audience's resource servers is deleted does not leave a token behind. An advisory lock holds it there.
race=https://race.example/mcp
"$work/auvrel" create-client rs4 "$race" >/dev/null
rs5=$("$work/auvrel" create-client rs5 "$race")
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
CREATE FUNCTION hold_token() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock_shared(15); RETURN NEW; END $$;
CREATE TRIGGER hold_token BEFORE INSERT ON access_tokens FOR EACH ROW EXECUTE FUNCTION hold_token();
SQL
here="datname = current_database()"
waitfor() {
  for _ in {1..100}; do
    [[ $(count "$1") != 0 ]] && return
    sleep 0.1
  done
  echo "timed out waiting for: $1" >&2
  exit 1
}
PGAPPNAME=hold_token psql "$DATABASE_URL" -c 'SELECT pg_advisory_xact_lock(15), pg_sleep(30)' >/dev/null 2>&1 &
hold=$!
waitfor "SELECT count(*) FROM pg_stat_activity WHERE $here AND application_name = 'hold_token' AND wait_event = 'PgSleep'"
curl -sS -o "$work/race.json" -w '%{http_code}' -u "caller:$caller" --data-urlencode grant_type=client_credentials --data-urlencode "resource=$race" "$base/token" >"$work/race.status" &
request=$!
waitfor "SELECT count(*) FROM pg_stat_activity WHERE $here AND wait_event_type = 'Lock' AND wait_event = 'advisory'"
"$work/auvrel" delete-client rs4 &
deleter=$!
for _ in {1..100}; do
  kill -0 "$deleter" 2>/dev/null || break
  [[ $(count "SELECT count(*) FROM pg_stat_activity WHERE $here AND wait_event_type = 'Lock' AND query LIKE 'DELETE FROM clients%'") != 0 ]] && break
  sleep 0.1
done
count "SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE $here AND application_name = 'hold_token'" >/dev/null
wait "$hold" || true
wait "$request"
wait "$deleter"
[[ $(cat "$work/race.status") == 200 ]]
t_race=$(jq -er .access_token "$work/race.json")
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
DROP TRIGGER hold_token ON access_tokens;
DROP FUNCTION hold_token();
SQL
[[ $(count "SELECT count(*) FROM access_tokens WHERE audience='$race'") == 0 ]]
check 200 '. == {"active":false}' introspect -u "rs5:$rs5" -d "token=$t_race"
# The audience is still registered by rs5, so tokens issued after the deletion are valid.
t_after=$(issue caller "$caller" "$race")
check 200 '.active and .aud == "'"$race"'"' introspect -u "rs5:$rs5" -d "token=$t_after"
# delete-client and rotate-secret take turns, even for unrelated clients. Without that, two resource servers that each
# hold a token for the other's audience deadlock when deleted together: each delete removes its own tokens, then needs
# the other's. A trigger holds the first delete after its own tokens are gone; the others must wait for it.
x1=https://x1.example/mcp
x2=https://x2.example/mcp
x1s=$("$work/auvrel" create-client x1 "$x1")
x2s=$("$work/auvrel" create-client x2 "$x2")
"$work/auvrel" create-client x3 >/dev/null
issue x1 "$x1s" "$x2" >/dev/null
issue x2 "$x2s" "$x1" >/dev/null
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
CREATE FUNCTION hold_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock_shared(16); RETURN NULL; END $$;
CREATE TRIGGER hold_delete AFTER DELETE ON clients FOR EACH STATEMENT EXECUTE FUNCTION hold_delete();
SQL
PGAPPNAME=hold_delete psql "$DATABASE_URL" -c 'SELECT pg_advisory_xact_lock(16), pg_sleep(30)' >/dev/null 2>&1 &
hold=$!
waitfor "SELECT count(*) FROM pg_stat_activity WHERE $here AND application_name = 'hold_delete' AND wait_event = 'PgSleep'"
advisory="FROM pg_stat_activity WHERE $here AND wait_event_type = 'Lock' AND wait_event = 'advisory'"
"$work/auvrel" delete-client x1 >"$work/x1.out" 2>&1 &
d1=$!
waitfor "SELECT count(*) $advisory"
"$work/auvrel" delete-client x2 >"$work/x2.out" 2>&1 &
d2=$!
"$work/auvrel" rotate-secret x3 >"$work/x3.out" 2>&1 &
d3=$!
waitfor "SELECT (count(*) = 3)::int $advisory"
count "SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE $here AND application_name = 'hold_delete'" >/dev/null
wait "$hold" || true
for p in "$d1" "$d2" "$d3"; do
  if ! wait "$p"; then
    cat "$work/x1.out" "$work/x2.out" "$work/x3.out" >&2
    exit 1
  fi
done
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
DROP TRIGGER hold_delete ON clients;
DROP FUNCTION hold_delete();
SQL
[[ $(count "SELECT count(*) FROM clients WHERE id IN ('x1','x2')") == 0 ]]
[[ $(count "SELECT count(*) FROM access_tokens WHERE audience IN ('$x1','$x2')") == 0 ]]
kill "$pid"; wait "$pid" || true
pid=
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
DROP TABLE IF EXISTS access_tokens;
DROP TABLE IF EXISTS clients;
CREATE TABLE clients (
    id text PRIMARY KEY,
    secret_digest bytea NOT NULL CHECK (octet_length(secret_digest) = 32)
);
CREATE TABLE access_tokens (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    client_id text NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);
CREATE INDEX access_tokens_expiry_idx ON access_tokens(expires_at);
INSERT INTO clients (id, secret_digest) VALUES ('legacy', sha256('legacy-secret'::bytea));
INSERT INTO access_tokens (digest, client_id, expires_at) VALUES (sha256('legacy-token'::bytea), 'legacy', now() + interval '1 hour');
SQL
"$work/auvrel" init-db
"$work/auvrel" init-db
[[ $(count "SELECT count(*) FROM pg_indexes WHERE tablename = 'access_tokens' AND indexname = 'access_tokens_client_id_idx'") == 1 ]]
row=$(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -tA -c "SELECT (audience IS NULL)::text, (scopes = '')::text, (secret_digest = sha256('legacy-secret'::bytea))::text FROM clients WHERE id='legacy'")
if [[ "$row" != "true|true|true" ]]; then
  echo "legacy client was not preserved: $row" >&2
  exit 1
fi
row=$(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -tA -c "SELECT count(*)::text, bool_and(audience IS NULL)::text, bool_and(scope IS NULL)::text, bool_and(expires_at > now())::text FROM access_tokens WHERE client_id='legacy'")
if [[ "$row" != "1|true|true|true" ]]; then
  echo "legacy token was not preserved: $row" >&2
  exit 1
fi
start
check 200 '.token_type == "Bearer" and .expires_in == 3600 and (has("scope") | not) and (has("aud") | not)' token -u legacy:legacy-secret -d grant_type=client_credentials
check 400 '.error == "invalid_scope"' token -u legacy:legacy-secret --data-urlencode grant_type=client_credentials --data-urlencode scope=mcp
check 200 '.active and .client_id == "legacy" and .token_type == "Bearer" and .iss == "'"$issuer"'" and (has("aud") | not) and (has("scope") | not)' introspect -u legacy:legacy-secret --data-urlencode token=legacy-token
kill "$pid"; wait "$pid" || true
pid=
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
DROP TABLE IF EXISTS access_tokens;
DROP TABLE IF EXISTS clients;
CREATE TABLE clients (
    id text PRIMARY KEY,
    secret_digest bytea NOT NULL,
    audience integer
);
CREATE TABLE access_tokens (
    digest bytea PRIMARY KEY,
    client_id text NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);
SQL
if "$work/auvrel" init-db >"$work/cli.out" 2>&1; then
  echo 'incompatible schema was upgraded' >&2
  exit 1
fi
grep -q 'incompatible schema' "$work/cli.out"
count=$(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -tA -c "SELECT count(*) FROM information_schema.columns WHERE table_name='clients' AND column_name='scopes'")
if [[ "$count" != "0" ]]; then
  echo "incompatible upgrade was committed: scopes=$count" >&2
  exit 1
fi
count=$(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -tA -c "SELECT data_type FROM information_schema.columns WHERE table_name='clients' AND column_name='audience'")
if [[ "$count" != "integer" ]]; then
  echo "incompatible audience column was changed: $count" >&2
  exit 1
fi
count=$(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -tA -c "SELECT count(*) FROM information_schema.columns WHERE table_name='access_tokens' AND column_name='scope'")
if [[ "$count" != "0" ]]; then
  echo "incompatible upgrade was committed: scope=$count" >&2
  exit 1
fi
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
DROP TABLE IF EXISTS access_tokens;
DROP TABLE IF EXISTS clients;
CREATE TABLE clients (
    id text PRIMARY KEY,
    secret_digest bytea NOT NULL CHECK (octet_length(secret_digest) = 32),
    audience text,
    scopes text NOT NULL DEFAULT ''
);
CREATE TABLE access_tokens (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    client_id text NOT NULL REFERENCES clients(id) ON DELETE RESTRICT,
    expires_at timestamptz NOT NULL,
    audience text,
    scope text
);
CREATE INDEX access_tokens_expiry_idx ON access_tokens(expires_at);
SQL
if "$work/auvrel" init-db >"$work/cli.out" 2>&1; then
  echo 'foreign key without cascade was accepted' >&2
  exit 1
fi
grep -q 'ON DELETE CASCADE' "$work/cli.out"
del=$(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -tA -c "SELECT confdeltype FROM pg_constraint WHERE conrelid = 'access_tokens'::regclass AND contype = 'f'")
if [[ "$del" != "r" ]]; then
  echo "restrict foreign key was changed: $del" >&2
  exit 1
fi
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -c "DROP TABLE IF EXISTS access_tokens; DROP TABLE IF EXISTS clients;" >/dev/null
