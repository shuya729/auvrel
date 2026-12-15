# Auvrel

Open-source auth for humans and agents.

Auvrel is a small Go authorization server for confidential machine clients, backed by PostgreSQL. An operator provisions a client and each resource server that will accept its tokens. The client exchanges its secret for an opaque bearer token. The resource server checks that token with its own secret. PostgreSQL stores SHA-256 digests of the randomly generated 256-bit secrets and tokens. Tokens expire after one hour.

## Run locally

Install Go 1.22 or later and create an empty PostgreSQL database owned by your database user. From the repository root:

```sh
go build -o ./auvrel .
export DATABASE_URL='postgres://localhost/auvrel?sslmode=disable'
./auvrel init-db
CLIENT_SECRET=$(./auvrel create-client worker)
API_SECRET=$(./auvrel create-client api https://api.example/orders)
./auvrel serve &
```

Point `DATABASE_URL` at your own PostgreSQL and adjust the host, port, database, and credentials. This example uses host `localhost`, database `auvrel`, and no user or password. With no port in the URL, lib/pq uses its default, 5432, unless `PGPORT` is set.

Run init-db before creating a client. Running it again is safe, including on a database created by an older auvrel; see Operations. Save each generated secret when you create a client. If the next argument is an absolute `http` or `https` [resource](https://www.rfc-editor.org/rfc/rfc8707) URI with no userinfo, query, or fragment, it is the audience: that client may introspect tokens issued for that exact URI. Arguments after the audience, or every argument when there is no audience, are scopes the client may request. `./auvrel create-client agent mcp` allows `mcp` and registers no resource. A scope cannot contain `://`.

```sh
curl -fsS http://127.0.0.1:8080/.well-known/oauth-authorization-server

TOKEN=$(curl -fsS -u "worker:$CLIENT_SECRET" \
  --data-urlencode grant_type=client_credentials \
  --data-urlencode resource=https://api.example/orders \
  http://127.0.0.1:8080/token | jq -er .access_token)

curl -fsS -u "api:$API_SECRET" --data-urlencode "token=$TOKEN" \
  http://127.0.0.1:8080/introspect
```

The metadata document lists the issuer, token endpoint, introspection endpoint, `grant_types_supported` of `client_credentials`, and `client_secret_basic` for both endpoints. It has no `authorization_endpoint` and no `scopes_supported`. The introspection response has `active` true, `client_id` `worker`, `aud` `https://api.example/orders`, `iss`, `token_type`, and `exp` (Unix seconds).

`aud` is the resource URI from the token request, matched exactly: scheme, host, port, and path. `https://api.example/orders` and `https://api.example/orders/` are different resources. Register the resource server before requesting tokens for it. A malformed, query-bearing, or unregistered `resource` returns `invalid_target`.

A resource server registered for another audience, and any other client, gets `{"active":false}` — the same body as an unknown or expired token. The client the token was issued to can still introspect it. Missing or wrong client credentials get `401`. A token request may omit `resource`; only the issuing client can introspect that token. Any provisioned client may request a token for any registered audience. The audience limits which resource server will accept the token. It is not a per-client allow list.

`scope` on the token request is a space-separated list of case-sensitive scope tokens ([RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3)). Each token must be on that client's allow-list. An empty, repeated, or otherwise malformed value, or any token the client was not given, returns `invalid_scope` and no token is issued. The granted scope is the requested list in the requested order, not the whole allow-list. It is the `scope` string in the token response and, when the token is active, in the introspection response.

Omitting `scope` uses a pre-defined default of no scope. The token is issued, and both responses leave `scope` out. An empty `scope=` is malformed and returns `invalid_scope`. A client created with no scope arguments still works this way: omitting `scope` succeeds, and sending one returns `invalid_scope`.

`scopes_supported` is omitted from metadata. Scopes are an allow-list on each client, not one set this server grants to every client. [RFC 8414 §2](https://www.rfc-editor.org/rfc/rfc8414#section-2) makes the claim optional, and [§3.2](https://www.rfc-editor.org/rfc/rfc8414#section-3.2) requires an empty array to be left out.

The protocol references are [client credentials](https://www.rfc-editor.org/rfc/rfc6749#section-4.4), [access token scope](https://www.rfc-editor.org/rfc/rfc6749#section-3.3), [token introspection](https://www.rfc-editor.org/rfc/rfc7662), [resource indicators](https://www.rfc-editor.org/rfc/rfc8707), and [authorization server metadata](https://www.rfc-editor.org/rfc/rfc8414).

The default listener is `127.0.0.1:8080`. Set `LISTEN_ADDR` to change it. The default issuer is that address with an `http` scheme, which is what local metadata advertises. Set `ISSUER` to the public origin (for example `https://auth.example.com`) when a reverse proxy terminates TLS. `ISSUER` must be an absolute `http` or `https` URL with no path, query, or fragment. Use a verified TLS connection for remote PostgreSQL.

## Operations

`init-db` creates the schema. To upgrade a database created by an older auvrel, back up the database, stop the old server, and run `init-db` with the new binary before starting the new server. If `init-db` runs while the old server is still serving requests, in-flight `/token` requests can return 500, and `init-db` can fail with `pq: deadlock detected`, sometimes several times in a row. It then rolls back and leaves the database unchanged, so run it again, and stop the old server if it keeps failing. On a database that does not have the `access_tokens(client_id)` index yet, `init-db` can succeed on its first run while requests in flight during it still fail. A new server on the old schema returns 500 at `/token`. Running `init-db` again is safe when each run finishes before the next starts, and it keeps existing clients and tokens; do not run it concurrently. The upgrade adds any missing columns in one transaction. If the database cannot be upgraded, `init-db` stops with an error and leaves the database unchanged. The check covers the columns auvrel uses and the cascading foreign key. It detects a removed primary key on `clients`, because dropping it also drops the foreign key. It does not detect every change: for example an extra `NOT NULL` column without a default, a removed primary key on `access_tokens`, or a `clients` primary key replaced by a unique constraint with the foreign key added back. `init-db` succeeds on such a database, and an extra column can make later inserts fail (a 500 at `/token`). Do not change auvrel's tables by hand, except with the SQL in this section.

`init-db` runs in one transaction and stops after 10 seconds. On a database created by an auvrel from before the index on `access_tokens(client_id)`, it builds that index. A plain build takes a lock that makes `/token` wait until the build ends, and the build time grows with the table. In one test, a table of 20 million tokens over 10,000 client ids took 12.5 seconds to index (PostgreSQL 17, default `maintenance_work_mem`), so `init-db` failed every time. If the token table has several million rows or more, build the index yourself before running `init-db`, as the database owner, with `CREATE INDEX CONCURRENTLY`. Unlike `init-db`, it is not subject to that 10-second limit, except through a `statement_timeout` set for your database or role (check with `SHOW statement_timeout`). The command below sets it to 0 for its own session, and `/token` keeps working while it runs, although it takes longer than a plain build. `init-db` then sees the index and skips it:

```sh
psql "$DATABASE_URL" -c 'SET statement_timeout = 0' -c 'CREATE INDEX CONCURRENTLY access_tokens_client_id_idx ON access_tokens(client_id)'
./auvrel init-db
```

Keep both `-c` options in one `psql` command, because `SET` only lasts for its own session, and do not pass `-1`, because `CREATE INDEX CONCURRENTLY` cannot run inside a transaction block. If it fails or is cancelled, PostgreSQL leaves an invalid index under the same name. `init-db` skips it because the name exists, and queries never use it. Check with `SELECT indisvalid FROM pg_index WHERE indexrelid = 'access_tokens_client_id_idx'::regclass`. If the result is `f`, run `DROP INDEX CONCURRENTLY access_tokens_client_id_idx`, then create the index again with the same `psql` command as above. Do not use `init-db` to recreate it: `init-db` would build it with a plain `CREATE INDEX`, which is subject to the 10-second limit and makes `/token` wait.

If `init-db` fails with `pq: canceling statement due to user request`, it ran out of its 10 seconds and cancelled itself. The transaction was rolled back and the database is unchanged, so running it again is safe, but it fails again for the same reason. The usual cause is the index build above: create the index with `CREATE INDEX CONCURRENTLY` as shown, then run `init-db` again. The other cause is another session holding a lock on `access_tokens` or `clients`, such as an open transaction that has read or written them, even a plain `SELECT`. Wait for it to finish and run `init-db` again.

Run `init-db` and the client commands as the database owner, as in the example above. If `serve` connects as a separate role, grant it `SELECT` and `UPDATE` on `clients`, and `SELECT` and `INSERT` on `access_tokens`. `UPDATE` on `clients` is needed because a token request with a `resource` locks the resource servers' rows with `FOR SHARE`. Without it, such a request returns 500, while requests without a `resource` still work.

A client row from before audiences and scopes were stored has no audience and an empty scope allow-list, the same as `create-client` with no resource and no scopes. That client can still request a token by omitting `scope`. A request that sends `scope` is rejected. A token from before those columns existed has no audience and no scope.

`./auvrel delete-client ID` removes that client. Tokens issued to it are removed with the client, so introspection returns `{"active":false}` for them, including when a resource server asks again. If the client has a resource (it is a resource server), every token issued for that resource URI is removed too, whichever client holds it and whichever client introspects it. A token request for that URI that runs at the same time either finishes first, and its token is removed with the others, or waits until the deletion commits and then gets `400 invalid_target` (or a new token, if another client still has that resource registered). Deleting a resource server and creating one again with the same URI therefore never accepts a token issued before the deletion committed. While `delete-client` or `rotate-secret` runs for a resource server, token requests for its URI wait for it to finish. `delete-client` and `rotate-secret` take one lock per database, so concurrent runs take turns, even for unrelated clients. Clients that share the URI also see those tokens as inactive, and they can request a new token for it while any client still has that resource registered. A client without a resource loses only its own tokens. The tokens and the client are removed in one transaction. `POST /token` with the deleted client's secret returns 401. An unknown id exits non-zero and changes nothing.

`./auvrel rotate-secret ID` prints a new secret, in the same form as `create-client`, and forgets the old one. Tokens that client already holds are removed. The old secret is no longer trusted, so a token minted with it must not stay active for the rest of the hour. The old secret then receives 401 at `/token`, and the new secret receives a token as usual. Request a new token after rotating. An unknown id exits non-zero and changes nothing. A token request that authenticated with the old secret while the rotation is committing can still complete, and that token stays valid until it expires (a window of milliseconds); `delete-client` during an in-flight request may return 500 instead of 401.

Expired tokens are already inactive at introspection. Delete the rows with the following. The first statement takes the same lock as `delete-client` and `rotate-secret`, so the cleanup waits for them instead of deadlocking with them:

```sql
BEGIN;
SELECT pg_advisory_xact_lock(107157126276460);
DELETE FROM access_tokens WHERE expires_at < now();
COMMIT;
```

## Use with an MCP server

Register the MCP server with its resource URL, the URL clients call, and register the caller with the scopes that server declares. Official MCP clients send `scope=mcp` when the server lists the scope `mcp`.

```sh
MCP_SECRET=$(./auvrel create-client mcp-server https://mcp.example/mcp)
AGENT_SECRET=$(./auvrel create-client agent mcp)

TOKEN=$(curl -fsS -u "agent:$AGENT_SECRET" \
  --data-urlencode grant_type=client_credentials \
  --data-urlencode resource=https://mcp.example/mcp \
  --data-urlencode scope=mcp \
  http://127.0.0.1:8080/token | jq -er .access_token)
```

The MCP server checks bearer tokens with `POST /introspect`, authenticating as `mcp-server` with HTTP Basic. `{"active":false}` rejects the token. On `active` true, pass `aud` to the SDK as the token's resource, split `scope` on spaces for its scopes, and pass `exp`. Turn on the SDK's audience check so the resource must equal this server's resource URL. `iss` is auvrel's issuer.

The MCP client needs its client id, client secret, and auvrel's issuer. Always set the issuer (Go `Issuer` in the go-sdk `ClientCredentialsHandler` configuration, Python `issuer`, TypeScript `expectedIssuer`) to the `issuer` value from `/.well-known/oauth-authorization-server`. An MCP server can advertise a different authorization server in its protected-resource metadata, including a malicious one. Setting the issuer is the defense. Measured with a recording fake MCP server and a fake attacker authorization server, for the release Python SDK `mcp` 2.3.0 and TypeScript SDK 2.4.0 and 2.5.0, checked 2026-12-09: with the issuer omitted, both SDKs can send the client secret to the MCP server's own `POST /token` or to whatever authorization server that metadata names. On Python `mcp` 2.3.0 this includes the case where the metadata names auvrel: the SDK rejects auvrel's metadata and falls back to sending the secret to the MCP server's `/token`. With the issuer set, nothing was sent. The Go SDK `github.com/modelcontextprotocol/go-sdk` v1.9.1 `ClientCredentialsHandler`, measured the same way on 2026-12-09, behaves alike: with `Issuer` omitted, it sends the client secret to whatever authorization server the protected-resource metadata names, or to the MCP server's own `POST /token` when the MCP server publishes no protected-resource metadata; with `Issuer` set, nothing was sent in those cases. See [Where the secret goes](docs/mcp.md#where-the-secret-goes) in the MCP client guide.

On Python `mcp` 2.3.0 with the issuer omitted, the SDK emits `` MCPDeprecationWarning: Omitting `issuer` is deprecated and it will be required in 3.0. Without it, the MCP server decides which authorization server receives this client's credentials; pass issuer=<your authorization server's issuer URL> so they are only ever sent there. `` That warning was observed for all three protected-resource metadata configurations (metadata naming auvrel, metadata with no `authorization_servers`, and metadata naming an attacker authorization server). Metadata that sets `authorization_servers` to auvrel is fetched and rejected (missing `authorization_endpoint`); the SDK then falls back to the MCP server's `POST /token` without raising an error (the fallback itself is not reported, beyond that deprecation warning) and sends `Authorization: Basic` with the client id and secret. Metadata with no `authorization_servers` sends the secret to the MCP server's `/token`. Metadata that names another authorization server sends the secret to that server's `/token`. With `issuer` set, Python stops during metadata discovery and sends nothing, whether the metadata names auvrel or another server. On TypeScript SDK 2.4.0 and 2.5.0, checked 2026-12-09, metadata that names auvrel stops at metadata validation with a `ZodError` and sends nothing, whether `expectedIssuer` is omitted or set. With `expectedIssuer` omitted, metadata that lists no `authorization_servers` sends the secret to the MCP server's `/token`, and metadata that names another authorization server sends the secret there. With `expectedIssuer` set, metadata that names a different server sends nothing (`AuthorizationServerMismatchError`).

[python-sdk#3850](https://github.com/modelcontextprotocol/python-sdk/issues/3850) (open as of 2026-12-09) reports a similar issue on fastmcp 4.1.2: `ClientCredentialsOAuthProvider` without `issuer=` posts to the token endpoint named in the protected resource's own metadata, so a server can point it at any authorization server it likes, and passing `issuer=` rejects it before the token call. That report says 4.1.1 has no `issuer` argument, so the check cannot be exercised there, and that the deprecation warning says the argument will be required in 3.0, while the default until then is still to follow the server. [typescript-sdk#3033](https://github.com/modelcontextprotocol/typescript-sdk/issues/3033) (open as of 2026-12-09) reports that `ClientCredentialsProvider` cannot sign in to an authorization server whose RFC 8414 metadata omits `authorization_endpoint`; the report checked `@modelcontextprotocol/client` 2.3.1 and `@modelcontextprotocol/sdk` 1.32.1. The fix in [typescript-sdk#3034](https://github.com/modelcontextprotocol/typescript-sdk/pull/3034) was an open, unmerged draft as of 2026-12-09.

Auvrel omits `authorization_endpoint`. [RFC 8414 §2](https://www.rfc-editor.org/rfc/rfc8414#section-2) requires `authorization_endpoint` only when a supported grant uses the authorization endpoint. Auvrel supports only `client_credentials`, so it omits the field. It does not publish a stand-in URL. Because auvrel omits `authorization_endpoint`, neither release's client-credentials provider (Python `mcp` 2.3.0 `ClientCredentialsOAuthProvider`, TypeScript SDK 2.4.0 and 2.5.0 `ClientCredentialsProvider`, checked 2026-12-09) accepts its metadata, so neither provider can currently get a token from auvrel without a patched SDK. [docs/mcp.md](docs/mcp.md) shows three routes, tested on 2026-12-09, that call an auvrel-protected MCP server with released SDKs and an unchanged auvrel: Go SDK v1.9.1 `ClientCredentialsHandler`, and hand-written token providers for Python `mcp` 2.3.0 and TypeScript `@modelcontextprotocol/client` 2.5.0.

## Verify

Set `TEST_DATABASE_URL` to a separate empty PostgreSQL database and run `tests/integration.sh`. The script requires Go, Bash, curl, jq, and psql. It exercises client authentication, token issuance, introspection after a server restart, client isolation, expiration, resource-server introspection, audience binding, scope allow-lists, metadata, client deletion, secret rotation, and upgrading a database created by the original schema.

## License

MIT
