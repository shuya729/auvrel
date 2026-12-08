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

Run init-db once per empty database. Save each generated secret when you create a client. If the next argument is an absolute `http` or `https` [resource](https://www.rfc-editor.org/rfc/rfc8707) URI with no userinfo, query, or fragment, it is the audience: that client may introspect tokens issued for that exact URI. Arguments after the audience, or every argument when there is no audience, are scopes the client may request. `./auvrel create-client agent mcp` allows `mcp` and registers no resource. A scope cannot contain `://`.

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

The default listener is `127.0.0.1:8080`. Set `LISTEN_ADDR` to change it. The default issuer is that address with an `http` scheme, which is what local metadata advertises. Set `ISSUER` to the public origin (for example `https://auth.example.com`) when a reverse proxy terminates TLS. `ISSUER` must be an absolute `http` or `https` URL with no path, query, or fragment. Use a verified TLS connection for remote PostgreSQL. Expired rows can be pruned with `DELETE FROM access_tokens WHERE expires_at <= now()`.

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

The MCP client needs its client id, client secret, and auvrel's issuer. Always set the issuer (Python `issuer`, TypeScript `expectedIssuer`) to the `issuer` value from `/.well-known/oauth-authorization-server`. Otherwise the client secret can be sent to the MCP server. With the release Python SDK `mcp` 2.3.0, omitting the issuer emits a deprecation warning, and the SDK then sends the token request to the MCP server's own `POST /token`. That request carries `Authorization: Basic` with the client id and the client secret auvrel issued, so the secret reaches the MCP server. With the issuer set, that SDK stops at metadata discovery (`No authorization server metadata discovered for configured issuer`) and sends no token request. TypeScript SDK 2.4.0 stops at metadata validation (`authorization_endpoint`, `response_types_supported`) with or without `expectedIssuer`.

Auvrel omits `authorization_endpoint`, and both current SDKs require it. [RFC 8414 §2](https://www.rfc-editor.org/rfc/rfc8414#section-2) requires `authorization_endpoint` only when a supported grant uses the authorization endpoint. Auvrel supports only `client_credentials`, so it omits the field. It does not publish a stand-in URL. The TypeScript SDK requires the field anyway: [typescript-sdk#3033](https://github.com/modelcontextprotocol/typescript-sdk/issues/3033) is open, and the fix in [typescript-sdk#3034](https://github.com/modelcontextprotocol/typescript-sdk/pull/3034) was still an unmerged draft on 2026-12-08. Python SDK `mcp` 2.3.0 (the current release) requires `authorization_endpoint` on `OAuthMetadata` in `src/mcp/shared/auth.py`, and the `main` branch did too on that date. No upstream Python issue for that check was found.

## Verify

Set `TEST_DATABASE_URL` to a separate empty PostgreSQL database and run `tests/integration.sh`. The script requires Go, Bash, curl, jq, and psql. It exercises client authentication, token issuance, introspection after a server restart, client isolation, expiration, resource-server introspection, audience binding, scope allow-lists, and metadata.

## License

MIT
