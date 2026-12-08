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

Run init-db once per empty database. Save each generated secret when you create a client. The optional second argument is the [resource](https://www.rfc-editor.org/rfc/rfc8707) this client represents: an absolute `http` or `https` URI with no userinfo, query, or fragment. That client may introspect tokens issued for that exact URI. Omit it for a client that only requests tokens.

```sh
curl -fsS http://127.0.0.1:8080/.well-known/oauth-authorization-server

TOKEN=$(curl -fsS -u "worker:$CLIENT_SECRET" \
  --data-urlencode grant_type=client_credentials \
  --data-urlencode resource=https://api.example/orders \
  http://127.0.0.1:8080/token | jq -er .access_token)

curl -fsS -u "api:$API_SECRET" --data-urlencode "token=$TOKEN" \
  http://127.0.0.1:8080/introspect
```

The metadata document lists the issuer, token endpoint, introspection endpoint, `grant_types_supported` of `client_credentials`, and `client_secret_basic` for both endpoints. The introspection response has `active` true, `client_id` `worker`, `aud` `https://api.example/orders`, `iss`, `token_type`, and `exp` (Unix seconds).

`aud` is the resource URI from the token request, matched exactly: scheme, host, port, and path. `https://api.example/orders` and `https://api.example/orders/` are different resources. Register the resource server before requesting tokens for it. A malformed, query-bearing, or unregistered `resource` returns `invalid_target`.

A resource server registered for another audience, and any other client, gets `{"active":false}` — the same body as an unknown or expired token. The client the token was issued to can still introspect it. Missing or wrong client credentials get `401`. A token request may omit `resource`; only the issuing client can introspect that token. Sending `scope` returns `invalid_scope`. Any provisioned client may request a token for any registered audience. The audience limits which resource server will accept the token. It is not a per-client allow list.

The protocol references are [client credentials](https://www.rfc-editor.org/rfc/rfc6749#section-4.4), [token introspection](https://www.rfc-editor.org/rfc/rfc7662), [resource indicators](https://www.rfc-editor.org/rfc/rfc8707), and [authorization server metadata](https://www.rfc-editor.org/rfc/rfc8414).

The default listener is `127.0.0.1:8080`. Set `LISTEN_ADDR` to change it. The default issuer is that address with an `http` scheme, which is what local metadata advertises. Set `ISSUER` to the public origin (for example `https://auth.example.com`) when a reverse proxy terminates TLS. `ISSUER` must be an absolute `http` or `https` URL with no path, query, or fragment. Use a verified TLS connection for remote PostgreSQL. Expired rows can be pruned with `DELETE FROM access_tokens WHERE expires_at <= now()`.

## Verify

Set `TEST_DATABASE_URL` to a separate empty PostgreSQL database and run `tests/integration.sh`. The script requires Go, Bash, curl, jq, and psql. It exercises client authentication, token issuance, introspection after a server restart, client isolation, expiration, resource-server introspection, audience binding, and metadata.

## License

MIT
