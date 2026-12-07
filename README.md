# Auvrel

Open-source auth for humans and agents.

The first release is a Go authorization server for confidential machine clients. An operator provisions a client, the client exchanges its secret for an opaque bearer token, and the same client can check whether that token is active. PostgreSQL persists SHA-256 digests of randomly generated 256-bit credentials. Tokens expire after one hour.

## Run locally

Install Go 1.22 or later and create an empty PostgreSQL database owned by your database user. From the repository root:

```sh
go build -o ./auvrel .
export DATABASE_URL='postgres://localhost/auvrel?sslmode=disable'
./auvrel init-db
CLIENT_SECRET=$(./auvrel create-client worker)
./auvrel serve &
```

Run init-db once per database. Save each generated client secret when provisioning it.

```sh
TOKEN=$(curl -fsS -u "worker:$CLIENT_SECRET" -d grant_type=client_credentials \
  http://127.0.0.1:8080/token | jq -er .access_token)
curl -fsS -u "worker:$CLIENT_SECRET" -d "token=$TOKEN" \
  http://127.0.0.1:8080/introspect
```

The response includes active, client_id, token_type and exp (Unix seconds). Unknown, expired and other clients' tokens yield `{"active":false}`. This initial grant has no scopes. The protocol references are [OAuth 2.0 client credentials](https://www.rfc-editor.org/rfc/rfc6749#section-4.4) and [token introspection](https://www.rfc-editor.org/rfc/rfc7662#section-2).

The default listener is 127.0.0.1:8080. Terminate HTTPS at a reverse proxy before exposing either endpoint to remote callers. Set LISTEN_ADDR to change the binding. Use a verified TLS connection for remote PostgreSQL. Expired rows can be pruned with `DELETE FROM access_tokens WHERE expires_at <= now()`.

## Verify

Set TEST_DATABASE_URL to a separate empty PostgreSQL database and run `tests/integration.sh`. The script requires Go, Bash, curl, jq and psql. It exercises client authentication, token issuance, introspection after a server restart, client isolation and expiration.

## License

MIT
