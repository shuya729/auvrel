# Calling an auvrel-protected MCP server

The released Python and TypeScript SDK client-credentials providers do not accept auvrel's metadata (see the README). This page shows three routes that do work with released official MCP SDKs and an unchanged auvrel:

| Route | Package (source) | What you write |
|---|---|---|
| Go | `github.com/modelcontextprotocol/go-sdk` v1.9.1 (Go module proxy) | configuration only: `extauth.ClientCredentialsHandler` |
| Python | `mcp` 2.3.0 (PyPI) | a hand-written `httpx2.Auth` (about 20 lines) |
| TypeScript | `@modelcontextprotocol/client` 2.5.0 (npm) | a hand-written `AuthProvider` (about 15 lines) |

Everything below was run on 2026-12-09 (JST) against the auvrel code at commit `98c6974`. The Go route (steps 1, 2, and 3a) was run again on 2026-12-09 (JST) against the code of pull request #6 (commit `3162965`), which adds `delete-client` and `rotate-secret` and changes `init-db`. Versions actually run: Go 1.27.3, Python 3.13.5, Node.js 24.22.1, and PostgreSQL 17.12, on loopback HTTP. Requirements: Go 1.25 or later (required by go-sdk v1.9.1), Python 3.10 or later (required by `mcp` 2.3.0), Node.js 20 or later (required by the client package), `curl`, `jq`, and PostgreSQL (step 1 also needs the client tools `dropdb` and `createdb`, which come with `psql`). These minimum versions come from package metadata (go-sdk's `go.mod`, `mcp`'s `requires_python` on PyPI, and the client package's `engines` on npm); they were not run. Other SDK versions are not covered here; see [Other versions](#other-versions).

## 1. Start auvrel

From the repository root. The steps create the database `auvrel_mcp` (dropping it first if it exists) and point `DATABASE_URL` at it:

```sh
go build -o ./auvrel .
dropdb --if-exists auvrel_mcp && createdb auvrel_mcp || echo 'STOP: cannot recreate auvrel_mcp; if demo servers from an earlier run are still running, run kill $(jobs -p) in the shell that started them, then start step 1 again from the repository root'
export DATABASE_URL='postgres://localhost/auvrel_mcp?sslmode=disable'
./auvrel init-db
export MCP_SECRET=$(./auvrel create-client mcp-server http://127.0.0.1:8000/mcp)
AGENT_SECRET=$(./auvrel create-client agent mcp)
[ -n "$MCP_SECRET" ] && [ -n "$AGENT_SECRET" ] || echo 'STOP: a client secret is empty; read the error above, and if demo servers from an earlier run are still running, run kill $(jobs -p) in the shell that started them, then start step 1 again from the repository root'
curl -fs -o /dev/null http://127.0.0.1:8080/.well-known/oauth-authorization-server && echo 'STOP: a server from an earlier run is still answering on port 8080; run kill $(jobs -p) in the shell that started it'
./auvrel serve &
until curl -fs -o /dev/null http://127.0.0.1:8080/.well-known/oauth-authorization-server; do sleep 0.2; done
export AUVREL_ISSUER=http://127.0.0.1:8080 MCP_URL=http://127.0.0.1:8000/mcp
export CLIENT_ID=agent CLIENT_SECRET=$AGENT_SECRET
AUVREL=$PWD/auvrel
mkdir -p ../auvrel-mcp-demo/go ../auvrel-mcp-demo/py ../auvrel-mcp-demo/ts
cd ../auvrel-mcp-demo
```

If your PostgreSQL user, host, or port differs from the defaults, set `PGUSER`, `PGHOST`, and `PGPORT` (they apply to `dropdb` and `createdb`), and put the same values in `DATABASE_URL`; with no port in the URL, lib/pq uses 5432 unless `PGPORT` is set (see the README).

To start over, stop the demo servers (`kill $(jobs -p)` in the shell that started them) and go back to the repository root (`cd ../auvrel` from `auvrel-mcp-demo`), then run the steps again; step 1 drops and recreates `auvrel_mcp`. Checked 2026-12-09 in an interactive bash: rerun this way, all three routes succeeded again; `go mod init` in step 3a printed `go.mod already exists` and the Go client still succeeded. If the demo servers are still running, `dropdb` fails with `database "auvrel_mcp" is being accessed by other users` and its `STOP` line appears. The later commands still run: `create-client` fails with `duplicate key value violates unique constraint "clients_pkey"`, the `STOP` lines for the empty secret and for port 8080 appear, and the new `auvrel serve` fails with `bind: address already in use`. Do not continue past a `STOP` line: stop the servers as above and start step 1 again from the repository root. If you rerun step 1 from `auvrel-mcp-demo` instead of the repository root, `go build` fails (`go.mod file not found`) and the readiness loop in step 1 keeps waiting.

`mcp-server` is the MCP server's resource client (audience `http://127.0.0.1:8000/mcp`). `agent` is the MCP client, allowed the scope `mcp`. `AUVREL_ISSUER` must equal the `issuer` in `$AUVREL_ISSUER/.well-known/oauth-authorization-server`. The remaining steps run in `auvrel-mcp-demo`, next to the repository, in the same shell.

## 2. Start a test MCP server

A minimal MCP server built with the official Python SDK. It checks each bearer token with auvrel's `POST /introspect`, requires the audience `http://127.0.0.1:8000/mcp` and the scope `mcp`, and has one tool, `whoami`. Its protected-resource metadata names auvrel as the authorization server.

Save as `py/server.py`:

```python
# Minimal MCP server protected by auvrel tokens (official Python SDK mcp 2.3.0).
import logging, os
import httpx2, uvicorn
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer

ISSUER, MCP_URL = os.environ["AUVREL_ISSUER"], os.environ["MCP_URL"]
RS_ID, RS_SECRET = "mcp-server", os.environ["MCP_SECRET"]
logging.disable(logging.INFO)  # keep the demo output short

class AuvrelIntrospection:
    async def verify_token(self, token: str) -> AccessToken | None:
        async with httpx2.AsyncClient(timeout=5) as c:
            r = await c.post(f"{ISSUER}/introspect", data={"token": token}, auth=(RS_ID, RS_SECRET))
        d = r.json() if r.status_code == 200 else {}
        if not d.get("active"):
            return None
        return AccessToken(token=token, client_id=d["client_id"], scopes=d.get("scope", "").split(),
                           expires_at=d.get("exp"), resource=d.get("aud"))

mcp = MCPServer("auvrel-demo", token_verifier=AuvrelIntrospection(), auth=AuthSettings(
    issuer_url=ISSUER, resource_server_url=MCP_URL, validate_token_resource=True, required_scopes=["mcp"]))

@mcp.tool()
def whoami() -> str:
    return "hello from protected MCP server"

uvicorn.run(mcp.streamable_http_app(), host="127.0.0.1", port=8000, log_level="warning")
```

```sh
python3 -m venv py/.venv
py/.venv/bin/pip install -q mcp==2.3.0
curl -fs -o /dev/null http://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp && echo 'STOP: a server from an earlier run is still answering on port 8000; run kill $(jobs -p) in the shell that started it'
py/.venv/bin/python py/server.py &
until curl -fs -o /dev/null http://127.0.0.1:8000/.well-known/oauth-protected-resource/mcp; do sleep 0.2; done
```

If a readiness loop (here or in step 1) never finishes, press Ctrl-C and check the server's error output.

## 3a. Go: `ClientCredentialsHandler`

Save as `go/main.go`:

```go
// Official Go SDK v1.9.1: extauth.ClientCredentialsHandler, configuration only.
package main

import (
	"context"
	"log"
	"os"

	"github.com/modelcontextprotocol/go-sdk/auth/extauth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

func main() {
	h, err := extauth.NewClientCredentialsHandler(&extauth.ClientCredentialsHandlerConfig{
		Credentials: &oauthex.ClientCredentials{
			ClientID:         os.Getenv("CLIENT_ID"),
			ClientSecretAuth: &oauthex.ClientSecretAuth{ClientSecret: os.Getenv("CLIENT_SECRET")},
			Issuer:           os.Getenv("AUVREL_ISSUER"), // always set it; see "Where the secret goes" in docs/mcp.md
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	client := mcp.NewClient(&mcp.Implementation{Name: "auvrel-demo", Version: "0"}, nil)
	s, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: os.Getenv("MCP_URL"), OAuthHandler: h}, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer s.Close()
	tools, err := s.ListTools(ctx, nil)
	if err != nil {
		log.Fatal(err)
	}
	for _, t := range tools.Tools {
		log.Println("tool:", t.Name)
	}
	res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"})
	if err != nil {
		log.Fatal(err)
	}
	log.Println("call:", res.Content[0].(*mcp.TextContent).Text)
}
```

```sh
cd go
go mod init example.com/go-client
go get github.com/modelcontextprotocol/go-sdk@v1.9.1
go mod tidy
go run .
cd ..
```

Expected output ends with `tool: whoami` and `call: hello from protected MCP server`. The handler discovers auvrel from the MCP server's metadata and posts the secret to auvrel's `/token` with HTTP Basic. Always set `Issuer`; see [Where the secret goes](#where-the-secret-goes).

## 3b. Python: hand-written `httpx2.Auth`

This uses the venv from step 2. It does not use `ClientCredentialsOAuthProvider` and does not read any server metadata.

Save as `py/client.py`:

```python
# Official Python SDK mcp 2.3.0 + a hand-written httpx2.Auth. The token URL is fixed, so the secret only goes to auvrel.
import asyncio, os, time
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

ISSUER, MCP_URL = os.environ["AUVREL_ISSUER"], os.environ["MCP_URL"]

class AuvrelAuth(httpx2.Auth):
    def __init__(self):
        self.token, self.exp = None, 0.0
    async def fetch(self):
        data = {"grant_type": "client_credentials", "resource": MCP_URL, "scope": "mcp"}
        async with httpx2.AsyncClient() as c:
            r = await c.post(f"{ISSUER}/token", data=data, auth=(os.environ["CLIENT_ID"], os.environ["CLIENT_SECRET"]))
        r.raise_for_status()
        j = r.json()
        self.token, self.exp = j["access_token"], time.time() + j["expires_in"] - 30
    async def async_auth_flow(self, request):
        if not self.token or time.time() >= self.exp:
            await self.fetch()
        request.headers["Authorization"] = f"Bearer {self.token}"
        response = yield request
        if response.status_code == 401:  # token revoked or expired early: fetch a new one, retry once
            await self.fetch()
            request.headers["Authorization"] = f"Bearer {self.token}"
            yield request

async def main():
    async with httpx2.AsyncClient(auth=AuvrelAuth()) as http:
        async with Client(streamable_http_client(MCP_URL, http_client=http)) as client:
            print("tools:", [t.name for t in (await client.list_tools()).tools])
            print("call:", (await client.call_tool("whoami", {})).content[0].text)

asyncio.run(main())
```

```sh
py/.venv/bin/python py/client.py
```

Expected output: `tools: ['whoami']` and `call: hello from protected MCP server`.

## 3c. TypeScript: hand-written `AuthProvider`

`AuthProvider` (`token()` and `onUnauthorized()`) is a public type of `@modelcontextprotocol/client` 2.5.0. This does not use `ClientCredentialsProvider` and does not read any server metadata.

Save as `ts/client.mjs`:

```js
// Official TS SDK @modelcontextprotocol/client 2.5.0 + a hand-written AuthProvider. The token URL is fixed, so the secret only goes to auvrel.
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";

const { AUVREL_ISSUER, MCP_URL, CLIENT_ID, CLIENT_SECRET } = process.env;
let token, exp = 0;

async function fetchToken() {
  const body = new URLSearchParams({ grant_type: "client_credentials", resource: MCP_URL, scope: "mcp" });
  const basic = Buffer.from(`${encodeURIComponent(CLIENT_ID)}:${encodeURIComponent(CLIENT_SECRET)}`).toString("base64");
  const r = await fetch(`${AUVREL_ISSUER}/token`, { method: "POST", body, headers: { Authorization: `Basic ${basic}` } });
  if (!r.ok) throw new Error(`auvrel /token returned ${r.status}`);
  const j = await r.json();
  token = j.access_token;
  exp = Date.now() + (j.expires_in - 30) * 1000;
}

const authProvider = {
  async token() { if (!token || Date.now() >= exp) await fetchToken(); return token; },
  async onUnauthorized() { await fetchToken(); }, // token revoked or expired early
};

const client = new Client({ name: "auvrel-demo", version: "0" });
const transport = new StreamableHTTPClientTransport(new URL(MCP_URL), { authProvider });
await client.connect(transport);
console.log("tools:", (await client.listTools()).tools.map((t) => t.name));
console.log("call:", (await client.callTool({ name: "whoami", arguments: {} })).content[0].text);
await client.close();
```

```sh
cd ts
npm init -y >/dev/null
npm pkg set type=module
npm install @modelcontextprotocol/client@2.5.0
node client.mjs
cd ..
```

Expected output: `tools: [ 'whoami' ]` and `call: hello from protected MCP server`.

## 4. Check the rejections yourself

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST "$MCP_URL"
"$AUVREL" create-client other-server http://127.0.0.1:9000/mcp >/dev/null
OTHER=$(curl -fsS -u "agent:$AGENT_SECRET" --data-urlencode grant_type=client_credentials \
  --data-urlencode resource=http://127.0.0.1:9000/mcp --data-urlencode scope=mcp \
  "$AUVREL_ISSUER/token" | jq -er .access_token)
curl -s -o /dev/null -w '%{http_code}\n' -X POST -H "Authorization: Bearer $OTHER" "$MCP_URL"
```

Both print `401`. The second token is valid but issued for another audience, so auvrel's introspection answers `{"active":false}` to `mcp-server`. Stop the background servers with `kill $(jobs -p)` in the shell that started them, or by process ID.

## Verified behavior

Checked 2026-12-09 (JST) with the test MCP server above. Go: `github.com/modelcontextprotocol/go-sdk` v1.9.1. Python: `mcp` 2.3.0. TypeScript: `@modelcontextprotocol/client` 2.5.0.

| Case | Go v1.9.1 | Python `mcp` 2.3.0 + `httpx2.Auth` | TypeScript 2.5.0 + `AuthProvider` |
|---|---|---|---|
| Client built without the handler or provider (no token) | `401`; `Connect` fails with `Unauthorized` | `401`; the session fails with `MCPError` "Server returned an error response" (see the note below the table) | `401`; `connect` fails with `SdkHttpError` |
| Fixed bearer token issued for another audience (`http://127.0.0.1:9000/mcp`) | `401`, same error | `401`, same error | `401`, same error |
| All rows deleted with `DELETE FROM access_tokens` during a session | next request gets `401`; the handler fetches a new token from auvrel and the call succeeds | next request gets `401`; the provider fetches a new token once and the call succeeds | next request gets `401`; `onUnauthorized()` fetches a new token and the call succeeds |

As written, the Python and TypeScript providers also fetch a new token 30 seconds before `expires_in` runs out (auvrel tokens last one hour). Expiry itself was not waited out in these checks.

On Python `mcp` 2.3.0 (checked 2026-12-09 with Python 3.13.5), the `MCPError` is wrapped in two nested `ExceptionGroup`s (`ExceptionGroup` → `ExceptionGroup` → `MCPError`), so `except MCPError` does not catch it; catch `ExceptionGroup` or inspect its sub-exceptions.

## Where the secret goes

Checked 2026-12-09 (JST) with a recording fake MCP server, a recording fake attacker authorization server, and a recording proxy in front of auvrel. Each fake MCP server answered `401` and published one of: metadata naming auvrel, metadata naming the attacker server, metadata with no `authorization_servers`, metadata with an empty `authorization_servers`, or no protected-resource metadata at all (`404`).

- Python and TypeScript, as written above: the client secret was sent only to auvrel's `POST /token`, in every case. These providers never read server metadata; the token URL is fixed to `$AUVREL_ISSUER/token`.
- Go v1.9.1 with `Issuer` set to auvrel's issuer: the secret was sent only to auvrel's `POST /token`. When the metadata named another server, or there was no metadata, it stopped with `authorization server issuer ... does not match pre-registered credentials issuer ...` and sent nothing.
- **Go v1.9.1 with `Issuer` omitted is not safe.** The handler sends the secret wherever the MCP server points it:

| MCP server's protected-resource metadata | Go v1.9.1, `Issuer` omitted | Go v1.9.1, `Issuer` set |
|---|---|---|
| names auvrel | secret to auvrel `/token` | secret to auvrel `/token` |
| names another authorization server | **secret to that server's `/token`** (HTTP Basic, or in the form body when that server advertises only `client_secret_post`) | nothing sent (issuer mismatch) |
| none (`404`) | **secret to the MCP server's own `/token`** (fallback to the MCP server origin) | nothing sent (issuer mismatch) |
| no or empty `authorization_servers` | nothing sent (`protected resource metadata has no authorization servers specified`) | nothing sent (same error) |

Go v1.9.1 checks the issuer only when `Issuer` is non-empty (`auth/extauth/client_credentials.go`). Always set it to auvrel's `issuer`.

## Other versions

Checked 2026-12-09 (JST) with the Go client above against auvrel `98c6974`: go-sdk v1.9.0 also succeeds. v1.6.0, v1.7.0, and v1.8.0 fail during authorization server metadata discovery with `authorization server at http://127.0.0.1:8080 does not implement PKCE`; v1.6.0 also has no `Issuer` field. Latest releases on that date: go-sdk v1.9.1 (Go module proxy), `mcp` 2.3.0 (PyPI), `@modelcontextprotocol/client` 2.5.0 (npm). Other versions were not checked.
