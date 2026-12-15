CREATE TABLE IF NOT EXISTS clients (
    id text PRIMARY KEY,
    secret_digest bytea NOT NULL CHECK (octet_length(secret_digest) = 32),
    audience text,
    scopes text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS access_tokens (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    client_id text NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    audience text,
    scope text
);

CREATE INDEX IF NOT EXISTS access_tokens_expiry_idx ON access_tokens(expires_at);
CREATE INDEX IF NOT EXISTS access_tokens_client_id_idx ON access_tokens(client_id);

ALTER TABLE clients ADD COLUMN IF NOT EXISTS audience text;
ALTER TABLE clients ADD COLUMN IF NOT EXISTS scopes text NOT NULL DEFAULT '';
ALTER TABLE access_tokens ADD COLUMN IF NOT EXISTS audience text;
ALTER TABLE access_tokens ADD COLUMN IF NOT EXISTS scope text;
