CREATE TABLE clients (
    id text PRIMARY KEY,
    secret_digest bytea NOT NULL CHECK (octet_length(secret_digest) = 32),
    audience text
);

CREATE TABLE access_tokens (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    client_id text NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    audience text
);
CREATE INDEX access_tokens_expiry_idx ON access_tokens(expires_at);
