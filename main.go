package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	_ "github.com/lib/pq"
)

//go:embed schema.sql
var schema string

var clientID = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)

// revocationLock is the transaction advisory lock key that delete-client and rotate-secret hold ("auvrel" in ASCII).
// The README cleanup SQL takes it too, as 107157126276460.
const revocationLock = 0x61757672656c

func credential() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func digest(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func run(args []string) error {
	if os.Getenv("DATABASE_URL") == "" {
		return errors.New("set DATABASE_URL")
	}
	db, err := sql.Open("postgres", os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		return err
	}
	switch {
	case len(args) == 1 && args[0] == "init-db":
		return initDB(ctx, db)
	case len(args) >= 2 && args[0] == "create-client" && clientID.MatchString(args[1]):
		var audience any
		scopeArgs := args[2:]
		if len(scopeArgs) > 0 && validResource(scopeArgs[0]) {
			audience = scopeArgs[0]
			scopeArgs = scopeArgs[1:]
		}
		seen := map[string]struct{}{}
		scopes := make([]string, 0, len(scopeArgs))
		for _, scope := range scopeArgs {
			if strings.Contains(scope, "://") {
				return errors.New("RESOURCE must be an absolute http or https URI with no userinfo, query, or fragment")
			}
			if !validScopeToken(scope) {
				return errors.New("SCOPE must be an RFC 6749 scope token")
			}
			if _, ok := seen[scope]; ok {
				return errors.New("duplicate SCOPE")
			}
			seen[scope] = struct{}{}
			scopes = append(scopes, scope)
		}
		secret, err := credential()
		if err != nil {
			return err
		}
		if _, err = db.ExecContext(ctx, "INSERT INTO clients (id, secret_digest, audience, scopes) VALUES ($1, $2, $3, $4)", args[1], digest(secret), audience, strings.Join(scopes, " ")); err != nil {
			return err
		}
		_, err = fmt.Println(secret)
		return err
	case len(args) == 2 && args[0] == "delete-client" && clientID.MatchString(args[1]):
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		// One token revocation at a time: concurrent deletes of token rows could lock them in different orders and deadlock.
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", revocationLock); err != nil {
			return err
		}
		// Delete the row first: this waits for any /token holding it FOR SHARE, so the token
		// revocation below runs on a newer snapshot and also removes the token that request issued.
		var audience sql.NullString
		err = tx.QueryRowContext(ctx, "DELETE FROM clients WHERE id=$1 RETURNING audience", args[1]).Scan(&audience)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("unknown client %s", args[1])
		}
		if err != nil {
			return err
		}
		if audience.Valid {
			if _, err = tx.ExecContext(ctx, "DELETE FROM access_tokens WHERE audience=$1", audience.String); err != nil {
				return err
			}
		}
		return tx.Commit()
	case len(args) == 2 && args[0] == "rotate-secret" && clientID.MatchString(args[1]):
		secret, err := credential()
		if err != nil {
			return err
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		// One token revocation at a time: concurrent deletes of token rows could lock them in different orders and deadlock.
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", revocationLock); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, "UPDATE clients SET secret_digest=$1 WHERE id=$2", digest(secret), args[1])
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("unknown client %s", args[1])
		}
		if _, err = tx.ExecContext(ctx, "DELETE FROM access_tokens WHERE client_id=$1", args[1]); err != nil {
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
		_, err = fmt.Println(secret)
		return err
	case len(args) == 1 && args[0] == "serve":
		addr := os.Getenv("LISTEN_ADDR")
		if addr == "" {
			addr = "127.0.0.1:8080"
		}
		issuer, err := issuerURL(addr)
		if err != nil {
			return err
		}
		meta := serverMetadata{
			Issuer:                            issuer,
			TokenEndpoint:                     issuer + "/token",
			IntrospectionEndpoint:             issuer + "/introspect",
			GrantTypesSupported:               []string{"client_credentials"},
			TokenEndpointAuthMethodsSupported: []string{"client_secret_basic"},
			IntrospectionEndpointAuthMethodsSupported: []string{"client_secret_basic"},
		}
		mux := http.NewServeMux()
		mux.HandleFunc("POST /token", handler(db, issuer))
		mux.HandleFunc("POST /introspect", handler(db, issuer))
		mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
			reply(w, 200, meta)
		})
		server := &http.Server{Addr: addr, Handler: mux, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute}
		return server.ListenAndServe()
	default:
		return errors.New("usage: auvrel init-db | create-client ID [RESOURCE] [SCOPE ...] | delete-client ID | rotate-secret ID | serve")
	}
}

func initDB(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, schema); err != nil {
		return err
	}
	const want = "access_tokens.audience text YES,access_tokens.client_id text NO,access_tokens.digest bytea NO,access_tokens.expires_at timestamp with time zone NO,access_tokens.scope text YES,clients.audience text YES,clients.id text NO,clients.scopes text NO,clients.secret_digest bytea NO"
	var got string
	var cascade bool
	err = tx.QueryRowContext(ctx, `
		SELECT coalesce(string_agg(table_name || '.' || column_name || ' ' || data_type || ' ' || is_nullable, ',' ORDER BY table_name, column_name), ''),
		       EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'access_tokens'::regclass AND confrelid = 'clients'::regclass AND contype = 'f' AND confdeltype = 'c')
		FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND (table_name, column_name) IN (
		    ('clients','id'),('clients','secret_digest'),('clients','audience'),('clients','scopes'),
		    ('access_tokens','digest'),('access_tokens','client_id'),('access_tokens','expires_at'),
		    ('access_tokens','audience'),('access_tokens','scope'))`).Scan(&got, &cascade)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("incompatible schema: found %s; expected %s", got, want)
	}
	if !cascade {
		return errors.New("incompatible schema: access_tokens.client_id must reference clients(id) ON DELETE CASCADE")
	}
	return tx.Commit()
}

type serverMetadata struct {
	Issuer                                    string   `json:"issuer"`
	TokenEndpoint                             string   `json:"token_endpoint"`
	IntrospectionEndpoint                     string   `json:"introspection_endpoint"`
	GrantTypesSupported                       []string `json:"grant_types_supported"`
	TokenEndpointAuthMethodsSupported         []string `json:"token_endpoint_auth_methods_supported"`
	IntrospectionEndpointAuthMethodsSupported []string `json:"introspection_endpoint_auth_methods_supported"`
}

func issuerURL(addr string) (string, error) {
	raw := os.Getenv("ISSUER")
	if raw == "" {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host == "" {
			return "", errors.New("set ISSUER to an absolute http or https origin with no path, query, or fragment")
		}
		raw = "http://" + net.JoinHostPort(host, port)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("set ISSUER to an absolute http or https origin with no path, query, or fragment")
	}
	u.Path = ""
	u.RawPath = ""
	return u.String(), nil
}

func validScopeToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func grantedScope(raw, allowed string) (string, bool) {
	if raw == "" {
		return "", false
	}
	permit := map[string]struct{}{}
	if allowed != "" {
		for _, scope := range strings.Split(allowed, " ") {
			permit[scope] = struct{}{}
		}
	}
	seen := map[string]struct{}{}
	for _, scope := range strings.Split(raw, " ") {
		if !validScopeToken(scope) {
			return "", false
		}
		if _, ok := seen[scope]; ok {
			return "", false
		}
		seen[scope] = struct{}{}
		if _, ok := permit[scope]; !ok {
			return "", false
		}
	}
	return raw, true
}

func validResource(raw string) bool {
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "#?") {
		return false
	}
	if !strings.HasPrefix(raw, "https://") && !strings.HasPrefix(raw, "http://") {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= ' ' || raw[i] == 0x7f {
			return false
		}
	}
	u, err := url.Parse(raw)
	return err == nil && u.Hostname() != "" && u.User == nil
}

func reply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, status int, code string) {
	reply(w, status, map[string]string{"error": code})
}

func handler(db *sql.DB, issuer string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if media != "application/x-www-form-urlencoded" || r.ParseForm() != nil {
			fail(w, 400, "invalid_request")
			return
		}
		for _, values := range r.PostForm {
			if len(values) != 1 {
				fail(w, 400, "invalid_request")
				return
			}
		}
		if r.PostForm.Has("client_secret") || r.PostForm.Has("client_id") {
			fail(w, 400, "invalid_request")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		rawID, rawSecret, basic := r.BasicAuth()
		id, idErr := url.QueryUnescape(rawID)
		secret, secretErr := url.QueryUnescape(rawSecret)
		var stored []byte
		var callerAudience sql.NullString
		var allowedScopes string
		if basic && idErr == nil && secretErr == nil && clientID.MatchString(id) {
			err := db.QueryRowContext(ctx, "SELECT secret_digest, audience, scopes FROM clients WHERE id=$1", id).Scan(&stored, &callerAudience, &allowedScopes)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				fail(w, 500, "server_error")
				return
			}
		}
		if subtle.ConstantTimeCompare(digest(secret), stored) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="auvrel"`)
			fail(w, 401, "invalid_client")
			return
		}
		if r.URL.Path == "/introspect" {
			introspect(ctx, w, db, id, callerAudience, r.PostForm.Get("token"), issuer)
			return
		}
		switch {
		case r.PostForm.Get("grant_type") == "":
			fail(w, 400, "invalid_request")
		case r.PostForm.Get("grant_type") != "client_credentials":
			fail(w, 400, "unsupported_grant_type")
		default:
			issue(ctx, w, db, id, allowedScopes, r.PostForm)
		}
	}
}

func issue(ctx context.Context, w http.ResponseWriter, db *sql.DB, id, allowed string, form url.Values) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		fail(w, 500, "server_error")
		return
	}
	defer tx.Rollback()
	var audience any
	if form.Has("resource") {
		resource := form.Get("resource")
		if !validResource(resource) {
			fail(w, 400, "invalid_target")
			return
		}
		// Lock every client registering this resource until the token is committed, so a
		// concurrent delete-client of one of them waits and then revokes this token too.
		var known int
		err = tx.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM clients WHERE audience=$1 FOR SHARE) s", resource).Scan(&known)
		if err != nil {
			fail(w, 500, "server_error")
			return
		}
		if known == 0 {
			fail(w, 400, "invalid_target")
			return
		}
		audience = resource
	}
	var scope any
	if form.Has("scope") {
		granted, ok := grantedScope(form.Get("scope"), allowed)
		if !ok {
			fail(w, 400, "invalid_scope")
			return
		}
		scope = granted
	}
	token, err := credential()
	if err == nil {
		_, err = tx.ExecContext(ctx, "INSERT INTO access_tokens (digest, client_id, expires_at, audience, scope) VALUES ($1, $2, statement_timestamp()+interval '1 hour', $3, $4)", digest(token), id, audience, scope)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		fail(w, 500, "server_error")
		return
	}
	body := map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": 3600}
	if scope != nil {
		body["scope"] = scope
	}
	reply(w, 200, body)
}

func introspect(ctx context.Context, w http.ResponseWriter, db *sql.DB, caller string, callerAudience sql.NullString, token, issuer string) {
	if token == "" {
		fail(w, 400, "invalid_request")
		return
	}
	var owner string
	var expiry time.Time
	var audience sql.NullString
	var scope sql.NullString
	err := db.QueryRowContext(ctx, "SELECT client_id, expires_at, audience, scope FROM access_tokens WHERE digest=$1 AND expires_at>now()", digest(token)).Scan(&owner, &expiry, &audience, &scope)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		reply(w, 200, map[string]bool{"active": false})
	case err != nil:
		fail(w, 500, "server_error")
	case caller == owner || (callerAudience.Valid && audience.Valid && callerAudience.String == audience.String):
		body := map[string]any{
			"active":     true,
			"client_id":  owner,
			"token_type": "Bearer",
			"exp":        expiry.Unix(),
			"iss":        issuer,
		}
		if audience.Valid {
			body["aud"] = audience.String
		}
		if scope.Valid {
			body["scope"] = scope.String
		}
		reply(w, 200, body)
	default:
		reply(w, 200, map[string]bool{"active": false})
	}
}
