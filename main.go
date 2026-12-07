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
	"net/http"
	"net/url"
	"os"
	"regexp"
	"time"

	_ "github.com/lib/pq"
)

//go:embed schema.sql
var schema string

var clientID = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)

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
		_, err := db.ExecContext(ctx, schema)
		return err
	case len(args) == 2 && args[0] == "create-client" && clientID.MatchString(args[1]):
		secret, err := credential()
		if err != nil {
			return err
		}
		if _, err = db.ExecContext(ctx, "INSERT INTO clients VALUES ($1, $2)", args[1], digest(secret)); err != nil {
			return err
		}
		_, err = fmt.Println(secret)
		return err
	case len(args) == 1 && args[0] == "serve":
		addr := os.Getenv("LISTEN_ADDR")
		if addr == "" {
			addr = "127.0.0.1:8080"
		}
		mux := http.NewServeMux()
		for _, path := range []string{"/token", "/introspect"} {
			mux.HandleFunc("POST "+path, handler(db))
		}
		server := &http.Server{Addr: addr, Handler: mux, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute}
		return server.ListenAndServe()
	default:
		return errors.New("usage: auvrel init-db | create-client ID | serve")
	}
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

func handler(db *sql.DB) http.HandlerFunc {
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
		if basic && idErr == nil && secretErr == nil && clientID.MatchString(id) {
			err := db.QueryRowContext(ctx, "SELECT secret_digest FROM clients WHERE id=$1", id).Scan(&stored)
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
			introspect(ctx, w, db, id, r.PostForm.Get("token"))
			return
		}
		switch {
		case r.PostForm.Get("grant_type") == "":
			fail(w, 400, "invalid_request")
		case r.PostForm.Get("grant_type") != "client_credentials":
			fail(w, 400, "unsupported_grant_type")
		case r.PostForm.Get("scope") != "":
			fail(w, 400, "invalid_scope")
		default:
			issue(ctx, w, db, id)
		}
	}
}

func issue(ctx context.Context, w http.ResponseWriter, db *sql.DB, id string) {
	token, err := credential()
	if err == nil {
		_, err = db.ExecContext(ctx, "INSERT INTO access_tokens VALUES ($1,$2,now()+interval '1 hour')", digest(token), id)
	}
	if err != nil {
		fail(w, 500, "server_error")
		return
	}
	reply(w, 200, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": 3600})
}

func introspect(ctx context.Context, w http.ResponseWriter, db *sql.DB, id, token string) {
	if token == "" {
		fail(w, 400, "invalid_request")
		return
	}
	var expiry time.Time
	err := db.QueryRowContext(ctx, "SELECT expires_at FROM access_tokens WHERE digest=$1 AND client_id=$2 AND expires_at>now()", digest(token), id).Scan(&expiry)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		reply(w, 200, map[string]bool{"active": false})
	case err != nil:
		fail(w, 500, "server_error")
	default:
		reply(w, 200, map[string]any{"active": true, "client_id": id, "token_type": "Bearer", "exp": expiry.Unix()})
	}
}
