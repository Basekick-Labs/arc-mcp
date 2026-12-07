package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/basekick-labs/arc-mcp/internal/httpserve"
	"github.com/basekick-labs/arc-mcp/internal/tools"
)

// wiringArc is Arc for the wiring tests: arc-alice is a valid token; it
// records the token every request carried, on every path; a query answers
// with the token it was sent.
type wiringArc struct {
	mu            sync.Mutex
	seen          []string
	rejectQueries atomic.Bool
}

func (f *wiringArc) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.mu.Lock()
	f.seen = append(f.seen, r.URL.Path+" "+tok)
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	ok := tok == "arc-alice"
	if r.URL.Path == "/api/v1/auth/verify" {
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"valid":true,"token_info":{"id":2,"name":"t","permissions":["read"]},"permissions":["read"]}`)
		return
	}
	if !ok || f.rejectQueries.Load() {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"success":false,"error":"Invalid or expired token"}`)
		return
	}
	b, _ := json.Marshal(map[string]any{"success": true, "columns": []string{"token"}, "data": [][]any{{"seen:" + tok}}, "row_count": 1})
	_, _ = w.Write(b)
}

func (f *wiringArc) tokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.seen...)
}

// serve builds the endpoint for mode with the functions main uses
// (newArcClient, setupOAuth, setInboundAuth, newMCPServer) against fake.
func serve(t *testing.T, mode string, fake *wiringArc, oauthArgs ...string) *httptest.Server {
	t.Helper()
	arcSrv := httptest.NewServer(fake)
	t.Cleanup(arcSrv.Close)
	plan, _ := planFor(mode)
	client, v := newArcClient(plan, tools.Groups{Data: true, Ops: true}, arcSrv.URL, "", 5*time.Second)
	var om *oauthMode
	if plan.oauth {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		s := registerOAuthFlags(fs)
		if err := fs.Parse(oauthArgs); err != nil {
			t.Fatal(err)
		}
		var err error
		if om, err = setupOAuth(s, v.Verify); err != nil {
			t.Fatal(err)
		}
	}
	opts := httpserve.Options{MaxConcurrent: 8}
	setInboundAuth(&opts, plan, om, v, "")
	srv := httptest.NewServer(httpserve.Handler(newMCPServer(plan, client, tools.Groups{Data: true, Ops: true}, 500, 50_000), opts))
	t.Cleanup(srv.Close)
	return srv
}

func queryAs(t *testing.T, srv *httptest.Server, bearer string) (int, string) {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"database":"db","sql":"SELECT token FROM t"}}}`
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+httpserve.Path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// The oauth mode as main wires it: the access token is verified by the
// gate, the query reaches Arc with the mapped token, and the access token
// reaches Arc on no path (not even its verify endpoint). When Arc rejects
// the mapped token, the user is sent to the operator.
func TestOAuthWiring(t *testing.T) {
	clearOAuthEnv(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	set, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(set) }))
	t.Cleanup(jwks.Close)
	iss, resource := "http://127.0.0.1:18121/realms/arc", "http://127.0.0.1:18122/mcp"
	mapping := filepath.Join(t.TempDir(), "m.json")
	if err := os.WriteFile(mapping, []byte(`{"issuer":"`+iss+`","identities":[{"subject":"alice-sub","arc_token":"arc-alice"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "k1").WithType("at+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	claims, _ := json.Marshal(map[string]any{"iss": iss, "sub": "alice-sub", "aud": resource, "exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix()})
	jws, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	jwt, _ := jws.CompactSerialize()

	fake := &wiringArc{}
	srv := serve(t, "oauth", fake, "--oauth-issuer", iss, "--oauth-resource", resource, "--oauth-jwks-url", jwks.URL, "--oauth-mapping-file", mapping)
	status, body := queryAs(t, srv, jwt)
	if status != 200 || !strings.Contains(body, "seen:arc-alice") {
		t.Fatalf("query: %d %s", status, body)
	}
	fake.rejectQueries.Store(true)
	if _, body = queryAs(t, srv, jwt); !strings.Contains(body, "operator") {
		t.Errorf("Arc rejecting the mapped token: %s", body)
	}
	if status, _ = queryAs(t, srv, "arc-alice"); status != 401 {
		t.Errorf("an Arc token as the bearer: %d", status)
	}
	seen := fake.tokens()
	if len(seen) == 0 {
		t.Fatal("nothing reached Arc")
	}
	for _, h := range seen {
		if _, tok, _ := strings.Cut(h, " "); tok != "arc-alice" {
			t.Errorf("Arc saw %.60q", h)
		}
	}
}

// Passthrough as main wires it: the caller's header is the Arc token.
func TestPassthroughWiring(t *testing.T) {
	fake := &wiringArc{}
	srv := serve(t, "passthrough", fake)
	if status, body := queryAs(t, srv, "arc-alice"); status != 200 || !strings.Contains(body, "seen:arc-alice") {
		t.Fatalf("query: %d %s", status, body)
	}
	if status, _ := queryAs(t, srv, "nope"); status != 401 {
		t.Errorf("unknown token: %d", status)
	}
}
