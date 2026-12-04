package oauthgate

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/basekick-labs/arc-mcp/internal/arc"
	"github.com/basekick-labs/arc-mcp/internal/callerauth"
	"github.com/basekick-labs/arc-mcp/internal/httpserve"
	"github.com/basekick-labs/arc-mcp/internal/oauth"
	"github.com/basekick-labs/arc-mcp/internal/tools"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var (
	keyOnce sync.Once
	sigKey  *rsa.PrivateKey
)

func signingKey(testing.TB) *rsa.PrivateKey {
	keyOnce.Do(func() {
		var err error
		if sigKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return sigKey
}

// arcFake is Arc for the gate tests: it knows tokens by value (token ->
// id), answers verify as Arc does, answers a query with the token it was
// sent, and records every Authorization header on every path.
type arcFake struct {
	mu      sync.Mutex
	tokens  map[string]int64
	seen    []string // "path?query token"
	down    atomic.Bool
	queries atomic.Int64
}

func (f *arcFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.mu.Lock()
	f.seen = append(f.seen, r.URL.RequestURI()+" "+tok)
	id, ok := f.tokens[tok]
	f.mu.Unlock()
	if f.down.Load() {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/api/v1/auth/verify" {
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"valid":false}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"valid":true,"token_info":{"id":%d,"name":"t","permissions":["read"]},"permissions":["read"]}`, id)
		return
	}
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"success":false,"error":"Invalid or expired token"}`)
		return
	}
	if r.URL.Path == "/health" || r.URL.Path == "/ready" || strings.HasPrefix(r.URL.Path, "/api/v1/metrics") {
		_, _ = io.WriteString(w, `{"status":"ok"}`)
		return
	}
	if r.URL.Path == "/api/v1/cluster/nodes" {
		// One node, named after the token Arc saw: arc_enterprise passes it
		// back to the caller.
		b, _ := json.Marshal(map[string]any{"nodes": []any{map[string]any{"id": "node-of-" + tok}}, "total": 1})
		_, _ = w.Write(b)
		return
	}
	if r.URL.Path == "/api/v1/compaction/status" && tok == "arc-bob" {
		// Arc's refusal for a token without admin.
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"success":false,"error":"Permission denied: admin required"}`)
		return
	}
	if r.URL.Path == "/api/v1/compaction/history" {
		// One job, named after the token Arc saw, for the cycle asked.
		b, _ := json.Marshal(map[string]any{"cycle_id": r.URL.Query().Get("cycle_id"), "recent_jobs": []any{map[string]any{"id": "job-of-" + tok}}})
		_, _ = w.Write(b)
		return
	}
	f.queries.Add(1)
	b, _ := json.Marshal(map[string]any{"success": true, "columns": []string{"token"}, "data": [][]any{{"seen:" + tok}}, "row_count": 1})
	_, _ = w.Write(b)
}

func (f *arcFake) headers() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.seen...)
}

type gateRig struct {
	server   *mcp.Server
	srv      *httptest.Server
	jwks     *httptest.Server
	jwksDown atomic.Bool
	arc      *arcFake
	store    *Store
	path     string
	gate     *Gate
	resource string
}

const resourcePath = "/mcp"

// newGateRig is the oauth mode end to end: a JWKS, the verifier, a
// mapping (alice -> arc-alice, bob -> arc-bob), callerauth, the Arc client
// with mapped tokens, the MCP server with the data, ops, enterprise and
// admin tools, and
// httpserve with the gate, against arcFake.
func newGateRig(t testing.TB, scopes ...string) *gateRig {
	t.Helper()
	r := &gateRig{arc: &arcFake{tokens: map[string]int64{"arc-alice": 2, "arc-bob": 3, "arc-carl": 4}}}
	key := signingKey(t)
	set, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	r.jwks = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if r.jwksDown.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(set)
	}))
	t.Cleanup(r.jwks.Close)
	arcSrv := httptest.NewServer(r.arc)
	t.Cleanup(arcSrv.Close)

	r.path = filepath.Join(t.TempDir(), "mapping.json")
	writeMapping(t, r.path, "alice-sub", "arc-alice", "bob-sub", "arc-bob", "carl-sub", "arc-revoked")
	var err error
	if r.store, err = LoadStore(r.path, testIssuer); err != nil {
		t.Fatal(err)
	}
	r.resource = "http://127.0.0.1:18122" + resourcePath
	v, err := oauth.New(oauth.Config{Issuer: testIssuer, Audience: r.resource, JWKSURL: r.jwks.URL})
	if err != nil {
		t.Fatal(err)
	}
	client := arc.NewClient(arcSrv.URL, "", 5*time.Second)
	cv := callerauth.New(client)
	client.EnableMappedTokens(cv.Forget)
	r.gate, err = New(Config{Issuer: testIssuer, Resource: r.resource, Scopes: scopes, Verifier: v, Mapping: r.store, ArcVerify: cv.Verify})
	if err != nil {
		t.Fatal(err)
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "arc-mcp", Version: "test"}, nil)
	tools.RegisterAll(server, client, tools.Groups{Data: true, Ops: true, Enterprise: true, Admin: true}, 500, 50_000)
	r.server = server
	r.srv = httptest.NewServer(httpserve.Handler(server, httpserve.Options{Gate: r.gate.Wrap, WellKnown: r.gate.Metadata(), MaxConcurrent: 16}))
	t.Cleanup(r.srv.Close)
	return r
}

// token signs an access token for sub; edit changes the claims.
func token(t testing.TB, sub string, edit ...func(map[string]any)) string {
	t.Helper()
	now := time.Now()
	c := map[string]any{"iss": testIssuer, "sub": sub, "aud": "http://127.0.0.1:18122/mcp", "azp": "mcp-test",
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "scope": "openid arc-mcp"}
	for _, e := range edit {
		e(c)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: signingKey(t)},
		(&jose.SignerOptions{}).WithHeader("kid", "k1").WithType("at+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c)
	jws, err := s.Sign(b)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := jws.CompactSerialize()
	return out
}

func claim(k string, v any) func(map[string]any) { return func(c map[string]any) { c[k] = v } }

const callBody = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"database":"db","sql":"SELECT token FROM t"}}}`

// do sends one request to /mcp with the Authorization header given ("" for none).
// answer is what do returns of a response (its body already read and closed).
type answer struct {
	StatusCode int
	Header     http.Header
}

func (r *gateRig) do(t *testing.T, method, auth string) (*answer, string) {
	t.Helper()
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader(callBody)
	}
	req, _ := http.NewRequestWithContext(t.Context(), method, r.srv.URL+httpserve.Path, body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := r.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return &answer{resp.StatusCode, resp.Header}, string(b)
}

func TestGateRefusals(t *testing.T) {
	logs := captureLog(t)
	r := newGateRig(t)
	meta := `resource_metadata="http://127.0.0.1:18122/.well-known/oauth-protected-resource/mcp"`
	bad := base64.RawURLEncoding.EncodeToString
	injected := bad([]byte(`{"alg":"RS256","kid":"k1","typ":"at+jwt","jwk":{"kty":"oct","k":"AA"}}`)) + "." + bad([]byte(`{"sub":"alice-sub"}`)) + ".c2ln"
	jku := bad([]byte(`{"alg":"RS256","kid":"k9","jku":"`+r.jwks.URL+`/evil"}`)) + "." + bad([]byte(`{"iss":"`+testIssuer+`","sub":"alice-sub"}`)) + ".c2ln"
	tests := []struct {
		name, auth string
		status     int
		challenge  string
		body       string
	}{
		{"no header", "", 401, "Bearer " + meta, bodyUnauthorized},
		{"another scheme", "Basic YTpi", 401, "Bearer " + meta, bodyUnauthorized},
		{"bearer, no value", "Bearer", 401, "Bearer " + meta + `, error="invalid_token"`, bodyUnauthorized},
		{"bearer, unusable value", "Bearer a b", 401, "Bearer " + meta + `, error="invalid_token"`, bodyUnauthorized},
		{"garbage", "Bearer not-a-jwt", 401, "Bearer " + meta + `, error="invalid_token"`, bodyUnauthorized},
		{"expired", "Bearer " + token(t, "alice-sub", claim("exp", time.Now().Add(-2*time.Minute).Unix())), 401, "Bearer " + meta + `, error="invalid_token"`, bodyUnauthorized},
		{"wrong audience", "Bearer " + token(t, "alice-sub", claim("aud", "http://127.0.0.1:18122/other")), 401, "Bearer " + meta + `, error="invalid_token"`, bodyUnauthorized},
		{"wrong issuer", "Bearer " + token(t, "alice-sub", claim("iss", "http://127.0.0.1:18121/realms/other")), 401, "Bearer " + meta + `, error="invalid_token"`, bodyUnauthorized},
		{"embedded jwk header", "Bearer " + injected, 401, "Bearer " + meta + `, error="invalid_token"`, bodyUnauthorized},
		{"jku header", "Bearer " + jku, 401, "Bearer " + meta + `, error="invalid_token"`, bodyUnauthorized},
		{"unmapped", "Bearer " + token(t, "carol-sub"), 403, "Bearer " + meta, bodyUnmapped},
		{"mapped token Arc rejects", "Bearer " + token(t, "carl-sub"), 403, "Bearer " + meta, bodyArcRejected},
	}
	var tokens []string
	for _, tt := range tests {
		tokens = append(tokens, strings.TrimPrefix(tt.auth, "Bearer "))
		for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
			resp, body := r.do(t, method, tt.auth)
			if resp.StatusCode != tt.status || resp.Header.Get("WWW-Authenticate") != tt.challenge || body != tt.body {
				t.Errorf("%s %s: %d %q %q\nwant %d %q %q", tt.name, method, resp.StatusCode, resp.Header.Get("WWW-Authenticate"), body, tt.status, tt.challenge, tt.body)
			}
		}
	}
	// The key set down: 503 with Retry-After, not a sign-in loop.
	r2 := newGateRig(t)
	r2.jwksDown.Store(true)
	resp, body := r2.do(t, http.MethodPost, "Bearer "+token(t, "alice-sub"))
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") == "" || resp.Header.Get("WWW-Authenticate") != "" || body != bodyUnavailable {
		t.Errorf("keys down: %d %v %q", resp.StatusCode, resp.Header, body)
	}
	// Arc down: 503 Retry-After 5.
	r3 := newGateRig(t)
	r3.arc.down.Store(true)
	resp, _ = r3.do(t, http.MethodPost, "Bearer "+token(t, "bob-sub"))
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "5" {
		t.Errorf("Arc down: %d %v", resp.StatusCode, resp.Header)
	}
	// Nothing reached a tool; only mapped tokens reached Arc; no access
	// token and no mapped Arc token is in the log.
	if n := r.arc.queries.Load(); n != 0 {
		t.Errorf("%d queries reached Arc on refused requests", n)
	}
	for _, h := range append(r.arc.headers(), r3.arc.headers()...) {
		if p, tok, _ := strings.Cut(h, " "); p != "/api/v1/auth/verify" || !strings.HasPrefix(tok, "arc-") {
			t.Errorf("Arc saw %q", h)
		}
	}
	out := logs.String()
	for _, tok := range append(tokens, "arc-alice", "arc-bob", "arc-revoked") {
		if len(tok) > 3 && strings.Contains(out, tok) {
			t.Errorf("the log holds a token: %q", tok[:8])
		}
	}
	for _, want := range []string{"auth=missing", "auth=invalid_token:expired", "auth=invalid_token:wrong_audience", "caller=oauth:sub=carol-sub auth=unmapped",
		"caller=oauth:sub=carl-sub auth=arc_rejected", "auth=malformed", "auth=unavailable:key_fetch_failed", "auth=invalid_token:wrong_issuer", "auth=invalid_token:malformed"} {
		if !strings.Contains(out, want) {
			t.Errorf("access log lacks %q:\n%s", want, out)
		}
	}
}

func TestGateScopes(t *testing.T) {
	r := newGateRig(t, "arc-mcp", "arc:read")
	resp, body := r.do(t, http.MethodPost, "Bearer "+token(t, "alice-sub"))
	want := `Bearer resource_metadata="http://127.0.0.1:18122/.well-known/oauth-protected-resource/mcp", scope="arc-mcp arc:read", error="insufficient_scope"`
	if resp.StatusCode != 403 || resp.Header.Get("WWW-Authenticate") != want || body != bodyScope {
		t.Errorf("missing scope: %d %q %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"), body)
	}
	resp, _ = r.do(t, http.MethodPost, "")
	if !strings.Contains(resp.Header.Get("WWW-Authenticate"), `scope="arc-mcp arc:read"`) {
		t.Errorf("the 401 does not advertise the scopes: %q", resp.Header.Get("WWW-Authenticate"))
	}
	resp, _ = r.do(t, http.MethodPost, "Bearer "+token(t, "alice-sub", claim("scope", "openid arc:read arc-mcp")))
	if resp.StatusCode != 200 {
		t.Errorf("all scopes: %d", resp.StatusCode)
	}
}

// Many identities at once, data, ops, enterprise and admin tools: each
// request reaches Arc with exactly its own mapped token, and the access
// token never does. Each identity's arc_enterprise nodes call and
// arc_storage compaction_history call carry its own role filter or cycle id
// to Arc, so a call that went out with the other identity's token shows as
// that filter next to the wrong token. Arc refuses bob's token on
// compaction_status for lacking admin, and only bob is told to ask the
// operator.
func TestEachIdentityReachesArcWithItsOwnToken(t *testing.T) {
	logs := captureLog(t)
	r := newGateRig(t)
	users := map[string]string{"alice-sub": "arc-alice", "bob-sub": "arc-bob"}
	jwts := map[string]string{}
	for sub := range users {
		jwts[sub] = token(t, sub)
	}
	var wg sync.WaitGroup
	errs := make(chan string, 100)
	for i := range 40 {
		sub := "alice-sub"
		if i%2 == 1 {
			sub = "bob-sub"
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			hc := &http.Client{Transport: authHeader{"Bearer " + jwts[sub], r.srv.Client().Transport}}
			cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "t"}, nil).Connect(t.Context(),
				&mcp.StreamableClientTransport{Endpoint: r.srv.URL + httpserve.Path, HTTPClient: hc, MaxRetries: -1}, nil)
			if err != nil {
				errs <- err.Error()
				return
			}
			defer func() { _ = cs.Close() }()
			res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "query", Arguments: map[string]any{"database": "db", "sql": "SELECT token FROM t"}})
			if err != nil {
				errs <- err.Error()
				return
			}
			text := ""
			for _, c := range res.Content {
				if tc, ok := c.(*mcp.TextContent); ok {
					text += tc.Text
				}
			}
			if !strings.Contains(text, "seen:"+users[sub]) {
				errs <- sub + " got " + text
			}
			role := map[string]string{"alice-sub": "writer", "bob-sub": "reader"}[sub]
			res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "arc_enterprise", Arguments: map[string]any{"view": "nodes", "role": role}})
			switch {
			case err != nil:
				errs <- err.Error()
			case res.IsError || !strings.Contains(fmt.Sprint(res.StructuredContent), "node-of-"+users[sub]):
				errs <- fmt.Sprintf("%s: arc_enterprise nodes answered %v", sub, res.StructuredContent)
			}
			// Arc refuses bob's mapped token on compaction_status as lacking
			// admin: the answer sends the user to the operator's mapping.
			res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "arc_storage", Arguments: map[string]any{"view": "compaction_status"}})
			want := map[string]string{"alice-sub": "state:active", "bob-sub": "this server's operator map them to an admin token"}[sub]
			switch {
			case err != nil:
				errs <- err.Error()
			case res.IsError || !strings.Contains(fmt.Sprint(res.StructuredContent), want):
				errs <- fmt.Sprintf("%s: arc_storage compaction_status answered %v", sub, res.StructuredContent)
			}
			cycle := map[string]int{"alice-sub": 1, "bob-sub": 2}[sub]
			res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "arc_storage", Arguments: map[string]any{"view": "compaction_history", "cycle_id": cycle}})
			switch {
			case err != nil:
				errs <- err.Error()
			case res.IsError || !strings.Contains(fmt.Sprint(res.StructuredContent), "job-of-"+users[sub]):
				errs <- fmt.Sprintf("%s: arc_storage compaction_history answered %v", sub, res.StructuredContent)
			}
			for _, ops := range []*mcp.CallToolParams{
				{Name: "arc_health"}, {Name: "arc_metrics", Arguments: map[string]any{"family": "memory"}},
				{Name: "arc_enterprise", Arguments: map[string]any{"view": "capabilities"}},
			} {
				res, err := cs.CallTool(t.Context(), ops)
				switch {
				case err != nil:
					errs <- err.Error()
				case res.IsError:
					errs <- sub + ": " + ops.Name + " failed"
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	paths := map[string]bool{}
	for _, h := range r.arc.headers() {
		paths[h] = true
		_, tok, _ := strings.Cut(h, " ")
		if tok != "arc-alice" && tok != "arc-bob" {
			t.Errorf("Arc saw %q", h)
		}
		for _, j := range jwts {
			if strings.Contains(h, j[:20]) {
				t.Errorf("an access token reached Arc: %q", h[:40])
			}
		}
	}
	marked := map[string]int{}
	for h := range paths {
		for marker, tok := range map[string]string{"role=writer": "arc-alice", "role=reader": "arc-bob", "cycle_id=1&": "arc-alice", "cycle_id=2&": "arc-bob"} {
			if strings.Contains(h, marker) {
				marked[marker]++
				if !strings.HasSuffix(h, " "+tok) {
					t.Errorf("%s reached Arc with another identity's token: %q", marker, h)
				}
			}
		}
	}
	for _, m := range []string{"role=writer", "role=reader", "cycle_id=1&", "cycle_id=2&"} {
		if marked[m] == 0 {
			t.Errorf("%s never reached Arc: %v", m, paths)
		}
	}
	for _, want := range []string{"/api/v1/query", "/health", "/ready", "/api/v1/metrics/memory", "/api/v1/cluster ", "/api/v1/schedulers", "/api/v1/cluster/nodes?role=", "/api/v1/compaction/history?cycle_id=", "/api/v1/compaction/status"} {
		for _, tok := range []string{"arc-alice", "arc-bob"} {
			found := false
			for p := range paths {
				found = found || strings.HasPrefix(p, want) && strings.HasSuffix(p, " "+tok)
			}
			if !found {
				t.Errorf("Arc never saw %s with %s: %v", want, tok, paths)
			}
		}
	}
	if !strings.Contains(logs.String(), "caller=oauth:arc-token:2,sub=alice-sub") {
		t.Errorf("access log does not name the caller:\n%s", logs.String()[:min(2000, logs.Len())])
	}
}

type authHeader struct {
	v    string
	next http.RoundTripper
}

func (a authHeader) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", a.v)
	return a.next.RoundTrip(r)
}

// Removing an identity from the file refuses it from the next reload on,
// mid-conversation.
func TestRevocationByMapping(t *testing.T) {
	_ = captureLog(t)
	r := newGateRig(t)
	bob := "Bearer " + token(t, "bob-sub")
	if resp, _ := r.do(t, http.MethodPost, bob); resp.StatusCode != 200 {
		t.Fatalf("bob before: %d", resp.StatusCode)
	}
	writeMapping(t, r.path, "alice-sub", "arc-alice")
	r.store.Reload()
	if resp, body := r.do(t, http.MethodPost, bob); resp.StatusCode != 403 || body != bodyUnmapped {
		t.Fatalf("bob after removal: %d %q", resp.StatusCode, body)
	}
	if resp, _ := r.do(t, http.MethodPost, "Bearer "+token(t, "alice-sub")); resp.StatusCode != 200 {
		t.Fatalf("alice after bob's removal: %d", resp.StatusCode)
	}
}

func TestMetadata(t *testing.T) {
	r := newGateRig(t, "arc-mcp")
	for _, p := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"} {
		resp, err := r.srv.Client().Do(getReq(t, r.srv.URL+p))
		if err != nil {
			t.Fatal(err)
		}
		var md map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&md)
		_ = resp.Body.Close()
		want := `map[authorization_servers:[` + testIssuer + `] bearer_methods_supported:[header] resource:http://127.0.0.1:18122/mcp resource_name:arc-mcp scopes_supported:[arc-mcp]]`
		if resp.StatusCode != 200 || fmt.Sprint(md) != want || resp.Header.Get("Content-Type") != "application/json" ||
			resp.Header.Get("Access-Control-Allow-Origin") != "*" {
			t.Errorf("%s: %d %v", p, resp.StatusCode, md)
		}
	}
	for p, status := range map[string]int{
		"/.well-known/oauth-protected-resource/mcp/x": 404,
		"/.well-known/oauth-protected-resource/mc":    404,
		"/.well-known/oauth-protected-resource/%6dcp": 404,
		"/.well-known/oauth-authorization-server":     404,
		"/.well-known/openid-configuration":           404,
	} {
		resp, err := r.srv.Client().Do(getReq(t, r.srv.URL+p))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != status {
			t.Errorf("%s: %d, want %d", p, resp.StatusCode, status)
		}
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.srv.URL+"/.well-known/oauth-protected-resource/mcp", nil)
	resp, err := r.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 405 {
		t.Errorf("POST: %d", resp.StatusCode)
	}
	// A browser's preflight for the metadata: a browser-hosted client
	// sends MCP-Protocol-Version, so the preflight asks for it.
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodOptions, r.srv.URL+"/.well-known/oauth-protected-resource/mcp", nil)
	req.Header.Set("Origin", "https://client.example")
	req.Header.Set("Access-Control-Request-Method", "GET")
	req.Header.Set("Access-Control-Request-Headers", "mcp-protocol-version")
	resp, err = r.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 204 || resp.Header.Get("Access-Control-Allow-Origin") != "*" ||
		resp.Header.Get("Access-Control-Allow-Methods") != "GET, HEAD, OPTIONS" ||
		resp.Header.Get("Access-Control-Allow-Headers") != "MCP-Protocol-Version" {
		t.Errorf("OPTIONS: %d %v", resp.StatusCode, resp.Header)
	}
	// HEAD answers like GET, without a body, with the same CORS headers.
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodHead, r.srv.URL+"/.well-known/oauth-protected-resource/mcp", nil)
	resp, err = r.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("HEAD: %d %v", resp.StatusCode, resp.Header)
	}
	// Liveness stays open; the old paths still answer 410.
	for p, status := range map[string]int{"/healthz": 200, "/sse": 410, "/message": 410, "/": 404, "/mcp/x": 404} {
		resp, err := r.srv.Client().Do(getReq(t, r.srv.URL+p))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != status {
			t.Errorf("%s: %d, want %d", p, resp.StatusCode, status)
		}
	}
}

func TestParseResource(t *testing.T) {
	for _, ok := range []string{"https://mcp.example.com/mcp", "https://mcp.example.com/arc/mcp", "http://127.0.0.1:18122/mcp", "http://[::1]:8080/mcp", "http://localhost/mcp", "https://10.0.0.5:8443/a-b_c~d.e/mcp"} {
		if _, err := ParseResource(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "mcp.example.com/mcp", "/mcp", "https://mcp.example.com", "https://mcp.example.com/", "https://mcp.example.com/mcp/",
		"https://MCP.example.com/mcp", "HTTPS://mcp.example.com/mcp", "https://mcp.example.com:443/mcp", "http://localhost:80/mcp",
		"http://mcp.example.com/mcp", "http://LOCALHOST/mcp", "http://foo.localhost/mcp", "https://u:p@mcp.example.com/mcp",
		"https://mcp.example.com/mcp?x=1", "https://mcp.example.com/mcp?", "https://mcp.example.com/mcp#f", "https://mcp.example.com/a//mcp",
		"https://mcp.example.com/a/../mcp", "https://mcp.example.com/./mcp", "https://mcp.example.com/a{b}/mcp", "https://mcp.example.com/a%20b/mcp",
		`https://a"b/mcp`, "https://mcp_x.example.com/mcp"} {
		if _, err := ParseResource(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseScopes(t *testing.T) {
	got, err := ParseScopes(" arc-mcp,arc:read  x ")
	if err != nil || strings.Join(got, "|") != "arc-mcp|arc:read|x" {
		t.Errorf("%v %v", got, err)
	}
	if got, err := ParseScopes(""); err != nil || got != nil {
		t.Errorf("empty: %v %v", got, err)
	}
	for _, bad := range []string{`a"b`, `a\b`, "offline_access", "a a", "p\u00e4ss"} {
		if _, err := ParseScopes(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func getReq(t *testing.T, u string) *http.Request {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

// A subject cannot pass for another field of the access log line.
func TestSubjectEscapedInTheLog(t *testing.T) {
	logs := captureLog(t)
	r := newGateRig(t)
	if resp, _ := r.do(t, http.MethodPost, "Bearer "+token(t, "mallory,name=admin,arc-token:1%")); resp.StatusCode != 403 {
		t.Fatalf("%d", resp.StatusCode)
	}
	if !strings.Contains(logs.String(), "caller=oauth:sub=mallory%2Cname%3Dadmin%2Carc-token:1%25 auth=unmapped") {
		t.Errorf("log: %s", logs)
	}
}

// TestMCPRefusesCrossOrigin pins what the guide says about browser
// clients: /mcp has no CORS. A preflight gets the gate's 401, and a
// cross-origin request is refused even with a valid token (the MCP SDK's
// cross-site request protection, on unless MCPGODEBUG turns it off), while
// the same request from a non-browser client (no Origin) is served.
func TestMCPRefusesCrossOrigin(t *testing.T) {
	r := newGateRig(t)
	pre, _ := http.NewRequestWithContext(t.Context(), http.MethodOptions, r.srv.URL+httpserve.Path, nil)
	pre.Header.Set("Origin", "https://evil.example")
	pre.Header.Set("Access-Control-Request-Method", "POST")
	pre.Header.Set("Access-Control-Request-Headers", "authorization, content-type")
	resp, err := r.srv.Client().Do(pre)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 401 || resp.Header.Get("Access-Control-Allow-Origin") != "" || resp.Header.Get("Access-Control-Allow-Headers") != "" {
		t.Errorf("preflight: %d %v, want 401 and no CORS", resp.StatusCode, resp.Header)
	}
	for _, c := range []struct {
		name, origin, site string
		status             int
	}{
		{"cross-site fetch", "https://evil.example", "cross-site", 403},
		{"origin without fetch metadata", "https://evil.example", "", 403},
		{"no origin", "", "", 200},
	} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.srv.URL+httpserve.Path, strings.NewReader(callBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+token(t, "alice-sub"))
		if c.origin != "" {
			req.Header.Set("Origin", c.origin)
		}
		if c.site != "" {
			req.Header.Set("Sec-Fetch-Site", c.site)
		}
		resp, err := r.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != c.status || resp.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: %d %v, want %d and no CORS", c.name, resp.StatusCode, resp.Header, c.status)
		}
	}
}
