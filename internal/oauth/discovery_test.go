package oauth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func TestDiscoveryURLs(t *testing.T) {
	for iss, want := range map[string][]string{
		"https://a":  {"https://a/.well-known/oauth-authorization-server", "https://a/.well-known/openid-configuration"},
		"https://a/": {"https://a/.well-known/oauth-authorization-server", "https://a/.well-known/openid-configuration"},
		"https://a/realms/x": {"https://a/.well-known/oauth-authorization-server/realms/x",
			"https://a/.well-known/openid-configuration/realms/x", "https://a/realms/x/.well-known/openid-configuration"},
		"https://a/realms/x/": {"https://a/.well-known/oauth-authorization-server/realms/x",
			"https://a/.well-known/openid-configuration/realms/x", "https://a/realms/x/.well-known/openid-configuration"},
		"http://127.0.0.1:8080/t%20x": {"http://127.0.0.1:8080/.well-known/oauth-authorization-server/t%20x",
			"http://127.0.0.1:8080/.well-known/openid-configuration/t%20x", "http://127.0.0.1:8080/t%20x/.well-known/openid-configuration"},
	} {
		got, err := discoveryURLs(iss)
		if err != nil || strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%s: %v %v\nwant %v", iss, got, err, want)
		}
	}
}

// metadataIDP serves metadata documents at chosen paths, and the JWKS.
type metadataIDP struct {
	srv  *httptest.Server
	mu   sync.Mutex
	docs map[string]string // path -> body (200); absent -> 404
	hits []string
}

func newMetadataIDP(t *testing.T) *metadataIDP {
	genKeys()
	m := &metadataIDP{docs: map[string]string{}}
	keys, _ := json.Marshal(map[string]any{"keys": []any{jwk(&rsaKey.PublicKey, "rsa", "")}})
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.hits = append(m.hits, r.URL.EscapedPath())
		body, ok := m.docs[r.URL.EscapedPath()]
		m.mu.Unlock()
		switch {
		case r.URL.Path == "/keys":
			_, _ = w.Write(keys)
		case ok:
			_, _ = w.Write([]byte(body))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *metadataIDP) set(path string, doc map[string]any) {
	b, _ := json.Marshal(doc)
	m.mu.Lock()
	m.docs[path] = string(b)
	m.mu.Unlock()
}

func (m *metadataIDP) paths() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.hits...)
}

// discoverRig is a Verifier with no JWKS URL against m, at issuer path p.
func discoverRig(t *testing.T, m *metadataIDP, p string) (*Verifier, string) {
	iss := m.srv.URL + p
	v, err := New(Config{Issuer: iss, Audience: testAudience})
	if err != nil {
		t.Fatal(err)
	}
	v.now = func() time.Time { return start }
	v.keys.now = v.now
	return v, iss
}

func TestDiscovery(t *testing.T) {
	t.Run("keycloak: only the append form answers", func(t *testing.T) {
		m := newMetadataIDP(t)
		v, iss := discoverRig(t, m, "/realms/arc")
		m.set("/realms/arc/.well-known/openid-configuration", map[string]any{"issuer": iss, "jwks_uri": m.srv.URL + "/keys"})
		if err := v.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		want := []string{"/.well-known/oauth-authorization-server/realms/arc", "/.well-known/openid-configuration/realms/arc",
			"/realms/arc/.well-known/openid-configuration", "/keys"}
		if got := m.paths(); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("fetched %v, want %v", got, want)
		}
		if _, err := v.Verify(context.Background(), signFor(t, iss)); err != nil {
			t.Errorf("token refused after discovery: %v", err)
		}
		// Found once: the next fetch goes straight to the keys.
		if err := v.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := m.paths(); len(got) != 5 || got[4] != "/keys" {
			t.Errorf("second fetch: %v", got)
		}
	})
	t.Run("RFC 8414 first, issuer with a trailing slash", func(t *testing.T) {
		m := newMetadataIDP(t)
		v, iss := discoverRig(t, m, "/")
		m.set("/.well-known/oauth-authorization-server", map[string]any{"issuer": iss, "jwks_uri": m.srv.URL + "/keys"})
		m.set("/.well-known/openid-configuration", map[string]any{"issuer": iss, "jwks_uri": "https://elsewhere.example/keys"})
		if err := v.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		if v.keys.url != m.srv.URL+"/keys" {
			t.Errorf("jwks_uri %q", v.keys.url)
		}
	})
	refused := []struct {
		name string
		doc  map[string]any
	}{
		{"issuer without the slash the configured one has", map[string]any{"jwks_uri": "/keys"}},
		{"another issuer", map[string]any{"issuer": "https://evil.example/realms/arc", "jwks_uri": "/keys"}},
		{"no issuer", map[string]any{"jwks_uri": "/keys"}},
		{"jwks_uri over http to a remote host", map[string]any{"jwks_uri": "http://203.0.113.5/keys"}},
		{"jwks_uri to a .localhost name", map[string]any{"jwks_uri": "http://idp.localhost/keys"}},
		{"no jwks_uri", map[string]any{}},
		{"jwks_uri not a string", map[string]any{"jwks_uri": 7}},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			m := newMetadataIDP(t)
			v, iss := discoverRig(t, m, "/realms/arc/")
			doc := map[string]any{"issuer": iss}
			for k, val := range tt.doc {
				doc[k] = val
				if s, ok := val.(string); ok && strings.HasPrefix(s, "/") {
					doc[k] = m.srv.URL + s
				}
			}
			switch tt.name {
			case "issuer without the slash the configured one has":
				doc["issuer"] = strings.TrimSuffix(iss, "/")
			case "another issuer":
				doc["issuer"] = "https://evil.example/realms/arc"
			case "no issuer":
				delete(doc, "issuer")
			}
			m.set("/realms/arc/.well-known/openid-configuration", doc)
			if err := v.Refresh(context.Background()); err == nil {
				t.Fatal("discovery accepted")
			}
			if v.keys.url != "" {
				t.Errorf("jwks_uri kept: %q", v.keys.url)
			}
			for _, p := range m.paths() {
				if p == "/keys" {
					t.Error("keys fetched from a refused document")
				}
			}
			_, err := v.Verify(context.Background(), signFor(t, iss))
			checkRefusal(t, err, ReasonKeyFetchFailed)
		})
	}
	t.Run("a redirect is not followed", func(t *testing.T) {
		target := newMetadataIDP(t)
		redirect := httptest.NewServer(http.RedirectHandler(target.srv.URL+"/x", http.StatusFound))
		defer redirect.Close()
		iss := redirect.URL + "/realms/arc"
		target.set("/x", map[string]any{"issuer": iss, "jwks_uri": target.srv.URL + "/keys"})
		v, err := New(Config{Issuer: iss, Audience: testAudience})
		if err != nil {
			t.Fatal(err)
		}
		if v.Refresh(context.Background()) == nil || len(target.paths()) != 0 {
			t.Errorf("redirect followed: %v", target.paths())
		}
	})
}

// signFor signs a valid RS256 access token from issuer iss.
func signFor(t *testing.T, iss string) string {
	t.Helper()
	p := payload(start)
	p["iss"] = iss
	return sign(t, rsaKey, jose.RS256, "rsa", "at+jwt", p)
}

// With ProxyFromEnvironment, https fetches go through HTTPS_PROXY; an http
// request never does, whatever its host. net/http reads the proxy variables
// once per process, so a child gets them.
func TestProxyFromEnvironment(t *testing.T) {
	if os.Getenv("OAUTH_PROXY_OPTIN_CHILD") == "1" {
		v, _ := New(Config{Issuer: testIssuer, Audience: testAudience, JWKSURL: "https://idp.invalid/jwks", ProxyFromEnvironment: true})
		v.keys.client.Timeout = 2 * time.Second
		_ = v.Refresh(context.Background())
		tr := v.keys.client.Transport.(*http.Transport)
		for _, u := range []string{"http://203.0.113.5/x", "http://idp.invalid/x"} {
			req := &http.Request{URL: mustURL(u)}
			if p, err := tr.Proxy(req); p != nil || err != nil {
				os.Exit(3) // an http request would be proxied
			}
		}
		return
	}
	var connects atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connects.Add(1)
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestProxyFromEnvironment$")
	cmd.Env = append(os.Environ(), "OAUTH_PROXY_OPTIN_CHILD=1", "HTTPS_PROXY="+proxy.URL, "https_proxy="+proxy.URL,
		"HTTP_PROXY="+proxy.URL, "http_proxy="+proxy.URL, "NO_PROXY=", "no_proxy=", "REQUEST_METHOD=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if connects.Load() != 1 {
		t.Fatalf("CONNECTs through the proxy: %d, want 1", connects.Load())
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

// The rule from the Keycloak rig (#2): the access token and the ID token a
// realm issued to one client, as decoded there (header typ "JWT" on both).
func TestAccessTokenEvidence(t *testing.T) {
	r := newRig(t, Config{Issuer: testIssuer, Audience: testAudience, UntypedAccessToken: AccessTokenEvidence})
	keycloakAccess := payload(start, set("typ", "Bearer"), set("aud", []string{testAudience, "account"}), set("azp", "mcp-test"))
	keycloakID := payload(start, set("typ", "ID"), set("aud", "mcp-test"), set("azp", "mcp-test"), set("at_hash", "2xs9V0"), set("nonce", "n1"), del("scope"))
	accepted := map[string]map[string]any{
		"keycloak access token": keycloakAccess,
		"no typ claim":          payload(start),
		"no azp":                payload(start, del("azp")),
		"scp instead of scope":  payload(start, del("scope"), set("scp", []string{"arc:read"})),
	}
	for name, p := range accepted {
		for _, typ := range []string{"JWT", ""} {
			if _, err := r.verify(sign(t, rsaKey, jose.RS256, "rsa", typ, p)); err != nil {
				t.Errorf("%s (typ %q) refused: %v", name, typ, err)
			}
		}
	}
	// Each marker alone refuses; the ID token's audience is set to ours so
	// that only the markers can refuse it.
	refused := map[string]map[string]any{
		"keycloak ID token, our audience": payload(start, set("typ", "ID"), set("aud", []string{testAudience, "mcp-test"}), set("azp", "mcp-test"), set("at_hash", "x"), set("nonce", "n")),
		"nonce":                           payload(start, set("nonce", "n")),
		"nonce null":                      payload(start, set("nonce", nil)),
		"at_hash":                         payload(start, set("at_hash", "x")),
		"c_hash":                          payload(start, set("c_hash", "x")),
		"typ claim ID":                    payload(start, set("typ", "ID")),
		"typ claim bearer (case)":         payload(start, set("typ", "bearer")),
		"typ claim not a string":          payload(start, set("typ", 1)),
		"aud names the azp client":        payload(start, set("aud", []string{testAudience, "mcp-client"})),
		// An OIDC ID token as Auth0 or Okta shape it: one audience (ours,
		// when the audience is a client id), no azp, no nonce in the code
		// flow, no typ claim. Only the missing scope tells.
		"plain ID token, no scope": payload(start, del("azp"), del("scope")),
		"scope null":               payload(start, del("azp"), set("scope", nil)),
	}
	for name, p := range refused {
		_, err := r.verify(sign(t, rsaKey, jose.RS256, "rsa", "JWT", p))
		if ReasonOf(err) != ReasonNotAccessToken {
			t.Errorf("%s: %v, want not an access token", name, err)
		}
	}
	// The rig's own ID token (aud is the client, not us) never gets as far.
	_, err := r.verify(sign(t, rsaKey, jose.RS256, "rsa", "JWT", keycloakID))
	checkRefusal(t, err, ReasonWrongAudience)
}

// An https issuer's metadata may not send the keys fetch to plaintext, even
// to loopback; a 404 on a discovered JWKS URL makes the next fetch
// discover again.
func TestDiscoveryDowngradeAndMove(t *testing.T) {
	genKeys()
	keys, _ := json.Marshal(map[string]any{"keys": []any{jwk(&rsaKey.PublicKey, "rsa", "")}})
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(keys) }))
	defer plain.Close()
	var jwksPath atomic.Value
	jwksPath.Store("/keys1")
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL + "/a", "jwks_uri": srv.URL + jwksPath.Load().(string)})
		case "/b/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL + "/b", "jwks_uri": plain.URL + "/keys"})
		case jwksPath.Load().(string):
			_, _ = w.Write(keys)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	tlsCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig
	vb, _ := New(Config{Issuer: srv.URL + "/b", Audience: testAudience, TLSConfig: tlsCfg})
	if err := vb.Refresh(context.Background()); err == nil || vb.keys.url != "" {
		t.Fatalf("https issuer's plaintext jwks_uri used: %v %q", err, vb.keys.url)
	}
	va, _ := New(Config{Issuer: srv.URL + "/a", Audience: testAudience, TLSConfig: tlsCfg})
	if err := va.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	jwksPath.Store("/keys2")
	if err := va.Refresh(context.Background()); err == nil || va.keys.url != "" {
		t.Fatalf("a 404 on the discovered JWKS URL kept it: %v %q", err, va.keys.url)
	}
	if err := va.Refresh(context.Background()); err != nil || va.keys.url != srv.URL+"/keys2" {
		t.Fatalf("not rediscovered: %v %q", err, va.keys.url)
	}
	// A configured URL is never forgotten.
	vc, _ := New(Config{Issuer: srv.URL + "/a", Audience: testAudience, TLSConfig: tlsCfg, JWKSURL: srv.URL + "/gone"})
	_ = vc.Refresh(context.Background())
	if vc.keys.url != srv.URL+"/gone" {
		t.Fatalf("configured JWKS URL forgotten: %q", vc.keys.url)
	}
}

// With no usable document, the error says why; a document naming the
// issuer without a jwks_uri passes to the next candidate.
func TestDiscoveryErrors(t *testing.T) {
	const jwks = `{"issuer":"ISS","jwks_uri":"ISS/certs"}`
	cases := []struct {
		name    string
		answers map[string]func(w http.ResponseWriter, iss string)
		want    string
	}{
		{"server errors", map[string]func(http.ResponseWriter, string){
			"/.well-known/oauth-authorization-server/r": func(w http.ResponseWriter, _ string) { w.WriteHeader(500) },
		}, "no metadata document answered (last: HTTP status 500)"},
		{"another issuer", map[string]func(http.ResponseWriter, string){
			"/r/.well-known/openid-configuration": func(w http.ResponseWriter, iss string) {
				_, _ = io.WriteString(w, `{"issuer":"`+iss+`/","jwks_uri":"`+iss+`/certs"}`)
			},
		}, "one names another"},
		{"no jwks_uri anywhere", map[string]func(http.ResponseWriter, string){
			"/.well-known/oauth-authorization-server/r": func(w http.ResponseWriter, iss string) {
				_, _ = io.WriteString(w, `{"issuer":"`+iss+`"}`)
			},
		}, "has no jwks_uri"},
		{"jwks_uri in the second document", map[string]func(http.ResponseWriter, string){
			"/.well-known/oauth-authorization-server/r": func(w http.ResponseWriter, iss string) {
				_, _ = io.WriteString(w, `{"issuer":"`+iss+`"}`)
			},
			"/r/.well-known/openid-configuration": func(w http.ResponseWriter, iss string) {
				_, _ = io.WriteString(w, strings.ReplaceAll(jwks, "ISS", iss))
			},
		}, ""},
	}
	for _, c := range cases {
		var iss string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if f, ok := c.answers[r.URL.Path]; ok {
				f(w, iss)
				return
			}
			w.WriteHeader(404)
		}))
		iss = srv.URL + "/r"
		got, err := discover(t.Context(), srv.Client(), iss)
		srv.Close()
		switch {
		case c.want == "" && (err != nil || got != iss+"/certs"):
			t.Errorf("%s: %q %v", c.name, got, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// One candidate that hangs leaves time for the next.
func TestDiscoveryCandidateDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("waits candidateTimeout")
	}
	var iss string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server/r":
			<-r.Context().Done()
		case "/r/.well-known/openid-configuration":
			_, _ = io.WriteString(w, `{"issuer":"`+iss+`","jwks_uri":"`+iss+`/certs"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	iss = srv.URL + "/r"
	ctx, cancel := context.WithTimeout(t.Context(), fetchTimeout)
	defer cancel()
	if got, err := discover(ctx, srv.Client(), iss); err != nil || got != iss+"/certs" {
		t.Errorf("%q %v", got, err)
	}
}
