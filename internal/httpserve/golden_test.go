package httpserve

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The static and passthrough answers, byte for byte, as they were before
// the oauth mode existed (#2): what a refused request gets, and what the
// listener check says. A change here changes what existing deployments see.
func TestGoldenRefusals(t *testing.T) {
	unavailable := func(context.Context, string) (string, error) { return "", ErrUnavailable }
	other := func(context.Context, string) (string, error) { return "", errors.New("anything else") }
	tests := []struct {
		name   string
		verify Verifier
		header string
		status int
		want   http.Header
		body   string
	}{
		{"no header", StaticToken(secret), "", 401,
			http.Header{"Www-Authenticate": {`Bearer realm="arc-mcp"`}, "Content-Type": {"text/plain; charset=utf-8"}, "X-Content-Type-Options": {"nosniff"}},
			"unauthorized: a valid bearer token is required\n"},
		{"wrong token", StaticToken(secret), "Bearer nope", 401,
			http.Header{"Www-Authenticate": {`Bearer realm="arc-mcp"`}, "Content-Type": {"text/plain; charset=utf-8"}, "X-Content-Type-Options": {"nosniff"}},
			"unauthorized: a valid bearer token is required\n"},
		{"not bearer", StaticToken(secret), "Basic " + secret, 401,
			http.Header{"Www-Authenticate": {`Bearer realm="arc-mcp"`}, "Content-Type": {"text/plain; charset=utf-8"}, "X-Content-Type-Options": {"nosniff"}},
			"unauthorized: a valid bearer token is required\n"},
		{"verifier error", other, "Bearer x", 401,
			http.Header{"Www-Authenticate": {`Bearer realm="arc-mcp"`}, "Content-Type": {"text/plain; charset=utf-8"}, "X-Content-Type-Options": {"nosniff"}},
			"unauthorized: a valid bearer token is required\n"},
		{"unavailable", unavailable, "Bearer x", 503,
			http.Header{"Retry-After": {"5"}, "Content-Type": {"text/plain; charset=utf-8"}, "X-Content-Type-Options": {"nosniff"}},
			"the token cannot be verified right now; try again shortly\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := Handler(mcpServer(t), Options{Verify: tt.verify})
			for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
				req := httptest.NewRequestWithContext(t.Context(), method, Path, strings.NewReader(`{}`))
				if tt.header != "" {
					req.Header.Set("Authorization", tt.header)
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != tt.status {
					t.Errorf("%s: status %d, want %d", method, rec.Code, tt.status)
				}
				if got := rec.Header(); !equalHeader(got, tt.want) {
					t.Errorf("%s: header %v, want %v", method, got, tt.want)
				}
				if rec.Body.String() != tt.body {
					t.Errorf("%s: body %q, want %q", method, rec.Body.String(), tt.body)
				}
			}
		})
	}
}

func equalHeader(a, b http.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		w := b[k]
		if len(v) != len(w) {
			return false
		}
		for i := range v {
			if v[i] != w[i] {
				return false
			}
		}
	}
	return true
}

func TestGoldenListenerTexts(t *testing.T) {
	lan := &net.TCPAddr{IP: net.ParseIP("192.168.1.10"), Port: 8080}
	lo := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}
	v := StaticToken(secret)
	errs := []struct {
		addr net.Addr
		opts Options
		want string
	}{
		{lo, Options{AllowAnyHost: true}, "refusing --allow-any-host without an inbound token: any web page open on this machine could reach the endpoint through DNS rebinding. Set ARC_MCP_HTTP_TOKEN_FILE (or ARC_MCP_HTTP_TOKEN), or pass --insecure-listen"},
		{lan, Options{Verify: v, RequireTLS: true}, "refusing to listen on 192.168.1.10:8080 without TLS: every request carries a caller's Arc token. Set --tls-cert and --tls-key, or pass --tls-upstream when TLS terminates in front of arc-mcp"},
		{lan, Options{}, "refusing to listen on 192.168.1.10:8080 without an inbound token: anyone who can reach it could query Arc with arc-mcp's token. Set ARC_MCP_HTTP_TOKEN_FILE (or ARC_MCP_HTTP_TOKEN), listen on 127.0.0.1, or pass --insecure-listen"},
	}
	for _, tt := range errs {
		err := checkListener(tt.addr, tt.opts)
		if err == nil || err.Error() != tt.want {
			t.Errorf("%v %+v: %v\nwant %s", tt.addr, tt.opts.RequireTLS, err, tt.want)
		}
	}
	warns := []struct {
		opts Options
		want string
	}{
		{Options{InsecureListen: true}, "WARNING: --insecure-listen: 192.168.1.10:8080 accepts requests from anyone who can reach it, with no token\n"},
		{Options{Verify: v}, "WARNING: 192.168.1.10:8080 is not loopback and serves plain HTTP: the inbound token travels in cleartext unless TLS terminates in front of arc-mcp\n"},
		{Options{Verify: v, TLSCertFile: "c", TLSKeyFile: "k"}, ""},
	}
	for _, tt := range warns {
		var buf bytes.Buffer
		w := log.Writer()
		log.SetOutput(&buf)
		flags := log.Flags()
		log.SetFlags(0)
		err := checkListener(lan, tt.opts)
		log.SetOutput(w)
		log.SetFlags(flags)
		if err != nil || buf.String() != tt.want {
			t.Errorf("%+v: err %v, log %q, want %q", tt.opts, err, buf.String(), tt.want)
		}
	}
}

// A Gate counts as inbound authentication wherever Verify did.
func TestGateIsAuthentication(t *testing.T) {
	gate := func(h http.Handler) http.Handler { return h }
	lan := &net.TCPAddr{IP: net.ParseIP("192.168.1.10"), Port: 8080}
	lo := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}
	if err := checkListener(lo, Options{AllowAnyHost: true, Gate: gate}); err != nil {
		t.Errorf("gate + --allow-any-host on loopback: %v", err)
	}
	err := checkListener(lan, Options{Gate: gate, RequireTLS: true})
	if err == nil || !strings.Contains(err.Error(), "a caller's access token") {
		t.Errorf("gate without TLS on a LAN address: %v", err)
	}
	if err := checkListener(lan, Options{Gate: gate}); err != nil {
		t.Errorf("gate with --tls-upstream on a LAN address: %v", err)
	}
	// The gate replaces Verify: a request it passes is served, and Verify
	// is not consulted.
	called := false
	h := Handler(mcpServer(t), Options{Gate: gate, Verify: func(context.Context, string) (string, error) { called = true; return "", errors.New("no") }})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	req = httptest.NewRequestWithContext(t.Context(), http.MethodPost, Path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if called || rec.Code == http.StatusUnauthorized {
		t.Errorf("Verify consulted (%v) or 401 (%d)", called, rec.Code)
	}
}
