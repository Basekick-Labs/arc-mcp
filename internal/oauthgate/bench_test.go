package oauthgate

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/basekick-labs/arc-mcp/internal/httpserve"
)

// The cost the oauth gate adds to one /mcp request, against the static
// mode's shared-token check: both serve the same JSON-RPC ping.
func benchPing(b *testing.B, h http.Handler, auth string) {
	b.Helper()
	w := log.Writer()
	log.SetOutput(io.Discard)
	b.Cleanup(func() { log.SetOutput(w) })
	b.ReportAllocs()
	for b.Loop() {
		req := httptest.NewRequestWithContext(b.Context(), http.MethodPost, httpserve.Path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", auth)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("%d %s", rec.Code, rec.Body)
		}
	}
}

func BenchmarkPingStatic(b *testing.B) {
	r := newGateRig(b)
	h := httpserve.Handler(r.server, httpserve.Options{Verify: httpserve.StaticToken("shared-token-value"), MaxConcurrent: 16})
	benchPing(b, h, "Bearer shared-token-value")
}

func BenchmarkPingOAuth(b *testing.B) {
	r := newGateRig(b)
	h := httpserve.Handler(r.server, httpserve.Options{Gate: r.gate.Wrap, WellKnown: r.gate.Metadata(), MaxConcurrent: 16})
	benchPing(b, h, "Bearer "+token(b, "alice-sub"))
}
