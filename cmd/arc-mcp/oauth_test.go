package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/basekick-labs/arc-mcp/internal/oauth"
	"github.com/basekick-labs/arc-mcp/internal/oauthgate"
)

// The one table of what each mode decides. static and passthrough are
// what main did before the oauth mode; oauth never verifies or forwards
// the inbound header (it is an access token Arc must never see).
func TestPlanFor(t *testing.T) {
	want := map[string]authPlan{
		"static":      {ownArcToken: true, sharedHTTPToken: true},
		"passthrough": {callerTokens: true, verifyCallerHeader: true, headerMiddleware: true, requireTLS: true},
		"oauth":       {oauth: true, callerTokens: true, requireTLS: true},
	}
	for mode, w := range want {
		if got, ok := planFor(mode); !ok || got != w {
			t.Errorf("%s: %+v, want %+v", mode, got, w)
		}
	}
	for _, bad := range []string{"", "OAuth", "Static", "jwt"} {
		if _, ok := planFor(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func unsetEnv(t *testing.T, keys ...string) {
	t.Helper()
	for _, k := range keys {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
}

func TestCheckOAuthMode(t *testing.T) {
	unsetEnv(t, "ARC_TOKEN", "ARC_TOKEN_FILE", "ARC_MCP_HTTP_TOKEN", "ARC_MCP_HTTP_TOKEN_FILE")
	if err := checkOAuthMode("http", "", "https://arc.example.com", false); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		env, transport, flagTok, url string
		insecureListen               bool
	}{
		{"", "stdio", "", "https://arc.example.com", false},
		{"ARC_TOKEN", "http", "", "https://arc.example.com", false},
		{"ARC_TOKEN_FILE", "http", "", "https://arc.example.com", false},
		{"", "http", "x", "https://arc.example.com", false},
		{"ARC_MCP_HTTP_TOKEN", "http", "", "https://arc.example.com", false},
		{"ARC_MCP_HTTP_TOKEN_FILE", "http", "", "https://arc.example.com", false},
		{"", "http", "", "https://arc.example.com", true},
		{"", "http", "", "https://arc.example.com/?token=x", false},
		{"", "http", "", "https://u:p@arc.example.com", false},
	}
	for _, c := range cases {
		unsetEnv(t, "ARC_TOKEN", "ARC_TOKEN_FILE", "ARC_MCP_HTTP_TOKEN", "ARC_MCP_HTTP_TOKEN_FILE")
		if c.env != "" {
			t.Setenv(c.env, "/x")
		}
		if checkOAuthMode(c.transport, c.flagTok, c.url, c.insecureListen) == nil {
			t.Errorf("%+v accepted", c)
		}
	}
	// The plaintext guard treats the mapped tokens as credentials (H1).
	if validateArcURL("http://203.0.113.5:8000", "caller", false) == nil {
		t.Error("oauth with a plaintext remote Arc URL accepted")
	}
	if validateArcURL("http://127.0.0.1:8000", "caller", false) != nil {
		t.Error("oauth with a loopback Arc URL refused")
	}
}

func clearOAuthEnv(t *testing.T) {
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "ARC_MCP_OAUTH_") {
			unsetEnv(t, k)
		}
	}
}

// Outside the oauth mode an oauth setting is refused, from a flag or the
// environment, so OAuth is never silently off (M11).
func TestOAuthSettingsRefusedInOtherModes(t *testing.T) {
	clearOAuthEnv(t)
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	registerOAuthFlags(fs)
	if err := checkOAuthUnset(fs, "static", false); err != nil {
		t.Fatalf("nothing set: %v", err)
	}
	t.Setenv(envOAuthUntyped, "false")
	t.Setenv(envOAuthProxy, "0")
	if err := fs.Parse([]string{"--oauth-untyped-tokens=false"}); err != nil {
		t.Fatal(err)
	}
	if err := checkOAuthUnset(fs, "static", false); err != nil {
		t.Fatalf("booleans set to false: %v", err)
	}
	for _, k := range []string{envOAuthIssuer, envOAuthUntyped, envOAuthMapping, "ARC_MCP_OAUTH_TYPO"} {
		clearOAuthEnv(t)
		t.Setenv(k, "true")
		if err := checkOAuthUnset(fs, "static", false); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s in static: %v", k, err)
		}
	}
	clearOAuthEnv(t)
	if err := fs.Parse([]string{"--oauth-issuer", "https://idp.example"}); err != nil {
		t.Fatal(err)
	}
	if err := checkOAuthUnset(fs, "passthrough", false); err == nil || !strings.Contains(err.Error(), "--oauth-issuer") {
		t.Errorf("flag in passthrough: %v", err)
	}
}

// Kubernetes puts service-link variables in every pod for each Service in
// its namespace; a Service named arc-mcp-oauth gives these. They must stop
// no pod from starting, in any mode, while a misspelt setting still does.
func TestServiceLinksAreNotSettings(t *testing.T) {
	links := []string{
		"ARC_MCP_OAUTH_SERVICE_HOST", "ARC_MCP_OAUTH_SERVICE_PORT", "ARC_MCP_OAUTH_SERVICE_PORT_HTTP",
		"ARC_MCP_OAUTH_PORT", "ARC_MCP_OAUTH_PORT_8080_TCP", "ARC_MCP_OAUTH_PORT_8080_TCP_ADDR",
		"ARC_MCP_OAUTH_PORT_8080_TCP_PORT", "ARC_MCP_OAUTH_PORT_8080_TCP_PROTO", "ARC_MCP_OAUTH_PORT_53_UDP",
		"ARC_MCP_OAUTH_PROXY_SERVICE_HOST", "ARC_MCP_OAUTH_ISSUER_PORT_443_SCTP_ADDR",
	}
	clearOAuthEnv(t)
	for _, k := range links {
		t.Setenv(k, "10.0.0.1")
	}
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	registerOAuthFlags(fs)
	if err := checkOAuthUnset(fs, "static", false); err != nil {
		t.Errorf("service links in static: %v", err)
	}
	if err := checkOAuthEnv(); err != nil {
		t.Errorf("service links in oauth: %v", err)
	}
	// Names that only look close stay refused as misspellings.
	for _, k := range []string{"ARC_MCP_OAUTH_ISUER", "ARC_MCP_OAUTH_SERVICE_HOSTS", "ARC_MCP_OAUTH_PORT_X", "ARC_MCP_OAUTH_PORT_8080_HTTP"} {
		t.Setenv(k, "x")
		if err := checkOAuthEnv(); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s in oauth: %v", k, err)
		}
		if err := checkOAuthUnset(fs, "static", false); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s in static: %v", k, err)
		}
		unsetEnv(t, k)
	}
}

// --extension is the Claude Desktop extension's flag: its manifest pins
// static mode, so another mode is refused at once (it would refuse the
// ARC_TOKEN the extension needs), and an oauth setting inherited from the
// environment Claude Desktop starts from is ignored with a warning.
func TestExtensionAndOAuth(t *testing.T) {
	for _, m := range []string{"static", "Static", "bogus"} {
		if err := checkExtensionMode(m, "stdio"); err != nil {
			t.Errorf("%s: %v (an unknown mode is left to the mode check)", m, err)
		}
	}
	for _, m := range []string{"oauth", "passthrough"} {
		if err := checkExtensionMode(m, "stdio"); err == nil || !strings.Contains(err.Error(), "drop --extension") {
			t.Errorf("%s: %v", m, err)
		}
	}
	// The oauth settings are ignored under --extension only because there
	// is no listener: an HTTP transport with --extension is refused.
	for _, tr := range []string{"http", "HTTP"} {
		if err := checkExtensionMode("static", tr); err == nil || !strings.Contains(err.Error(), "runs over stdio") {
			t.Errorf("static over %s: %v", tr, err)
		}
	}
	clearOAuthEnv(t)
	t.Setenv(envOAuthIssuer, "https://idp.example")
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	registerOAuthFlags(fs)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	if err := checkOAuthUnset(fs, "static", true); err != nil || !strings.Contains(logs.String(), "WARNING: "+envOAuthIssuer+" is set") {
		t.Errorf("inherited oauth setting under --extension: %v, log %q", err, logs.String())
	}
	if err := checkOAuthUnset(fs, "static", false); err == nil {
		t.Error("the same setting without --extension must still be refused")
	}
}

func TestSetupOAuth(t *testing.T) {
	clearOAuthEnv(t)
	dir := t.TempDir()
	mapping := filepath.Join(dir, "m.json")
	iss := "http://127.0.0.1:18121/realms/arc"
	if err := os.WriteFile(mapping, []byte(`{"issuer":"`+iss+`","identities":[{"subject":"s","arc_token":"t","name":"alice"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	arcVerify := func(context.Context, string) (string, error) { return "arc-token:1", nil }
	settings := func(kv ...string) oauthSettings {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		s := registerOAuthFlags(fs)
		if err := fs.Parse(kv); err != nil {
			t.Fatal(err)
		}
		return s
	}
	base := []string{"--oauth-issuer", iss, "--oauth-resource", "http://127.0.0.1:18122/mcp", "--oauth-mapping-file", mapping}
	om, err := setupOAuth(settings(base...), arcVerify)
	if err != nil {
		t.Fatal(err)
	}
	if om.cfg.Audience != "http://127.0.0.1:18122/mcp" || om.scopes != "none" || om.store.Len() != 1 ||
		om.cfg.UntypedAccessToken != nil || om.cfg.ProxyFromEnvironment || om.cfg.JWKSURL != "" || om.cfg.Issuer != iss {
		t.Errorf("defaults: %+v", om)
	}
	// Non-default values of every key.
	om, err = setupOAuth(settings(append(base, "--oauth-audience", "arc-mcp-aud", "--oauth-jwks-url", "http://127.0.0.1:18121/realms/arc/protocol/openid-connect/certs",
		"--oauth-scopes", "arc-mcp arc:read", "--oauth-untyped-tokens", "--oauth-proxy-from-env")...), arcVerify)
	if err != nil {
		t.Fatal(err)
	}
	if om.cfg.Audience != "arc-mcp-aud" || om.scopes != "arc-mcp arc:read" || om.cfg.UntypedAccessToken == nil || !om.cfg.ProxyFromEnvironment ||
		om.cfg.JWKSURL != "http://127.0.0.1:18121/realms/arc/protocol/openid-connect/certs" || !strings.HasSuffix(om.jwks, "/certs") {
		t.Errorf("non-default: %+v", om)
	}
	if lines := om.configLog(); len(lines) != 3 || !strings.Contains(lines[2], "--oauth-untyped-tokens") {
		t.Errorf("config log: %q", lines)
	}
	om, err = setupOAuth(settings("--oauth-issuer", iss, "--oauth-resource", "http://127.0.0.1:18122/arc/mcp", "--oauth-mapping-file", mapping), arcVerify)
	if err != nil {
		t.Fatal(err)
	}
	if om.gate.MetadataURL() != "http://127.0.0.1:18122/.well-known/oauth-protected-resource/arc/mcp" {
		t.Errorf("metadata URL %s", om.gate.MetadataURL())
	}
	bad := [][]string{
		{"--oauth-resource", "http://127.0.0.1:18122/mcp", "--oauth-mapping-file", mapping},
		{"--oauth-issuer", iss, "--oauth-mapping-file", mapping},
		{"--oauth-issuer", iss, "--oauth-resource", "http://127.0.0.1:18122/mcp"},
		{"--oauth-issuer", iss + "/", "--oauth-resource", "http://127.0.0.1:18122/mcp", "--oauth-mapping-file", mapping},
		{"--oauth-issuer", "http://idp.example/realms/arc", "--oauth-resource", "http://127.0.0.1:18122/mcp", "--oauth-mapping-file", mapping},
		{"--oauth-issuer", iss, "--oauth-resource", "http://mcp.example/mcp", "--oauth-mapping-file", mapping},
		{"--oauth-issuer", iss, "--oauth-resource", "http://127.0.0.1:18122/mcp/", "--oauth-mapping-file", mapping},
		{"--oauth-issuer", iss, "--oauth-resource", "http://127.0.0.1:18122/mcp", "--oauth-mapping-file", mapping, "--oauth-scopes", "offline_access"},
		{"--oauth-issuer", iss, "--oauth-resource", "http://127.0.0.1:18122/mcp", "--oauth-mapping-file", mapping, "--oauth-jwks-url", "http://203.0.113.5/certs"},
		{"--oauth-issuer", iss, "--oauth-resource", "http://127.0.0.1:18122/mcp", "--oauth-mapping-file", filepath.Join(dir, "none.json")},
	}
	for _, kv := range bad {
		if _, err := setupOAuth(settings(kv...), arcVerify); err == nil {
			t.Errorf("%v accepted", kv)
		}
	}
	t.Setenv("ARC_MCP_OAUTH_SCOPE", "arc-mcp") // the singular: a typo
	if _, err := setupOAuth(settings(base...), arcVerify); err == nil || !strings.Contains(err.Error(), "ARC_MCP_OAUTH_SCOPE") {
		t.Errorf("unknown oauth variable: %v", err)
	}
}

func TestOAuthWarnings(t *testing.T) {
	lo := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 18122}
	lan := &net.TCPAddr{IP: net.ParseIP("192.168.1.10"), Port: 18122}
	cases := []struct {
		resource string
		ln       net.Addr
		anyHost  bool
		want     []string
	}{
		{"http://127.0.0.1:18122/mcp", lo, false, nil},
		{"https://mcp.example.com/mcp", lan, false, nil},
		{"https://mcp.example.com/mcp", lo, true, nil},
		{"https://mcp.example.com/mcp", lo, false, []string{"DNS-rebinding"}},
		{"https://mcp.example.com/arc/mcp", lan, false, []string{`path "/arc/mcp"`}},
		{"https://mcp.example.com/arc/mcp", lo, false, []string{`path "/arc/mcp"`, "DNS-rebinding"}},
	}
	for _, c := range cases {
		u, err := oauthgate.ParseResource(c.resource)
		if err != nil {
			t.Fatal(err)
		}
		g, err := oauthgate.New(oauthgate.Config{Issuer: "https://idp.example", Resource: c.resource, Verifier: nopVerifier{}, Mapping: &oauthgate.Store{}, ArcVerify: func(context.Context, string) (string, error) { return "", nil }})
		if err != nil {
			t.Fatal(err)
		}
		got := (&oauthMode{resourceURL: u, resource: c.resource, gate: g}).warnings(c.ln, c.anyHost)
		if len(got) != len(c.want) {
			t.Errorf("%s %v %v: %q", c.resource, c.ln, c.anyHost, got)
			continue
		}
		for i, w := range c.want {
			if !strings.Contains(got[i], w) {
				t.Errorf("%s: %q lacks %q", c.resource, got[i], w)
			}
		}
	}
}

type nopVerifier struct{}

func (nopVerifier) Verify(context.Context, string) (*oauth.Token, error) {
	return nil, errors.New("no")
}

// --oauth-scopes given twice on the command line is refused: only the last
// value would be required, fewer scopes than written. One value with every
// scope, or the variable with one flag over it (a flag replaces its
// variable, as every flag does), starts. The usage names the value
// "scopes" (the flag is no plain string flag, so it would say "value").
func TestOAuthScopesGivenOnce(t *testing.T) {
	dir := t.TempDir()
	mapping := filepath.Join(dir, "m.json")
	iss := "http://127.0.0.1:18121/realms/arc"
	if err := os.WriteFile(mapping, []byte(`{"issuer":"`+iss+`","identities":[{"subject":"s","arc_token":"t","name":"alice"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	arcVerify := func(context.Context, string) (string, error) { return "arc-token:1", nil }
	base := []string{"--oauth-issuer", iss, "--oauth-resource", "http://127.0.0.1:18122/mcp", "--oauth-mapping-file", mapping}
	setup := func(kv ...string) (*oauthMode, error) {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		s := registerOAuthFlags(fs)
		if err := fs.Parse(append(append([]string{}, base...), kv...)); err != nil {
			t.Fatal(err)
		}
		return setupOAuth(s, arcVerify)
	}
	for _, kv := range [][]string{
		{"--oauth-scopes", "mcp:read", "--oauth-scopes", "arc"},
		{"--oauth-scopes=mcp:read", "--oauth-scopes=arc"},
		{"--oauth-scopes", "arc", "--oauth-scopes", "arc"},
		{"--oauth-scopes", "a", "--oauth-scopes", "b", "--oauth-scopes", "c"},
	} {
		_, err := setup(kv...)
		n := strings.Count(strings.Join(kv, " "), "--oauth-scopes")
		if err == nil || !strings.Contains(err.Error(), "--oauth-scopes is given "+string(rune('0'+n))+" times") {
			t.Errorf("%q: %v, want the repeat refused", kv, err)
		}
	}
	// Given, but naming no scope: refused (with the variable set: below).
	for _, v := range []string{"", " ", " , "} {
		if _, err := setup("--oauth-scopes", v); err == nil || !strings.Contains(err.Error(), "--oauth-scopes/ARC_MCP_OAUTH_SCOPES names no scope") {
			t.Errorf("--oauth-scopes %q: %v, want refused", v, err)
		}
	}
	om, err := setup("--oauth-scopes", "mcp:read arc")
	if err != nil || om.scopes != "mcp:read arc" {
		t.Fatalf("one value: %v, %+v", err, om)
	}
	t.Setenv(envOAuthScopes, "from-env")
	if om, err := setup(); err != nil || om.scopes != "from-env" {
		t.Fatalf("variable alone: %v, %+v", err, om)
	}
	if om, err := setup("--oauth-scopes", "arc"); err != nil || om.scopes != "arc" {
		t.Fatalf("variable and one flag: %v, %+v", err, om)
	}
	if _, err := setup("--oauth-scopes="); err == nil || !strings.Contains(err.Error(), "--oauth-scopes/ARC_MCP_OAUTH_SCOPES names no scope") {
		t.Fatalf("variable and an empty flag: %v, want refused", err)
	}
	for _, v := range []string{"", " ", " , "} {
		if _, err := setup("--oauth-scopes", v); err == nil || !strings.Contains(err.Error(), "--oauth-scopes/ARC_MCP_OAUTH_SCOPES names no scope") {
			t.Errorf("variable set, --oauth-scopes %q: %v, want refused", v, err)
		}
	}
	// The variable alone, naming no scope: refused too.
	for _, v := range []string{" ", ",", " , "} {
		t.Setenv(envOAuthScopes, v)
		if _, err := setup(); err == nil || !strings.Contains(err.Error(), "--oauth-scopes/ARC_MCP_OAUTH_SCOPES names no scope") {
			t.Errorf("ARC_MCP_OAUTH_SCOPES=%q: %v, want refused", v, err)
		}
	}
	t.Setenv(envOAuthScopes, "")
	if om, err := setup(); err != nil || om.scopes != "none" {
		t.Fatalf("variable empty, no flag: %v, %+v", err, om)
	}
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	registerOAuthFlags(fs)
	if name, _ := flag.UnquoteUsage(fs.Lookup("oauth-scopes")); name != "scopes" {
		t.Errorf("usage names the value %q, want scopes", name)
	}
	// The binary: refused at startup in oauth mode, before the server
	// starts; in static and passthrough any oauth flag is refused, as before.
	listen := append([]string{"--transport", "http", "--listen", "127.0.0.1:0", "--auth-mode", "oauth"}, base...)
	code, _, stderr := runArcMCP(t, append(listen, "--oauth-scopes", "mcp:read", "--oauth-scopes", "arc")...)
	if code != 2 || indexOf(stderrLines(stderr), "Refusing to start: --oauth-scopes is given 2 times") < 0 || strings.Contains(stderr, "oauth: issuer") {
		t.Fatalf("oauth, repeat: exit %d\nstderr:\n%s", code, stderr)
	}
	code, _, stderr = runArcMCP(t, "--oauth-scopes", "a", "--oauth-scopes", "b")
	if code != 2 || !strings.Contains(stderr, "Refusing to start: --oauth-scopes is set but --auth-mode is static") {
		t.Fatalf("static, repeat: exit %d\nstderr:\n%s", code, stderr)
	}
}
