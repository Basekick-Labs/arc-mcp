package main

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	if err := checkOAuthUnset(fs, "static"); err != nil {
		t.Fatalf("nothing set: %v", err)
	}
	t.Setenv(envOAuthUntyped, "false")
	t.Setenv(envOAuthProxy, "0")
	if err := checkOAuthUnset(fs, "static"); err != nil {
		t.Fatalf("booleans set to false: %v", err)
	}
	for _, k := range []string{envOAuthIssuer, envOAuthUntyped, envOAuthMapping, "ARC_MCP_OAUTH_TYPO"} {
		clearOAuthEnv(t)
		t.Setenv(k, "true")
		if err := checkOAuthUnset(fs, "static"); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s in static: %v", k, err)
		}
	}
	clearOAuthEnv(t)
	if err := fs.Parse([]string{"--oauth-issuer", "https://idp.example"}); err != nil {
		t.Fatal(err)
	}
	if err := checkOAuthUnset(fs, "passthrough"); err == nil || !strings.Contains(err.Error(), "--oauth-issuer") {
		t.Errorf("flag in passthrough: %v", err)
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
	if om.audience != "http://127.0.0.1:18122/mcp" || om.scopes != "none" || om.store.Len() != 1 {
		t.Errorf("defaults: %+v", om)
	}
	// Non-default values of every key.
	om, err = setupOAuth(settings(append(base, "--oauth-audience", "arc-mcp-aud", "--oauth-jwks-url", "http://127.0.0.1:18121/realms/arc/protocol/openid-connect/certs",
		"--oauth-scopes", "arc-mcp arc:read", "--oauth-untyped-tokens", "--oauth-proxy-from-env")...), arcVerify)
	if err != nil {
		t.Fatal(err)
	}
	if om.audience != "arc-mcp-aud" || om.scopes != "arc-mcp arc:read" || !om.untyped || !om.proxyFromEnv || !strings.HasSuffix(om.jwks, "/certs") {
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
