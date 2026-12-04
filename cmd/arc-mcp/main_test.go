package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveToken(t *testing.T) {
	// ARC_TOKEN_FILE takes highest precedence.
	t.Run("file wins over env", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "token.txt")
		if err := os.WriteFile(f, []byte("file-token\n"), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("ARC_TOKEN_FILE", f)
		t.Setenv("ARC_TOKEN", "env-token")
		got, err := resolveToken("flag-token")
		if err != nil || got != "file-token" {
			t.Errorf("resolveToken = (%q, %v), want (\"file-token\", nil)", got, err)
		}
	})

	// ARC_TOKEN beats --arc-token flag.
	t.Run("env wins over flag", func(t *testing.T) {
		t.Setenv("ARC_TOKEN_FILE", "")
		t.Setenv("ARC_TOKEN", "env-token")
		got, err := resolveToken("flag-token")
		if err != nil || got != "env-token" {
			t.Errorf("resolveToken = (%q, %v), want (\"env-token\", nil)", got, err)
		}
	})

	// Falls back to the flag value when nothing else is set.
	t.Run("flag fallback", func(t *testing.T) {
		t.Setenv("ARC_TOKEN_FILE", "")
		t.Setenv("ARC_TOKEN", "")
		got, err := resolveToken("flag-token")
		if err != nil || got != "flag-token" {
			t.Errorf("resolveToken = (%q, %v), want (\"flag-token\", nil)", got, err)
		}
	})

	// Trailing newline is stripped from file.
	t.Run("file trailing whitespace stripped", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "token.txt")
		if err := os.WriteFile(f, []byte("  mytoken  \r\n"), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("ARC_TOKEN_FILE", f)
		t.Setenv("ARC_TOKEN", "")
		got, err := resolveToken("")
		if err != nil || got != "mytoken" {
			t.Errorf("resolveToken = (%q, %v), want (\"mytoken\", nil)", got, err)
		}
	})

	// Missing file returns an error.
	t.Run("missing file returns error", func(t *testing.T) {
		t.Setenv("ARC_TOKEN_FILE", "/nonexistent/path/token.txt")
		t.Setenv("ARC_TOKEN", "")
		_, err := resolveToken("")
		if err == nil {
			t.Error("resolveToken with missing file should return error")
		}
	})

	// An empty (or whitespace-only) file is refused, not read as no token.
	t.Run("empty file returns error", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "token.txt")
		if err := os.WriteFile(f, []byte(" \n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("ARC_TOKEN_FILE", f)
		t.Setenv("ARC_TOKEN", "fallback")
		if tok, err := resolveToken(""); err == nil {
			t.Errorf("empty ARC_TOKEN_FILE accepted as %q", tok)
		}
	})
}

func TestValidateArcURL(t *testing.T) {
	tests := []struct {
		name     string
		url      string
		token    string
		insecure bool
		wantErr  bool
	}{
		{"https remote with token ok", "https://arc.example.com", "abc", false, false},
		{"http localhost with token ok", "http://localhost:8000", "abc", false, false},
		{"http 127.0.0.1 with token ok", "http://127.0.0.1:8000", "abc", false, false},
		{"http ::1 with token ok", "http://[::1]:8000", "abc", false, false},
		{"http IPv4-mapped loopback with token ok", "http://[::ffff:127.0.0.1]:8000", "abc", false, false},
		// A name under .localhost is not exempt from HTTP_PROXY: remote.
		{"http *.localhost with token rejected", "http://foo.localhost:8000", "abc", false, true},
		{"http *.localhost in passthrough (caller tokens) rejected", "http://foo.localhost:8000", "caller", false, true},
		{"http *.localhost with query and no token rejected", "http://foo.localhost:8000/?p=abc", "", false, true},
		{"http *.localhost without token ok", "http://foo.localhost:8000", "", false, false},
		{"http *.localhost with token and insecure ok", "http://foo.localhost:8000", "abc", true, false},
		{"https *.localhost with token ok", "https://foo.localhost:8000", "abc", false, false},
		{"http LOCALHOST with token rejected", "http://LOCALHOST:8000", "abc", false, true},
		{"http remote with token rejected", "http://arc.example.com", "abc", false, true},
		{"http remote without token ok", "http://arc.example.com", "", false, false},
		{"http remote with token and insecure ok", "http://arc.example.com", "abc", true, false},
		{"empty url rejected", "", "abc", false, true},
		{"bad scheme rejected", "ftp://arc.example.com", "abc", false, true},
		{"missing host rejected", "https://", "abc", false, true},
		// A query string or userinfo in the URL is sent on every request,
		// and can carry credentials: the same rule as a token.
		{"http remote with query and no token rejected", "http://arc.example.com/?p=abc", "", false, true},
		{"http remote with userinfo and no token rejected", "http://u:p@arc.example.com", "", false, true},
		{"http remote with query and token rejected", "http://arc.example.com/?k=v", "abc", false, true},
		{"http remote with query and insecure ok", "http://arc.example.com/?p=abc", "", true, false},
		{"http loopback with query ok", "http://127.0.0.1:8000/?p=abc", "", false, false},
		{"https remote with query and userinfo ok", "https://u:p@arc.example.com/?p=abc", "", false, false},
		{"http remote with empty query ok", "http://arc.example.com/?", "", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateArcURL(tt.url, tt.token, tt.insecure)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateArcURL(%q, token=%q, insecure=%v) err = %v, wantErr %v", tt.url, tt.token, tt.insecure, err, tt.wantErr)
			}
		})
	}
}

// The refusals name the host, never the query string or the userinfo.
func TestValidateArcURL_ErrorsOmitQueryAndUserinfo(t *testing.T) {
	for _, raw := range []string{
		"http://user-marker:pass-marker@arc.example.com/arc/?p=query-marker",
		"http://user-marker:pass-marker@arc.example.com/%zz?p=query-marker",
	} {
		err := validateArcURL(raw, "", false)
		if err == nil {
			t.Fatalf("%q: accepted", raw)
		}
		for _, s := range []string{"user-marker", "pass-marker", "query-marker"} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%q: error carries %q: %v", raw, s, err)
			}
		}
		if !strings.Contains(err.Error(), "arc.example.com") {
			t.Errorf("%q: error does not name the host: %v", raw, err)
		}
	}
}

// TestCheckExtensionEnv pins what --extension refuses: a lost marker (the
// whole environment missing, mcpb#297), and every sign of a partial one,
// whatever token or URL the process inherited otherwise.
func TestCheckExtensionEnv(t *testing.T) {
	good := map[string]string{
		"ARC_MCP_EXTENSION": "1",
		"ARC_URL":           "https://arc.example.com",
		"ARC_TOKEN":         "secret-token-value",
		"ARC_TOKEN_FILE":    "",
	}
	with := func(edit func(map[string]string)) func(string) (string, bool) {
		env := map[string]string{}
		for k, v := range good {
			env[k] = v
		}
		edit(env)
		return func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		}
	}
	cases := []struct {
		name string
		edit func(map[string]string)
		want string // substring of the error; "" means accepted
	}{
		{"all delivered", func(map[string]string) {}, ""},
		{"URL cleared to the default", func(e map[string]string) { e["ARC_URL"] = "" }, ""},
		{"marker missing, inherited token and URL", func(e map[string]string) { delete(e, "ARC_MCP_EXTENSION") }, "ARC_URL set: yes, ARC_TOKEN set: yes): Claude Desktop did not pass"},
		{"everything missing", func(e map[string]string) {
			delete(e, "ARC_MCP_EXTENSION")
			delete(e, "ARC_URL")
			delete(e, "ARC_TOKEN")
		}, "ARC_URL set: no, ARC_TOKEN set: no): Claude Desktop did not pass"},
		{"marker empty", func(e map[string]string) { e["ARC_MCP_EXTENSION"] = "" }, "mcpb#297"},
		{"marker 0", func(e map[string]string) { e["ARC_MCP_EXTENSION"] = "0" }, "mcpb#297"},
		{"marker true", func(e map[string]string) { e["ARC_MCP_EXTENSION"] = "true" }, "mcpb#297"},
		{"URL left out (empty values dropped)", func(e map[string]string) { delete(e, "ARC_URL") }, ""},
		{"token missing", func(e map[string]string) { delete(e, "ARC_TOKEN") }, "ARC_TOKEN is empty"},
		{"token empty", func(e map[string]string) { e["ARC_TOKEN"] = "" }, "ARC_TOKEN is empty"},
		{"token placeholder", func(e map[string]string) { e["ARC_TOKEN"] = "${user_config.arc_token}" }, "ARC_TOKEN holds"},
		{"URL placeholder", func(e map[string]string) { e["ARC_URL"] = "${user_config.arc_url}" }, "ARC_URL holds"},
		{"token file inherited", func(e map[string]string) { e["ARC_TOKEN_FILE"] = "/home/u/.arc-token" }, "remove it there"},
		{"token file missing", func(e map[string]string) { delete(e, "ARC_TOKEN_FILE") }, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkExtensionEnv(with(tc.edit))
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.want != "" && err == nil:
				t.Fatalf("accepted; want a refusal naming %q", tc.want)
			case err != nil && !strings.Contains(err.Error(), tc.want):
				t.Fatalf("error %q does not name %q", err, tc.want)
			case err != nil && (strings.Contains(err.Error(), "secret-token-value") || strings.Contains(err.Error(), "/home/u/.arc-token")):
				t.Fatalf("error %q carries a value", err)
			}
		})
	}
}
