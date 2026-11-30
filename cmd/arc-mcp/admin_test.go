package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/basekick-labs/arc-mcp/internal/arc"
	"github.com/basekick-labs/arc-mcp/internal/tools"
)

// Every admin refusal needs admin in --tools; without it, every other input
// passes, so the default startup cannot reach one.
func TestCheckAdminConfig(t *testing.T) {
	admin := tools.Groups{Admin: true}
	for _, tt := range []struct {
		name        string
		groups      tools.Groups
		passthrough bool
		transport   string
		httpToken   string
		insecure    bool
		want        string // "" = allowed
	}{
		{"stdio, admin alone", admin, false, "stdio", "", false, ""},
		{"stdio, admin,enterprise,ops", tools.Groups{Ops: true, Enterprise: true, Admin: true}, false, "stdio", "", false, ""},
		{"stdio, data and admin", tools.Groups{Data: true, Admin: true}, false, "stdio", "", false, "the data tools would query with it"},
		{"http, data and admin", tools.Groups{Data: true, Admin: true}, false, "http", "x", false, "the data tools would query with it"},
		{"http loopback, no inbound token", admin, false, "http", "", false, "Set ARC_MCP_HTTP_TOKEN_FILE"},
		{"http, --insecure-listen", admin, false, "http", "x", true, "drop --insecure-listen"},
		{"http, --insecure-listen, no token", admin, false, "http", "", true, "drop --insecure-listen"},
		{"http, inbound token", admin, false, "http", "x", false, ""},
		{"passthrough, data and admin", tools.Groups{Data: true, Admin: true}, true, "http", "", false, ""},
	} {
		err := checkAdminConfig(tt.groups, tt.passthrough, tt.transport, tt.httpToken, tt.insecure)
		if (tt.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", tt.name, err, tt.want)
		}
		off := tt.groups
		off.Admin = false
		if err := checkAdminConfig(off, tt.passthrough, tt.transport, tt.httpToken, tt.insecure); err != nil {
			t.Errorf("%s without admin: %v", tt.name, err)
		}
	}
}

// Passthrough's verifier knows whether the admin group is served, and
// forgets a token Arc rejects.
func TestNewCallerVerifier(t *testing.T) {
	for _, g := range []tools.Groups{{Data: true}, {Admin: true}, {Data: true, Admin: true}} {
		client := arc.NewClient("http://127.0.0.1:1", "", time.Second)
		if v := newCallerVerifier(client, g); v.AdminGroup != g.Admin || !client.Passthrough() {
			t.Errorf("%s: AdminGroup %v, passthrough %v", g, v.AdminGroup, client.Passthrough())
		}
	}
}

// With an inbound token already set, the --insecure-listen refusal does not
// ask for one.
func TestCheckAdminConfig_InsecureListenWithToken(t *testing.T) {
	err := checkAdminConfig(tools.Groups{Admin: true}, false, "http", "x", true)
	if err == nil || strings.Contains(err.Error(), "ARC_MCP_HTTP_TOKEN") {
		t.Errorf("%v", err)
	}
}

func TestCheckAdminToken(t *testing.T) {
	admin := tools.Groups{Admin: true}
	for _, tt := range []struct {
		perms []string
		want  bool
	}{
		{[]string{"read", "write", "delete", "admin"}, false},
		{[]string{"admin"}, false},
		{[]string{"read"}, true},
		{[]string{"read", "write", "delete"}, true},
		{nil, true}, // RBAC-only: a role never grants admin
	} {
		if err := checkAdminToken(admin, tt.perms); (err != nil) != tt.want {
			t.Errorf("%v: %v", tt.perms, err)
		}
		if err := checkAdminToken(tools.Groups{Data: true, Ops: true, Enterprise: true}, tt.perms); err != nil {
			t.Errorf("%v without admin: %v", tt.perms, err)
		}
	}
}

// The startup matrix, through main itself in a child process against a
// fake Arc: which configurations refuse (exit 2) and how many requests
// reached Arc first. The refusals of the configuration come before any
// request; the token's comes from Arc's own verify answer.
func TestAdminStartup(t *testing.T) {
	if raw := os.Getenv("ARC_MCP_TEST_MAIN"); raw != "" {
		var args []string
		if err := json.Unmarshal([]byte(raw), &args); err != nil {
			t.Fatal(err)
		}
		os.Args = append([]string{"arc-mcp"}, args...)
		main()
		return
	}
	for _, tt := range []struct {
		name     string
		args     []string
		env      []string
		verify   string // the verify answer's permissions; "404" for Arc's auth off
		down     bool
		refused  string // "" = starts
		requests int32  // -1 = any
		log      string
	}{
		{"stdio, data and admin", []string{"--tools=data,admin"}, nil, `["read","admin"]`, false, "the data tools would query with it", 0, ""},
		{"http loopback, no inbound token", []string{"--tools=admin", "--transport=http", "--listen=127.0.0.1:0"}, nil, `["admin"]`, false, "Set ARC_MCP_HTTP_TOKEN_FILE", 0, ""},
		{"http, --insecure-listen", []string{"--tools=admin", "--transport=http", "--listen=127.0.0.1:0", "--insecure-listen"}, []string{"ARC_MCP_HTTP_TOKEN=inbound"}, `["admin"]`, false, "drop --insecure-listen", 0, ""},
		{"verified read token", []string{"--tools=admin"}, nil, `["read"]`, false, "lacks the admin permission", 2, ""},
		{"verified RBAC-only token, admin,enterprise,ops", []string{"--tools=admin,enterprise,ops"}, nil, `[]`, false, "lacks the admin permission", 2, ""},
		{"admin token", []string{"--tools=admin"}, nil, `["read","write","delete","admin"]`, false, "", 2, "Arc token permissions: read, write, delete, admin"},
		{"admin token, admin,enterprise,ops", []string{"--tools=admin,enterprise,ops"}, nil, `["admin"]`, false, "", 2, "arc-mcp server starting"},
		{"Arc auth off", []string{"--tools=admin"}, nil, "404", false, "", 2, "admin permission was not checked"},
		{"Arc down", []string{"--tools=admin"}, nil, `["read"]`, true, "", -1, "admin permission was not checked"},
		{"no Arc token", []string{"--tools=admin"}, []string{"ARC_TOKEN="}, `["read"]`, false, "", 1, "no Arc token is set"},
		{"default, read token", nil, nil, `["read"]`, false, "", 2, "Arc token permissions: read\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests, notGET atomic.Int32
			arc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet {
					notGET.Add(1)
				}
				switch {
				case r.URL.Path == "/health":
					_, _ = w.Write([]byte(`{"status":"ok"}`))
				case r.URL.Path == "/api/v1/auth/verify" && tt.verify != "404":
					_, _ = w.Write([]byte(`{"valid":true,"token_info":{"id":1},"permissions":` + tt.verify + `}`))
				default:
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`{"error":"Cannot GET ` + r.URL.Path + `"}`))
				}
			}))
			defer arc.Close()
			arcURL := arc.URL
			if tt.down {
				l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				arcURL = "http://" + l.Addr().String()
				_ = l.Close()
			}
			args, _ := json.Marshal(tt.args)
			// A configuration that should refuse but serves HTTP instead
			// would block: the deadline turns that into a failure.
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAdminStartup$")
			var env []string
			for _, kv := range os.Environ() {
				if !strings.HasPrefix(kv, "ARC_") {
					env = append(env, kv)
				}
			}
			cmd.Env = append(env, append([]string{"ARC_MCP_TEST_MAIN=" + string(args), "ARC_URL=" + arcURL, "ARC_TOKEN=tok"}, tt.env...)...)
			cmd.Stdin = strings.NewReader("") // stdio ends at once
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			refused := errors.As(err, &exit) && exit.ExitCode() == 2
			switch {
			case tt.refused != "" && (!refused || !strings.Contains(string(out), "Refusing to start: --tools admin") || !strings.Contains(string(out), tt.refused)):
				t.Errorf("want a refusal %q: %v\n%s", tt.refused, err, out)
			case tt.refused == "" && refused:
				t.Errorf("refused: %s", out)
			case tt.log != "" && !strings.Contains(string(out), tt.log):
				t.Errorf("log lacks %q:\n%s", tt.log, out)
			case tt.requests >= 0 && requests.Load() != tt.requests:
				t.Errorf("%d requests reached Arc, want %d:\n%s", requests.Load(), tt.requests, out)
			case notGET.Load() != 0:
				t.Errorf("%d requests were not GETs", notGET.Load())
			case tt.refused == "" && strings.Contains(string(out), "WARNING: Arc token carries"):
				t.Errorf("over-scope warning:\n%s", out)
			}
		})
	}
}
