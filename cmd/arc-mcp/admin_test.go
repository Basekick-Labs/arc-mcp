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

	"github.com/basekick-labs/arc-mcp/internal/tools"
)

// Every admin refusal needs admin in --tools; without it, every other input
// passes, so the default startup cannot reach one. In passthrough and oauth
// (callerTokens) arc-mcp has no Arc token of its own, so none applies.
func TestCheckAdminConfig(t *testing.T) {
	admin := tools.Groups{Admin: true}
	dataAdmin := tools.Groups{Data: true, Admin: true}
	for _, tt := range []struct {
		name         string
		groups       tools.Groups
		callerTokens bool
		extension    bool
		transport    string
		httpToken    string
		insecure     bool
		want         string // "" = allowed
		wantNot      string
	}{
		{"stdio, admin alone", admin, false, false, "stdio", "", false, "", ""},
		{"stdio, admin,enterprise,ops", tools.Groups{Ops: true, Enterprise: true, Admin: true}, false, false, "stdio", "", false, "", ""},
		{"stdio, data and admin", dataAdmin, false, false, "stdio", "", false, "the data tools would query with it", ""},
		{"http, data and admin", dataAdmin, false, false, "http", "x", false, "passthrough or oauth", ""},
		{"extension, data and admin", dataAdmin, false, true, "stdio", "", false, "without --extension", "passthrough"},
		{"extension, admin alone", admin, false, true, "stdio", "", false, "", ""},
		{"http loopback, no inbound token", admin, false, false, "http", "", false, "Set ARC_MCP_HTTP_TOKEN_FILE", ""},
		{"http, --insecure-listen", admin, false, false, "http", "x", true, "drop --insecure-listen", ""},
		{"http, --insecure-listen, no token", admin, false, false, "http", "", true, "drop --insecure-listen", ""},
		{"http, inbound token", admin, false, false, "http", "x", false, "", ""},
		{"passthrough or oauth, data and admin", dataAdmin, true, false, "http", "", false, "", ""},
		{"passthrough or oauth, admin, no inbound token", admin, true, false, "http", "", false, "", ""},
	} {
		err := checkAdminConfig(tt.groups, tt.callerTokens, tt.extension, tt.transport, tt.httpToken, tt.insecure)
		if (tt.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", tt.name, err, tt.want)
		}
		if err != nil && tt.wantNot != "" && strings.Contains(err.Error(), tt.wantNot) {
			t.Errorf("%s: %v names %q", tt.name, err, tt.wantNot)
		}
		off := tt.groups
		off.Admin = false
		if err := checkAdminConfig(off, tt.callerTokens, tt.extension, tt.transport, tt.httpToken, tt.insecure); err != nil {
			t.Errorf("%s without admin: %v", tt.name, err)
		}
	}
}

// The caller verifier of passthrough and oauth knows whether the admin
// group is served; static mode has none.
func TestNewArcClientAdminGroup(t *testing.T) {
	for _, mode := range []string{"static", "passthrough", "oauth"} {
		plan, _ := planFor(mode)
		for _, g := range []tools.Groups{{Data: true}, {Admin: true}, {Data: true, Admin: true}} {
			client, v := newArcClient(plan, g, "http://127.0.0.1:1", "", time.Second)
			switch {
			case mode == "static" && v != nil:
				t.Errorf("static %s: a caller verifier", g)
			case mode != "static" && (v == nil || v.AdminGroup != g.Admin || v.DataGroup != g.Data || !client.Passthrough() || client.MappedTokens() != (mode == "oauth")):
				t.Errorf("%s %s: verifier %v, passthrough %v, mapped %v", mode, g, v, client.Passthrough(), client.MappedTokens())
			}
		}
	}
}

// The admin checks as main runs them in the other modes. Passthrough and
// oauth pass them, data beside admin included, and stop at the next check
// (a TLS file that does not exist, oauth settings that are missing), before
// anything reaches Arc. The Claude Desktop extension's own arguments pin
// --tools data over an inherited ARC_MCP_TOOLS; by hand, --extension with
// admin beside data is refused without naming a mode --extension refuses.
func TestAdminStartupInOtherModes(t *testing.T) {
	// A fresh slice each time, so no case shares another's backing array.
	overHTTP := func(more ...string) []string {
		return append([]string{"--transport", "http", "--listen", "127.0.0.1:0", "--tools", "data,admin"}, more...)
	}
	extEnv := []string{"ARC_MCP_EXTENSION=1", "ARC_TOKEN=tok", "ARC_TOKEN_FILE=", "ARC_MCP_TOOLS=admin,data"}
	for _, tt := range []struct {
		name      string
		env       []string
		args      []string
		refused   string // "" = not refused (exit other than 2)
		notInErr  string
		wantInLog string
	}{
		{"passthrough, data and admin", nil, overHTTP("--auth-mode", "passthrough", "--tls-cert", "/nonexistent/c", "--tls-key", "/nonexistent/k"), "/nonexistent/", "--tools admin", "serves data and admin together: a caller whose Arc token carries admin also queries with it (each such token is named once, when first verified). Give admin tokens only"},
		{"oauth, data and admin", nil, overHTTP("--auth-mode", "oauth"), "oauth", "--tools admin", "serves data and admin together: a caller whose Arc token carries admin also queries with it (each such token is named once, when first verified). Map admin tokens only"},
		{"extension manifest args, ARC_MCP_TOOLS=admin,data inherited", extEnv, []string{"--extension", "--transport", "stdio", "--auth-mode", "static", "--tools", "data", "--insecure=false"}, "", "", "Tool groups: data\n"},
		{"extension by hand, data and admin", extEnv, []string{"--extension", "--transport", "stdio", "--auth-mode", "static", "--tools", "data,admin", "--insecure=false"}, "without --extension", "passthrough", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			code, _, stderr := runArcMCPEnv(t, tt.env, tt.args...)
			last := stderr[strings.LastIndex(strings.TrimSuffix(stderr, "\n"), "\n")+1:]
			switch {
			case tt.refused == "" && code == 2:
				t.Errorf("refused:\n%s", stderr)
			case tt.refused != "" && (code != 2 || !strings.HasPrefix(last, "Refusing to start: ") || !strings.Contains(last, tt.refused)):
				t.Errorf("exit %d; want a refusal naming %q:\n%s", code, tt.refused, stderr)
			case tt.notInErr != "" && strings.Contains(last, tt.notInErr):
				t.Errorf("the refusal names %q:\n%s", tt.notInErr, stderr)
			case tt.wantInLog != "" && !strings.Contains(stderr, tt.wantInLog):
				t.Errorf("log lacks %q:\n%s", tt.wantInLog, stderr)
			case tt.refused == "" && strings.Contains(stderr, "admin"):
				t.Errorf("the admin group was reached:\n%s", stderr)
			}
		})
	}
}

// A tool-group list split by a space is a stray (main's args.go): the
// groups are what --tools names up to the space, so a stray never adds
// admin, and the admin checks see the groups actually served. One
// exception: when nothing before the space names a group (--tools "" admin),
// the list is blank and falls back to the default, data, as --tools= alone
// does; admin is then not served, so no admin check applies, and a static
// token that carries admin gets the usual over-scope warning once Arc has
// verified it. The groups line is compared whole. In oauth any stray is
// refused before the groups are read.
func TestAdminGroupWithAStray(t *testing.T) {
	listen := func(more ...string) []string {
		return append([]string{"--transport", "http", "--listen", "127.0.0.1:0"}, more...)
	}
	tls := []string{"--tls-cert", "/nonexistent/c", "--tls-key", "/nonexistent/k"}
	const together = "WARNING: --tools serves data and admin together"
	for _, tt := range []struct {
		name     string
		args     []string
		code     int
		warning  string // "" for none; otherwise exactly one such warning
		groups   string // the whole line; "" when none is logged
		last     string // a line starting with this
		together bool   // the admin-with-data warning
		blank    bool   // the "names no tool group" line
	}{
		{"stdio, split list", []string{"--tools", "admin", "enterprise", "--max-rows", "7", "--timeout", "9s"}, 0,
			"WARNING: ignoring argument 3 (not shown; after --tools and its value): ", "Tool groups: admin",
			"arc-mcp server starting (max-rows=7, timeout=9s)", false, false},
		{"stdio, data after admin", []string{"--tools", "admin", "data", "--max-rows", "7", "--timeout", "9s"}, 0,
			"WARNING: ignoring argument 3 (not shown; after --tools and its value): ", "Tool groups: admin",
			"arc-mcp server starting (max-rows=7, timeout=9s)", false, false},
		{"stdio, empty --tools, then admin", []string{"--tools", "", "admin", "--max-rows", "7", "--timeout", "9s"}, 0,
			"WARNING: ignoring argument 3 (not shown; after --tools and its value): ", "Tool groups: data",
			"arc-mcp server starting (max-rows=7, timeout=9s)", false, true},
		{"http static, split list", listen("--tools", "admin", "enterprise"), 2,
			"WARNING: ignoring argument 7 (not shown; after --tools and its value): ", "Tool groups: admin",
			"Refusing to start: --tools admin needs an admin Arc token: over HTTP every client of the endpoint would act with it", false, false},
		{"stdio, last --tools wins past a stray", []string{"--tools", "admin", "x", "--tools", "data,admin"}, 2,
			"WARNING: ignoring argument 3 (not shown; after --tools and its value): ", "Tool groups: data,admin",
			"Refusing to start: --tools admin needs an admin Arc token: the data tools would query with it", false, false},
		{"passthrough, split list", listen(append([]string{"--auth-mode", "passthrough", "--tools", "data", "admin"}, tls...)...), 2,
			"WARNING: ignoring argument 9 (not shown; after --tools and its value): ", "Tool groups: data",
			"Refusing to start: loading the TLS certificate: open /nonexistent/c", false, false},
		{"passthrough, comma list", listen(append([]string{"--auth-mode", "passthrough", "--tools", "data,admin"}, tls...)...), 2,
			"", "Tool groups: data,admin",
			"Refusing to start: loading the TLS certificate: open /nonexistent/c", true, false},
		{"oauth, split list", listen("--auth-mode", "oauth", "--tools", "data", "admin"), 2,
			"", "",
			"Refusing to start: argument 9 (not shown; after --tools and its value) is not a flag, and --auth-mode oauth takes flags only", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			code, _, stderr := runArcMCP(t, tt.args...)
			lines := stderrLines(stderr)
			groups := -1
			for i, l := range lines {
				if strings.HasPrefix(l, "Tool groups: ") {
					if l != tt.groups {
						t.Fatalf("%q, want %q\nstderr:\n%s", l, tt.groups, stderr)
					}
					groups = i
				}
			}
			if last := indexOf(lines, tt.last); code != tt.code || (groups < 0) != (tt.groups == "") || last < 0 || last < groups {
				t.Fatalf("exit %d, want %d, %q and then a line starting %q\nstderr:\n%s", code, tt.code, tt.groups, tt.last, stderr)
			}
			if got := indexOf(lines, together) >= 0; got != tt.together {
				t.Fatalf("admin-with-data warning %v, want %v\nstderr:\n%s", got, tt.together, stderr)
			}
			if b := indexOf(lines, "--tools/ARC_MCP_TOOLS names no tool group; using the default, data") >= 0; b != tt.blank {
				t.Fatalf("blank-list line %v, want %v\nstderr:\n%s", b, tt.blank, stderr)
			}
			warned, n := indexOf(lines, "WARNING: ignoring"), strings.Count(stderr, "WARNING: ignoring")
			switch {
			case tt.warning == "" && warned >= 0:
				t.Fatalf("unexpected warning %q\nstderr:\n%s", lines[warned], stderr)
			case tt.warning != "" && n != 1:
				t.Fatalf("%d stray warnings, want 1\nstderr:\n%s", n, stderr)
			case tt.warning != "" && (warned < 0 || !strings.HasPrefix(lines[warned], tt.warning) || warned > groups):
				t.Fatalf("want a line starting %q before %q\nstderr:\n%s", tt.warning, tt.groups, stderr)
			}
		})
	}
}

// With an inbound token already set, the --insecure-listen refusal does not
// ask for one.
func TestCheckAdminConfig_InsecureListenWithToken(t *testing.T) {
	err := checkAdminConfig(tools.Groups{Admin: true}, false, false, "http", "x", true)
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
