package main

import (
	"strings"
	"testing"
)

// A --tools value that names no tool group is refused (exit 2), in every
// mode, before the Arc token, the oauth setup and any network access: the
// default, data, can be more than was asked for ("--tools= ops" leaves ops
// behind as a separate argument). An unset or empty ARC_MCP_TOOLS is still
// the default, and the flag wins over the variable as for every setting.
func TestNoToolGroupRefused(t *testing.T) {
	const refused = "Refusing to start: --tools/ARC_MCP_TOOLS "
	const started = "arc-mcp server starting"
	listen := func(more ...string) []string {
		return append([]string{"--transport", "http", "--listen", "127.0.0.1:0"}, more...)
	}
	extEnv := []string{"ARC_MCP_EXTENSION=1", "ARC_TOKEN=tok", "ARC_TOKEN_FILE="}
	extArgs := []string{"--extension", "--transport", "stdio", "--auth-mode", "static", "--tools", "data", "--insecure=false"}
	cases := []struct {
		name    string
		env     []string
		args    []string
		code    int
		want    string // a line starting with this
		warning string // a stray warning before it; "" for none
	}{
		{"--tools=", nil, []string{"--tools="}, 2, refused + `"" names no tool group`, ""},
		{`--tools ""`, nil, []string{"--tools", ""}, 2, refused + `"" names no tool group`, ""},
		{"--tools ,", nil, []string{"--tools", ","}, 2, refused + `"," names no tool group`, ""},
		{"--tools= ops", nil, []string{"--tools=", "ops"}, 2, refused + `"" names no tool group`,
			"WARNING: ignoring argument 2 (not shown; after --tools and its value)"},
		{`--tools "" ops`, nil, []string{"--tools", "", "ops"}, 2, refused + `"" names no tool group`,
			"WARNING: ignoring argument 3 (not shown; after --tools and its value)"},
		{"ARC_MCP_TOOLS=ops, --tools=", []string{"ARC_MCP_TOOLS=ops"}, []string{"--tools="}, 2, refused + `"" names no tool group`, ""},
		{"ARC_MCP_TOOLS=,", []string{"ARC_MCP_TOOLS=,"}, nil, 2, refused + `"," names no tool group`, ""},
		{"ARC_MCP_TOOLS=space", []string{"ARC_MCP_TOOLS= "}, nil, 2, refused + `" " names no tool group`, ""},
		// Empty is unset, as for every variable: a chart that renders
		// ARC_MCP_TOOLS="" for an absent arc.tools serves the default.
		{"ARC_MCP_TOOLS empty", []string{"ARC_MCP_TOOLS="}, nil, 0, "Tool groups: data", ""},
		{"ARC_MCP_TOOLS unset", nil, nil, 0, "Tool groups: data", ""},
		// The extension's manifest passes --tools data, which wins over an
		// inherited value that names no group.
		{"extension args, ARC_MCP_TOOLS=, inherited", append(extEnv, "ARC_MCP_TOOLS=,"), extArgs, 0, "Tool groups: data", ""},
		{"http static", []string{"ARC_MCP_HTTP_TOKEN=inbound"}, listen("--tools="), 2, refused + `"" names no tool group`, ""},
		// The TLS files are checked later: the tools refusal comes first.
		{"passthrough", nil, listen("--auth-mode", "passthrough", "--tls-cert", "/nonexistent/c", "--tls-key", "/nonexistent/k", "--tools="),
			2, refused + `"" names no tool group`, ""},
		// No issuer, resource or mapping file: the tools refusal comes
		// before the oauth setup.
		{"oauth", nil, listen("--auth-mode", "oauth", "--tools="), 2, refused + `"" names no tool group`, ""},
		// A stray in oauth is refused first, as before.
		{"oauth, --tools= x", nil, listen("--auth-mode", "oauth", "--tools=", "x"), 2,
			"Refusing to start: argument 8 (not shown; after --tools and its value) is not a flag, and --auth-mode oauth takes flags only", ""},
		// Before the Arc token is read: a token file that does not exist
		// would be the refusal otherwise.
		{"before the token", []string{"ARC_TOKEN_FILE=/nonexistent/token"}, []string{"--tools="}, 2, refused + `"" names no tool group`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, _, stderr := runArcMCPEnv(t, c.env, c.args...)
			lines := stderrLines(stderr)
			at := indexOf(lines, c.want)
			if code != c.code || at < 0 {
				t.Fatalf("exit %d, want %d and a line starting %q\nstderr:\n%s", code, c.code, c.want, stderr)
			}
			if c.code == 0 && indexOf(lines, started) < 0 {
				t.Fatalf("no %q line\nstderr:\n%s", started, stderr)
			}
			if c.code != 0 {
				// Refused before anything reaches Arc or the token.
				for _, never := range []string{"Warning: Arc health check failed", "Connected to Arc", "Tool groups:", "oauth: "} {
					if indexOf(lines, never) >= 0 {
						t.Fatalf("a line starting %q after the refusal\nstderr:\n%s", never, stderr)
					}
				}
				if strings.HasPrefix(c.want, refused) && !strings.Contains(stderr, "-h lists them") {
					t.Fatalf("the refusal does not say how to find the groups\nstderr:\n%s", stderr)
				}
			}
			warned := indexOf(lines, "WARNING: ignoring")
			switch {
			case c.warning == "" && warned >= 0:
				t.Fatalf("unexpected warning %q\nstderr:\n%s", lines[warned], stderr)
			case c.warning != "" && (warned < 0 || !strings.HasPrefix(lines[warned], c.warning) || warned > at):
				t.Fatalf("want a line starting %q before %q\nstderr:\n%s", c.warning, c.want, stderr)
			}
		})
	}
}
