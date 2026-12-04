package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// runMainEnv makes the test binary run main() instead of the tests: the
// refusals below are pinned on the binary as started, not on a helper, so
// they fail if main stops calling checkNoArgs.
const runMainEnv = "ARC_MCP_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// runArcMCP starts main() in a child with exactly these arguments and a
// minimal environment: Arc at a closed port and the listener on an
// ephemeral loopback port, so a child that got past the refusal can
// neither reach a real Arc nor take a real port.
func runArcMCP(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runArcMCPEnv(t, nil, args...)
}

// runArcMCPEnv is runArcMCP with more environment variables, set after
// (and so over) the minimal ones.
func runArcMCPEnv(t *testing.T, env []string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	cmd.Env = []string{
		runMainEnv + "=1",
		"ARC_URL=http://127.0.0.1:1",
		"ARC_MCP_LISTEN=127.0.0.1:0",
		// A -cover test binary otherwise warns on exit that GOCOVERDIR is unset.
		"GOCOVERDIR=" + t.TempDir(),
	}
	cmd.Env = append(cmd.Env, env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("%q: still running after 10s; stderr:\n%s", args, errb.String())
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		code = exit.ExitCode()
	default:
		t.Fatalf("%q: %v", args, err)
	}
	return code, out.String(), errb.String()
}

// Every mode and transport refuses a leftover argument before anything
// else: each case below would otherwise start (or refuse for another
// reason) with the flags after the leftover dropped.
func TestLeftoverArgumentRefused(t *testing.T) {
	// A fresh slice each time, so no case shares another's backing array.
	listen := func(more ...string) []string {
		return append([]string{"--transport", "http", "--listen", "127.0.0.1:0"}, more...)
	}
	cases := []struct {
		name     string
		args     []string
		leftover string
	}{
		{"static stdio", []string{"--max-rows", "10", "stdio"}, "stdio"},
		{"static stdio, boolean with a space", []string{"--insecure", "false", "--tools", "data,ops"}, "false"},
		{"tool groups with a space", []string{"--tools", "data", "enterprise"}, "enterprise"},
		{"admin group with a space", listen("--tools", "admin", "enterprise"), "enterprise"},
		{"static http", listen("extra"), "extra"},
		{"passthrough http", listen("--auth-mode", "passthrough", "--allow-any-host", "true", "--tls-upstream"), "true"},
		// No issuer, resource or mapping file: the refusal comes before the
		// oauth settings are checked.
		{"oauth http", listen("--auth-mode", "oauth", "--oauth-untyped-tokens", "false", "--oauth-scopes", "x"), "false"},
		{"extension manifest args", []string{"--extension", "--transport", "stdio", "--auth-mode", "static", "--tools", "data", "--insecure=false", "x"}, "x"},
		{"after --", listen("--", "--tls-cert", "x"), "--tls-cert"},
		{"empty argument", listen(""), ""},
		{"lone dash", []string{"-"}, "-"},
		{"--version after a leftover", []string{"foo", "--version"}, "foo"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, _, stderr := runArcMCP(t, c.args...)
			first, _, _ := strings.Cut(stderr, "\n")
			want := fmt.Sprintf("Refusing to start: unexpected argument %q: ", c.leftover)
			if code != 2 || !strings.HasPrefix(first, want) {
				t.Fatalf("exit %d, first stderr line %q; want exit 2 and a line starting %q\nstderr:\n%s", code, first, want, stderr)
			}
		})
	}
}

// --version is answered before the check, so the brew test and the
// release check keep working; a leftover after it does not matter.
func TestVersionBeforeLeftoverCheck(t *testing.T) {
	for _, args := range [][]string{{"--version"}, {"--version", "foo"}} {
		code, stdout, stderr := runArcMCP(t, args...)
		if code != 0 || stdout != Version+"\n" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q; want exit 0 and %q", args, code, stdout, stderr, Version+"\n")
		}
	}
}

func TestCheckNoArgs(t *testing.T) {
	if err := checkNoArgs(nil); err != nil {
		t.Fatal(err)
	}
	if err := checkNoArgs([]string{}); err != nil {
		t.Fatal(err)
	}
	// The boolean hint only when the leftover is a boolean value.
	for _, v := range []string{"false", "true", "0", "1", "F", "TRUE"} {
		err := checkNoArgs([]string{v, "--listen", "x"})
		if err == nil || !strings.Contains(err.Error(), "--flag="+v) {
			t.Errorf("%q: %v; want the boolean hint", v, err)
		}
	}
	for _, v := range []string{"stdio", "", "-", "--tls-cert", "yes"} {
		err := checkNoArgs([]string{v})
		if err == nil || strings.Contains(err.Error(), "--flag=") || !strings.Contains(err.Error(), "takes flags only") {
			t.Errorf("%q: %v; want the plain refusal", v, err)
		}
	}
}
