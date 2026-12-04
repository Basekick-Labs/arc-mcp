package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
)

// runMainEnv makes the test binary run main() instead of the tests: the
// cases below are pinned on the binary as started, not on a helper, so
// they fail if main stops parsing the arguments through parseArgs.
const runMainEnv = "ARC_MCP_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// runArcMCP starts main() in a child with exactly these arguments and a
// minimal environment: Arc at a closed port (the health check fails at
// once, and a stdio server exits at the end of its empty stdin) and the
// listener on an ephemeral loopback port, so a child can neither reach a
// real Arc nor take a real port.
func runArcMCP(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runArcMCPEnv(t, nil, args...)
}

// runArcMCPEnv is runArcMCP with more environment variables (later ones
// win over the defaults).
func runArcMCPEnv(t *testing.T, env []string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	cmd.Env = append([]string{
		runMainEnv + "=1",
		"ARC_URL=http://127.0.0.1:1",
		"ARC_MCP_LISTEN=127.0.0.1:0",
		// A -cover test binary otherwise warns on exit that GOCOVERDIR is unset.
		"GOCOVERDIR=" + t.TempDir(),
	}, env...)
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

// stderrLines drops the log package's date and time.
func stderrLines(stderr string) []string {
	var lines []string
	for _, l := range strings.Split(strings.TrimRight(stderr, "\n"), "\n") {
		if len(l) > 20 && l[4] == '/' && l[13] == ':' {
			l = l[20:]
		}
		lines = append(lines, l)
	}
	return lines
}

// indexOf returns the first line starting with prefix, or -1.
func indexOf(lines []string, prefix string) int {
	for i, l := range lines {
		if strings.HasPrefix(l, prefix) {
			return i
		}
	}
	return -1
}

// Every flag applies wherever it sits: each case puts flags after an
// argument the flag package alone would stop at, and the line that shows
// them applied must come after the warning naming that argument.
func TestFlagsAfterAStrayApply(t *testing.T) {
	// A fresh slice each time, so no case shares another's backing array.
	listen := func(more ...string) []string {
		return append([]string{"--transport", "http", "--listen", "127.0.0.1:0"}, more...)
	}
	const started = "arc-mcp server starting (max-rows=7, timeout=9s)"
	cases := []struct {
		name    string
		args    []string
		code    int
		warning string // "" for none
		applied string // the line that proves the later flags applied
	}{
		{"stdio, stray word", []string{"--max-rows", "7", "stray", "--timeout", "9s"}, 0,
			"WARNING: ignoring argument 3 (not shown; after --max-rows and its value): arc-mcp takes flags only; the other flags apply", started},
		{"stdio, --", []string{"--", "--max-rows", "7", "--timeout", "9s"}, 0,
			`WARNING: ignoring argument 1 ("--"): `, started},
		{"stdio, empty argument", []string{"", "--max-rows", "7", "--timeout", "9s"}, 0,
			"WARNING: ignoring argument 1 (empty): ", started},
		{"stdio, lone dash", []string{"--max-rows", "7", "-", "--timeout", "9s"}, 0,
			`WARNING: ignoring argument 3 ("-"; after --max-rows and its value): `, started},
		{"stdio, boolean word after a value flag is a stray", []string{"--max-rows", "7", "true", "--timeout", "9s"}, 0,
			`WARNING: ignoring argument 3 ("true"; after --max-rows and its value): `, started},
		{"stdio, boolean with a space takes its value", []string{"--insecure", "false", "--max-rows", "7", "--timeout", "9s"}, 0,
			"", started},
		{"stdio, --insecure followed by a word stays on", []string{"--insecure", "no", "--max-rows", "7", "--timeout", "9s"}, 0,
			"WARNING: --insecure is on: argument 2 (not shown; after --insecure) is not true or false", started},
		{"stdio, --version false", []string{"--version", "false", "--max-rows", "7", "--timeout", "9s"}, 0,
			"", started},
		{"http, stray then an invalid flag", listen("stray", "--max-concurrent", "-1"), 2,
			"WARNING: ignoring argument 5 (not shown; after --listen and its value): ",
			"Refusing to start: --max-concurrent -1 is negative"},
		{"http, -- then an invalid flag", listen("--", "--max-concurrent", "-1"), 2,
			`WARNING: ignoring argument 5 ("--"; after --listen and its value): `,
			"Refusing to start: --max-concurrent -1 is negative"},
		// The issue's own case: the TLS flags apply (the files do not exist,
		// so the start is refused on them, as when written with =).
		{"http, boolean with a space, then TLS", listen("--allow-any-host", "true", "--tls-cert", "/nonexistent/c", "--tls-key", "/nonexistent/k"), 2,
			"", "Refusing to start: loading the TLS certificate: open /nonexistent/c"},
		{"stray, then an unknown flag", []string{"stray", "--bogus"}, 2,
			"", `Refusing to start: argument 2 ("--bogus") is not a flag arc-mcp knows`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, _, stderr := runArcMCP(t, c.args...)
			lines := stderrLines(stderr)
			applied := indexOf(lines, c.applied)
			if code != c.code || applied < 0 {
				t.Fatalf("exit %d, want %d and a line starting %q\nstderr:\n%s", code, c.code, c.applied, stderr)
			}
			warned := indexOf(lines, "WARNING: ignoring")
			if w := indexOf(lines, "WARNING: --insecure is on"); w >= 0 {
				warned = w
			}
			switch {
			case c.warning == "" && warned >= 0:
				t.Fatalf("unexpected warning %q\nstderr:\n%s", lines[warned], stderr)
			case c.warning != "" && (warned < 0 || !strings.HasPrefix(lines[warned], c.warning) || warned > applied):
				t.Fatalf("want a line starting %q before %q\nstderr:\n%s", c.warning, c.applied, stderr)
			}
		})
	}
}

// A boolean's value given with a space takes it: "--insecure false" is off,
// so the --insecure warning is absent; "--insecure true" turns it on.
func TestBooleanWithASpace(t *testing.T) {
	for _, c := range []struct {
		args []string
		on   bool
	}{
		{[]string{"--insecure", "false"}, false},
		{[]string{"--insecure", "0"}, false},
		{[]string{"--insecure", "true"}, true},
		{[]string{"--insecure"}, true},
	} {
		code, _, stderr := runArcMCP(t, c.args...)
		on := strings.Contains(stderr, "WARNING: --insecure is set")
		if code != 0 || on != c.on || strings.Contains(stderr, "ignoring") {
			t.Errorf("%q: exit %d, insecure on %v (want %v)\nstderr:\n%s", c.args, code, on, c.on, stderr)
		}
	}
}

// What is still refused: a boolean other than --insecure followed by a
// word that is not true or false (it would be on), and any stray in oauth.
// Each refusal is checked by its own text, not the shared exit code.
func TestStrayRefusals(t *testing.T) {
	listen := func(more ...string) []string {
		return append([]string{"--transport", "http", "--listen", "127.0.0.1:0"}, more...)
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"--tls-upstream no", listen("--auth-mode", "passthrough", "--tls-upstream", "no"),
			"Refusing to start: argument 8 (not shown; after --tls-upstream) is not true or false, so --tls-upstream would be on"},
		{"--allow-any-host, empty", listen("--allow-any-host", "", "--max-rows", "7"),
			"Refusing to start: argument 6 (empty; after --allow-any-host) is not true or false, so --allow-any-host would be on"},
		{"--insecure-listen off", listen("--insecure-listen", "off"),
			"Refusing to start: argument 6 (not shown; after --insecure-listen) is not true or false"},
		// --insecure keeps v26.04.2's reading only where it existed then:
		// over stdio in static mode. Elsewhere it would loosen a mode that
		// never shipped that way (passthrough sends callers' tokens).
		{"--insecure no, passthrough", listen("--auth-mode", "passthrough", "--insecure", "no"),
			"Refusing to start: argument 8 (not shown; after --insecure) is not true or false, so --insecure would be on"},
		{"--insecure empty, http static", listen("--insecure", ""),
			"Refusing to start: argument 6 (empty; after --insecure) is not true or false, so --insecure would be on"},
		// A flag written with a dash that is not ASCII, or a slash, would be
		// lost; it is refused, by the flag's name, not the argument's text.
		{"em dash", []string{"\u2014max-rows", "7"},
			"Refusing to start: argument 1 (not shown) looks like the flag --max-rows written with a character other than an ASCII hyphen"},
		{"en dash with a value", listen("\u2013\u2013tls-cert=/x"),
			"Refusing to start: argument 5 (not shown; after --listen and its value) looks like the flag --tls-cert"},
		{"slash", []string{"--max-rows", "7", "/insecure"},
			"Refusing to start: argument 3 (not shown; after --max-rows and its value) looks like the flag --insecure"},
		{"--extension x", []string{"--extension", "x"},
			"Refusing to start: argument 2 (not shown; after --extension) is not true or false"},
		// No issuer, resource or mapping file: the stray is refused before
		// the oauth settings are checked.
		{"oauth, scopes split by a space", listen("--auth-mode", "oauth", "--oauth-scopes", "mcp:read", "mcp:write"),
			"Refusing to start: argument 9 (not shown; after --oauth-scopes and its value) is not a flag, and --auth-mode oauth takes flags only"},
		{"oauth, --", listen("--auth-mode", "oauth", "--", "--oauth-scopes", "x"),
			`Refusing to start: argument 7 ("--"; after --auth-mode and its value) is not a flag`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, _, stderr := runArcMCP(t, c.args...)
			first, _, _ := strings.Cut(stderr, "\n")
			if code != 2 || !strings.HasPrefix(first, c.want) {
				t.Fatalf("exit %d, first stderr line %q; want exit 2 and a line starting %q\nstderr:\n%s", code, first, c.want, stderr)
			}
		})
	}
	// A boolean with its value is no stray in oauth: the refusal that
	// follows is about the missing oauth settings.
	code, _, stderr := runArcMCP(t, listen("--auth-mode", "oauth", "--oauth-untyped-tokens", "false")...)
	if code != 2 || !strings.Contains(stderr, "Refusing to start: --auth-mode oauth needs --oauth-issuer") {
		t.Fatalf("exit %d\nstderr:\n%s", code, stderr)
	}
}

// --version is answered before any warning or refusal: stdout is exactly
// the version and stderr is empty.
func TestVersionFirst(t *testing.T) {
	for _, args := range [][]string{
		{"--version"}, {"--version", "foo"}, {"foo", "--version"},
		{"--insecure", "false", "--version"}, {"--tls-upstream", "no", "--version"},
		{"--version", "true"},
	} {
		code, stdout, stderr := runArcMCP(t, args...)
		if code != 0 || stdout != Version+"\n" || stderr != "" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q; want exit 0, %q and nothing on stderr", args, code, stdout, stderr, Version+"\n")
		}
	}
}

// No secret reaches stderr: a stray is never shown unless it is empty,
// "-", "--" or a boolean word, and the usage text printed on a flag error
// or -h hides the token and the URL's userinfo that the defaults come from.
func TestNoSecretInOutput(t *testing.T) {
	const tok, pw, strayTok = "sentinel-arc-token-1f2e", "sentinel-pw-9a8b", "sk_sentinel_stray_77"
	bootTok := "sentinelboot" + strings.Repeat("q", 19) // 31 lowercase letters
	const jwksPW, jwksSig = "sentinel-jwks-pw-31", "sentinel-jwks-sig-42"
	env := []string{"ARC_TOKEN=" + tok, "ARC_URL=http://user:" + pw + "@127.0.0.1:1",
		"ARC_MCP_OAUTH_JWKS_URL=https://u:" + jwksPW + "@idp.example/jwks?sig=" + jwksSig,
		"ARC_MCP_OAUTH_ISSUER=https://u:" + jwksPW + "@idp.example/?sig=" + jwksSig}
	for _, args := range [][]string{
		{"--bogus"},
		{"-h"},
		{"--max-rows", "abc"},
		{"stray", "--bogus"},
		{"--", "-help"},
		{strayTok, "--max-rows", "7"},
		{"--max-rows", "7", strayTok},
		{"--tls-upstream", strayTok},
		{"--insecure", strayTok},
		{"--transport", "http", "--listen", "127.0.0.1:0", "--auth-mode", "oauth", strayTok},
		{"\u2014" + strayTok},
		// A token that starts with "-" (one in 64 base64url tokens), before
		// and after a stray, as an undefined flag, with "=", or malformed.
		{"-" + strayTok, "--max-rows", "7"},
		{"stray", "-" + strayTok},
		{"--max-rows", "7", "stray", "--" + strayTok},
		{"stray", "-" + strayTok + "=x"},
		{"---" + strayTok},
		{"--max-row=" + strayTok},
		// The shortest token Arc accepts (a 32-character bootstrap token),
		// all lowercase, behind "-", before and after a stray.
		{"-" + bootTok, "--max-rows", "7"},
		{"stray", "-" + bootTok},
	} {
		code, stdout, stderr := runArcMCPEnv(t, env, args...)
		for _, s := range []string{tok, pw, strayTok, bootTok, jwksPW, jwksSig} {
			if strings.Contains(stdout+stderr, s) {
				t.Errorf("%q (exit %d): output shows %q\nstderr:\n%s", args, code, s, stderr)
			}
		}
	}
	// The usage text still lists the flags (a broken -h would pass the
	// loop above), and the token flag shows no default.
	code, _, stderr := runArcMCPEnv(t, env, "-h")
	if code != 0 || !strings.Contains(stderr, "-arc-token") || !strings.Contains(stderr, `(default "http://127.0.0.1:1")`) {
		t.Errorf("-h: exit %d\nstderr:\n%s", code, stderr)
	}
}

// testFlagSet has two booleans (b, c), a string (s) and an int (n).
func testFlagSet() (*flag.FlagSet, func() string) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	b, c := fs.Bool("b", false, ""), fs.Bool("c", true, "")
	s, n := fs.String("s", "", ""), fs.Int("n", 0, "")
	state := func() string {
		var set []string
		fs.Visit(func(f *flag.Flag) { set = append(set, f.Name) })
		return fmt.Sprintf("b=%v c=%v s=%q n=%d set=%v", *b, *c, *s, *n, set)
	}
	return fs, state
}

func testFlagSetOnly() *flag.FlagSet {
	fs, _ := testFlagSet()
	return fs
}

func TestWalkArgs(t *testing.T) {
	cases := []struct {
		args   []string
		out    []string
		strays []stray
	}{
		{[]string{"--b", "false", "--n", "3"}, []string{"--b=false", "--n", "3"}, nil},
		{[]string{"-b", "TRUE"}, []string{"-b=TRUE"}, nil},
		// A boolean word is a boolean's value only right after a bare boolean.
		{[]string{"--s", "--b", "false"}, []string{"--s", "--b"}, []stray{{3, "false", "--s and its value", ""}}},
		{[]string{"--n", "1", "true"}, []string{"--n", "1"}, []stray{{3, "true", "--n and its value", ""}}},
		{[]string{"--b=true", "false"}, []string{"--b=true"}, []stray{{2, "false", "--b and its value", ""}}},
		{[]string{"--b", "false", "true"}, []string{"--b=false"}, []stray{{3, "true", "--b and its value", ""}}},
		{[]string{"--b", "--c", "false"}, []string{"--b", "--c=false"}, nil},
		// A bare boolean followed by another flag: a later stray is not its value.
		{[]string{"--b", "--n", "1", "x"}, []string{"--b", "--n", "1"}, []stray{{4, "x", "--n and its value", ""}}},
		// A value flag takes the next argument whatever it is.
		{[]string{"--s", "--"}, []string{"--s", "--"}, nil},
		{[]string{"--s", ""}, []string{"--s", ""}, nil},
		{[]string{"--s"}, []string{"--s"}, nil},
		// A bare boolean followed by a word that is not true or false.
		{[]string{"--b", "no", "--n", "2"}, []string{"--b", "--n", "2"}, []stray{{2, "no", "--b", "b"}}},
		{[]string{"--b", ""}, []string{"--b"}, []stray{{2, "", "--b", "b"}}},
		// "--" after a bare boolean is no value meant for it.
		{[]string{"--b", "--", "--n", "2"}, []string{"--b", "--n", "2"}, []stray{{2, "--", "--b", ""}}},
		{[]string{"-", "x", "--n", "2"}, []string{"--n", "2"}, []stray{{1, "-", "", ""}, {2, "x", "", ""}}},
		// -h and -help reach the flag package, which prints the usage.
		{[]string{"-h"}, []string{"-h"}, nil},
		{[]string{"--n", "2", "--help=x"}, []string{"--n", "2", "--help=x"}, nil},
	}
	for _, c := range cases {
		fs, _ := testFlagSet()
		out, strays, bad := walkArgs(fs, c.args)
		if !reflect.DeepEqual(out, c.out) || !reflect.DeepEqual(strays, c.strays) || bad != nil {
			t.Errorf("%q: got %q %+v %+v; want %q %+v", c.args, out, strays, bad, c.out, c.strays)
		}
	}
	// An undefined or malformed flag ends the walk; what came before is
	// parsed (a -h or a flag error there comes first, as in the flag package).
	for _, c := range []struct {
		args []string
		out  []string
		bad  badFlag
	}{
		{[]string{"--z", "false"}, []string{}, badFlag{1, "--z", false, ""}},
		{[]string{"--n", "1", "x", "-sk_T0k", "--b"}, []string{"--n", "1"}, badFlag{4, "-sk_T0k", false, ""}},
		{[]string{"--b", "--z=1"}, []string{"--b"}, badFlag{2, "--z=1", false, "--b"}},
		{[]string{"-h", "--z"}, []string{"-h"}, badFlag{2, "--z", false, ""}},
		{[]string{"---q", "--n", "1"}, []string{}, badFlag{1, "---q", true, ""}},
		{[]string{"--s", "v", "-=x"}, []string{"--s", "v"}, badFlag{3, "-=x", true, "--s and its value"}},
	} {
		fs, _ := testFlagSet()
		out, _, bad := walkArgs(fs, c.args)
		if !reflect.DeepEqual(out, c.out) || bad == nil || *bad != c.bad {
			t.Errorf("%q: got %q %+v; want %q %+v", c.args, out, bad, c.out, c.bad)
		}
	}
}

// allArgs yields every argv of length 0..maxLen over alphabet.
func allArgs(alphabet []string, maxLen int, f func([]string)) {
	var rec func(prefix []string)
	rec = func(prefix []string) {
		f(prefix)
		if len(prefix) == maxLen {
			return
		}
		for _, a := range alphabet {
			rec(append(prefix[:len(prefix):len(prefix)], a))
		}
	}
	rec(nil)
}

// The walk is checked against the flag package itself:
//   - wherever the flag package reads a command line whole, the walk
//     changes nothing (same values, same flags set, same error);
//   - with strays but no "--" and no boolean word, parsing what the flag
//     package left over, again and again, gives what the walk gives.
func TestParseArgsMatchesFlagPackage(t *testing.T) {
	type result struct {
		state, err string
		strays     int
	}
	walked := func(args []string) result {
		fs, state := testFlagSet()
		strays, err := parseArgs(fs, args)
		if errors.As(err, new(badFlag)) {
			return result{state(), "bad flag", len(strays)}
		}
		return result{state(), fmt.Sprint(err), len(strays)}
	}
	full := []string{"--b", "-c", "--b=false", "--s", "--n", "--n=3", "x", "", "-", "--", "true", "--z", "---q", "-h", "7"}
	allArgs(full, 4, func(args []string) {
		fs, state := testFlagSet()
		err := fs.Parse(args)
		if err != nil || fs.NArg() != 0 {
			return
		}
		want := result{state(), "<nil>", 0}
		got := walked(args)
		// The flag package read "--" as the end of the flags only when it
		// is last; the walk sets that one aside as a stray, and only that.
		if got.strays == 1 && args[len(args)-1] == "--" {
			_, last, _ := walkArgs(testFlagSetOnly(), args)
			if last[0].pos == len(args) {
				got.strays = 0
			}
		}
		if got != want {
			t.Fatalf("%q: walk %+v, flag package %+v", args, got, want)
		}
	})
	noTerm := []string{"--b", "-c", "--b=false", "--s", "--n", "--n=3", "x", "", "-", "--z", "---q", "-h", "7"}
	allArgs(noTerm, 4, func(args []string) {
		fs, state := testFlagSet()
		rest, drops := args, 0
		var err error
		for {
			if err = fs.Parse(rest); err != nil || fs.NArg() == 0 {
				break
			}
			rest, drops = fs.Args()[1:], drops+1
		}
		want := result{state(), fmt.Sprint(err), drops}
		if err != nil && (strings.Contains(err.Error(), "not defined") || strings.Contains(err.Error(), "bad flag syntax")) {
			want.err = "bad flag" // refused by the walk itself, without quoting the argument
		}
		got := walked(args)
		if err != nil {
			got.strays, want.strays = 0, 0 // the walk counts strays past the error too
		}
		if got != want {
			t.Fatalf("%q: walk %+v, flag package loop %+v", args, got, want)
		}
	})
}

func TestCheckAllParsed(t *testing.T) {
	fs, _ := testFlagSet()
	if err := fs.Parse([]string{"--b", "sk_secret", "--n", "2"}); err != nil {
		t.Fatal(err)
	}
	err := checkAllParsed(fs)
	if err == nil || strings.Contains(err.Error(), "sk_secret") {
		t.Fatalf("got %v; want a refusal that names no argument", err)
	}
	fs, _ = testFlagSet()
	if _, err := parseArgs(fs, []string{"--b", "sk_secret", "--n", "2"}); err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
}

func TestCheckStrays(t *testing.T) {
	fs, _ := testFlagSet()
	if w, err := checkStrays(fs, nil, "http", "oauth"); err != nil || w != nil {
		t.Fatalf("no strays: %q %v", w, err)
	}
	for _, c := range []struct {
		s               stray
		transport, mode string
		refused         bool
		want            string
	}{
		{stray{2, "secret", "--tls-upstream", "tls-upstream"}, "http", "passthrough", true, "argument 2 (not shown; after --tls-upstream) is not true or false, so --tls-upstream would be on"},
		{stray{2, "secret", "--insecure", "insecure"}, "stdio", "static", false, "WARNING: --insecure is on: argument 2 (not shown; after --insecure) is not true or false; to turn it off, write --insecure=false"},
		{stray{2, "secret", "--insecure", "insecure"}, "http", "static", true, "argument 2 (not shown; after --insecure) is not true or false, so --insecure would be on"},
		{stray{2, "secret", "--insecure", "insecure"}, "stdio", "passthrough", true, "argument 2 (not shown; after --insecure) is not true or false"},
		{stray{2, "x", "--version", "version"}, "stdio", "static", false, "WARNING: ignoring argument 2 (not shown; after --version): "},
		{stray{1, "x", "", ""}, "stdio", "static", false, "WARNING: ignoring argument 1 (not shown): arc-mcp takes flags only; the other flags apply"},
		{stray{1, "x", "", ""}, "http", "passthrough", false, "WARNING: ignoring argument 1 (not shown): "},
		{stray{1, "x", "", ""}, "http", "oauth", true, "argument 1 (not shown) is not a flag, and --auth-mode oauth takes flags only"},
		{stray{3, "--", "--b", ""}, "stdio", "static", false, `WARNING: ignoring argument 3 ("--"; after --b): `},
		{stray{1, "\u2014n=3", "", ""}, "stdio", "static", true, "argument 1 (not shown) looks like the flag --n written with a character other than an ASCII hyphen: write it as --n"},
	} {
		w, err := checkStrays(fs, []stray{c.s}, c.transport, c.mode)
		switch {
		case c.refused && (err == nil || !strings.HasPrefix(err.Error(), c.want)):
			t.Errorf("%+v %s %s: got %q %v; want refused %q", c.s, c.transport, c.mode, w, err, c.want)
		case !c.refused && (err != nil || len(w) != 1 || !strings.HasPrefix(w[0], c.want)):
			t.Errorf("%+v %s %s: got %q %v; want warning %q", c.s, c.transport, c.mode, w, err, c.want)
		}
	}
}

func TestFlagLike(t *testing.T) {
	fs, _ := testFlagSet()
	for text, want := range map[string]string{
		"\u2014n": "n", "\u2013\u2013b": "b", "\u2212s=x": "s", "/b": "b", "\uFF0Dn": "n", "\u2010-n=1": "n",
		"n": "", "x": "", "-": "", "--": "", "/etc/arc-mcp/tls/tls.crt": "", "\u2014": "", "\u2014z": "", "": "",
	} {
		if got := flagLike(fs, text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

func TestStrayString(t *testing.T) {
	for s, want := range map[stray]string{
		{1, "", "", ""}:                           "argument 1 (empty)",
		{2, "-", "--b", ""}:                       `argument 2 ("-"; after --b)`,
		{3, "False", "", ""}:                      `argument 3 ("False")`,
		{4, "sk_secret", "--n and its value", ""}: "argument 4 (not shown; after --n and its value)",
	} {
		if got := s.String(); got != want {
			t.Errorf("%+v: %q, want %q", s, got, want)
		}
	}
}

// An undefined or malformed flag refuses the start (exit 2, as the flag
// package does), before --version, and names the argument only when it
// has the shape of a mistyped flag; -h and -help still print the usage.
func TestBadFlagRefused(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--max-row", "5"}, `Refusing to start: argument 1 ("--max-row") is not a flag arc-mcp knows; -h lists them`},
		{[]string{"--max-rows", "5", "-max-row=5"}, `Refusing to start: argument 3 ("-max-row=…"; after --max-rows and its value) is not a flag arc-mcp knows`},
		{[]string{"stray", "--bogus", "--max-rows", "abc"}, `Refusing to start: argument 2 ("--bogus") is not a flag arc-mcp knows`},
		{[]string{"-sk_Abc-123_xyz"}, "Refusing to start: argument 1 (not shown: 15 characters) is not a flag arc-mcp knows"},
		{[]string{"--Bogus"}, "Refusing to start: argument 1 (not shown: 7 characters) is not a flag arc-mcp knows"},
		{[]string{"---max-rows", "5"}, "Refusing to start: argument 1 (not shown: 11 characters) is not a valid flag"},
		{[]string{"--version", "--bogus"}, `Refusing to start: argument 2 ("--bogus"; after --version) is not a flag arc-mcp knows`},
		{[]string{"--bogus", "--version"}, `Refusing to start: argument 1 ("--bogus") is not a flag arc-mcp knows`},
	} {
		code, stdout, stderr := runArcMCP(t, c.args...)
		first, _, _ := strings.Cut(stderr, "\n")
		if code != 2 || stdout != "" || !strings.HasPrefix(first, c.want) || strings.Contains(stderr, "Usage of") {
			t.Errorf("%q: exit %d, stdout %q, first stderr line %q; want exit 2 and a line starting %q, no usage\nstderr:\n%s", c.args, code, stdout, first, c.want, stderr)
		}
	}
	for _, args := range [][]string{{"-h"}, {"--help"}, {"stray", "-help"}, {"--max-rows", "7", "-h", "--bogus"}} {
		code, _, stderr := runArcMCP(t, args...)
		if code != 0 || !strings.Contains(stderr, "Usage of") || !strings.Contains(stderr, "-max-rows") {
			t.Errorf("%q: exit %d; want the usage and exit 0\nstderr:\n%s", args, code, stderr)
		}
	}
}

func TestBadFlagError(t *testing.T) {
	long := "--" + strings.Repeat("a", 27) // 29 characters, one past the shape's length
	boot := "-" + strings.Repeat("a", 31)  // the shortest bootstrap token Arc accepts, behind "-"
	for b, want := range map[badFlag]string{
		{1, "--max-row", false, ""}:          `argument 1 ("--max-row") is not a flag arc-mcp knows; -h lists them`,
		{2, "-x=secret", false, "--b"}:       `argument 2 ("-x=…"; after --b) is not a flag arc-mcp knows; -h lists them`,
		{3, "-AbC", false, ""}:               "argument 3 (not shown: 4 characters) is not a flag arc-mcp knows; -h lists them",
		{4, "-a_b", false, ""}:               "argument 4 (not shown: 4 characters) is not a flag arc-mcp knows; -h lists them",
		{5, long, false, ""}:                 "argument 5 (not shown: 29 characters) is not a flag arc-mcp knows; -h lists them",
		{6, long[:len(long)-1], false, ""}:   `argument 6 ("` + long[:len(long)-1] + `") is not a flag arc-mcp knows; -h lists them`,
		{9, boot, false, ""}:                 "argument 9 (not shown: 32 characters) is not a flag arc-mcp knows; -h lists them",
		{10, "-" + long[2:], false, "stray"}: "argument 10 (not shown: 28 characters; after stray) is not a flag arc-mcp knows; -h lists them",
		{7, "---x", true, ""}:                "argument 7 (not shown: 4 characters) is not a valid flag: a flag starts with one or two hyphens and a name",
		{8, "--\u2014x", false, ""}:          "argument 8 (not shown: 4 characters) is not a flag arc-mcp knows; -h lists them",
	} {
		if got := b.Error(); got != want {
			t.Errorf("%+v: %q, want %q", b, got, want)
		}
	}
}

// A tool-group list split by a space is a stray: the groups are what
// --tools names up to the space, and the flags after the stray still
// apply. When nothing before the space names a group (--tools= x), the
// list is blank and falls back to the default, data, as --tools= alone
// does. The groups line is compared whole, so a stray that was folded
// into the list would fail. In oauth any stray is refused.
func TestToolGroupsWithAStray(t *testing.T) {
	const started = "arc-mcp server starting (max-rows=7, timeout=9s)"
	rest := []string{"--max-rows", "7", "--timeout", "9s"}
	cases := []struct {
		name    string
		args    []string
		warning string // "" for none; otherwise exactly one such warning
		groups  string
		blank   bool // the "names no tool group" line
	}{
		{"split list", append([]string{"--tools", "data", "enterprise"}, rest...),
			"WARNING: ignoring argument 3 (not shown; after --tools and its value): arc-mcp takes flags only; the other flags apply",
			"Tool groups: data", false},
		{"comma list", append([]string{"--tools", "data,enterprise"}, rest...),
			"", "Tool groups: data,enterprise", false},
		{"stray before --tools", append([]string{"x", "--tools", "enterprise"}, rest...),
			"WARNING: ignoring argument 1 (not shown): ", "Tool groups: enterprise", false},
		{"last --tools wins past a stray", append([]string{"--tools", "data,enterprise", "x", "--tools", "data"}, rest...),
			"WARNING: ignoring argument 3 (not shown; after --tools and its value): ", "Tool groups: data", false},
		{"empty --tools, then a group", append([]string{"--tools=", "enterprise"}, rest...),
			"WARNING: ignoring argument 2 (not shown; after --tools and its value): ", "Tool groups: data", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, _, stderr := runArcMCP(t, c.args...)
			lines := stderrLines(stderr)
			groups := -1
			for i, l := range lines {
				if strings.HasPrefix(l, "Tool groups: ") {
					if l != c.groups {
						t.Fatalf("%q, want %q\nstderr:\n%s", l, c.groups, stderr)
					}
					groups = i
				}
			}
			applied := indexOf(lines, started)
			if code != 0 || groups < 0 || applied < 0 {
				t.Fatalf("exit %d, want 0, %q and a line starting %q\nstderr:\n%s", code, c.groups, started, stderr)
			}
			if b := indexOf(lines, "--tools/ARC_MCP_TOOLS names no tool group; using the default, data") >= 0; b != c.blank {
				t.Fatalf("blank-list line %v, want %v\nstderr:\n%s", b, c.blank, stderr)
			}
			warned, n := indexOf(lines, "WARNING: ignoring"), strings.Count(stderr, "WARNING: ignoring")
			switch {
			case c.warning == "" && warned >= 0:
				t.Fatalf("unexpected warning %q\nstderr:\n%s", lines[warned], stderr)
			case c.warning != "" && n != 1:
				t.Fatalf("%d stray warnings, want 1\nstderr:\n%s", n, stderr)
			case c.warning != "" && (warned < 0 || !strings.HasPrefix(lines[warned], c.warning) || warned > groups):
				t.Fatalf("want a line starting %q before %q\nstderr:\n%s", c.warning, c.groups, stderr)
			}
		})
	}
	// oauth takes flags only: a split list is refused before the oauth
	// settings are checked (none are given here).
	args := []string{"--transport", "http", "--listen", "127.0.0.1:0", "--auth-mode", "oauth", "--tools", "data", "enterprise"}
	code, _, stderr := runArcMCP(t, args...)
	first, _, _ := strings.Cut(stderr, "\n")
	want := "Refusing to start: argument 9 (not shown; after --tools and its value) is not a flag, and --auth-mode oauth takes flags only"
	if code != 2 || !strings.HasPrefix(first, want) {
		t.Fatalf("exit %d, first stderr line %q; want exit 2 and a line starting %q\nstderr:\n%s", code, first, want, stderr)
	}
}
