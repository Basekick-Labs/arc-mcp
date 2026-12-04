package loopback

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// loopbackHosts are Hostname() values (IPv6 without brackets) and whether
// they may receive credentials over plaintext HTTP.
var loopbackHosts = []struct {
	host string
	want bool
}{
	{"localhost", true},
	{"127.0.0.1", true},
	{"127.1.2.3", true},
	{"127.255.255.255", true},
	{"::1", true},
	{"0:0:0:0:0:0:0:1", true},
	{"::ffff:127.0.0.1", true},
	// Proxied when HTTP_PROXY is set: the proxy rule exempts only exactly
	// "localhost" and loopback IP literals.
	{"LOCALHOST", false},
	{"Localhost", false},
	{"localhost.", false},
	{"foo.localhost", false},
	{"FOO.LOCALHOST", false},
	{"localhost.example.com", false},
	{"0.0.0.0", false},
	{"::", false},
	{"128.0.0.1", false},
	// Not IP literals: resolved as names.
	{"127.1", false},
	{"::1%lo", false},
	// Hostname() strips the brackets; a bracketed value is not a host.
	{"[::1]", false},
	{"", false},
}

func TestHost(t *testing.T) {
	for _, tt := range loopbackHosts {
		if got := Host(tt.host); got != tt.want {
			t.Errorf("Host(%q) = %v, want %v", tt.host, got, tt.want)
		}
	}
}

// Every host Host accepts must be one net/http never sends to a
// proxy. ProxyFromEnvironment reads the environment once per process, so the
// check runs in a child test process with HTTP_PROXY set and NO_PROXY empty.
func TestLoopbackHostsAreNeverProxied(t *testing.T) {
	if os.Getenv("ARC_MCP_TEST_PROXY_CHILD") == "1" {
		checkLoopbackHostsNotProxied(t)
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestLoopbackHostsAreNeverProxied$")
	// The lowercase names come first: on Windows, where names are
	// case-insensitive, the last duplicate wins.
	cmd.Env = append(os.Environ(),
		"ARC_MCP_TEST_PROXY_CHILD=1",
		"http_proxy=", "HTTP_PROXY=http://proxy.invalid:3128",
		"no_proxy=", "NO_PROXY=",
		"REQUEST_METHOD=", // not a CGI process, which would refuse HTTP_PROXY
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child test failed: %v\n%s", err, out)
	}
}

func checkLoopbackHostsNotProxied(t *testing.T) {
	proxyFor := func(host string) *url.URL {
		t.Helper()
		u := &url.URL{Scheme: "http", Host: net.JoinHostPort(host, "8000")}
		p, err := http.ProxyFromEnvironment(&http.Request{URL: u})
		if err != nil {
			t.Fatalf("ProxyFromEnvironment(%s): %v", u, err)
		}
		return p
	}
	if proxyFor("arc.example.com") == nil {
		t.Fatal("HTTP_PROXY is not in effect in the child; the check would prove nothing")
	}
	for _, tt := range loopbackHosts {
		if tt.host == "" || strings.HasPrefix(tt.host, "[") {
			continue
		}
		if Host(tt.host) && proxyFor(tt.host) != nil {
			t.Errorf("%q counts as loopback but a request to it goes through HTTP_PROXY", tt.host)
		}
	}
}
