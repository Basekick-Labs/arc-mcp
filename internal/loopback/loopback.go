// Package loopback is arc-mcp's one rule for which hosts may be sent
// credentials, or fetched from, over plaintext HTTP.
package loopback

import "net"

// Host reports whether host may receive credentials over plaintext HTTP, or
// be trusted over it. host is a URL's Hostname(), so IPv6 comes without
// brackets. Only exactly "localhost" and loopback IP literals (127.0.0.0/8,
// ::1 and their IPv4-mapped forms) count: they are the hosts net/http's
// ProxyFromEnvironment never sends to HTTP_PROXY, whatever NO_PROXY says, so
// the request reaches the host itself (#46). Any other spelling can go
// through a configured proxy, in cleartext, so it counts as remote: a name
// under .localhost, "LOCALHOST" or "localhost." (the proxy rule compares the
// name exactly), 0.0.0.0, and an IPv6 literal with a zone.
func Host(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}
