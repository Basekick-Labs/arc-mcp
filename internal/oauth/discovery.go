package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// discoveryURLs are the metadata documents that may describe issuer, in the
// order the MCP authorization spec gives clients: RFC 8414 path insertion,
// OpenID Connect Discovery 1.0 path insertion, then the OpenID Connect
// append form (the only one a Keycloak realm issuer answers). The issuer's
// terminating "/" is removed before "/.well-known/" goes in (RFC 8414
// §3.1); the issuer itself is still compared with its slash.
func discoveryURLs(issuer string) ([]string, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return nil, errors.New("oauth: issuer is not an absolute URL")
	}
	origin := u.Scheme + "://" + u.Host
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	if path == "" {
		return []string{
			origin + "/.well-known/oauth-authorization-server",
			origin + "/.well-known/openid-configuration",
		}, nil
	}
	return []string{
		origin + "/.well-known/oauth-authorization-server" + path,
		origin + "/.well-known/openid-configuration" + path,
		origin + path + "/.well-known/openid-configuration",
	}, nil
}

// candidateTimeout bounds one metadata candidate within the fetch budget,
// so a front end that hangs on one well-known path leaves time for the
// next.
const candidateTimeout = 4 * time.Second

// discover finds the issuer's jwks_uri: the first metadata document that
// answers 200 with "issuer" equal to issuer, exactly (RFC 8414 §3.3; a
// document for another issuer is never used), and a jwks_uri. The jwks_uri
// must pass the same check as a configured JWKS URL, and be https when the
// issuer is (no downgrade to a plaintext loopback URL); a document that
// names the issuer without one (it is optional in RFC 8414) passes to the
// next candidate. Errors have a fixed cause; with no usable document, the
// error says why: a document named another issuer, or the last fetch that
// failed for a reason other than 404 (an untrusted certificate, a refused
// connection, a timeout).
func discover(ctx context.Context, client *http.Client, issuer string) (string, error) {
	candidates, err := discoveryURLs(issuer)
	if err != nil {
		return "", fetchError("bad issuer")
	}
	iu, _ := url.Parse(issuer)
	httpsIssuer := iu.Scheme == "https"
	var lastErr fetchError
	otherIssuer, noJWKS := false, false
	for _, u := range candidates {
		cctx, cancel := context.WithTimeout(ctx, candidateTimeout)
		body, err := fetchBody(cctx, client, u, "application/json")
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return "", fetchError("timed out")
			}
			if fe, ok := err.(fetchError); ok && fe != fetchError("HTTP status 404") {
				lastErr = fe
			}
			continue
		}
		var md struct {
			Issuer  *string `json:"issuer"`
			JWKSURI *string `json:"jwks_uri"`
		}
		switch {
		case json.Unmarshal(body, &md) != nil || md.Issuer == nil:
			continue
		case *md.Issuer != issuer:
			otherIssuer = true
			continue
		case md.JWKSURI == nil:
			noJWKS = true
			continue
		case checkJWKSURL(*md.JWKSURI) != nil || (httpsIssuer && !isHTTPS(*md.JWKSURI)):
			return "", fetchError("the issuer's metadata has no usable jwks_uri")
		}
		return *md.JWKSURI, nil
	}
	switch {
	case noJWKS:
		return "", fetchError("the issuer's metadata has no jwks_uri")
	case otherIssuer:
		return "", fetchError("no metadata document names this issuer (one names another: check --oauth-issuer, a trailing slash counts)")
	case lastErr != "":
		return "", fetchError("no metadata document answered (last: " + string(lastErr) + ")")
	}
	return "", fetchError("no metadata document names this issuer")
}

func isHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https"
}
