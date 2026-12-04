package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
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

// discover finds the issuer's jwks_uri: the first metadata document that
// answers 200 with "issuer" equal to issuer, exactly (RFC 8414 §3.3; a
// document for another issuer is never used), and a jwks_uri that passes
// the same check as a configured JWKS URL, and is https when the issuer
// is (no downgrade to a plaintext loopback URL). Errors have a fixed cause.
func discover(ctx context.Context, client *http.Client, issuer string) (string, error) {
	candidates, err := discoveryURLs(issuer)
	if err != nil {
		return "", fetchError("bad issuer")
	}
	iu, _ := url.Parse(issuer)
	httpsIssuer := iu.Scheme == "https"
	for _, u := range candidates {
		body, err := fetchBody(ctx, client, u, "application/json")
		if err != nil {
			if ctx.Err() != nil {
				return "", fetchError("timed out")
			}
			continue
		}
		var md struct {
			Issuer  *string `json:"issuer"`
			JWKSURI *string `json:"jwks_uri"`
		}
		if json.Unmarshal(body, &md) != nil || md.Issuer == nil || *md.Issuer != issuer {
			continue
		}
		if md.JWKSURI == nil || checkJWKSURL(*md.JWKSURI) != nil || (httpsIssuer && !isHTTPS(*md.JWKSURI)) {
			return "", fetchError("the issuer's metadata has no usable jwks_uri")
		}
		return *md.JWKSURI, nil
	}
	return "", fetchError("no metadata document names this issuer")
}

func isHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https"
}
