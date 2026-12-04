// Package oauthgate is the HTTP transport's oauth mode (#2): every /mcp
// request carries a JWT access token from one authorization server, which
// is verified locally (internal/oauth), mapped by its subject to that
// identity's Arc token (the mapping file), and only the mapped Arc token is
// sent to Arc. It also serves the protected-resource metadata (RFC 9728)
// that points clients at the authorization server.
package oauthgate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/basekick-labs/arc-mcp/internal/arc"
	"github.com/basekick-labs/arc-mcp/internal/httpserve"
	"github.com/basekick-labs/arc-mcp/internal/loopback"
	"github.com/basekick-labs/arc-mcp/internal/oauth"
)

// WellKnown is the RFC 9728 metadata path; a resource with a path has its
// metadata at WellKnown followed by that path.
const WellKnown = "/.well-known/oauth-protected-resource"

// TokenVerifier is what the gate needs of *oauth.Verifier.
type TokenVerifier interface {
	Verify(ctx context.Context, raw string) (*oauth.Token, error)
}

// Config configures a Gate.
type Config struct {
	// Issuer is the one authorization server, as the metadata names it.
	Issuer string
	// Resource is this server's canonical URL, checked with ParseResource.
	Resource string
	// Scopes must all be in every token, and are advertised.
	Scopes []string
	// Verifier checks the access tokens.
	Verifier TokenVerifier
	// Mapping maps a verified subject to its Arc token.
	Mapping *Store
	// ArcVerify checks a mapped Arc token with Arc (callerauth's Verify):
	// an identity for the log, httpserve.ErrUnavailable when Arc cannot
	// tell, any other error when Arc refuses the token.
	ArcVerify httpserve.Verifier
}

// Gate authenticates /mcp requests in oauth mode.
type Gate struct {
	cfg       Config
	metaURL   string
	metaPaths []string
	metadata  []byte
}

// New builds the gate; cfg.Resource must have passed ParseResource.
func New(cfg Config) (*Gate, error) {
	u, err := ParseResource(cfg.Resource)
	if err != nil {
		return nil, err
	}
	if cfg.Verifier == nil || cfg.Mapping == nil || cfg.ArcVerify == nil || cfg.Issuer == "" {
		return nil, errors.New("oauthgate: issuer, verifier, mapping and Arc verifier are required")
	}
	g := &Gate{cfg: cfg}
	g.metaURL = u.Scheme + "://" + u.Host + WellKnown + u.EscapedPath()
	g.metaPaths = []string{WellKnown}
	if p := u.EscapedPath(); p != "" {
		g.metaPaths = append(g.metaPaths, WellKnown+p)
	}
	md := struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		ScopesSupported      []string `json:"scopes_supported,omitempty"`
		BearerMethods        []string `json:"bearer_methods_supported"`
		ResourceName         string   `json:"resource_name"`
	}{cfg.Resource, []string{cfg.Issuer}, cfg.Scopes, []string{"header"}, "arc-mcp"}
	if g.metadata, err = json.Marshal(md); err != nil {
		return nil, err
	}
	g.metadata = append(g.metadata, '\n')
	return g, nil
}

// MetadataURL is the resource_metadata URL the 401 challenge names.
func (g *Gate) MetadataURL() string { return g.metaURL }

// MetadataPaths are the paths the metadata is served at.
func (g *Gate) MetadataPaths() []string { return g.metaPaths }

// Metadata serves the protected-resource metadata, unauthenticated, at
// exactly the paths in MetadataPaths (compared on the escaped path, never
// through a mux pattern built from the resource), and 404 elsewhere. GET
// and HEAD only, plus the CORS preflight: discovery runs before sign-in,
// and a browser-hosted client reads it cross-origin, sending
// MCP-Protocol-Version (which makes the browser preflight). It holds only
// public fields: the resource, the issuer, the scopes. /mcp itself has no
// CORS: the MCP SDK refuses cross-origin requests there.
func (g *Gate) Metadata() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !slices.Contains(g.metaPaths, r.URL.EscapedPath()) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "MCP-Protocol-Version")
		switch r.Method {
		case http.MethodOptions:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet, http.MethodHead:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "max-age=300")
			_, _ = w.Write(g.metadata)
		default:
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

// The bodies. They name no identity and quote nothing from the request.
const (
	bodyUnauthorized = "unauthorized: a valid bearer token is required\n"
	bodyScope        = "forbidden: the access token lacks a scope this server requires; sign in again granting it\n"
	bodyUnmapped     = "forbidden: you are signed in, but this identity has no Arc access on this server; ask its operator to add it\n"
	bodyArcRejected  = "forbidden: Arc rejected the Arc token this server maps your identity to; ask its operator (signing in again will not help)\n"
	bodyUnavailable  = "the token cannot be verified right now; try again shortly\n"
)

// Wrap authenticates every request to next (every method), and on success
// runs next with the mapped Arc token in the request's context, where the
// passthrough Arc client finds it. The access token itself goes nowhere.
//
// The checks run in this order, the first refusal answering:
//
//	no Authorization header, or another scheme    401, bare challenge
//	a Bearer value the verifier refuses           401, error="invalid_token"
//	the authorization server's keys unavailable   503, Retry-After
//	a required scope missing                      403, error="insufficient_scope"
//	subject not mapped, or Arc refuses its token  403, challenge without error
//	Arc cannot verify the mapped token now        503, Retry-After: 5
func (g *Gate) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, _, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if r.Header.Get("Authorization") == "" || !strings.EqualFold(scheme, "Bearer") {
			g.refuse(w, r, http.StatusUnauthorized, "", "missing", 0)
			return
		}
		raw, ok := httpserve.BearerToken(r.Header)
		if !ok {
			g.refuse(w, r, http.StatusUnauthorized, "invalid_token", "malformed", 0)
			return
		}
		tok, err := g.cfg.Verifier.Verify(r.Context(), raw)
		if err != nil {
			var oe *oauth.Error
			switch {
			case errors.As(err, &oe) && oe.Reason.Temporary():
				g.refuse(w, r, http.StatusServiceUnavailable, "", "unavailable:"+reasonText(oe.Reason), oe.RetryAfter)
			case errors.As(err, &oe):
				g.refuse(w, r, http.StatusUnauthorized, "invalid_token", reasonCode(oe.Reason), 0)
			default:
				g.refuse(w, r, http.StatusUnauthorized, "invalid_token", "refused", 0)
			}
			return
		}
		for _, s := range g.cfg.Scopes {
			if !slices.Contains(tok.Scopes, s) {
				g.refuse(w, r, http.StatusForbidden, "insufficient_scope", "insufficient_scope", 0)
				return
			}
		}
		// The caller field: the Arc token's id and the mapping's name
		// first, the verified subject always and last (the access log
		// cuts a long field from the end; names need not be unique).
		sub := "sub=" + subjectField.Replace(tok.Subject)
		id, ok := g.cfg.Mapping.Lookup(tok.Subject)
		if !ok {
			httpserve.NoteCaller(r, "oauth:"+sub)
			g.refuse(w, r, http.StatusForbidden, "", "unmapped", 0)
			return
		}
		arcID, err := g.cfg.ArcVerify(r.Context(), id.ArcToken)
		caller := "oauth:"
		if arcID != "" {
			caller += arcID + ","
		}
		if id.Name != "" {
			caller += "name=" + id.Name + ","
		}
		httpserve.NoteCaller(r, caller+sub)
		switch {
		case errors.Is(err, httpserve.ErrUnavailable):
			g.refuse(w, r, http.StatusServiceUnavailable, "", "arc_unavailable", 5*time.Second)
			return
		case err != nil:
			g.refuse(w, r, http.StatusForbidden, "", "arc_rejected", 0)
			return
		}
		next.ServeHTTP(w, r.WithContext(arc.WithToken(r.Context(), id.ArcToken)))
	})
}

// refuse answers a refused request. 401 and 403 carry the challenge
// (RFC 6750 §3, RFC 9728 §5.1): the metadata URL, the required scopes, and
// the error code when there is one. 503 carries Retry-After instead.
func (g *Gate) refuse(w http.ResponseWriter, r *http.Request, status int, code, reason string, retry time.Duration) {
	httpserve.NoteAuth(r, reason)
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	body := bodyUnavailable
	switch status {
	case http.StatusServiceUnavailable:
		h.Set("Retry-After", strconv.Itoa(int(math.Ceil(max(retry, time.Second).Seconds()))))
	default:
		c := `Bearer resource_metadata="` + g.metaURL + `"`
		if len(g.cfg.Scopes) > 0 {
			c += `, scope="` + strings.Join(g.cfg.Scopes, " ") + `"`
		}
		if code != "" {
			c += `, error="` + code + `"`
		}
		h.Set("WWW-Authenticate", c)
		switch {
		case status == http.StatusUnauthorized:
			body = bodyUnauthorized
		case code == "insufficient_scope":
			body = bodyScope
		case reason == "unmapped":
			body = bodyUnmapped
		default:
			body = bodyArcRejected
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// reasonCode is a verifier refusal as the access log shows it.
func reasonCode(r oauth.Reason) string { return "invalid_token:" + reasonText(r) }

func reasonText(r oauth.Reason) string { return strings.ReplaceAll(r.String(), " ", "_") }

// subjectField is a verified subject as it goes in the caller field: the
// field's own separators (and %) are escaped, so a subject cannot pass for
// another field of the line.
var subjectField = strings.NewReplacer("%", "%25", ",", "%2C", "=", "%3D")

// ParseResource checks --oauth-resource. Clients compare it with the URL
// they were configured with, some exactly and some after WHATWG
// normalisation, and it is the default audience, so only the canonical
// form is accepted: https (http only to exactly localhost or a loopback
// IP), lowercase scheme and host, the host a name of [a-z0-9.-] or an IP
// literal, no default port, no userinfo, query or fragment, and a
// non-empty path of [A-Za-z0-9._~/-] with no empty, . or .. segment and no
// trailing slash; the string must be what Go writes back for it. It is
// never derived from a request's Host.
func ParseResource(raw string) (*url.URL, error) {
	bad := func(why string) (*url.URL, error) {
		return nil, fmt.Errorf("--oauth-resource %q %s", raw, why)
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Host == "" || u.Opaque != "":
		return bad("is not an absolute URL")
	case u.Scheme != "https" && (u.Scheme != "http" || !loopback.Host(u.Hostname())):
		return bad("must use https (http only to exactly localhost or a loopback IP)")
	case u.User != nil:
		return bad("must not carry userinfo")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(raw, "?#"):
		return bad("must not carry a query string or a fragment")
	case u.Port() == "443" && u.Scheme == "https", u.Port() == "80" && u.Scheme == "http":
		return bad("must leave out the default port")
	}
	host := u.Hostname()
	if net.ParseIP(host) == nil {
		for _, c := range host {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' {
				return bad("must have a lowercase host name of letters, digits, dots and hyphens")
			}
		}
	}
	p := u.EscapedPath()
	switch {
	case p == "" || p == "/":
		return bad("needs the endpoint's path (for example /mcp)")
	case p != u.Path || strings.Contains(p, "//") || strings.HasSuffix(p, "/"):
		return bad("must not have an empty path segment or end in a slash")
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "." || seg == ".." {
			return bad("must not have . or .. path segments")
		}
	}
	for _, c := range p {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("._~/-", c) {
			return bad("may hold only letters, digits and . _ ~ / - in its path")
		}
	}
	if u.String() != raw {
		return bad("is not in canonical form (lowercase scheme and host, as Go writes it back)")
	}
	return u, nil
}

// ParseScopes splits --oauth-scopes on spaces or commas. Every scope is a
// scope-token (RFC 6749 §3.3: visible ASCII except " and \), none repeated,
// and offline_access is refused: a resource server should not advertise it
// (MCP authorization, Scope Selection).
func ParseScopes(raw string) ([]string, error) {
	var out []string
	for _, s := range strings.FieldsFunc(raw, func(r rune) bool { return r == ' ' || r == ',' }) {
		for i := 0; i < len(s); i++ {
			if c := s[i]; c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
				return nil, fmt.Errorf("--oauth-scopes: %q is not a scope (visible ASCII, no quote or backslash)", s)
			}
		}
		if s == "offline_access" {
			return nil, errors.New("--oauth-scopes: offline_access is the client's to ask for, not a scope this server requires")
		}
		if slices.Contains(out, s) {
			return nil, fmt.Errorf("--oauth-scopes: %q is repeated", s)
		}
		out = append(out, s)
	}
	return out, nil
}
