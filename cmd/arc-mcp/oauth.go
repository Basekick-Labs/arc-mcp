package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/basekick-labs/arc-mcp/internal/arc"
	"github.com/basekick-labs/arc-mcp/internal/httpserve"
	"github.com/basekick-labs/arc-mcp/internal/loopback"
	"github.com/basekick-labs/arc-mcp/internal/oauth"
	"github.com/basekick-labs/arc-mcp/internal/oauthgate"
)

// The oauth mode's settings (#2): each flag has an ARC_MCP_OAUTH_* variable.
const (
	envOAuthIssuer   = "ARC_MCP_OAUTH_ISSUER"
	envOAuthResource = "ARC_MCP_OAUTH_RESOURCE"
	envOAuthAudience = "ARC_MCP_OAUTH_AUDIENCE"
	envOAuthJWKSURL  = "ARC_MCP_OAUTH_JWKS_URL"
	envOAuthScopes   = "ARC_MCP_OAUTH_SCOPES"
	envOAuthMapping  = "ARC_MCP_OAUTH_MAPPING_FILE"
	envOAuthUntyped  = "ARC_MCP_OAUTH_UNTYPED_TOKENS"
	envOAuthProxy    = "ARC_MCP_OAUTH_PROXY_FROM_ENV"
)

var oauthEnvs = []string{envOAuthIssuer, envOAuthResource, envOAuthAudience, envOAuthJWKSURL, envOAuthScopes, envOAuthMapping, envOAuthUntyped, envOAuthProxy}

type oauthSettings struct {
	issuer, resource, audience, jwksURL, scopes, mappingFile *string
	untyped, proxyFromEnv                                    *bool
	// scopesGiven counts --oauth-scopes on the command line (the
	// environment's value is not counted).
	scopesGiven *int
}

// scopesFlag is --oauth-scopes: like a string flag, it keeps the last value
// it is given, and it also counts how many times the command line gave it,
// so setupOAuth can refuse a repeat: "--oauth-scopes a --oauth-scopes b"
// would require only b.
type scopesFlag struct {
	value string
	given int
}

// String is nil-safe, as the flag package asks of a Value (it calls String
// on a zero value of the type to decide whether to print the default).
func (s *scopesFlag) String() string {
	if s == nil {
		return ""
	}
	return s.value
}

func (s *scopesFlag) Set(v string) error {
	s.value = v
	s.given++
	return nil
}

func registerOAuthFlags(fs *flag.FlagSet) oauthSettings {
	scopes := &scopesFlag{value: os.Getenv(envOAuthScopes)}
	fs.Var(scopes, "oauth-scopes", "oauth mode: `scopes` every token must carry, space- or comma-separated, in one value (default: none)")
	return oauthSettings{
		issuer:       fs.String("oauth-issuer", os.Getenv(envOAuthIssuer), "oauth mode: the authorization server's issuer, exactly as its tokens' iss (a trailing slash counts)"),
		resource:     fs.String("oauth-resource", os.Getenv(envOAuthResource), "oauth mode: this server's public MCP URL, as clients are configured with it (for example https://mcp.example.com/mcp)"),
		audience:     fs.String("oauth-audience", os.Getenv(envOAuthAudience), "oauth mode: the aud value tokens must carry (default: --oauth-resource)"),
		jwksURL:      fs.String("oauth-jwks-url", os.Getenv(envOAuthJWKSURL), "oauth mode: the authorization server's JWKS URL (default: discovered from the issuer's metadata)"),
		scopes:       &scopes.value,
		scopesGiven:  &scopes.given,
		mappingFile:  fs.String("oauth-mapping-file", os.Getenv(envOAuthMapping), "oauth mode: JSON file mapping each identity (token subject) to its Arc token"),
		untyped:      fs.Bool("oauth-untyped-tokens", envBool(envOAuthUntyped), "oauth mode: also accept access tokens typed JWT or untyped (Keycloak's default) that carry a scope (scope or scp) and nothing that marks an ID token (nonce, at_hash, c_hash, typ other than Bearer, aud naming azp); it assumes the authorization server puts no scope in ID tokens"),
		proxyFromEnv: fs.Bool("oauth-proxy-from-env", envBool(envOAuthProxy), "oauth mode: fetch the authorization server's metadata and keys through HTTPS_PROXY (https only; a proxy that intercepts TLS with a CA this system trusts could change the keys)"),
	}
}

// checkOAuthUnset refuses oauth settings outside the oauth mode, from a
// flag or the environment, so OAuth is never silently off. A boolean
// variable set to false sets nothing (a chart may always render it). Under
// --extension, static mode over stdio (checkExtensionMode refuses anything
// else), no OAuth can apply, so nothing is silently off: settings inherited from the
// environment Claude Desktop starts from (an oauth arc-mcp run elsewhere on
// the machine) are named in a warning and ignored, as before oauth existed.
func checkOAuthUnset(fs *flag.FlagSet, mode string, extension bool) error {
	var set []string
	fs.Visit(func(f *flag.Flag) {
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() && f.Value.String() == "false" {
			return
		}
		if strings.HasPrefix(f.Name, "oauth-") {
			set = append(set, "--"+f.Name)
		}
	})
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(k, "ARC_MCP_OAUTH_") || v == "" || serviceLink.MatchString(k) {
			continue
		}
		if b, err := strconv.ParseBool(v); err == nil && !b && (k == envOAuthUntyped || k == envOAuthProxy) {
			continue
		}
		set = append(set, k)
	}
	if len(set) == 0 {
		return nil
	}
	sort.Strings(set)
	if extension {
		log.Printf("WARNING: %s is set; the Claude Desktop extension runs in static mode, so the oauth settings are ignored", strings.Join(set, ", "))
		return nil
	}
	return fmt.Errorf("%s is set but --auth-mode is %s: the oauth settings apply only to --auth-mode oauth (set ARC_MCP_AUTH_MODE=oauth, or unset them)", strings.Join(set, ", "), mode)
}

// checkExtensionMode refuses --extension outside what the Claude Desktop
// extension's manifest runs: static mode over stdio. Passthrough and oauth
// would refuse the ARC_TOKEN the extension check requires, so each refusal
// would send the user to the other; and the oauth settings are ignored
// under --extension (checkOAuthUnset) only because no listener exists.
func checkExtensionMode(mode, transport string) error {
	if transport != "stdio" {
		return fmt.Errorf("--extension is set only by the Claude Desktop extension, which runs over stdio; to serve --transport %s, drop --extension", transport)
	}
	if _, known := planFor(mode); mode == "static" || !known {
		return nil // an unknown mode is refused with the other mode checks
	}
	return fmt.Errorf("--extension is set only by the Claude Desktop extension, which runs in static mode; to run --auth-mode %s, drop --extension", mode)
}

// serviceLink matches the variables Kubernetes puts in every pod for each
// Service in its namespace (enableServiceLinks, on by default): a Service
// named arc-mcp-oauth gives ARC_MCP_OAUTH_SERVICE_HOST, ARC_MCP_OAUTH_PORT
// and the like. They are no settings of ours, and taking them for one would
// stop every arc-mcp pod in that namespace from starting, in any mode. No
// oauth setting has one of these suffixes.
var serviceLink = regexp.MustCompile(`_(SERVICE_HOST|SERVICE_PORT(_[A-Z0-9_]+)?|PORT(_[0-9]+_(TCP|UDP|SCTP)(_(ADDR|PORT|PROTO))?)?)$`)

// checkOAuthEnv refuses an ARC_MCP_OAUTH_* variable arc-mcp does not know,
// a misspelling that would otherwise leave a setting at its default.
// Kubernetes service links are not settings and pass.
func checkOAuthEnv() error {
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "ARC_MCP_OAUTH_") && !slices.Contains(oauthEnvs, k) && !serviceLink.MatchString(k) {
			return fmt.Errorf("unknown setting %s; the oauth settings are %s", k, strings.Join(oauthEnvs, ", "))
		}
	}
	return nil
}

// oauthMode is the oauth mode set up: the gate in front of /mcp, and what
// main still has to start.
type oauthMode struct {
	gate             *oauthgate.Gate
	store            *oauthgate.Store
	verifier         *oauth.Verifier
	cfg              oauth.Config // as the verifier got it
	resourceURL      *url.URL
	issuer, resource string
	jwks, scopes     string
}

// setupOAuth checks the settings, loads the mapping file and builds the
// gate. Nothing reaches the network.
func setupOAuth(s oauthSettings, arcVerify httpserve.Verifier) (*oauthMode, error) {
	if err := checkOAuthEnv(); err != nil {
		return nil, err
	}
	// Each flag keeps its last value, but a scope list given twice most
	// likely meant both: only the last would be required, fewer scopes
	// than written. Refused, as an unquoted list is (checkStrays).
	if n := *s.scopesGiven; n > 1 {
		return nil, fmt.Errorf("--oauth-scopes is given %d times, and only the last value would apply: give every scope in one value, separated by spaces or commas (--oauth-scopes \"a b\")", n)
	}
	switch {
	case *s.issuer == "":
		return nil, errors.New("--auth-mode oauth needs --oauth-issuer (ARC_MCP_OAUTH_ISSUER)")
	case *s.resource == "":
		return nil, errors.New("--auth-mode oauth needs --oauth-resource (ARC_MCP_OAUTH_RESOURCE): this server's public MCP URL")
	case *s.mappingFile == "":
		return nil, errors.New("--auth-mode oauth needs --oauth-mapping-file (ARC_MCP_OAUTH_MAPPING_FILE)")
	}
	resourceURL, err := oauthgate.ParseResource(*s.resource)
	if err != nil {
		return nil, err
	}
	scopes, err := oauthgate.ParseScopes(*s.scopes)
	if err != nil {
		return nil, err
	}
	// A value that names no scope (an empty --oauth-scopes over a set
	// ARC_MCP_OAUTH_SCOPES, or only spaces and commas) would require no
	// scope at all. Only an unset or empty variable and no flag mean none.
	if len(scopes) == 0 && (*s.scopesGiven > 0 || *s.scopes != "") {
		return nil, errors.New("--oauth-scopes/ARC_MCP_OAUTH_SCOPES names no scope: leave --oauth-scopes out and ARC_MCP_OAUTH_SCOPES unset or empty to require none")
	}
	audience := *s.audience
	if audience == "" {
		audience = *s.resource
	}
	cfg := oauth.Config{
		Issuer:               *s.issuer,
		Audience:             audience,
		JWKSURL:              *s.jwksURL,
		ProxyFromEnvironment: *s.proxyFromEnv,
	}
	if *s.untyped {
		cfg.UntypedAccessToken = oauth.AccessTokenEvidence
	}
	verifier, err := oauth.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("--auth-mode oauth: %w", err)
	}
	store, err := oauthgate.LoadStore(*s.mappingFile, *s.issuer)
	if err != nil {
		return nil, fmt.Errorf("--auth-mode oauth: %w", err)
	}
	gate, err := oauthgate.New(oauthgate.Config{
		Issuer: *s.issuer, Resource: *s.resource, Scopes: scopes,
		Verifier: verifier, Mapping: store, ArcVerify: arcVerify,
	})
	if err != nil {
		return nil, err
	}
	jwks := "discovered from the issuer"
	if *s.jwksURL != "" {
		jwks = arc.RedactURL(*s.jwksURL)
	}
	scopeText := strings.Join(scopes, " ")
	if scopeText == "" {
		scopeText = "none"
	}
	return &oauthMode{gate: gate, store: store, verifier: verifier, cfg: cfg, resourceURL: resourceURL,
		issuer: *s.issuer, resource: *s.resource, jwks: jwks, scopes: scopeText}, nil
}

// configLog is the effective oauth configuration, logged at startup.
func (o *oauthMode) configLog() []string {
	lines := []string{
		fmt.Sprintf("oauth: issuer %s, audience %s, resource %s, keys %s, required scopes %s, untyped tokens %t, proxy from environment %t, %d identities mapped",
			o.issuer, o.cfg.Audience, o.resource, o.jwks, o.scopes, o.cfg.UntypedAccessToken != nil, o.cfg.ProxyFromEnvironment, o.store.Len()),
		"oauth: protected-resource metadata at " + o.gate.MetadataURL(),
	}
	if o.cfg.UntypedAccessToken != nil {
		lines = append(lines, "WARNING: --oauth-untyped-tokens: access tokens without typ at+jwt are accepted when they carry a scope and nothing marks them as ID tokens; prefer an authorization server that types its access tokens")
	}
	if o.store.Len() == 0 {
		lines = append(lines, "WARNING: oauth: the mapping file maps nobody; every signed-in caller gets 403")
	}
	return lines
}

// watchMapping reloads the mapping on SIGHUP and polls the file. The
// SIGHUP handler is installed here, before arc-mcp contacts Arc, so a
// SIGHUP from then on never kills the process (its default action).
// Windows has no SIGHUP: the poll alone applies there.
func (o *oauthMode) watchMapping() {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go o.store.Run(context.Background(), hup)
}

// loadKeys fetches the authorization server's keys as serving starts, so
// the first callers seldom wait on it. It runs beside the server, never
// before it: an authorization server that does not answer must not hold
// /healthz (and a liveness probe) for the fetch budget. A failure is
// logged: requests with a token get 503 until the keys load. A request
// that arrives first shares the same fetch (the key cache runs one at a
// time).
func (o *oauthMode) loadKeys() {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if err := o.verifier.Refresh(ctx); err != nil {
		log.Printf("WARNING: oauth: the authorization server's keys are not loaded (%v); requests with a token get 503 until they are", err)
		return
	}
	log.Printf("oauth: the authorization server's signing keys are loaded")
}

// warnings are the startup warnings for settings that work only with the
// deployment set up to match them.
func (o *oauthMode) warnings(ln net.Addr, allowAnyHost bool) []string {
	var w []string
	u := o.resourceURL
	if p := u.EscapedPath(); p != httpserve.Path {
		w = append(w, fmt.Sprintf("WARNING: --oauth-resource has the path %q but arc-mcp serves %s: the proxy in front must route %s to %s, and %s to arc-mcp unchanged",
			p, httpserve.Path, p, httpserve.Path, o.gate.MetadataURL()))
	}
	if tcp, ok := ln.(*net.TCPAddr); ok && tcp.IP.IsLoopback() && !allowAnyHost && !loopback.Host(u.Hostname()) {
		w = append(w, fmt.Sprintf("WARNING: the listener is loopback and --oauth-resource names %s: requests forwarded with that Host header are refused (DNS-rebinding protection) unless --allow-any-host is set", u.Host))
	}
	return w
}
