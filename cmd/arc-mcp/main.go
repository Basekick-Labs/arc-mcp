// Command arc-mcp is an MCP server that gives LLM clients read-only access to
// Arc, the open-source time-series lakehouse, over stdio or Streamable HTTP.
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
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/basekick-labs/arc-mcp/internal/arc"
	"github.com/basekick-labs/arc-mcp/internal/callerauth"
	"github.com/basekick-labs/arc-mcp/internal/httpserve"
	"github.com/basekick-labs/arc-mcp/internal/loopback"
	"github.com/basekick-labs/arc-mcp/internal/tools"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Version is overridden at build time via:
//
//	-ldflags "-X main.Version=YY.MM.PATCH"
var Version = "dev"

const (
	defaultMaxRows         = 500
	defaultTimeout         = 30 * time.Second
	defaultMaxResponseSize = 50000
	defaultListen          = "127.0.0.1:8080"
	defaultMaxConcurrent   = 8
	// minResponseSize leaves room for a few rows next to the notes and the
	// footer; below it, every answer would be notes only.
	minResponseSize = 4000
)

func main() {
	arcURL := flag.String("arc-url", envOrDefault("ARC_URL", "http://localhost:8000"), "Arc instance URL")
	arcToken := flag.String("arc-token", envOrDefault("ARC_TOKEN", ""), "Arc API token (prefer ARC_TOKEN env var or ARC_TOKEN_FILE to avoid ps aux exposure)")
	maxRows := flag.Int("max-rows", envOrDefaultInt("ARC_MCP_MAX_ROWS", defaultMaxRows), "Maximum rows per query")
	timeout := flag.Duration("timeout", envDuration("ARC_MCP_TIMEOUT", defaultTimeout), "Query timeout")
	maxResponseSize := flag.Int("max-response-size", envOrDefaultInt("ARC_MCP_MAX_RESPONSE_SIZE", defaultMaxResponseSize), "Maximum response size in characters")
	insecure := flag.Bool("insecure", envBool("ARC_MCP_INSECURE"), "Allow token auth over plaintext HTTP to non-loopback hosts (credentials will be sent in cleartext)")
	transport := flag.String("transport", envOrDefault("ARC_MCP_TRANSPORT", "stdio"), "How MCP clients connect: stdio (the default) or http (Streamable HTTP at /mcp)")
	listen := flag.String("listen", envOrDefault("ARC_MCP_LISTEN", defaultListen), "HTTP transport: address to listen on")
	insecureListen := flag.Bool("insecure-listen", envBool("ARC_MCP_INSECURE_LISTEN"), "HTTP transport: allow a non-loopback address with no inbound token (anyone who can reach it can query Arc)")
	tlsCert := flag.String("tls-cert", envOrDefault("ARC_MCP_TLS_CERT_FILE", ""), "HTTP transport: TLS certificate file (with --tls-key) to serve HTTPS")
	tlsKey := flag.String("tls-key", envOrDefault("ARC_MCP_TLS_KEY_FILE", ""), "HTTP transport: TLS key file (with --tls-cert)")
	maxConcurrent := flag.Int("max-concurrent", envOrDefaultInt("ARC_MCP_MAX_CONCURRENT", defaultMaxConcurrent), "HTTP transport: requests served at once (0 for no limit)")
	tlsUpstream := flag.Bool("tls-upstream", envBool("ARC_MCP_TLS_UPSTREAM"), "HTTP transport: TLS terminates in front of arc-mcp (a proxy or ingress), so passthrough or oauth may listen without --tls-cert")
	authMode := flag.String("auth-mode", envOrDefault("ARC_MCP_AUTH_MODE", "static"), "HTTP transport: static (arc-mcp's own Arc token, the default), passthrough (each caller's bearer token is its Arc token) or oauth (OAuth access tokens, each identity mapped to its Arc token)")
	allowAnyHost := flag.Bool("allow-any-host", envBool("ARC_MCP_ALLOW_ANY_HOST"), "HTTP transport: accept any Host header on a loopback listener (for a TLS proxy on the same host); turns off DNS-rebinding protection")
	toolGroups := flag.String("tools", envOrDefault("ARC_MCP_TOOLS", tools.DefaultGroups), "Tool groups to serve, comma-separated: data (the default), ops (Arc health and metrics), enterprise (licence, clustering and schedulers), admin (compaction, tiering and the cluster file manifest; needs an admin token)")
	oauthFlags := registerOAuthFlags(flag.CommandLine)
	version := flag.Bool("version", false, "Print version and exit")
	extension := flag.Bool("extension", false, "Set only by the Claude Desktop extension's manifest: refuse to start unless the extension's settings arrived in the environment")
	flag.Parse()

	if *version {
		fmt.Println(Version)
		os.Exit(0)
	}
	// A leftover argument ends the flags: "--insecure false --tls-cert c"
	// sets --insecure and ignores every flag after "false". Refused in
	// every mode and transport, before anything else is checked, since
	// any later refusal would be judged on the flags that were dropped.
	if err := checkNoArgs(flag.Args()); err != nil {
		fmt.Fprintf(os.Stderr, "Refusing to start: %v\n", err)
		os.Exit(2)
	}
	// Then, before badEnv and before any file or network access:
	// --extension with a mode or transport its manifest never passes, then
	// the extension's environment. When Claude Desktop does not pass the
	// extension's environment (modelcontextprotocol/mcpb#297), arc-mcp
	// would otherwise fall back to http://localhost:8000 and whatever token
	// it inherits.
	if *extension {
		err := checkExtensionMode(*authMode, *transport)
		if err == nil {
			err = checkExtensionEnv(os.LookupEnv)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "Refusing to start: %v\n", err)
			os.Exit(2)
		}
		log.Print("Claude Desktop extension: settings received")
	}
	if badEnv != nil {
		fmt.Fprintf(os.Stderr, "Refusing to start: %v\n", badEnv)
		os.Exit(2)
	}
	switch *transport {
	case "stdio", "http":
	default:
		fmt.Fprintf(os.Stderr, "Refusing to start: unknown --transport/ARC_MCP_TRANSPORT %q; use stdio or http\n", *transport)
		os.Exit(2)
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		fmt.Fprintln(os.Stderr, "Refusing to start: --tls-cert and --tls-key go together")
		os.Exit(2)
	}
	if *maxConcurrent < 0 {
		fmt.Fprintf(os.Stderr, "Refusing to start: --max-concurrent %d is negative; use 0 for no limit\n", *maxConcurrent)
		os.Exit(2)
	}
	if *transport == "stdio" {
		// --auth-mode is not in this list: over stdio it still decides
		// (passthrough is refused just below), and the desktop extension
		// passes --auth-mode static to override an inherited
		// ARC_MCP_AUTH_MODE, so "ignored" would be false.
		flag.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "listen", "insecure-listen", "tls-cert", "tls-key", "tls-upstream", "max-concurrent", "allow-any-host":
				log.Printf("--%s applies to --transport http only; ignored over stdio", f.Name)
			}
		})
	}
	plan, ok := planFor(*authMode)
	if !ok {
		fmt.Fprintf(os.Stderr, "Refusing to start: unknown --auth-mode/ARC_MCP_AUTH_MODE %q; use static, passthrough or oauth\n", *authMode)
		os.Exit(2)
	}
	var err error
	switch *authMode {
	case "passthrough":
		err = checkPassthrough(*transport, *arcToken, *arcURL, *insecureListen)
	case "oauth":
		err = checkOAuthMode(*transport, *arcToken, *arcURL, *insecureListen)
	}
	if err == nil && !plan.oauth {
		err = checkOAuthUnset(flag.CommandLine, *authMode, *extension)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Refusing to start: %v\n", err)
		os.Exit(2)
	}
	var httpToken string
	if *transport == "http" && plan.sharedHTTPToken {
		t, err := resolveHTTPToken()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Refusing to start: %v\n", err)
			os.Exit(2)
		}
		httpToken = t
	}

	if *maxResponseSize < minResponseSize {
		log.Printf("max-response-size %d is below %d; using %d", *maxResponseSize, minResponseSize, minResponseSize)
		*maxResponseSize = minResponseSize
	}

	// Before anything reaches the network, so a typo is refused at once.
	groups, blank, err := tools.ParseGroups(*toolGroups)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Refusing to start: %v\n", err)
		os.Exit(2)
	}
	if blank {
		log.Printf("--tools/ARC_MCP_TOOLS names no tool group; using the default, %s", tools.DefaultGroups)
	}
	log.Printf("Tool groups: %s", groups)
	if err := checkAdminConfig(groups, plan.callerTokens, *extension, *transport, httpToken, *insecureListen); err != nil {
		fmt.Fprintf(os.Stderr, "Refusing to start: %v\n", err)
		os.Exit(2)
	}

	if c := tools.ClampRowLimit(*maxRows); c != *maxRows {
		log.Printf("max-rows %d is outside %d..%d; using %d", *maxRows, tools.MinRowLimit, tools.MaxRowLimit, c)
		*maxRows = c
	}

	// All logging goes to stderr to avoid corrupting the MCP stdio protocol
	log.SetOutput(os.Stderr)

	// Resolve token: ARC_TOKEN_FILE > ARC_TOKEN > --arc-token flag. In
	// passthrough and oauth there is none (their checks refused one).
	if plan.ownArcToken {
		token, err := resolveToken(*arcToken)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Refusing to start: %v\n", err)
			os.Exit(2)
		}
		*arcToken = token
	}

	// Guard against sending Bearer tokens over cleartext to remote hosts.
	// In passthrough and oauth every request carries a caller's token.
	guardToken := *arcToken
	if plan.callerTokens {
		guardToken = "caller"
	}
	if err := validateArcURL(*arcURL, guardToken, *insecure); err != nil {
		fmt.Fprintf(os.Stderr, "Refusing to start: %v\n", err)
		os.Exit(2)
	}
	if *insecure {
		log.Printf("WARNING: --insecure is set; Bearer token will be sent over plaintext HTTP")
	}

	// Create the Arc client (no network yet). In passthrough it sends each
	// caller's token, verified by callerVerifier, and never one of its own.
	// In oauth the token is the one the caller's identity maps to.
	client, callerVerifier := newArcClient(plan, groups, *arcURL, *arcToken, *timeout)
	if plan.callerTokens && groups.Admin && groups.Data {
		log.Printf("WARNING: --tools serves data and admin together: a caller whose Arc token carries admin also queries with it (each such token is named once, when first verified). %s", adminWithDataAdvice(plan))
	}

	// oauth: the settings checked, the mapping file loaded and watched
	// (SIGHUP from here on reloads it), the gate built. No network yet.
	var om *oauthMode
	if plan.oauth {
		om, err = setupOAuth(oauthFlags, callerVerifier.Verify)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Refusing to start: %v\n", err)
			os.Exit(2)
		}
		om.watchMapping()
		for _, line := range om.configLog() {
			log.Print(line)
		}
	}

	// The HTTP listener is opened and checked (address guard, TLS files)
	// before arc-mcp contacts Arc with its token.
	var (
		ln       net.Listener
		httpOpts httpserve.Options
	)
	if *transport == "http" {
		httpOpts = httpserve.Options{
			Listen:         *listen,
			InsecureListen: *insecureListen,
			TLSCertFile:    *tlsCert,
			TLSKeyFile:     *tlsKey,
			AllowAnyHost:   *allowAnyHost,
			MaxConcurrent:  *maxConcurrent,
			QueryTimeout:   *timeout,
			RequireTLS:     plan.requireTLS && !*tlsUpstream,
		}
		setInboundAuth(&httpOpts, plan, om, callerVerifier, httpToken)
		if os.Getenv("MCPGODEBUG") != "" {
			log.Print("WARNING: MCPGODEBUG is set: it can turn off the MCP SDK's DNS-rebinding and cross-origin protection")
		}
		ln, err = httpserve.Listen(httpOpts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Refusing to start: %v\n", err)
			os.Exit(2)
		}
	}

	// Verify connectivity
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	healthy := true
	if err := client.Health(ctx); err != nil {
		healthy = false
		log.Printf("Warning: Arc health check failed: %v", err)
		log.Printf("The MCP server will start anyway — queries will fail until Arc is reachable at %s", arc.RedactURL(*arcURL))
	} else {
		log.Printf("Connected to Arc at %s", arc.RedactURL(*arcURL))
	}
	// Skipped when Arc is unreachable: a second failure would only repeat
	// the health warning above.
	if plan.callerTokens {
		if err := checkArcEnforcesAuth(client, healthy, *authMode); err != nil {
			fmt.Fprintf(os.Stderr, "Refusing to start: %v\n", err)
			os.Exit(2)
		}
	}
	verified := false
	if *arcToken != "" && healthy {
		verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 5*time.Second)
		permissions, err := client.VerifyToken(verifyCtx)
		verifyCancel()
		if err != nil {
			log.Printf("Warning: Arc token verification failed: %v", err)
		} else {
			if err := checkAdminToken(groups, permissions); err != nil {
				fmt.Fprintf(os.Stderr, "Refusing to start: %v\n", err)
				os.Exit(2)
			}
			verified = true
			for _, line := range tokenScopeLog(permissions, *transport == "http", groups.Admin) {
				log.Print(line)
			}
		}
	}
	switch {
	case !groups.Admin || plan.callerTokens || verified:
	case *arcToken == "":
		log.Print("Warning: --tools admin: no Arc token is set, so arc_storage's calls get Arc's 401 unless Arc's authentication is off")
	default:
		log.Print("Warning: --tools admin: whether the Arc token has the admin permission was not checked; arc_storage answers needs_admin if it lacks it")
	}

	server := newMCPServer(plan, client, groups, *maxRows, *maxResponseSize)

	if ln != nil {
		scheme := "http"
		if *tlsCert != "" {
			scheme = "https"
		}
		auth := "no inbound token"
		switch {
		case plan.oauth:
			auth = fmt.Sprintf("oauth: access tokens from %s for %s, %d identities mapped", om.issuer, om.resource, om.store.Len())
			go om.loadKeys()
			for _, line := range om.warnings(ln.Addr(), *allowAnyHost) {
				log.Print(line)
			}
		case plan.verifyCallerHeader:
			auth = "passthrough: each caller's bearer token is its Arc token"
		case httpToken != "":
			auth = "bearer token required"
		}
		log.Printf("arc-mcp serving %s://%s%s (%s; max-rows=%d, timeout=%s, max-concurrent=%d)", scheme, ln.Addr(), httpserve.Path, auth, *maxRows, *timeout, *maxConcurrent)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := httpserve.Serve(ctx, ln, httpserve.Handler(server, httpOpts), httpOpts); err != nil {
			fmt.Fprintf(os.Stderr, "Server error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// Run on stdio
	log.Printf("arc-mcp server starting (max-rows=%d, timeout=%s)", *maxRows, *timeout)
	if err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		fmt.Fprintf(os.Stderr, "Server error: %v\n", err)
		os.Exit(1)
	}
}

// tokenScopeLog returns the startup log lines describing the permissions Arc
// reports for the configured token: one line listing them, and one warning
// naming every write-class permission (write, delete, admin), since arc-mcp's
// tools only read. With the admin group on there is no warning: its tools
// need admin, which Arc grants every permission with, and checkAdminToken
// has refused a token without it. Otherwise advisory: Arc enforces
// permissions, and a token's RBAC roles (which /api/v1/auth/verify does not
// report) can grant more, though never admin.
func tokenScopeLog(permissions []string, remote, adminGroup bool) []string {
	if len(permissions) == 0 {
		return []string{"Arc token has no direct permissions; its access comes from RBAC roles, which this check cannot see"}
	}
	lines := []string{"Arc token permissions: " + strings.Join(permissions, ", ")}
	if adminGroup {
		return lines
	}
	var overScoped []string
	for _, p := range permissions {
		switch p {
		case "write", "delete", "admin":
			overScoped = append(overScoped, p)
		}
	}
	if len(overScoped) > 0 {
		lines = append(lines, fmt.Sprintf("WARNING: Arc token carries %s; arc-mcp only reads, so give it a token with only the read permission", strings.Join(overScoped, ", ")))
		if remote {
			lines = append(lines, "WARNING: over HTTP, every client of this endpoint acts with this token's permissions")
		}
	}
	return lines
}

// validateArcURL rejects configurations that would send a Bearer token over
// cleartext HTTP to a non-loopback host (see loopback.Host for which hosts
// count as loopback). A query string or userinfo in the
// URL follows the same rule as a token: both are sent on every request and
// can carry credentials. Passing --insecure (or setting ARC_MCP_INSECURE)
// bypasses the check but logs a prominent warning. Errors name the URL
// without its query string and userinfo.
func validateArcURL(rawURL, token string, insecure bool) error {
	if rawURL == "" {
		return errors.New("arc URL is required")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("arc URL is not a valid URL: %w", arc.RedactError(err))
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return fmt.Errorf("arc URL must use http or https, got %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("arc URL is missing host")
	}
	inURL := u.RawQuery != "" || u.User != nil
	if u.Scheme == "https" || (token == "" && !inURL) || insecure {
		return nil
	}
	host := u.Hostname()
	if loopback.Host(host) {
		return nil
	}
	if l := strings.ToLower(strings.TrimSuffix(host, ".")); l == "localhost" || strings.HasSuffix(l, ".localhost") {
		return fmt.Errorf("refusing to send credentials over plaintext HTTP to %q: only exactly localhost or a loopback IP counts as loopback (a configured HTTP_PROXY applies to other names) — use http://localhost or http://127.0.0.1, or https://", host)
	}
	if token == "" {
		return fmt.Errorf("refusing to send the arc URL's query string or userinfo over plaintext HTTP to remote host %q — use https:// or pass --insecure", host)
	}
	return fmt.Errorf("refusing to send Bearer token over plaintext HTTP to remote host %q — use https:// or pass --insecure", host)
}

// extensionMarker is set to "1" by the Claude Desktop extension's manifest,
// next to ARC_URL and ARC_TOKEN, and only there; --extension requires it.
const extensionMarker = "ARC_MCP_EXTENSION"

// checkExtensionEnv reports whether the environment the Claude Desktop
// extension's manifest sets (mcpb/manifest.json) reached arc-mcp: the marker,
// a non-empty ARC_TOKEN, no unsubstituted ${user_config.…} placeholder, and
// ARC_TOKEN_FILE empty as the manifest pins it. It names variables, never
// their values.
func checkExtensionEnv(lookup func(string) (string, bool)) error {
	arcURL, urlSet := lookup("ARC_URL")
	token, tokenSet := lookup("ARC_TOKEN")
	if v, _ := lookup(extensionMarker); v != "1" {
		// Whether ARC_URL and ARC_TOKEN are there tells the two cases
		// apart: the whole environment lost (mcpb#297), or only the static
		// marker. Never their values.
		return fmt.Errorf("--extension is set but the extension's settings are not in the environment "+
			"(%s missing; ARC_URL set: %s, ARC_TOKEN set: %s): "+
			"Claude Desktop did not pass the extension's environment to arc-mcp (modelcontextprotocol/mcpb#297); "+
			"report it with your Claude Desktop version at https://github.com/basekick-labs/arc-mcp/issues. "+
			"If you ran the extension's command line by hand, drop --extension. "+
			"arc-mcp does not fall back to http://localhost:8000 or an inherited token",
			extensionMarker, yesNo(urlSet), yesNo(tokenSet))
	}
	partial := func(what, hint string) error {
		return fmt.Errorf("--extension is set but Claude Desktop passed only part of the extension's settings: %s; %s", what, hint)
	}
	const recheck = "check the Arc URL and token in the extension's settings, then quit and reopen Claude Desktop"
	// ARC_URL may be absent: a cleared field resolves to "" (mcpb 2.1.2's
	// resolver), and a host that leaves empty values out of the environment
	// then gives arc-mcp the ARC_URL of the environment Claude Desktop was
	// started from, if any, or http://localhost:8000. validateArcURL still
	// refuses plaintext to a remote host. A lost ARC_URL with the marker
	// present would leave ARC_TOKEN empty too (both are user_config).
	if !tokenSet || token == "" {
		return partial("ARC_TOKEN is empty", recheck)
	}
	if strings.Contains(arcURL, "${user_config.") {
		return partial("ARC_URL holds an unsubstituted ${user_config...} placeholder", recheck)
	}
	if strings.Contains(token, "${user_config.") {
		return partial("ARC_TOKEN holds an unsubstituted ${user_config...} placeholder",
			recheck+" (a token containing $& also produces this, modelcontextprotocol/mcpb#258)")
	}
	if v, _ := lookup("ARC_TOKEN_FILE"); v != "" {
		return partial("ARC_TOKEN_FILE is set, though the extension pins it empty",
			"it comes from the environment Claude Desktop was started from (a user environment variable or a login script): "+
				"remove it there, then quit and reopen Claude Desktop")
	}
	return nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// badEnv is the first boolean or duration environment variable whose value
// could not be read; main refuses to start on it rather than guess.
var badEnv error

// envBool reads a boolean environment variable with strconv.ParseBool: unset
// or empty is false, and a value that is not a boolean ("yes", a typo) is
// refused at startup. "0" and "false" mean false.
func envBool(key string) bool {
	v := os.Getenv(key)
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		if badEnv == nil {
			badEnv = fmt.Errorf("%s=%q is not a boolean (use true or false)", key, v)
		}
		return false
	}
	return b
}

// envDuration reads a duration environment variable ("30s", "2m"); unset is
// fallback, a value that does not parse is refused at startup.
func envDuration(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		if badEnv == nil {
			badEnv = fmt.Errorf("%s=%q is not a duration (for example 30s or 2m)", key, v)
		}
		return fallback
	}
	return d
}

// resolveHTTPToken returns the inbound token for the HTTP transport:
// ARC_MCP_HTTP_TOKEN_FILE, then ARC_MCP_HTTP_TOKEN, "" when neither is set.
// There is no flag, so it never shows in ps. A file that is set but empty is
// refused: it would otherwise run the endpoint without authentication.
func resolveHTTPToken() (string, error) {
	if path := os.Getenv("ARC_MCP_HTTP_TOKEN_FILE"); path != "" {
		data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 G703 -- path comes from ARC_MCP_HTTP_TOKEN_FILE, set by the operator who starts arc-mcp
		if err != nil {
			return "", fmt.Errorf("reading ARC_MCP_HTTP_TOKEN_FILE %q: %w", path, err)
		}
		t := strings.TrimSpace(string(data))
		if t == "" {
			return "", fmt.Errorf("ARC_MCP_HTTP_TOKEN_FILE %q is empty", path)
		}
		return t, checkHTTPToken("ARC_MCP_HTTP_TOKEN_FILE", t)
	}
	if v, set := os.LookupEnv("ARC_MCP_HTTP_TOKEN"); set && v != "" {
		t := strings.TrimSpace(v)
		if t == "" {
			return "", errors.New("ARC_MCP_HTTP_TOKEN is set but blank")
		}
		return t, checkHTTPToken("ARC_MCP_HTTP_TOKEN", t)
	}
	return "", nil
}

// checkHTTPToken refuses an inbound token clients could not send: a bearer
// token is visible ASCII with no spaces (httpserve.BearerToken).
func checkHTTPToken(name, t string) error {
	for i := 0; i < len(t); i++ {
		if c := t[i]; c <= ' ' || c >= 0x7f {
			return fmt.Errorf("%s holds a space, control or non-ASCII character; a bearer token is visible ASCII only (for example openssl rand -hex 32)", name)
		}
	}
	return nil
}

// envOrDefaultInt reads an integer environment variable; unset is fallback,
// a value that is not an integer ("abc", "4x") is refused at startup.
func envOrDefaultInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		if badEnv == nil {
			badEnv = fmt.Errorf("%s=%q is not an integer", key, v)
		}
		return fallback
	}
	return n
}

// resolveToken returns the Arc API token using the following precedence:
//
//  1. ARC_TOKEN_FILE env var — reads the file and trims trailing whitespace.
//     Preferred for production: the token never appears in ps aux or shell history.
//  2. ARC_TOKEN env var — convenient for containers and CI.
//  3. flagValue — the --arc-token CLI flag (least preferred; visible in ps aux).
func resolveToken(flagValue string) (string, error) {
	if path := os.Getenv("ARC_TOKEN_FILE"); path != "" {
		data, err := os.ReadFile(path) // #nosec G304 G703 -- path comes from ARC_TOKEN_FILE, set by the operator who starts arc-mcp
		if err != nil {
			return "", fmt.Errorf("reading ARC_TOKEN_FILE %q: %w", path, err)
		}
		// An empty file is a mistake (a token never written, a mount that
		// did not happen), not a request to run without a token.
		t := strings.TrimSpace(string(data))
		if t == "" {
			return "", fmt.Errorf("ARC_TOKEN_FILE %q is empty", path)
		}
		return t, nil
	}
	if v := os.Getenv("ARC_TOKEN"); v != "" {
		return v, nil
	}
	if flagValue != "" {
		log.Printf("WARNING: token supplied via --arc-token flag is visible in ps aux; prefer ARC_TOKEN env var or ARC_TOKEN_FILE")
	}
	return flagValue, nil
}

// serverInstructions is what every client receives on connect, for the tool
// groups served: the data text alone by default, byte for byte what it was
// before groups existed, and a paragraph on the operations tools, the
// Enterprise tool and the admin tool when they are on. Per-tool detail lives in the tool
// descriptions.
func serverInstructions(maxRows int, groups tools.Groups) string {
	var parts []string
	switch {
	case groups.Data:
		parts = append(parts, dataInstructions(maxRows))
	case groups.Enterprise || groups.Admin:
		parts = append(parts, serverOnlyLead)
	default:
		parts = append(parts, opsOnlyLead)
	}
	if groups.Ops {
		parts = append(parts, opsInstructions)
	}
	if groups.Enterprise {
		parts = append(parts, enterpriseInstructions)
	}
	if groups.Admin {
		parts = append(parts, adminInstructions)
	}
	return strings.Join(parts, "\n\n")
}

// opsOnlyLead replaces the data text when only the operations tools are on:
// there is no query to give habits for.
const opsOnlyLead = "Arc is a time-series lakehouse. This server has only its operations tools: they report on the Arc server itself, and cannot read the data stored in it."

// serverOnlyLead replaces the data text when the Enterprise or the admin
// tool is on without the data tools, with or without the operations tools.
const serverOnlyLead = "Arc is a time-series lakehouse. This server has only tools that report on the Arc server itself: they cannot read the data stored in it."

// enterpriseInstructions is the paragraph on arc_enterprise.
const enterpriseInstructions = "Enterprise tool: arc_enterprise reports Arc's licence, clustering, schedulers and cluster nodes; start with view capabilities. " +
	"A feature that is not enabled or not licensed is a state to report, not a failure. " +
	"Each answer comes from the Arc node at the configured URL, and answered_by names that node when Arc's answer does."

// adminInstructions is the paragraph on arc_storage.
const adminInstructions = "Admin tool: arc_storage reports compaction, tiered storage and the cluster's file manifest, with an admin token. " +
	"A feature that is off, not licensed or not served, or a token without admin (needs_admin), is a state to report, not a failure. " +
	"Each answer comes from the Arc node at the configured URL. Page cluster_files with next_cursor rather than asking for the first page again."

// opsInstructions is the paragraph on the operations tools.
const opsInstructions = "Operations tools: arc_health says whether Arc is alive and ready for traffic; " +
	"arc_metrics returns Arc's own metrics (endpoint activity, the query pool, memory, every counter) and the last minutes of its system, application and API history. " +
	"They describe only the Arc node at the configured URL: in a cluster each node answers for itself, and behind a load balancer each call may reach a different node. " +
	"A not-ready answer (HTTP 503) is a state to report, not a failure."

// dataInstructions is the text for the data tools: what Arc is, and the
// habits that make queries on it cheap and right. The pruning rule is Arc's
// own (internal/pruning/time_bounds.go in the arc repo); keep it in step.
func dataInstructions(maxRows int) string {
	return "Arc is a time-series lakehouse: every reading kept at full resolution, years of history as Parquet, " +
		"queried with one SQL (DuckDB dialect) through these read-only tools.\n\n" +
		"How to query it well:\n" +
		"1. Discover first: list_databases, list_measurements, then describe_measurement for column names, types and the time range.\n" +
		"2. Bound by time. Arc reads only the partitions in range when a single-table SELECT has a top-level condition on time " +
		"against now() plus or minus one interval (seconds to months) or a literal without a UTC offset: " +
		"WHERE time > now() - INTERVAL '1 hour', or time BETWEEN '2026-11-01' AND '2026-11-02'. " +
		"A JOIN, CTE, UNION or subquery anywhere in the query, an OR, or a function of time reads all history.\n" +
		"3. Aggregate before returning rows: time_bucket(INTERVAL '5 minutes', time) or date_trunc('hour', time) with GROUP BY. " +
		"Results are capped at " + strconv.Itoa(maxRows) + " rows, and the answer says when more exist.\n" +
		"4. Start with a recent window and widen it deliberately.\n" +
		"5. Arc blocks some words anywhere in a query, even as column names (load, copy, set, ...): double-quote such a name, as in \"load\".\n" +
		"6. When a query fails, the error says why (a misspelled column and its candidates, a bad cast): fix the SQL rather than retrying it as is."
}

// checkAdminConfig refuses, before anything reaches the network, the static
// configurations the admin group must not run in: arc-mcp's own token is
// then an admin token. With the data tools in the same server, every query
// would run with it (run two servers instead); over HTTP, every client of
// the endpoint would act with it, so an inbound token is required, and
// --insecure-listen refused. Passthrough and oauth (callerTokens) ask for no
// token of arc-mcp's own: in passthrough each caller's Arc token decides; in
// oauth the Arc token the operator's mapping gives each identity does, so
// which identities can use arc_storage, and query with an admin token if the
// data tools are on too, is the mapping's choice. Under --extension (static
// mode over stdio, whose manifest passes --tools data) the advice names no
// mode --extension refuses.
func checkAdminConfig(groups tools.Groups, callerTokens, extension bool, transport, httpToken string, insecureListen bool) error {
	if !groups.Admin || callerTokens {
		return nil
	}
	const lead = "--tools admin needs an admin Arc token: "
	switch {
	case groups.Data && extension:
		return errors.New(lead + "the data tools would query with it. The Claude Desktop extension serves the data tools (its manifest passes --tools data): run the admin group in a second arc-mcp, without --extension, with --tools=admin[,enterprise,ops] and the admin token")
	case groups.Data:
		return errors.New(lead + "the data tools would query with it. Run two servers, one with --tools=data[,ops,enterprise] and a read token, one with --tools=admin[,enterprise,ops] and the admin token (or use --auth-mode passthrough or oauth, where arc-mcp has no Arc token of its own)")
	case transport == "http" && insecureListen && httpToken != "":
		return errors.New(lead + "drop --insecure-listen")
	case transport == "http" && insecureListen:
		return errors.New(lead + "drop --insecure-listen, and set ARC_MCP_HTTP_TOKEN_FILE (or ARC_MCP_HTTP_TOKEN) so only your clients can use it")
	case transport == "http" && httpToken == "":
		return errors.New(lead + "over HTTP every client of the endpoint would act with it. Set ARC_MCP_HTTP_TOKEN_FILE (or ARC_MCP_HTTP_TOKEN), even on loopback")
	}
	return nil
}

// adminWithDataAdvice is the startup advice for data and admin together in
// passthrough or oauth.
func adminWithDataAdvice(plan authPlan) string {
	if plan.oauth {
		return "Map admin tokens only to the identities that need arc_storage, or serve the admin group from a second arc-mcp"
	}
	return "Give admin tokens only to the clients that need arc_storage, or serve the admin group from a second arc-mcp"
}

// checkAdminToken refuses the admin group when Arc verified the token and it
// lacks admin: arc_storage could only answer needs_admin. Arc reads admin
// from the token's own permissions, which verify reports in full (an RBAC
// role never grants it). A token that could not be verified (Arc down, its
// authentication off) is only warned about, by the caller.
func checkAdminToken(groups tools.Groups, permissions []string) error {
	if !groups.Admin || slices.Contains(permissions, "admin") {
		return nil
	}
	return errors.New("--tools admin: Arc reports that the Arc token lacks the admin permission, so arc_storage could only answer needs_admin. Use an admin token for this server, or drop admin from --tools")
}

// checkPassthrough refuses the configurations passthrough cannot honour,
// before anything reaches the network: it needs the HTTP transport (stdio
// carries no caller token); no Arc token of arc-mcp's own (the caller's is
// the only one), nor an inbound shared token (both would be the
// Authorization header); no --insecure-listen (every request is
// authenticated); and an Arc URL without a query string or userinfo, which
// Arc could take a token from in place of the caller's.
func checkPassthrough(transport, arcTokenFlag, arcURL string, insecureListen bool) error {
	switch {
	case transport != "http":
		return errors.New("--auth-mode passthrough needs --transport http: over stdio there is no caller token to pass through")
	case os.Getenv("ARC_TOKEN_FILE") != "" || os.Getenv("ARC_TOKEN") != "" || arcTokenFlag != "":
		return errors.New("--auth-mode passthrough uses each caller's token: unset ARC_TOKEN, ARC_TOKEN_FILE and --arc-token")
	case os.Getenv("ARC_MCP_HTTP_TOKEN_FILE") != "" || os.Getenv("ARC_MCP_HTTP_TOKEN") != "":
		return errors.New("--auth-mode passthrough authenticates callers with their Arc tokens: unset ARC_MCP_HTTP_TOKEN and ARC_MCP_HTTP_TOKEN_FILE")
	case insecureListen:
		return errors.New("--auth-mode passthrough authenticates every request: drop --insecure-listen")
	}
	if u, err := url.Parse(arcURL); err == nil && (u.RawQuery != "" || u.User != nil) {
		return errors.New("--auth-mode passthrough: the Arc URL must not carry a query string or userinfo (Arc could read a token from them instead of the caller's)")
	}
	return nil
}

// checkArcEnforcesAuth refuses passthrough against an Arc that does not
// check tokens, where the callers' tokens would decide nothing. When Arc
// is unreachable it cannot be checked: a warning, and each caller's
// verification answers 503 until Arc is back.
func checkArcEnforcesAuth(client *arc.Client, healthy bool, mode string) error {
	if !healthy {
		log.Print("Warning: Arc is unreachable, so whether it enforces authentication was not checked; callers get 503 until Arc answers")
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	switch err := client.ProbeAuthEnforced(ctx); {
	case errors.Is(err, arc.ErrAuthNotEnforced):
		return fmt.Errorf("--auth-mode %s: Arc does not check tokens (%v), so callers' tokens would decide nothing. Turn on Arc's authentication, or use the static mode", mode, err)
	case err != nil:
		return fmt.Errorf("--auth-mode %s: could not confirm that Arc checks tokens: %v", mode, err)
	}
	if mode == "oauth" {
		log.Print("oauth: Arc enforces authentication; each mapped Arc token is verified with Arc")
	} else {
		log.Print("Passthrough: Arc enforces authentication; each caller's token is verified with Arc")
	}
	return nil
}

// newArcClient is the Arc client for plan. In passthrough it sends each
// caller's token, verified by the returned verifier, and never one of its
// own; in oauth, the Arc token the caller's identity maps to. The verifier
// is told whether the admin and data groups are served (an admin token is
// warned about only when the data tools would query with it) before any
// Verify.
func newArcClient(plan authPlan, groups tools.Groups, arcURL, arcToken string, timeout time.Duration) (*arc.Client, *callerauth.Verifier) {
	client := arc.NewClient(arcURL, arcToken, timeout)
	if !plan.callerTokens {
		return client, nil
	}
	v := callerauth.New(client)
	v.AdminGroup, v.DataGroup = groups.Admin, groups.Data
	if plan.oauth {
		client.EnableMappedTokens(v.Forget)
	} else {
		client.EnablePassthrough(v.Forget)
	}
	return client, v
}

// setInboundAuth sets how the HTTP endpoint authenticates a request.
func setInboundAuth(o *httpserve.Options, plan authPlan, om *oauthMode, v *callerauth.Verifier, httpToken string) {
	switch {
	case plan.oauth:
		// The caller's header is an access token: it is verified by the
		// gate and never sent to Arc, so Verify stays nil.
		o.Gate = om.gate.Wrap
		o.WellKnown = om.gate.Metadata()
	case plan.verifyCallerHeader:
		o.Verify = v.Verify
	case httpToken != "":
		o.Verify = httpserve.StaticToken(httpToken)
	}
}

// newMCPServer is the MCP server with the tools registered and, in
// passthrough, the middleware that carries the caller's header to Arc.
func newMCPServer(plan authPlan, client *arc.Client, groups tools.Groups, maxRows, maxResponseSize int) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    "arc-mcp",
		Version: Version,
	}, &mcp.ServerOptions{
		Instructions: serverInstructions(maxRows, groups),
	})
	tools.RegisterAll(server, client, groups, maxRows, maxResponseSize)
	if plan.headerMiddleware {
		server.AddReceivingMiddleware(callerauth.Middleware)
	}
	return server
}

// authPlan is what an auth mode decides at each place main treats the
// modes differently; planFor is the one table of it.
type authPlan struct {
	oauth bool
	// ownArcToken: arc-mcp's own Arc token is resolved and sent.
	ownArcToken bool
	// sharedHTTPToken: the inbound shared token (ARC_MCP_HTTP_TOKEN*) is read.
	sharedHTTPToken bool
	// callerTokens: every request to Arc carries a per-caller token from
	// its context, verified with Arc by callerauth; the plaintext guard
	// treats it as a credential.
	callerTokens bool
	// verifyCallerHeader: the endpoint verifies the inbound bearer token
	// with Arc, and headerMiddleware carries it to Arc (passthrough only:
	// in oauth the inbound token is an access token Arc must never see).
	verifyCallerHeader, headerMiddleware bool
	// requireTLS: a non-loopback listener needs TLS (or --tls-upstream).
	requireTLS bool
}

func planFor(mode string) (authPlan, bool) {
	switch mode {
	case "static":
		return authPlan{ownArcToken: true, sharedHTTPToken: true}, true
	case "passthrough":
		return authPlan{callerTokens: true, verifyCallerHeader: true, headerMiddleware: true, requireTLS: true}, true
	case "oauth":
		return authPlan{oauth: true, callerTokens: true, requireTLS: true}, true
	}
	return authPlan{}, false
}

// checkOAuthMode is checkPassthrough for the oauth mode: the HTTP
// transport (stdio carries no access token); no Arc token of arc-mcp's
// own and no inbound shared token (the access token is the only
// credential a caller sends, and each identity's Arc token comes from the
// mapping); no --insecure-listen; an Arc URL without a query string or
// userinfo, which Arc could take a token from in place of the mapped one.
// (A leftover argument was refused before, by checkNoArgs.)
func checkOAuthMode(transport, arcTokenFlag, arcURL string, insecureListen bool) error {
	switch {
	case transport != "http":
		return errors.New("--auth-mode oauth needs --transport http: over stdio there is no access token")
	case os.Getenv("ARC_TOKEN_FILE") != "" || os.Getenv("ARC_TOKEN") != "" || arcTokenFlag != "":
		return errors.New("--auth-mode oauth uses the Arc token each identity maps to: unset ARC_TOKEN, ARC_TOKEN_FILE and --arc-token")
	case os.Getenv("ARC_MCP_HTTP_TOKEN_FILE") != "" || os.Getenv("ARC_MCP_HTTP_TOKEN") != "":
		return errors.New("--auth-mode oauth authenticates callers with OAuth access tokens: unset ARC_MCP_HTTP_TOKEN and ARC_MCP_HTTP_TOKEN_FILE")
	case insecureListen:
		return errors.New("--auth-mode oauth authenticates every request: drop --insecure-listen")
	}
	if u, err := url.Parse(arcURL); err == nil && (u.RawQuery != "" || u.User != nil) {
		return errors.New("--auth-mode oauth: the Arc URL must not carry a query string or userinfo (Arc could read a token from them instead of the mapped one)")
	}
	return nil
}

// checkNoArgs refuses what flag parsing left over. Go's flag package stops
// at the first argument that is not a flag ("false", "stdio", "", "-", or
// whatever follows "--"), and every flag after it is silently ignored:
// "--insecure false --tls-cert c --tls-key k" would set --insecure and
// drop the TLS flags. arc-mcp takes no positional argument, so any
// leftover is such a mistake. When the leftover is a boolean value, the
// likely cause is a boolean flag given its value with a space.
func checkNoArgs(args []string) error {
	if len(args) == 0 {
		return nil
	}
	if _, err := strconv.ParseBool(args[0]); err == nil {
		return fmt.Errorf("unexpected argument %q: arc-mcp takes flags only, and every flag after it would be ignored; a boolean flag takes its value as --flag=%s", args[0], args[0])
	}
	return fmt.Errorf("unexpected argument %q: arc-mcp takes flags only, and every flag after it would be ignored", args[0])
}
