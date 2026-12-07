# Signing in with OAuth (`--auth-mode oauth`)

In oauth mode, arc-mcp is an OAuth resource server, as the MCP authorization
specification describes. Users sign in at your authorization server (your
identity provider). Their MCP client then sends arc-mcp the access token it
received. arc-mcp verifies the token and queries Arc with the Arc token that
your mapping file assigns to that user.

- **JWT access tokens only.** arc-mcp verifies tokens itself, with the
  authorization server's published keys. Providers that issue opaque access
  tokens, which need token introspection, are not supported.
- **One Arc token per identity.** A mapping file lists each user's token
  subject (`sub`) with the Arc token arc-mcp uses for that user. Arc then
  applies that token's permissions, database scopes and row caps, and its
  audit log names that token.
- **The access token never reaches Arc**, and an Arc token never reaches the
  client.

The mode needs the HTTP transport (`--transport http`). Over stdio there is no
access token.

## How a request is answered

1. A client calls `/mcp` without a token. arc-mcp answers 401 with
   `WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", scope="arc-mcp"`
   (`scope` appears only when `--oauth-scopes` is set).
2. The client reads that protected-resource metadata (RFC 9728). It names
   this server (`resource`), your authorization server
   (`authorization_servers`) and the scopes (`scopes_supported`). The client
   then signs the user in with the authorization code flow and PKCE, and
   returns with a bearer token.
3. arc-mcp checks the token. The first refusal answers.

| Check | Refused with |
|---|---|
| An `Authorization` header with the `Bearer` scheme | 401, a challenge without an error |
| The token's form and header: an allowed algorithm (RS, PS and ES 256/384/512, EdDSA; never `none` or HMAC), and no key of its own in the header (`jwk`, `jku`, `x5u`, `x5c`) | 401 `invalid_token` |
| `iss` exactly `--oauth-issuer` (read before any key is fetched, so another issuer's token never triggers a fetch) | 401 `invalid_token` |
| The authorization server's keys can be fetched | 503 with `Retry-After` |
| A valid signature from the key the token names (`kid`) | 401 `invalid_token` |
| `aud` contains `--oauth-audience`. `exp` present and not past. `nbf` and `iat` not in the future. `sub` present. (The time checks allow 60 seconds of clock skew.) | 401 `invalid_token` |
| The token is an access token: header `typ` `at+jwt` (RFC 9068), unless `--oauth-untyped-tokens` is set | 401 `invalid_token` |
| Every scope in `--oauth-scopes` granted | 403 `insufficient_scope` |
| The `sub` is in the mapping file | 403 ("signed in, but this identity has no Arc access on this server") |
| Arc accepts the mapped Arc token. The answer is cached for up to 60 seconds. | 403. When Arc cannot answer: 503 with `Retry-After` |

The access log names each caller as
`caller=oauth:arc-token:<id>,name=<name>,sub=<subject>` and logs the refusal
reason as `auth=<reason>`, for example `auth=unmapped` or
`auth=invalid_token:wrong_audience`. Tokens are never logged.

## Settings

| Flag | Environment variable | Meaning | Default |
|---|---|---|---|
| `--auth-mode oauth` | `ARC_MCP_AUTH_MODE` | Turn the mode on | `static` |
| `--oauth-issuer` | `ARC_MCP_OAUTH_ISSUER` | The authorization server's issuer, exactly as its tokens' `iss` (a trailing slash counts) | required |
| `--oauth-resource` | `ARC_MCP_OAUTH_RESOURCE` | This server's public MCP URL, as clients are configured with it | required |
| `--oauth-audience` | `ARC_MCP_OAUTH_AUDIENCE` | The `aud` value tokens must carry | `--oauth-resource` |
| `--oauth-jwks-url` | `ARC_MCP_OAUTH_JWKS_URL` | The authorization server's key set URL | discovered from the issuer |
| `--oauth-scopes` | `ARC_MCP_OAUTH_SCOPES` | Scopes every token must carry, space- or comma-separated, in one value (not `offline_access`) | none |
| `--oauth-mapping-file` | `ARC_MCP_OAUTH_MAPPING_FILE` | The identity-to-Arc-token mapping | required |
| `--oauth-untyped-tokens` | `ARC_MCP_OAUTH_UNTYPED_TOKENS` | Also accept access tokens typed `JWT`, or untyped (see [below](#untyped-access-tokens)) | `false` |
| `--oauth-proxy-from-env` | `ARC_MCP_OAUTH_PROXY_FROM_ENV` | Fetch the issuer's metadata and keys through `HTTPS_PROXY` (https only) | `false` |

- **`--oauth-resource` must be canonical.**
  - The scheme is https. Plain http is accepted only for exactly
    `localhost` or a loopback IP, for local trials.
  - The scheme and host are lowercase, with no default port.
  - The path is not empty and has no trailing slash. There is no query and
    no fragment.
  - Clients compare it with the URL they were given, so give them exactly
    this URL.
- **The issuer and a set JWKS URL** must be https, or http to a loopback
  address (for local trials). In a deployment, arc-mcp must reach them over
  https from where it runs; the Helm chart accepts https only.
- **arc-mcp refuses to start in oauth mode** in these cases:
  - with stdio;
  - with an Arc token of its own (`ARC_TOKEN`, `ARC_TOKEN_FILE`,
    `--arc-token`);
  - with the shared HTTP token (`ARC_MCP_HTTP_TOKEN`,
    `ARC_MCP_HTTP_TOKEN_FILE`);
  - with `--insecure-listen`;
  - with an Arc URL that carries a query string or userinfo;
  - with an `ARC_MCP_OAUTH_*` variable it does not know (a misspelling);
  - with a command-line argument that is not a flag or a flag's value
    (other modes warn, except in the cases the README's CLI flags section
    lists): an unquoted `--oauth-scopes mcp:read mcp:write`
    would leave `mcp:write` over and require fewer scopes than meant. Quote
    a value that holds a space; a boolean takes its value with `=` or as the
    next argument (`--oauth-untyped-tokens false`);
  - with `--oauth-scopes` given more than once on the command line, since
    `--oauth-scopes mcp:read --oauth-scopes arc` would require only `arc`
    (give every scope in one value), or when `--oauth-scopes` or
    `ARC_MCP_OAUTH_SCOPES` names no scope (`--oauth-scopes=` would require
    none over a set `ARC_MCP_OAUTH_SCOPES`; for none, leave `--oauth-scopes`
    out and `ARC_MCP_OAUTH_SCOPES` unset or empty). Any other flag given
    twice keeps its last value, and one `--oauth-scopes` replaces
    `ARC_MCP_OAUTH_SCOPES`, as every flag replaces its variable;
  - when Arc's authentication is off. If Arc is unreachable at startup,
    arc-mcp only warns, and answers 503 until Arc is back.
- **TLS and the Arc URL.**
  - A non-loopback listener needs `--tls-cert`/`--tls-key`, or
    `--tls-upstream` when TLS terminates in front of arc-mcp.
  - The Arc URL must be `https://`, a loopback address, or allowed with
    `--insecure`.
- **In the other modes**, any oauth setting stops the start, so OAuth is never
  silently off. Three exceptions:
  - An empty variable, or a boolean set to `false`, is ignored.
  - Names shaped like Kubernetes service-link variables
    (`…_SERVICE_HOST`, `…_PORT`, `…_PORT_8080_TCP` and so on) are not
    settings, and are ignored in every mode.
  - Under `--extension` (the Claude Desktop extension, static mode over
    stdio only), an inherited oauth setting is named in a warning and
    ignored. A boolean setting that is not `true` or `false` still stops
    the start.
- **The effective settings are logged** at startup, on two lines: one
  starting `oauth: issuer …`, and one with the metadata URL.

## The mapping file

```json
{
  "issuer": "https://keycloak.example.com/realms/arc",
  "identities": [
    {"subject": "9f6c1c1e-0c4f-4c55-9a0e-3d2f5b8f7a10", "arc_token": "<alice's Arc token>", "name": "alice"},
    {"subject": "1b2d…", "arc_token": "<bob's Arc token>", "name": "bob"}
  ]
}
```

- **Format.**
  - `issuer` must equal `--oauth-issuer`.
  - `subject` is the `sub` claim of the user's access tokens. Use `sub`, not
    an email address: `sub` is the identifier the authorization server
    promises not to reassign.
  - `name` is a label for the access log.
  - `arc_token` should be a read-only Arc token. arc-mcp's read-only checks
    apply whatever the token allows, and a token with write, delete or admin
    permissions is logged with a warning. The exception is the opt-in
    `admin` tool group (`--tools` with `admin`): its tool, `arc_storage`,
    needs an admin token, so map one to the identities that use it, and only
    to them. An admin token is then not warned about, unless the data tools
    are served too, since they also query with it.
  - The parser is strict. Unknown or repeated members, duplicate subjects and
    trailing content are refused, and the file may be at most 1 MiB.
    `"identities": []` is valid and maps nobody.
- **Permissions (Linux, macOS).** arc-mcp refuses the file when:
  - others have any access to it, or the group can write it (use `0600`, or
    `0440` with a group);
  - it belongs to a user other than arc-mcp's own or root;
  - its directory, or the directory of the file its symlinks resolve to, is
    group- or other-writable without the sticky bit.

  Anyone in the file's group can read it, so give the group to arc-mcp alone.
  On Windows these checks do not apply: restrict the file's ACL yourself.
- **Reload.** arc-mcp re-reads the file when its content changes (checked
  every 30 seconds) and on `SIGHUP`.
  - A deleted file maps nobody from the next check on. (On Kubernetes,
    deleting the Secret does not delete the file: see [Kubernetes](#kubernetes-helm-chart).)
  - A broken file keeps the last good mapping for at most one hour, with an
    error logged at every check. After that hour, nobody is mapped until the
    file is fixed.
  - Errors name a fixed cause (and a position, where there is one), never
    the file's content.
- **Revocation.**

| To revoke | Do this | Takes effect |
|---|---|---|
| One user's access | Remove their entry | At the next check (30 s), or at once with `SIGHUP` |
| An Arc token | Revoke it in Arc | Its queries fail at once. arc-mcp answers 403 within 60 s. |
| A user, at the authorization server | Disable them there | When their access tokens expire, so keep token lifetimes short (minutes) |

## Deploying

- **Behind a proxy at another path.** arc-mcp serves `/mcp` and the metadata.
  When `--oauth-resource` has another path, the proxy must route the paths as
  below, and arc-mcp warns at startup. The metadata is also served at the bare
  `/.well-known/oauth-protected-resource`.

  | Public path | Routes to |
  |---|---|
  | The resource's path (for example `/arc/mcp`) | `/mcp` |
  | `/.well-known/oauth-protected-resource` + the resource's path (`/.well-known/oauth-protected-resource/arc/mcp`) | arc-mcp, unchanged |
- **A proxy on the same host** that forwards to a loopback listener with the
  public `Host` header needs `--allow-any-host` (arc-mcp warns).
- **The authorization server's keys.**
  - arc-mcp fetches the issuer's metadata and keys as it starts, without
    delaying `/healthz`. Requests with a token get 503 until the keys load.
  - Discovery tries, in order, the RFC 8414 path-insertion URL, the OpenID
    Connect path-insertion URL, and `<issuer>/.well-known/openid-configuration`.
    The first document whose `issuer` matches exactly wins.
  - Keys are refreshed as they rotate. When the server is unreachable, the
    last key set keeps serving for up to 24 hours.
  - `--oauth-jwks-url` skips discovery and pins the key set.
- **Egress proxy.** These fetches ignore `HTTPS_PROXY` unless
  `--oauth-proxy-from-env` is set. Even then, only https fetches use the
  proxy. A proxy that intercepts TLS with a CA this host trusts could change
  the keys.
- **arc-mcp's requests to Arc honour `HTTPS_PROXY` and `HTTP_PROXY`,**
  whatever `--oauth-proxy-from-env` says, and they carry the mapped Arc
  tokens. When a proxy is set in the environment, list Arc's host in
  `NO_PROXY` unless the proxy is meant to carry that traffic.
- **A private CA.** arc-mcp trusts the system's CA bundle (`SSL_CERT_FILE`
  points it at another). The Helm chart cannot mount an extra CA bundle yet.
- **Browser-based clients are not supported.**
  - The metadata answers cross-origin requests.
  - `/mcp` has no CORS. A browser's preflight gets 401, and a cross-origin
    request gets 403, even with a valid token: the MCP SDK's cross-site
    request protection. Setting `MCPGODEBUG` can turn that protection off,
    and arc-mcp warns when it is set.

### Kubernetes (Helm chart)

```bash
kubectl create secret generic arc-mcp-oauth --from-file=mapping.json=./mapping.json
helm install arc-mcp oci://ghcr.io/basekick-labs/charts/arc-mcp \
  --set auth.mode=oauth \
  --set oauth.issuer=https://keycloak.example.com/realms/arc \
  --set oauth.resource=https://mcp.example.com/mcp \
  --set oauth.scopes=arc-mcp \
  --set oauth.mappingSecretRef.name=arc-mcp-oauth \
  --set http.tlsUpstream=true \
  --set arc.url=https://arc.example.com
```

- **How the chart mounts the mapping.** It mounts the Secret as a directory
  (`/etc/arc-mcp/oauth`) with mode `0440`. The files are root's, and
  arc-mcp reads them through the pod's `fsGroup`, so keep
  `podSecurityContext.fsGroup` set. Any group works, as long as nothing
  else runs in it. Without an fsGroup arc-mcp cannot read the file, and
  refuses to start ("opening the mapping file: open
  /etc/arc-mcp/oauth/mapping.json: permission denied").
- **Revoking on Kubernetes.** Edit the entry out of the Secret. Deleting the
  Secret does not revoke anything: the running pod keeps the last files it
  received (in our test, still there three minutes after the delete), and
  arc-mcp keeps using them. A pod that starts while the Secret, or its key,
  is missing does not start at all: Kubernetes cannot mount the volume.
- **Updating the mapping.** Edit the Secret. The change reaches the pod
  when the kubelet next syncs it, and arc-mcp's next 30-second check picks
  it up. No restart is needed. In our test, the kubelet replaced the file 33
  seconds after `kubectl apply`, and arc-mcp loaded it 16 seconds later.
- **Service links are off** (`enableServiceLinks: false`). Kubernetes would
  otherwise put variables for every Service in the namespace into the pod.
  arc-mcp ignores names shaped like those, so a manifest of your own needs
  nothing.
- **Not tested:** pods with user namespaces (`hostUsers: false`). The
  mapping file's owner can then appear as an unmapped user, which arc-mcp
  refuses.
- **The chart refuses to render** when a required value is missing, or when
  a value conflicts with oauth mode:
  - an Arc token, the shared HTTP token, or `http.insecureListen`;
  - no TLS;
  - an issuer, resource or key set URL that is not https;
  - a plain-http `arc.url` without `arc.insecure`, or one with a query
    string or userinfo;
  - an `oauth.*` value set while `auth.mode` is not oauth (the mapping key
    counts when it is not `mapping.json`, a boolean when it is `true`);
  - `oauth.untypedTokens` or `oauth.proxyFromEnv` set to anything but
    `true` or `false`, in any mode;
  - `oauth.scopes` given as a list, or a mapping key that is not a plain
    Secret key.
- **What is left to arc-mcp at pod start:** the resource's exact form, the
  scope syntax, whether Arc enforces authentication, and anything set
  through `extraEnv` or `extraArgs`.

## Keycloak

These steps were run as written against Keycloak 26.8.2. They create:

- a realm;
- a client scope `arc-mcp` whose audience mapper puts arc-mcp's resource URL
  in `aud`;
- a public client that signs users in with PKCE and types its access tokens
  `at+jwt`;
- a user.

Set these first:

```bash
KC_URL=https://keycloak.example.com          # Keycloak's public URL
MCP_RESOURCE=https://mcp.example.com/mcp     # arc-mcp's --oauth-resource
REDIRECT_URI='http://127.0.0.1/*'            # your MCP client's callback URL(s)
```

Then, with `kcadm.sh` from Keycloak's `bin/` directory:

```bash
kcadm.sh config credentials --server "$KC_URL" --realm master --user admin
kcadm.sh create realms -s realm=arc -s enabled=true -s accessTokenLifespan=300
SCOPE_ID=$(kcadm.sh create client-scopes -r arc -i -s name=arc-mcp -s protocol=openid-connect \
  -s 'attributes."include.in.token.scope"=true' -s 'attributes."display.on.consent.screen"=false')
kcadm.sh create "client-scopes/$SCOPE_ID/protocol-mappers/models" -r arc \
  -s name=arc-mcp-audience -s protocol=openid-connect -s protocolMapper=oidc-audience-mapper \
  -s "config.\"included.custom.audience\"=$MCP_RESOURCE" \
  -s 'config."access.token.claim"=true' -s 'config."id.token.claim"=false'
CLIENT_ID=$(kcadm.sh create clients -r arc -i -s clientId=arc-mcp-client -s publicClient=true \
  -s standardFlowEnabled=true -s directAccessGrantsEnabled=false \
  -s "redirectUris=[\"$REDIRECT_URI\"]" \
  -s 'attributes."pkce.code.challenge.method"=S256' \
  -s 'attributes."access.token.header.type.rfc9068"=true')
kcadm.sh update "clients/$CLIENT_ID/optional-client-scopes/$SCOPE_ID" -r arc
```

A user, and the subject that goes in the mapping file (Keycloak's `sub` is
the user's id):

```bash
kcadm.sh create users -r arc -s username=alice -s enabled=true \
  -s email=alice@example.com -s emailVerified=true -s firstName=Alice -s lastName=Example
kcadm.sh set-password -r arc --username alice
kcadm.sh get users -r arc -q username=alice -q exact=true --fields id,username
```

arc-mcp's settings for this realm:

```bash
ARC_MCP_AUTH_MODE=oauth
ARC_MCP_OAUTH_ISSUER=https://keycloak.example.com/realms/arc
ARC_MCP_OAUTH_RESOURCE=https://mcp.example.com/mcp
ARC_MCP_OAUTH_SCOPES=arc-mcp
ARC_MCP_OAUTH_MAPPING_FILE=/etc/arc-mcp/oauth/mapping.json
```

What matters, and why:

- **`--oauth-scopes` must name the audience scope (`arc-mcp`).**
  - Keycloak adds arc-mcp to `aud` only when the client requests that
    scope.
  - MCP clients request the scopes in arc-mcp's 401 challenge, or else those
    in its metadata.
  - Without the setting, the client never asks for the scope. Its tokens
    then lack the audience, and every request gets
    `invalid_token:wrong_audience`. In our test, the client also sent the
    RFC 8707 `resource` parameter, and Keycloak still did not add the
    audience from it.
- **`access.token.header.type.rfc9068`** makes Keycloak type its access
  tokens `at+jwt`. Without it, access tokens and ID tokens both carry the
  header `typ: JWT`, and arc-mcp refuses them unless `--oauth-untyped-tokens`
  is set. Set the attribute on every client that signs users in for arc-mcp.
- **Keycloak's access tokens also carry `aud: account`.** That is harmless:
  arc-mcp only checks that its own audience is present.
- **Discovery.** Keycloak 26.8.2 serves the RFC 8414 path-insertion metadata
  (`/.well-known/oauth-authorization-server/realms/arc`), which MCP clients
  and arc-mcp try first.
- **Token lifetime.** `accessTokenLifespan=300` (five minutes) bounds how long
  a user disabled in Keycloak keeps access.

## Microsoft Entra ID: not supported yet

We have not run arc-mcp against Entra ID and do not document it as
supported. Below is what Microsoft's
[access token claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference)
and [access tokens](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens)
pages say, plus one open question:

- **Scope names (open question).** Clients request an Entra API's scope by
  its full name (`api://<application id>/<scope>`). If the token's `scp`
  claim then carries only the short name, no `--oauth-scopes` value can
  match both, because arc-mcp advertises and requires the same string.
  Microsoft's pages do not show the format. Without `--oauth-scopes`, a
  client is not told which scope to request.
- **Untyped tokens.** Entra's access tokens have the header `typ: JWT`, so
  `--oauth-untyped-tokens` would be needed.
- **The subject is per application.** Entra's `sub` is "a pairwise
  identifier that's unique to a particular application ID". A mapping would
  have to use the `sub` from the tokens issued for arc-mcp, not one seen in
  another application.
- **Tokens for Microsoft's own APIs, such as Microsoft Graph, cannot be
  validated by your API:** Microsoft says so, "due to their proprietary
  format".

## Security notes

### Untyped access tokens

`--oauth-untyped-tokens` accepts a token typed `JWT`, or with no `typ`, as an
access token only when there is positive evidence that it is one: it must
carry a `scope` or `scp` claim. It is refused when it shows any mark of an ID
token:

- a `nonce`, `at_hash` or `c_hash` claim;
- a payload `typ` other than `Bearer`;
- an `aud` that includes the token's `azp` (the client it was issued to).

So when `--oauth-audience` equals the client's own ID (one application
registered as both client and API), every token is refused as
`not_an_access_token`. The rule fails closed. Register arc-mcp as its own
audience instead.

The rule assumes your authorization server puts no scope claim in ID tokens.
Prefer a server that types its access tokens `at+jwt`.

### Other notes

- **The issuer's key set is trusted wherever its metadata points.** A
  discovered `jwks_uri` on another https host is accepted. To pin the key
  set, set `--oauth-jwks-url`.
- **The mapping file holds Arc tokens.** Anyone in its group can read it,
  because group read is allowed for the Kubernetes `fsGroup` case.
- **`--insecure` still applies in oauth mode.** It lets arc-mcp send the
  mapped Arc tokens to a plain-http Arc on another host. Use it only inside a
  network you trust, such as a cluster's internal Service.
- **A token is valid until it expires,** even after the user is disabled at
  the authorization server: arc-mcp does no introspection. Keep access-token
  lifetimes short.
