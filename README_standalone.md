# agentgateway Auth Patterns: Standalone

The [main guide](README.md) shows each auth pattern as Kubernetes resources (`AgentgatewayPolicy`, `EnterpriseAgentgatewayPolicy`, `AuthConfig`, Helm values). This guide does the same for **standalone agentgateway**: one binary reading one YAML config file, with no cluster, no controller, and no CRDs.

Read the main guide for the *why* of each pattern, the sequence diagrams, and the token anatomy. This guide covers what changes when you run it standalone: the config shape, what works on the OSS binary versus Solo Enterprise, and the traps a straight port runs into.

> **Verified on 2026-12-16** with the standalone binaries for **Solo Enterprise for agentgateway v2026.12.1** (`agentgateway` proxy plus `agentgateway-sts`) and **OSS agentgateway 1.7.0**, macOS arm64, Keycloak 26.5.2 as the IdP. Every config below was run end to end with the harness in [`verification/standalone/`](verification/standalone/): 15 test files, 26 runs across the two builds, all passing.
>
> **Changed since the v2026.10.2 run:** gateway-driven [OBO Delegation](#obo-delegation-enterprise) now works, the brokered issuer's upstream leg can use [DCR](#brokered-oauth-issuer--downstream-only-and-chained-enterprise) instead of a static client, and the Enterprise binary ships a [built-in UI](#the-built-in-ui-enterprise). Everything else behaves as before, including the `optional` default mode. Entra, Auth0, and Okta variants were checked with `--validate-only` because no tenant was available.

---

## Table of Contents

- [What changes standalone](#what-changes-standalone)
- [Availability at a glance](#availability-at-a-glance)
- [Running the Enterprise STS standalone](#running-the-enterprise-sts-standalone)
- [The built-in UI](#the-built-in-ui-enterprise)
- [Inbound Authentication](#inbound-authentication)
  - [API Key Auth](#api-key-auth-oss) · [Basic Auth](#basic-auth-oss) · [BYO External Auth](#byo-external-auth-oss) · [JWT](#standard-oidc--jwt-authentication-oss) · [mTLS + BackendTLS](#mtls--backendtls-oss) · [MCP OAuth + DCR](#mcp-oauth-with-dynamic-client-registration-oss) · [Brokered OAuth Issuer](#brokered-oauth-issuer--downstream-only-and-chained-enterprise)
- [Token Exchange](#token-exchange)
  - [Gateway-Mediated OIDC + Token Exchange](#gateway-mediated-oidc--token-exchange-enterprise) · [OBO Impersonation](#obo-impersonation-oss-client-enterprise-sts) · [OBO Delegation](#obo-delegation-enterprise) · [External STS (Keycloak, Entra OBO)](#token-exchange-against-an-external-sts-oss)
- [Upstream / Backend Auth](#upstream--backend-auth)
  - [Passthrough](#passthrough-token-oss) · [Static Secret Injection](#static-secret-injection-oss) · [Claim-Based Token Mapping](#claim-based-token-mapping-oss)
- [Not available standalone](#not-available-standalone)
- [Porting checklist: Kubernetes YAML to standalone](#porting-checklist-kubernetes-yaml-to-standalone)
- [Running the verification harness](#running-the-verification-harness)

---

## What changes standalone

| | Kubernetes | Standalone |
|---|---|---|
| Configuration | CRDs reconciled by the controller | One YAML file: `binds` → `listeners` → `routes` → `policies` / `backends` (`agentgateway -f config.yaml`). Policies sit on the route or on a backend. Newer builds also accept the shorthand top-level sections `gateways`, `llm`, `mcp`, and `ui`, which take the same policy blocks (`llm.policies.apiKey`, `mcp.policies.mcpAuthentication`) and can sit beside `binds` in one file. |
| Secrets | `secretRef` to a Kubernetes Secret | Inline values, or `{file: /path}` (watched; rotating the file reloads it). |
| Enterprise STS and OAuth issuer | Run inside the controller, configured by Helm `tokenExchange.*` and `KGW_OAUTH_ISSUER_CONFIG` | A second process, `agentgateway-sts sts`, that reads the **`entSts`** section of the *same* config file. `KGW_OAUTH_ISSUER_CONFIG` is rejected; its payload goes under `entSts.oauthIssuer` (camelCase or snake_case keys both parse). |
| Gateway-run OIDC login | Enterprise ext-auth service + `AuthConfig` + Redis session | The built-in **`oidc`** route policy, in the **OSS** binary. No ext-auth, no Redis; the session is an encrypted cookie keyed by `OIDC_COOKIE_SECRET`. |
| Typed Enterprise policy fields (`entTokenExchange`, `entElicitation`, `entExtAuth`) | Available | Not available. The STS is reached through the generic `backendAuth.oauthTokenExchange`, which you write out yourself. |
| Default `mode` for `jwtAuth`, `apiKey`, `basicAuth` | `Strict` | **`optional`**: requests with no credential are let through. Always set `mode: strict`. `mcpAuthentication` is strict by default. |
| Env expansion | n/a | The whole config file is expanded as text, so `$NAME` and `${NAME}` are substituted. A literal `$` (htpasswd hashes, some secrets) must be written `$$` or moved to a file. |
| Enterprise license | In the Helm install | `ENTERPRISE_AGENTGATEWAY_LICENSE_KEY` in the proxy's environment. The Enterprise proxy refuses to start without it. The OSS binary needs none. |

Field names differ from the CRDs, and the standalone schema rejects the Kubernetes spellings rather than ignoring them. See the [porting checklist](#porting-checklist-kubernetes-yaml-to-standalone).

---

## Availability at a glance

"OSS" means the open-source standalone binary. "Enterprise" means the Solo Enterprise standalone binaries (proxy and `agentgateway-sts`). Everything the OSS binary does, the Enterprise binary does too.

| Pattern | Kubernetes tier ([main guide](README.md)) | Standalone OSS | Standalone Enterprise |
|---|---|---|---|
| API Key Auth | OSS | ✅ | ✅ |
| Basic Auth | OSS | ✅ | ✅ |
| BYO External Auth (HTTP and gRPC) | OSS | ✅ | ✅ |
| Standard OIDC / JWT | OSS | ✅ | ✅ |
| mTLS (inbound) + BackendTLS | OSS | ✅ (strict only, no fallback mode) | ✅ |
| MCP OAuth + DCR | OSS | ✅ | ✅ |
| Brokered OAuth Issuer — A (downstream-only) | Enterprise | — | ✅ |
| Brokered OAuth Issuer — B (chained) | Enterprise | — | ✅ (upstream client static or registered by DCR) |
| Gateway-Mediated OIDC + Token Exchange | Enterprise | ⚠️ login works, exchange needs an STS that accepts ID tokens | ✅ (`oidc` policy + bundled STS) |
| OBO Impersonation | Enterprise | ✅ against an external RFC 8693 STS | ✅ against the bundled STS |
| OBO Delegation | Enterprise | — | ✅ agent-driven and gateway-driven |
| Double OAuth Flow (OIDC + elicitation) | Enterprise | — | ❌ (needs interactive elicitation) |
| Passthrough Token | OSS | ✅ | ✅ |
| Static Secret Injection | OSS | ✅ | ✅ |
| Claim-Based Token Mapping | OSS | ✅ | ✅ |
| Elicitation (interactive, Solo UI) | Enterprise | — | ❌ not yet supported standalone; use Brokered B |
| Mesh Identity Authorization (waypoint) | Enterprise | n/a | n/a (needs an Istio ambient mesh) |
| LLM Egress with Waypoint-Injected Credentials | Enterprise | n/a | n/a; standalone equivalent is [Static Secret Injection](#static-secret-injection-oss) on an `ai` backend |

Two patterns change tier standalone. **Gateway-Mediated OIDC** no longer needs the Enterprise ext-auth service because the OSS `oidc` policy runs the login. And **OBO Impersonation** works on the OSS binary when you already run an RFC 8693 STS (Keycloak, Okta, and others).

---

## Running the Enterprise STS standalone

Every Enterprise-tier pattern below uses the STS, so this section covers the shared setup first. The proxy and the STS are two processes reading **one file**. The proxy ignores `entSts`, and the STS reads only `entSts`:

```bash
ENTERPRISE_AGENTGATEWAY_LICENSE_KEY=... agentgateway -f config.yaml
agentgateway-sts sts --config-file config.yaml --address 127.0.0.1:7777
```

The release also ships an `agentgateway-enterprise-bundle` archive and container image whose `bundle.sh` launcher starts both, binding the STS to `127.0.0.1:7777` (`AGW_BUNDLE_STS_ADDRESS`). Keep the STS on loopback: its token endpoints do not authenticate the calling client, so anything that can reach it can exchange a valid subject token.

```yaml
entSts:
  enabled: true
  issuer: http://127.0.0.1:7777          # iss of minted tokens; jwks at <issuer>/.well-known/jwks.json
  privateKeyPath: /etc/agentgateway/sts-signing.pem   # RSA key; there is no Kubernetes Secret to fall back on
  tokenExpiration: 10m                   # capped at the subject (and actor) token's own expiry
  allowedSubjectClaims: [email]          # extra subject claims to carry; sub, scope, may_act always kept
  subjectValidators:                     # tried in order; all three lists must be non-empty
  - validatorType: remote
    remoteConfig: {url: https://idp.example.com/realms/corp/protocol/openid-connect/certs}
  actorValidators:                       # agent identity tokens (no Kubernetes SA tokens off-cluster)
  - validatorType: static
    staticConfig: {"keys": [ ... ]}      # or remote
  apiValidators:                         # authenticates the /elicitations API
  - validatorType: remote
    remoteConfig: {url: https://idp.example.com/realms/corp/protocol/openid-connect/certs}
  database:
    type: sqlite                         # or postgres; the default path /var/db is not writable on a laptop
    sqlite: {path: /var/lib/agentgateway-sts/elicitation.db}
  storage:
    envelope: {provider: file}           # generates keyring.json beside the database; BACK IT UP
```

Things that bite:

- **The OSS binary rejects a document containing `entSts`** (`unknown field entSts`), so a config shared between OSS and Enterprise cannot carry it.
- **The `entSts` section is decoded strictly.** A misspelled key fails STS startup, while unknown keys elsewhere in the file are ignored by the STS.
- **Losing `keyring.json` after a token has been banked stops the STS from starting.** Back it up with the database.
- The STS serves `POST /oauth2/token` and `POST /token` (aliases), `/elicitations/oauth2/token` for brokered resources, and `/.well-known/{openid-configuration,oauth-authorization-server,jwks.json}`. Use the OIDC discovery document to find `jwks_uri`; the RFC 8414 document does not include it.

---

## The built-in UI `[Enterprise]`

The Enterprise standalone binary serves a management UI from the proxy itself. Add a `ui` section and a named gateway, and it comes up at `http://localhost:<port>/ui`:

```yaml
config:
  database: {url: /var/lib/agentgateway/agentgateway.db}   # SQLite; backs Logs, Analytics, Budgets
gateways:
  default: {port: 4000, bindAddress: 127.0.0.1}
ui: {}                                                     # or ui: {gateways: default}
```

The UI reads and writes the same config file, so edits made there land in your YAML and hot-reload. It has no login of its own by default; keep it on loopback or put UI auth in front of it (Settings). Set `SESSION_KEY` in the environment, otherwise the gateway generates a session key and writes it into the config file.

What it shows for the patterns in this guide:

**LLM > Policies.** The top-level `llm.policies` block as cards: API keys, Basic auth, JWT auth, OIDC, Authorization, External authz.

![LLM policies page](images/standalone-ui/llm-policies.png)

**LLM > Virtual API Keys.** The `apiKey.keys[]` list from [API Key Auth](#api-key-auth-oss), with each key's metadata (what CEL sees as `apiKey.<field>`).

![Virtual API keys page](images/standalone-ui/api-keys.png)

**MCP > Policies > MCP authentication.** The `mcpAuthentication` policy from [MCP OAuth](#mcp-oauth-with-dynamic-client-registration-oss): validation mode, JWKS source, issuer, audiences, and resource metadata.

![MCP authentication policy editor](images/standalone-ui/mcp-authentication.png)

**Traffic > Routes.** Routes written under `binds` appear here too. The route editor summarizes the attached policies (here `jwtAuth` strict + `authorization` + `backendAuth.passthrough`) and opens each one for editing.

![Route editor with route policies](images/standalone-ui/route-policies.png)

> **Verified (Enterprise v2026.12.1):** one config with `gateways` + `ui` + `llm` + `mcp` and a classic `binds` route passes `--validate-only` and serves the UI. The screenshots are from that config ([`verification/standalone/ui-demo.yaml`](verification/standalone/ui-demo.yaml)). The STS has no pages in the standalone UI: `entSts`, the brokered issuer, and token exchange are still file-only.

---

# Inbound Authentication

All snippets are routes inside:

```yaml
binds:
- port: 3000
  listeners:
  - routes:
    - ...
```

---

## API Key Auth `[OSS]`

Keys are listed inline (or as `keyHash: "sha256:<hex>"`), each with optional metadata exposed to CEL as `apiKey.<field>`. There is no `secretRef` or label selector; keep the config file itself protected, or store hashes.

```yaml
- matches: [{path: {pathPrefix: /}}]
  policies:
    apiKey:
      mode: strict                   # default is optional: no key = allowed
      location: {header: {name: x-api-key}}   # default: Authorization: Bearer <key>
      keys:
      - key: k-7f0a3c91
        metadata: {user: alice@example.com, team: platform, tier: paid}
      - keyHash: "sha256:5f2c...e1"  # store the hash instead of the key
    authorization:
      rules:
      - allow: 'apiKey.tier == "paid"'
    transformations:
      request:
        set:
          x-user-id: apiKey.user     # the key itself is stripped; pass identity explicitly
  backends: [{host: api.internal:8080}]
```

> **Verified (OSS 1.7.0 and Enterprise 2026.12.1):** valid keys pass, missing or bad keys get `401`, `keyHash` works, `location.header` moves the key to `x-api-key` (and `Authorization: Bearer` is then ignored), CEL on `apiKey.tier` returns `403` for other tiers, and the key never reaches the backend. `mode: optional` admits key-less requests and still rejects bad keys.

---

## Basic Auth `[OSS]`

```yaml
policies:
  basicAuth:
    mode: strict
    realm: agentgateway
    htpasswd:
      file: /etc/agentgateway/htpasswd      # htpasswd -nbB alice 'pw' >> htpasswd
```

Inline also works, but the config file is env-expanded, so every `$` in a hash must be doubled:

```yaml
    htpasswd: |
      alice:$$apr1$$Fq1...$$yQ0...
```

> **Verified:** APR1 and bcrypt hashes both work from a file and inline (with `$$`). Unescaped inline hashes fail at load with `environment variable not found`. A failed login returns `401` with `WWW-Authenticate: Basic realm="agentgateway"`, and the credentials are not forwarded to the backend.

---

## BYO External Auth `[OSS]`

```yaml
policies:
  extAuthz:                             # HTTP ext_authz
    host: authz.internal:8000
    protocol:
      http:
        path: '"/check"'                # CEL expression: quote the literal
        includeResponseHeaders: [Authorization, x-ext-user]   # copied onto the backend request
    includeRequestHeaders: [Authorization, x-ext-token]       # HTTP default is Authorization only
    failureMode: {denyWithStatus: 503}
```

```yaml
policies:
  extAuthz:                             # gRPC (Envoy ext_authz v3)
    host: authz.internal:9000
    protocol:
      grpc:
        context: {environment: prod}    # sent as context_extensions (K8s: contextExtensions)
```

> **Verified:** HTTP mode allows or denies per the service and copies the listed response headers (`Authorization: Bearer <minted>`, `x-ext-user`) onto the backend request. gRPC mode sends all request headers by default and returns `200`/`403` per the service.

---

## Standard OIDC / JWT Authentication `[OSS]`

```yaml
policies:
  jwtAuth:
    mode: strict                        # default is optional: no token = allowed
    providers:
    - issuer: https://idp.example.com/realms/corp
      audiences: [my-ai-application]
      jwks: {url: https://idp.example.com/realms/corp/protocol/openid-connect/certs}
    - issuer: test-issuer
      audiences: [test]
      jwks: {file: /etc/agentgateway/test-jwks.json}   # or an inline JSON string
    # preserveToken: true               # forward the validated JWT (it is removed by default)
  authorization:
    rules:
    - allow: 'jwt.sub == "agent-service" || jwt.tier == "paid"'
```

A single provider can be written flat (`jwtAuth: {issuer, audiences, jwks}`).

> **Verified:** remote, file, and inline JWKS; multiple providers; audience and expiry enforcement; CEL on claims (`403`); the JWT is stripped before the backend unless `preserveToken: true`.

---

## mTLS + BackendTLS `[OSS]`

Inbound mTLS is a listener setting. Setting `root` turns client-certificate validation on, and leaving it out gives one-way TLS. There is no equivalent of the Kubernetes `AllowInsecureFallback` mode.

```yaml
binds:
- port: 8443
  listeners:
  - protocol: HTTPS
    tls:
      cert: /etc/agentgateway/tls/server.crt
      key: /etc/agentgateway/tls/server.key
      root: /etc/agentgateway/tls/client-ca.crt     # require a client cert signed by this CA
    routes:
    - matches: [{path: {pathPrefix: /}}]
      policies:
        authorization:
          rules:
          - allow: 'source.spiffeId == "spiffe://example/client"'   # also source.subjectCn, source.subjectAltNames
        transformations:
          request:
            set: {x-client-cn: source.subjectCn}                    # identity is not forwarded unless you do this
      backends: [{host: api.internal:8080}]
```

```yaml
policies:
  backendTLS:
    root: /etc/agentgateway/tls/upstream-ca.crt   # omit for system roots: backendTLS: {}
    hostname: api.upstream.example                # SNI and verification name
    # cert/key: present a client certificate (mutual TLS to the backend)
    # insecure: true / insecureHost: true          # skip trust / hostname checks
```

> **Verified:** with `root` set, no certificate or an untrusted CA fails the handshake and a CA-signed certificate succeeds. Without `root`, clients connect with no certificate. CEL sees `source.spiffeId` and `source.subjectCn`. On the backend side, a matching CA works, a wrong CA gives `503`, `insecure: true` connects, and `backendTLS: {}` reaches a public HTTPS API using system roots.

---

## MCP OAuth with Dynamic Client Registration `[OSS]`

```yaml
- matches:
  - path: {exact: /mcp}
  - path: {exact: /.well-known/oauth-protected-resource/mcp}
  - path: {exact: /.well-known/oauth-authorization-server/mcp}
  - path: {exact: /.well-known/oauth-authorization-server/mcp/client-registration}   # DCR proxy
  policies:
    cors:                                       # browser MCP clients (MCP Inspector)
      allowOrigins: ["*"]
      allowHeaders: ["*"]
      exposeHeaders: [Mcp-Session-Id]
    mcpAuthentication:
      mode: strict
      issuer: https://idp.example.com/realms/mcp
      audiences: [mcp_proxy]
      jwks: {url: https://idp.example.com/realms/mcp/protocol/openid-connect/certs}
      provider: {keycloak: {}}                  # auth0 | okta | entra | descope | authentik; omit for spec-compliant IdPs
      # clientId: <pre-registered>              # IdPs without DCR (Entra, Authentik)
      resourceMetadata:
        resource: https://gateway.example.com/mcp
        scopesSupported: [openid, profile, offline_access]
        bearerMethodsSupported: [header]
  backends:
  - mcp:
      targets:
      - name: tools
        mcp: {host: mcp-server.internal, port: 3001, path: /mcp}
      # - name: tools
      #   stdio: {cmd: npx, args: ["-y", "@modelcontextprotocol/server-everything"]}
```

**Match the `client-registration` path.** The gateway advertises `registration_endpoint` at `/.well-known/oauth-authorization-server/mcp/client-registration`. With only the first three matches, DCR returns `404 route not found`.

> **Verified (Keycloak):** `initialize` without a token returns `401` with `WWW-Authenticate: Bearer resource_metadata=...`; the gateway serves both metadata documents with `registration_endpoint` on the gateway; anonymous DCR through the proxy returns a fresh `client_id`; an authorization-code + PKCE login with that client yields a token the gateway accepts. This works with both a streamable-HTTP and a stdio target. `provider: {auth0|okta|entra|descope|authentik: {}}` validated. `provider` is an object here, not the Kubernetes string `Keycloak`.

---

## Brokered OAuth Issuer — Downstream-Only and Chained `[Enterprise]`

The gateway hosts its own OAuth authorization server at `/oauth-issuer`, served by the STS and reached through a plain route on the proxy. MCP clients register with the gateway and get one pre-registered IdP client. Variant A stops after the corporate login. Variant B then runs a second OAuth leg against an upstream provider, banks that token, and injects it on every MCP call.

```yaml
routes:
# Variant A: downstream-only
- name: mcp-down
  matches:
  - path: {pathPrefix: /mcp/down}
  - path: {exact: /.well-known/oauth-protected-resource/mcp/down}
  - path: {exact: /.well-known/oauth-authorization-server/mcp/down}
  policies:
    mcpAuthentication:
      mode: strict
      issuer: https://idp.example.com/realms/corp
      audiences: [mcp]
      jwks: {url: https://idp.example.com/realms/corp/protocol/openid-connect/certs}
      resourceMetadata:
        agentgateway.dev/issuer-proxy: https://gateway.example.com/oauth-issuer   # claims this path for the issuer
        authorizationServers: [https://gateway.example.com/mcp/down]              # must equal resource
        resource: https://gateway.example.com/mcp/down
  backends:
  - mcp: {targets: [{name: tools, mcp: {host: tools.internal, port: 3001, path: /mcp}}]}

# Variant B: chained. Same mcpAuthentication shape for /mcp/github, plus the exchange on the target:
- name: mcp-github
  matches:
  - path: {pathPrefix: /mcp/github}
  - path: {exact: /.well-known/oauth-protected-resource/mcp/github}
  - path: {exact: /.well-known/oauth-authorization-server/mcp/github}
  policies:
    mcpAuthentication: { ...as above, with /mcp/github... }
  backends:
  - mcp:
      targets:
      - name: github
        mcp: {host: api.githubcopilot.com, port: 443, path: /mcp/}
        policies:
          backendTLS: {}
          backendAuth:
            oauthTokenExchange:
              host: 127.0.0.1:7777
              path: /elicitations/oauth2/token
              allowSubjectTokenFromClaims: true          # mcpAuthentication strips the bearer
              subjectToken: {tokenType: "urn:ietf:params:oauth:token-type:jwt"}   # full URN; "jwt" is rejected
              resources: [github]                        # key under entSts.entElicitations.resources

# The issuer itself. No auth policy on this route.
- name: oauth-issuer
  matches: [{path: {pathPrefix: /oauth-issuer}}]
  backends: [{host: 127.0.0.1:7777}]

entSts:
  # ...shared STS settings from above...
  entElicitations:
    resources:
      github:
        brokered:
          mcpResourcePath: /mcp/github
          chainedAuth:
            oauth:
              clientId: <github-oauth-app-id>
              clientSecret: {file: /etc/agentgateway/github-client-secret}
              authorizeUrl: https://github.com/login/oauth/authorize
              accessTokenUrl: https://github.com/login/oauth/access_token
              scopes: [repo, read:org]
              # Upstream DCR instead of a static client: drop clientId/clientSecret and set
              # registrationUrl: https://saas.example.com/oauth/register
  oauthIssuer:
    gatewayConfig:
      baseUrl: https://gateway.example.com/oauth-issuer   # every URL the issuer emits is built from this
    downstreamServer:
      name: corp-idp
      clientId: <idp-client-id>
      clientSecret: {file: /etc/agentgateway/idp-client-secret}
      authorizeUrl: https://idp.example.com/realms/corp/protocol/openid-connect/auth
      tokenUrl: https://idp.example.com/realms/corp/protocol/openid-connect/token
      scopes: [openid, profile, email]
      # no redirectUri: the callback is always <baseUrl>/callback/downstream
    incomingClients:
      allowedRedirectUris: [http://localhost:6274/oauth/callback, vscode://solo.agentgateway/callback]
```

Register `<baseUrl>/callback/downstream` (and `/callback/upstream` for Variant B) as redirect URIs at the IdP and the upstream provider.

> **Verified (Keycloak as the corporate IdP, a second Keycloak realm as the "upstream SaaS"):** both variants publish authorization-server metadata whose `authorize`, `token`, and `register` endpoints are on the gateway's `/oauth-issuer`. `POST /oauth-issuer/register` returns the shared pre-registered client, and a redirect URI outside `allowedRedirectUris` is refused with `invalid_redirect_uri`. **Variant A**: one login; the client receives the IdP-issued JWT and `initialize` succeeds. **Variant B**: two logins (corporate, then upstream). A `tools/call` reaches the MCP server with the **upstream realm's** token for the same user, and the MCP client never holds it. A user with nothing banked gets `400 {"url": "<upstream authorize URL>"}`.
>
> **Upstream DCR (new in v2026.12.1):** with `registrationUrl` in place of `clientId`/`clientSecret`, the STS registers its own client at the upstream provider during the second leg, and the MCP server receives an upstream token issued to that registered client. Verified against Keycloak anonymous DCR.
>
> Limits today: `certificateKeyPairRef` (a Kubernetes Secret) is rejected; use `certificateKeyPair`. `KGW_OAUTH_ISSUER_CONFIG` itself is refused; paste its payload under `oauthIssuer`.

---

# Token Exchange

On Kubernetes these patterns use the typed `tokenExchange` / `entTokenExchange` fields, and the controller wires up the STS. Standalone, every exchange is the generic RFC 8693 / RFC 7523 client `backendAuth.oauthTokenExchange`, which is in the OSS binary. It points either at the Enterprise STS or at any standards-compliant token endpoint you already run.

**Getting the subject token.** `jwtAuth` and `mcpAuthentication` remove the bearer after validating it, so the exchange's default source (the `Authorization` header) finds nothing and the request fails `400 invalid request`. Use one of:

- `subjectToken.source: {expression: jwt.rawToken.unredacted()}` (OSS and Enterprise),
- `allowSubjectTokenFromClaims: true` (Enterprise only), or
- `jwtAuth.preserveToken: true` (the bearer then also reaches the backend unless the exchange replaces it, which it does).

The legacy Enterprise field `backendAuth.tokenExchange: {mode: exchangeOnly}` passes `--validate-only` standalone but fails every request (`503 service not found`) because it resolves the STS as a Kubernetes Service. Use `oauthTokenExchange`.

---

## Gateway-Mediated OIDC + Token Exchange `[Enterprise]`

The user logs in through the gateway (OSS `oidc` policy), and the bundled STS re-issues their identity for the agent before the request leaves the gateway. The agent only ever sees an STS-signed token scoped to it.

```yaml
- name: assistant
  matches: [{path: {pathPrefix: /}}]          # the callback path must hit this same policy
  policies:
    oidc:
      issuer: https://idp.example.com/realms/corp
      clientId: agentgateway-browser
      clientSecret: <client-secret>
      redirectURI: https://gateway.example.com/oauth/callback
      scopes: [profile, email]
      # credentials: sessionOrBearer           # also accept a bearer whose aud contains clientId
    backendAuth:
      oauthTokenExchange:
        host: 127.0.0.1:7777
        path: /oauth2/token
        subjectToken:
          source: {expression: jwt.rawToken.unredacted()}
          tokenType: urn:ietf:params:oauth:token-type:jwt
        audiences: [my-agent]
  backends: [{host: assistant.internal:8080}]
```

```bash
export OIDC_COOKIE_SECRET=$(openssl rand -hex 32)   # required; the proxy refuses to start without it
```

How the `oidc` policy behaves:

- **The callback must be served by the same `oidc` policy that started the login.** Transaction and session cookies are keyed per policy, so a separate route for `/oauth/callback` fails with `oidc failure: missing transaction`. Simplest: one route whose matches cover both the app and the callback.
- Browser navigations (`Sec-Fetch-Mode: navigate`, or `Accept: text/html` when fetch metadata is absent) are redirected to the IdP. Fetches (`Sec-Fetch-Mode: cors|no-cors|same-origin`) get `401`.
- The session holds the **ID token**. Its claims are available to CEL as `jwt.*`, and `jwt.rawToken` is the ID token. The IdP access token is not kept.

> **Verified (Enterprise 2026.12.1, Keycloak):** an unauthenticated navigation is redirected to Keycloak and a fetch gets `401`. After login, `jwt.email` and `jwt.sub` are available to CEL, and the session cookie is not forwarded to the backend. With the exchange, the backend receives `Authorization: Bearer <STS JWT>` with `iss` = the STS, `aud` = `my-agent`, the user's `sub`, and `email` (via `allowedSubjectClaims`), with no `act`. The default `credentials: session` redirects a bare bearer to login; `sessionOrBearer` accepts a bearer whose `aud` contains the `clientId` (an ID token) and returns `401` for an access token without it.
>
> **On the OSS binary** the login half works identically. The exchange half needs an STS that accepts an ID token as the subject: Keycloak's standard token exchange, for example, refuses it ("supports access tokens only"), and the session has no access token to offer. That is why this pattern stays Enterprise.

This replaces the Kubernetes setup of `entExtAuth` + `AuthConfig` (`oidcAuthorizationCode`) + Redis session + `accessTokenHeader`. None of those exist standalone.

---

## OBO Impersonation `[OSS client, Enterprise STS]`

The client presents an IdP JWT. The gateway validates it and swaps it for an STS-signed token with the same `sub`, a new `aud`, and no `act`.

```yaml
policies:
  jwtAuth:
    mode: strict
    issuer: https://idp.example.com/realms/corp
    audiences: [agent-gateway]
    jwks: {url: https://idp.example.com/realms/corp/protocol/openid-connect/certs}
  backendAuth:
    oauthTokenExchange:
      host: 127.0.0.1:7777                # the bundled Enterprise STS
      path: /oauth2/token
      subjectToken:
        source: {expression: jwt.rawToken.unredacted()}    # Enterprise alternative: allowSubjectTokenFromClaims: true
        tokenType: urn:ietf:params:oauth:token-type:jwt
      audiences: [mcp-tool-server]
```

> **Verified:** the backend receives `iss` = the STS, `sub` preserved, `aud` = `mcp-tool-server`, no `act`, `scope` carried over, and only the subject claims listed in `allowedSubjectClaims`. The issued lifetime is `tokenExpiration` capped at the subject token's own expiry (a 60-second subject yields a 60-second token). `oauthTokenExchange` caches results in memory, keyed on the subject token. The same client works against an [external STS](#token-exchange-against-an-external-sts-oss) on the OSS binary.

---

## OBO Delegation `[Enterprise]`

Delegation adds `act` (the agent) next to `sub` (the user), and only when the user's token carries `may_act` naming that agent. Either the agent or the gateway can perform the exchange.

**Agent-driven**, as on Kubernetes: the agent calls the STS with the user's token as `subject_token` and its own identity token as `actor_token`, then calls tools with the result.

```bash
curl -s http://127.0.0.1:7777/oauth2/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token_type=urn:ietf:params:oauth:token-type:jwt --data-urlencode "subject_token=$USER_JWT" \
  -d actor_token_type=urn:ietf:params:oauth:token-type:jwt   --data-urlencode "actor_token=$AGENT_JWT" \
  -d audience=mcp-tool-server
```

Off-cluster there are no projected ServiceAccount tokens, so the agent's identity token comes from wherever your agents get one: a SPIFFE JWT-SVID, the IdP's client-credentials grant, or a workload identity provider. Point `entSts.actorValidators` at its issuer (`remote` JWKS or `static` keys), and make the user's `may_act.sub` name that token's `sub`.

> **Verified at the STS:** `may_act.sub` matching the actor's `sub` → token with `act: {sub, iss}`. An actor not in `may_act`, or a subject without `may_act`, → `unauthorized_client`. A `may_act.sub` *list* naming two agents allows a second hop (subject = hop-1 token, actor = agent 2), producing nested `act.act`. A scalar `may_act` allows exactly one hop.
>
**Gateway-driven**: the agent sends its identity token in a header and the gateway does the exchange before the request reaches the backend.

```yaml
policies:
  jwtAuth: {mode: strict, issuer: ..., audiences: [...], jwks: {url: ...}}
  backendAuth:
    oauthTokenExchange:
      host: 127.0.0.1:7777
      path: /oauth2/token
      subjectToken:
        source: {expression: jwt.rawToken.unredacted()}
        tokenType: urn:ietf:params:oauth:token-type:jwt
      actorToken:
        source: {header: {name: x-agent-token}}
        tokenType: urn:ietf:params:oauth:token-type:jwt
        enforceMayAct: true              # proxy checks may_act before calling the STS
      audiences: [mcp-tool-server]
```

> **Verified through the proxy (Enterprise v2026.12.1):** the backend receives an STS-signed token with the user's `sub`, `aud` = `mcp-tool-server`, and `act.sub` = the agent. An actor not named in `may_act` gets `403` from the proxy before the STS is called. On v2026.10.2 this path failed with `502 unsupported token_type: N_A`; upgrade if you see that.

---

## Token exchange against an external STS `[OSS]`

If your IdP already does RFC 8693 (Keycloak, Okta, PingFederate, and others), the OSS binary can re-scope the user's token there. No Enterprise STS is involved.

```yaml
policies:
  jwtAuth:
    mode: strict
    issuer: https://idp.example.com/realms/corp
    audiences: [gateway-client]                  # Keycloak requires the requesting client in the subject's aud
    jwks: {url: https://idp.example.com/realms/corp/protocol/openid-connect/certs}
  backendAuth:
    oauthTokenExchange:
      host: idp.example.com:443
      path: /realms/corp/protocol/openid-connect/token
      policies: {backendTLS: {}}
      subjectToken:
        source: {expression: jwt.rawToken.unredacted()}
        tokenType: urn:ietf:params:oauth:token-type:access_token
      audiences: [mcp-tool-server]
      clientAuth: {clientId: gateway-client, clientSecret: {file: /etc/agentgateway/exchange-secret}}
```

Microsoft Entra on-behalf-of is the RFC 7523 grant plus one Entra-specific parameter:

```yaml
    oauthTokenExchange:
      host: login.microsoftonline.com:443
      path: /<tenant>/oauth2/v2.0/token
      policies: {backendTLS: {}}
      grantType: jwtBearer
      subjectToken: {source: {expression: jwt.rawToken.unredacted()}}
      scopes: [https://graph.microsoft.com/.default]
      clientAuth: {clientId: <gateway-app-id>, clientSecret: {file: /etc/agentgateway/entra-secret}, method: clientSecretPost}
      additionalParams:
        requested_token_use: '"on_behalf_of"'    # values are CEL: quote the literal
```

> **Verified (OSS 1.7.0 and Enterprise 2026.12.1, Keycloak 26.5.2 standard token exchange):** the backend receives a Keycloak-issued token with `aud` = `mcp-tool-server` and `azp` = the gateway's client. With `preserveToken: true` the default subject source also works; without either, the request fails `400 invalid request`. No token returns `401` before any exchange is attempted. The Entra shape was checked with `--validate-only` only.

---

# Upstream / Backend Auth

---

## Passthrough Token `[OSS]`

```yaml
policies:
  jwtAuth: {mode: strict, issuer: ..., audiences: [...], jwks: {url: ...}}
  backendAuth:
    passthrough: {}        # re-attach the validated bearer for the backend
```

> **Verified:** with `jwtAuth` alone the backend sees no `Authorization`; with `passthrough: {}` it receives the original `Bearer <JWT>`, and requests without a token are still `401` at the gateway (given `mode: strict`).

---

## Static Secret Injection `[OSS]`

```yaml
policies:
  backendAuth:
    key: sk-...                                      # bare value: the gateway adds "Bearer "
---
  backendAuth:
    key:
      value: {file: /etc/agentgateway/openai-key}    # watched; rotate the file, no restart
---
  backendAuth:
    key:
      value: k-upstream-123
      location: {header: {name: x-api-key}}          # raw value, no prefix
```

**Store the bare credential.** The gateway prepends `Bearer ` for the default `Authorization` header, so `key: "Bearer sk-..."` arrives as `Authorization: Bearer Bearer sk-...`. This catches people porting from Kubernetes, where a `secretRef` to a Secret's default `Authorization` key has a leading `Bearer ` stripped by the controller. Standalone has no such step. If you must keep the scheme in the value, write it to `location: {header: {name: Authorization}}`, which sets no prefix.

The same policy on an `ai` backend is the standalone version of [LLM Egress with Waypoint-Injected Credentials](README.md#llm-egress-with-waypoint-injected-credentials-enterprise): clients send no key, and the gateway holds it.

> **Verified:** inline and file values replace the user's JWT at the backend; `location.header.name: x-api-key` writes the raw value to that header.

---

## Claim-Based Token Mapping `[OSS]`

```yaml
policies:
  jwtAuth: {mode: strict, issuer: ..., audiences: [...], jwks: {url: ...}}
  backendAuth:
    key:
      expression: 'jwt.tier == "paid" ? "paid-key" : "free-key"'    # gateway adds "Bearer "
```

or, for full control of the header:

```yaml
  transformations:
    request:
      set:
        Authorization: |
          "Bearer " + (
            !has(jwt.tier) ? "<free-tier-key>" :
            jwt.tier == "paid" ? "<paid-tier-key>" :
            jwt.tier == "internal" ? "<internal-key>" :
            "<free-tier-key>"
          )
```

> **Verified:** `paid`, `free`, and `internal` tokens each get their mapped key; a token with no `tier` gets the `has()` fallback. `backendAuth.key.expression` maps the same way.

---

# Not available standalone

| Pattern | Why | What to use instead |
|---|---|---|
| [Elicitation](README.md#elicitation-enterprise) (interactive) | The STS refuses `entElicitations.resources[x].interactive` at startup ("not yet supported in standalone mode; use brokered"), and the elicitation consent page exists only in the Kubernetes UI. | [Brokered OAuth Issuer — Variant B](#brokered-oauth-issuer--downstream-only-and-chained-enterprise): the upstream consent happens at MCP connect time instead of on first use. |
| [Double OAuth Flow](README.md#double-oauth-flow-oidc--elicitation-enterprise) | Built on interactive elicitation. | Brokered Variant B. |
| [Mesh Identity Authorization](README.md#mesh-identity-authorization-spiffe-no-tokens-enterprise), [LLM Egress via waypoint](README.md#llm-egress-with-waypoint-injected-credentials-enterprise) | Need Istio ambient: ztunnel supplies the caller's SPIFFE identity. | Off-mesh, inbound mTLS with CEL on `source.spiffeId` (above); the upstream repo's `examples/traffic-spiffe` sources identities from a SPIFFE Workload API. |

---

# Porting checklist: Kubernetes YAML to standalone

| Kubernetes | Standalone |
|---|---|
| `traffic.jwtAuthentication` | `jwtAuth` |
| `traffic.apiKeyAuthentication` (`secretRef`, `secretSelector`) | `apiKey.keys[]` (`key` / `keyHash` / `metadata`) |
| `traffic.basicAuthentication` (`users`, `secretRef`) | `basicAuth.htpasswd` (inline with `$$`, or `{file:}`) |
| `traffic.extAuth` (`backendRef`, `grpc.contextExtensions`, `http.allowedRequestHeaders`, `allowedResponseHeaders`) | `extAuthz` (`host`, `protocol.grpc.context`, `includeRequestHeaders`, `protocol.http.includeResponseHeaders`) |
| `traffic.authorization.policy.matchExpressions` | `authorization.rules[].allow` |
| `traffic.transformation.request.set[]: {name, value}` | `transformations.request.set: {<name>: <CEL>}` |
| `traffic.jwtAuthentication.mcp` / `backend.mcp.authentication`, `provider: Keycloak` | `mcpAuthentication`, `provider: {keycloak: {}}` |
| `mode: Strict` | `mode: strict` (lowercase), and **set it explicitly** |
| Gateway `spec.tls.frontend.default.validation` | listener `tls.root` (strict only) |
| `backend.tls` / `BackendTLSPolicy` | `backendTLS` (`root`, `hostname`, `insecure`, `cert`/`key`) |
| `backend.auth.secretRef` (Secret value `Bearer sk-...`) | `backendAuth.key` (bare `sk-...`) |
| `backend.auth.passthrough` | `backendAuth.passthrough` |
| `backend.tokenExchange` / `entTokenExchange.solo` / `entElicitation` | `backendAuth.oauthTokenExchange` → STS, plus `entSts.entElicitations` |
| `entExtAuth` + `AuthConfig` OIDC | `oidc` |
| Helm `tokenExchange.*` | `entSts.*` |
| `KGW_OAUTH_ISSUER_CONFIG` (`downstream_server.redirect_uri` ignored) | `entSts.oauthIssuer` (`redirectUri` rejected; derived from `baseUrl`) |

Run `agentgateway -f config.yaml --validate-only` after porting. Unknown policy fields, Kubernetes-cased enums, and K8s-only shapes are all rejected with the field name. Two caveats: validation fetches remote JWKS (the IdP must be reachable), and it does not check the `entSts` section, which only the STS reads, so start the STS too.

---

# Running the verification harness

[`verification/standalone/`](verification/standalone/) is the harness behind every **Verified** note above.

```bash
cd verification/standalone
./setup.sh      # Docker: Keycloak, httpbin, gRPC ext-authz, nginx TLS; host: HTTP ext-authz, two MCP servers
./run-all.sh    # every test on the OSS binary and the Enterprise binary
```

To re-run on a newer Enterprise build without touching your installed binaries, `./retest-latest.sh` installs the latest release into `~/.agentgateway/latest/bin` and runs the Enterprise tests against it (`AGENTGATEWAY_VERSION=v2026.12.1` pins a version).

The OSS binary is expected at `~/.agentgateway/bin/agentgateway-oss` and the Enterprise binaries at `~/.agentgateway/bin/agentgateway` and `agentgateway-sts` (override with `AGW_OSS_BIN`, `AGW_ENT_BIN`, `STS_BIN`). The Enterprise runs need `ENTERPRISE_AGENTGATEWAY_LICENSE_KEY`. Test gateways listen on `:13000` with admin on `:25000`, so they don't collide with a gateway you already run on the defaults. Results land in `results/<test>-<oss|ent>.txt`.

| Test | Covers |
|---|---|
| `00-defaults` | What `jwtAuth` / `apiKey` / `basicAuth` / `mcpAuthentication` do with no `mode` |
| `01`–`06` | API key, basic, ext_authz (HTTP + gRPC), JWT, mTLS + BackendTLS, passthrough / static / claim mapping |
| `07-mcp-oauth` | MCP OAuth metadata, DCR through the proxy, PKCE login (streamable HTTP and stdio targets) |
| `08-sts-obo` | RFC 8693 at the standalone STS: impersonation, delegation, nested `act`, `may_act`, lifetime capping |
| `09-proxy-exchange` | `oauthTokenExchange` against Keycloak (OSS) and the STS (Enterprise); gateway-driven delegation and legacy-field behavior |
| `10-oidc` | Gateway-run OIDC login, `sessionOrBearer`, and OIDC + STS exchange |
| `11-brokered` | Brokered issuer Variants A and B end to end, including the upstream token reaching the MCP server |
| `11b-brokered-upstream-dcr` | Variant B with the upstream client registered by DCR (`registrationUrl`) |
| `12-elicitation` | Interactive elicitation (rejected at STS startup today) |
| `13-validate` | Entra OBO and MCP provider adapters via `--validate-only`; Kubernetes field names rejected |
