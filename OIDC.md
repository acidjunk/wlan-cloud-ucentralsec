# OIDC login

OWSEC can let users log in with any OpenID Connect provider, such as Keycloak, Microsoft Entra
ID, Google, Okta or SURFconext. A successful OIDC login ends in a **normal OWSEC token**. owgw,
owprov, owfms and the other services keep validating tokens through OWSEC and need no changes.
Refresh (`grant_type=refresh_token`) and logout (`DELETE /api/v1/oauth2/{token}`) work as usual.

There are two entry points:

| Flow | For | How |
|---|---|---|
| Redirect flow | Browser UIs (`wlan-cloud-ucentralgw-ui` with OIDC enabled) | OWSEC is the OIDC client (authorization code + PKCE) |
| Token exchange | Backends that already did the OIDC login, e.g. a Next.js/NextAuth server | RFC 8693 grant on `/api/v1/oauth2` |

Examples for specific providers are at the end of this document.

## Redirect flow

```
UI: verifier = random, kept in sessionStorage
UI ── GET /api/v1/oidc/login?returnTo=<ui>&code_challenge=S256(verifier) ──> OWSEC
OWSEC ── 302 + Set-Cookie owsec_oidc=<encrypted login state> ──> identity provider (login)
IdP ── 302 /api/v1/oidc/callback?code&state (+ cookie) ──> OWSEC
     OWSEC: checks state against the cookie, code -> tokens (client secret + PKCE),
            validates id_token, calls userinfo, finds/creates the user
OWSEC ── 302 <ui>?oidc_code=<one-time code> ──> UI
UI ── POST /api/v1/oauth2?grant_type=oidc_code {"code": "...", "code_verifier": "..."} ──> WebToken
```

* `/oidc/login` keeps **no server-side state**, so unauthenticated clients cannot fill a table and
  lock out real logins. The nonce, PKCE verifier, `returnTo` and the UI's challenge travel in the
  `owsec_oidc` cookie: AES-256-GCM encrypted, HttpOnly, `SameSite=Lax`, `Secure` with an https
  redirect URI, path `/api/v1/oidc`, valid for 10 minutes and cleared by the callback. The
  callback only accepts a `state` that matches the cookie, so it only works in the browser that
  started the login.
* The `oidc_code` is single use and valid for 60 seconds, so the bearer token never appears in a URL.
  It can only be redeemed with the `code_verifier` whose S256 challenge the UI sent to
  `/oidc/login`. A code that an attacker obtained for their own account is useless in a victim's
  browser, which closes login CSRF. A wrong verifier also uses up the code.
* Errors come back as `<ui>?oidc_error=<reason>`. The reason is either a short string
  (`invalid_state`, `idp_access_denied`, `token_exchange_failed`, `invalid_id_token`, ...) or an
  OWSEC error number (`1503` no e-mail, `1504` no role, `1505` organization not allowed,
  `1509` identity conflict, `1510` e-mail already in use, `15` suspended).
* `returnTo` must have the same scheme, host and port as `openwifi.system.uri.ui` or one of the
  entries in `oidc.ui.allowed`.
* One-time codes are kept **in memory**, and the cookie key is random per start unless
  `oidc.state.key` is set. With more than one OWSEC replica, set the same `oidc.state.key` on all
  of them and use sticky sessions for `/api/v1/oauth2?grant_type=oidc_code`.

## Token exchange (NextAuth)

```http
POST /api/v1/oauth2?grant_type=urn:ietf:params:oauth:grant-type:token-exchange
Content-Type: application/json

{
  "subject_token": "<id_token from the identity provider>",
  "subject_token_type": "urn:ietf:params:oauth:token-type:id_token",
  "access_token": "<access_token from the identity provider, optional: used to fetch userinfo claims>",
  "client_secret": "<oidc.exchange.secret>"
}
```

OWSEC checks:
- the id_token's RS256 signature against the provider's JWKS;
- `iss`, `exp` and `nbf`;
- that `aud` is one of `oidc.exchange.audiences` (and `azp` when there are several audiences);
- `client_secret`.

The nonce is not checked here; NextAuth checks it. If `access_token` is given, OWSEC fetches the
userinfo endpoint, and its `sub` must match the id_token's `sub`. The exchange is disabled while
`oidc.exchange.secret` or `oidc.exchange.audiences` is empty.

Minimal Auth.js (NextAuth v5) setup:

```ts
// auth.ts
import NextAuth from "next-auth";

const OWSEC = process.env.OWSEC_URL!; // e.g. https://sec.example.com:16001

export const { handlers, auth, signIn, signOut } = NextAuth({
  providers: [
    {
      id: "oidc",
      name: "SSO",
      type: "oidc",
      issuer: process.env.OIDC_ISSUER,
      clientId: process.env.OIDC_CLIENT_ID,
      clientSecret: process.env.OIDC_CLIENT_SECRET,
      authorization: { params: { scope: "openid email profile" } },
      checks: ["pkce", "state", "nonce"],
    },
  ],
  callbacks: {
    async jwt({ token, account }) {
      if (account?.id_token) {
        // First sign-in: exchange the id_token for an OWSEC token.
        const res = await fetch(
          `${OWSEC}/api/v1/oauth2?grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              subject_token: account.id_token,
              subject_token_type: "urn:ietf:params:oauth:token-type:id_token",
              access_token: account.access_token,
              client_secret: process.env.OWSEC_EXCHANGE_SECRET,
            }),
          },
        );
        if (!res.ok) throw new Error(`OWSEC token exchange failed: ${res.status}`);
        const owsec = await res.json();
        token.owsecAccessToken = owsec.access_token;
        token.owsecRefreshToken = owsec.refresh_token;
        token.owsecExpiresAt = owsec.created + owsec.expires_in;
      }
      // Refresh later via POST /api/v1/oauth2?grant_type=refresh_token
      // with {"userId": <email>, "refreshToken": token.owsecRefreshToken}.
      return token;
    },
    async session({ session, token }) {
      // Only expose what the browser needs; prefer calling OpenWiFi from the server side.
      (session as any).owsecAccessToken = token.owsecAccessToken;
      return session;
    },
  },
  events: {
    async signOut(message) {
      const t = "token" in message ? message.token?.owsecAccessToken : undefined;
      if (t) await fetch(`${OWSEC}/api/v1/oauth2/${t}`, {
        method: "DELETE", headers: { Authorization: `Bearer ${t}` },
      });
    },
  },
});
```

Set `oidc.exchange.audiences` to the NextAuth app's client id. That is usually a different client
than the one OWSEC uses for the redirect flow.

## Users and roles

OWSEC reads the claims from the id_token, plus the userinfo response when it has an access token.
Which claim holds what differs per provider, so the claim names are configurable (`oidc.claim.*`).
A claim name is first looked up as written, so names with dots such as
`https://example.com/roles` work, and otherwise as a path into nested objects, such as
`realm_access.roles`. A claim may be a string or an array of strings.

1. A user is matched on the OIDC subject: `oauthType = "oidc"` and `oauthUserInfo = <sub>`.
   The `sub` is stable per provider; e-mail addresses can change, so they are not the key.
2. If there's no match but an OWSEC user with the same e-mail exists, the login is refused
   (`1510`), unless linking is allowed. Linking gives that account to whoever controls the IdP
   identity and skips OWSEC's MFA, so it is **off by default** (`oidc.link.by.email = false`). When
   it is on, OWSEC only links if:
   - the IdP sends `email_verified: true`;
   - the account is not `root`;
   - the account has no MFA enabled.
   The linked user keeps their password, if they have one. An account that is already linked to a
   *different* subject is refused (`1509`). Only turn linking on for an IdP you trust to verify
   e-mail addresses.
3. Otherwise a new user is created without a password, so they can only log in through OIDC. The
   new user gets:
   - the e-mail from `oidc.claim.email`, and a name from `oidc.claim.name` or from
     `given_name`/`family_name`;
   - `validated = true`;
   - `owner = oidc.user.owner`;
   - the role from the mapping below.
   Creation requires an e-mail address.
4. **Role mapping.** `oidc.role.map.<role>` lists values of the `oidc.claim.roles` claim, comma
   separated. Typical roles claims are `groups`, `roles` or `realm_access.roles`.
   - When several roles match, the highest wins: admin > noc > csr > installer > accounting > partner > subscriber.
   - `root` can never be granted through OIDC.
   - If no value matches, `oidc.role.default` is used. If that is empty, a new user is refused (`1504`).
5. With `oidc.role.sync = true`, the role of a user that OIDC created is updated on every login,
   but only when one of their values explicitly maps to a role. Linked accounts (which have a
   password) keep the role managed in OWSEC, and root users are never changed.
6. `oidc.allowed.organizations` restricts logins to the listed values of the `oidc.claim.organization`
   claim (compared case-insensitively). Setting it without `oidc.claim.organization` disables OIDC login,
   so a typo cannot open the door to everyone.
7. Suspended or blacklisted users are refused. OWSEC's own MFA is skipped for OIDC logins; MFA is
   the identity provider's job.

## Configuration

| Key | Env (Docker, `TEMPLATE_CONFIG=true`) | Default | Notes |
|---|---|---|---|
| `oidc.enabled` | `OIDC_ENABLED` | `false` | |
| `oidc.issuer` | `OIDC_ISSUER` | | Required. Discovery is fetched from `<issuer>/.well-known/openid-configuration` |
| `oidc.discovery.uri` | `OIDC_DISCOVERY_URI` | `<issuer>/.well-known/openid-configuration` | Override where discovery is fetched from; the `issuer` inside must still equal `oidc.issuer` |
| `oidc.client.id` / `oidc.client.secret` | `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | | OWSEC's client (redirect flow) |
| `oidc.redirect.uri` | `OIDC_REDIRECT_URI` | `<openwifi.system.uri.public>/api/v1/oidc/callback` | Must be registered at the IdP exactly as written |
| `oidc.scopes` | `OIDC_SCOPES` | `openid` | Most providers need `openid email profile` (plus e.g. `groups`) to release the claims |
| `oidc.ui.allowed` | `OIDC_UI_ALLOWED` | | Extra allowed `returnTo` origins |
| `oidc.exchange.audiences` | `OIDC_EXCHANGE_AUDIENCES` | | Client ids whose id_tokens may be exchanged |
| `oidc.exchange.secret` | `OIDC_EXCHANGE_SECRET` | | Shared secret for the exchange grant |
| `oidc.claim.roles` | `OIDC_CLAIM_ROLES` | `groups` | Claim whose values are mapped to roles |
| `oidc.claim.email` | `OIDC_CLAIM_EMAIL` | `email` | |
| `oidc.claim.name` | `OIDC_CLAIM_NAME` | `name` | Falls back to `given_name` + `family_name` |
| `oidc.claim.organization` | `OIDC_CLAIM_ORGANIZATION` | | Claim checked against `oidc.allowed.organizations` |
| `oidc.link.by.email` | `OIDC_LINK_BY_EMAIL` | `false` | Link existing accounts by e-mail; see *Users and roles* |
| `oidc.role.default` | `OIDC_ROLE_DEFAULT` | | e.g. `csr`; `root` is not accepted |
| `oidc.role.sync` | `OIDC_ROLE_SYNC` | `true` | |
| `oidc.role.map.<role>` | `OIDC_ROLE_MAP_ADMIN`, `_NOC`, `_CSR`, `_INSTALLER`, `_ACCOUNTING` | | `partner`/`subscriber` can be set in the properties file |
| `oidc.allowed.organizations` | `OIDC_ALLOWED_ORGANIZATIONS` | | Comma separated; empty = any |
| `oidc.user.owner` | `OIDC_USER_OWNER` | | Owner (entity) assigned to new users |
| `oidc.state.key` | `OIDC_STATE_KEY` | random per start | Key (any string, hashed with SHA-256) for the login state cookie; set the same value on all replicas |
| `oidc.allow.insecure` | `OIDC_ALLOW_INSECURE` | `false` | Allows `http://` IdP and UI URLs. **Local testing only.** |

Outbound calls to the IdP use TLS with strict certificate checks against the system CA store.
The id_token must be signed with RS256.

## Provider examples

In every case, register OWSEC as a **confidential** client using the authorization code flow, with
redirect URI `https://<owsec-public>/api/v1/oidc/callback`. OWSEC always sends PKCE (S256). For
NextAuth, register a second client with the Next.js callback URL
(`https://<next>/api/auth/callback/oidc`) and put its client id in `oidc.exchange.audiences`.

### SURFconext

SURFconext releases attributes according to the attribute release policy of the service, not by
scope. Roles come from `eduperson_entitlement`; agree on the entitlement values with the
institutions that will log in. The values below are examples.

1. In the SURFconext SP Dashboard, create an OIDC RP in the test environment for OWSEC with the
   redirect URI above.
2. Request the attributes `email`, `name` (or `given_name`/`family_name`), `eduperson_entitlement`,
   and `schac_home_organization` if you restrict institutions.
3. Once tested, move the RP to production and switch `oidc.issuer`. Check the exact issuer values
   in the SP Dashboard.

```properties
oidc.enabled = true
oidc.issuer = https://connect.test2.surfconext.nl
oidc.client.id = <client id from the SP Dashboard>
oidc.client.secret = <client secret>
oidc.scopes = openid
oidc.claim.roles = eduperson_entitlement
oidc.claim.organization = schac_home_organization
oidc.role.map.admin = urn:mace:surf.nl:openwifi:admin
oidc.role.map.noc = urn:mace:surf.nl:openwifi:noc
# optional: only these institutions may log in
oidc.allowed.organizations = surf.nl,uva.nl
```

### Keycloak

Realm roles are in the nested `realm_access.roles` claim of the access token; include them in the
id_token or the userinfo response (client scope `roles`, mapper "realm roles", "Add to ID token" or
"Add to userinfo" on). Alternatively add a "Group Membership" mapper and keep `oidc.claim.roles = groups`.

```properties
oidc.enabled = true
oidc.issuer = https://keycloak.example.com/realms/<realm>
oidc.client.id = owsec
oidc.client.secret = <client secret>
oidc.scopes = openid email profile
oidc.claim.roles = realm_access.roles
oidc.role.map.admin = openwifi-admin
oidc.role.map.noc = openwifi-noc
```

`wlan-cloud-ucentral-deploy` has a docker-compose override (`docker-compose.owsec-dev.yml`) with a
local Keycloak for testing.

### Microsoft Entra ID

Define app roles on the app registration and assign them to users or groups; they arrive in the
`roles` claim. Entra does not always release `email`: add it as an optional claim.

```properties
oidc.enabled = true
oidc.issuer = https://login.microsoftonline.com/<tenant-id>/v2.0
oidc.client.id = <application (client) id>
oidc.client.secret = <client secret>
oidc.scopes = openid email profile
oidc.claim.roles = roles
oidc.role.map.admin = OpenWiFi.Admin
oidc.role.map.noc = OpenWiFi.Noc
```
