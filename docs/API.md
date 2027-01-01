# Socrate OAuth 2.0 / OpenID Connect — Integration Guide

This document is the canonical reference for **application developers** (backend
and frontend) integrating with the Socrate OAuth 2.0 / OpenID Connect server.
It describes every public endpoint, the supported flows, request/response
shapes, error formats, and copy-paste integration recipes.

> The server implements OAuth 2.0 (RFC 6749), PKCE (RFC 7636), Token
> Introspection (RFC 7662), Token Revocation (RFC 7009), Token Exchange (RFC
> 8693), DPoP (RFC 9449), the authorization-response `iss` parameter (RFC 9207),
> and OpenID Connect Core / Discovery. RS256 (RSA) is used for all token signing.

---

## 1. Topology & Base URLs

The server exposes **two separate HTTP routers** that are intended to run on
different ports behind different firewall rules.

| Router | Default port | Audience | Exposure |
|--------|--------------|----------|----------|
| **OAuth / Public API** | `8080` | End users, SPAs, mobile apps, app backends | Public internet |
| **Admin API** | `8081` | Platform operators, app admins, M2M service accounts | Loopback only (`ADMIN_BIND_HOST=127.0.0.1`) |

Configure the public base URL via `OAUTH_ISSUER` (e.g. `https://auth.example.com`).
The admin API has no public hostname: its clients (the consoles' BFFs, app
backends) run on the same host or reach it through a tunnel. All examples below
use:

```
OAUTH  base: https://auth.example.com           (port 8080)
ADMIN  base: http://127.0.0.1:8081               (ADMIN_PORT)
```

The admin router runs on its own port only when `ADMIN_PORT` is set (production
sets `8081`). When it is empty (the default), the server listens on `PORT` alone
and `NewRouter` mounts the admin router under the `/manage` prefix and the OAuth
router at `/`.

---

## 2. Concepts

### 2.1 Clients (Apps)

Every integrating application is registered as an **App** and receives a
`client_id`. There are two kinds:

| Type | `is_public` | Has `client_secret`? | Auth at token endpoint | Typical use |
|------|-------------|----------------------|-------------------------|-------------|
| **Confidential** | `false` | Yes (shown once) | `client_secret` (+ optional PKCE) | Server-rendered apps, backend-for-frontend |
| **Public** | `true` | No | **PKCE mandatory** | SPAs, mobile, native apps |

Apps are created through the Admin API (§8.2). The `client_secret` is returned
**only once**, at creation or rotation — store it securely.

### 2.2 Scopes

Supported scopes (`scopes_supported`):

| Scope | Meaning |
|-------|---------|
| `openid` | Request an OpenID Connect ID token |
| `email` | Include `email` / `email_verified` claims |
| `profile` | Include `name` / `preferred_username` claims |
| `offline_access` | Request a refresh token |
| `api` | Default scope for `client_credentials` (M2M) tokens |

The operational consoles also use `admin`, `monitoring:read` and
`monitoring:write`, which are not advertised. Unknown scopes are rejected with
`invalid scope`.

**Application-defined scopes (since v1.14.0, #336).** A resource server can define its own
scope, such as `swingdrift:worker`, and an operator registers it in the
`allowed_scopes` of each client that may obtain it (§8.2). The scope is then
valid for those clients only, on every grant (`authorization_code`,
`refresh_token`, `client_credentials`, token exchange), and is issued unchanged
in the access token's space-separated `scope` claim and in introspection. Rules:

- Form `<namespace>:<name>`: namespace `[a-z][a-z0-9-]{0,31}`, name
  `[a-z][a-z0-9._-]{0,63}` (lower-case ASCII, exactly one colon, at most 97
  characters).
- Reserved namespaces, never accepted: the first segment of every global scope
  (`openid`, `email`, `profile`, `offline_access`, `api`, `admin`,
  `monitoring`), plus `socrate`, `oidc`, `oauth` and `oauth2`. An app scope can
  therefore never be, or shadow, a global scope.
- A client that does not list the scope gets `invalid_scope`, whatever
  `SCOPE_POLICY_MODE` says; an empty `allowed_scopes` registers none. Removing
  the scope from a client stops its refresh tokens and pending codes carrying
  it from being redeemed (`invalid_scope`), and a token exchange keeps it only
  when the requesting client registers it too.
- App scopes are per client and are **not** listed in `scopes_supported`. The
  consent page shows each one verbatim as "Use the application permission
  `<scope>`".

### 2.3 Tokens

| Token | Format | Default TTL | Notes |
|-------|--------|-------------|-------|
| Access token | RS256 JWT | `900s` (15 min) | `Authorization: Bearer <token>` |
| Refresh token | RS256 JWT | `604800s` (7 days) | **Single-use** — rotated on every refresh |
| ID token | RS256 JWT | tied to access | OpenID Connect identity, contains `nonce` |

Access-token claims include: `sub`, `iss`, `aud`, `exp`, `iat`, `nbf`, `email`,
`email_verified`, `name`, `preferred_username`, `role`, `app_roles`,
`token_version`, `auth_time`, and — for interactive logins — `amr`/`acr`
(RFC 8176 authentication methods / context class: `["pwd"]`/`pwd` for a password
login, `["pwd","otp","mfa"]`/`mfa` when a second factor was used). Tokens from the
authorization-code grant carry the sign-in behind the code (since v1.10.0): its
`auth_time` is when the user authenticated on the hosted login page, not when the
code was redeemed, with that sign-in's `amr`/`acr`; refreshes keep all three.
Verify signatures against the JWKS endpoint (§7).

**Nuclear revocation:** every user has a `token_version`. Logout, password
reset, or admin "revoke tokens" increments it, instantly invalidating all
previously issued access/refresh tokens for that user.

For the guaranteed time-to-revoke (the **freshness SLA**) per validation
strategy — introspection vs. local JWT validation — and how to tune it, see
[`REVOCATION-FRESHNESS-SLA.md`](REVOCATION-FRESHNESS-SLA.md).

### 2.4 Roles

**Global roles** (on the user): `user`, `admin`, `superadmin`. `admin` and
`superadmin` are "global admins" with implicit access to every app: signing in
to an app they are not a member of, they get the app role `admin`. With
`ADMIN_APP_SIGNIN_POLICY=enforce` (v1.9.0, default `off`) they sign in to the
operator consoles only (`OPERATOR_CONSOLE_CLIENT_IDS`): on any other app the
sign-in page refuses them, no code is issued, and a refresh answers
`invalid_grant`. `observe` allows it and audits `admin_app_signin`.

**Per-app roles** (user ↔ app membership): `admin`, `manager`, `editor`,
`viewer`, `user`. A user must have a role for an app to obtain a token for it
through the browser flow.

---

## 3. Choosing an Integration Pattern

| You are building… | Use | Section |
|-------------------|-----|---------|
| A SPA / mobile / native app (no secret) | **Authorization Code + PKCE** | §4 |
| A server-rendered web app with a backend | **Authorization Code (confidential)** | §4 |
| A backend that just needs to call its own protected resources / send magic links | **Client Credentials (service account)** | §6 |
| A custom login UI talking JSON directly (first-party) | **Direct JSON Auth API** | §5 |
| Passwordless email login | **Magic Link** | §5.7 |

---

## 4. Authorization Code Flow (browser-based)

This is the recommended flow for both SPAs (public + PKCE) and server apps
(confidential). The server renders its own login **and consent** pages, so your
app only deals with two endpoints: `/oauth/authorize` and `/oauth/token`.

### Step 1 — Redirect the user to `/oauth/authorize`

```
GET https://auth.example.com/oauth/authorize
  ?response_type=code
  &client_id=YOUR_CLIENT_ID
  &redirect_uri=https://app.example.com/callback
  &scope=openid%20email%20profile%20offline_access
  &state=RANDOM_OPAQUE_VALUE          # REQUIRED (CSRF defence)
  &nonce=RANDOM_NONCE                  # recommended with openid
  &code_challenge=BASE64URL_SHA256     # REQUIRED for public clients
  &code_challenge_method=S256
```

| Parameter | Required | Notes |
|-----------|----------|-------|
| `response_type` | yes | Only `code` is supported |
| `client_id` | yes | |
| `redirect_uri` | yes | Must match a registered URI. Compared after normalization (case of scheme and host, default port, trailing slash, query order), or as the exact string under `REDIRECT_URI_MATCH_MODE=enforce` (RFC 9700 §2.1) |
| `state` | **yes** | Server rejects requests without it |
| `scope` | recommended | space-delimited |
| `nonce` | recommended | echoed into the ID token |
| `code_challenge` / `code_challenge_method` | required for public clients | `S256` |
| `max_age` | optional | OIDC: the most seconds since the user last signed in. The login page is always shown, and a sign-in on it during this request meets any `max_age`, `0` included, however long the consent page then stays open (up to its 10 minutes) (since v1.16.2; before, the check ran when the user clicked Allow, so `0` always failed with `login_required`). The tokens carry that sign-in's `auth_time`, `amr` and `acr`: a client that needs a recent or second-factor sign-in checks them |
| `acr_values` | optional | OIDC: `mfa` (alone, not with `pwd`) asks for a sign-in with a second factor. Under `ACR_VALUES_MODE=enforce` (since v1.16.2, default `off`) a sign-in without one gets `unmet_authentication_requirements` instead of a code; `observe` audits `acr_values_unmet` and issues it. The token's `acr` and `amr` say which sign-in it was, and **the client must check them**: like every parameter here, `acr_values` passes through the browser, which can drop it, so Socrate's refusal spares an honest user a token the client would refuse, it does not protect the action (`bff.StepUp.Satisfied` checks them). A user without MFA turned on cannot meet `mfa` |
| `prompt` | optional | OIDC (v1.8.0): `login` always shows the login page, even for a signed-in browser, and sets a new `auth_time` (use it with `max_age` before a sensitive action); `none` never shows a page and redirects with `login_required` (the login and consent pages are always shown, so `none` cannot succeed; before v1.14.4 a request carrying a bearer access token got `consent_required`); `none` with another value is `invalid_request`. Other values are ignored. |

The server renders the hosted **login page** followed by a **consent page**. This is a
browser endpoint: an `Authorization` header on the request is ignored (since v1.14.4; before,
a valid bearer access token skipped the login page). On approval it redirects to:

```
https://app.example.com/callback?code=AUTH_CODE&state=RANDOM_OPAQUE_VALUE&iss=https%3A%2F%2Fauth.example.com
```

The response includes the **`iss`** parameter (RFC 9207): the issuer identifier
of this authorization server. A client that talks to more than one AS should
verify `iss` matches the AS it sent the request to, defending against IdP
mix-up attacks.

On failure it redirects with `?error=...&error_description=...&state=...`
(e.g. `access_denied` if the user clicks "Deny").

> **Always verify** that the returned `state` matches the value you sent.

### Step 2 — Exchange the code at `/oauth/token`

`POST /oauth/token` accepts **either** `application/x-www-form-urlencoded`
(standard) **or** `application/json`.

**Public client (PKCE):**

```http
POST /oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code
&code=AUTH_CODE
&redirect_uri=https://app.example.com/callback
&client_id=YOUR_CLIENT_ID
&code_verifier=ORIGINAL_PKCE_VERIFIER
```

**Confidential client:** authenticate with the secret, either via HTTP Basic
(`Authorization: Basic base64(client_id:client_secret)`) or body fields
`client_id` / `client_secret`.

**Success `200`:**

```json
{
  "access_token": "eyJ...",
  "refresh_token": "eyJ...",
  "id_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "openid email profile offline_access",
  "roles": ["editor"],
  "app_roles": {"my-app": "editor"}
}
```

### Step 3 — Refresh

```http
POST /oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token
&refresh_token=eyJ...
&client_id=YOUR_CLIENT_ID            # confidential: + client_secret
```

Refresh tokens are **single-use**: each refresh returns a new refresh token and
invalidates the old one. Reusing a consumed refresh token fails with
`invalid_grant`. Confidential clients must re-authenticate; the token's audience
must match the requesting `client_id`.

### PKCE helper (generating the challenge)

```js
// browser / Web Crypto
const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
const digest   = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
const challenge = base64url(new Uint8Array(digest));
// send challenge in step 1, verifier in step 2
```

---

## 5. Direct JSON Authentication API (first-party)

For first-party clients that render their **own** login UI, the `/api/auth/*`
endpoints accept and return JSON directly (no browser redirect / consent page).
All endpoints are under the **OAuth router** and set `Content-Type:
application/json`.

### 5.1 Signup — `POST /api/auth/signup`

```json
{ "name": "Ada", "email": "ada@example.com", "password": "S3cret!", "client_id": "YOUR_CLIENT_ID" }
```
`201 Created`:
```json
{ "user_id": 42, "message": "Please check your email to verify your account" }
```
(`verify_url` is included only in development.)

### 5.2 Verify email — `GET /api/auth/verify-email?token=...`
`200`: `{ "message": "Email verified successfully" }`

### 5.3 Login — `POST /api/auth/login`

```json
{ "email": "ada@example.com", "password": "S3cret!", "app_client_id": "YOUR_CLIENT_ID" }
```
`200`:
```json
{
  "access_token": "eyJ...", "refresh_token": "eyJ...", "id_token": "eyJ...",
  "token_type": "Bearer", "expires_in": 900, "user_id": 42,
  "roles": ["editor"], "app_roles": {"my-app": "editor"},
  "must_change_password": false
}
```
Errors: `401` invalid credentials, `403` account locked / email not verified.
A wrong password and a wrong second-factor code (TOTP or recovery code) count on the same
per-account counter; the account is locked for the lockout duration when it reaches the limit
(since v1.14.5; before, only a wrong password counted). A complete sign-in resets the counter.
The attempt that reaches the limit locks the account but is answered `401`, like any wrong
password (since v1.16.1). While an account is locked, only the right password gets `403` account
locked; a wrong one gets `401` invalid credentials, like an unknown email, after the same password
check (since v1.15.0). Neither the lock nor the attempt that sets it reveals that the account
exists. The same holds wherever a password is checked: the hosted login, admin login, `/elevate`
and change-password. Resetting the password through the emailed link clears the counter and this
lock, but not an admin block (since v1.16.7).
With `LOCKOUT_SOURCE_MODE=enforce` (#403) the count is kept per account **and source** (the
client's IPv4 address, or the /64 of its IPv6 address): reaching the limit locks that source out
of that account for the lockout duration, and the owner signing in from elsewhere is unaffected.
The answers are the same as for an account-wide lock (`401` for a wrong password, `403` for the
right one from the locked source). An account-wide lock, such as an admin block, still applies.
A source's lock always runs its full duration: neither a password reset nor an admin unlock ends it.
A TOTP code is accepted once (since v1.14.5): the same code again, or a code of an earlier
30-second step, is refused as a wrong code, including the code that confirmed the enrollment.

### 5.4 Refresh — `POST /api/auth/refresh`
`{ "refresh_token": "eyJ..." }` → new `{ access_token, refresh_token, id_token, token_type, expires_in }`. `401` if invalid/expired. (Rate-limited together with `/oauth/token`.)

This endpoint runs the **same single refresh code path** as `/oauth/token`
(`grant_type=refresh_token`): one hardened implementation enforcing
**single-use rotation, replay detection, token-family revocation on reuse**
(`REFRESH_REUSE_MODE`), token-version revocation, and **DPoP** sender-constraint
binding. The client is identified by the refresh token's own `aud` claim — no
`client_id` is sent here. **Confidential clients** (those with a stored secret)
must refresh at `/oauth/token` with client authentication; this bearer endpoint
is for **public first-party clients** (the admin console, SPAs).

### 5.5 Logout — `POST /api/auth/logout`
Requires `Authorization: Bearer <access_token>`. Increments the user's
`token_version` (revokes all their tokens). `200`: `{ "message": "Logged out successfully" }`
When the admin-console refresh cookie channel is enabled (see §5.5.1), logout also
clears that cookie.

### 5.5.1 Admin-console refresh cookie (first-party, Tier-0)
When `ADMIN_CONSOLE_CLIENT_ID` is configured, the **first-party admin console**
(a public, PKCE client) does **not** receive its refresh token in the JSON body.
Instead, on `authorization_code` login and on every refresh, `/oauth/token` sets
it as a cookie and omits it from the body:

```
Set-Cookie: __Host-refresh_token=<jwt>; Path=/; Max-Age=<REFRESH_TOKEN_TTL>;
            HttpOnly; Secure; SameSite=Strict
```

In production (Secure) the cookie is `__Host-refresh_token` (since v1.15.0): the
prefix makes the browser refuse it unless it is Secure, host-only and on `Path=/`,
so a sibling subdomain cannot set or overwrite it. Over plain http (local
development) it stays `refresh_token` on `Path=/oauth/token`. A browser holding
the cookie under its old name gets it expired; the console signs in once more.

- The **access token** stays a Bearer token in the JSON body (held in memory by
  the SPA); the **refresh token** is never readable by JavaScript (XSS-safe).
- To refresh, the SPA POSTs `grant_type=refresh_token&client_id=<admin client>`
  to `/oauth/token` with the cookie attached — no `refresh_token` form field.
  The server reads it from the cookie and runs the single hardened refresh grant
  (rotation + replay detection + DPoP binding, §5.4 / §2.3), rotating the cookie.
- The cookie is read only for the console's own `client_id`, only with an
  `X-Requested-By` header (a page on another site cannot add a custom header
  without a CORS grant), and only when the request's `Origin`, if any, is one of
  the console's own origins (those of `ADMIN_CONSOLE_REDIRECT_URIS`) (since
  v1.15.0). `SameSite=Strict` alone lets a page on another origin of the same site
  send the cookie, and `ALLOWED_ORIGINS` may grant it CORS. A request that fails
  these checks is handled as one without a refresh token.
- **Logout** (`/api/auth/logout`) revokes the tokens server-side and clears the
  cookie. The channel is inert (unchanged behaviour) when the env var is unset.

### 5.6 Password reset
- `POST /api/auth/request-password-reset` — `{ "email": "..." }`. Always `200` with a generic message (no email enumeration).
- `POST /api/auth/reset-password` — `{ "token": "...", "password": "..." }`.

### 5.7 Magic link (passwordless)

Two halves, by design:

1. **Request** (backend / service account only) — `POST /api/apps/{app_id}/service/magic-link` on the **Admin router**, authenticated with a `client_credentials` token (§6). Body: `{ "email": "ada@example.com" }`. Returns `202` with a generic message whether or not the address is registered (no enumeration), `429` when rate-limited, and `409` when the app has no `magic_link_url` (§8.2): that answer depends on the app alone. The email links to the app's `magic_link_url` with `token` and `client_id` added to its query, e.g. `https://app.example.com/auth/magic?token=…&client_id=…`.
2. **Verify** (public) — the app's landing page (or its backend) posts the two values to `POST /api/auth/magic-link/verify` on the OAuth router:
   ```json
   { "token": "RAW_MAGIC_TOKEN", "client_id": "YOUR_CLIENT_ID" }
   ```
   Success returns a full login token set (same shape as §5.3). `422` if the link was already used, `401` if invalid/expired, `403` if locked, and (since v1.15.0) `403` when the account has MFA enabled (a link is one factor: such a user signs in with the password and code), when the client is deactivated, or when a Socrate admin is refused by `ADMIN_MFA_POLICY`, as on the other sign-in paths. **POST-only** so email scanners don't consume the token: the landing page should ask for a click (or post on a user action) rather than on load, remove the token from the address bar (`history.replaceState`) and send `Referrer-Policy: no-referrer`.

### 5.8 Invitations
- `GET /api/auth/invite?token=...` → `{ "valid": true, "email": "...", "app_name": "...", "expires_at": "..." }`
- `POST /api/auth/invite` → `{ "token": "...", "name": "...", "password": "..." }` to accept and set a password.
  An invite only activates a pending account created for the same app: for an address whose
  account is already in use, or is pending activation through another app's invite, it answers
  `409` (`an account already exists for this email: sign in instead`) and changes nothing.

### 5.9 Profile (self-service) — requires Bearer token
- `GET /api/profile` → `UserResponse`
- `PUT` / `PATCH /api/profile` → update mutable fields (`name`, `title`, `division`, `company`, `country`, `phone`, `job_title`, `department`, `language`, `timezone`, `avatar_url`). Omitted fields are unchanged.
  `avatar_url` is the user's picture: an absolute `https` URL of at most 2048 characters, without
  credentials, hosted by an application (Socrate stores only the URL); `""` clears it, anything
  else is `400 invalid avatar_url: …`. It is returned as `avatar_url` here and as the OIDC
  `picture` claim at `/oauth/userinfo`.
- `GET /api/userinfo` → `UserResponse` for the authenticated user.

### 5.10 Hosted account page — `/account/security` (`ACCOUNT_SECURITY_PAGE=on`)
A page on the issuer where an application's user turns two-factor authentication on or off,
without the application building a screen for it. Applications link to it, e.g. from an "MFA
required" screen. Off by default: the route does not exist.
- The user signs in on the page itself with their email and password, plus their code once
  enrolled. Login's lockout, audit (`login_success` / `login_failed` with
  `"context": "account_security"`) and rate limit apply; no token is issued and no application
  membership is needed.
- They can then set up an authenticator app (key and `otpauth://` link, confirmed with a code),
  receive recovery codes, generate new ones, and turn MFA off (with a current code or a recovery
  code, a wrong one counting toward the account lockout). Each step uses the same service as
  `/api/profile/mfa`.
- Socrate admins and superadmins are refused: they manage MFA in the admin console, where
  `ADMIN_MFA_POLICY` applies.
- There is no server-side session: signing in yields a signed 10-minute page session in a hidden
  field, every post carries a double-submit CSRF token, and every page is `Cache-Control:
  no-store` with `Referrer-Policy: no-referrer`.

---

## 6. Client Credentials (Machine-to-Machine)

For an app **backend** to authenticate as itself (no user). Only **confidential**
clients (with a secret) can use this grant.

```http
POST /oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials
&client_id=YOUR_CLIENT_ID
&client_secret=YOUR_CLIENT_SECRET
&scope=api
```
`200`:
```json
{ "access_token": "eyJ...", "token_type": "Bearer", "expires_in": 900, "scope": "api" }
```

The resulting token has `sub = "app:{id}"` and no refresh or ID token. With a
valid DPoP proof it is bound to that key (`cnf.jkt`, since v1.12.3); under
`AUDIENCE_MODE=dual` the client's registered audiences follow its `client_id` in
`aud` (since v1.13.0). The exact claim set is in the
[OP contract](../deploy/migration/SOCRATE-V1.3.0-OP-CONTRACT.md#client_credentials-tokens-service-accounts).
It is used to call **Service Account routes** on the Admin router, which are
scoped to that exact app:

- `POST /api/apps/{app_id}/service/users` — create a user inside the app, with the
  same body and `201` response as `POST /api/apps/{app_id}/users` (§8.5).
- `GET /api/apps/{app_id}/service/users/{user_id}` — look up one of the app's
  members by numeric id (a token's `sub`): `{ "id", "email", "name", "role",
  "is_verified", "invite_sent", "avatar_url", "last_login", "created_at",
  "token_version", "locked" }`. `404` when the user is not a member of this app
  (a Socrate admin never is) or does not exist. **Revocation check (v1.8.0):** a
  user token whose `token_version` claim is lower than the returned
  `token_version` was revoked: a sign-out through `/api/auth/logout`, a password
  change or reset, a block, an admin's "revoke all tokens", or refresh-token
  reuse detection. It costs one call with the app's cached service-account
  token, unlike `/oauth/introspect`, which verifies the client secret (bcrypt)
  on every call and only answers for tokens issued to the calling client. A
  single token revoked through `/oauth/revoke`, or an OIDC logout naming one
  token, is not reflected here; introspection is.
- `PATCH /api/apps/{app_id}/service/users/{user_id}` — update profile fields of
  one of the app's members: any of `name`, `title`, `division`, `company`,
  `country`, `phone`, `job_title`, `department`, `language`, `timezone`,
  `avatar_url` (§5.9 rules; omitted = unchanged). **Never email, password or
  roles**: any other field is a `400`, and so is an empty body. Same `404`s as
  the look-up. Returns the member as the look-up does; audited as
  `update_profile` (system actor, field names only). A Socrate account is shared
  by every application on the instance, so a change shows everywhere.
- `POST /api/apps/{app_id}/service/magic-link` — trigger a magic-link email.
- `POST /api/apps/{app_id}/service/policy/decide` — ask the policy decision
  point about one of the app's users (A4):
  ```json
  { "subject": {"token": "<user access token>"},
    "action": "invoice.approve",
    "resource": {"type": "invoice", "id": "inv-9", "attributes": {"amount": 25000}},
    "context": {"ip": "203.0.113.5"} }
  ```
  → `200 {"allow", "rule", "reason", "obligations", "policy_version", "mode", "pep_mode_accepted"}`.
  `subject` is `{"token": …}` (verified like any bearer token; supplies scopes,
  amr, auth_time), `{"user_id": n}`, or omitted for the application itself.
  The subject must be a member of the app (or a global admin): otherwise
  `404 unknown subject`. `400` for a malformed body, an unknown field, both
  subject forms, an invalid/revoked/expired subject token, or an action in the
  admin namespace (`"<METHOD> /api/admin…"`). A locked subject is a deny with
  reason `subject_locked`. `503 {"error": "policy_unavailable", "mode"}` when
  no policy version can be loaded. Act on `mode`: `off` ignore, `shadow` log,
  `enforce` honour. Send `X-Correlation-ID` to find a denial in the decision
  log. Optional `"pep_mode"` (`off`, `shadow` or `enforce`, since v1.13.0) is the mode
  the application's enforcement point applies when it is stricter than
  `POLICY_MODE` (backendkit `pep.Config.MinimumMode`). It never changes the answer,
  whose `mode` stays the server's; it makes the decision log record the decision
  under the stricter mode, so a decision the application enforces while the server
  is `off` is still logged. Any other value is `400`. Send it only to a server whose
  answers carry `"pep_mode_accepted": true`: older servers refuse unknown fields.
  See `docs/EXTENSIBILITY.md`.

`ServiceAccountMiddleware` enforces that the `{app_id}` in the URL matches the
app encoded in the token, so an app can never act on another app's resources.
A service-account token revoked through `POST /oauth/revoke` is refused there
with `401` from then on (since v1.15.0), as a user token is; before, it stayed
usable until it expired.

**Accounts the app did not create (`SERVICE_USER_SCOPE_MODE`, since v1.15.0).**
`off` (default) changes nothing. Under `enforce`, `POST …/service/users` for
an existing account that was neither created for this app (by its invite) nor
is already a member answers `409 account_exists`: the service API does not
enrol a person in an app without their consent; an admin adds them, or they
sign in to the app. `PATCH …/service/users/{user_id}` for a member whose
account was not created for this app answers `403 profile_not_owned`, since
the profile is shared by every app. `observe` allows both and audits
`service_user_scope` (as `enforce` does, with `success: false`). `GET` is
unchanged: `token_version` lets an app detect revoked user tokens.

### 6.1 Token exchange (RFC 8693)

`grant_type=urn:ietf:params:oauth:grant-type:token-exchange` at `/oauth/token`,
with `subject_token` + `subject_token_type`, optionally `actor_token` +
`actor_token_type` (delegation; without it, impersonation), `audience` /
`resource`, `scope` and `requested_token_type`. Gated by `TOKEN_EXCHANGE_MODE`
(`off` default and `shadow` answer `unsupported_grant_type`; only `enforce`
issues, and only then is the grant advertised in discovery) and per client by
`allow_token_exchange` / `allow_impersonation` (otherwise `403
unauthorized_client`). The client is authenticated first, before any presented
token is examined (since v1.14.6): it must be a confidential client with its
secret (`401 invalid_client`; a public client gets `403 unauthorized_client`),
active (`400 unauthorized_client`) and, if registered with `require_dpop`, send a
DPoP proof (`400 invalid_dpop_proof`). The subject token and the actor token get the
same checks as a refresh token on the refresh grant (since v1.14.6): a rotated or revoked
token, a DPoP-bound token without a proof for its key, a token issued before the user's
tokens were revoked (token version), or one whose user is locked or unknown is
`400 invalid_grant`. A service-account token (`sub` `app:<id>`) is accepted while its
app exists and is active; an ID token is not accepted (it cannot be revoked). The exchanged access token is downscoped (`invalid_scope`
beyond the subject's scope), audience-bound (`invalid_target` without a target, or
— since v1.14.6 — when a requested `audience` or `resource` is not one of the
client's registered `audiences`, or — since v1.16.1 — when it is an operator console's
`client_id` or Socrate's admin portal, whatever is registered; the token's `aud` is the requested
audiences and resources) and carries the actor chain in `act`. The token-issuance hooks
(`OnBeforeTokenIssue`, grant `token_exchange`) run before it is minted and can veto it. In a delegation the actor token
must belong to the requesting client: a token issued to it (`aud[0]` is its
`client_id`) or its own service-account token (`400 invalid_grant` otherwise); an impersonation token lives at most
`IMPERSONATION_TOKEN_TTL`. `IMPERSONATION_STEPUP_MODE` and
`DELEGATION_STEPUP_MODE` add freshness / MFA checks (`invalid_grant`).

### 6.2 DPoP (RFC 9449)

With `DPOP_MODE=observe|enforce`, send a `DPoP` proof header (ES256) to
`/oauth/token`: the issued tokens carry `cnf.jkt` for every grant, discovery
advertises `dpop_signing_alg_values_supported`, and introspection reports the
binding. `enforce` rejects a present but invalid proof with `400
invalid_dpop_proof`; a client registered with `require_dpop` gets no token
without a valid proof (so it needs DPoP on). The token response keeps
`token_type: "Bearer"`.

**Bound tokens on Socrate's own APIs (since v1.15.0).** The same mode covers a
token carrying `cnf.jkt` presented to `/oauth/userinfo`, `/api/*` (including
the app and service-account routes) and the admin API (RFC 9449 §7.1). Send it with `Authorization: DPoP <token>` (or `Bearer`,
since the token response says `Bearer`) and a fresh `DPoP` proof for that
request: signed by the bound key, with `htm`, `htu` (the issuer's
`scheme://host` plus the path) and `ath`, the base64url SHA-256 of the token.
Each proof is used once. Under `enforce`, a missing or invalid proof gets `401`
with `WWW-Authenticate: DPoP error="invalid_token"`; under `observe` it is
logged and audited as `dpop_validation_failed`, and the request proceeds. An
unbound token is unaffected; under `off` nothing changes and only the `Bearer`
scheme is accepted. `/oauth/revoke` and `/oauth/logout`, where the token is an
optional identity, check the binding too (since v1.16.1): under `enforce` a bound
token without a valid proof is ignored there, so the request is handled as
anonymous (a logout then revokes nothing), rather than refused. The
policy decision endpoint receives the user's token as data from the
application, which cannot hold the user's key, and does not check it either.

---

## 7. OpenID Connect Discovery

- `GET /.well-known/openid-configuration` — full metadata document
  (`authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `jwks_uri`,
  `introspection_endpoint`, `revocation_endpoint`, supported response types
  `["code"]`, grants `["authorization_code","refresh_token","client_credentials"]`,
  scopes, `code_challenge_methods_supported: ["S256"]`, …). `claims_supported`
  lists the assertable claims including `auth_time`, `acr`, `amr`, `act`, and
  `cnf`; `acr_values_supported` advertises `["pwd","mfa"]` (RFC 8176), and a
  request's `acr_values=mfa` is acted on under `ACR_VALUES_MODE`;
  `prompt_values_supported` `["none","login"]`;
  `authorization_response_iss_parameter_supported: true` (RFC 9207). Two values
  depend on configuration: `dpop_signing_alg_values_supported: ["ES256"]` when
  `DPOP_MODE` is not `off`, and the token-exchange grant in
  `grant_types_supported` when `TOKEN_EXCHANGE_MODE=enforce`.
- `GET /.well-known/jwks.json` — RSA public keys (JWKS) for verifying RS256
  tokens. Cache and key off the `kid` header; keys rotate automatically.

### UserInfo — `GET`/`POST /oauth/userinfo`
Requires `Authorization: Bearer <access_token>`:
```json
{
  "sub": "42", "email": "ada@example.com", "email_verified": true,
  "name": "Ada", "preferred_username": "ada",
  "picture": "https://cdn.example.com/u/42.png", "role": "user",
  "app_roles": {"my-app": "editor"}
}
```
`picture` is present only when the user has an avatar URL (§5.9).

### Introspection — `POST /oauth/introspect` (RFC 7662)
Requires client authentication (Basic or body credentials). Returns
`{ "active": true, "scope": "...", "client_id": "...", "username": "...", "exp": ..., "iat": ..., "sub": "...", "auth_time": ... }`
or `{ "active": false }` for invalid/revoked/expired tokens. Additional fields
surface security metadata so a resource server can act on it without locally
parsing the JWT:
- `aud` — the token's audience (RFC 7662 §2.2): the resource identifiers it is
  intended for. A resource server verifies its own identifier appears here
  (RFC-001). Carries the `client_id` plus any registered audiences under
  `AUDIENCE_MODE=dual`.
- `auth_time` — the end-user's last authentication time (RFC 9068 §2.2.1) for
  freshness/step-up decisions. Omitted when the token has no associated user
  authentication (client-credentials / token-exchange results).
- `amr` / `acr` — authentication methods / context class (RFC 8176), for gating
  on authentication strength (e.g. require `mfa`). Present for interactive logins,
  including tokens from the authorization-code grant and their refreshes.
- `cnf` `{ "jkt": "..." }` — DPoP sender-constraint (RFC 9449 §7), when present.
- `act` `{ "sub": "...", "act": {...} }` — the actor (delegation/impersonation)
  chain (RFC 8693 §4.1), when the token was minted via token exchange.

### Revocation — `POST /oauth/revoke` (RFC 7009)
Body `{ "token": "...", "token_type_hint": "access_token|refresh_token" }`.
Authenticate either with the user's Bearer token (self-revocation) or with
confidential-client credentials. **Always returns `200`** (even for unknown
tokens) to prevent enumeration.

### End session / logout — `GET`/`POST /oauth/logout`
Revokes the session and optionally redirects to a validated
`post_logout_redirect_uri` (must be registered for the client identified via
`client_id` or a verified `id_token_hint`). Otherwise returns
`{ "message": "logout successful" }`.

---

## 8. Admin API (port 8081)

All `/api/admin/*` routes require a Bearer access token belonging to a global
admin (`admin`/`superadmin`). App-scoped routes require an app role.

**Which tokens (M-03, v1.9.0).** With `ADMIN_API_AUDIENCE_MODE=enforce` (default
`off`) the token must also have been issued to an operator console: its `aud[0]`
is one of `OPERATOR_CONSOLE_CLIENT_IDS` (or `ADMIN_CONSOLE_CLIENT_ID`), or
`admin-portal`, the audience Socrate gives the tokens of `POST /api/admin/login`
and `POST /api/admin/elevate`. Any other token, such as the same admin's token
from an application, gets `403 { "error": "invalid_audience" }`. `observe`
allows it and audits `admin_api_audience`.

The same mode covers the app-management routes `/api/apps/{app_id}/*` (§8.5,
since v1.15.0), with one difference: a token issued to that app is accepted
too, since an application's backend forwards its app admins' tokens there. A
token issued to another application gets `403 invalid_audience` under
`enforce`. The service-account routes `/api/apps/{app_id}/service/*` keep their
own authentication and are not affected.

**Forced password change (Tier-0).** If the admin's account is flagged
`must_change_password` (returned in the login response), **every** `/api/admin/*`
route returns `403 { "error": "password_change_required" }` — except
`POST /api/admin/change-password` — until the password is changed. Clients must
detect this code and route the admin through the change-password flow.

### 8.1 Admin login — `POST /api/admin/login` (deprecated)
`{ "email": "...", "password": "..." }` (no app context). Returns a token set.
`GET /api/admin/profile` returns the current admin.

**Deprecated** in favour of the admin console's Authorization Code + PKCE flow
(see [`ovander/oauth2-admin`](https://github.com/ovander/oauth2-admin)). Always returns a `Deprecation: true` header
(RFC 8594). When `ADMIN_PASSWORD_LOGIN_ENABLED=false` it is refused with
`403 { "error": "password_login_disabled" }`. The first-party admin console is a
public PKCE client auto-registered from `ADMIN_CONSOLE_CLIENT_ID` +
`ADMIN_CONSOLE_REDIRECT_URIS`.

**Step-up for destructive operations (Tier-0).** The most destructive admin
routes — **create / update / delete an OAuth client** (`POST /api/admin/apps`,
`PUT` and `DELETE /api/admin/apps/{id}`; create and update since v1.15.0), **rotate
client secret** (`POST /api/admin/apps/{id}/rotate-secret`), **create/delete
superadmin** (`POST /api/admin/superadmins`, `DELETE /api/admin/superadmins/{id}`;
**update** `PUT /api/admin/superadmins/{id}` since v1.15.0 — a change of email or password
there revokes that superadmin's sessions, and an admin's own password is changed through
`POST /api/admin/change-password` instead, `400` here),
**block / delete a user** (`POST /api/admin/users/{id}/block`, `DELETE
/api/admin/users/{id}` since v1.15.0), **revoke a user's tokens**, **block /
unblock an IP**, **create / update / delete an alert rule**, every webhook write
(§8.3.1) and every policy write (§8.3.2) — require a *recent* authentication.
If the access token's `auth_time` is older than `ADMIN_ELEVATION_MAX_AGE`
(default 5 min), they return `403 { "error": "elevation_required" }`. The client
then calls `POST /api/admin/elevate` (§8.1.2) and retries with the fresh token.
A refreshed session does **not** count as fresh (refresh preserves the original
`auth_time`).

### 8.1.2 Step-up / elevate — `POST /api/admin/elevate`
`{ "password": "...", "mfa_code": "..."? }`. Requires a Bearer token; the
already-authenticated admin re-presents their password (and MFA if enrolled) to
obtain a **fresh-`auth_time` access token** for destructive operations. Returns
the same shape as login but **no refresh token** (elevation proves presence; it
does not start a new session — the existing refresh token / cookie is untouched).
`401` on bad credentials / `mfa_required` / invalid MFA code; `403` `account is locked`
(a wrong password or MFA code counts toward the account lockout, as on login); `429` past the
per-admin rate limit; `501` if step-up is not configured.

### 8.1.1 Change password — `POST /api/admin/change-password`
`{ "current_password": "...", "new_password": "..." }`. Requires a Bearer token;
**reachable even while `password_change_required` is in force**. On success the
admin's tokens are revoked (token-version bump) and they must log in again
(`200 { "message": "Password changed successfully; please log in again" }`).
`401` if the current password is wrong; `400` on a weak or unchanged new password.
A wrong current password counts toward the account lockout like a failed sign-in, and a
locked account gets `403 account is locked` (since v1.15.0). Rate-limited per admin with the
login limiter (`429`), as is `/elevate`.

### 8.2 App (client) management — `/api/admin/apps`
- `GET /` — list apps → `{ "apps": [AppResponse], "total_count": n }`
- `POST /` — create app:
  ```json
  { "name": "My App", "url": "https://app.example.com",
    "redirect_uris": ["https://app.example.com/callback"],
    "is_public": false, "require_pkce": true, "require_dpop": false,
    "allow_token_exchange": false, "allow_impersonation": false,
    "audiences": ["https://api.example.com"],
    "allowed_scopes": ["openid", "profile", "email"],
    "claim_mappings": { "tier": "user.attributes.tier",
                        "dept": {"source": "user.attributes.dept", "target": "both"} } }
  ```
  Returns `AppWithSecretResponse` including the one-time `client_secret`
  (empty for public clients). `require_dpop` makes a DPoP proof mandatory at the
  token endpoint (§6.2); `allow_token_exchange` / `allow_impersonation` gate
  RFC 8693 for this client (§6.1); turning `allow_token_exchange` on is refused
  (`400`) for a client without a secret, which an exchange cannot authenticate
  (since v1.16.1). `audiences` (optional) registers the resource
  identifiers tokens for this client are intended for — the canonical `aud`
  claim (RFC-001). `allowed_scopes` (optional) is the client's scope policy:
  the only scopes it may request at `/oauth/authorize` and at every grant,
  refresh included; entries must be supported scopes or well-formed
  application-defined scopes in a non-reserved namespace (§2.2), otherwise
  `400 invalid scope`, and an empty list means unrestricted. It is applied
  according to `SCOPE_POLICY_MODE` (`off` default · `observe` audits
  `scope_denied` · `enforce` answers `invalid_scope`). An application-defined
  scope listed here is what makes it valid for this client, in every mode;
  note that a non-empty list also restricts the client's global scopes once
  `SCOPE_POLICY_MODE=enforce`, so list the global scopes it needs too (`api`
  for a `client_credentials` client that sends no `scope`). The privileged scopes
  `admin`, `monitoring:read` and `monitoring:write` follow `PRIVILEGED_SCOPE_MODE`
  (since v1.15.0) whatever `SCOPE_POLICY_MODE` says: under `enforce` a client gets
  one only if it lists it here or is an operator console (`invalid_scope`
  otherwise; an empty list does not grant them); `observe` audits `scope_denied`
  with `reason: privileged_scope`. `claim_mappings` (optional, A2) declares the custom claims
  this client's tokens carry, keyed by the unqualified claim name; each value is
  either a source string or `{"source": …, "target": "access"|"id"|"both"}`
  (default `access`). Sources are a closed set: `user.attributes.<key>`,
  `user.email`, `user.name`, `user.id`, `app_role`, `app.id`, `app.client_id`,
  `literal:<constant>`. Every mapped claim is issued under `CLAIMS_NAMESPACE`
  (default `https://socrate/`), so it can never shadow a registered claim; an
  unsupported source or target is refused with `400 invalid claim mapping`. See
  `docs/EXTENSIBILITY.md` for the size caps and the full semantics. On update,
  omitting `audiences` / `allowed_scopes` / `claim_mappings` leaves them
  unchanged; a non-null value (including `[]` / `{}`) replaces the set. A
  change of `audiences`, `allowed_scopes` or `claim_mappings` is audited in
  `client_updated` with the old and new values.
  `magic_link_url` (optional) is the app's page that magic-link emails open
  (§5.7): an absolute `https` URL (`http` only for `localhost`), without
  credentials, fragment, or `token` / `client_id` parameter, on the same origin
  as one of `redirect_uris`; otherwise `400 invalid magic_link_url`. Without it
  the app cannot send magic links. On update, omitting it leaves it unchanged
  and `""` clears it; a `redirect_uris` change that would leave it on a
  foreign origin is refused unless it moves in the same request. A change is
  audited in `client_updated` like a redirect URI change.
  `access_token_ttl_seconds` (optional, v1.8.0) shortens the lifetime of the
  access tokens issued to this client, user and `client_credentials` tokens
  alike (`expires_in` follows): 60 to 86400, otherwise `400 invalid
  access_token_ttl_seconds`. It can only shorten: the server-wide
  `ACCESS_TOKEN_TTL` stays the maximum. On update, omitting it leaves it
  unchanged and `0` clears it. A change is audited in `client_updated`.
- `GET /{id}` · `PUT /{id}` · `DELETE /{id}`
- `POST /{id}/rotate-secret` — issue a new secret (returned once).

An operator-console client (`OPERATOR_CONSOLE_CLIENT_IDS` and
`ADMIN_CONSOLE_CLIENT_ID`) is protected, since v1.15.0: tokens issued to it reach
the admin API. `PUT`, `DELETE` and `rotate-secret` on one need a superadmin
(`403` for any other admin, the attempt audited), and every change, allowed or
refused, is audited with `console_client: true` at `critical` severity.

`AppResponse`:
```json
{ "id": 1, "name": "My App", "client_id": "...", "active": true,
  "is_public": false, "require_pkce": true, "require_dpop": false,
  "allow_token_exchange": false, "allow_impersonation": false,
  "url": "https://app.example.com",
  "redirect_uris": ["https://app.example.com/callback"], "owner_id": 5,
  "audiences": [], "allowed_scopes": [], "claim_mappings": {},
  "magic_link_url": "https://app.example.com/auth/magic",
  "access_token_ttl_seconds": 300,
  "created_at": "2026-01-01T00:00:00Z" }
```

### 8.3 User management — `/api/admin/users`
List/get/delete users, `GET /{id}/apps`, `GET /{id}/sessions`,
`POST /{id}/revoke-tokens`, `POST /{id}/unlock`, `POST /{id}/block`.

On a **superadmin's** account, only a superadmin may act (since v1.15.0): an admin gets `403`
on `revoke-tokens`, `unlock` and `attributes`. Deleting or blocking a superadmin is refused here
for everyone; remove one with `DELETE /api/admin/superadmins/{id}`, which keeps the last one.

- `PUT /{id}/attributes` — replace a user's free-form attributes (A2):
  `{ "attributes": { "tier": "gold", "dept": "engineering" } }` → the updated
  `UserResponse`. Global admin only, with fresh step-up (since v1.15.0: policy
  rules read these attributes). An admin cannot change their own (`400`), and only
  a superadmin changes a superadmin's (`403`). Audited (`update_user_attributes`;
  the audit row records the attribute *names* — all of them, and which were
  `added`, `changed` and `removed` — never their values). The body
  replaces the whole set, so `{}` clears it. At most 32 attributes / 4 KB, names
  ≤ 64 characters — `400` otherwise. Attributes are inert on their own: they
  reach a token only when a client declares a matching `claim_mappings` entry.

### 8.3.1 Outbound webhooks — `/api/admin/webhooks`

Global admin only; the mutating routes additionally require fresh step-up.
Delivery is gated by `WEBHOOKS_MODE` (`off` default): with it off, subscriptions
can be managed but nothing is enqueued or sent.

- `GET /events` — the subscribable event catalogue → `{"events": [...], "wildcard": "*"}`
- `GET /` — list subscriptions (`?app_id=` to filter) → `{"webhooks": [...], "total_count": n}`
- `POST /` — register a target:
  ```json
  { "name": "SIEM", "url": "https://hooks.example.com/socrate",
    "app_id": 3, "event_types": ["login.failed", "user.created"] }
  ```
  Returns `201` with the subscription **and its `secret`** — generated
  server-side and shown exactly once. The URL must be `https` and must resolve
  only to public addresses (`400 invalid webhook URL` otherwise); every
  `event_types` entry must be in the catalogue, or `"*"` for everything.
  Omitting `app_id` makes it global (every app's events). Requires
  `SECRET_KEY_BASE` — without it, `501`.
- `GET /{id}` · `PUT /{id}` (name, url, event_types, active) · `DELETE /{id}`
  (also deletes that subscription's undelivered rows)
- `POST /{id}/rotate-secret` — issue a new signing secret, returned once
- `GET /deliveries` — the outbox (`?subscription_id=`, `?status=pending|delivered|dead`,
  `?page=`, `?page_size=`)
- `GET /deliveries/stats` — outbox depth per status
- `POST /deliveries/{id}/requeue` — replay a dead or stuck delivery

Every subscription change is recorded in the admin audit trail
(`webhook_created`, `webhook_updated`, `webhook_deleted`,
`webhook_secret_rotated`, `webhook_delivery_requeued`). See
`docs/EXTENSIBILITY.md` for the payload shape, the transactional-outbox
guarantee and the SSRF rules.

### 8.3.2 Policy — `/api/admin/policy`

The policy decision point's rule set (A4). **Superadmin only**; `PUT /` and
`POST /versions/{v}/restore` additionally require fresh step-up. These routes
are exempt from the policy itself, so a bad rule can always be fixed. Whether
the admin API consults the policy is `POLICY_MODE` (`off` default | `shadow` |
`enforce`); see `docs/EXTENSIBILITY.md` for the rule language.

- `GET /` — the current version → `{"version": 4, "rules": [...], "note": "...", "created_by": 1, "created_at": "...", "mode": "shadow"}`
- `PUT /` — save a new version:
  ```json
  { "base_version": 4, "note": "office network only",
    "rules": [ { "id": "global-admins", "effect": "allow",
                 "actions": ["* /api/admin/*"],
                 "when": {"attr": "principal.role", "op": "in", "value": ["admin", "superadmin"]} } ] }
  ```
  `base_version` must be the latest version: `409` if someone saved in
  between. An invalid set is `422` with every problem listed:
  `{"error": "invalid_policy", "errors": [{"rule": "x", "path": "when.attr", "message": "unknown attribute \"context.ipp\""}]}`
- `POST /validate` — `{"rules": [...]}` → `200 {"valid": true}` or the `422` above; stores nothing
- `POST /simulate` — `{"input": {principal, app, action, resource, context}, "rules"?: [...], "at"?: "RFC 3339"}`
  → `{"decision": {...}, "trace": [{"rule", "effect", "action_matched", "result", "missing_attributes"}]}`.
  Against `rules` when given (a draft), otherwise the current version.
- `GET /catalogue` — every gated admin action, the exempt ones, attributes, operators, obligations
- `GET /versions` (`?limit=`, `?before=`) · `GET /versions/{v}`
- `POST /versions/{v}/restore` — `{"base_version": n}`; saves version `v`'s rules as a new version
- `GET /decisions` — the decision log, newest first: `?correlation_id=`,
  `?allow=true|false`, `?divergence=true`, `?since=` (RFC 3339), `?before_id=`,
  `?limit=` (≤ 500)

In `enforce` mode a refused admin request gets `403 {"error": "policy_denied"}`
— or `elevation_required` / `mfa_required` when an allow's obligation is unmet —
and `503 {"error": "policy_unavailable"}` if no policy version exists. Saves and
restores are recorded in the admin audit trail (`policy_updated`,
`policy_restored`).

**For the SOC** (global admin, `monitoring:read` — the monitoring console):
`GET /api/admin/security/policy-decisions` returns the same decision log with
the same filters, plus `?source=admin_pep|decide_api` and `?client_id=`, and
the current `mode`; `GET /api/admin/security/policy-decisions/summary?since=`
(default: the last 24 h) returns
`{"mode", "policy_version", "summary": {"since", "denials", "enforced_denials", "divergences": {kind: n}, "denials_by_source": {source: n}}}`.
Neither exposes the rules.

### 8.4 Other admin areas
`/api/admin/profile`, `/stats`, `/activity`, `/dashboard/*`, `/superadmins`,
`/security/*` (events, threats, geo, audit-integrity, blocked-ips, ip-reputation,
policy-decisions), `/events/stream` (SSE), `/sessions`, `/reports/*`,
`/alerts/*` (rules, history, acknowledge; see [`ALERT-RULES.md`](ALERT-RULES.md); the rules are
evaluated only under `ALERT_RULES_MODE` observe or enforce, which `GET /alerts/rules` reports as
`evaluation_mode`),
`/tokens/stats`, `/logs` (audit logs, with `/export`), `/settings/*`.
`POST /security/blocked-ips` takes one IP address (no range) and refuses
(`400`), since v1.15.0, loopback and unspecified addresses, the server's own
addresses and any address in `TRUSTED_PROXIES`: blocking one would cut off the
consoles and the route that lifts the block. The automatic defence never
blocks them either, and a block already stored for one of them is not enforced. An IPv4-mapped IPv6 address is stored as IPv4.
With `ADMIN_SCOPE_MODE=enforce` the monitoring routes also need
`monitoring:read` (reads) or `monitoring:write` (writes), the others `admin`
(`403 insufficient_scope`). `GET /metrics` (Prometheus) is served on the admin
port only, without authentication; see [`OBSERVABILITY.md`](OBSERVABILITY.md).

Changes to the defences are security events (since v1.15.0), with the admin
as the user: `ip_blocked` and `ip_unblocked` (the block's address, reason,
author, dates; `DELETE /security/blocked-ips/{id}` answers `404` for an unknown
block), `alert_rule_created`, `alert_rule_updated` (the values `before` and
`after`) and `alert_rule_deleted` (`404` for an unknown rule). A rule's webhook
URL is recorded as its host only, since its path often carries a secret.

### 8.5 App-scoped user management — `/api/apps/{app_id}/users`
For **app admins** (per-app `admin` role or global admin). CRUD over an app's
members, `POST /{user_id}/resend-verification`, `POST /{user_id}/reset-password`.

`POST /api/apps/{app_id}/users` (and the service-account
`POST /api/apps/{app_id}/service/users`) takes `{ "email", "role", "name"? }`, creates the account
when the address is new, assigns the role and answers `201`
`{ "user_id", "role", "email_sent", "invite_token"?, "email_error"? }`. A Socrate admin is refused
(`403`); a user who already has a role in the app is `409`. `invite_token` is returned, and the
invite email sent, except when the address belongs to an account pending activation through
another app's invite: the role is assigned, but `invite_token` is omitted, `email_sent` is
`false` and no email is sent, since an invite only activates a pending account created for the
same app; the person activates it through their original invite. A pending account that no app
has invited yet (e.g. created by an administrator, with no role) is claimed by the first app
that adds it, which receives the invite.
`GET /api/apps/{app_id}/logs` (app admin only) returns activity logs.

---

## 9. Errors

**OAuth endpoints** (`/oauth/*`) use RFC 6749 error objects:
```json
{ "error": "invalid_grant", "error_description": "authorization code expired" }
```
Common codes: `invalid_request`, `invalid_client`, `invalid_grant`,
`unsupported_grant_type`, `invalid_token`, `access_denied`, `server_error`.

**JSON API endpoints** (`/api/*`, admin) use:
```json
{ "error": "invalid credentials" }
```

| HTTP | Meaning |
|------|---------|
| `400` | malformed request / validation error |
| `401` | missing/invalid/expired/revoked token, bad credentials |
| `403` | account locked, email unverified, insufficient role; on the admin API also `elevation_required`, `password_change_required`, `insufficient_scope`, `invalid_audience`, `policy_denied` |
| `409` | conflict (e.g. a stale policy `base_version`, magic link without `magic_link_url`) |
| `422` | magic link already used; invalid policy |
| `429` | rate limited (see `Retry-After`) |
| `500` | server error (details never leaked to clients) |
| `503` | `policy_unavailable` (no policy version can be loaded) |

---

## 10. Cross-Cutting Concerns

### Authentication header
Protected resources expect `Authorization: Bearer <access_token>`. Failures
return `401` with `WWW-Authenticate: Bearer realm="oauth2", error="invalid_token"`.

### Rate limiting
Login, signup, token, refresh, password-reset, and magic-link endpoints are
per-IP rate limited. Responses include `X-RateLimit-Limit`,
`X-RateLimit-Remaining`, `X-RateLimit-Reset`, and `Retry-After` on `429`.
Defaults: login `5/60s` (also POST `/oauth/authorize`, password reset, magic-link
verify, `/account/security`), signup `3/hour`, token `10/60s` (shared by
`/oauth/token`, `/oauth/introspect`, `/oauth/revoke` and `/api/auth/refresh`).

### CORS
Set `ALLOWED_ORIGINS` to an explicit comma-separated origin list to enable
credentialed cross-origin requests. A wildcard (`*`) disables credentials (the
spec forbids combining them). Allowed methods: `GET, POST, PUT, PATCH, DELETE,
OPTIONS`. Allowed headers: `Accept`, `Authorization`, `Content-Type`,
`X-Correlation-ID`, `X-Requested-By`.

### Correlation IDs
Send `X-Correlation-ID` to trace a request across logs; it is echoed back in the
response. It is kept only if it is 1 to 128 characters of `A-Za-z0-9._:-` (a UUID, a ULID or
similar); any other value, like a missing header, is replaced by a generated UUID. The request is
never refused for it.

### Security headers
The server sets `X-Content-Type-Options`, `X-Frame-Options`,
`Content-Security-Policy`, and (under HTTPS) `Strict-Transport-Security`.

### Health & version
`GET /health`, `/health/liveness`, `/health/readiness`, `/version` are available
on both routers as JSON. `/version` (also served as `/api/version`) is public and returns the
build of the running binary:

```json
{
  "version": "v1.4.0",
  "commit": "85218d0",
  "branch": "main",
  "build_time": "2026-09-29T09:12:44Z",
  "go_version": "go1.27.5"
}
```

`version`, `commit`, `branch` and `build_time` are stamped at build time (`dev`, `none` and
`unknown` when built without the Makefile); `go_version` is the Go toolchain that compiled the
binary, read from the binary itself.

---

## 11. Quick Reference — Endpoint Index

**OAuth router (8080)**

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| GET | `/.well-known/openid-configuration` | — | Discovery |
| GET | `/.well-known/jwks.json` | — | JWKS |
| GET | `/oauth/authorize` | session | Authorization (HTML) |
| POST | `/oauth/authorize` | — | Login/consent submit |
| POST | `/oauth/token` | client | Token issuance/refresh |
| GET/POST | `/oauth/userinfo` | Bearer | UserInfo |
| POST | `/oauth/introspect` | client | Introspection |
| POST | `/oauth/revoke` | Bearer/client | Revocation |
| GET/POST | `/oauth/logout` | optional | End session |
| POST | `/api/auth/signup` | — | Register |
| GET | `/api/auth/verify-email` | — | Verify email |
| POST | `/api/auth/login` | — | JSON login |
| POST | `/api/auth/refresh` | — | JSON refresh |
| POST | `/api/auth/logout` | Bearer | JSON logout |
| POST | `/api/auth/request-password-reset` | — | Request reset |
| POST | `/api/auth/reset-password` | — | Reset |
| GET/POST | `/api/auth/invite` | — | Validate / accept invite |
| POST | `/api/auth/magic-link/verify` | — | Verify magic link |
| GET | `/api/userinfo` | Bearer | Current user |
| GET/PUT/PATCH | `/api/profile` | Bearer | Profile self-service |
| GET/POST | `/api/profile/mfa`, `/api/profile/mfa/{enroll,confirm,disable,recovery-codes}` | Bearer | TOTP self-service; the posts are rate-limited per user (`429`). `confirm` answers `200` with the first `recovery_codes` (since v1.16.1; `204` if they could not be generated). `disable` needs the password and a code; each wrong one counts toward the account lockout (`403` once locked). `recovery-codes` replaces the codes; under `MFA_RECOVERY_CODES_REVERIFY_MODE=enforce` it needs `{"password","code"}` too, checked as for `disable` (`400` without, `401` when wrong) |
| GET/POST | `/auth/{login,signup,forgot-password,reset-password,verify-email,invite}` | — | Hosted pages (HTML) |
| GET/POST | `/account/security` | — | Hosted MFA page (`ACCOUNT_SECURITY_PAGE=on`) |
| GET | `/health`, `/health/{liveness,readiness}`, `/version`, `/api/version` | — | Health & build |

**Admin router (8081)**

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| POST | `/api/admin/login` | — | Admin login (deprecated) |
| POST | `/api/admin/{change-password,elevate}` | global admin | Password change, step-up |
| * | `/api/admin/webhooks/**` | global admin | Outbound webhooks |
| * | `/api/admin/policy/**` | superadmin | Policy administration |
| * | `/api/admin/apps/**` | global admin | App management |
| * | `/api/admin/users/**` | global admin | User management |
| * | `/api/admin/{dashboard,security,alerts,reports,logs,…}` | global admin | Ops |
| * | `/api/apps/{app_id}/users/**` | app admin | App-scoped users |
| GET | `/api/apps/{app_id}/logs` | app admin | App activity logs |
| POST | `/api/apps/{app_id}/service/users` | service account | M2M create user |
| GET | `/api/apps/{app_id}/service/users/{user_id}` | service account | M2M member look-up |
| PATCH | `/api/apps/{app_id}/service/users/{user_id}` | service account | M2M member profile update |
| POST | `/api/apps/{app_id}/service/magic-link` | service account | M2M magic link |
| POST | `/api/apps/{app_id}/service/policy/decide` | service account | A4 policy decision for the app's user |
| GET | `/metrics`, `/health`, `/version` | — | Prometheus, health & build |
</content>
</invoke>
