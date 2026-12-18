# Endpoint reference and use cases

Who calls each endpoint, why, and what happens end to end. All values in examples are placeholders
(`[CLIENT_ID]`, `[CLIENT_SECRET]`, `[ACCESS_TOKEN]` ...). Never put real secrets in tickets, chats or screenshots.

## 1. The big picture

```mermaid
flowchart LR
    subgraph People
        EU["End user<br/>(browser / mobile)"]
        ADM["Super administrator / admin"]
    end
    subgraph Apps["Your applications"]
        WEB["Web app backend<br/>(confidential client)"]
        SPA["SPA / mobile app<br/>(public client, PKCE)"]
        SVC["Service or batch job<br/>(client_credentials)"]
        API["Resource APIs<br/>e.g. payments-api"]
    end
    OPS["Monitoring / load balancer / CI"]

    subgraph IDS["Identity Server"]
        direction TB
        OIDC["OIDC / OAuth<br/>/connect/*<br/>/.well-known/*"]
        LOGIN["Login pages<br/>/Account/*"]
        PANEL["Admin panel<br/>/admin/*"]
        MGMT["Management API<br/>/api/v1/*"]
        SELF["Self-service<br/>/api/v1/me, /api/v1/password/*"]
        HEALTH["Health<br/>/health/*"]
    end

    EU -->|"sign in (SSO)"| LOGIN
    EU --> WEB
    EU --> SPA
    WEB --> OIDC
    SPA --> OIDC
    SVC --> OIDC
    API -->|"validate tokens: JWKS or introspect"| OIDC
    ADM --> PANEL
    ADM --> MGMT
    SVC -->|"identity.manage scope"| MGMT
    EU --> SELF
    OPS --> HEALTH
```

## 2. Who may call what

| Caller | Credential | Reaches |
|---|---|---|
| Anyone (anonymous) | none | discovery, JWKS, `/Account/Login`, `/api/v1/password/*`, `/health/*`, `/assets/*` |
| Registered application | `client_id` + secret (confidential) or `client_id` + PKCE (public) | `/connect/token`, `/connect/authorize`, `/connect/endsession`, `/connect/revocation`, `/connect/introspect` (only if allowed) |
| End user | access token from a user sign-in | `/connect/userinfo`, `/api/v1/me*` |
| Super administrator or admin | cookie session with the `superadmin` or `admin` role | `/admin` and `/admin/users*`. Applications, scopes, roles and audit: **super administrator only** |
| Super administrator, or a trusted service | bearer token with the `identity.manage` scope: a service token (client_credentials), or a user token whose user also holds the `superadmin` role (or `admin` for `/users`). A role alone is **not** enough | `/api/v1/clients`, `/scopes`, `/roles`, `/audit-logs`. `/api/v1/users*` is also open to **admins**, limited to ordinary users |

Rate limiting (`auth` policy, per IP) applies to: all `/connect/*`, `/Account/Login`, `/api/v1/password/*`, `/api/v1/me/password`.

## 3. Protocol endpoints (OpenID Connect / OAuth 2.0)

Standards: OAuth 2.1 / RFC 9700, OpenID Connect Core 1.0, Discovery 1.0 (+ RFC 8414), RP-Initiated Logout 1.0, RFC 7662, RFC 7009.
Every path below is advertised by the discovery document, so client libraries only need the issuer URL.

| Method and path | Discovery key | Auth | Used by | Use case |
|---|---|---|---|---|
| `GET /.well-known/openid-configuration` | - | anonymous | OIDC client libraries, APIs | Discover every other endpoint, supported scopes/grants and signing algorithms at start-up. `scopes_supported` includes the API scopes defined here (for example `mcp:connect`), refreshed every 60 seconds; the administrators-only `identity.manage` is not advertised. |
| `GET /.well-known/oauth-authorization-server` | - | anonymous | MCP clients (e.g. Claude) | RFC 8414 location of the same metadata document (identical content to `openid-configuration`). Clients that only look here would otherwise fall back to guessing `/authorize`, `/token`, `/register`. |
| `GET /.well-known/jwks` | `jwks_uri` | anonymous | Resource APIs | Fetch the public signing keys so APIs verify JWT access tokens **offline** (cache them, no call per request). |
| `GET/POST /connect/authorize` | `authorization_endpoint` | user session (login cookie) | Web apps, SPAs, mobile apps (via the system browser) | Start single sign-on. Sends the user to the login page if they have no session, then returns an authorization **code** to the app's registered redirect URI. `response_type=code` only; PKCE `S256` is mandatory. Supports `prompt=none|login` and `max_age`. |
| `POST /connect/token` | `token_endpoint` | client auth (confidential) / PKCE (public) | Web apps, SPAs, services, mobile apps | Exchange a **code** (+ PKCE verifier) for tokens; **refresh** tokens; get a **service token** (`client_credentials`). |
| `GET/POST /connect/userinfo` | `userinfo_endpoint` | bearer user token | Apps after sign-in | Read the signed-in user's standard claims (`sub`, `name`, `preferred_username`, `email`, `email_verified`, `phone_number`, `phone_number_verified`, `role`) according to the granted scopes. |
| `GET/POST /connect/endsession` | `end_session_endpoint` | session; `id_token_hint` recommended | Apps (RP-initiated logout) | End the SSO session and redirect to a registered `post_logout_redirect_uri` (with `state`). Also performs **back-channel logout**: every app this browser session signed in to gets a signed logout token at its `backchannel_logout_uri`, and the session's tokens are revoked (OIDC Back-Channel Logout 1.0; `backchannel_logout_supported`, `backchannel_logout_session_supported`). |
| `POST /connect/device` | `device_authorization_endpoint` | client id (+ secret if confidential) | TVs, POS terminals, CLIs | **Device authorization grant** (RFC 8628): returns `device_code`, `user_code` and `verification_uri`. The device then polls `/connect/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`. |
| `GET/POST /connect/verify` | (`verification_uri`) | user session | The user, on any browser | Enter the code shown on the device, review the app and permissions, **Allow** or **Deny**. |
| `POST /connect/introspect` | `introspection_endpoint` | client auth (client must be allowed) | Resource APIs that cannot validate JWTs themselves | Ask the server whether a token is active and what it contains. |
| `POST /connect/revocation` | `revocation_endpoint` | client auth | Apps | Revoke a refresh/access token (e.g. on sign-out). |
| `POST /connect/par` | `pushed_authorization_request_endpoint` | client auth | Applications that want their sign-in request kept out of the browser | **Pushed Authorization Requests** (RFC 9126): the app posts the authorization parameters here and starts sign-in with the returned `request_uri`. Optional per application; can be made mandatory (`requirePushedAuthorization`). |
| `GET/POST /connect/consent` | - | user session + sealed ticket | The user | Approval screen for **third-party** applications (`requireConsent`): shows who asks for which permissions; **Allow** is remembered per user and application, **Deny** returns `access_denied`. Reached only from `/connect/authorize`. `prompt=consent` asks again, `prompt=none` answers `consent_required`. |

### Token endpoint grants

| `grant_type` | Typical caller | Notes |
|---|---|---|
| `authorization_code` | web app backend, SPA, mobile | Requires the code from `/authorize` and the PKCE `code_verifier`. Single use. |
| `refresh_token` | any app holding a refresh token (scope `offline_access`) | Re-checks the user on every use: deactivated users, changed passwords and role changes invalidate it. Rotated on each use. |
| `client_credentials` | services, batch jobs, other backends | No user. Gets only the scopes requested **and** granted to that client. `aud` comes from the scope's resource. |
| `urn:ietf:params:oauth:grant-type:device_code` | TVs, POS terminals, CLIs | RFC 8628. Answers `authorization_pending` until the user approves at `/connect/verify`, `access_denied` if they deny. |

ID tokens carry `auth_time` (when the user actually entered their password; `max_age` is measured from it), `sid` (the browser session, for
back-channel logout) and `amr` (RFC 8176: `pwd`, plus `otp` and `mfa` when a second factor was used).

Not supported (OAuth 2.1 / RFC 9700): `password` (resource-owner credentials) and the implicit flow. Any other `grant_type` returns
`400 unsupported_grant_type`. Mobile and desktop apps sign users in with `authorization_code` + PKCE through the system browser (RFC 8252),
which keeps the user's password on the identity server's login page only (email **or** mobile number; lockout after 5 failures).

## 4. Login pages

| Method and path | Auth | Used by | Use case |
|---|---|---|---|
| `GET/POST /Account/Login` | anonymous | End users (SSO) and admins | Interactive sign-in. Creates the SSO session cookie shared by all applications. Local `returnUrl` only. For administrators the password is only step one. |
| `GET/POST /Account/EnrollAuthenticator` | password step done | Administrators, first sign-in | **Two-step sign-in setup** (PCI-DSS 8.4.2): add the key to an authenticator app (RFC 6238 TOTP), confirm with a code, receive 10 one-time recovery codes. |
| `GET/POST /Account/LoginWith2fa` | password step done | Administrators | Enter the 6-digit code, or a recovery code. Wrong codes count towards the same lockout as wrong passwords. |
| `GET/POST /Account/Security` | signed-in session | **Any user** | **Optional two-step sign-in, chosen by the user.** Scan a QR code (or type the setup key) in an authenticator app, confirm with one code, save the 10 recovery codes (shown once). Turning it off needs the password plus a current code or recovery code and revokes the user's application sessions; new recovery codes need a current code. Administrators see it but cannot turn it off. Applications link users here. |
| `POST /Account/Logout` | session + antiforgery | Admin panel, users | Sign out of the server session, with the same back-channel logout as `/connect/endsession`. |
| `GET /Account/AccessDenied` | anonymous | Signed-in non-admins | Shown when someone without the `admin` or `superadmin` role opens `/admin`. |

## 5. Admin panel (`/admin`, cookie session, antiforgery on every form)

| Page | Use case |
|---|---|
| `/admin` | Dashboard. Super administrator: counts of applications/users/roles/scopes, failed sign-ins, recent activity. Admin: users only. |
| `/admin/clients` *(super admin only)* | List/search applications. Enable or disable (disable revokes all its tokens). Delete. |
| `/admin/clients/edit/{clientId?}` *(super admin only)* | **Register** an application (type, grants, scopes, redirect URIs) and see its generated secret **once**. Edit it. **Rotate** its secret. |
| `/admin/scopes`, `/admin/scopes/edit/{name?}` *(super admin only)* | Define permissions and their **audiences** (`aud`) so each API can check tokens are meant for it. |
| `/admin/users` | Search users. Activate/deactivate (revokes sessions), unlock, delete. Admins see ordinary users only. The super administrator row is protected. |
| `/admin/users/edit/{id?}` | Create/edit a user, assign roles, reset a password (revokes sessions). Only the super administrator can grant `admin`. `superadmin` is never offered. |
| `/admin/roles` *(super admin only)* | Create/delete roles (built-ins `superadmin`, `admin`, `user` are protected). `Permissions` opens `/admin/roles/permissions/{name}`: tick the API scopes the role may receive. |
| `/admin/audit` *(super admin only)* | Search who did what, from where, when: logins, failures, every admin change. |

## 6. Management REST API (`/api/v1`, JSON, RFC 9457 errors)

Auth: bearer token carrying the `identity.manage` scope. A **service** token (client_credentials) needs nothing else. A **user** token additionally needs the `superadmin` role (or `admin` for the **Users** endpoints, where admins can only act on ordinary users; other admins and the super administrator answer 404/403).

Why the scope is always required: every user access token carries the user's roles, so without it a super administrator's ordinary sign-in token for *any* application (and anyone that application passes it to) could administer this server. Only confidential applications explicitly granted `identity.manage` can request it, and it is silently dropped from tokens of users who are not administrators.

### Users

| Method and path | Use case |
|---|---|
| `GET /api/v1/users?page&pageSize&search` | Back-office user search; sync users into another system. |
| `GET /api/v1/users/{id}` | Fetch one user (never returns password hash). |
| `POST /api/v1/users/lookup` `{ "mobileNumber": "..." }` | Look a customer up by the mobile number they log in with. POST, so the number never appears in URLs or access logs. |
| `POST /api/v1/users` | Onboard a user from another system (enforces password policy, unique email/mobile, valid roles). |
| `PUT /api/v1/users/{id}` | Update name, email, mobile, status, package ids. |
| `PUT /api/v1/users/{id}/status` | Deactivate/reactivate (deactivation revokes all sessions at once). |
| `POST /api/v1/users/{id}/unlock` | Clear a lockout after verifying the customer. |
| `PUT /api/v1/users/{id}/roles` | Replace a user's roles (`superadmin` can never be assigned or removed; `admin` can only be granted by the super administrator). |
| `POST /api/v1/users/{id}/password` | Admin password reset (revokes sessions). |
| `POST /api/v1/users/{id}/mfa/reset` | Lost authenticator: turns two-step sign-in off, invalidates the old key and recovery codes, revokes sessions. The user sets up a new authenticator at next sign-in. Same hierarchy rules as other user changes. |
| `DELETE /api/v1/users/{id}` | Delete a user (cannot delete yourself or the super administrator). |

### Applications (clients)

| Method and path | Use case |
|---|---|
| `GET /api/v1/clients`, `GET /api/v1/clients/{clientId}` | Inventory of registered applications. Never returns secrets. |
| `POST /api/v1/clients` | Register an application programmatically. Response contains the generated secret **once**. |
| `PUT /api/v1/clients/{clientId}` | Security options (all optional, defaults keep today's behaviour): `authenticationMethod` (`client_secret`, `private_key_jwt` with a public `jsonWebKeySet`, or `none`), `requirePushedAuthorization`, `accessTokenLifetimeSeconds` (shorter-lived tokens for sensitive applications; `0` resets), `requireConsent`. Also: Change redirect URIs, grants, scopes, the optional `backchannelLogoutUri` (https) and `applicationType` (`web`, `spa`, `mobile`, `mcp`, `agent`, `service`, `device`; omitted on update keeps the current type). Registering an `mcp` application adds the baseline scopes `openid` and `mcp:connect` automatically. |
| `POST /api/v1/clients/{clientId}/secret` | Rotate the secret (old one stops immediately). |
| `PUT /api/v1/clients/{clientId}/status` | Kill switch: disable/enable an application. |
| `DELETE /api/v1/clients/{clientId}` | Remove an application and its tokens. |

### Scopes, roles, audit

| Method and path | Use case |
|---|---|
| `GET/POST /api/v1/scopes`, `GET/PUT/DELETE /api/v1/scopes/{name}` | Manage permissions and audiences. `identity.manage` is protected. |
| `GET/POST /api/v1/roles`, `GET/DELETE /api/v1/roles/{name}` | Manage roles. |
| `GET/PUT /api/v1/roles/{name}/permissions` | The API scopes a role may receive in a user token. `PUT` replaces the whole set (`{"scopes":[...]}`, empty list = all off); standard OpenID scopes, `mcp:connect` and `identity.manage` cannot be listed (they are not role-controlled), the `superadmin` role cannot be limited. Audited as `role.permissions.update`. Applied whenever a user token is issued or refreshed: a user gets an API scope only if one of their roles allows it. |
| *Revocation is targeted* | When a scope is removed (from a role here, or from an application at `PUT /api/v1/clients/{id}`), only the sign-ins that were granted that scope end: members of the same role, or users of the same application, who never held it stay signed in, and so do members another of whose roles still grants it. Role change: access tokens only (the refresh token keeps working and renews with the narrower set). Application scope change: access and refresh tokens. Removing a grant type or endpoint still ends every session of the application. Sign-ins with no recorded grant (device flow, service tokens) cannot be matched to a scope and are revoked to be safe. |
| `GET /api/v1/audit-logs?action&actor&success&page` | Pull the audit trail into a SIEM or for compliance review. |

### Self-service and recovery

| Method and path | Auth | Use case |
|---|---|---|
| `GET /api/v1/me`, `PUT /api/v1/me` | any **user** access token | "My profile" screens in any application. Client (service) tokens get 403. |
| `POST /api/v1/me/password` | any user access token | Change own password (needs current password; revokes other sessions). |
| `POST /api/v1/password/forgot` | anonymous, rate limited | Start recovery. Always returns 202 so attackers cannot discover which accounts exist. |
| `POST /api/v1/password/reset` | anonymous, rate limited | Finish recovery with the delivered token and a new password. |

## 7. Operations

| Method and path | Auth | Used by | Use case |
|---|---|---|---|
| `GET /health/live` | anonymous | Docker / orchestrator liveness | Process is up. |
| `GET /health/ready` | anonymous | Load balancer, CI deploy check | Database reachable and signing certificate valid (warns 30 days before expiry). |
| `GET /swagger` | non-production only | Developers | Interactive API explorer. |

## 8. Flows end to end

### 8.1 Single sign-on for a web application (authorization code + PKCE)

```mermaid
sequenceDiagram
    autonumber
    actor U as User (browser)
    participant A as Web app
    participant I as Identity Server
    participant P as Resource API

    U->>A: open a protected page
    A-->>U: 302 to /connect/authorize (client_id, redirect_uri, code_challenge, scope, state)
    U->>I: GET /connect/authorize
    I-->>U: 302 to /Account/Login (no SSO session yet)
    U->>I: POST /Account/Login (email or mobile + password)
    I-->>U: session cookie, 302 back to /authorize
    U->>I: GET /connect/authorize
    I-->>U: 302 to redirect_uri with code and state
    U->>A: GET /callback?code=...
    A->>I: POST /connect/token (code + code_verifier)
    I-->>A: access_token, id_token, refresh_token
    A->>I: GET /connect/userinfo (Bearer access_token)
    I-->>A: sub, name, email, roles
    A->>P: call API with Bearer access_token
    P->>I: GET /.well-known/jwks (cached)
    P-->>A: data
    Note over U,I: A second application now signs the user in with no password prompt, because the SSO cookie already exists.
```

### 8.2 Service to service (`client_credentials`)

```mermaid
sequenceDiagram
    autonumber
    participant S as Batch job / backend
    participant I as Identity Server
    participant P as payments-api

    S->>I: POST /connect/token (grant_type=client_credentials, client auth, scope=payments.read)
    I-->>S: access_token (aud=payments-api, scope=payments.read)
    S->>P: GET /payments (Bearer access_token)
    P->>I: GET /.well-known/jwks (cached, then verify offline)
    P->>P: check iss, aud, exp and scope payments.read
    P-->>S: 200 data
    Note over S,I: Requesting a scope the client was not granted fails with invalid_scope.
```

### 8.3 Mobile app: sign-in through the system browser, refresh, sign-out (RFC 8252)

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant M as Mobile app (public client)
    participant B as System browser
    participant I as Identity Server

    U->>M: tap "sign in"
    M->>B: open /connect/authorize (response_type=code, code_challenge S256, scope=openid offline_access, state)
    B->>I: GET /connect/authorize
    I-->>B: login page (email or mobile + password; 5th failure locks the account)
    B->>I: POST /Account/Login
    I-->>B: 302 to the app's redirect URI (claimed https link or private-use scheme) with code and state
    B->>M: code
    M->>I: POST /connect/token (grant_type=authorization_code, code, code_verifier)
    I-->>M: access_token (10 min), id_token, refresh_token (7 days)
    M->>I: POST /connect/token (grant_type=refresh_token)
    I-->>M: new access_token and rotated refresh_token
    U->>M: sign out
    M->>I: POST /connect/revocation (refresh_token)
    M->>B: open /connect/endsession (id_token_hint, post_logout_redirect_uri)
    I-->>B: SSO session ended, 302 to post_logout_redirect_uri
```

### 8.4 Onboarding a new application

```mermaid
sequenceDiagram
    autonumber
    actor Ad as Super administrator
    participant I as Identity Server
    participant N as New application
    participant P as New API

    Ad->>I: /admin/scopes - create scope orders.read with resource orders-api
    Ad->>I: /admin/clients - register application (type, grants, scopes, redirect URIs)
    I-->>Ad: client secret shown once
    Ad->>N: store client id and secret in the app's secret store
    Ad->>P: configure issuer, audience orders-api, JWKS discovery
    N->>I: sign users in (8.1) or get service tokens (8.2)
    N->>P: call with Bearer token
    P-->>N: data
    Note over Ad,I: The same steps work through POST /api/v1/scopes and POST /api/v1/clients for automation.
```

### 8.5 Forgot and reset password

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant A as Any application
    participant I as Identity Server
    participant G as SMS / email gateway

    U->>A: tap "forgot password"
    A->>I: POST /api/v1/password/forgot (identifier)
    I-->>A: 202 Accepted (same answer whether the account exists or not)
    I->>G: send reset token to the registered contact
    G-->>U: message with token
    U->>A: enter token and new password
    A->>I: POST /api/v1/password/reset (identifier, token, new password)
    I-->>A: 204 No Content (all old sessions revoked)
```

### 8.6 Deactivating a user takes effect immediately

```mermaid
sequenceDiagram
    autonumber
    actor Ad as Super administrator or admin
    participant I as Identity Server
    participant A as Application
    participant P as Server's own API

    Ad->>I: /admin/users - Deactivate (or PUT /api/v1/users/{id}/status)
    I->>I: mark inactive, rotate security stamp, revoke stored tokens, write audit entry
    A->>I: POST /connect/token (refresh_token)
    I-->>A: 400 invalid_grant (user no longer allowed)
    A->>I: GET /connect/userinfo (old access token)
    I-->>A: 401 invalid_token
    Note over P: Tokens for this server's own endpoints are rejected at once. Other APIs honour the token until it expires (max 10 min) unless they use introspection.
```

## 9. Where it lives in the code

| Area | Code |
|---|---|
| OIDC endpoints | `src/IdentityServer.Web/Controllers/Connect/ConnectController.cs` |
| Grant strategies | `src/IdentityServer.Web/OAuth/GrantHandlers.cs` |
| Management API | `src/IdentityServer.Web/Controllers/V1/*.cs` |
| Admin panel and login | `src/IdentityServer.Web/Pages/**` |
| Business logic | `src/IdentityServer.Infrastructure/{Identity,Clients,Scopes,Auditing}` behind `src/IdentityServer.Application/Abstractions/Services.cs` |

## 10. Roles at a glance

```mermaid
flowchart TB
    SA["superadmin<br/>exactly one, seeded at first start"]
    AD["admin<br/>created only by the super administrator"]
    US["user<br/>ordinary account"]
    SA -->|"creates and manages"| AD
    SA -->|"creates and manages"| US
    AD -->|"creates and manages"| US
    SA ---|"also: applications, scopes, roles, audit log"| PLAT["Platform settings"]
```
