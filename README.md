# Identity Server

Central OpenID Connect / OAuth 2.0 identity provider (ASP.NET Core 8, OpenIddict 5, EF Core, SQL Server) for
multiple applications, with an administration panel and a management REST API.

## What it does

| Capability | Where |
|---|---|
| **Single sign-on** for many apps: authorization-code flow + PKCE S256 (mandatory), refresh tokens, RP-initiated logout | `/connect/authorize`, `/connect/token`, `/connect/userinfo`, `/connect/endsession` |
| **Single sign-out**: OIDC Back-Channel Logout notifies every app of the browser session and revokes its tokens | `/connect/endsession`, per-app `backchannel_logout_uri` |
| **Two-step sign-in**: required for administrators, optional for every user (QR code for an authenticator app, TOTP, recovery codes; `amr` in ID tokens) | `/Account/Security` (user opts in), `/Account/EnrollAuthenticator`, `/Account/LoginWith2fa` |
| **Devices without a browser** (TVs, POS terminals, CLIs): device authorization grant, RFC 8628 | `/connect/device`, `/connect/verify` |
| **Service-to-service** auth: `client_credentials` with per-client scopes and audiences (`aud`) | `/connect/token` |
| Discovery + JWKS so every API validates tokens offline | `/.well-known/openid-configuration`, `/.well-known/jwks` |
| Token introspection (RFC 7662) + revocation (RFC 7009) | `/connect/introspect`, `/connect/revocation` |
| **Admin panel**: applications, users, roles, scopes, audit log | `/admin` |
| Management REST API (same capabilities, JSON, RFC 9457 errors) | `/api/v1/*` (Swagger in non-production) |
| Self-service: profile, change password, forgot/reset password | `/api/v1/me`, `/api/v1/password/*` |
| Health probes | `/health/live`, `/health/ready` |

### Standards

The protocol surface follows OAuth 2.1 / RFC 9700 (OAuth 2.0 Security BCP), OpenID Connect Core, Discovery, RP-Initiated Logout and
Back-Channel Logout, RFC 8628 (device grant), using OpenIddict's standard pipeline.
Supported grants: `authorization_code` (+ PKCE, S256 only), `refresh_token`, `client_credentials`, `urn:ietf:params:oauth:grant-type:device_code`.
The resource-owner **password** and **implicit** grants are not supported. Token and error responses carry only the standard
RFC 6749 / OIDC fields, with real HTTP status codes. Clients should read every endpoint from the discovery document rather than hard-coding paths.

### Registering an application

1. Sign in to `/admin` -> **Applications** -> **Register application** (or `POST /api/v1/clients`).
2. Pick the type: *confidential* (backend, gets a secret shown **once**) or *public* (SPA/mobile, PKCE only).
3. Choose grant types, scopes and exact redirect URIs. Disable or rotate the secret at any time; disabling revokes its tokens.
4. In each **API** that accepts tokens: validate the JWT with the discovery/JWKS, check `iss`, `aud` (the scope's *resource*) and `scope`.
   Define APIs as **Scopes** with a *resource* name, e.g. scope `payments.read` -> resource `payments-api`.

## Configuration (secrets never go in the repo)

Everything is strongly typed and validated at start-up; a mis-configured instance refuses to boot.
Settings come **only** from `appsettings.json` plus `appsettings.Development.json` (Development) or `appsettings.Production.json` (Production):
the app reads nothing from environment variables or user secrets. Secrets therefore live in the environment's settings file, which is git-ignored,
must never be committed, and is `root:identityserver` mode `640` on a server. Placeholders in this repo are `[LIKE_THIS]`; the server refuses to start while a
secret or host name still contains one.

| Setting (JSON path) | Purpose |
|---|---|
| `ConnectionStrings:DefaultConnection` | SQL Server. Use a **dedicated least-privilege login, not `sa`**, with `Encrypt=True`. |
| `TokenServer:SigningCertificatePath` / `SigningCertificatePassword` | RSA PFX that signs tokens. Create with `scripts/New-SigningCertificate.ps1` (self-signed, fine for token signing) or use a CA-issued certificate valid for at least a year ([docs/deployment.md](docs/deployment.md)). Development needs none: it uses an in-memory key that disappears on restart. Keep it **outside the web root**. |
| `TokenServer:EncryptionKey` | Base64 256-bit key (`scripts/New-EncryptionKey.ps1`). |
| `TokenServer:Issuer` | Public HTTPS URL, e.g. `https://[IDENTITY_HOSTNAME]/` |
| `BootstrapSuperAdmin:Email` / `Mobile` / `Password` | Creates THE super administrator (the only account that can create admins) when none exists. Remove the section afterwards. |
| `Security:AllowedOrigins` | CORS allow-list for browser apps (empty = no cross-origin access). |
| `Security:KnownProxies` / `KnownNetworks` | Trusted reverse proxies for `X-Forwarded-*`. |
| `Security:SessionIdleMinutes` | Sign-in session (admin panel and SSO) ends after this many idle minutes; activity renews it. Default 15; Production refuses more (PCI-DSS 8.2.8). |
$&| `Security:TotpWindowSteps` | Clock-drift tolerance for authenticator codes, in 30-second steps either side of now. Default `1`; Production refuses more than `2`. Each code is accepted only once (replay guard). |
| `AllowedHosts` | Public host name(s). |
| `Database:MigrateOnStartup` | `true` only in dev/staging. Production: apply the generated `migrations.sql` (CI artifact). |

Outside `Development`/`Testing` the server **will not start** without a signing certificate and encryption key, unless you explicitly set
`TokenServer:AllowEphemeralSigningKey` to `true` (an in-memory signing key: every restart invalidates all issued tokens; a warning is logged on every start).

## Run locally

```powershell
cd src/IdentityServer.Web
dotnet run --launch-profile http
```

Development reads `appsettings.Json` + `appsettings.Development.json` (git-ignored, create it locally - see below), uses ephemeral
signing keys (tokens do not survive a restart) and Swagger. Open `http://localhost:5000/admin`.

**MCP servers, agents and connectors (for example Claude):** register them with `applicationType: mcp` (or `agent`). An `mcp`
application starts with only the baseline scopes `openid` + `mcp:connect`; tool access is allowed afterwards per application
(Applications -> Edit) and per role (Roles -> Permissions), and a user receives a scope only when **both** allow it. See
[docs/mcp-onboarding.md](docs/mcp-onboarding.md) for the full flow, what the MCP server must validate, and troubleshooting.

### Roles and permissions

| | **superadmin** | **admin** | **user** |
|---|---|---|---|
| How many | **Exactly one**, seeded at first start | Any number, **created only by the super administrator** | Any number |
| Create / edit / delete **admins** | yes | no (cannot even see them) | no |
| Create / manage ordinary **users** (create, edit, activate, unlock, reset password, delete) | yes | yes | no |
| Applications (OAuth clients), scopes, roles | yes | no | no |
| Audit log | yes | no | no |
| Admin panel | everything | dashboard + Users | no access |
| Own profile / change password | yes | yes | yes |

Rules that hold everywhere (panel and REST API), because they are enforced in the services, not just hidden in the UI:

- nobody can create, promote or demote to `superadmin`; the super administrator cannot be deleted, deactivated or lose the role;
- only the super administrator can grant the `admin` role, and only they can modify admin accounts;
- an admin sees and manages ordinary users only; other admins and the super administrator are invisible to them (HTTP 404) and untouchable (HTTP 403);
- service clients with the `identity.manage` scope act as the platform automation: they can manage everything except the super administrator account.
- a role alone never opens the management API: a user token also needs `identity.manage`, which only confidential applications explicitly granted it can request, and only administrators ever receive.
- outside Development the server refuses to start with insecure settings (plain-HTTP tokens, missing https `Issuer`, `AllowedHosts: *`, Swagger in Production, lockout/password below PCI-DSS 8.3.4/8.3.6, a session idle limit above 15 minutes per PCI-DSS 8.2.8).
- set `Security:DataProtectionCertificatePath` (+ `Security:DataProtectionCertificatePassword`) to a dedicated certificate so the cookie key ring stored in the database is encrypted at rest.

### First start: what gets created automatically

On every start the app applies migrations (Development only) and seeds, **only if missing**:

- roles `superadmin`, `admin` and `user`
- the `identity.manage` scope plus anything under `Seed:Scopes`
- **one super administrator**, but only when none exists yet, from the `BootstrapSuperAdmin` settings (never an admin: admins are created later by the super administrator)

`appsettings.Development.json` (local, git-ignored) for a ready-to-run dev setup:

```json
{
  "ConnectionStrings": { "DefaultConnection": "[YOUR_DEV_CONNECTION_STRING]" },
  "TokenServer": { "AllowInsecureTransport": true },
  "Security": { "RequireHttps": false, "EnableSwagger": true },
  "Database": { "MigrateOnStartup": true, "SeedOnStartup": true },
  "BootstrapSuperAdmin": {
    "Name": "Administrator",
    "Email": "[ADMIN_EMAIL]",
    "Mobile": "[ADMIN_MOBILE]",
    "Password": "[STRONG_DEV_PASSWORD]"
  }
}
```

In **Production** there is deliberately no default account: fill in the `BootstrapSuperAdmin` section of `appsettings.Production.json` for the first
start only (password >= 12 chars, upper/lower/digit/symbol), then delete the section. Without it the app starts but logs a warning and the admin panel is unreachable.
Sign in with the email **or** the mobile number.

### Docker

```powershell
copy deploy/appsettings.Docker.example.json secrets/appsettings.Production.json   # fill in every [PLACEHOLDER]
copy deploy/.env.example deploy/.env      # SQL Server's own admin password only
./scripts/New-SigningCertificate.ps1 -OutFile secrets/signing.pfx
docker compose -f deploy/docker-compose.yml up --build
```

The container runs in the `Production` environment and mounts `secrets/appsettings.Production.json` as its only source of settings (no environment variables).
It serves plain HTTP on 5010, bound to `127.0.0.1` on the host: put a TLS-terminating reverse proxy in front of it ([docs/deployment.md](docs/deployment.md), nginx).
It runs as a non-root user with a read-only filesystem.

### Production on a Linux server

Run the app on HTTP at `127.0.0.1` behind nginx (which terminates TLS), under systemd, with all settings and secrets in `appsettings.Production.json` and a self-signed or CA-issued
token-signing certificate: see [docs/deployment.md](docs/deployment.md) and the ready-made files in `deploy/`.
Protocol and API reference: [docs/endpoints.md](docs/endpoints.md).

### Which settings file is used

| Environment | Files loaded (later wins) |
|---|---|
| Development | `appsettings.json` -> `appsettings.Development.json` (git-ignored, local only) |
| Production | `appsettings.json` -> `appsettings.Production.json` (git-ignored, on the server only) |

Environment variables and user secrets are **not** read. The environment name picks the file: `Production` is the default; pass `--environment Development`
(or use the IDE launch profile) for development. Because secrets live in these files, never commit them and keep the server copy readable only by the service user.

## Database

```powershell
dotnet tool restore
dotnet ef migrations script --idempotent --project src/IdentityServer.Infrastructure --startup-project src/IdentityServer.Web --output migrations.sql
```

Add a migration after changing the model:

```powershell
dotnet ef migrations add [MigrationName] --project src/IdentityServer.Infrastructure --startup-project src/IdentityServer.Web --output-dir Persistence/Migrations
```

Review and apply `migrations.sql` with a privileged account during the release. The application account only needs
`db_datareader` + `db_datawriter` (grant example for IIS: `CREATE USER [IIS APPPOOL\IdentityServer] FOR LOGIN [IIS APPPOOL\IdentityServer]; ALTER ROLE db_datareader ADD MEMBER ...; ALTER ROLE db_datawriter ADD MEMBER ...;`).

## Security design

- **PKCE required** for all code flows; exact-match redirect URIs (https, or http on loopback only); no wildcards.
- **Brute-force protection**: lockout after 5 failures (15 min) on every credential path, plus per-IP rate limits on token/login/reset endpoints.
- **Immediate revocation**: deactivating a user, changing/resetting a password, disabling a client or changing roles invalidates
  refresh tokens (security stamp) and revokes persisted tokens; the API validates token entries on every call.
- **Least privilege tokens**: scopes are granted only if requested *and* permitted for that client; personal data enters the ID token only with the matching scope.
- **No secret exposure**: password hashes/stamps never leave the server; client secrets are hashed and shown once; logs contain no bodies/queries/tokens.
- **Role hierarchy enforced in the services** (so neither the API nor the panel can bypass it) - see "Roles and permissions"; the super administrator cannot be deleted, deactivated or demoted; panel pages need the cookie session + role; antiforgery on all forms; strict CSP.
- **Audit trail** of every administrative and authentication event (who, what, from where, correlation id) at `/admin/audit` and `/api/v1/audit-logs`.
- **Operational**: structured JSON logs with correlation ids, health checks incl. signing-certificate expiry warning (30 days), token pruning job, persisted data-protection keys.

### Compliance notes (Bangladesh Bank ICT Security Guideline / PCI-DSS context)

This service stores **personal data** (name, email, mobile number): restrict DB access, encrypt the volume/backups, keep it in an
approved in-country environment, and define retention for `AuditLogs`. It stores **no card data**. Enforce MFA/IP allow-listing for admin access
at the proxy or via the roadmap items below, rotate the signing certificate before expiry, and review the audit log regularly.
Configure `IUserNotifier` with your SMS/email gateway for password-reset delivery and for two-step sign-in change notices (turned on, turned off, new recovery codes, reset by an administrator). The default implementation delivers nothing and never logs tokens or codes.

**Two-step sign-in hardening.** Each authenticator code works once (RFC 6238 section 5.2). The authenticator key and the recovery codes are encrypted at rest with Data Protection (bound to the user), so a database backup alone does not reveal them; keys stored in plain text by earlier versions are encrypted at the next start. Turning it on needs the password and a code. **Back up the data-protection certificate and key ring**: without them the stored keys cannot be decrypted and every user must have two-step sign-in reset.

## Architecture (SOLID)

```
src/IdentityServer.Application/     contracts only: DTOs, narrow service interfaces (ISP), Result type, options - no framework dependencies
src/IdentityServer.Infrastructure/  implementations (internal): Identity, Clients, Scopes, Auditing, Security, Seeding, Persistence/EF
src/IdentityServer.Web/             host: controllers (thin), OAuth grant strategies, middleware, admin panel (Razor Pages)
tests/IdentityServer.Tests/         unit + integration tests
deploy/  docs/  scripts/            Docker, documentation, helper scripts
```

Web -> Infrastructure -> Application: dependencies only point inward and the compiler enforces it. See [docs/architecture.md](docs/architecture.md)
for the full layout and a "where do I add...?" guide.

- **S**: one reason to change per class (e.g. `AuditWriter`, `ClientRules`, `ClientCredentialsGrantHandler`, `SecurityHeadersMiddleware`).
- **O**: new grant types = new `ITokenGrantHandler`; new seed data = new `IDataSeeder`; new notifier = new `IUserNotifier` - no edits to existing code.
- **L**: all implementations honour their interface contract via `Result`/`Error` instead of throwing for business errors.
- **I**: users are split into query / command / roles / password / profile interfaces; clients into query / command / access-policy.
- **D**: controllers, pages and handlers depend on abstractions; `Program.cs` is a composition root made of small extension modules.

## Migrating existing consumers

The non-standard compatibility surface has been **removed** (breaking change):

| Removed | Replacement |
|---|---|
| `/api/connect/*` | `/connect/*` (`logout` is now `endsession`, `revoke` is now `revocation`). Use the discovery document. |
| `grant_type=password` and `TokenServer:EnablePasswordFlow` | Authorization code + PKCE through the system browser (RFC 8252 for native/mobile apps); `client_credentials` for services. |
| `/api/Account/*` routes and the `{code,messages,data}` envelope | `/api/v1/*` (RFC 9457 problem details) and `/connect/userinfo` |
| Extra token-response fields (`code`, `messages`, `data`, `details`, `role`) and `TokenServer:LegacyResponseFields` | Standard RFC 6749 fields; roles are in the access token `role` claim and in userinfo (scope `roles`). |
| `asp_net_token` claim | Use the standard `jti` claim to identify a token. |
| PKCE `plain` | PKCE `S256` |

Existing applications registered with the `password` grant keep working for their other grants; the stale permission is dropped the next time
the application is saved. Default password policy is 12 characters; existing users are unaffected until they change their password. Email must be unique for new users.

## Postman collection

`docs/postman/` contains a ready-to-import collection **identity-server** and the environment **identity-server (local)**, ordered
the way an application calls the server: discover -> management token -> onboard an app -> sign users in (SSO with PKCE, service-to-service)
-> self-service -> administration. Import both files, fill the `[PLACEHOLDER]` variables (see the collection description) and run the folders
in order. The test scripts store tokens and one-time secrets in the environment, so do not share an exported environment.

## Tests

```powershell
dotnet test
```

Unit tests cover client rules; integration tests run the real pipeline (in-memory DB) including the full authorization-code + PKCE login, lockout,
revocation on deactivate/password-change, secret rotation, the discovery document's standard endpoint and grant set, and management-API authorization.

## Roadmap (not implemented yet)

WebAuthn/passkeys and opt-in MFA for ordinary users, pushed authorization requests (RFC 9126) and DPoP (RFC 9449) for FAPI 2.0 (need an
OpenIddict upgrade), email/phone confirmation flows, external identity providers (federation), per-client token lifetimes,
consent screen for third-party clients, refresh-token reuse alerts, key rollover with multiple signing keys, Redis-backed rate limiting for multi-instance deployments.
