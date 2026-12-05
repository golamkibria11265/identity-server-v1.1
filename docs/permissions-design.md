# Permissions design: applications, roles and MCP tools (DRAFT for review)

Status: proposal. No code has been changed. Principle: **use the OAuth 2.1 / OIDC / MCP standards as they are; add the
smallest possible amount of custom code.**

## 1. What exists today (verified in code)

| Area | Current behavior |
|---|---|
| Token format | JWT access tokens, signed, not encrypted (`DisableAccessTokenEncryption`), validated offline via JWKS |
| Lifetimes | Access 10 min, ID 10 min, refresh 7 days (`TokenServerOptions`, configurable) |
| Flows | Authorization code + PKCE (S256 only), client credentials, refresh token, device code. No password/implicit grant |
| Client permissions | OpenIddict permissions, including `scp:<scope>` per client (`ClientRules.ApplyPermissions`) |
| Enable/disable app | `Enabled` flag, checked on `/connect/token` and `/connect/authorize` (`IClientAccessPolicy`) |
| Narrowing an app's scopes | Revokes that app's sessions immediately (`ClientCommandService.UpdateAsync`) |
| Role change | Rotates the security stamp, which rejects outstanding refresh tokens |
| Scopes to token | `UserPrincipalFactory.CreateAsync` (called on code AND refresh) |
| Audience | From scope -> resources mapping (`ResolveResourcesAsync`) |
| Consent | `ConsentType.Implicit`: no consent screen |
| Registration | RFC 7591 dynamic registration at `/connect/register` (when enabled) |
| Library | OpenIddict 5.8.0 |

## 2. Standard parts (no custom code)

- Permissions are **scopes** named `resource:action`, e.g. `orders:read`, `mcp.crm:search`.
- An application's allowed permissions are its **client scope permissions** (already built).
- A tool needs a scope; the resource server (MCP server) checks `scope` and `aud` in the JWT. A missing scope returns
  `403` + `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."` (RFC 6750).
- PKCE, exact redirect URIs, refresh rotation, revocation (RFC 7009), discovery (RFC 8414), dynamic registration (RFC 7591).
- Custom roles use the existing ASP.NET Identity role table.
- Revocation delay: signed JWT, 10 min max. Introspection (RFC 7662, existing) only for critical tools.

## 3. The only custom parts

1. **`RolePermission` table** (role, scope). A row means the role may receive that scope. Absent row = off.
2. **Client property `application_type`** (web, spa, mobile, mcp, agent, service, device), stored in the client's
   properties like `backchannel_logout_uri`. Picks default grants and baseline scopes.
3. **Scope intersection in `UserPrincipalFactory`**: granted = requested ∩ client's allowed ∩ role-allowed (consent is implicit, so no consent term).
   Because that factory also runs on refresh, a changed role mapping applies on the next refresh without extra code.
4. **Two admin screens**: application x scope and role x scope grids, over the data above. Every change is audited
   with the existing audit writer.

Not added: custom check endpoint, custom SDK, permission catalog table (OpenIddict scope already has name, description,
resources), per-scope enabled flag, approval workflow, expiring grants.

## 4. Behavior you asked for

| Requirement | How |
|---|---|
| Application on/off | Existing `Enabled` flag |
| Permission on/off per application | Add/remove the `scp:` permission on the client; removal revokes its sessions now |
| Permission on/off per role | Add/remove a `RolePermission` row; applies at next token/refresh; bulk revoke optional |
| MCP app starts with baseline only | `application_type = mcp` baseline = `openid`, `mcp:connect`. Tool scopes added later by an admin |
| Checked when Claude uses a tool | MCP server validates JWT signature, `aud`, expiry, tool scope on each call |
| Machine apps (agents, services) | `client_credentials`; scopes = client's allowed list only (no role step) |

## 5. Findings and gaps to decide

1. **Consent stays implicit (DECIDED).** No consent screen is added. Because there is no per-user consent, access is
   controlled entirely by the admin-managed allowed lists: effective scopes = requested ∩ client's allowed ∩ role-allowed.
   Consequence: a dynamically registered client (Claude connector) gets only the scopes an admin has allowed for it, so
   the registration allowlist (item 4) and the baseline-only rule are the controls that matter. Revisit if third-party
   clients outside your control are ever allowed to self-register.
2. **RFC 8707 resource indicators.** MCP's authorization spec expects the `resource` parameter and audience binding. Today
   audience comes from scope -> resource mapping. VERIFIED in the local OpenIddict.Server 5.8.0 package: the request model
   carries a "resource" parameter, but there is no server handler that validates or applies it (the only resource logic is
   `InferResources`, from audience claims). So `resource=` is parsed but not enforced. Options: (a) keep scope -> resource
   audience mapping, which already yields a correct `aud` for MCP servers (recommended, no custom code); (b) upgrade
   OpenIddict to a release with native RFC 8707 support, after checking its release notes. Decide before phase 3.
3. **RFC 9728 Protected Resource Metadata** is published by each MCP server, not by this server. We document it and point
   the authorization-server metadata at it.
4. **Dynamic registration scope policy.** `Registration:AllowedScopes` must contain only the baseline, never tool scopes.
5. **Revoke on role-mapping change.** Refresh re-evaluates scopes, so no stale refresh scopes; existing access tokens live
   at most 10 minutes. Keep it; do not add custom revocation unless the window is judged too long.

## 6. Build order

Phase 5 (hardening) is DONE for what could be checked here: (1) an independent read-only security review of the permission changes
found no exploitable issue (all user-token paths, `identity.manage`, case sensitivity, role-permission editing, the Razor page,
`application_type`, `mcp:connect`); (2) the migrations were applied to an empty SQL Server LocalDB database and the new table was
verified (composite key, byte-wise scope collation so `Read` and `read` are separate, cascade delete from `AspNetRoles`, index on
scope), then the database was dropped. NOT done: a load test, and applying the migration to a copy of a real existing
database (`ProductionHardening` and `AddRolePermissions` are additive and guarded, but back up before production).
Token issuance costs one extra indexed query (RolePermissions joined to AspNetRoles by normalized name) per sign-in, device approval
and refresh.

Phase 4 is DONE (not committed): [mcp-onboarding.md](mcp-onboarding.md) (admin steps, what an MCP server must validate, RFC 9728
metadata, troubleshooting), Postman requests 2.8 (register an MCP app), 6.19a/6.19b (read and set a role's permissions), README
link, and `McpConnectorFlowTests` (connector self-registers with the connect scope only; an admin later allows a tool scope; only a
user whose role allows it receives it). Finding recorded in the guide: the generic `mcp:connect` has no audience, so each MCP server
should have its own role-controlled connect scope carrying that server's audience.

Phase 3 is DONE (not committed): role permissions are applied to user tokens. Rules, in `ScopeEntitlements.EffectiveUserScopes`:

| Scope kind | Who receives it |
|---|---|
| Standard OpenID scopes, `mcp:connect` | Every signed-in user (not role-controlled) |
| `identity.manage` | `superadmin` and `admin` only (its own rule, unchanged) |
| Any other API scope | A user whose role has a `RolePermissions` row for it; the single `superadmin` is not limited |
| Client credentials (no user) | Application's allowed scopes only; no role step |

- Evaluated on every code redemption, device approval AND refresh (`UserPrincipalFactory`), so a role change applies at the next refresh.
- A scope that is not allowed is left out of the token (RFC 6749 §3.3) instead of failing the sign-in. Audiences (`aud`) are resolved
  from the scopes actually granted, not from the requested ones.
- **Deny by default.** A user whose roles hold no rows gets only the open scopes. Before deploying this to a system that already
  issues API scopes to users, grant those scopes to the roles first (Roles -> Permissions), or those users will lose them.
- MCP applications (`application_type = mcp`) are registered with the baseline `openid` + `mcp:connect` added automatically.
  `mcp:connect` is a protected, seeded scope; it carries no audience, so name each MCP server's own scopes (with that server's
  audience) in the application's allowed scopes for tool access.
- Known OpenIddict 5.8 behavior: on refresh, the audience of the old token is carried over even when its scope was removed. The
  scope (the permission) is correctly removed, so resource servers MUST authorize on `scope`, not on `aud` alone.
  Removing a permission does not revoke sessions; access tokens live at most 10 minutes (`TokenServer:AccessTokenMinutes`).

Phase 2 is DONE (not committed): role permission service, `GET/PUT /api/v1/roles/{name}/permissions`, admin page `/admin/roles/permissions/{name}`, audit `role.permissions.update`. Custom roles already existed. The application scope grid is the existing client edit page.

Phase 1 is DONE (not committed): `RolePermissions` table + migration `AddRolePermissions`, `application_type` client property
with validation rules (`ClientRules.ApplicationTypeProblems`), and tests. Decision: Option A, scope-based audience.

1. Verify OpenIddict version/`resource` support and finalize this document.
2. Schema: `RolePermission`, `application_type` property, migration, tests.
3. Token issuance: intersection in `UserPrincipalFactory`, baseline per type (consent stays implicit).
4. Admin grids and management API; audit entries.
5. MCP onboarding guide (Claude connector), Postman and docs.
6. Hardening: security review, tests for each rule, load test.
