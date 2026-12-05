# Onboarding an MCP server (Claude connector) and controlling its permissions

This guide is for the administrator who connects an **MCP server** to this identity server so that an agent such as Claude can
use it, and who then controls who may use which tool. Design background: [permissions-design.md](permissions-design.md).
All values in angle brackets or `[PLACEHOLDER]` form are yours to fill in; never paste real secrets into tickets or chat.

## 1. Who does what

| Party | Role |
|---|---|
| **This identity server** | Authorization server. Signs users in, decides which scopes a token carries, publishes the signing keys. |
| **MCP server** | Resource server. Validates every access token and checks the scope the called tool needs. |
| **Connector** (Claude, a mobile app, an agent) | OAuth client. Sends the user through sign-in (authorization code + PKCE) and calls the MCP server with the token. |
| **User** | Signs in. Receives only the scopes their **role** allows. |

## 2. The permission model in one table

A **permission is an OAuth scope** named `resource:action`. A token carries a scope only when **all three gates** allow it:

| Gate | Where an administrator sets it | If closed |
|---|---|---|
| 1. The **application** may request it | Applications -> Edit -> scopes (`PUT /api/v1/clients/{clientId}`) | The authorize request fails with `invalid_scope` |
| 2. The user's **role** allows it | Roles -> Permissions (`PUT /api/v1/roles/{name}/permissions`) | The scope is silently left out of the token |
| 3. The application is **enabled** | Applications -> Disable / Enable | No tokens at all, existing tokens revoked |

Open to every signed-in user and not role-controlled: the standard OpenID scopes and `mcp:connect`. `identity.manage` is for
administrators only. The single `superadmin` is not limited by roles. Service tokens (`client_credentials`, no user) get the
application's allowed scopes only.

## 3. Step by step

### 3.1 Define the MCP server's scopes (once per server)

Give the server **one connect scope and one scope per tool (or per group of tools)**, all with the server's own **audience**
(the `resources` value). The audience is what ends up in the token's `aud` and is what your MCP server checks.

```http
POST /api/v1/scopes
{ "name": "mcp.crm:connect", "displayName": "Use the CRM MCP server", "resources": ["[MCP_AUDIENCE]"] }

POST /api/v1/scopes
{ "name": "mcp.crm:search", "displayName": "CRM: search customers", "resources": ["[MCP_AUDIENCE]"] }
```

Why a per-server connect scope and not only the built-in `mcp:connect`: `mcp:connect` has **no audience**, so a token that
carries only it cannot satisfy an MCP server that (correctly) requires `aud`. The per-server connect scope is role-controlled,
which is how you decide which roles may use that server at all.

### 3.2 Allow roles

```http
PUT /api/v1/roles/support/permissions
{ "scopes": ["mcp.crm:connect", "mcp.crm:search"] }
```

`PUT` replaces the whole set; `[]` switches everything off. Create custom roles first with `POST /api/v1/roles`. Each change
is audited as `role.permissions.update`.

### 3.3 Register the application

**Option A, administrator registers it** (recommended when you control the connector):

```http
POST /api/v1/clients
{
  "clientId": "[CLIENT_ID]",
  "displayName": "Claude - CRM",
  "clientType": "public",
  "applicationType": "mcp",
  "redirectUris": ["[CONNECTOR_REDIRECT_URI]"],
  "grantTypes": ["authorization_code", "refresh_token"],
  "scopes": ["offline_access", "mcp.crm:connect"]
}
```

An `mcp` application is always created with the baseline `openid` + `mcp:connect` added to what you list, so it is able to
sign in and connect. It starts with **no tool access**: leave the tool scopes out.

**Option B, the connector registers itself** (Claude does this with RFC 7591): set in `appsettings.Production.json`

```json
"Registration": {
  "Enabled": true,
  "InitialAccessToken": "[INITIAL_ACCESS_TOKEN]",
  "AllowedScopes": [ "openid", "offline_access", "mcp.crm:connect" ]
}
```

- `AllowedScopes` is the **baseline only**: never list tool scopes here. A registration asking for anything else is refused
  with `invalid_client_metadata`.
- Set an `InitialAccessToken` so that only parties you gave it to can register. Open registration is possible but then anyone
  on the internet can create client records (they are still public clients, allow-listed, rate limited and audited).
- Registered clients get a `dcr-` id and are listed under Applications; every registration is audited as `client.register.dynamic`.

### 3.4 Give tool access later

Open the application (Applications -> Edit, or `PUT /api/v1/clients/{clientId}` with the **full** scope list) and add the tool
scopes, for example `mcp.crm:search`. A user then receives a tool scope only if their role allows it too (gate 2).
Narrowing an application's scopes revokes that application's sessions immediately.

## 4. What the MCP server must do

Per the MCP authorization specification the MCP server is an OAuth **resource server**. On every request:

1. Read `Authorization: Bearer <token>`. No token or an invalid one: respond `401` with
   `WWW-Authenticate: Bearer resource_metadata="https://[MCP_HOST]/.well-known/oauth-protected-resource"`.
2. Validate the JWT: signature against the keys from `jwks_uri` in `/.well-known/openid-configuration` (cache them, no call per
   request), `iss` equal to this server's issuer, `exp` not passed, and `aud` containing `[MCP_AUDIENCE]`.
3. **Authorize on `scope`**: the tool being called needs its scope in the token's `scope` claim. If it is missing, respond `403`
   with `WWW-Authenticate: Bearer error="insufficient_scope", scope="mcp.crm:search"` (RFC 6750).
4. Never authorize on `aud` alone. On refresh, the audience of the previous token can be carried over even after a scope was
   removed; the scope is the permission.

Publish **Protected Resource Metadata** (RFC 9728) so connectors discover this authorization server:

```json
GET https://[MCP_HOST]/.well-known/oauth-protected-resource
{
  "resource": "https://[MCP_HOST]",
  "authorization_servers": ["https://[IDENTITY_HOSTNAME]"],
  "scopes_supported": ["mcp.crm:connect", "mcp.crm:search"],
  "bearer_methods_supported": ["header"]
}
```

Map each tool to its scope in one place, for example a server with six tools:

| Tool | Required scope |
|---|---|
| `search_customers`, `get_customer` | `mcp.crm:search` |
| `create_note` | `mcp.crm:write` |
| `export_report` | `mcp.crm:export` |
| `delete_customer`, `merge_customers` | `mcp.crm:admin` |

Group tools by risk instead of one scope per tool when that is easier to administer; the more sensitive the tool, the
narrower its scope and the fewer roles that hold it.

## 5. What a user gets

| App allows the scope | Role allows the scope | Token carries it |
|---|---|---|
| yes | yes | **yes** (and `aud` for the scope's resource) |
| yes | no | no (left out, sign-in still succeeds) |
| no | yes | no (`invalid_scope` at authorize) |
| no | no | no |

Changes to a role apply at the user's **next refresh**; an access token already issued keeps its scopes until it expires
(`TokenServer:AccessTokenMinutes`, 10 by default). Disabling an application or deactivating a user takes effect immediately.

## 6. Security and compliance notes

- **Least privilege.** Start every MCP application with the baseline, add the narrowest tool scopes, and keep high-risk tools
  (delete, export, payments) behind a dedicated scope and role. This supports the access-control expectations of the Bangladesh
  Bank ICT Security Guideline and PCI-DSS requirement 7 (access by need to know).
- **Audit trail.** `client.register.dynamic`, `client.update`, `role.permissions.update` and `role.create` record who changed
  what and when, from which address. Review them regularly and retain them per your policy.
- **Personal data.** Tokens carry name, email or phone only when the `profile`, `email` or `phone` scope was granted. An MCP
  application usually needs none of them: do not allow them for it, and do not log tokens or their contents on the MCP server.
- **Transport and secrets.** HTTPS only. A public connector holds no client secret (PKCE instead); keep `InitialAccessToken`
  and signing keys in the server's settings file only, never in source control.
- **Consent.** Sign-in consent is implicit: nobody is asked to approve scopes, so the allowed lists above are the real control.
  Do not allow self-registration on a server that untrusted parties can reach without an `InitialAccessToken`.

## 7. Troubleshooting

| Symptom | Likely cause |
|---|---|
| Connector gets `invalid_scope` | The scope is not in the application's allowed list (gate 1) |
| Sign-in works but the tool says insufficient scope | The user's role does not allow it (gate 2), or the token was issued before the change: refresh |
| Token has no `aud` | None of the granted scopes has a resource, or the connect scope is not allowed for the role |
| `/connect/register` returns 404 | `Registration:Enabled` is false |
| Registration returns `invalid_client_metadata` | A requested scope is not in `Registration:AllowedScopes`, or a grant other than authorization code/refresh was asked |
| Role page does not list `mcp:connect` or `openid` | By design: those scopes are not role-controlled |

## 8. Known limits

- The `resource` request parameter (RFC 8707) is accepted but not enforced by the OpenIddict version in use; the audience comes
  from the scopes' resources. This is correct for MCP servers that validate `aud`, as above.
- Removing a role permission does not revoke sessions. Ask for session revocation on permission changes if a 10-minute window is
  too long for a particular tool; the alternative is to set a shorter `AccessTokenMinutes`.
