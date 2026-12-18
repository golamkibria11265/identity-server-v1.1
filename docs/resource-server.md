# Protecting an API or MCP server with this identity server

Library: `src/IdentityServer.ResourceServer` (net8.0, built on the same OpenIddict version as the server). It validates access tokens **offline**:
signature (keys fetched from the discovery document and cached, rotated automatically), issuer, audience, expiry and token type. No call to the identity
server per request.

```csharp
builder.Services.AddIdentityServerResourceServer(o =>
{
    o.Authority = "https://[IDENTITY_SERVER_HOST]/";   // the issuer exactly as in its discovery document
    o.Audience  = "[YOUR_API_AUDIENCE]";                // the resource name on this API's scopes
});
builder.Services.AddAuthorization(o =>
{
    o.AddScopePolicy("orders.read",  "orders:read");
    o.AddScopePolicy("orders.write", "orders:write");
});

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/orders", () => ...).RequireAuthorization("orders.read");
```

| Situation | Response |
|---|---|
| No token, bad signature, expired, wrong audience or issuer | `401` + `WWW-Authenticate: Bearer error="invalid_token"` |
| Valid token, missing scope | `403` + `WWW-Authenticate: Bearer error="insufficient_scope", scope="orders:write"` (RFC 6750 section 3.1; an MCP client or app can ask the user for more permission) |
| Startup with `http://` authority, or no audience | The application refuses to start (a missing audience would accept any API's tokens) |

`AllowInsecureAuthority` exists for local development only. Use `User.Scopes()` to read the granted scopes; user identity is in `sub`.

## Setup on the identity server (once per API)

1. Create the scopes with the API's audience: `POST /api/v1/scopes { "name": "orders:read", "resources": ["[YOUR_API_AUDIENCE]"] }`.
2. Let roles use them: `PUT /api/v1/roles/{role}/permissions` (see [mcp-onboarding.md](mcp-onboarding.md) for the three gates).
3. Register the calling application(s) and give them the scopes.

## When offline validation is not enough

A self-contained token stays valid until it expires even if the user is deactivated a minute later (the identity server revokes the tokens in its
database immediately, but an API validating offline does not look there). Choose per endpoint:

- Ordinary reads: offline validation with the default short lifetime (`TokenServer:AccessTokenMinutes`).
- Money movement, personal data export, admin actions: use a shorter `accessTokenLifetimeSeconds` for that application, or confirm the token with
  `POST /connect/introspect` (the API's own client must be allowed to introspect) and cache the answer for a few seconds only. This is what to do for
  anything in scope of PCI-DSS or Bangladesh Bank requirements for timely revocation.

Log the token's `sub` and `client_id`, never the token itself (tokens are credentials and the `sub` is personal data: restrict who can read those logs).
