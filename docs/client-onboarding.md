# Connecting any kind of application

Pick the row, register the application (`POST /api/v1/clients` or **Admin -> Applications**), and use only the endpoints in the discovery document
(`/.well-known/openid-configuration`). Values in `[BRACKETS]` are yours; never commit real secrets.

| Application | `applicationType` | Grant | Authentication | Notes |
|---|---|---|---|---|
| Server-side web app | `web` | `authorization_code` (+ `refresh_token`) | `client_secret` (or `private_key_jwt`) | Secret stays on the server. Use PKCE as well. |
| Single-page app | `spa` | `authorization_code` | none (public client), PKCE | No secret in the browser. Keep tokens in memory; prefer a backend-for-frontend for anything sensitive. |
| Mobile / desktop app | `mobile` | `authorization_code` + `refresh_token` | none (public client), PKCE | Sign in through the **system browser**, custom scheme or claimed https redirect (RFC 8252). Set `RefreshTokenReuseLeewaySeconds` to 10-30 so a lost response does not log the user out. |
| Backend service / batch job | `service` | `client_credentials` | `client_secret` or `private_key_jwt` | No user. Cache the token until shortly before `expires_in`. |
| TV, POS terminal, CLI | `device` | device code (RFC 8628) | none or secret | User approves at `/connect/verify`. |
| MCP server's client (Claude, agents) | `mcp` / `agent` | `authorization_code` + PKCE | none | See [mcp-onboarding.md](mcp-onboarding.md). |
| Third-party application | any user-facing type | as above | as above | Turn on **requireConsent**: users approve the permissions once. |

## Stronger options (all per application, off by default)

| Option | Use it when |
|---|---|
| `authenticationMethod: "private_key_jwt"` + `jsonWebKeySet` (public keys only) | A service or confidential app should not share a secret with the server: it proves identity by signing a short JWT assertion (`typ: client-authentication+jwt`, RSA >= 2048 or EC P-256/384/521). Rotate by replacing the key set; secret rotation is refused for these clients. |
| `requirePushedAuthorization: true` | High-value sign-ins (payments, admin): the app posts its request to `/connect/par` first, so parameters never travel through the browser and cannot be tampered with. The application must support PAR. |
| `accessTokenLifetimeSeconds` | Sensitive applications: shorter-lived access tokens limit damage from a leaked token (stands in for DPoP/mTLS, which are **not** available). |
| `requireConsent: true` | Third parties and anything not run by your organisation. |

## Authorization code + PKCE in four steps

1. Generate `code_verifier` (43-128 random characters), `code_challenge = BASE64URL(SHA256(code_verifier))`, and a random `state`.
2. Send the user to `authorization_endpoint?response_type=code&client_id=[CLIENT_ID]&redirect_uri=[REDIRECT_URI]&scope=openid profile offline_access&code_challenge=...&code_challenge_method=S256&state=...`
   (or, with PAR, post the same parameters to `/connect/par` and send the user to `authorization_endpoint?client_id=...&request_uri=...`).
3. The user signs in (and approves, for third-party apps). Check `state` on return, then `POST /connect/token` with `grant_type=authorization_code`, `code`, `redirect_uri`, `code_verifier` (+ client authentication if confidential).
4. Call your APIs with `Authorization: Bearer [ACCESS_TOKEN]`; refresh with `grant_type=refresh_token` and **always store the new refresh token** (each is single use).

Errors a client should handle: `consent_required` (when sending `prompt=none`), `login_required`, `access_denied` (user said no), `invalid_scope`, and on refresh
`invalid_grant` (sign the user in again).

## Privacy and compliance notes

- Request only the scopes you need; the consent screen and the audit log show exactly what was granted (`consent.grant`, `consent.deny`).
- Tokens and secrets must not be logged or sent to analytics. User identifiers (`sub`, email, phone) are personal data: keep them out of URLs and client-side logs.
- Admin and payment-related applications should use `private_key_jwt` or PAR, short token lifetimes and the second factor required by `Security:RequireAdminMfa`.
