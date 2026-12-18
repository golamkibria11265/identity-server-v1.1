# Production deployment (app on HTTP behind a reverse proxy)

The app listens on plain HTTP at `127.0.0.1:5010`. nginx terminates TLS and is the only way in. This keeps the app's safety checks
on (`Production` refuses to start with HTTP-only settings) while users and client applications still get HTTPS.

> [!WARNING]
> Do not expose port 5010 to the network, and do not run Production without HTTPS in front. Passwords, tokens and personal data
> (name, email, mobile number) would travel in clear text, which conflicts with PCI-DSS and the Bangladesh Bank ICT Security Guideline.
> Claude and most MCP clients also refuse an authorization server on HTTP.

## Where settings come from

The app reads its settings **only** from `appsettings.json` plus `appsettings.{Environment}.json`: `appsettings.Development.json` in Development,
`appsettings.Production.json` in Production. It reads nothing from environment variables or user secrets, so what runs is exactly what is in those files.

- The environment name picks the file. `Production` is the default, so a server needs nothing extra; the service file passes `--environment Production` to make it explicit.
- Secrets (database password, certificate password, encryption key, first-start admin password) therefore live in `appsettings.Production.json` too.

> [!IMPORTANT]
> That file is a secret. On the server it is `root:identityserver`, mode `640`. Never commit it, never paste it into a ticket or chat, and keep it out of backups
> that are not encrypted. `dotnet publish` copies any local `appsettings.Production.json` into the publish folder, so never publish from a machine whose file holds
> real secrets, and update the server with `rsync --exclude appsettings.Production.json` (below).
> Use a dedicated least-privilege SQL login, never `sa`.

## Files in this repo

| File | Install as |
|---|---|
| [deploy/appsettings.Production.example.json](../deploy/appsettings.Production.example.json) | `/opt/identity-server/appsettings.Production.json` (settings and secrets) |
| [deploy/identityserver.service](../deploy/identityserver.service) | `/etc/systemd/system/identityserver.service` |
| [deploy/nginx-identityserver.conf](../deploy/nginx-identityserver.conf) | `/etc/nginx/sites-available/identityserver` |
| [deploy/appsettings.Docker.example.json](../deploy/appsettings.Docker.example.json) | `secrets/appsettings.Production.json` for `deploy/docker-compose.yml` |

The main assembly is `IdentityServerApi.dll` (the name is kept so existing services keep working), not `IdentityServer.dll`.

## Placeholders

Every `[LIKE_THIS]` value in the examples must be replaced. The server stops at startup with a clear message if `TokenServer:Issuer`, `AllowedHosts`, the
connection string, the certificate password, the encryption key or the `BootstrapSuperAdmin` values still contain one. `[IDENTITY_HOSTNAME]` is the public name
people type, for example `identity.example.com`: a DNS `A` record pointing at this server, with no `https://` and no port in `AllowedHosts`. It also becomes the
token issuer, so changing it later signs everyone out.

## Two certificates

| Certificate | Used for | Where it comes from |
|---|---|---|
| **HTTPS (TLS) certificate** | What browsers and clients see on `https://[IDENTITY_HOSTNAME]` | A public CA, for example Let's Encrypt (below). nginx holds it. |
| **Token signing certificate** | The private key that signs access and ID tokens. Clients download the public half from `/.well-known/jwks` over HTTPS | Either a self-signed certificate (standard for token signing) or a CA-issued one, both below. The app reads it as a `.pfx`. |

The signing certificate has to meet these requirements, otherwise the server refuses to start or tokens stop validating:

- it includes a private key and has not expired;
- RSA, at least 2048 bits (3072 recommended), with the digital-signature key usage;
- valid for **at least one year**. Do not use a Let's Encrypt certificate as the signing key: it expires every 90 days, the server holds one signing key
  (no rollover yet), so every renewal would invalidate all tokens;
- a separate key from the HTTPS certificate. Never reuse the nginx private key.

A self-signed certificate is fine for the signing key: clients never validate a certificate chain for it. They download the public half from
`/.well-known/jwks` over your HTTPS (CA-issued) certificate, so the security rests on keeping the private key secret. An enterprise CA
(your company's internal CA) or a commercial CA that issues multi-year certificates works too.

## 1. Publish and copy

```powershell
dotnet publish src/IdentityServer.Web -c Release -o publish
```

First install: copy the contents of `publish/` to `/opt/identity-server/`, then put the settings file in place and fill in the host name:

```bash
sudo cp deploy/appsettings.Production.example.json /opt/identity-server/appsettings.Production.json
sudo sed -i 's/\[IDENTITY_HOSTNAME\]/identity.example.com/g' /opt/identity-server/appsettings.Production.json
```

Later updates must not overwrite the server's settings file: (and must keep the generated certificates in `wwwroot/certs/`; `--delete` removes stray files from earlier builds, so never deploy two applications into one folder)

```bash
sudo rsync -a --delete --exclude 'appsettings.Production.json' --exclude 'wwwroot/certs/' publish/ /opt/identity-server/
```

## 2. Service user and permissions

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin identityserver
sudo install -d -m 750 -o root -g identityserver /etc/identityserver
sudo chown -R root:identityserver /opt/identity-server
sudo chmod -R g+rX,o-rwx /opt/identity-server
sudo chmod 640 /opt/identity-server/appsettings.Production.json
```

## 3. Token signing certificate and secrets

The private key should live on the server only. Pick one option. Each one creates the `.pfx` in `/etc/identityserver/` and writes the generated certificate
password and encryption key straight into the settings file with `sed`, so they never appear on screen.

### Option A: self-signed (simplest, nothing to wait for)

A 3072-bit RSA key valid for two years:

```bash
sudo bash -c '
set -e
umask 077
cd /etc/identityserver
PFX_PASS=$(openssl rand -base64 24)
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 730 -subj "/CN=identity-server-signing" -keyout key.tmp -out crt.tmp
openssl pkcs12 -export -inkey key.tmp -in crt.tmp -out signing.pfx -passout "pass:$PFX_PASS"
rm -f key.tmp crt.tmp
chown root:identityserver signing.pfx
chmod 640 signing.pfx
sed -i -e "s|\[SIGNING_CERT_PASSWORD\]|$PFX_PASS|" -e "s|\[BASE64_32_BYTE_KEY\]|$(openssl rand -base64 32)|" /opt/identity-server/appsettings.Production.json
'
```

On a Windows machine you can use `scripts/New-SigningCertificate.ps1 -OutFile signing.pfx` instead, copy the `.pfx` to `/etc/identityserver/`, and type its password into
`TokenServer:SigningCertificatePassword` yourself. Plan the replacement about 60 days before it expires: `/health/ready` warns 30 days before.

### Option B: CA-issued

Create the private key and a certificate request on the server, so the key never leaves it:

```bash
sudo bash -c '
set -e
umask 077
cd /etc/identityserver
openssl req -new -newkey rsa:3072 -nodes -keyout signing.key -out signing.csr -subj "/CN=identity-server-signing/O=[ORGANISATION]"
'
```

Send `/etc/identityserver/signing.csr` (and only that) to your CA and ask for a certificate valid for at least one year with the digital-signature
key usage. Save the certificate it returns as `/etc/identityserver/signing.crt`, and the CA's intermediate chain as `/etc/identityserver/chain.crt`.

Then build the `.pfx` and fill in the two secrets:

```bash
sudo bash -c '
set -e
umask 077
cd /etc/identityserver
PFX_PASS=$(openssl rand -base64 24)
openssl pkcs12 -export -inkey signing.key -in signing.crt -certfile chain.crt -out signing.pfx -passout "pass:$PFX_PASS"
shred -u signing.key
chown root:identityserver signing.pfx
chmod 640 signing.pfx
sed -i -e "s|\[SIGNING_CERT_PASSWORD\]|$PFX_PASS|" -e "s|\[BASE64_32_BYTE_KEY\]|$(openssl rand -base64 32)|" /opt/identity-server/appsettings.Production.json
'
```

`shred -u signing.key` deletes the loose key once it is inside the `.pfx`. Keep a backup of `signing.pfx` and the settings file in your secret store:
losing the certificate means issuing a new one and signing everyone out. Already have a certificate and key from your CA? Skip the CSR and run only the second block.

### Then fill in the rest

Edit `/opt/identity-server/appsettings.Production.json` (`sudo nano`) and replace the remaining placeholders: the connection string (`[DB_HOST]`, `[DB_APP_USER]`,
`[DB_APP_PASSWORD]`) and the `BootstrapSuperAdmin` values for the first start. In JSON, a `"` or `\` inside a password must be written as `\"` or `\\`.

> [!NOTE]
> No certificate yet? Set `TokenServer:SigningCertificatePath` and `TokenServer:SigningCertificatePassword` to `null` and
> `TokenServer:AllowEphemeralSigningKey` to `true`. Tokens are then signed with a key held in memory: every restart invalidates all issued tokens (everyone signs in
> again), several instances cannot validate each other's tokens, and the server logs a warning on every start. Use it only as a stop-gap on a single instance.


## 4. Database

`Database:MigrateOnStartup` is `false` in Production. Create the schema once with a privileged account, then give the app login read/write access only.
Generating the script needs no database connection:

```powershell
dotnet tool restore
dotnet ef migrations script --idempotent --project src/IdentityServer.Infrastructure --startup-project src/IdentityServer.Web --output migrations.sql
```

```sql
CREATE LOGIN [DB_APP_USER] WITH PASSWORD = '[DB_APP_PASSWORD]';
USE IdentityServer;
CREATE USER [DB_APP_USER] FOR LOGIN [DB_APP_USER];
ALTER ROLE db_datareader ADD MEMBER [DB_APP_USER];
ALTER ROLE db_datawriter ADD MEMBER [DB_APP_USER];
```

`TrustServerCertificate=True` turns off certificate checking on the database connection. Keep it `False` and install a trusted certificate on SQL Server;
use `True` only if the database is on the same host.

## 5. HTTPS certificate and nginx

```bash
sudo certbot certonly --nginx -d [IDENTITY_HOSTNAME]
```

```bash
sudo cp deploy/nginx-identityserver.conf /etc/nginx/sites-available/identityserver
sudo ln -s /etc/nginx/sites-available/identityserver /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

Replace `[IDENTITY_HOSTNAME]` in the nginx file first. Restrict `/admin` to your office or VPN address with the `allow`/`deny` lines in it.
Let's Encrypt certificates renew automatically here; that is fine for HTTPS, because nginx simply reloads the new one.

## 6. Start the service

```bash
sudo cp deploy/identityserver.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now identityserver
sudo journalctl -u identityserver -f
```

If it stops at startup, the message names the missing or unsafe setting (signing certificate, encryption key, issuer, `AllowedHosts`, a leftover placeholder, ...).
To try it in the foreground first, run it as the service user (not root):

```bash
sudo -u identityserver bash -c 'cd /opt/identity-server && dotnet IdentityServerApi.dll --environment Production'
```

## 7. Verify

```bash
curl -s -H "Host: [IDENTITY_HOSTNAME]" http://127.0.0.1:5010/health/ready
curl -s https://[IDENTITY_HOSTNAME]/.well-known/openid-configuration
```

The first command needs the `Host` header: `AllowedHosts` is your host name, so any request without it (a bare `curl http://127.0.0.1:5010/...`) is rejected with `400`.
That is expected, not a fault.

The discovery document's `issuer` and endpoints must start with `https://[IDENTITY_HOSTNAME]`. If they show `http://` or an internal address, nginx is
not sending `X-Forwarded-Proto` or `Security:KnownProxies` does not match the proxy's address.

## 8. After the first start

1. Sign in at `https://[IDENTITY_HOSTNAME]/admin` with the bootstrap super administrator. After the password, set up two-step sign-in with an
   authenticator app (Microsoft or Google Authenticator) and **store the 10 recovery codes in your password manager**. There is only one super
   administrator: without the phone or a recovery code, the account can only be recovered directly in the database.
2. **Delete the whole `BootstrapSuperAdmin` section from `appsettings.Production.json`** and restart the service.
3. Create your scopes and applications in the console. Every administrator sets up their own authenticator at first sign-in; if one loses
   the phone, the super administrator uses **Reset MFA** on the Users page (or `POST /api/v1/users/{id}/mfa/reset`).
4. Optional: for single sign-out, set each application's back-channel logout URI. For MCP clients, see docs/mcp-onboarding.md.

## Rotation

| Secret | Effect of changing it |
|---|---|
| Signing certificate | Request the replacement about 60 days before expiry (`/health/ready` warns 30 days before). Tokens signed with the old key stop validating. |
| Encryption key (`TokenServer:EncryptionKey`) | Invalidates all refresh tokens and authorization codes: everyone signs in again. |
| Database password | Update the connection string in `appsettings.Production.json`, then `sudo systemctl restart identityserver`. |
| HTTPS certificate | Automatic with certbot; nginx reloads it. No effect on tokens. |

## Upgrading from OpenIddict 5

This release moves from OpenIddict 5.8.0 to 7.10.1 (PAR, `private_key_jwt`, refresh-token reuse leeway). What happens to an existing installation:

- **Database**: one migration (`OpenIddict7Upgrade`) widens `OpenIddictTokens.Type` to 150 characters. Existing tokens, keys, users and clients are kept. Apply it like any migration (section 4).
- **Tokens already issued** keep working: access and refresh tokens issued before the upgrade are still accepted and redeemable (checked on a copy with the old and new builds sharing one database).
- **Clients**: at first start `OpenIddictPermissionUpgradeSeeder` renames the endpoint permissions `ept:logout` -> `ept:end_session` and `ept:device` -> `ept:device_authorization`, and gives `authorization_code` clients the PAR permission. It is idempotent.
- **Signing keys** are unchanged, so resource servers need no change.
- **Rehearse first**: restore a production backup to a scratch database, start the new build against it, sign in, refresh a token, then go live. Keep the previous build and a backup for rollback; the migration only widens a column, so the old build still runs against the upgraded database.

New settings (all optional, defaults keep the previous behaviour):

| Setting | Default | Meaning |
|---|---|---|
| `TokenServer:RefreshTokenReuseLeewaySeconds` | `0` | Seconds during which presenting a *just-used* refresh token again is tolerated (a lost response, a double tap on a mobile network). `0` = any reuse revokes the whole token chain (strictest). 10-30 is a sensible production value for mobile clients. |
| `Redis:ConnectionString`, `Redis:KeyPrefix` | empty | Shared rate limits across instances (see [scaling.md](scaling.md)). |
| `Telemetry:OtlpEndpoint`, `Telemetry:ServiceName` | empty | Export traces and metrics over OTLP. |

**Not delivered:** sender-constrained tokens (DPoP, RFC 9449, and mTLS-bound tokens, RFC 8705). OpenIddict 7 has no DPoP, and mTLS depends on how the reverse proxy forwards client certificates. Until then, use short `accessTokenLifetimeSeconds` for sensitive applications, `private_key_jwt` for service clients, and keep refresh-token rotation on.
