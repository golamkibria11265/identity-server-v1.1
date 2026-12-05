# Architecture

## Solution layout

```
IdentityServer.sln
Directory.Build.props          shared compiler settings (net8.0, nullable, implicit usings)
.editorconfig
.config/dotnet-tools.json      pinned dotnet-ef
.github/workflows/             CI: build -> test -> vulnerability gate -> deploy
deploy/                        Dockerfile, docker-compose.yml, .env.example
docs/                          this file
scripts/                       New-SigningCertificate.ps1, New-EncryptionKey.ps1
secrets/                       git-ignored, local key material only

src/
  IdentityServer.Application/      contracts only - no ASP.NET / EF / Identity / OpenIddict
    Abstractions/                  service interfaces (narrow, ISP), IRequestContext, IDataSeeder...
    Contracts/                     DTOs and request models (with validation attributes)
    Common/                        Result/Error, paging, constants (roles, scopes, policies)
    Configuration/                 strongly-typed options (TokenServer, Security, Database, Seed...)

  IdentityServer.Infrastructure/   implements the Application interfaces (all classes internal)
    Persistence/                   DotNetContext, entities, EF migrations, design-time factory
    Identity/                      user, role, password, profile services
    Clients/  Scopes/              OpenIddict-backed application and scope management
    Auditing/  Security/           audit log, request context, session revocation, cert health check
    Seeding/  Background/          startup seeders, token pruning
    Notifications/                 IUserNotifier default (replace with SMS/email)
    DependencyInjection/           AddInfrastructure() - the only public entry point

  IdentityServer.Web/              the host (assembly name stays IdentityServerApi)
    Controllers/Connect|V1         OIDC endpoints (/connect/*), management REST API (/api/v1/*)
    OAuth/                         grant strategies, principal factories
    Middleware/  Authorization/    correlation id, headers, logging, error handling, policies
    Extensions/                    host composition modules and the middleware pipeline
    Pages/                         admin panel + login (Razor Pages)
    wwwroot/assets/                the only publicly served static files

tests/
  IdentityServer.Tests/            unit tests + integration tests on the real pipeline
```

## Dependency rule

```
Web  ->  Infrastructure  ->  Application
 \______________________________^
```

Dependencies point inward only. Application knows nothing about frameworks; Infrastructure's implementations are
`internal`, so the host (and tests) can only reach them through the Application interfaces - the compiler enforces
Dependency Inversion.

## Where do I add...?

| Change | Where |
|---|---|
| A new OAuth grant type | class implementing `ITokenGrantHandler` in `Web/OAuth`, register in `WebServicesExtensions` |
| A new seeded record | class implementing `IDataSeeder` in `Infrastructure/Seeding`, register in `InfrastructureExtensions` |
| SMS / email delivery | implement `IUserNotifier`, replace the registration in `InfrastructureExtensions` |
| A new admin screen | Razor Page under `Web/Pages/Admin/...` depending only on Application interfaces |
| A new REST endpoint | controller in `Web/Controllers/V1` over an Application service |
| A new business operation | interface in `Application/Abstractions`, DTOs in `Contracts`, implementation in `Infrastructure` |
| A schema change | edit the model, then add a migration (see README: Database) |

## Settings files

Development: `appsettings.json` + `appsettings.Development.json` (git-ignored). Production: `appsettings.json` +
`appsettings.Production.json` (git-ignored, on the server only). Environment variables and user secrets are not read
(`UseSettingsFilesOnly`), so secrets live in the environment's settings file. See [deployment.md](deployment.md).
