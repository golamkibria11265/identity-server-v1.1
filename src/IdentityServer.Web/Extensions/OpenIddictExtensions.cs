using IdentityServer.Infrastructure.DependencyInjection;
using System.Security.Cryptography.X509Certificates;
using IdentityServer.Infrastructure.Persistence;
using IdentityServer.Infrastructure.Security;
using IdentityServer.Application.Common;
using IdentityServer.Application.Configuration;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;

namespace IdentityServer.Web.Extensions;

public static class OpenIddictExtensions
{
    public static IServiceCollection AddOpenIddictServer(this IServiceCollection services, IConfiguration configuration, IHostEnvironment env)
    {
        var token = configuration.GetOptions<TokenServerOptions>(TokenServerOptions.Section);

        services.AddMemoryCache();
        services.AddOpenIddict()
            .AddCore(options => options.UseEntityFrameworkCore().UseDbContext<DotNetContext>())
            .AddServer(options =>
            {
                // Standard OIDC/OAuth endpoint layout, all advertised by /.well-known/openid-configuration (OIDC Discovery 1.0,
                // RFC 8414). Signing keys are published at /.well-known/jwks (OpenIddict default).
                options.SetAuthorizationEndpointUris(ProtocolEndpoints.Authorize)   // RFC 6749 §3.1
                       .SetTokenEndpointUris(ProtocolEndpoints.Token)               // RFC 6749 §3.2
                       .SetUserInfoEndpointUris(ProtocolEndpoints.UserInfo)         // OIDC Core §5.3
                       .SetEndSessionEndpointUris(ProtocolEndpoints.EndSession)         // OIDC RP-Initiated Logout 1.0
                       .SetIntrospectionEndpointUris(ProtocolEndpoints.Introspect)  // RFC 7662
                       .SetRevocationEndpointUris(ProtocolEndpoints.Revocation)     // RFC 7009
                       .SetPushedAuthorizationEndpointUris(ProtocolEndpoints.PushedAuthorization) // RFC 9126 PAR
                       .SetDeviceAuthorizationEndpointUris(ProtocolEndpoints.Device)             // RFC 8628 §3.1
                       .SetEndUserVerificationEndpointUris(ProtocolEndpoints.Verification); // RFC 8628 §3.3

                if (!string.IsNullOrWhiteSpace(token.Issuer))
                {
                    options.SetIssuer(ParseIssuer(token.Issuer));
                }

                // OAuth 2.1 / RFC 9700 grant set: authorization code + PKCE (mandatory), client credentials, refresh token,
                // and the RFC 8628 device grant. The resource owner password and implicit grants are intentionally not supported.
                options.AllowAuthorizationCodeFlow().RequireProofKeyForCodeExchange();
                options.AllowClientCredentialsFlow();
                options.AllowRefreshTokenFlow();
                options.AllowDeviceAuthorizationFlow();
                // PKCE "plain" offers no protection against an intercepted request (RFC 9700 §2.1.1): S256 only.
                options.Configure(o => o.CodeChallengeMethods.Remove(OpenIddictConstants.CodeChallengeMethods.Plain));

                options.RegisterScopes(
                    OpenIddictConstants.Scopes.OpenId,
                    OpenIddictConstants.Scopes.Profile,
                    OpenIddictConstants.Scopes.Email,
                    OpenIddictConstants.Scopes.Phone,
                    OpenIddictConstants.Scopes.Roles,
                    OpenIddictConstants.Scopes.OfflineAccess);

                options.SetAccessTokenLifetime(TimeSpan.FromMinutes(token.AccessTokenMinutes));
                options.SetIdentityTokenLifetime(TimeSpan.FromMinutes(token.IdentityTokenMinutes));
                options.SetRefreshTokenLifetime(TimeSpan.FromDays(token.RefreshTokenDays));
                options.SetAuthorizationCodeLifetime(TimeSpan.FromMinutes(token.AuthorizationCodeMinutes));
                options.SetRefreshTokenReuseLeeway(TimeSpan.FromSeconds(token.RefreshTokenReuseLeewaySeconds));

                // OpenIddict 6+ only accepts a "resource" (RFC 8707) that was registered in code and that the client holds an "rsrc:" permission for.
                // Here the resources live on the scopes in the database, so those two built-in checks are replaced by one of our own
                // (ResourceIndicators): a requested resource must belong to a scope that is actually granted.
                options.DisableResourceValidation();
                options.IgnoreResourcePermissions();

                ConfigureKeys(options, services, token, env, configuration.GetValue<bool>(SelfSignedCertificates.GenerateSetting));
                AddDiscoveryMetadata(options);

                // JWT access tokens stay signed-but-readable so resource servers can validate them offline via JWKS.
                options.DisableAccessTokenEncryption();

                var aspNetCore = options.UseAspNetCore()
                    .EnableTokenEndpointPassthrough()
                    .EnableAuthorizationEndpointPassthrough()
                    .EnableEndSessionEndpointPassthrough()
                    .EnableUserInfoEndpointPassthrough()
                    .EnableEndUserVerificationEndpointPassthrough(); // the user-code page (Pages/Connect/Verify)
                if (token.AllowInsecureTransport)
                {
                    aspNetCore.DisableTransportSecurityRequirement();
                }
            })
            .AddValidation(options =>
            {
                options.UseLocalServer();
                options.UseAspNetCore();
                options.EnableTokenEntryValidation(); // revoked/deactivated sessions are rejected immediately
            });

        // Who is the browser user? The Identity cookie. That must be the default so HttpContext.User is correct on EVERY page
        // (including /Account/*, which is anonymous-allowed): antiforgery tokens are bound to the signed-in user, so with any
        // other default a signed-in user's own forms (e.g. Sign out) were rejected with 400.
        // Every API endpoint names its own scheme in its policy (bearer validation), so none of them depend on this default.
        services.AddAuthentication(options =>
        {
            options.DefaultScheme = Microsoft.AspNetCore.Identity.IdentityConstants.ApplicationScheme;
            options.DefaultAuthenticateScheme = Microsoft.AspNetCore.Identity.IdentityConstants.ApplicationScheme;
            options.DefaultChallengeScheme = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme;
        });
        return services;
    }

    private sealed class EphemeralSigningKeyWarning(ILogger<EphemeralSigningKeyWarning> logger) : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken)
        {
            logger.LogWarning(
                "No token signing certificate is configured (TokenServer:AllowEphemeralSigningKey=true): tokens are signed with an in-memory key. " +
                "Every restart invalidates all issued access and ID tokens, and multiple instances cannot validate each other's tokens. " +
                "Configure TokenServer:SigningCertificatePath for production use.");
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    /// <summary>Discovery entries for features OpenIddict does not implement itself (OIDC back-channel logout).</summary>
    private static void AddDiscoveryMetadata(OpenIddictServerBuilder options)
    {
        // Runs after OpenIddict's own discovery handlers, so the issuer is already resolved (it is computed per request when
        // TokenServer:Issuer is not set).
        options.AddEventHandler<OpenIddict.Server.OpenIddictServerEvents.HandleConfigurationRequestContext>(builder => builder
            .UseInlineHandler(context =>
            {
                // OIDC Back-Channel Logout 1.0 §2.1: logout tokens are sent, and ID tokens carry "sid" to match them to sessions.
                context.Metadata["backchannel_logout_supported"] = true;
                context.Metadata["backchannel_logout_session_supported"] = true;
                return default;
            })
            .SetOrder(int.MaxValue - 100_000));

        options.AddEventHandler<OpenIddict.Server.OpenIddictServerEvents.HandleConfigurationRequestContext>(builder => builder
            .UseScopedHandler<DiscoveryScopesHandler>()
            .SetOrder(int.MaxValue - 100_001));
    }

    /// <summary>Parses TokenServer:Issuer, failing with a readable message instead of a bare UriFormatException.</summary>
    public static Uri ParseIssuer(string issuer)
    {
        if (Placeholders.Contains(issuer))
        {
            throw new InvalidOperationException(
                "TokenServer:Issuer still contains a template placeholder such as [IDENTITY_HOSTNAME]. " +
                "Replace it with the real public URL, for example https://identity.example.com/ (set TokenServer:Issuer in appsettings.Production.json).");
        }
        if (!Uri.TryCreate(issuer, UriKind.Absolute, out var uri))
        {
            throw new InvalidOperationException(
                "TokenServer:Issuer must be an absolute URL such as https://identity.example.com/ (scheme, host name, trailing slash).");
        }
        return uri;
    }

    private static void ConfigureKeys(OpenIddictServerBuilder options, IServiceCollection services, TokenServerOptions token, IHostEnvironment env, bool generateMissingCertificates)
    {
        var strict = env.IsStrict();

        foreach (var (name, value) in new (string Name, string? Value)[]
                 {
                     (nameof(token.SigningCertificatePath), token.SigningCertificatePath),
                     (nameof(token.SigningCertificatePassword), token.SigningCertificatePassword),
                     (nameof(token.EncryptionKey), token.EncryptionKey)
                 })
        {
            if (Placeholders.Contains(value))
            {
                throw new InvalidOperationException(
                    $"TokenServer:{name} still contains a template placeholder such as [SIGNING_CERT_PASSWORD]. Replace it with the real value in appsettings.Production.json.");
            }
        }

        // ---- signing ----
        if (!string.IsNullOrWhiteSpace(token.SigningCertificatePath))
        {
            var path = SelfSignedCertificates.Resolve(token.SigningCertificatePath, env.ContentRootPath);
            if (generateMissingCertificates)
            {
                SelfSignedCertificates.EnsureExists(path, token.SigningCertificatePassword,
                    "CN=identity-server-signing", X509KeyUsageFlags.DigitalSignature);
            }
            if (!File.Exists(path))
            {
                throw new InvalidOperationException($"TokenServer:SigningCertificatePath '{path}' does not exist.");
            }

            var flags = OperatingSystem.IsWindows() ? X509KeyStorageFlags.MachineKeySet : X509KeyStorageFlags.EphemeralKeySet;
            var certificate = new X509Certificate2(path, token.SigningCertificatePassword, flags);
            if (!certificate.HasPrivateKey)
            {
                throw new InvalidOperationException("The signing certificate has no private key.");
            }
            if (certificate.NotAfter.ToUniversalTime() <= DateTime.UtcNow)
            {
                throw new InvalidOperationException($"The signing certificate expired on {certificate.NotAfter:u}. Issue a new one.");
            }
            options.AddSigningCertificate(certificate);
            services.AddSingleton(new SigningCertificateInfo(certificate.NotAfter.ToUniversalTime()));
        }
        else if (strict && !token.AllowEphemeralSigningKey)
        {
            throw new InvalidOperationException(
                "TokenServer:SigningCertificatePath is required outside Development. " +
                "Generate one with scripts/New-SigningCertificate.ps1 (self-signed) or use a CA-issued certificate, exported as .pfx and kept outside the web root (see docs/deployment.md), " +
                "or set TokenServer:AllowEphemeralSigningKey=true to run with an in-memory key (every restart invalidates all issued tokens).");
        }
        else
        {
            options.AddEphemeralSigningKey(); // tokens do not survive a restart
            if (strict)
            {
                services.AddSingleton<IHostedService, EphemeralSigningKeyWarning>();
            }
        }

        // ---- encryption (refresh tokens, authorization codes, id-token protection) ----
        if (!string.IsNullOrWhiteSpace(token.EncryptionKey))
        {
            byte[] key;
            try { key = Convert.FromBase64String(token.EncryptionKey); }
            catch (FormatException) { throw new InvalidOperationException("TokenServer:EncryptionKey must be Base64."); }
            if (key.Length != 32)
            {
                throw new InvalidOperationException("TokenServer:EncryptionKey must decode to exactly 32 bytes (256 bits).");
            }
            options.AddEncryptionKey(new SymmetricSecurityKey(key));
        }
        else if (strict)
        {
            throw new InvalidOperationException(
                "TokenServer:EncryptionKey is required outside Development (Base64, 32 bytes, for example from `openssl rand -base64 32`). Set it in appsettings.Production.json.");
        }
        else
        {
            options.AddEphemeralEncryptionKey();
        }
    }
}
