using IdentityServer.Infrastructure.Persistence;
using IdentityServer.Infrastructure.Persistence.Entities;
using IdentityServer.Application.Configuration;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using IdentityServer.Infrastructure.Security;
using System.Security.Cryptography.X509Certificates;
using OpenIddict.Abstractions;

namespace IdentityServer.Infrastructure.DependencyInjection;

internal static class PersistenceAndIdentityExtensions
{
    internal static IServiceCollection AddPersistence(this IServiceCollection services, IConfiguration configuration, IHostEnvironment env)
    {
        var connection = configuration.GetConnectionString("DefaultConnection");
        if (string.IsNullOrWhiteSpace(connection) || connection.Contains('['))
        {
            throw new InvalidOperationException(
                "ConnectionStrings:DefaultConnection is not configured (or still contains a [PLACEHOLDER]). Set it in appsettings.Development.json " +
                "or appsettings.Production.json, the only places settings are read from - and never commit that file.");
        }

        services.AddDbContext<DotNetContext>(options =>
        {
            options.UseSqlServer(connection, sql => sql.EnableRetryOnFailure(maxRetryCount: 5, maxRetryDelay: TimeSpan.FromSeconds(10), errorNumbersToAdd: null));
            options.UseOpenIddict();
        });

        // Shared key ring: cookies, antiforgery and reset tokens keep working across restarts and multiple instances.
        var dataProtection = services.AddDataProtection()
            .SetApplicationName("IdentityServer")
            .PersistKeysToDbContext<DotNetContext>();

        // Encrypt the key ring at rest. Without this, anyone who can read the database (a backup, a replica) can forge
        // admin-panel session cookies. Use a certificate of its own, not the token-signing one.
        var certificatePath = configuration["Security:DataProtectionCertificatePath"];
        if (!string.IsNullOrWhiteSpace(certificatePath))
        {
            var path = SelfSignedCertificates.Resolve(certificatePath, env.ContentRootPath);
            if (configuration.GetValue<bool>(SelfSignedCertificates.GenerateSetting))
            {
                SelfSignedCertificates.EnsureExists(path, configuration["Security:DataProtectionCertificatePassword"],
                    "CN=identity-server-dataprotection", X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment);
            }
            if (!File.Exists(path))
            {
                throw new InvalidOperationException($"Security:DataProtectionCertificatePath '{path}' does not exist.");
            }
            var flags = OperatingSystem.IsWindows()
                ? System.Security.Cryptography.X509Certificates.X509KeyStorageFlags.MachineKeySet
                : System.Security.Cryptography.X509Certificates.X509KeyStorageFlags.EphemeralKeySet;
            var certificate = new System.Security.Cryptography.X509Certificates.X509Certificate2(
                path, configuration["Security:DataProtectionCertificatePassword"], flags);
            if (!certificate.HasPrivateKey)
            {
                throw new InvalidOperationException("The data protection certificate has no private key.");
            }
            dataProtection.ProtectKeysWithCertificate(certificate);
        }
        return services;
    }

    /// <summary>Claims that describe the sign-in itself and must survive the per-request security-stamp refresh.</summary>
    private static readonly string[] SessionClaimTypes =
    [
        OpenIddictConstants.Claims.AuthenticationTime,
        IdentityServer.Application.Common.AppClaims.SessionId,
        OpenIddictConstants.Claims.AuthenticationMethodReference
    ];

    internal static IServiceCollection AddIdentityModule(this IServiceCollection services, IConfiguration configuration, IHostEnvironment env)
    {
        var security = configuration.GetOptions<SecurityOptions>(SecurityOptions.Section);
        var cookiePolicy = env.IsStrict() ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;

        services.AddIdentity<AspNetUser, AspNetRole>(options =>
            {
                options.ClaimsIdentity.UserNameClaimType = OpenIddictConstants.Claims.Name;
                options.ClaimsIdentity.UserIdClaimType = OpenIddictConstants.Claims.Subject;
                options.ClaimsIdentity.RoleClaimType = OpenIddictConstants.Claims.Role;

                options.Password.RequiredLength = security.PasswordMinLength;
                options.Password.RequireDigit = true;
                options.Password.RequireLowercase = true;
                options.Password.RequireUppercase = true;
                options.Password.RequireNonAlphanumeric = true;
                options.Password.RequiredUniqueChars = 4;

                options.User.RequireUniqueEmail = true;

                options.Lockout.AllowedForNewUsers = true;
                options.Lockout.MaxFailedAccessAttempts = security.MaxFailedAccessAttempts;
                options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(security.LockoutMinutes);
            })
            .AddEntityFrameworkStores<DotNetContext>()
            .AddDefaultTokenProviders();

        // Same store as before, but the authenticator key and the recovery codes are encrypted at rest.
        services.Replace(ServiceDescriptor.Scoped<IUserStore<AspNetUser>, ProtectedUserStore>());

        services.Configure<DataProtectionTokenProviderOptions>(o => o.TokenLifespan = TimeSpan.FromMinutes(30));

        // Re-check the security stamp on every request (default is every 30 minutes). Deactivating, demoting or resetting
        // an account rotates its stamp, so a disabled administrator's open browser session stops working at once.
        services.Configure<Microsoft.AspNetCore.Identity.SecurityStampValidatorOptions>(o =>
        {
            o.ValidationInterval = TimeSpan.Zero;
            // The validator rebuilds the principal from the database. Keep the facts about THIS sign-in that only the session knows:
            // when it happened (auth_time / max_age), which session it is (sid, back-channel logout) and how (amr, MFA).
            o.OnRefreshingPrincipal = context =>
            {
                if (context.CurrentPrincipal is null || context.NewPrincipal?.Identity is not System.Security.Claims.ClaimsIdentity identity)
                {
                    return Task.CompletedTask;
                }
                foreach (var type in SessionClaimTypes)
                {
                    if (identity.HasClaim(c => c.Type == type))
                    {
                        continue;
                    }
                    foreach (var claim in context.CurrentPrincipal.FindAll(type))
                    {
                        identity.AddClaim(new System.Security.Claims.Claim(claim.Type, claim.Value, claim.ValueType));
                    }
                }
                return Task.CompletedTask;
            };
        });

        services.ConfigureApplicationCookie(options =>
        {
            options.LoginPath = "/Account/Login";
            options.LogoutPath = "/Account/Logout";
            options.AccessDeniedPath = "/Account/AccessDenied";
            options.Cookie.Name = ".IdentityServer.Session";
            options.Cookie.HttpOnly = true;
            options.Cookie.SameSite = SameSiteMode.Lax;
            options.Cookie.SecurePolicy = cookiePolicy;
            // Idle timeout (PCI-DSS 8.2.8): the session ends after SessionIdleMinutes without activity; activity slides it forward.
            options.ExpireTimeSpan = TimeSpan.FromMinutes(security.SessionIdleMinutes);
            options.SlidingExpiration = true;
        });

        // "Password accepted, second factor pending" state: short-lived and holding nothing but the user id.
        services.Configure<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>(IdentityConstants.TwoFactorUserIdScheme, options =>
        {
            options.Cookie.HttpOnly = true;
            options.Cookie.SameSite = SameSiteMode.Lax;
            options.Cookie.SecurePolicy = cookiePolicy;
            options.ExpireTimeSpan = TimeSpan.FromMinutes(10); // time to set up an authenticator app at first sign-in
            options.SlidingExpiration = false;
        });

        services.AddAntiforgery(options =>
        {
            options.Cookie.Name = ".IdentityServer.Antiforgery";
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = cookiePolicy;
        });
        return services;
    }
}
