using IdentityServer.Application.Abstractions;
using IdentityServer.Infrastructure.Auditing;
using IdentityServer.Infrastructure.Background;
using IdentityServer.Infrastructure.Clients;
using IdentityServer.Infrastructure.Identity;
using IdentityServer.Infrastructure.Notifications;
using IdentityServer.Infrastructure.Scopes;
using IdentityServer.Infrastructure.Security;
using IdentityServer.Infrastructure.Seeding;

namespace IdentityServer.Infrastructure.DependencyInjection;

public static class InfrastructureExtensions
{
    /// <summary>
    /// The only door into this assembly: registers options, persistence, ASP.NET Identity and every implementation
    /// of the Application interfaces. Implementations stay internal, so the host can only depend on abstractions (DIP).
    /// </summary>
    public static IServiceCollection AddInfrastructure(this IServiceCollection services, IConfiguration configuration, IHostEnvironment environment)
    {
        services.AddAppOptions(configuration, environment);

        // Hosted services start in registration order. The initializer applies migrations and seeds, and must come BEFORE
        // AddDataProtection (inside AddIdentityModule): its key ring lives in the database, and reading it first on a brand-new
        // database logs "Invalid object name 'DataProtectionKeys'" at the first start.
        services.AddHostedService<StartupInitializer>();

        services.AddPersistence(configuration, environment);
        services.AddIdentityModule(configuration, environment);

        services.AddHttpContextAccessor();
        services.AddScoped<IRequestContext, HttpRequestContext>();

        // users
        services.AddScoped<IUserLookup, UserLookup>();
        services.AddScoped<ICredentialTimingGuard, CredentialTimingGuard>();
        services.AddMemoryCache();
        services.AddSingleton<PasswordResetThrottle>();
        services.AddScoped<UserGovernance>();
        services.AddScoped<IActorContext, HttpActorContext>();
        services.AddScoped<IRoleAssignmentPolicy, RoleAssignmentPolicy>();
        services.AddScoped<IUserQueryService, UserQueryService>();
        services.AddScoped<IUserCommandService, UserCommandService>();
        services.AddScoped<IUserRoleService, UserRoleService>();
        services.AddScoped<IPasswordService, PasswordService>();
        services.AddScoped<IProfileService, ProfileService>();
        services.AddScoped<IRoleService, RoleService>();
        services.AddScoped<IRolePermissionService, RolePermissionService>();

        // clients & scopes (one implementation class may serve several narrow interfaces)
        services.AddScoped<ClientQueryService>();
        services.AddScoped<IClientQueryService>(sp => sp.GetRequiredService<ClientQueryService>());
        services.AddScoped<IClientAccessPolicy>(sp => sp.GetRequiredService<ClientQueryService>());
        services.AddScoped<IClientCommandService, ClientCommandService>();
        services.AddScoped<IScopeQueryService, ScopeQueryService>();
        services.AddScoped<IScopeCommandService, ScopeCommandService>();

        // auditing, sessions, notifications
        services.AddScoped<IAuditWriter, AuditWriter>();
        services.AddScoped<IAuditReader, AuditReader>();
        services.AddScoped<ISessionRevoker, OpenIddictSessionRevoker>();
        services.AddScoped<IUserNotifier, LoggingUserNotifier>(); // replace with an SMS/email implementation
        services.AddScoped<ISecurityNotices, SecurityNotices>();

        // two-step sign-in: encrypted secrets and one-time codes
        services.AddSingleton<MfaSecretProtector>();
        services.AddScoped<IAuthenticatorVerifier, AuthenticatorVerifier>();
        if (environment.IsStrict())
        {
            services.AddHostedService<MissingNotifierStartupWarning>(); // loud, once per start, until a real notifier replaces the default
        }

        // startup & background work
        services.AddScoped<IDataSeeder, RoleSeeder>();
        services.AddScoped<IDataSeeder, ScopeSeeder>();
        services.AddScoped<IDataSeeder, BootstrapSuperAdminSeeder>();
        services.AddScoped<IDataSeeder, MfaSecretUpgradeSeeder>();
        services.AddScoped<IDataSeeder, OpenIddictPermissionUpgradeSeeder>();
        services.AddHostedService<TokenPruningService>();
        return services;
    }
}
