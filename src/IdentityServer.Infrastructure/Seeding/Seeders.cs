using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using IdentityServer.Infrastructure.Persistence;
using IdentityServer.Infrastructure.Persistence.Entities;
using IdentityServer.Application.Configuration;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;

namespace IdentityServer.Infrastructure.Seeding;

internal sealed class RoleSeeder(RoleManager<AspNetRole> roleManager) : IDataSeeder
{
    public int Order => 10;

    public async Task SeedAsync(CancellationToken ct)
    {
        foreach (var role in AppRoles.All)
        {
            if (!await roleManager.RoleExistsAsync(role))
            {
                (await roleManager.CreateAsync(new AspNetRole { Name = role })).ThrowIfFailed($"creating role '{role}'");
            }
        }
    }
}

internal sealed class ScopeSeeder(
    IOpenIddictScopeManager manager,
    IOptions<SeedOptions> options) : IDataSeeder
{
    public int Order => 20;

    public async Task SeedAsync(CancellationToken ct)
    {
        await EnsureAsync(AppScopes.IdentityManage, "Manage the identity server", [AppScopes.IdentityApiResource], ct);
        await EnsureAsync(AppScopes.McpConnect, "Connect an MCP client (no tool access)", [], ct);
        foreach (var scope in options.Value.Scopes.Where(s => !string.IsNullOrWhiteSpace(s.Name)))
        {
            await EnsureAsync(scope.Name.Trim(), scope.DisplayName, scope.Resources, ct);
        }
    }

    private async Task EnsureAsync(string name, string? displayName, IEnumerable<string> resources, CancellationToken ct)
    {
        if (await manager.FindByNameAsync(name, ct) is not null)
        {
            return;
        }
        var descriptor = new OpenIddictScopeDescriptor { Name = name, DisplayName = displayName };
        descriptor.Resources.UnionWith(resources.Where(r => !string.IsNullOrWhiteSpace(r)));
        await manager.CreateAsync(descriptor, ct);
    }
}

/// <summary>
/// Creates THE super administrator (the only account that can create admins and users) from configuration.
/// Runs only when no super administrator exists. It writes through UserManager on purpose: the user services refuse
/// to hand out the superadmin role to anyone, so "there is exactly one" cannot be bypassed from the API or the panel.
/// </summary>
internal sealed class BootstrapSuperAdminSeeder(
    UserManager<AspNetUser> userManager,
    IAuditWriter audit,
    IOptions<BootstrapSuperAdminOptions> options,
    TimeProvider clock,
    ILogger<BootstrapSuperAdminSeeder> logger) : IDataSeeder
{
    public int Order => 30;

    public async Task SeedAsync(CancellationToken ct)
    {
        if ((await userManager.GetUsersInRoleAsync(AppRoles.SuperAdmin)).Count > 0)
        {
            return;
        }

        var o = options.Value;
        if (string.IsNullOrWhiteSpace(o.Email) || string.IsNullOrWhiteSpace(o.Password) || string.IsNullOrWhiteSpace(o.Mobile))
        {
            logger.LogWarning("No super administrator exists and BootstrapSuperAdmin:Email/Mobile/Password are not set. " +
                              "The admin panel will be unreachable until they are provided in appsettings for the first start.");
            return;
        }

        var email = o.Email.Trim();
        var mobile = o.Mobile.Trim();
        if (await userManager.FindByNameAsync(mobile) is not null || await userManager.FindByEmailAsync(email) is not null)
        {
            // An ordinary account already uses these identifiers. Never silently promote it: that would be privilege escalation.
            throw new InvalidOperationException(
                "BootstrapSuperAdmin email or mobile already belongs to an existing account. Choose unused values; existing accounts are never promoted.");
        }

        var user = new AspNetUser
        {
            Name = string.IsNullOrWhiteSpace(o.Name) ? "Super Administrator" : o.Name.Trim(),
            Email = email,
            UserName = mobile,
            PhoneNumber = mobile,
            IsActive = true,
            LockoutEnabled = true,
            CreatedAtUtc = clock.GetUtcNow().UtcDateTime
        };

        (await userManager.CreateAsync(user, o.Password)).ThrowIfFailed("creating the super administrator");
        (await userManager.AddToRoleAsync(user, AppRoles.SuperAdmin)).ThrowIfFailed("assigning the superadmin role");

        await audit.WriteAsync("bootstrap.superadmin.create", true, user.Id.ToString(), "Created at first start", ct: ct);
        logger.LogInformation("Super administrator created. Delete the BootstrapSuperAdmin section from appsettings now.");
    }
}

/// <summary>Runs migrations (optional) and seeders at startup, in order. Failures abort startup (fail fast).</summary>
internal sealed class StartupInitializer(
    IServiceProvider services,
    IOptions<DatabaseOptions> options,
    ILogger<StartupInitializer> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await using var scope = services.CreateAsyncScope();

        if (options.Value.MigrateOnStartup)
        {
            logger.LogInformation("Applying database migrations...");
            await scope.ServiceProvider.GetRequiredService<DotNetContext>().Database.MigrateAsync(cancellationToken);
        }

        if (!options.Value.SeedOnStartup)
        {
            return;
        }
        foreach (var seeder in scope.ServiceProvider.GetServices<IDataSeeder>().OrderBy(s => s.Order))
        {
            await seeder.SeedAsync(cancellationToken);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}

internal static class IdentityResultExtensions
{
    public static void ThrowIfFailed(this IdentityResult result, string operation)
    {
        if (!result.Succeeded)
        {
            throw new InvalidOperationException($"Error {operation}: {string.Join("; ", result.Errors.Select(e => e.Description))}");
        }
    }
}
