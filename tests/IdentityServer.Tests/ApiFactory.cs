using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Contracts;
using IdentityServer.Infrastructure.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace IdentityServer.Tests;

/// <summary>Boots the real application (real pipeline, real OpenIddict) on an in-memory database.</summary>
public sealed class ApiFactory : WebApplicationFactory<Program>
{
    public const string SuperAdminEmail = "superadmin@test.local";
    public const string SuperAdminMobile = "+8801700000000";
    public const string SuperAdminPassword = "Sup3r-Passw0rd!x"; // test-only value
    public const string StrongPassword = "Valid-Passw0rd!9x"; // test-only value

    private readonly string _databaseName = Guid.NewGuid().ToString();

    /// <summary>Stands in for the SMS/email gateway: remembers every security notice, and can be told to fail.</summary>
    public RecordingNotifier Notifier { get; } = new();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.UseSetting("ConnectionStrings:DefaultConnection", "Server=unused;Database=unused");
        builder.UseSetting("Database:MigrateOnStartup", "false");
        builder.UseSetting("Database:SeedOnStartup", "true");
        builder.UseSetting("Security:RequireHttps", "false");
        builder.UseSetting("Security:AuthRateLimitPerMinute", "10000");
        builder.UseSetting("Security:GlobalRateLimitPerMinute", "100000");
        builder.UseSetting("Security:MaxFailedAccessAttempts", "5");
        builder.UseSetting("Security:TotpWindowSteps", "100"); // tests take a fresh (future) time step for every code: each code works once
        builder.UseSetting("TokenServer:AllowInsecureTransport", "true");
        builder.UseSetting("BootstrapSuperAdmin:Email", SuperAdminEmail);
        builder.UseSetting("BootstrapSuperAdmin:Mobile", SuperAdminMobile);
        builder.UseSetting("BootstrapSuperAdmin:Password", SuperAdminPassword);
        // Test API scopes (the shipped appsettings.json seeds none; Development seeds its own).
        builder.UseSetting("Seed:Scopes:0:Name", "read");
        builder.UseSetting("Seed:Scopes:1:Name", "write");

        builder.ConfigureTestServices(services =>
        {
            services.RemoveAll<IUserNotifier>();
            services.AddSingleton<IUserNotifier>(Notifier);
            services.RemoveAll<DbContextOptions<DotNetContext>>();
            services.RemoveAll<DbContextOptions>();
            services.AddDbContext<DotNetContext>(options =>
            {
                options.UseInMemoryDatabase(_databaseName);
                options.UseOpenIddict();
            });
        });
    }

    // ---- helpers shared by tests ----

    public static string Unique() => Guid.NewGuid().ToString("N")[..10];

    public static string NewMobile() => "+8801" + Random.Shared.NextInt64(100_000_000, 999_999_999);

    public async Task<T> WithServiceAsync<T>(Func<IServiceProvider, Task<T>> action)
    {
        await using var scope = Services.CreateAsyncScope();
        return await action(scope.ServiceProvider);
    }

    public async Task<(string ClientId, string Secret)> RegisterClientAsync(
        string[] grants, string[] scopes, string[]? redirects = null, string type = ClientKind.Confidential, bool introspection = false)
    {
        var clientId = "client-" + Unique();
        var result = await WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RegisterAsync(new RegisterClientRequest
        {
            ClientId = clientId,
            DisplayName = "Test " + clientId,
            ClientType = type,
            GrantTypes = grants.ToList(),
            Scopes = scopes.ToList(),
            RedirectUris = (redirects ?? []).ToList(),
            AllowIntrospection = introspection
        }));
        Assert.True(result.Succeeded, result.Error?.Message + " " + string.Join(';', result.Error?.Details ?? []));
        return (clientId, result.Value!.ClientSecret ?? string.Empty);
    }

    public async Task<(long Id, string Mobile, string Email)> CreateUserAsync(string[]? roles = null, string? password = null)
    {
        var mobile = NewMobile();
        var email = $"user-{Unique()}@test.local";
        var result = await WithServiceAsync(sp => sp.GetRequiredService<IUserCommandService>().CreateAsync(new CreateUserRequest
        {
            Name = "Test User",
            Email = email,
            MobileNumber = mobile,
            Password = password ?? StrongPassword,
            Roles = (roles ?? []).ToList()
        }));
        Assert.True(result.Succeeded, result.Error?.Message + " " + string.Join(';', result.Error?.Details ?? []));
        return (result.Value!.Id, mobile, email);
    }
}

public sealed class RecordingNotifier : IUserNotifier
{
    private readonly List<(long UserId, SecurityNotice Notice)> _notices = [];

    /// <summary>When true the gateway throws, like an outage.</summary>
    public volatile bool Fail;

    public IReadOnlyList<(long UserId, SecurityNotice Notice)> Notices { get { lock (_notices) return _notices.ToList(); } }

    public Task SendPasswordResetAsync(IdentityServer.Application.Contracts.UserDto user, string token, CancellationToken ct = default) => Task.CompletedTask;

    public Task SendSecurityNoticeAsync(IdentityServer.Application.Contracts.UserDto user, SecurityNotice notice, CancellationToken ct = default)
    {
        if (Fail) throw new InvalidOperationException("SMS gateway is down");
        lock (_notices) _notices.Add((user.Id, notice));
        return Task.CompletedTask;
    }
}
