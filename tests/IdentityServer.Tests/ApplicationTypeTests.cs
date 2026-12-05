using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using IdentityServer.Infrastructure.Clients;
using IdentityServer.Infrastructure.Persistence;
using IdentityServer.Infrastructure.Persistence.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

/// <summary>Application type rules (pure) and how the type is stored on the client (integration).</summary>
public class ApplicationTypeRulesTests
{
    private static readonly IReadOnlySet<string> Known = new HashSet<string> { "openid", "offline_access", "read" };
    private const string Code = "authorization_code";
    private const string Cc = "client_credentials";
    private const string Device = "urn:ietf:params:oauth:grant-type:device_code";

    private static Error? Validate(string? type, string clientType, string[] grants) =>
        ClientRules.Validate(clientType, grants, grants.Contains(Code) ? ["https://app.example.com/cb"] : [], [], ["openid"], Known, type);

    [Theory]
    [InlineData(null, "confidential", Cc)]            // untyped clients keep working exactly as before
    [InlineData("web", "confidential", Code)]
    [InlineData("spa", "public", Code)]
    [InlineData("mobile", "public", Code)]
    [InlineData("mcp", "public", Code)]
    [InlineData("mcp", "confidential", Code)]
    [InlineData("agent", "confidential", Cc)]
    [InlineData("agent", "confidential", Code)]
    [InlineData("service", "confidential", Cc)]
    [InlineData("device", "public", Device)]
    public void Safe_combinations_are_accepted(string? type, string clientType, string grant) =>
        Assert.Null(Validate(type, clientType, [grant]));

    [Theory]
    [InlineData("web", "public", Code)]               // server-side app must be able to keep a secret
    [InlineData("spa", "confidential", Code)]         // a browser app cannot keep a secret
    [InlineData("mobile", "confidential", Code)]      // a native app cannot keep a secret (RFC 8252)
    [InlineData("service", "public", Cc)]
    [InlineData("web", "confidential", Cc)]           // user-facing types need authorization_code
    [InlineData("mcp", "confidential", Cc)]
    [InlineData("device", "public", Code)]            // device type needs the device grant
    [InlineData("nonsense", "confidential", Cc)]      // unknown type
    public void Unsafe_combinations_are_rejected(string type, string clientType, string grant) =>
        Assert.NotNull(Validate(type, clientType, [grant]));

    [Fact]
    public void Service_cannot_use_interactive_or_refresh_grants() =>
        Assert.NotNull(Validate("service", "confidential", [Cc, Code]));

    [Fact]
    public void Type_is_normalized_and_empty_means_untyped()
    {
        Assert.Equal("mcp", ClientRules.CleanApplicationType("  MCP "));
        Assert.Null(ClientRules.CleanApplicationType("  "));
        Assert.Null(ClientRules.CleanApplicationType(null));
    }
}

public class ApplicationTypePersistenceTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private Task<Result<ClientSecretResult>> Register(string clientId, string? type, string clientKind, string[] grants) =>
        factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RegisterAsync(new RegisterClientRequest
        {
            ClientId = clientId,
            DisplayName = "Typed " + clientId,
            ClientType = clientKind,
            GrantTypes = grants.ToList(),
            Scopes = ["openid", "offline_access"],
            RedirectUris = ["https://app.example.com/cb"],
            ApplicationType = type
        }));

    private Task<Result<ClientDto>> Get(string clientId) =>
        factory.WithServiceAsync(sp => sp.GetRequiredService<IClientQueryService>().GetAsync(clientId));

    [Fact]
    public async Task Application_type_is_stored_and_returned()
    {
        var id = "typed-" + ApiFactory.Unique();
        var created = await Register(id, "MCP", ClientKind.Public, ["authorization_code"]);
        Assert.True(created.Succeeded, created.Error?.Message);
        Assert.Equal(ApplicationType.Mcp, (await Get(id)).Value!.ApplicationType);
    }

    [Fact]
    public async Task Untyped_client_has_no_application_type()
    {
        var id = "untyped-" + ApiFactory.Unique();
        Assert.True((await Register(id, null, ClientKind.Public, ["authorization_code"])).Succeeded);
        Assert.Null((await Get(id)).Value!.ApplicationType);
    }

    [Fact]
    public async Task Unsafe_combination_is_not_registered()
    {
        var id = "bad-" + ApiFactory.Unique();
        var result = await Register(id, ApplicationType.Spa, ClientKind.Confidential, ["authorization_code"]);
        Assert.False(result.Succeeded);
        Assert.False((await Get(id)).Succeeded);
    }

    [Fact]
    public async Task Update_without_a_type_keeps_it_and_still_enforces_its_rules()
    {
        var id = "keep-" + ApiFactory.Unique();
        Assert.True((await Register(id, ApplicationType.Spa, ClientKind.Public, ["authorization_code"])).Succeeded);

        UpdateClientRequest Update(params string[] grants) => new()
        {
            DisplayName = "Typed " + id,
            GrantTypes = grants.ToList(),
            Scopes = ["openid"],
            RedirectUris = ["https://app.example.com/cb"]
        };

        var kept = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().UpdateAsync(id, Update("authorization_code")));
        Assert.True(kept.Succeeded, kept.Error?.Message);
        Assert.Equal(ApplicationType.Spa, kept.Value!.ApplicationType);

        // The stored 'spa' type forbids dropping authorization_code, even though this request names no type.
        var broken = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().UpdateAsync(id, Update("urn:ietf:params:oauth:grant-type:device_code")));
        Assert.False(broken.Succeeded);
    }
}

public class RolePermissionSchemaTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    [Fact]
    public async Task Role_permissions_round_trip_and_are_scoped_to_the_role()
    {
        await factory.WithServiceAsync(async sp =>
        {
            var db = sp.GetRequiredService<DotNetContext>();
            var role = await db.Roles.FirstAsync(r => r.Name == AppRoles.User);
            db.RolePermissions.AddRange(
                new RolePermission { RoleId = role.Id, Scope = "orders:read" },
                new RolePermission { RoleId = role.Id, Scope = "orders:refund" });
            await db.SaveChangesAsync();
            return true;
        });

        var scopes = await factory.WithServiceAsync(async sp =>
        {
            var db = sp.GetRequiredService<DotNetContext>();
            var role = await db.Roles.FirstAsync(r => r.Name == AppRoles.User);
            return await db.RolePermissions.Where(p => p.RoleId == role.Id).Select(p => p.Scope).OrderBy(s => s).ToListAsync();
        });
        Assert.Equal(["orders:read", "orders:refund"], scopes);

        var adminScopes = await factory.WithServiceAsync(async sp =>
        {
            var db = sp.GetRequiredService<DotNetContext>();
            var admin = await db.Roles.FirstAsync(r => r.Name == AppRoles.Admin);
            return await db.RolePermissions.CountAsync(p => p.RoleId == admin.Id);
        });
        Assert.Equal(0, adminScopes);
    }

    [Fact]
    public async Task A_role_cannot_hold_the_same_scope_twice()
    {
        await Assert.ThrowsAnyAsync<Exception>(() => factory.WithServiceAsync(async sp =>
        {
            var db = sp.GetRequiredService<DotNetContext>();
            var role = await db.Roles.FirstAsync(r => r.Name == AppRoles.User);
            db.RolePermissions.AddRange(
                new RolePermission { RoleId = role.Id, Scope = "dup:scope" },
                new RolePermission { RoleId = role.Id, Scope = "dup:scope" });
            await db.SaveChangesAsync();
            return true;
        }));
    }

    [Fact]
    public async Task Model_deletes_a_roles_permissions_with_the_role_and_compares_scopes_case_sensitively()
    {
        await factory.WithServiceAsync(sp =>
        {
            // The design-time model is the one migrations are generated from (the runtime model drops relational annotations).
            var entity = sp.GetRequiredService<DotNetContext>().GetService<IDesignTimeModel>().Model.FindEntityType(typeof(RolePermission))!;
            Assert.Equal(["RoleId", "Scope"], entity.FindPrimaryKey()!.Properties.Select(p => p.Name));
            Assert.Equal(DeleteBehavior.Cascade, entity.GetForeignKeys().Single().DeleteBehavior);
            Assert.Equal("Latin1_General_100_BIN2", entity.FindProperty("Scope")!.GetCollation());
            return Task.FromResult(true);
        });
    }
}
