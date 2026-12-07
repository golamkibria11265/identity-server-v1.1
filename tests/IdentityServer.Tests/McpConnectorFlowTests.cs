using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

/// <summary>
/// The whole MCP story from docs/mcp-onboarding.md, end to end: a connector (Claude-like) is registered by an administrator with the connect
/// scope only, tool access is allowed later by an administrator, and a user receives it only through their role.
/// </summary>
public class McpConnectorFlowTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private static string[] Claim(string jwt, string name)
    {
        var value = TestHelpers.JwtPayload(jwt).TryGetProperty(name, out var element) ? element : default;
        return value.ValueKind switch
        {
            JsonValueKind.Array => value.EnumerateArray().Select(v => v.GetString()!).ToArray(),
            JsonValueKind.String => value.GetString()!.Split(' ', StringSplitOptions.RemoveEmptyEntries),
            _ => []
        };
    }

    [Fact]
    public async Task Connector_registers_with_connect_only_then_gets_tool_access_through_admin_and_role_grants()
    {
        var suffix = ApiFactory.Unique();
        var audience = "mcp-crm-" + suffix;
        var connect = $"mcp.crm{suffix}:connect";
        var search = $"mcp.crm{suffix}:search";
        var role = "crm-agent-" + suffix;

        // 1. The MCP server's scopes (one connect scope + one tool scope, both with the server's own audience), and a role.
        foreach (var scope in new[] { connect, search })
        {
            Assert.True((await factory.WithServiceAsync(sp => sp.GetRequiredService<IScopeCommandService>().CreateAsync(
                new SaveScopeRequest { Name = scope, Resources = [audience] }))).Succeeded);
        }
        Assert.True((await factory.WithServiceAsync(sp => sp.GetRequiredService<IRoleService>().CreateAsync(new CreateRoleRequest { Name = role }))).Succeeded);
        Assert.True((await factory.WithServiceAsync(sp => sp.GetRequiredService<IRolePermissionService>().SetAsync(role,
            new SetRolePermissionsRequest { Scopes = [connect, search] }))).Succeeded);

        // 2. An administrator registers the connector with the baseline only: the connect scope is allowed, the tool scope is not.
        var clientId = "mcp-connector-" + suffix;
        var registered = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RegisterAsync(new RegisterClientRequest
        {
            ClientId = clientId,
            DisplayName = "Claude connector",
            ClientType = ClientKind.Public,
            ApplicationType = ApplicationType.Mcp,
            RedirectUris = [AuthHelpers.CallbackUri],
            GrantTypes = [AppGrantTypes.AuthorizationCode],
            Scopes = ["openid", connect]
        }));
        Assert.True(registered.Succeeded, registered.Error?.Message);

        // 3. Two users: one whose role allows the MCP server, one whose role allows nothing.
        var allowedUser = await factory.CreateUserAsync(roles: [role]);
        var plainUser = await factory.CreateUserAsync(roles: [AppRoles.User]);

        // Connected with the baseline only: the allowed user can connect (audience present) but has no tool scope yet,
        // because the application itself was not allowed to ask for it.
        var before = (await factory.SignInWithCodeAsync(clientId, null, allowedUser.Email, ApiFactory.StrongPassword, $"openid {connect}"))
            .GetProperty("access_token").GetString()!;
        Assert.Contains(connect, Claim(before, "scope"));
        Assert.DoesNotContain(search, Claim(before, "scope"));
        Assert.Contains(audience, Claim(before, "aud"));

        // 4. Later, an administrator allows the tool scope for the application.
        var client = (await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientQueryService>().GetAsync(clientId))).Value!;
        var updated = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().UpdateAsync(clientId, new UpdateClientRequest
        {
            DisplayName = client.DisplayName,
            RedirectUris = client.RedirectUris.ToList(),
            PostLogoutRedirectUris = client.PostLogoutRedirectUris.ToList(),
            GrantTypes = client.GrantTypes.ToList(),
            Scopes = [.. client.Scopes, search],
            ApplicationType = ApplicationType.Mcp
        }));
        Assert.True(updated.Succeeded, updated.Error?.Message);

        // 5. Now the tool scope reaches a user only through their role: allowed by application AND role.
        var allowed = (await factory.SignInWithCodeAsync(clientId, null, allowedUser.Email, ApiFactory.StrongPassword, $"openid {connect} {search}"))
            .GetProperty("access_token").GetString()!;
        Assert.Contains(search, Claim(allowed, "scope"));
        Assert.Contains(audience, Claim(allowed, "aud"));

        var denied = (await factory.SignInWithCodeAsync(clientId, null, plainUser.Email, ApiFactory.StrongPassword, $"openid {connect} {search}"))
            .GetProperty("access_token").GetString()!;
        Assert.DoesNotContain(search, Claim(denied, "scope"));
        Assert.DoesNotContain(connect, Claim(denied, "scope"));
        Assert.DoesNotContain(audience, Claim(denied, "aud"));
    }
}
