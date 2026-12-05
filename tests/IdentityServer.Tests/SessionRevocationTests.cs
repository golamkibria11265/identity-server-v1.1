using System.Net;
using IdentityServer.Application.Abstractions;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

/// <summary>Sessions must die when an account is disabled, and must NOT die when nothing security-relevant changed.</summary>
public class SessionRevocationTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private static readonly string[] UserScopes = ["openid", "profile", "email", "roles", "offline_access"];
    private readonly HttpClient _client = factory.CreateClient();

    [Fact]
    public async Task Saving_a_user_without_changing_roles_does_not_sign_them_out_everywhere()
    {
        var user = await factory.CreateUserAsync(roles: ["user"]);
        var (id, secret) = await factory.RegisterClientAsync(["authorization_code", "refresh_token"], UserScopes, [AuthHelpers.CallbackUri]);
        var login = await factory.SignInWithCodeAsync(id, secret, user.Email, ApiFactory.StrongPassword, "openid offline_access");
        var refresh = login.GetProperty("refresh_token").GetString()!;

        // An admin re-saves the same roles (this is what every "Save" in the panel does).
        var saved = await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserRoleService>().SetRolesAsync(user.Id, ["user"]));
        Assert.True(saved.Succeeded, saved.Error?.Message);

        var refreshed = await _client.RequestTokenAsync(new()
        {
            ["grant_type"] = "refresh_token", ["client_id"] = id, ["client_secret"] = secret, ["refresh_token"] = refresh
        });
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
    }

    [Fact]
    public async Task A_deactivated_administrator_loses_panel_access_immediately()
    {
        var admin = await factory.CreateUserAsync(roles: ["admin"]);
        var session = await factory.BrowserLoginAsync(admin.Email, ApiFactory.StrongPassword);
        Assert.Equal(HttpStatusCode.OK, (await session.GetAsync("/admin/users")).StatusCode);

        await factory.WithServiceAsync(sp => sp.GetRequiredService<IUserCommandService>().SetActiveAsync(admin.Id, false));

        var after = await session.GetAsync("/admin/users");
        Assert.NotEqual(HttpStatusCode.OK, after.StatusCode);
    }
}
