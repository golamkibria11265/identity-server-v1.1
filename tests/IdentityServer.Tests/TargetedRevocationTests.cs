using System.Net;
using System.Text.Json;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Contracts;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

/// <summary>
/// Taking a scope away ends only the sessions that actually hold it. Everyone else on the same application, or in the same role,
/// stays signed in: revoking them all would sign out people whose access did not change.
/// </summary>
public class TargetedRevocationTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    private sealed record Env(string ScopeA, string ScopeB, string Role, string ClientId, string Secret);

    private async Task<string> NewScopeAsync()
    {
        var name = $"rev{ApiFactory.Unique()}:read";
        var created = await factory.WithServiceAsync(sp => sp.GetRequiredService<IScopeCommandService>().CreateAsync(new SaveScopeRequest { Name = name }));
        Assert.True(created.Succeeded, created.Error?.Message);
        return name;
    }

    private async Task<string> NewRoleAsync(params string[] scopes)
    {
        var role = "rev-" + ApiFactory.Unique();
        Assert.True((await factory.WithServiceAsync(sp => sp.GetRequiredService<IRoleService>().CreateAsync(new CreateRoleRequest { Name = role }))).Succeeded);
        await SetPermissionsAsync(role, scopes);
        return role;
    }

    private Task SetPermissionsAsync(string role, params string[] scopes) =>
        factory.WithServiceAsync(async sp =>
        {
            var result = await sp.GetRequiredService<IRolePermissionService>().SetAsync(role, new SetRolePermissionsRequest { Scopes = scopes.ToList() });
            Assert.True(result.Succeeded, result.Error?.Message + " " + string.Join(';', result.Error?.Details ?? []));
            return true;
        });

    private async Task<Env> ArrangeAsync()
    {
        var (a, b) = (await NewScopeAsync(), await NewScopeAsync());
        var role = await NewRoleAsync(a, b);
        var (id, secret) = await factory.RegisterClientAsync(["authorization_code", "refresh_token"], ["openid", "offline_access", a, b], [AuthHelpers.CallbackUri]);
        return new Env(a, b, role, id, secret);
    }

    private async Task<JsonElement> SignInAsync(Env e, string scope, params string[] roles) =>
        await factory.SignInWithCodeAsync(e.ClientId, e.Secret, (await factory.CreateUserAsync(roles: roles.Length == 0 ? [e.Role] : roles)).Email, ApiFactory.StrongPassword, scope);

    private async Task<HttpStatusCode> UserInfoAsync(JsonElement tokens) =>
        (await _client.SendAsync(new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo")
        {
            Headers = { Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", tokens.GetProperty("access_token").GetString()!) }
        })).StatusCode;

    private Task<HttpResponseMessage> RefreshAsync(Env e, JsonElement tokens) =>
        _client.RequestTokenAsync(new()
        {
            ["grant_type"] = "refresh_token", ["client_id"] = e.ClientId, ["client_secret"] = e.Secret,
            ["refresh_token"] = tokens.GetProperty("refresh_token").GetString()!
        });

    private async Task UpdateClientAsync(Env e, string[] grants, string[] scopes)
    {
        var result = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().UpdateAsync(e.ClientId, new UpdateClientRequest
        {
            DisplayName = "Updated " + e.ClientId, GrantTypes = grants.ToList(), Scopes = scopes.ToList(), RedirectUris = [AuthHelpers.CallbackUri]
        }));
        Assert.True(result.Succeeded, result.Error?.Message + " " + string.Join(';', result.Error?.Details ?? []));
    }

    [Fact]
    public async Task Removing_a_scope_from_an_application_signs_out_only_the_sessions_that_hold_it()
    {
        var e = await ArrangeAsync();
        var holdsA = await SignInAsync(e, $"openid offline_access {e.ScopeA}");
        var holdsB = await SignInAsync(e, $"openid offline_access {e.ScopeB}");
        var holdsNone = await SignInAsync(e, "openid offline_access");

        await UpdateClientAsync(e, ["authorization_code", "refresh_token"], ["openid", "offline_access", e.ScopeB]); // the application loses A

        Assert.Equal(HttpStatusCode.Unauthorized, await UserInfoAsync(holdsA));
        Assert.NotEqual(HttpStatusCode.OK, (await RefreshAsync(e, holdsA)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, await UserInfoAsync(holdsB));
        Assert.Equal(HttpStatusCode.OK, (await RefreshAsync(e, holdsB)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, await UserInfoAsync(holdsNone));
        Assert.Equal(HttpStatusCode.OK, (await RefreshAsync(e, holdsNone)).StatusCode);
    }

    [Fact]
    public async Task Removing_a_grant_type_from_an_application_still_signs_out_every_session()
    {
        var e = await ArrangeAsync();
        var first = await SignInAsync(e, $"openid offline_access {e.ScopeA}");
        var second = await SignInAsync(e, "openid offline_access");

        await UpdateClientAsync(e, ["authorization_code"], ["openid", "offline_access", e.ScopeA, e.ScopeB]); // refresh_token removed

        Assert.Equal(HttpStatusCode.Unauthorized, await UserInfoAsync(first));
        Assert.Equal(HttpStatusCode.Unauthorized, await UserInfoAsync(second));
    }

    [Fact]
    public async Task Removing_a_role_permission_ends_the_access_tokens_only_of_members_who_hold_that_scope()
    {
        var e = await ArrangeAsync();
        var holdsA = await SignInAsync(e, $"openid offline_access {e.ScopeA}");
        var holdsB = await SignInAsync(e, $"openid offline_access {e.ScopeB}");

        await SetPermissionsAsync(e.Role, e.ScopeB); // the role loses A

        Assert.Equal(HttpStatusCode.Unauthorized, await UserInfoAsync(holdsA));
        Assert.Equal(HttpStatusCode.OK, await UserInfoAsync(holdsB)); // same role, never held A: untouched
        Assert.Equal(HttpStatusCode.OK, (await RefreshAsync(e, holdsA)).StatusCode); // still signed in, now with the narrower set
    }

    [Fact]
    public async Task Removing_a_role_permission_keeps_the_sessions_of_members_whose_other_role_still_grants_it()
    {
        var e = await ArrangeAsync();
        var other = await NewRoleAsync(e.ScopeA);
        var covered = await SignInAsync(e, $"openid offline_access {e.ScopeA}", e.Role, other);
        var exposed = await SignInAsync(e, $"openid offline_access {e.ScopeA}", e.Role);

        await SetPermissionsAsync(e.Role, e.ScopeB); // the first role loses A

        Assert.Equal(HttpStatusCode.OK, await UserInfoAsync(covered));
        Assert.Equal(HttpStatusCode.Unauthorized, await UserInfoAsync(exposed));
    }
}
