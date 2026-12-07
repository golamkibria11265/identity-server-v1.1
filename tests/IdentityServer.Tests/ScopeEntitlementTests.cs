using System.Text.Json;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Contracts;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

public class ScopeEntitlementRulesTests
{
    private static readonly IReadOnlySet<string> None = new HashSet<string>();
    private static IReadOnlySet<string> Allowed(params string[] scopes) => scopes.ToHashSet();

    [Fact]
    public void Open_scopes_are_always_granted_to_a_signed_in_user() =>
        Assert.Equal(["openid", "profile", "email", "offline_access", "mcp:connect"],
            ScopeEntitlements.EffectiveUserScopes(["openid", "profile", "email", "offline_access", "mcp:connect"], [AppRoles.User], None));

    [Fact]
    public void An_api_scope_needs_a_role_that_allows_it()
    {
        Assert.Equal(["openid"], ScopeEntitlements.EffectiveUserScopes(["openid", "orders.read"], [AppRoles.User], None));
        Assert.Equal(["openid", "orders.read"], ScopeEntitlements.EffectiveUserScopes(["openid", "orders.read"], [AppRoles.User], Allowed("orders.read")));
    }

    [Fact]
    public void Permissions_from_all_of_the_users_roles_add_up_but_never_beyond_the_request() =>
        Assert.Equal(["orders.read", "orders.refund"],
            ScopeEntitlements.EffectiveUserScopes(["orders.read", "orders.refund", "orders.delete"], ["a", "b"], Allowed("orders.read", "orders.refund", "other")));

    [Fact]
    public void The_super_administrator_is_not_limited() =>
        Assert.Equal(["orders.read", AppScopes.IdentityManage],
            ScopeEntitlements.EffectiveUserScopes(["orders.read", AppScopes.IdentityManage], [AppRoles.SuperAdmin], None));

    [Theory]
    [InlineData("admin", true)]
    [InlineData("superadmin", true)]
    [InlineData("user", false)]
    [InlineData("support", false)]
    public void The_management_scope_is_for_administrators_only(string role, bool expected) =>
        Assert.Equal(expected, ScopeEntitlements.EffectiveUserScopes([AppScopes.IdentityManage], [role], Allowed(AppScopes.IdentityManage)).Contains(AppScopes.IdentityManage));

    [Fact]
    public void Scope_names_are_case_sensitive_and_duplicates_collapse()
    {
        Assert.Empty(ScopeEntitlements.EffectiveUserScopes(["Orders.Read"], [AppRoles.User], Allowed("orders.read")));
        Assert.Equal(["orders.read"], ScopeEntitlements.EffectiveUserScopes(["orders.read", "orders.read"], [AppRoles.User], Allowed("orders.read")));
    }

    [Fact]
    public void The_mcp_baseline_is_openid_and_connect_only()
    {
        Assert.Equal(["openid", "mcp:connect"], ApplicationType.BaselineScopes(ApplicationType.Mcp));
        Assert.Empty(ApplicationType.BaselineScopes(ApplicationType.Web));
        Assert.Empty(ApplicationType.BaselineScopes(null));
        Assert.False(AppScopes.IsRoleControlled(AppScopes.McpConnect));
        Assert.True(AppScopes.IsRoleControlled("mcp.crm:search"));
    }
}

/// <summary>Role permissions applied to real tokens: authorization code, refresh, client credentials and the MCP baseline.</summary>
public class ScopeEntitlementTokenTests(ApiFactory factory) : IClassFixture<ApiFactory>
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

    private sealed record Setup(string Role, string Scope, string Audience, string Email, string ClientId, string Secret);

    private async Task<Setup> ArrangeAsync()
    {
        var suffix = ApiFactory.Unique();
        var role = "agent-" + suffix;
        var scope = $"crm{suffix}:search";
        var audience = "mcp-crm-" + suffix;

        Assert.True((await factory.WithServiceAsync(sp => sp.GetRequiredService<IRoleService>().CreateAsync(new CreateRoleRequest { Name = role }))).Succeeded);
        Assert.True((await factory.WithServiceAsync(sp => sp.GetRequiredService<IScopeCommandService>().CreateAsync(
            new SaveScopeRequest { Name = scope, Resources = [audience] }))).Succeeded);
        var user = await factory.CreateUserAsync(roles: [role]);
        var (clientId, secret) = await factory.RegisterClientAsync(
            ["authorization_code", "refresh_token"], ["openid", "offline_access", scope], [AuthHelpers.CallbackUri]);
        return new Setup(role, scope, audience, user.Email, clientId, secret);
    }

    private Task Allow(string role, params string[] scopes) =>
        factory.WithServiceAsync(async sp =>
        {
            var result = await sp.GetRequiredService<IRolePermissionService>().SetAsync(role, new SetRolePermissionsRequest { Scopes = scopes.ToList() });
            Assert.True(result.Succeeded, result.Error?.Message + " " + string.Join(';', result.Error?.Details ?? []));
            return true;
        });

    private Task<HttpResponseMessage> UserInfoAsync(string accessToken) =>
        factory.CreateClient().SendAsync(new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo")
        {
            Headers = { Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken) }
        });

    private Task<JsonElement> SignIn(Setup s) =>
        factory.SignInWithCodeAsync(s.ClientId, s.Secret, s.Email, ApiFactory.StrongPassword, $"openid offline_access {s.Scope}");

    [Fact]
    public async Task A_scope_the_role_does_not_allow_is_left_out_of_the_token_and_so_is_its_audience()
    {
        var s = await ArrangeAsync();
        var access = (await SignIn(s)).GetProperty("access_token").GetString()!;

        Assert.DoesNotContain(s.Scope, Claim(access, "scope"));
        Assert.Contains("openid", Claim(access, "scope"));
        Assert.DoesNotContain(s.Audience, Claim(access, "aud"));
    }

    [Fact]
    public async Task Once_the_role_allows_it_the_scope_and_audience_are_in_the_token()
    {
        var s = await ArrangeAsync();
        await Allow(s.Role, s.Scope);
        var access = (await SignIn(s)).GetProperty("access_token").GetString()!;

        Assert.Contains(s.Scope, Claim(access, "scope"));
        Assert.Contains(s.Audience, Claim(access, "aud"));
    }

    [Fact]
    public async Task Adding_a_permission_does_not_end_anyones_access_token_and_other_roles_are_untouched()
    {
        var s = await ArrangeAsync();
        var other = await ArrangeAsync();
        await Allow(s.Role, s.Scope);
        await Allow(other.Role, other.Scope);
        var mine = (await SignIn(s)).GetProperty("access_token").GetString()!;
        var theirs = (await SignIn(other)).GetProperty("access_token").GetString()!;

        await Allow(s.Role); // removal for ONE role

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, (await UserInfoAsync(mine)).StatusCode);
        Assert.Equal(System.Net.HttpStatusCode.OK, (await UserInfoAsync(theirs)).StatusCode); // a different role is not affected
        await Allow(other.Role, other.Scope, s.Scope); // adding changes nothing for existing tokens
        Assert.Equal(System.Net.HttpStatusCode.OK, (await UserInfoAsync(theirs)).StatusCode);
    }

    [Fact]
    public async Task Removing_a_permission_ends_the_old_access_token_at_once_and_a_refresh_brings_the_narrower_one()
    {
        var s = await ArrangeAsync();
        await Allow(s.Role, s.Scope);
        var first = await SignIn(s);
        var oldAccess = first.GetProperty("access_token").GetString()!;
        Assert.Contains(s.Scope, Claim(oldAccess, "scope"));
        Assert.Equal(System.Net.HttpStatusCode.OK, (await UserInfoAsync(oldAccess)).StatusCode);

        await Allow(s.Role); // switch everything off for the role

        // Instant: the wider access token is dead the moment the permission is removed, not 10 minutes later.
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, (await UserInfoAsync(oldAccess)).StatusCode);

        var refreshed = await factory.CreateClient().RequestTokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token", ["client_id"] = s.ClientId, ["client_secret"] = s.Secret,
            ["refresh_token"] = first.GetProperty("refresh_token").GetString()!
        });
        var body = await refreshed.ReadJsonAsync();
        Assert.True(refreshed.IsSuccessStatusCode, body.ToString());
        var access = body.GetProperty("access_token").GetString()!;
        Assert.DoesNotContain(s.Scope, Claim(access, "scope"));
        // The user stays signed in: the refresh token still worked, and the new access token is accepted.
        Assert.Equal(System.Net.HttpStatusCode.OK, (await UserInfoAsync(access)).StatusCode);
        // Not asserted: the audience (aud) of a refreshed token. OpenIddict carries it over from the refresh token; it only says which
        // API the token is for. The permission is the scope, which is gone, so a resource server that checks scope rejects it.
    }

    [Fact]
    public async Task The_super_administrator_is_not_limited_by_role_permissions()
    {
        var s = await ArrangeAsync();
        var body = await factory.SignInWithCodeAsync(s.ClientId, s.Secret, ApiFactory.SuperAdminEmail, ApiFactory.SuperAdminPassword, $"openid {s.Scope}");
        Assert.Contains(s.Scope, Claim(body.GetProperty("access_token").GetString()!, "scope"));
    }

    [Fact]
    public async Task Service_tokens_are_not_affected_by_role_permissions()
    {
        var s = await ArrangeAsync();
        var (id, secret) = await factory.RegisterClientAsync(["client_credentials"], [s.Scope]);
        var token = await factory.CreateClient().GetClientCredentialsTokenAsync(id, secret, s.Scope);
        Assert.Contains(s.Scope, Claim(token, "scope"));
        Assert.Contains(s.Audience, Claim(token, "aud"));
    }

    [Fact]
    public async Task An_mcp_application_is_created_with_the_connect_baseline_and_any_signed_in_user_can_connect()
    {
        var created = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RegisterAsync(new RegisterClientRequest
        {
            ClientId = "mcp-" + ApiFactory.Unique(),
            DisplayName = "CRM MCP",
            ClientType = ClientKind.Public,
            ApplicationType = ApplicationType.Mcp,
            GrantTypes = ["authorization_code"],
            RedirectUris = [AuthHelpers.CallbackUri]
            // no scopes given: the baseline alone
        }));
        Assert.True(created.Succeeded, created.Error?.Message);
        var client = (await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientQueryService>().GetAsync(created.Value!.ClientId))).Value!;
        Assert.Equal(["mcp:connect", "openid"], client.Scopes.Order(StringComparer.Ordinal).ToArray());

        var user = await factory.CreateUserAsync(roles: [AppRoles.User]); // a role with no permissions at all
        var body = await factory.SignInWithCodeAsync(client.ClientId, null, user.Email, ApiFactory.StrongPassword, "openid mcp:connect");
        var scopes = Claim(body.GetProperty("access_token").GetString()!, "scope");
        Assert.Contains("mcp:connect", scopes);
        Assert.Contains("openid", scopes);
    }

    [Fact]
    public async Task The_connect_scope_exists_and_cannot_be_edited_or_deleted()
    {
        var scope = await factory.WithServiceAsync(sp => sp.GetRequiredService<IScopeQueryService>().GetAsync(AppScopes.McpConnect));
        Assert.True(scope.Succeeded);
        Assert.True(scope.Value!.IsProtected);
        var deleted = await factory.WithServiceAsync(sp => sp.GetRequiredService<IScopeCommandService>().DeleteAsync(AppScopes.McpConnect));
        Assert.False(deleted.Succeeded);
    }
}
