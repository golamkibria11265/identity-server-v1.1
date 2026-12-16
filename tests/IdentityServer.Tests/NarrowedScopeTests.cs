using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using IdentityServer.Application.Common;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Contracts;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

/// <summary>
/// RFC 6749 §3.3 / §4.1.2.1: the server may grant fewer scopes than requested, but when none of the requested scopes can be granted
/// the request fails with invalid_scope instead of silently issuing a token that carries nothing. Narrowing is audited.
/// </summary>
public class NarrowedScopeTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private sealed record Setup(string Scope, string ClientId, string Secret, string Email);

    private async Task<Setup> ArrangeAsync()
    {
        var suffix = ApiFactory.Unique();
        var scope = $"narrow{suffix}:read";
        var role = "narrow-" + suffix;
        Assert.True((await factory.WithServiceAsync(sp => sp.GetRequiredService<IRoleService>().CreateAsync(new CreateRoleRequest { Name = role }))).Succeeded);
        Assert.True((await factory.WithServiceAsync(sp => sp.GetRequiredService<IScopeCommandService>().CreateAsync(new SaveScopeRequest { Name = scope }))).Succeeded);
        var user = await factory.CreateUserAsync(roles: [role]); // the role allows nothing
        var (id, secret) = await factory.RegisterClientAsync(["authorization_code"], ["openid", scope], [AuthHelpers.CallbackUri]);
        return new Setup(scope, id, secret, user.Email);
    }

    [Fact]
    public async Task A_request_where_no_scope_can_be_granted_fails_with_invalid_scope()
    {
        var s = await ArrangeAsync();
        var browser = await factory.BrowserLoginAsync(s.Email, ApiFactory.StrongPassword);
        var (_, challenge) = AuthHelpers.Pkce();

        var response = await browser.GetAsync(AuthHelpers.AuthorizeUrl(s.ClientId, AuthHelpers.CallbackUri, s.Scope, challenge, state: "st1"));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var query = System.Web.HttpUtility.ParseQueryString(response.Headers.Location!.Query);
        Assert.Equal("invalid_scope", query["error"]);
        Assert.Equal("st1", query["state"]);
        Assert.Null(query["code"]);
    }

    [Fact]
    public async Task A_request_narrowed_by_the_users_roles_still_succeeds_and_is_audited_against_the_application()
    {
        var s = await ArrangeAsync();

        var body = await factory.SignInWithCodeAsync(s.ClientId, s.Secret, s.Email, ApiFactory.StrongPassword, $"openid {s.Scope}");

        var granted = TestHelpers.JwtPayload(body.GetProperty("access_token").GetString()!).GetProperty("scope").GetString()!;
        Assert.DoesNotContain(s.Scope, granted.Split(' '));
        var entries = await factory.WithServiceAsync(sp => sp.GetRequiredService<IAuditReader>().QueryAsync(new AuditQuery("auth.scope.narrowed", PageSize: 100)));
        var entry = Assert.Single(entries.Items, e => e.Target == s.ClientId);
        Assert.Contains(s.Scope, entry.Details);
    }

    [Fact]
    public async Task A_request_that_is_not_narrowed_writes_no_narrowing_audit_entry()
    {
        var s = await ArrangeAsync();

        await factory.SignInWithCodeAsync(s.ClientId, s.Secret, s.Email, ApiFactory.StrongPassword, "openid");

        var entries = await factory.WithServiceAsync(sp => sp.GetRequiredService<IAuditReader>().QueryAsync(new AuditQuery("auth.scope.narrowed", PageSize: 100)));
        Assert.DoesNotContain(entries.Items, e => e.Target == s.ClientId);
    }
}

/// <summary>The device flow applies the same rule: the user is shown what they would really give, and nothing allowed means denied.</summary>
public partial class NarrowedDeviceScopeTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    private sealed record Setup(string Scope, string ClientId, string Email);

    private async Task<Setup> ArrangeAsync()
    {
        var suffix = ApiFactory.Unique();
        var scope = $"narrowdev{suffix}:read";
        var role = "narrowdev-" + suffix;
        Assert.True((await factory.WithServiceAsync(sp => sp.GetRequiredService<IRoleService>().CreateAsync(new CreateRoleRequest { Name = role }))).Succeeded);
        Assert.True((await factory.WithServiceAsync(sp => sp.GetRequiredService<IScopeCommandService>().CreateAsync(new SaveScopeRequest { Name = scope }))).Succeeded);
        var user = await factory.CreateUserAsync(roles: [role]); // the role allows nothing
        var (id, _) = await factory.RegisterClientAsync([AppGrantTypes.DeviceCode], ["openid", scope], type: "public");
        return new Setup(scope, id, user.Email);
    }

    private async Task<JsonElement> StartAsync(Setup s, string scope)
    {
        var response = await _client.PostAsync("/connect/device", new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = s.ClientId, ["scope"] = scope }));
        var body = await response.ReadJsonAsync();
        Assert.True(response.IsSuccessStatusCode, body.ToString());
        return body;
    }

    private static async Task<string> OpenAsync(HttpClient browser, JsonElement device) =>
        await (await browser.GetAsync(new Uri(device.GetProperty("verification_uri_complete").GetString()!).PathAndQuery)).Content.ReadAsStringAsync();

    private static Task<HttpResponseMessage> ApproveAsync(HttpClient browser, string html) =>
        browser.PostAsync("/connect/verify", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = AuthHelpers.AntiforgeryToken().Match(html).Groups[1].Value,
            ["user_code"] = UserCodeField().Match(html).Groups[1].Value,
            ["decision"] = "approve"
        }));

    [Fact]
    public async Task The_approval_page_lists_only_the_scopes_the_user_would_really_give()
    {
        var s = await ArrangeAsync();
        var device = await StartAsync(s, $"openid {s.Scope}");
        var browser = await factory.BrowserLoginAsync(s.Email, ApiFactory.StrongPassword);

        var html = await OpenAsync(browser, device);

        Assert.Contains("Allow this device?", html);
        Assert.Contains("openid", html);
        Assert.DoesNotContain(s.Scope, html);
    }

    [Fact]
    public async Task Approving_a_code_where_no_scope_can_be_granted_denies_the_device()
    {
        var s = await ArrangeAsync();
        var device = await StartAsync(s, s.Scope);
        var browser = await factory.BrowserLoginAsync(s.Email, ApiFactory.StrongPassword);

        var approved = await ApproveAsync(browser, await OpenAsync(browser, device));
        Assert.Contains("denied=true", approved.Headers.Location!.OriginalString);

        var poll = await _client.RequestTokenAsync(new()
        {
            ["grant_type"] = AppGrantTypes.DeviceCode, ["client_id"] = s.ClientId, ["device_code"] = device.GetProperty("device_code").GetString()!
        });
        Assert.Equal("access_denied", (await poll.ReadJsonAsync()).GetProperty("error").GetString());
    }

    [GeneratedRegex("name=\"user_code\" value=\"([^\"]+)\"")]
    private static partial Regex UserCodeField();
}
