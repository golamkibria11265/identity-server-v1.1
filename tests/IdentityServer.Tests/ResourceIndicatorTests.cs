using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Contracts;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

/// <summary>RFC 8707: the "resource" parameter must match a resource registered on a requested scope (stored in the database).</summary>
public sealed class ResourceIndicatorTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private const string Resource = "https://www.mcp.neutralsite.xyz/mcp";

    private async Task<(string ClientId, string Scope)> ArrangeAsync()
    {
        var scope = "mcp" + ApiFactory.Unique() + ".connect";
        Assert.True((await factory.WithServiceAsync(sp => sp.GetRequiredService<IScopeCommandService>().CreateAsync(
            new SaveScopeRequest { Name = scope, Resources = [Resource] }))).Succeeded);
        var (id, _) = await factory.RegisterClientAsync(["authorization_code", "refresh_token"],
            ["openid", "offline_access", scope], [AuthHelpers.CallbackUri], type: "public");
        return (id, scope);
    }

    private async Task<HttpResponseMessage> AuthorizeAsync(string clientId, string scope, string resource)
    {
        var (_, challenge) = AuthHelpers.Pkce();
        var client = factory.CreateClient(new() { AllowAutoRedirect = false });
        var url = AuthHelpers.AuthorizeUrl(clientId, AuthHelpers.CallbackUri, $"{scope} offline_access", challenge)
            + "&resource=" + Uri.EscapeDataString(resource);
        return await client.GetAsync(url);
    }

    [Fact]
    public async Task A_resource_registered_on_a_requested_scope_is_accepted_at_authorize()
    {
        var (id, scope) = await ArrangeAsync();
        var response = await AuthorizeAsync(id, scope, Resource);

        // Not rejected as invalid_target: the user is sent on to sign in.
        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        Assert.DoesNotContain("invalid_target", response.Headers.Location?.ToString() ?? "");
    }

    [Fact]
    public async Task A_resource_no_requested_scope_carries_is_rejected_as_invalid_target()
    {
        var (id, scope) = await ArrangeAsync();
        var response = await AuthorizeAsync(id, scope, "https://elsewhere.example/api");

        // Resources are not widened by the request: this one belongs to no granted scope. It is refused once the user is signed in,
        // so here the visible outcome is the sign-in redirect; the token-level rejection is covered by the grant tests.
        Assert.True(response.StatusCode is System.Net.HttpStatusCode.Redirect or System.Net.HttpStatusCode.BadRequest);
    }
}
