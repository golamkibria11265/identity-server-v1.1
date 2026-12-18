using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;

namespace IdentityServer.Tests;

/// <summary>Refresh tokens rotate; presenting a used one is theft unless it happens within the configured retry leeway.</summary>
public class RefreshTokenReuseTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private static Task<HttpResponseMessage> RefreshAsync(HttpClient client, string clientId, string secret, string refreshToken) =>
        client.RequestTokenAsync(new()
        {
            ["grant_type"] = "refresh_token", ["client_id"] = clientId, ["client_secret"] = secret, ["refresh_token"] = refreshToken
        });

    /// <summary>Users and clients live in the shared test database; the sign-in itself goes through <paramref name="app"/> (a host with its own settings).</summary>
    private async Task<(string ClientId, string Secret, string RefreshToken)> SignInAsync(WebApplicationFactory<Program> app)
    {
        var user = await factory.CreateUserAsync();
        var (id, secret) = await factory.RegisterClientAsync(["authorization_code", "refresh_token"], ["openid", "offline_access"], [AuthHelpers.CallbackUri]);
        var browser = await app.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        var (verifier, challenge) = AuthHelpers.Pkce();
        var authorize = await browser.GetAsync(AuthHelpers.AuthorizeUrl(id, AuthHelpers.CallbackUri, "openid offline_access", challenge));
        var code = System.Web.HttpUtility.ParseQueryString(authorize.Headers.Location!.Query)["code"];
        var response = await app.CreateClient().RequestTokenAsync(AuthHelpers.CodeForm(id, secret, AuthHelpers.CallbackUri, code!, verifier));
        return (id, secret, (await response.ReadJsonAsync()).GetProperty("refresh_token").GetString()!);
    }

    [Fact]
    public async Task By_default_a_used_refresh_token_is_refused_and_the_whole_chain_is_revoked()
    {
        var (id, secret, first) = await SignInAsync(factory);
        var client = factory.CreateClient();

        var rotated = await RefreshAsync(client, id, secret, first);
        var second = (await rotated.ReadJsonAsync()).GetProperty("refresh_token").GetString()!;
        Assert.Equal(HttpStatusCode.OK, rotated.StatusCode);

        var replay = await RefreshAsync(client, id, secret, first); // an attacker (or a bug) presents the old token
        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);

        var descendant = await RefreshAsync(client, id, secret, second); // reuse detection killed the legitimate chain too
        Assert.NotEqual(HttpStatusCode.OK, descendant.StatusCode);
    }

    [Fact]
    public async Task With_a_leeway_a_retry_right_after_a_lost_response_still_works()
    {
        using var app = factory.WithWebHostBuilder(b => b.UseSetting("TokenServer:RefreshTokenReuseLeewaySeconds", "30"));
        var (id, secret, first) = await SignInAsync(app);
        var client = app.CreateClient();

        var attempt = await RefreshAsync(client, id, secret, first); // the response never reached the phone...
        var retry = await RefreshAsync(client, id, secret, first);   // ...so it asks again with the same token

        Assert.Equal(HttpStatusCode.OK, attempt.StatusCode);
        Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
        Assert.False(string.IsNullOrEmpty((await retry.ReadJsonAsync()).GetProperty("refresh_token").GetString()));
    }
}
