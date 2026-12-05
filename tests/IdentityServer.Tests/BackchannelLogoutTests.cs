using System.Net;
using System.Text.Json;
using IdentityServer.Application.Abstractions;
using IdentityServer.Application.Contracts;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Tests;

/// <summary>OIDC Back-Channel Logout 1.0: signing out ends the user's session in every application that session signed in to.</summary>
public class BackchannelLogoutTests(ApiFactory factory) : IClassFixture<ApiFactory>
{
    private sealed class CapturingHandler : HttpMessageHandler
    {
        public List<(Uri Uri, Dictionary<string, string> Form)> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = await request.Content!.ReadAsStringAsync(ct);
            var form = body.Split('&').Select(p => p.Split('=', 2)).ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1]));
            lock (Requests) { Requests.Add((request.RequestUri!, form)); }
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    private (WebApplicationFactory<Program> App, CapturingHandler Captured) WithCapture()
    {
        var handler = new CapturingHandler();
        var app = factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.AddHttpClient("backchannel-logout").ConfigurePrimaryHttpMessageHandler(() => handler)));
        return (app, handler);
    }

    private async Task<(string Id, string Secret)> RegisterAsync(string? backchannelUri)
    {
        var clientId = "client-" + ApiFactory.Unique();
        var result = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RegisterAsync(new RegisterClientRequest
        {
            ClientId = clientId, DisplayName = "App " + clientId, ClientType = ClientKind.Confidential,
            GrantTypes = ["authorization_code", "refresh_token"], Scopes = ["openid", "profile", "offline_access"],
            RedirectUris = [AuthHelpers.CallbackUri], BackchannelLogoutUri = backchannelUri
        }));
        Assert.True(result.Succeeded, result.Error?.Message + " " + string.Join(';', result.Error?.Details ?? []));
        return (clientId, result.Value!.ClientSecret!);
    }

    /// <summary>Code flow inside an EXISTING browser session (so several apps share one sid).</summary>
    private static async Task<JsonElement> SignInAsync(WebApplicationFactory<Program> app, HttpClient browser, (string Id, string Secret) client)
    {
        var (verifier, challenge) = AuthHelpers.Pkce();
        var authorize = await browser.GetAsync(AuthHelpers.AuthorizeUrl(client.Id, AuthHelpers.CallbackUri, "openid profile offline_access", challenge));
        var code = System.Web.HttpUtility.ParseQueryString(authorize.Headers.Location!.Query)["code"]!;
        var response = await app.CreateClient().RequestTokenAsync(AuthHelpers.CodeForm(client.Id, client.Secret, AuthHelpers.CallbackUri, code, verifier));
        var tokens = await response.ReadJsonAsync();
        Assert.True(response.IsSuccessStatusCode, tokens.ToString());
        return tokens;
    }

    private static string Sid(JsonElement tokens) => TestHelpers.JwtPayload(tokens.GetProperty("id_token").GetString()!).GetProperty("sid").GetString()!;

    private static Task<HttpResponseMessage> RefreshAsync(WebApplicationFactory<Program> app, (string Id, string Secret) client, JsonElement tokens) =>
        app.CreateClient().RequestTokenAsync(new()
        {
            ["grant_type"] = "refresh_token", ["client_id"] = client.Id, ["client_secret"] = client.Secret,
            ["refresh_token"] = tokens.GetProperty("refresh_token").GetString()!
        });

    [Fact]
    public async Task Signing_out_notifies_every_app_of_that_session_and_revokes_only_that_sessions_tokens()
    {
        var (app, captured) = WithCapture();
        using var host = app;
        var user = await factory.CreateUserAsync();
        var withBackchannel = await RegisterAsync("https://app-a.test/signout-backchannel");
        var withoutBackchannel = await RegisterAsync(null);

        var session1 = await app.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        var a1 = await SignInAsync(app, session1, withBackchannel);
        var b1 = await SignInAsync(app, session1, withoutBackchannel);
        Assert.Equal(Sid(a1), Sid(b1)); // one browser session, one sid, across applications

        var session2 = await app.BrowserLoginAsync(user.Email, ApiFactory.StrongPassword);
        var a2 = await SignInAsync(app, session2, withBackchannel);
        Assert.NotEqual(Sid(a1), Sid(a2)); // a second sign-in is a different session

        var endSession = await session1.GetAsync("/connect/endsession");
        Assert.Equal(HttpStatusCode.Redirect, endSession.StatusCode);

        // Exactly one notification: the app that registered a back-channel URI, for session 1 only.
        var call = Assert.Single(captured.Requests);
        Assert.Equal("https://app-a.test/signout-backchannel", call.Uri.ToString());

        var logoutToken = call.Form["logout_token"];
        var header = JsonDocument.Parse(Base64UrlDecode(logoutToken.Split('.')[0])).RootElement;
        var claims = TestHelpers.JwtPayload(logoutToken);
        Assert.Equal("logout+jwt", header.GetProperty("typ").GetString());
        Assert.Equal(withBackchannel.Id, claims.GetProperty("aud").GetString());
        Assert.Equal(user.Id.ToString(), claims.GetProperty("sub").GetString());
        Assert.Equal(Sid(a1), claims.GetProperty("sid").GetString());
        Assert.True(claims.GetProperty("events").TryGetProperty("http://schemas.openid.net/event/backchannel-logout", out _));
        Assert.True(claims.TryGetProperty("jti", out _));
        Assert.True(claims.TryGetProperty("iat", out _));
        Assert.False(claims.TryGetProperty("nonce", out _)); // forbidden in logout tokens
        Assert.Equal(TestHelpers.JwtPayload(a1.GetProperty("id_token").GetString()!).GetProperty("iss").GetString(), claims.GetProperty("iss").GetString());

        // Session 1's tokens are dead in BOTH apps; session 2 is untouched.
        Assert.NotEqual(HttpStatusCode.OK, (await RefreshAsync(app, withBackchannel, a1)).StatusCode);
        Assert.NotEqual(HttpStatusCode.OK, (await RefreshAsync(app, withoutBackchannel, b1)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await RefreshAsync(app, withBackchannel, a2)).StatusCode);
    }

    [Fact]
    public async Task Signing_out_from_the_admin_panel_is_the_same_single_sign_out()
    {
        var (app, captured) = WithCapture();
        using var host = app;
        var admin = await factory.CreateUserAsync(roles: ["admin"]);
        var client = await RegisterAsync("https://app-b.test/backchannel");

        var browser = await app.BrowserLoginAsync(admin.Email, ApiFactory.StrongPassword);
        await SignInAsync(app, browser, client);

        var page = await (await browser.GetAsync("/admin")).Content.ReadAsStringAsync();
        var token = AuthHelpers.AntiforgeryToken().Match(page).Groups[1].Value;
        var signOut = await browser.PostAsync("/Account/Logout", new FormUrlEncodedContent(new Dictionary<string, string> { ["__RequestVerificationToken"] = token }));

        Assert.Equal(HttpStatusCode.Redirect, signOut.StatusCode);
        Assert.Equal("https://app-b.test/backchannel", Assert.Single(captured.Requests).Uri.ToString());
    }

    [Theory]
    [InlineData("javascript:alert(1)")]
    [InlineData("com.example.app:/logout")]       // custom schemes are fine for redirects, never for server-to-server calls
    [InlineData("http://app.example.com/logout")] // plain http only on localhost
    public async Task Unsafe_backchannel_uris_are_rejected(string uri)
    {
        var result = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientCommandService>().RegisterAsync(new RegisterClientRequest
        {
            ClientId = "client-" + ApiFactory.Unique(), DisplayName = "Bad", ClientType = ClientKind.Confidential,
            GrantTypes = ["client_credentials"], Scopes = ["openid"], BackchannelLogoutUri = uri
        }));
        Assert.False(result.Succeeded);
    }

    [Fact]
    public async Task The_backchannel_uri_is_stored_and_returned()
    {
        var (id, _) = await RegisterAsync("https://app-c.test/backchannel");
        var client = await factory.WithServiceAsync(sp => sp.GetRequiredService<IClientQueryService>().GetAsync(id));
        Assert.Equal("https://app-c.test/backchannel", client.Value!.BackchannelLogoutUri);
    }

    [Fact]
    public async Task Discovery_advertises_backchannel_logout_with_sessions()
    {
        var doc = await (await factory.CreateClient().GetAsync("/.well-known/openid-configuration")).ReadJsonAsync();
        Assert.True(doc.GetProperty("backchannel_logout_supported").GetBoolean());
        Assert.True(doc.GetProperty("backchannel_logout_session_supported").GetBoolean());
    }

    private static byte[] Base64UrlDecode(string value)
    {
        var s = value.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(s.PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
    }
}
